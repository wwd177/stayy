"""Isolated loopback admin HTTP API and token/session revocation mixin."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import time
from collections import OrderedDict
from collections.abc import Sequence
from typing import Any
from urllib.parse import parse_qs, urlsplit

import websockets
from websockets.asyncio.server import ServerConnection

from ..agents import kill_pid_tree_sync
from ..tunnel_utils import _is_disallowed_public_host, _parse_strict_https_url

logger = logging.getLogger("stayy.web_pwa")


class AdminApiMixin:
    """Handles loopback-only `/admin/*` endpoints and immediate multi-device/epoch revocation."""

    async def _close_tracked_clients(
        self,
        candidates: list[ServerConnection],
        *,
        code: int,
        reason: str,
        timeout: float = 0.6,
    ) -> tuple[int, int]:
        """Close tracked WS connections outside `_clients_lock`, retaining timed-out sockets for sweep retry."""
        if not candidates:
            return 0, 0
        already_closed: list[ServerConnection] = []
        open_targets: list[ServerConnection] = []
        for sws in candidates:
            try:
                await self._unsubscribe_live_screen(sws)
            except Exception:
                pass
            if getattr(sws, "close_code", None) is not None:
                already_closed.append(sws)
            else:
                open_targets.append(sws)

        closed_ok = 0
        to_remove: list[ServerConnection] = list(already_closed)
        if open_targets:
            close_results = await asyncio.gather(
                *(
                    asyncio.wait_for(sws.close(code=code, reason=reason), timeout=timeout)
                    for sws in open_targets
                ),
                return_exceptions=True,
            )
            for sws, res in zip(open_targets, close_results):
                if not isinstance(res, BaseException):
                    closed_ok += 1
                    to_remove.append(sws)
                elif isinstance(res, websockets.exceptions.ConnectionClosed) or getattr(sws, "close_code", None) is not None:
                    closed_ok += 1
                    to_remove.append(sws)
                else:
                    # Retain timed-out or unconfirmed failed close sockets for expiry sweep retry
                    pass

        if to_remove:
            async with self._clients_lock:
                for sws in to_remove:
                    self._clients.discard(sws)
                    self._client_epochs.pop(sws, None)
                    self._client_expiries.pop(sws, None)
                    self._client_session_ids.pop(sws, None)
                    gzip_set = getattr(self, "_gzip_capable_clients", None)
                    if isinstance(gzip_set, set):
                        gzip_set.discard(sws)
                    replay_set = getattr(self, "_replay_capable_clients", None)
                    if isinstance(replay_set, set):
                        replay_set.discard(sws)
                    rkeys = getattr(self, "_client_replay_keys", None)
                    if isinstance(rkeys, dict):
                        rkeys.pop(sws, None)
        return closed_ok, len(open_targets)

    def _purge_replay_buffers(
        self,
        *,
        below_epoch: int | None = None,
        session_id: str = "",
        idle_ttl_sec: float | None = None,
    ) -> int:
        """Remove revoked, stale-epoch, or expired per-session replay buffers immediately."""
        bufs = getattr(self, "_session_replay_buffers", None)
        if not isinstance(bufs, dict) or not bufs:
            return 0
        clean_sid = str(session_id or "").strip()
        target_skey = f"sid:{clean_sid}" if clean_sid else ""
        now_m = time.monotonic()
        removed = 0
        for bkey, bobj in list(bufs.items()):
            b_epoch, b_skey = bkey
            should_drop = False
            if below_epoch is not None and int(b_epoch) < int(below_epoch):
                should_drop = True
            elif target_skey and b_skey == target_skey:
                should_drop = True
            elif idle_ttl_sec is not None:
                last_m = float(getattr(bobj, "last_active_mono", 0.0) or 0.0)
                if last_m > 0.0 and (now_m - last_m) > float(idle_ttl_sec):
                    should_drop = True
            if should_drop:
                bufs.pop(bkey, None)
                removed += 1
        return removed

    async def update_live_endpoints(
        self,
        *,
        tunnel_url: str = "",
        backup_tunnel_urls: Sequence[str] = (),
        pages_url: str = "",
    ) -> dict[str, Any]:
        """Validate and register launcher-managed primary/backup HTTPS tunnel origins, broadcasting changes."""

        def _validate_public_https_origin(raw_val: str, field: str) -> tuple[bool, str]:
            trimmed = str(raw_val or "").strip().rstrip("/")
            if not trimmed:
                return True, ""
            ok_u, tmpl_or_err, (host, _ps) = _parse_strict_https_url(
                trimmed,
                field_name=field,
                err_suffix="invalid endpoint",
            )
            if not ok_u or _is_disallowed_public_host(host):
                return False, ""
            parsed_u = urlsplit(tmpl_or_err.replace("{host}", host.lower(), 1))
            if parsed_u.path not in {"", "/"}:
                return False, ""
            port_part = f":{parsed_u.port}" if parsed_u.port is not None and parsed_u.port != 443 else ""
            return True, f"https://{host.lower()}{port_part}"

        ok_pri, norm_primary = _validate_public_https_origin(tunnel_url, "tunnel_url")
        if not ok_pri:
            return {"ok": False, "error": "invalid_endpoint_url"}

        norm_backups: list[str] = []
        seen_urls: set[str] = {norm_primary.lower()} if norm_primary else set()
        for raw_b in backup_tunnel_urls:
            if not isinstance(raw_b, str):
                return {"ok": False, "error": "invalid_endpoint_url"}
            ok_b, norm_b = _validate_public_https_origin(raw_b, "backup_tunnel_urls")
            if not ok_b:
                return {"ok": False, "error": "invalid_endpoint_url"}
            if not norm_b or norm_b.lower() in seen_urls:
                continue
            seen_urls.add(norm_b.lower())
            norm_backups.append(norm_b)
            if len(norm_backups) >= 4:
                break

        clean_pages = str(pages_url or "").strip()
        if clean_pages and not getattr(self, "_beacon_allowed_origin", ""):
            try:
                p_pg = urlsplit(clean_pages)
                pg_host = (p_pg.hostname or "").strip().lower()
                if (
                    p_pg.scheme.lower() == "https"
                    and pg_host.endswith(".github.io")
                    and not p_pg.username
                    and not p_pg.password
                    and p_pg.netloc
                ):
                    self._beacon_allowed_origin = p_pg.netloc.strip().lower()
            except Exception:
                pass

        prev_primary = str(getattr(self, "_live_tunnel_url", "") or "")
        prev_backups = list(getattr(self, "_live_backup_tunnel_urls", None) or ())

        managed = getattr(self, "_managed_tunnel_origins", None)
        if not isinstance(managed, OrderedDict):
            managed = OrderedDict()
            self._managed_tunnel_origins = managed
        now_m = time.monotonic()
        exp_m = now_m + 86400.0
        for u_cand in (*([prev_primary] if prev_primary else ()), *prev_backups, *([norm_primary] if norm_primary else ()), *norm_backups):
            tup = self._origin_tuple_from_url(u_cand)
            if tup is not None:
                managed[tup] = exp_m
                managed.move_to_end(tup)
        while len(managed) > 8:
            managed.popitem(last=False)

        self._live_tunnel_url = norm_primary
        self._live_backup_tunnel_urls = norm_backups
        changed = (prev_primary != norm_primary) or (tuple(prev_backups) != tuple(norm_backups))
        summary = self._public_endpoints_summary()
        if changed:
            await self._broadcast({"type": "endpoints_update", "endpoints": summary})
        return {"ok": True, "changed": changed, "endpoints": summary}

    async def _abort_chat_turns_matching(
        self,
        *,
        target_sid: str = "",
        purge_expired_or_unauthorized: bool = False,
    ) -> None:
        """Shared cleanup for revoked or naturally expired sessions: purges queued follow-ups and aborts inflight turns."""
        clean_sid = (target_sid or "").strip()
        now_ts = time.time()

        def _is_item_stale(item_ep: int, item_sid: str, item_exp: int) -> bool:
            if clean_sid and item_sid == clean_sid:
                return True
            if not purge_expired_or_unauthorized:
                return False
            if item_ep > 0 and not self.auth.is_epoch_active(item_ep):
                return True
            if item_sid and self.auth.is_session_revoked(item_sid):
                return True
            if item_exp > 0 and now_ts >= item_exp:
                return True
            return False

        abort_slots: list[tuple[str, Any, Any]] = []
        with self._revoke_exec_lock:
            for q_slot, q_items in list(getattr(self, "_slot_followup_queue", {}).items()):
                if not q_items:
                    continue
                kept = [
                    it
                    for it in q_items
                    if not _is_item_stale(
                        int(it.get("owner_epoch") or 0),
                        str(it.get("owner_sid") or ""),
                        int(it.get("owner_exp_ts") or 0),
                    )
                ]
                if len(kept) != len(q_items):
                    if kept:
                        self._slot_followup_queue[q_slot] = kept
                    else:
                        self._slot_followup_queue.pop(q_slot, None)

            for s_key, inf in list(getattr(self, "_slot_inflight", {}).items()):
                inf_ep = int(inf.get("auth_epoch") or 0)
                inf_sid = str(inf.get("owner_sid") or "")
                inf_exp = int(inf.get("owner_exp_ts") or 0)
                if _is_item_stale(inf_ep, inf_sid, inf_exp):
                    mid = str(inf.get("msg_id") or "")
                    if mid:
                        self._cancelled_reply_ids.add(mid)
                    ev = getattr(self, "_active_agent_cancels", {}).get(s_key)
                    if ev is not None:
                        ev.set()
                    ag_proc = getattr(self, "_active_agent_procs", {}).get(s_key)
                    cdx_proc = getattr(self, "_slot_codex_procs", {}).get(s_key)
                    self._slot_inflight.pop(s_key, None)
                    abort_slots.append((s_key, ag_proc, cdx_proc))

        for s_key, ag_proc, cdx_proc in abort_slots:
            if ag_proc is not None and ag_proc.returncode is None and ag_proc.pid:
                try:
                    await asyncio.to_thread(kill_pid_tree_sync, ag_proc.pid)
                except Exception:
                    pass
            if cdx_proc is not None and cdx_proc.returncode is None and cdx_proc.pid:
                try:
                    await asyncio.to_thread(kill_pid_tree_sync, cdx_proc.pid)
                except Exception:
                    pass
            try:
                await self._session_for_slot(s_key).cancel_current()
            except Exception:
                pass

    async def _run_expiry_sweep_once(self) -> None:
        expired_ws: list[ServerConnection] = []
        expired_sids: set[str] = set()
        async with self._clients_lock:
            for cli in list(self._clients):
                if not self.execution_guard.is_ws_authorized(cli):
                    expired_ws.append(cli)
                    sid = str(self._client_session_ids.get(cli) or "").strip()
                    if sid:
                        expired_sids.add(sid)
        if expired_ws:
            if hasattr(self, "task_runner"):
                for ews in expired_ws:
                    try:
                        await self.task_runner.cancel_by_ws(ews, reason="session_expired")
                    except Exception:
                        pass
            if hasattr(self, "terminal_manager"):
                for ews in expired_ws:
                    try:
                        await self.terminal_manager.cancel_by_ws(ews, reason="session_expired")
                    except Exception:
                        pass
            if hasattr(self, "ai_cleaner_service"):
                for sid in expired_sids:
                    try:
                        await self.ai_cleaner_service.cancel_plans_for_session(sid, reason="session_expired")
                    except Exception:
                        pass
        for sid in expired_sids:
            self._purge_replay_buffers(session_id=sid)
            try:
                await self._abort_chat_turns_matching(target_sid=sid)
            except Exception:
                pass
        self._purge_replay_buffers(idle_ttl_sec=600.0)
        try:
            await self._abort_chat_turns_matching(purge_expired_or_unauthorized=True)
        except Exception:
            pass
        if expired_ws:
            await self._close_tracked_clients(expired_ws, code=4001, reason="Session expired")
        try:
            await asyncio.to_thread(self.audit_logger.flush_expired)
        except Exception:
            pass

    async def _session_expiry_sweep_loop(self) -> None:
        while True:
            await asyncio.sleep(3.0)
            await self._run_expiry_sweep_once()

    async def _revoke_single_session_detailed(
        self, session_id: str, *, actor_ip: str = "internal", reason_tag: str = "session_revoked"
    ) -> dict[str, Any]:
        clean_sid = (session_id or "").strip()
        ok, reason = self.auth.revoke_session(clean_sid)
        if not ok:
            return {
                "ok": False,
                "reason": reason,
                "closed_clients": 0,
                "matched_clients": 0,
            }

        targets: list[ServerConnection] = []
        async with self._clients_lock:
            for cli in list(self._clients):
                if self._client_session_ids.get(cli) == clean_sid:
                    targets.append(cli)

        killed_tasks = 0
        if hasattr(self, "task_runner"):
            try:
                killed_tasks = await self.task_runner.cancel_by_session(clean_sid, reason=reason_tag)
            except Exception as exc:
                logger.warning("Failed to cancel running tasks for revoked session %s: %s", clean_sid, exc)
        if hasattr(self, "terminal_manager"):
            try:
                await self.terminal_manager.cancel_by_session(clean_sid, reason=reason_tag)
            except Exception as exc:
                logger.warning("Failed to terminate controlled terminals for revoked session %s: %s", clean_sid, exc)
        if hasattr(self, "ai_cleaner_service"):
            try:
                await self.ai_cleaner_service.cancel_plans_for_session(clean_sid, reason=reason_tag)
            except Exception as exc:
                logger.warning("Failed to cancel AI Cleaner plans for revoked session %s: %s", clean_sid, exc)

        # Strip queued follow-ups owned by this revoked session & stop any inflight chat turns it started
        self._purge_replay_buffers(session_id=clean_sid)
        await self._abort_chat_turns_matching(target_sid=clean_sid)

        if hasattr(self, "_st_subscribers"):
            st_changed = False
            for tcli in targets:
                if tcli in self._st_subscribers:
                    self._st_subscribers.discard(tcli)
                    st_changed = True
            if st_changed and not self._st_subscribers and hasattr(self, "_stop_super_teams_sse"):
                try:
                    await self._stop_super_teams_sse(force=False)
                except Exception:
                    pass

        closed_ok, matched_cnt = await self._close_tracked_clients(
            targets, code=4001, reason="Revoked"
        )
        await asyncio.to_thread(
            self.audit_logger.record,
            "session_revoked",
            actor_ip=actor_ip,
            session_id=clean_sid,
            details={
                "target_sid": clean_sid,
                "closed_clients": closed_ok,
                "matched_clients": matched_cnt,
                "killed_tasks": killed_tasks,
                "auth_epoch": self.auth.current_epoch(),
            },
        )
        return {
            "ok": True,
            "reason": "ok",
            "closed_clients": closed_ok,
            "matched_clients": matched_cnt,
            "killed_tasks": killed_tasks,
        }

    async def revoke_single_session(self, session_id: str, *, actor_ip: str = "internal") -> tuple[bool, int, str]:
        """Persistently revoke one `s2` (or legacy `s1`) session ID and immediately disconnect its live WebSockets."""
        res = await self._revoke_single_session_detailed(session_id, actor_ip=actor_ip)
        return bool(res["ok"]), int(res["closed_clients"]), str(res["reason"])

    async def _revoke_all_tokens_detailed(self, *, actor_ip: str = "internal") -> dict[str, Any]:
        ok, err_msg, new_epoch = self.auth.revoke_and_rotate(self.env_path)
        if not ok:
            return {
                "ok": False,
                "closed_clients": 0,
                "matched_clients": 0,
                "auth_epoch": new_epoch,
                "cleanup_ok": False,
                "error": err_msg or "env_write_failed",
            }

        cleanup_ok = True
        # Before first await: immediately isolate old-epoch media, live frames, replay buffers, and approvals
        self._purge_replay_buffers(below_epoch=new_epoch)
        for mid in [k for k in list(self._media_registry.keys()) if self._media_epochs.get(k, 0) < new_epoch]:
            self._media_registry.pop(mid, None)
            self._media_epochs.pop(mid, None)
        for fid in [k for k in list(self._live_frame_registry.keys()) if self._live_frame_epochs.get(k, 0) < new_epoch]:
            self._live_frame_registry.pop(fid, None)
            self._live_frame_epochs.pop(fid, None)
        self._approval_tracker.clear()

        async with self._screen_lock:
            old_sub_ws = [sws for sws in list(self._screen_subs.keys()) if self._client_epochs.get(sws, 0) < new_epoch]
        for osws in old_sub_ws:
            try:
                await self._unsubscribe_live_screen(osws)
            except Exception as exc:
                cleanup_ok = False
                logger.warning("Failed to unsubscribe old-epoch screen stream during revoke_all: %s", exc)
        async with self._screen_lock:
            if not self._screen_subs and self._screen_producer_task is not None:
                rem_prod = self._screen_producer_task
                self._screen_producer_task = None
                self._retire_screen_producer_locked(rem_prod)
        try:
            await self._drain_stopping_screen_producers()
        except Exception as exc:
            cleanup_ok = False
            logger.warning("Failed to drain stopping screen producers during revoke_all: %s", exc)

        with self._revoke_exec_lock:
            cancel_epochs: dict[str, int] = getattr(self, "_active_agent_cancel_epochs", {})
            proc_epochs: dict[str, int] = getattr(self, "_active_agent_proc_epochs", {})
            codex_epochs: dict[str, int] = getattr(self, "_slot_codex_proc_epochs", {})

            def _slot_epoch(slot_k: str, epoch_map: dict[str, int]) -> int:
                if slot_k in epoch_map:
                    return int(epoch_map[slot_k] or 0)
                inf_row = self._slot_inflight.get(slot_k)
                if isinstance(inf_row, dict):
                    return int(inf_row.get("auth_epoch") or 0)
                return 0

            active_new_epoch_slots: set[str] = set()
            for sk, inf_row in self._slot_inflight.items():
                if int(inf_row.get("auth_epoch") or 0) >= new_epoch:
                    active_new_epoch_slots.add(sk)
            for sk, ep_v in cancel_epochs.items():
                if int(ep_v or 0) >= new_epoch:
                    active_new_epoch_slots.add(sk)
            for sk, ep_v in proc_epochs.items():
                if int(ep_v or 0) >= new_epoch:
                    active_new_epoch_slots.add(sk)
            for sk, ep_v in codex_epochs.items():
                if int(ep_v or 0) >= new_epoch:
                    active_new_epoch_slots.add(sk)

            cancels = [
                ev
                for sk, ev in self._active_agent_cancels.items()
                if _slot_epoch(sk, cancel_epochs) < new_epoch
            ]
            procs = [
                p
                for sk, p in self._active_agent_procs.items()
                if _slot_epoch(sk, proc_epochs) < new_epoch
            ]
            codex_procs = [
                p
                for sk, p in self._slot_codex_procs.items()
                if _slot_epoch(sk, codex_epochs) < new_epoch
            ]
            for q_slot, q_items in list(self._slot_followup_queue.items()):
                kept_q = [it for it in q_items if int(it.get("owner_epoch") or 0) >= new_epoch]
                if kept_q:
                    self._slot_followup_queue[q_slot] = kept_q
                else:
                    self._slot_followup_queue.pop(q_slot, None)
            for sk in list(self._slot_inflight.keys()):
                inf_row = self._slot_inflight[sk]
                inf_ep = int(inf_row.get("auth_epoch") or 0)
                if inf_ep < new_epoch or not self.auth.is_epoch_active(inf_ep):
                    mid = str(inf_row.get("msg_id") or "")
                    if mid:
                        self._cancelled_reply_ids.add(mid)
                    self._slot_inflight.pop(sk, None)
        for cev in cancels:
            cev.set()
        for p in [*procs, *codex_procs]:
            if p.returncode is None and p.pid:
                try:
                    await asyncio.to_thread(kill_pid_tree_sync, p.pid)
                except Exception as exc:
                    cleanup_ok = False
                    logger.warning("Failed to terminate worker tree during revoke_all: %s", exc)
        if hasattr(self, "task_runner"):
            try:
                await self.task_runner.cancel_below_epoch(new_epoch, reason="revoke_all")
            except Exception as exc:
                cleanup_ok = False
                logger.warning("Failed to terminate whitelisted tasks during revoke_all: %s", exc)
        if hasattr(self, "terminal_manager"):
            try:
                await self.terminal_manager.cancel_below_epoch(new_epoch, reason="revoke_all")
            except Exception as exc:
                cleanup_ok = False
                logger.warning("Failed to terminate controlled terminals during revoke_all: %s", exc)
        if hasattr(self, "ai_cleaner_service"):
            try:
                await self.ai_cleaner_service.cancel_plans_below_epoch(new_epoch, reason="revoke_all")
            except Exception as exc:
                cleanup_ok = False
                logger.warning("Failed to cancel AI Cleaner plans during revoke_all: %s", exc)
        if hasattr(self, "_stop_super_teams_sse"):
            try:
                await self._stop_super_teams_sse(force=True)
            except Exception as exc:
                cleanup_ok = False
                logger.warning("Failed to stop Super Teams relay during revoke_all: %s", exc)
        if hasattr(self, "super_teams_service") and hasattr(self.super_teams_service, "abort_all_active_runs"):
            try:
                await asyncio.wait_for(self.super_teams_service.abort_all_active_runs(), timeout=3.0)
            except Exception as exc:
                cleanup_ok = False
                logger.warning("Failed to abort active Super Teams runs during revoke_all: %s", exc)
        if hasattr(self.sessions, "shutdown_all"):
            try:
                has_custom_shutdown = "shutdown_all" in getattr(self.sessions, "__dict__", {})
                sess_map = getattr(self.sessions, "_sessions", None)
                if not has_custom_shutdown and active_new_epoch_slots and isinstance(sess_map, dict):
                    protected_keys = {f"pwa:{sk}" for sk in active_new_epoch_slots}
                    old_entries = [
                        (uid_k, s_obj)
                        for uid_k, s_obj in list(sess_map.items())
                        if uid_k not in protected_keys
                    ]
                    if old_entries:
                        await asyncio.wait_for(
                            asyncio.gather(
                                *(s_obj.stop(force_tree=True) for _, s_obj in old_entries),
                                return_exceptions=True,
                            ),
                            timeout=2.0,
                        )
                        for uid_k, s_obj in old_entries:
                            if sess_map.get(uid_k) is s_obj:
                                sess_map.pop(uid_k, None)
                else:
                    await asyncio.wait_for(self.sessions.shutdown_all(), timeout=2.0)
            except Exception as exc:
                cleanup_ok = False
                logger.warning("Session shutdown_all incomplete during revoke_all: %s", exc)

        stale_ws: list[ServerConnection] = []
        async with self._clients_lock:
            for mid in [k for k in list(self._media_registry.keys()) if self._media_epochs.get(k, 0) < new_epoch]:
                self._media_registry.pop(mid, None)
                self._media_epochs.pop(mid, None)
            for fid in [k for k in list(self._live_frame_registry.keys()) if self._live_frame_epochs.get(k, 0) < new_epoch]:
                self._live_frame_registry.pop(fid, None)
                self._live_frame_epochs.pop(fid, None)
            for cli in list(self._clients):
                ep = self._client_epochs.get(cli, 0)
                if not self.auth.is_epoch_active(ep):
                    stale_ws.append(cli)

        closed_ok, matched_cnt = await self._close_tracked_clients(
            stale_ws, code=4001, reason="Revoked"
        )
        if closed_ok < matched_cnt:
            cleanup_ok = False
        await asyncio.to_thread(
            self.audit_logger.record,
            "revoke_all",
            actor_ip=actor_ip,
            details={
                "auth_epoch": new_epoch,
                "closed_clients": closed_ok,
                "matched_clients": matched_cnt,
                "cleanup_ok": cleanup_ok,
            },
        )
        return {
            "ok": True,
            "closed_clients": closed_ok,
            "matched_clients": matched_cnt,
            "auth_epoch": new_epoch,
            "cleanup_ok": cleanup_ok,
        }

    async def revoke_all_tokens(self, *, actor_ip: str = "internal") -> tuple[bool, int, int]:
        """Atomically rotate master token, increment epoch, clear old-epoch caches, and disconnect stale WS clients."""
        res = await self._revoke_all_tokens_detailed(actor_ip=actor_ip)
        return bool(res["ok"]), int(res["closed_clients"]), int(res["auth_epoch"])

    async def _handle_admin_http(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Isolated loopback-only admin control plane (`GET /admin/health`, `POST /admin/pair`, `POST /admin/revoke`, `POST /admin/capabilities`)."""
        cur_admin_task = asyncio.current_task()
        if cur_admin_task is not None:
            self._admin_tasks.add(cur_admin_task)
        self._admin_writers.add(writer)
        try:
            loop = asyncio.get_running_loop()
            read_deadline = loop.time() + 4.0
            max_header_bytes = 8192
            max_header_lines = 64

            def _rem_timeout() -> float:
                rem = read_deadline - loop.time()
                if rem <= 0.0:
                    raise TimeoutError("admin http request read timed out")
                return rem

            async def _send_json(st_code: int, st_reason: str, obj: dict[str, Any]) -> None:
                b_data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                r_hdr = (
                    f"HTTP/1.1 {st_code} {st_reason}\r\n"
                    "Content-Type: application/json; charset=utf-8\r\n"
                    f"Content-Length: {len(b_data)}\r\n"
                    "Cache-Control: no-store\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(r_hdr + b_data)
                await asyncio.wait_for(writer.drain(), timeout=2.0)

            try:
                req_line_raw = await asyncio.wait_for(reader.readline(), timeout=_rem_timeout())
            except (asyncio.LimitOverrunError, ValueError):
                await _send_json(431, "Request Header Fields Too Large", {"ok": False, "error": "headers_too_large"})
                return
            total_hdr_bytes = len(req_line_raw)
            if total_hdr_bytes > max_header_bytes:
                await _send_json(431, "Request Header Fields Too Large", {"ok": False, "error": "headers_too_large"})
                return
            req_line = req_line_raw.decode("utf-8", errors="replace").strip()
            if not req_line:
                return
            parts = req_line.split()
            method = parts[0].upper() if len(parts) >= 1 else "GET"
            raw_parsed = urlsplit(parts[1]) if len(parts) >= 2 else urlsplit("/")
            raw_path = raw_parsed.path or "/"
            raw_query = parse_qs(raw_parsed.query)

            hdrs: dict[str, str] = {}
            hdr_lines = 0
            while True:
                try:
                    hline = await asyncio.wait_for(reader.readline(), timeout=_rem_timeout())
                except (asyncio.LimitOverrunError, ValueError):
                    await _send_json(431, "Request Header Fields Too Large", {"ok": False, "error": "headers_too_large"})
                    return
                total_hdr_bytes += len(hline)
                if total_hdr_bytes > max_header_bytes:
                    await _send_json(431, "Request Header Fields Too Large", {"ok": False, "error": "headers_too_large"})
                    return
                if not hline or hline in {b"\r\n", b"\n"}:
                    break
                hdr_lines += 1
                if hdr_lines > max_header_lines:
                    await _send_json(431, "Request Header Fields Too Large", {"ok": False, "error": "headers_too_large"})
                    return
                dec = hline.decode("utf-8", errors="replace").strip()
                if ":" in dec:
                    k, v = dec.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()

            provided = hdrs.get("x-admin-token", "")
            if not provided or not hmac.compare_digest(provided.encode("utf-8"), self.admin_secret.encode("utf-8")):
                await _send_json(403, "Forbidden", {"ok": False, "error": "forbidden"})
                return

            try:
                clen = int(hdrs.get("content-length") or "0")
            except ValueError:
                clen = -1
            if clen < 0 or clen > 65536:
                await _send_json(400, "Bad Request", {"ok": False, "error": "invalid_content_length"})
                return
            raw_body = b""
            if clen > 0:
                raw_body = await asyncio.wait_for(reader.readexactly(clen), timeout=_rem_timeout())

            peer = writer.get_extra_info("peername")
            admin_peer_ip = str(peer[0]) if isinstance(peer, (tuple, list)) and peer else "127.0.0.1"

            if method == "GET" and raw_path == "/admin/health":
                async with self._clients_lock:
                    n_cli = len(self._clients)
                tracker, ctrl = self._get_desktop_telemetry()
                health_payload: dict[str, Any] = {
                    "ok": True,
                    "service": "stayy",
                    "host_id": self.auth.host_id,
                    "auth_epoch": self.auth.current_epoch(),
                    "state_corrupted": self.auth.is_state_corrupted(),
                    "clients": n_cli,
                    "endpoints": self._public_endpoints_summary(),
                    "capabilities": self._build_capabilities(),
                    "desktop_telemetry": {
                        **tracker.summary(),
                        "adaptive_profile": ctrl.current_profile(),
                    },
                    "ecosystem": {
                        "super_teams": self.super_teams_service.health_summary(),
                        "ai_cleaner": self.ai_cleaner_service.health_summary(),
                    },
                }
                chk_pair_code = hdrs.get("x-check-pair-code", "").strip()
                if chk_pair_code:
                    health_payload["pair_code_valid"] = self.auth.is_pairing_code_valid(chk_pair_code)
                status, reason, payload = 200, "OK", health_payload
            elif method == "POST" and raw_path == "/admin/pair":
                code = self.auth.issue_pairing_code(ttl_sec=300.0)
                if not code:
                    status, reason, payload = 503, "Service Unavailable", {"ok": False, "error": "auth_state_corrupted"}
                else:
                    status, reason, payload = 200, "OK", {"ok": True, "code": code, "ttl_sec": 300}
            elif method == "POST" and raw_path == "/admin/endpoints":
                try:
                    req_obj = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                except Exception:
                    req_obj = None
                if not isinstance(req_obj, dict):
                    status, reason, payload = 400, "Bad Request", {"ok": False, "error": "invalid_json"}
                elif (
                    ("tunnel_url" in req_obj and not isinstance(req_obj["tunnel_url"], str))
                    or (
                        "backup_tunnel_urls" in req_obj
                        and not isinstance(req_obj["backup_tunnel_urls"], list)
                    )
                    or ("pages_url" in req_obj and not isinstance(req_obj["pages_url"], str))
                ):
                    status, reason, payload = 400, "Bad Request", {"ok": False, "error": "invalid_endpoint_type"}
                else:
                    ep_res = await self.update_live_endpoints(
                        tunnel_url=str(req_obj.get("tunnel_url") or ""),
                        backup_tunnel_urls=req_obj.get("backup_tunnel_urls") or (),
                        pages_url=str(req_obj.get("pages_url") or ""),
                    )
                    if ep_res.get("ok"):
                        status, reason, payload = 200, "OK", ep_res
                    else:
                        status, reason, payload = 400, "Bad Request", ep_res
            elif method == "POST" and raw_path == "/admin/capabilities":
                try:
                    req_obj = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                except Exception:
                    req_obj = None
                if not isinstance(req_obj, dict):
                    status, reason, payload = 400, "Bad Request", {"ok": False, "error": "invalid_json"}
                elif (
                    ("remote_desktop" in req_obj and type(req_obj["remote_desktop"]) is not bool)
                    or ("remote_clipboard" in req_obj and type(req_obj["remote_clipboard"]) is not bool)
                    or ("remote_task_runner" in req_obj and type(req_obj["remote_task_runner"]) is not bool)
                    or ("remote_git_write" in req_obj and type(req_obj["remote_git_write"]) is not bool)
                    or ("remote_terminal" in req_obj and type(req_obj["remote_terminal"]) is not bool)
                ):
                    status, reason, payload = (
                        400,
                        "Bad Request",
                        {"ok": False, "error": "invalid_capability_type"},
                    )
                else:
                    res = await self.set_remote_capabilities_detailed(
                        remote_desktop=(req_obj["remote_desktop"] if "remote_desktop" in req_obj else None),
                        remote_clipboard=(req_obj["remote_clipboard"] if "remote_clipboard" in req_obj else None),
                        remote_task_runner=(
                            req_obj["remote_task_runner"] if "remote_task_runner" in req_obj else None
                        ),
                        remote_git_write=(req_obj["remote_git_write"] if "remote_git_write" in req_obj else None),
                        remote_terminal=(req_obj["remote_terminal"] if "remote_terminal" in req_obj else None),
                    )
                    if res["ok"]:
                        status, reason, payload = 200, "OK", {
                            "ok": True,
                            "capabilities": res["capabilities"],
                            "cleanup_ok": True,
                            "audit_ok": True,
                            "broadcast_ok": True,
                        }
                    else:
                        status, reason, payload = 500, "Internal Server Error", {
                            "ok": False,
                            "error": "capability_cleanup_or_notify_failed",
                            "capabilities": res["capabilities"],
                            "cleanup_ok": res["cleanup_ok"],
                            "audit_ok": res["audit_ok"],
                            "broadcast_ok": res["broadcast_ok"],
                        }
            elif method == "GET" and raw_path == "/admin/devices":
                online_counts: dict[str, int] = {}
                legacy_online = 0
                async with self._clients_lock:
                    for cli in self._clients:
                        sid = self._client_session_ids.get(cli, "")
                        if sid:
                            online_counts[sid] = online_counts.get(sid, 0) + 1
                        else:
                            legacy_online += 1
                devices_rows = self.auth.list_sessions(online_counts)
                status, reason, payload = 200, "OK", {
                    "ok": True,
                    "auth_epoch": self.auth.current_epoch(),
                    "state_corrupted": self.auth.is_state_corrupted(),
                    "devices": devices_rows,
                    "sessions": devices_rows,
                    "legacy_online": legacy_online,
                }
            elif method == "POST" and raw_path == "/admin/devices/revoke":
                try:
                    req_obj = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                except Exception:
                    req_obj = {}
                target_sid = str(req_obj.get("session_id") or "").strip() if isinstance(req_obj, dict) else ""
                rev_res = await self._revoke_single_session_detailed(target_sid, actor_ip=admin_peer_ip)
                err_one = str(rev_res["reason"])
                if rev_res["ok"]:
                    status, reason, payload = 200, "OK", {
                        "ok": True,
                        "session_id": target_sid,
                        "closed_clients": rev_res["closed_clients"],
                        "matched_clients": rev_res["matched_clients"],
                        "killed_tasks": int(rev_res.get("killed_tasks", 0)),
                    }
                elif err_one == "revocation_table_full":
                    status, reason, payload = 409, "Conflict", {"ok": False, "error": err_one}
                elif err_one in {"invalid_session_id", "auth_state_corrupted"}:
                    status, reason, payload = 400, "Bad Request", {"ok": False, "error": err_one}
                else:
                    status, reason, payload = 500, "Internal Server Error", {"ok": False, "error": err_one}
            elif method == "POST" and raw_path == "/admin/super-teams/restart":
                restart_res = await self.super_teams_service.restart_embedded_daemon()
                self.audit_logger.record(
                    "admin_super_teams_restart",
                    actor_ip=admin_peer_ip,
                    details={
                        "ok": bool(restart_res.get("ok")),
                        "error_code": str(restart_res.get("error_code") or ""),
                    },
                )
                if restart_res.get("ok"):
                    if getattr(self, "_st_subscribers", None):
                        await self._stop_super_teams_sse(force=True)
                        await self._dispatch_super_teams_relay(
                            {"type": "st_resync_required", "reason": "admin_restart"}
                        )
                        await self._ensure_super_teams_sse()
                    status, reason, payload = 200, "OK", restart_res
                elif restart_res.get("error_code") == "not_embedded":
                    status, reason, payload = 409, "Conflict", restart_res
                else:
                    status, reason, payload = 503, "Service Unavailable", restart_res
            elif method == "GET" and raw_path == "/admin/audit":
                lim_raw = (raw_query.get("limit") or ["50"])[0]
                try:
                    lim = int(lim_raw)
                except ValueError:
                    lim = 50
                entries = await asyncio.to_thread(self.audit_logger.tail, lim)
                status, reason, payload = 200, "OK", {"ok": True, "entries": entries}
            elif method == "POST" and raw_path == "/admin/shutdown":
                self.audit_logger.record(
                    "admin_shutdown",
                    actor_ip=admin_peer_ip,
                    details={"pid": os.getpid()},
                )
                stop_ev = getattr(self, "_run_stop_event", None)
                if stop_ev is not None:
                    stop_ev.set()
                status, reason, payload = 200, "OK", {"ok": True, "stopping": True}
            elif method == "POST" and raw_path == "/admin/revoke":
                rev_all = await self._revoke_all_tokens_detailed(actor_ip=admin_peer_ip)
                if rev_all["ok"]:
                    status, reason, payload = 200, "OK", {
                        "ok": True,
                        "auth_epoch": rev_all["auth_epoch"],
                        "closed_clients": rev_all["closed_clients"],
                        "matched_clients": rev_all["matched_clients"],
                        "cleanup_ok": rev_all["cleanup_ok"],
                    }
                else:
                    status, reason, payload = 500, "Internal Server Error", {
                        "ok": False,
                        "auth_epoch": rev_all["auth_epoch"],
                        "error": rev_all.get("error") or "env_write_failed",
                    }
            else:
                status, reason, payload = 404, "Not Found", {"ok": False, "error": "not_found"}

            await _send_json(status, reason, payload)
        except Exception:
            pass
        finally:
            self._admin_writers.discard(writer)
            if cur_admin_task is not None:
                self._admin_tasks.discard(cur_admin_task)
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=1.5)
            except Exception:
                pass
