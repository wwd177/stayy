"""WebSocket transport, message dispatch, file upload worker, and credential guard mixin."""

from __future__ import annotations

import asyncio
import base64
import gzip
import hashlib
import hmac
import json
import logging
import math
import shutil
import sys
import time
import uuid
from collections import OrderedDict, deque
from collections.abc import Awaitable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import websockets
from websockets.asyncio.server import ServerConnection

from ..agents import kill_pid_tree_sync
from ..agy_session import _kill_process_tree_win32
from ..approvals import deny_auto_invoke
from ..auth import parse_device_label
from ..desktop_tools import (
    ALLOWED_IMAGE_EXTS,
    PROJECT_INBOX_DIR,
    desktop_input_authorization_scope,
    focus_desktop_window,
    get_last_desktop_input_clicks,
    list_desktop_windows,
    prune_inbox,
    sanitize_filename,
)
from ..git_ops import git_commit_staged, git_discard_paths, git_stage_paths, git_unstage_paths
from ..mission_control import build_mission_control_snapshot
from ..monitors import enumerate_monitors
from .compat import wp_attr
from .http_protocol import (
    _POINTER_DESKTOP_ACTIONS,
    _TOPOLOGY_MISMATCH_REASONS,
    MAX_UPLOAD_BYTES,
    _UploadState,
)

logger = logging.getLogger(__name__)

STGZ_MAGIC = b"STGZ"
STGZ_MIN_CHARS = 4096
_REPLAY_MAX_FRAMES = 256
_REPLAY_MAX_BYTES = 1_048_576
_REPLAY_MAX_SESSIONS = 16
_REPLAY_BARRIER_TYPES = frozenset({"conversation_loaded", "clear_history"})
_NON_REPLAYABLE_TYPES = frozenset(
    {
        "hello",
        "pong",
        "desktop_frame",
        "older_history_loaded",
        "conversations_list",
        "conversation_loaded",
        "clear_history",
        "media_ticket_refreshed",
        "workspace_file",
        "workspace_diff",
    }
)


class _SessionReplayBuffer:
    """Bounded per-session outbound ring buffer enabling zero-flicker delta resume."""

    __slots__ = ("auth_epoch", "session_key", "next_seq", "barrier_seq", "frames", "total_bytes", "last_active_mono")

    def __init__(self, auth_epoch: int, session_key: str) -> None:
        self.auth_epoch = int(auth_epoch)
        self.session_key = str(session_key)
        self.next_seq = 1
        self.barrier_seq = 0
        self.frames: deque[tuple[int, dict[str, Any], str, int, bool]] = deque()
        self.total_bytes = 0
        self.last_active_mono = time.monotonic()

    @property
    def latest_seq(self) -> int:
        return self.next_seq - 1

    def reset_barrier(self) -> int:
        """Advance barrier across full-history/conversation switches and return the new barrier seq."""
        self.frames.clear()
        self.total_bytes = 0
        self.barrier_seq = self.next_seq
        self.next_seq += 1
        self.last_active_mono = time.monotonic()
        return self.latest_seq

    def append_payload(self, payload: dict[str, Any], *, has_media: bool = False) -> tuple[int, str]:
        seq = self.next_seq
        self.next_seq += 1
        tagged = dict(payload)
        tagged["_seq"] = seq
        raw_str = json.dumps(tagged, ensure_ascii=False)
        byte_len = len(raw_str.encode("utf-8"))
        self.frames.append((seq, tagged, raw_str, byte_len, has_media))
        self.total_bytes += byte_len
        self.last_active_mono = time.monotonic()
        while len(self.frames) > _REPLAY_MAX_FRAMES or (self.total_bytes > _REPLAY_MAX_BYTES and len(self.frames) > 1):
            _, _, _, evicted_bytes, _ = self.frames.popleft()
            self.total_bytes = max(0, self.total_bytes - evicted_bytes)
        return seq, raw_str

    def can_resume_from(self, req_seq: int) -> bool:
        if req_seq < 0 or req_seq < self.barrier_seq or req_seq > self.latest_seq:
            return False
        if req_seq == self.latest_seq:
            return True
        if not self.frames:
            return False
        oldest_seq = self.frames[0][0]
        return oldest_seq - 1 <= req_seq <= self.latest_seq

    def frames_after(self, req_seq: int) -> list[tuple[int, dict[str, Any], str, bool]]:
        self.last_active_mono = time.monotonic()
        return [(seq, obj, raw, has_m) for seq, obj, raw, _bl, has_m in self.frames if seq > req_seq]


class WsProtocolMixin:
    """WebSocket connection lifecycle, frame broadcast, and message routing."""

    def _derive_replay_session_key(self, conn_sid: str, cred_token: str) -> str:
        clean_sid = str(conn_sid or "").strip()
        if clean_sid:
            return f"sid:{clean_sid}"
        clean_tok = str(cred_token or "").strip()
        if clean_tok:
            sec_key = str(getattr(self, "admin_secret", "") or "stayy-replay").encode("utf-8")
            fp = hmac.new(sec_key, clean_tok.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
            return f"tok:{fp}"
        return ""

    def _get_or_create_replay_buffer(self, conn_epoch: int, session_key: str) -> _SessionReplayBuffer | None:
        if not session_key:
            return None
        bufs = getattr(self, "_session_replay_buffers", None)
        if not isinstance(bufs, OrderedDict):
            bufs = OrderedDict()
            self._session_replay_buffers = bufs
        bkey = (int(conn_epoch), session_key)
        buf = bufs.get(bkey)
        if buf is None:
            buf = _SessionReplayBuffer(conn_epoch, session_key)
            bufs[bkey] = buf
        else:
            buf.last_active_mono = time.monotonic()
            bufs.move_to_end(bkey)
        while len(bufs) > _REPLAY_MAX_SESSIONS:
            bufs.popitem(last=False)
        return buf

    def _active_replay_buffers_snapshot(self) -> list[tuple[tuple[int, str], _SessionReplayBuffer]]:
        bufs = getattr(self, "_session_replay_buffers", None)
        if not isinstance(bufs, dict) or not bufs:
            return []
        now_m = time.monotonic()
        active: list[tuple[tuple[int, str], _SessionReplayBuffer]] = []
        for bkey, buf in list(bufs.items()):
            b_epoch, b_skey = bkey
            if not self.auth.is_epoch_active(b_epoch):
                bufs.pop(bkey, None)
                continue
            if b_skey.startswith("sid:") and self.auth.is_session_revoked(b_skey[4:]):
                bufs.pop(bkey, None)
                continue
            if (now_m - buf.last_active_mono) > 600.0:
                bufs.pop(bkey, None)
                continue
            active.append((bkey, buf))
        return active

    def _encode_wire_frame(
        self,
        ws: ServerConnection,
        raw_text: str,
        *,
        precompressed_gz: bytes | None = None,
    ) -> str | bytes:
        gzip_set = getattr(self, "_gzip_capable_clients", None)
        if isinstance(gzip_set, set) and ws in gzip_set and len(raw_text) >= STGZ_MIN_CHARS:
            if precompressed_gz is not None:
                return precompressed_gz
            return STGZ_MAGIC + gzip.compress(raw_text.encode("utf-8"), compresslevel=5)
        return raw_text

    async def _safe_send(
        self,
        ws: ServerConnection,
        raw_or_dict: str | dict[str, Any],
        timeout: float = 15.0,
        *,
        record_replay: bool = True,
        precompressed_gz: bytes | None = None,
    ) -> bool:
        raw: str
        if isinstance(raw_or_dict, dict):
            mtype = str(raw_or_dict.get("type") or "")
            replay_set = getattr(self, "_replay_capable_clients", None)
            if record_replay and isinstance(replay_set, set) and ws in replay_set and mtype:
                rkey = getattr(self, "_client_replay_keys", {}).get(ws)
                buf = getattr(self, "_session_replay_buffers", {}).get(rkey) if rkey is not None else None
                if buf is not None:
                    if mtype in _REPLAY_BARRIER_TYPES:
                        b_seq = buf.reset_barrier()
                        barrier_tagged = dict(raw_or_dict)
                        barrier_tagged["_seq"] = b_seq
                        raw = json.dumps(barrier_tagged, ensure_ascii=False)
                        precompressed_gz = None
                    elif mtype not in _NON_REPLAYABLE_TYPES:
                        has_media = any(
                            k in raw_or_dict for k in ("media_id", "item", "history", "images", "files", "attachments")
                        )
                        _, raw = buf.append_payload(raw_or_dict, has_media=has_media)
                        precompressed_gz = None
                    else:
                        raw = json.dumps(raw_or_dict, ensure_ascii=False)
                else:
                    raw = json.dumps(raw_or_dict, ensure_ascii=False)
            else:
                raw = json.dumps(raw_or_dict, ensure_ascii=False)
        else:
            raw = raw_or_dict

        wire_frame = self._encode_wire_frame(ws, raw, precompressed_gz=precompressed_gz)
        try:
            await asyncio.wait_for(ws.send(wire_frame), timeout=timeout)
            return True
        except Exception:
            confirmed_closed = getattr(ws, "close_code", None) is not None
            if not confirmed_closed:
                try:
                    await asyncio.wait_for(ws.close(), timeout=0.6)
                    confirmed_closed = True
                except websockets.exceptions.ConnectionClosed:
                    confirmed_closed = True
                except Exception:
                    confirmed_closed = getattr(ws, "close_code", None) is not None
            if confirmed_closed:
                async with self._clients_lock:
                    self._clients.discard(ws)
                    self._client_epochs.pop(ws, None)
                    self._client_expiries.pop(ws, None)
                    self._client_session_ids.pop(ws, None)
                    gzip_set = getattr(self, "_gzip_capable_clients", None)
                    if isinstance(gzip_set, set):
                        gzip_set.discard(ws)
                    replay_set = getattr(self, "_replay_capable_clients", None)
                    if isinstance(replay_set, set):
                        replay_set.discard(ws)
                    rkeys = getattr(self, "_client_replay_keys", None)
                    if isinstance(rkeys, dict):
                        rkeys.pop(ws, None)
            return False

    async def _broadcast(self, payload: dict[str, Any]) -> None:
        mtype = str(payload.get("type") or "")
        has_media = any(
            k in payload for k in ("media_id", "item", "history", "images", "files", "attachments")
        )

        # Record broadcast into all active per-session replay buffers (including briefly disconnected mobile clients!)
        per_buffer_wire: dict[tuple[int, str], tuple[int, str]] = {}
        active_bufs = self._active_replay_buffers_snapshot()
        if active_bufs and mtype:
            if mtype in _REPLAY_BARRIER_TYPES:
                for bkey, buf in active_bufs:
                    b_seq = buf.reset_barrier()
                    if has_media:
                        per_buffer_wire[bkey] = (b_seq, "")
                    else:
                        barrier_tagged = dict(payload)
                        barrier_tagged["_seq"] = b_seq
                        per_buffer_wire[bkey] = (b_seq, json.dumps(barrier_tagged, ensure_ascii=False))
            elif mtype not in _NON_REPLAYABLE_TYPES:
                for bkey, buf in active_bufs:
                    seq_val, raw_seq_str = buf.append_payload(payload, has_media=has_media)
                    per_buffer_wire[bkey] = (seq_val, raw_seq_str)

        async with self._clients_lock:
            rkeys_map = getattr(self, "_client_replay_keys", {})
            replay_set = getattr(self, "_replay_capable_clients", set())
            clients_snapshot = [
                (
                    c,
                    self._client_session_ids.get(c, ""),
                    self._client_expiries.get(c, 0),
                    rkeys_map.get(c) if c in replay_set else None,
                )
                for c in self._clients
                if self.execution_guard.is_ws_authorized(c)
            ]
        if not clients_snapshot:
            return

        need_personalize = has_media
        shared_raw = None if need_personalize else json.dumps(payload, ensure_ascii=False)
        shared_gz: bytes | None = None
        gzip_set = getattr(self, "_gzip_capable_clients", set())
        if (
            shared_raw is not None
            and len(shared_raw) >= STGZ_MIN_CHARS
            and any(c in gzip_set and rkey is None for c, _sid, _exp, rkey in clients_snapshot)
        ):
            shared_gz = STGZ_MAGIC + gzip.compress(shared_raw.encode("utf-8"), compresslevel=5)

        async def _send_one(
            cli: ServerConnection,
            sid: str,
            exp_ts: int,
            rkey: tuple[int, str] | None,
        ) -> bool:
            if need_personalize:
                cli_payload = self._personalize_payload_for_client(
                    payload, session_id=sid, session_exp_ts=exp_ts
                )
                if rkey is not None and rkey in per_buffer_wire:
                    cli_payload = dict(cli_payload)
                    cli_payload["_seq"] = per_buffer_wire[rkey][0]
                return await self._safe_send(cli, cli_payload, timeout=12.0, record_replay=False)
            if rkey is not None and rkey in per_buffer_wire:
                return await self._safe_send(cli, per_buffer_wire[rkey][1], timeout=12.0, record_replay=False)
            return await self._safe_send(
                cli,
                shared_raw if shared_raw is not None else payload,
                timeout=12.0,
                record_replay=False,
                precompressed_gz=shared_gz,
            )

        if len(clients_snapshot) == 1:
            await _send_one(*clients_snapshot[0])
            return
        await asyncio.gather(
            *(_send_one(c, sid, exp_ts, rkey) for c, sid, exp_ts, rkey in clients_snapshot),
            return_exceptions=True,
        )

    async def _dispatch_super_teams_relay(self, ev: dict[str, Any]) -> None:
        subs_snapshot = list(getattr(self, "_st_subscribers", set()))
        if not subs_snapshot:
            return
        ev_type = str(ev.get("type") or "")
        if ev_type == "st_event":
            ev_name = str(ev.get("event_name") or "")
            ev_payload = ev.get("payload")
            if ev_name == "chat_status" and isinstance(ev_payload, dict):
                ev_cid = str(ev_payload.get("chatId") or "").strip()
                is_busy = bool(ev_payload.get("busy"))
                busy_map = getattr(self, "_st_chat_busy_state", None)
                if isinstance(busy_map, dict) and ev_cid:
                    was_busy = bool(busy_map.get(ev_cid, False))
                    busy_map[ev_cid] = is_busy
                    if len(busy_map) > 128:
                        busy_map.pop(next(iter(busy_map)), None)
                    if was_busy and not is_busy and self.bark_notifier.enabled:
                        run_tok = str(ev_payload.get("runToken") or ev_payload.get("rev") or int(time.time()))
                        ev_key = f"st_done:{ev_cid}:{run_tok}"
                        nt_task = asyncio.create_task(
                            asyncio.to_thread(
                                self.bark_notifier.notify_for_events,
                                [ev_key],
                                kind="super_teams_done",
                            )
                        )
                        self._tasks.add(nt_task)
                        nt_task.add_done_callback(self._tasks.discard)
            wire: dict[str, Any] = {
                "type": "st_event",
                "event_name": ev.get("event_name"),
                "payload": ev.get("payload"),
            }
        elif ev_type == "st_resync_required":
            wire = {"type": "st_resync_required", "reason": str(ev.get("reason") or "resync")}
        elif ev_type == "st_error":
            wire = {
                "type": "st_error",
                "error_code": str(ev.get("error_code") or "bridge_error"),
                "message": str(ev.get("message") or ""),
            }
        else:
            return

        authorized_subs: list[ServerConnection] = []
        for sub_ws in subs_snapshot:
            async with self._clients_lock:
                ep = self._client_epochs.get(sub_ws, 0)
                sid = self._client_session_ids.get(sub_ws, "")
                exp = self._client_expiries.get(sub_ws, 0)
            if (
                getattr(sub_ws, "close_code", None) is None
                and self.execution_guard.is_ws_authorized(
                    sub_ws, conn_epoch=ep, conn_sid=sid, session_exp_ts=exp
                )
            ):
                authorized_subs.append(sub_ws)
            else:
                self._st_subscribers.discard(sub_ws)

        def _schedule_st_sse_stop() -> None:
            st_t = asyncio.create_task(self._stop_super_teams_sse())
            self._tasks.add(st_t)
            st_t.add_done_callback(self._tasks.discard)

        if not self._st_subscribers:
            _schedule_st_sse_stop()
        if not authorized_subs:
            return

        raw = json.dumps(wire, ensure_ascii=False)
        for sub_ws in authorized_subs:
            async with self._clients_lock:
                ep = self._client_epochs.get(sub_ws, 0)
                sid = self._client_session_ids.get(sub_ws, "")
                exp = self._client_expiries.get(sub_ws, 0)
            if not self.execution_guard.is_ws_authorized(
                sub_ws, conn_epoch=ep, conn_sid=sid, session_exp_ts=exp
            ):
                self._st_subscribers.discard(sub_ws)
                continue
            ok = await self._safe_send(sub_ws, raw, timeout=6.0)
            if not ok:
                self._st_subscribers.discard(sub_ws)
        if not self._st_subscribers:
            _schedule_st_sse_stop()

    async def _ensure_super_teams_sse(self) -> None:
        async with self._st_sse_lock:
            if not getattr(self, "_st_subscribers", None):
                return
            if self._st_sse_task is not None and not self._st_sse_task.done():
                return
            if not hasattr(self, "super_teams_service") or self.super_teams_service is None:
                return
            if not self.super_teams_service.is_configured():
                return
            stop_ev = asyncio.Event()
            self._st_sse_stop = stop_ev
            self._st_sse_task = asyncio.create_task(
                self.super_teams_service.stream_events_loop(self._dispatch_super_teams_relay, stop_ev)
            )

    async def _stop_super_teams_sse(self, *, force: bool = False) -> None:
        async with self._st_sse_lock:
            if not force and getattr(self, "_st_subscribers", None):
                return
            if getattr(self, "_st_sse_stop", None) is not None:
                self._st_sse_stop.set()
            task = getattr(self, "_st_sse_task", None)
            self._st_sse_task = None
            self._st_sse_stop = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await asyncio.gather(task, return_exceptions=True)
            except Exception:
                pass

    async def _handle_ws(self, ws: ServerConnection) -> None:
        req = ws.request
        ip = self._client_ip(ws, req.headers if req else None)
        parsed = urlsplit(req.path if req else "")
        qs = parse_qs(parsed.query)
        q_tok = (qs.get("token") or [""])[0].strip()
        q_pair = (qs.get("pair") or [""])[0].strip()
        q_gz = (qs.get("gz") or [""])[0].strip().lower()
        ws_exts = (
            getattr(getattr(ws, "protocol", None), "extensions", None)
            or getattr(ws, "extensions", None)
            or ()
        )
        has_native_deflate = any(
            "deflate" in str(getattr(ext, "name", "") or type(ext).__name__).lower()
            for ext in ws_exts
        )
        # Only enable STGZ application-layer Gzip when proxy stripped native permessage-deflate (or gz=force), avoiding double compression!
        wants_gzip = (q_gz == "force") or (q_gz == "1" and not has_native_deflate)
        req_resume_boot = (qs.get("resume_boot") or [""])[0].strip()
        req_resume_slot = (qs.get("resume_slot") or [""])[0].strip()
        req_resume_seq_raw = (qs.get("resume_seq") or [""])[0].strip()
        wants_resume = ((qs.get("resume") or [""])[0].strip() == "1") or bool(req_resume_seq_raw)
        cred, _ = self._extract_credential_and_ticket(parsed.query, req.headers if req else None)

        if req is not None:
            origin_hdr = (req.headers.get("Origin") or "").strip()
            host_hdr = (req.headers.get("Host") or "").strip()
            if origin_hdr and not self._is_allowed_origin(origin_hdr, host_hdr, req.headers, connection=ws):
                logger.warning("Blocked cross-origin WS handshake from Origin=%s (%s)", origin_hdr, ip)
                await ws.close(code=4003, reason="Forbidden Origin")
                return

        ua_label = parse_device_label((req.headers.get("User-Agent") or "") if req is not None else "")
        conn_epoch = 0
        session_exp_ts = 0
        conn_sid = ""
        ok_auth = False
        if q_pair:
            pair_status, sess_tok, conn_sid, ep, session_exp_ts = self.auth.exchange_pairing_code_detailed(
                q_pair, ip, device_label=ua_label
            )
            if pair_status == "ok" and sess_tok:
                ok_auth = True
                conn_epoch = ep
                self.audit_logger.record(
                    "ws_auth_pair",
                    actor_ip=ip,
                    session_id=conn_sid,
                    device_label=ua_label,
                )
        else:
            tok = q_tok or cred
            bearer_hdr = (
                req is not None
                and (req.headers.get("Authorization") or "").strip().lower().startswith("bearer ")
            )
            ok_auth, conn_epoch, session_exp_ts, conn_sid = self.auth.verify_credential_detailed(
                tok,
                ip,
                allow_master=bool(q_tok or bearer_hdr),
                record_failure=True,
            )
            if ok_auth and conn_sid and ua_label != "Unknown":
                self.auth.touch_session(conn_sid, ip=ip, device_label=ua_label)

        if (
            not ok_auth
            or not self.auth.is_epoch_active(conn_epoch)
            or (conn_sid and self.auth.is_session_revoked(conn_sid))
        ):
            logger.warning("Rejected unauthorized Stayy WS connection from %s", ip)
            await ws.close(code=4001, reason="Unauthorized")
            return

        if self._on_ws_pre_register is not None:
            try:
                await self._on_ws_pre_register(ws)
            except Exception:
                pass

        # CRITICAL RACE CLOSURE: re-check active epoch & single-session revocation inside _clients_lock, closing outside lock!
        replay_buf: _SessionReplayBuffer | None = None
        replay_key: tuple[int, str] | None = None
        if wants_resume:
            s_key = self._derive_replay_session_key(conn_sid, q_tok or cred)
            if s_key:
                replay_buf = self._get_or_create_replay_buffer(conn_epoch, s_key)
                if replay_buf is not None:
                    replay_key = (conn_epoch, s_key)

        reject_revoked_in_lock = False
        async with self._clients_lock:
            if not self.execution_guard.is_ws_authorized(
                ws,
                conn_epoch=conn_epoch,
                conn_sid=conn_sid,
                session_exp_ts=session_exp_ts,
            ):
                reject_revoked_in_lock = True
            else:
                self._clients.add(ws)
                self._client_epochs[ws] = conn_epoch
                self._client_expiries[ws] = session_exp_ts
                self._client_session_ids[ws] = conn_sid
                if wants_gzip:
                    self._gzip_capable_clients.add(ws)
                if replay_key is not None:
                    self._replay_capable_clients.add(ws)
                    self._client_replay_keys[ws] = replay_key
        if reject_revoked_in_lock:
            await ws.close(code=4001, reason="Revoked")
            return

        def _is_ws_valid() -> bool:
            return self.execution_guard.is_ws_authorized(
                ws,
                conn_epoch=conn_epoch,
                conn_sid=conn_sid,
                session_exp_ts=session_exp_ts,
            )

        uploads: dict[str, _UploadState] = {}
        ws_tasks: set[asyncio.Task[None]] = set()
        inflight_keys: set[str] = set()
        latest_key_tasks: dict[str, asyncio.Task[None]] = {}
        desk_input_lock = asyncio.Lock()
        MAX_PENDING_UPLOAD_BYTES = 32 * 1024 * 1024
        upload_q: asyncio.Queue[tuple[dict[str, Any], int]] = asyncio.Queue(maxsize=128)
        pending_upload_bytes = 0

        def _spawn_ws_task(
            coro: Awaitable[None],
            *,
            coalesce_key: str = "",
            replace_key: str = "",
        ) -> None:
            if replace_key:
                prev_t = latest_key_tasks.pop(replace_key, None)
                if prev_t is not None and not prev_t.done():
                    prev_t.cancel()
            if coalesce_key:
                if coalesce_key in inflight_keys:
                    if asyncio.iscoroutine(coro):
                        coro.close()
                    return
                inflight_keys.add(coalesce_key)
            t = asyncio.create_task(coro)
            ws_tasks.add(t)
            if replace_key:
                latest_key_tasks[replace_key] = t

            def _cleanup(done_t: asyncio.Task[None]) -> None:
                ws_tasks.discard(done_t)
                if coalesce_key:
                    inflight_keys.discard(coalesce_key)
                if replace_key and latest_key_tasks.get(replace_key) is done_t:
                    latest_key_tasks.pop(replace_key, None)
                if not done_t.cancelled():
                    exc = done_t.exception()
                    if exc is not None:
                        logger.debug("WS background handler error (%s): %s", coalesce_key or replace_key or "task", exc)

            t.add_done_callback(_cleanup)

        async def _upload_worker() -> None:
            nonlocal pending_upload_bytes
            while True:
                umsg, queued_bytes = await upload_q.get()
                try:
                    if not _is_ws_valid():
                        for stale_st in list(uploads.values()):
                            try:
                                stale_st.abort()
                            except Exception:
                                pass
                        uploads.clear()
                        continue
                    max_upload = wp_attr("MAX_UPLOAD_BYTES", MAX_UPLOAD_BYTES)
                    inbox_dir = wp_attr("PROJECT_INBOX_DIR", PROJECT_INBOX_DIR)
                    upload_state_cls = wp_attr("_UploadState", _UploadState)
                    utype = umsg.get("type")
                    if utype == "upload_init":
                        uid = str(umsg.get("upload_id") or uuid.uuid4().hex)
                        if len(uploads) >= 8:
                            err_txt = "同时上传文件过多，请稍候"
                            await self._safe_send(ws, {"type": "upload_error", "upload_id": uid, "text": err_txt})
                            await self._safe_send(ws, {"type": "toast", "level": "err", "text": err_txt})
                            continue
                        if uid in uploads:
                            uploads.pop(uid).abort()
                        safe_name = sanitize_filename(str(umsg.get("name") or "upload.bin"))
                        size = self._safe_int_param(umsg.get("size"), -1, min_val=-1, max_val=max_upload + 1)
                        if size < 0 or size > max_upload:
                            err_txt = "文件大小无效或超过 100MB 上限"
                            await self._safe_send(ws, {"type": "upload_error", "upload_id": uid, "text": err_txt})
                            await self._safe_send(ws, {"type": "toast", "level": "err", "text": err_txt})
                            continue
                        inbox_dir.mkdir(parents=True, exist_ok=True)
                        dest = inbox_dir / f"pwa_{int(time.time())}_{uuid.uuid4().hex[:5]}_{safe_name}"
                        uploads[uid] = upload_state_cls(dest, safe_name, size)
                        if not _is_ws_valid():
                            st_rev = uploads.pop(uid, None)
                            if st_rev is not None:
                                st_rev.abort()
                            continue
                        await self._safe_send(ws, {"type": "upload_ack", "upload_id": uid})
                    elif utype == "upload_chunk":
                        uid = str(umsg.get("upload_id") or "")
                        state = uploads.get(uid)
                        if state is None:
                            continue
                        try:
                            chunk_bytes = base64.b64decode(str(umsg.get("data") or ""))
                            await asyncio.to_thread(state.write, chunk_bytes)
                            if not _is_ws_valid():
                                state.abort()
                                uploads.pop(uid, None)
                                continue
                            await self._safe_send(
                                ws,
                                {
                                    "type": "upload_progress",
                                    "upload_id": uid,
                                    "written": state.written,
                                    "total": state.expected_size,
                                },
                            )
                        except Exception as exc:
                            state.abort()
                            uploads.pop(uid, None)
                            if _is_ws_valid():
                                err_txt = f"上传出错：{exc}"
                                await self._safe_send(ws, {"type": "upload_error", "upload_id": uid, "text": err_txt})
                                await self._safe_send(ws, {"type": "toast", "level": "err", "text": err_txt})
                    elif utype == "upload_complete":
                        uid = str(umsg.get("upload_id") or "")
                        state = uploads.pop(uid, None)
                        if state is None:
                            continue
                        if not _is_ws_valid():
                            state.abort()
                            continue
                        try:
                            final_path = await asyncio.to_thread(state.finalize)
                        except Exception as exc:
                            if _is_ws_valid():
                                err_txt = f"上传校验未通过：{exc}"
                                await self._safe_send(ws, {"type": "upload_error", "upload_id": uid, "text": err_txt})
                                await self._safe_send(ws, {"type": "toast", "level": "err", "text": err_txt})
                            continue
                        if not _is_ws_valid():
                            try:
                                final_path.unlink(missing_ok=True)
                            except OSError:
                                pass
                            continue
                        prune_inbox(inbox_dir, keep=40, prefix_only="pwa_")
                        is_img = final_path.suffix.lower() in ALLOWED_IMAGE_EXTS
                        await self._safe_send(
                            ws,
                            {
                                "type": "upload_done",
                                "upload_id": uid,
                                **self._media_ref(
                                    final_path,
                                    session_id=conn_sid,
                                    session_exp_ts=session_exp_ts,
                                ),
                                "name": state.name,
                                "path": str(final_path),
                                "is_image": is_img,
                            },
                        )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.debug("Upload worker error: %s", exc)
                finally:
                    pending_upload_bytes = max(0, pending_upload_bytes - queued_bytes)
                    upload_q.task_done()

        async def _deny_capability(cap: str, text: str) -> None:
            await self._safe_send(
                ws,
                {
                    "type": "capability_disabled",
                    "capability": cap,
                    "message": text,
                },
            )
            await self._safe_send(
                ws,
                {
                    "type": "toast",
                    "level": "err",
                    "code": "capabilities_denied",
                    "text": text,
                },
            )

        active_monitor_id = "all"

        async def _run_desktop_frame(req_mid: str | None = None, transport: str = "json") -> None:
            nonlocal active_monitor_id
            frame_gen, desk_ok = self.execution_guard.capture_desktop_generation()
            if not _is_ws_valid():
                return
            if not desk_ok:
                await _deny_capability("remote_desktop", "当前主机未启用远程桌面抓取")
                return
            if req_mid is not None:
                active_monitor_id = req_mid.strip() or "all"
            cur_task = asyncio.current_task()
            if cur_task is not None:
                self._pending_frame_tasks[cur_task] = frame_gen
            try:
                cap = await asyncio.to_thread(
                    self._capture_desktop_for_monitor,
                    req_mid or active_monitor_id,
                    max_width=1440,
                    quality=80,
                )
                still_ok = self.execution_guard.is_desktop_authorized(
                    ws,
                    expected_gen=frame_gen,
                    conn_epoch=conn_epoch,
                    conn_sid=conn_sid,
                    session_exp_ts=session_exp_ts,
                )
                if not still_ok:
                    return
                active_monitor_id = str(cap.get("monitor_id") or "all")
                if transport == "binary":
                    bin_bytes = await asyncio.to_thread(self._pack_cap_binary, cap)
                    if bin_bytes is not None:
                        await asyncio.wait_for(ws.send(bin_bytes), timeout=8.0)
                        return
                frame = self._format_desktop_frame_payload(
                    cap, session_id=conn_sid, session_exp_ts=session_exp_ts
                )
                await self._safe_send(ws, frame)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                await self._safe_send(ws, {"type": "toast", "level": "err", "text": f"截屏失败：{exc}"})
            finally:
                if cur_task is not None:
                    self._pending_frame_tasks.pop(cur_task, None)

        async def _run_cancel(cmsg: dict[str, Any]) -> None:
            cur_slot = str(cmsg.get("slot") or self._active_slot)
            req_mid = str(cmsg.get("msg_id") or "")
            inf = self._slot_inflight.get(cur_slot)
            if req_mid and inf and str(inf.get("msg_id") or "") != req_mid:
                await self._safe_send(ws, {"type": "toast", "level": "info", "text": "该轮生成已结束。"})
                return
            target_mid = str(inf.get("msg_id") or "") if inf else ""
            added_cancel_id = False
            if target_mid and target_mid not in self._cancelled_reply_ids:
                self._cancelled_reply_ids.add(target_mid)
                added_cancel_id = True
            killed = False
            ide_attempted = False
            try:
                if inf and inf.get("pc_ide_cid") and self._pc_window_canceller is not None:
                    ide_attempted = True
                    if await asyncio.to_thread(self._pc_window_canceller, str(inf["pc_ide_cid"])):
                        killed = True
                proc_cdx = self._slot_codex_procs.get(cur_slot)
                if proc_cdx is not None and proc_cdx.returncode is None:
                    try:
                        if proc_cdx.pid:
                            await asyncio.to_thread(kill_pid_tree_sync, proc_cdx.pid)
                        else:
                            proc_cdx.terminate()
                        killed = True
                    except Exception:
                        pass
                ag_cancel = self._active_agent_cancels.get(cur_slot)
                if ag_cancel is not None:
                    ag_cancel.set()
                    killed = True
                ag_proc = self._active_agent_procs.get(cur_slot)
                if ag_proc is not None and ag_proc.returncode is None and ag_proc.pid:
                    await asyncio.to_thread(kill_pid_tree_sync, ag_proc.pid)
                    killed = True
                killed = (await self._session_for_slot(cur_slot).cancel_current()) or killed
            finally:
                if added_cancel_id and not killed:
                    self._cancelled_reply_ids.discard(target_mid)
            dropped_queue = bool(self._slot_followup_queue.pop(cur_slot, None))
            if killed:
                await self._safe_send(ws, {"type": "toast", "level": "info", "text": "已停止当前生成。"})
            elif ide_attempted:
                await self._safe_send(
                    ws,
                    {
                        "type": "toast",
                        "level": "err",
                        "text": "未能停止电脑端 Antigravity 生成（未找到停止按钮或窗口未就绪），手机将继续同步当前执行状态，请通过远程桌面手动停止。",
                    },
                )
            elif dropped_queue:
                await self._safe_send(ws, {"type": "toast", "level": "info", "text": "已清空排队中的引导指令。"})
            else:
                await self._safe_send(ws, {"type": "toast", "level": "info", "text": "当前没有运行中的任务。"})

        async def _run_ide_actions_inspect(req_cid: str) -> None:
            actions = await asyncio.to_thread(self._ide_actions_inspector, req_cid)
            if self.bark_notifier.enabled and actions:
                ekeys = [str(a.get("event_key") or "") for a in actions if isinstance(a, dict) and a.get("event_key")]
                if ekeys:
                    await asyncio.to_thread(self.bark_notifier.notify_for_events, ekeys, kind="approval")
            await self._safe_send(
                ws,
                {
                    "type": "ide_actions",
                    "mode": "manual_screen_only",
                    "actions": actions,
                },
            )

        async def _run_desktop_input(dmsg: dict[str, Any], captured_desk_gen: int) -> None:
            _guard_still_authorized = self.execution_guard.make_desktop_input_guard(
                ws,
                expected_gen=captured_desk_gen,
                conn_epoch=conn_epoch,
                conn_sid=conn_sid,
                session_exp_ts=session_exp_ts,
            )

            if not _guard_still_authorized():
                if not _is_ws_valid():
                    try:
                        await ws.close(code=4001, reason="Revoked")
                    except Exception:
                        pass
                    return
                await _deny_capability("remote_desktop", "当前主机未启用远程桌面触控")
                return
            async with desk_input_lock:
                if not _guard_still_authorized():
                    return
                act_kind = str(dmsg.get("action") or "").strip().lower()
                allowed_desk_actions = {
                    "move",
                    "click",
                    "double_click",
                    "right_click",
                    "scroll_up",
                    "scroll_down",
                    "key",
                    "hotkey",
                    "type_text",
                }
                if act_kind not in allowed_desk_actions:
                    await self._safe_send(ws, {"type": "toast", "level": "err", "text": f"不支持的远程动作：{act_kind}"})
                    return
                kname = str(dmsg.get("key") or "")
                txt_payload = str(dmsg.get("text") or "")
                req_mid = str(dmsg.get("monitor_id") or active_monitor_id or "all").strip() or "all"
                exp_dev = str(dmsg.get("expected_device") or "").strip()
                exp_rect_sig = str(dmsg.get("expected_rect_sig") or "").strip()
                exp_topo_sig = str(dmsg.get("expected_topology_sig") or "").strip()
                is_pointer_act = act_kind in _POINTER_DESKTOP_ACTIONS
                if is_pointer_act:
                    raw_x = dmsg.get("x_ratio")
                    raw_y = dmsg.get("y_ratio")
                    if raw_x is None or raw_y is None or isinstance(raw_x, bool) or isinstance(raw_y, bool):
                        await self._safe_send(ws, {"type": "toast", "level": "err", "text": "触控坐标参数缺失或类型无效"})
                        return
                    try:
                        xr = float(raw_x)
                        yr = float(raw_y)
                    except (TypeError, ValueError, OverflowError):
                        await self._safe_send(ws, {"type": "toast", "level": "err", "text": "触控坐标参数无效"})
                        return
                    if not (math.isfinite(xr) and math.isfinite(yr)) or xr < 0.0 or xr > 1.0 or yr < 0.0 or yr > 1.0:
                        await self._safe_send(ws, {"type": "toast", "level": "err", "text": "触控坐标参数无效或超出范围"})
                        return
                else:
                    xr = 0.5
                    yr = 0.5

                if not _is_ws_valid():
                    try:
                        await ws.close(code=4001, reason="Revoked")
                    except Exception:
                        pass
                    return

                def _invoke_desk_handler() -> tuple[bool, str, bool, int]:
                    if not _guard_still_authorized():
                        return (False, "会话已失效或远程桌面已关闭，动作已取消", False, 0)
                    try:
                        with desktop_input_authorization_scope(_guard_still_authorized):
                            res_ok, res_note = self._invoke_desktop_input_adapter(
                                act_kind,
                                xr,
                                yr,
                                kname,
                                txt_payload,
                                req_mid,
                                exp_dev,
                                exp_rect_sig,
                                exp_topo_sig,
                                is_pointer_act,
                            )
                            clicks_done = get_last_desktop_input_clicks()
                            return (bool(res_ok), str(res_note), False, clicks_done)
                    except Exception as exc:
                        return (False, f"桌面输入异常：{exc}", True, 0)

                ok, note, is_exc, clicks_done = await asyncio.to_thread(_invoke_desk_handler)
                if act_kind == "move" and ok:
                    mv_ok = await asyncio.to_thread(
                        self.audit_logger.record_desktop_move,
                        actor_ip=ip,
                        session_id=conn_sid,
                        device_label=ua_label,
                        monitor_id=req_mid,
                    )
                    if not mv_ok:
                        logger.warning("Desktop move audit log write failed: %s", self.audit_logger.last_write_error)
                else:
                    if ok:
                        aud_status = "ok"
                    elif clicks_done > 0:
                        aud_status = "partial"
                    else:
                        aud_status = "denied"
                    audit_det: dict[str, Any] = {
                        "action": act_kind,
                        "monitor_id": req_mid,
                        "status": aud_status,
                    }
                    if clicks_done > 0:
                        audit_det["clicks_completed"] = clicks_done
                    if act_kind in {"key", "hotkey"}:
                        audit_det["key"] = kname
                    elif act_kind == "type_text":
                        audit_det["char_count"] = len(txt_payload)
                    aud_res = await asyncio.to_thread(
                        self.audit_logger.record_detailed,
                        "desktop_input",
                        actor_ip=ip,
                        session_id=conn_sid,
                        device_label=ua_label,
                        details=audit_det,
                    )
                    if not aud_res["ok"]:
                        logger.warning("Desktop input audit log write failed: %s", aud_res["first_error"])
                quiet_act = bool(dmsg.get("quiet")) or act_kind in {"move", "scroll_up", "scroll_down"}
                if not ok or (not quiet_act and act_kind in {"hotkey", "type_text", "right_click", "double_click"}):
                    await self._safe_send(ws, {"type": "toast", "level": "info" if ok else "err", "text": note})
                async with self._screen_lock:
                    has_live = ws in self._screen_subs
                need_mismatch_refresh = (
                    (not is_exc)
                    and (not ok)
                    and is_pointer_act
                    and _guard_still_authorized()
                    and any(tok in note for tok in _TOPOLOGY_MISMATCH_REASONS)
                )
                if (ok or need_mismatch_refresh) and not has_live and _guard_still_authorized():
                    cur_frame_task = asyncio.current_task()
                    if cur_frame_task is not None:
                        self._pending_frame_tasks[cur_frame_task] = captured_desk_gen
                    try:
                        if ok:
                            await asyncio.sleep(0.06 if act_kind == "move" else 0.16)
                        if not _guard_still_authorized():
                            return
                        cap = await asyncio.to_thread(
                            self._capture_desktop_for_monitor,
                            req_mid,
                            max_width=1440,
                            quality=80,
                        )
                        if not _guard_still_authorized():
                            return
                        frame = self._format_desktop_frame_payload(
                            cap, session_id=conn_sid, session_exp_ts=session_exp_ts
                        )
                        await self._safe_send(ws, frame)
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        pass
                    finally:
                        if cur_frame_task is not None:
                            self._pending_frame_tasks.pop(cur_frame_task, None)

        async def _run_pc_system_inspect() -> None:
            session_cur = self._session_for_slot(self._active_slot)
            clip_allowed_before = self.execution_guard.is_capability_authorized(
                ws,
                "remote_clipboard",
                conn_epoch=conn_epoch,
                conn_sid=conn_sid,
                session_exp_ts=session_exp_ts,
            )
            if clip_allowed_before:
                sys_info, clip_info = await asyncio.gather(
                    asyncio.to_thread(self._pc_system_inspector, session_cur.workspace),
                    asyncio.to_thread(self._pc_clipboard_getter),
                )
                if not self.execution_guard.is_capability_authorized(
                    ws,
                    "remote_clipboard",
                    conn_epoch=conn_epoch,
                    conn_sid=conn_sid,
                    session_exp_ts=session_exp_ts,
                ):
                    clip_info = {"ok": False, "disabled": True, "text": "", "truncated": False, "length": 0}
            else:
                sys_info = await asyncio.to_thread(self._pc_system_inspector, session_cur.workspace)
                clip_info = {"ok": False, "disabled": True, "text": "", "truncated": False, "length": 0}
            if not _is_ws_valid():
                return
            await self._safe_send(ws, {"type": "pc_system_state", "system": sys_info, "clipboard": clip_info})

        async def _run_pc_clipboard_get() -> None:
            if not _is_ws_valid():
                return
            if not self.execution_guard.is_capability_authorized(
                ws,
                "remote_clipboard",
                conn_epoch=conn_epoch,
                conn_sid=conn_sid,
                session_exp_ts=session_exp_ts,
            ):
                await _deny_capability("remote_clipboard", "远程剪贴板默认关闭，请在电脑端启动器开启")
                return
            clip_info = await asyncio.to_thread(self._pc_clipboard_getter)
            if not _is_ws_valid() or not self.execution_guard.is_capability_authorized(
                ws,
                "remote_clipboard",
                conn_epoch=conn_epoch,
                conn_sid=conn_sid,
                session_exp_ts=session_exp_ts,
            ):
                if _is_ws_valid():
                    await _deny_capability("remote_clipboard", "远程剪贴板权限已关闭，在途读取已丢弃")
                return
            self.audit_logger.record(
                "clipboard_read",
                actor_ip=ip,
                session_id=conn_sid,
                device_label=ua_label,
                details={"char_count": int(clip_info.get("length") or 0)},
            )
            await self._safe_send(ws, {"type": "pc_clipboard", **clip_info})

        async def _run_pc_clipboard_set(txt_clip: str) -> None:
            if not _is_ws_valid():
                return
            if not self.execution_guard.is_capability_authorized(
                ws,
                "remote_clipboard",
                conn_epoch=conn_epoch,
                conn_sid=conn_sid,
                session_exp_ts=session_exp_ts,
            ):
                await _deny_capability("remote_clipboard", "远程剪贴板默认关闭，请在电脑端启动器开启")
                return
            ok, note = await asyncio.to_thread(self._pc_clipboard_setter, txt_clip)
            if ok:
                self.audit_logger.record(
                    "clipboard_write",
                    actor_ip=ip,
                    session_id=conn_sid,
                    device_label=ua_label,
                    details={"char_count": len(txt_clip)},
                )
            await self._safe_send(ws, {"type": "toast", "level": "info" if ok else "err", "text": note})

        async def _run_agents_refresh() -> None:
            await asyncio.to_thread(self.agent_registry.refresh)
            await self._safe_send(ws, {"type": "agents_catalog", "agents": self.agent_registry.public_catalog()})

        async def _run_desktop_app_launch(req_app_id: str) -> None:
            def _check_launch_auth() -> str:
                with self._revoke_exec_lock:
                    if not self.execution_guard.is_ws_authorized(
                        ws,
                        conn_epoch=conn_epoch,
                        conn_sid=conn_sid,
                        session_exp_ts=session_exp_ts,
                    ):
                        return "revoked"
                    if not self._build_capabilities()["remote_desktop"]["enabled"]:
                        return "capabilities_denied"
                return ""

            pre_err = _check_launch_auth()
            if pre_err == "revoked":
                try:
                    await ws.close(code=4001, reason="Revoked")
                except Exception:
                    pass
                return
            if pre_err == "capabilities_denied":
                await self._safe_send(
                    ws,
                    {
                        "type": "desktop_app_launched",
                        "ok": False,
                        "app_id": req_app_id,
                        "focused": False,
                        "note": "当前主机未启用远程桌面控制",
                        "code": "capabilities_denied",
                    },
                )
                return

            def _guarded_spawn(fn: Any) -> tuple[bool, Any]:
                with self._revoke_exec_lock:
                    if not self.execution_guard.is_ws_authorized(
                        ws,
                        conn_epoch=conn_epoch,
                        conn_sid=conn_sid,
                        session_exp_ts=session_exp_ts,
                    ) or not self._build_capabilities()["remote_desktop"]["enabled"]:
                        return False, None
                    return True, fn()

            def _do_launch_unlocked() -> tuple[bool, bool, str]:
                if "launch_desktop_app" in getattr(self.agent_registry, "__dict__", {}):
                    return self.agent_registry.launch_desktop_app(req_app_id)
                return self.agent_registry.launch_desktop_app(
                    req_app_id,
                    refresh_after=False,
                    before_spawn=lambda: _check_launch_auth() == "",
                    spawn_guard=_guarded_spawn,
                )

            ok_app, focused_app, note_app = await asyncio.to_thread(_do_launch_unlocked)
            if not _is_ws_valid():
                try:
                    await ws.close(code=4001, reason="Revoked")
                except Exception:
                    pass
                return
            if ok_app and "launch_desktop_app" not in getattr(self.agent_registry, "__dict__", {}):
                await asyncio.to_thread(self.agent_registry.refresh)
            if not _is_ws_valid():
                try:
                    await ws.close(code=4001, reason="Revoked")
                except Exception:
                    pass
                return
            if ok_app:
                self.audit_logger.record(
                    "desktop_app_launch",
                    actor_ip=ip,
                    session_id=conn_sid,
                    device_label=ua_label,
                    details={"key": req_app_id},
                )
            await self._safe_send(
                ws,
                {
                    "type": "desktop_app_launched",
                    "ok": ok_app,
                    "app_id": req_app_id,
                    "focused": focused_app,
                    "note": note_app,
                },
            )
            if ok_app:
                await self._safe_send(
                    ws,
                    {"type": "agents_catalog", "agents": self.agent_registry.public_catalog()},
                )

        async def _run_tasks_list() -> None:
            if not _is_ws_valid():
                return
            _, task_ok = self.execution_guard.capture_task_runner_generation()
            if not task_ok:
                await self._safe_send(
                    ws,
                    {
                        "type": "tasks_catalog",
                        "enabled": False,
                        "tasks": [],
                        "running": [],
                        "config_error": "",
                    },
                )
                return
            catalog, cfg_err = await asyncio.to_thread(self.task_runner.public_catalog)
            active_runs = self.task_runner.active_runs_for(ws, conn_sid)
            await self._safe_send(
                ws,
                {
                    "type": "tasks_catalog",
                    "enabled": True,
                    "tasks": catalog,
                    "running": active_runs,
                    "config_error": cfg_err,
                },
            )

        async def _run_task_start(tmsg: dict[str, Any], captured_gen: int) -> None:
            def _still_task_authorized() -> bool:
                return self.execution_guard.is_capability_authorized(
                    ws,
                    "remote_task_runner",
                    expected_gen=captured_gen,
                    conn_epoch=conn_epoch,
                    conn_sid=conn_sid,
                    session_exp_ts=session_exp_ts,
                )

            if not _still_task_authorized():
                if not _is_ws_valid():
                    try:
                        await ws.close(code=4001, reason="Revoked")
                    except Exception:
                        pass
                    return
                await _deny_capability("remote_task_runner", "远程白名单任务执行默认关闭，请在电脑端开启")
                return

            req_task_id = str(tmsg.get("task_id") or "").strip()
            session_cur = self._session_for_slot(self._active_slot)

            async def _on_started(sp: dict[str, Any]) -> None:
                await asyncio.to_thread(
                    self.audit_logger.record,
                    "task_run_started",
                    actor_ip=ip,
                    session_id=conn_sid,
                    device_label=ua_label,
                    details={"task_id": sp["task_id"], "run_id": sp["run_id"]},
                )
                await self._safe_send(ws, {"type": "task_started", **sp})

            async def _on_output(rid: str, chunk: str) -> None:
                if not _still_task_authorized():
                    return
                await self._safe_send(ws, {"type": "task_output", "run_id": rid, "chunk": chunk})

            async def _on_finished(fp: dict[str, Any]) -> None:
                await asyncio.to_thread(
                    self.audit_logger.record,
                    "task_run_finished",
                    actor_ip=ip,
                    session_id=conn_sid,
                    device_label=ua_label,
                    details={
                        "task_id": fp["task_id"],
                        "run_id": fp["run_id"],
                        "status": str(fp.get("status") or ""),
                        "exit_code": int(fp["exit_code"]) if fp.get("exit_code") is not None else -1,
                    },
                )
                await self._safe_send(ws, {"type": "task_finished", **fp})

            ok_start, start_res = await self.task_runner.start_task(
                workspace=session_cur.workspace,
                task_id=req_task_id,
                owner_ws=ws,
                owner_sid=conn_sid,
                owner_epoch=conn_epoch,
                captured_gen=captured_gen,
                still_authorized=_still_task_authorized,
                on_started=_on_started,
                on_output=_on_output,
                on_finished=_on_finished,
            )
            if not ok_start:
                if not _is_ws_valid():
                    return
                await self._safe_send(ws, {"type": "task_error", "task_id": req_task_id, **start_res})
                await self._safe_send(
                    ws,
                    {"type": "toast", "level": "err", "text": str(start_res.get("message") or "无法启动任务")},
                )

        async def _run_task_cancel(tmsg: dict[str, Any]) -> None:
            if not _is_ws_valid():
                return
            req_run_id = str(tmsg.get("run_id") or "").strip()
            ok_c, note_c = await self.task_runner.cancel_run(
                req_run_id, requester_ws=ws, requester_sid=conn_sid
            )
            if ok_c:
                await asyncio.to_thread(
                    self.audit_logger.record,
                    "task_run_cancelled",
                    actor_ip=ip,
                    session_id=conn_sid,
                    device_label=ua_label,
                    details={"run_id": req_run_id},
                )
            await self._safe_send(ws, {"type": "toast", "level": "info" if ok_c else "err", "text": note_c})

        async def _run_git_write(mtype_git: str, gmsg: dict[str, Any], captured_git_gen: int) -> None:
            def _still_git_authorized() -> bool:
                return self.execution_guard.is_capability_authorized(
                    ws,
                    "remote_git_write",
                    expected_gen=captured_git_gen,
                    conn_epoch=conn_epoch,
                    conn_sid=conn_sid,
                    session_exp_ts=session_exp_ts,
                )

            if not _still_git_authorized():
                if not _is_ws_valid():
                    try:
                        await ws.close(code=4001, reason="Revoked")
                    except Exception:
                        pass
                    return
                await _deny_capability("remote_git_write", "远程 Git 写操作默认关闭，请在电脑端开启")
                return

            # Bind target slot & workspace at request dispatch time before awaiting the lock (ST-001)
            explicit_slot = str(gmsg.get("slot") or "").strip()
            explicit_ws = str(gmsg.get("workspace") or "").strip()
            bound_slot = explicit_slot or self._active_slot
            pre_lock_ws = Path(self._session_for_slot(bound_slot).workspace)

            async with self._git_write_lock:
                if not _still_git_authorized():
                    if not _is_ws_valid():
                        try:
                            await ws.close(code=4001, reason="Revoked")
                        except Exception:
                            pass
                        return
                    await _deny_capability("remote_git_write", "远程 Git 写操作已关闭或会话已变更")
                    return

                action_name = mtype_git.removeprefix("git_")
                if not explicit_slot and self._active_slot != bound_slot:
                    err_res = {
                        "ok": False,
                        "action": action_name,
                        "error_code": "workspace_changed",
                        "message": "活动会话已切换，Git 写操作已取消，请刷新后重试",
                    }
                    await self._safe_send(ws, {"type": "git_action_result", **err_res})
                    await self._safe_send(ws, {"type": "toast", "level": "err", "text": err_res["message"]})
                    return

                session_cur = self._session_for_slot(bound_slot)
                ws_path = Path(session_cur.workspace)
                if ws_path.resolve() != pre_lock_ws.resolve() or (
                    explicit_ws and ws_path.resolve() != Path(explicit_ws).resolve()
                ):
                    err_res = {
                        "ok": False,
                        "action": action_name,
                        "error_code": "workspace_changed",
                        "message": "目标工作区已变更，Git 写操作已拒绝，请重新确认",
                    }
                    await self._safe_send(ws, {"type": "git_action_result", **err_res})
                    await self._safe_send(ws, {"type": "toast", "level": "err", "text": err_res["message"]})
                    return
                raw_paths = gmsg.get("paths")
                path_list = list(raw_paths) if isinstance(raw_paths, list) else []
                single_path = str(gmsg.get("path") or "").strip()
                if single_path and not path_list:
                    path_list = [single_path]

                if mtype_git == "git_stage":
                    res = await asyncio.to_thread(
                        git_stage_paths,
                        ws_path,
                        path_list,
                        stage_all=bool(gmsg.get("all", False)),
                        runtime_dir=self.runtime_dir,
                        auth_check=_still_git_authorized,
                    )
                elif mtype_git == "git_unstage":
                    res = await asyncio.to_thread(
                        git_unstage_paths,
                        ws_path,
                        path_list,
                        unstage_all=bool(gmsg.get("all", False)),
                        runtime_dir=self.runtime_dir,
                        auth_check=_still_git_authorized,
                    )
                elif mtype_git == "git_discard":
                    res = await asyncio.to_thread(
                        git_discard_paths,
                        ws_path,
                        path_list,
                        runtime_dir=self.runtime_dir,
                        auth_check=_still_git_authorized,
                    )
                elif mtype_git == "git_commit":
                    res = await asyncio.to_thread(
                        git_commit_staged,
                        ws_path,
                        str(gmsg.get("message") or ""),
                        runtime_dir=self.runtime_dir,
                        auth_check=_still_git_authorized,
                    )
                else:
                    return

                if not _is_ws_valid():
                    return

                aud_det: dict[str, Any] = {
                    "action": str(res.get("action") or mtype_git.removeprefix("git_")),
                    "status": "ok" if res.get("ok") else "denied",
                    "path_count": len(res.get("paths") or path_list or []),
                }
                if res.get("commit_sha"):
                    aud_det["commit_sha"] = str(res["commit_sha"])
                await asyncio.to_thread(
                    self.audit_logger.record,
                    "git_write",
                    actor_ip=ip,
                    session_id=conn_sid,
                    device_label=ua_label,
                    details=aud_det,
                )
                await self._safe_send(ws, {"type": "git_action_result", **res})
                await self._safe_send(
                    ws,
                    {
                        "type": "toast",
                        "level": "info" if res.get("ok") else "err",
                        "text": str(
                            res.get("message") or ("Git 操作已完成" if res.get("ok") else "Git 操作失败")
                        ),
                    },
                )
                if res.get("ok"):
                    await self._handle_workspace_inspect(ws, str(gmsg.get("rel_dir") or ""))

        async def _run_term_open(tmsg: dict[str, Any], captured_term_gen: int) -> None:
            def _still_term_authorized() -> bool:
                return self.execution_guard.is_capability_authorized(
                    ws,
                    "remote_terminal",
                    expected_gen=captured_term_gen,
                    conn_epoch=conn_epoch,
                    conn_sid=conn_sid,
                    session_exp_ts=session_exp_ts,
                )

            if not _still_term_authorized():
                if not _is_ws_valid():
                    try:
                        await ws.close(code=4001, reason="Revoked")
                    except Exception:
                        pass
                    return
                await _deny_capability("remote_terminal", "受控终端默认严禁开启，请在电脑端手动开启")
                return

            session_cur = self._session_for_slot(self._active_slot)

            async def _on_term_started(sp: dict[str, Any]) -> None:
                await asyncio.to_thread(
                    self.audit_logger.record,
                    "term_open",
                    actor_ip=ip,
                    session_id=conn_sid,
                    device_label=ua_label,
                    details={"term_id": sp["term_id"], "mode": sp.get("backend") or ""},
                )
                await self._safe_send(ws, {"type": "term_started", **sp})

            async def _on_term_output(tid: str, chunk: str) -> None:
                if not _still_term_authorized():
                    return
                await self._safe_send(ws, {"type": "term_output", "term_id": tid, "chunk": chunk})

            async def _on_term_closed(cp: dict[str, Any]) -> None:
                await asyncio.to_thread(
                    self.audit_logger.record,
                    "term_close",
                    actor_ip=ip,
                    session_id=conn_sid,
                    device_label=ua_label,
                    details={"term_id": cp["term_id"], "status": str(cp.get("reason") or "closed")},
                )
                await self._safe_send(ws, {"type": "term_closed", **cp})

            ok_open, open_res = await self.terminal_manager.open_session(
                workspace=session_cur.workspace,
                cols=tmsg.get("cols", 80),
                rows=tmsg.get("rows", 24),
                owner_ws=ws,
                owner_sid=conn_sid,
                owner_epoch=conn_epoch,
                captured_gen=captured_term_gen,
                still_authorized=_still_term_authorized,
                on_started=_on_term_started,
                on_output=_on_term_output,
                on_closed=_on_term_closed,
            )
            if not ok_open and _is_ws_valid():
                await self._safe_send(ws, {"type": "term_error", **open_res})
                await self._safe_send(
                    ws,
                    {"type": "toast", "level": "err", "text": str(open_res.get("message") or "无法开启终端")},
                )

        async def _run_term_input(tmsg: dict[str, Any], captured_term_gen: int) -> None:
            if not self.execution_guard.is_capability_authorized(
                ws,
                "remote_terminal",
                expected_gen=captured_term_gen,
                conn_epoch=conn_epoch,
                conn_sid=conn_sid,
                session_exp_ts=session_exp_ts,
            ):
                if not _is_ws_valid():
                    return
                await _deny_capability("remote_terminal", "受控终端未启用或权限已变更")
                return
            tid = str(tmsg.get("term_id") or "").strip()
            ok_in, note_in = await self.terminal_manager.write_input(
                tid,
                str(tmsg.get("data") or ""),
                requester_ws=ws,
                requester_sid=conn_sid,
            )
            if not ok_in and _is_ws_valid():
                if "不存在或已关闭" in note_in:
                    await self._safe_send(ws, {"type": "term_closed", "term_id": tid, "reason": "not_found"})
                await self._safe_send(ws, {"type": "toast", "level": "err", "text": note_in})

        async def _run_term_resize(tmsg: dict[str, Any], captured_term_gen: int) -> None:
            if not self.execution_guard.is_capability_authorized(
                ws,
                "remote_terminal",
                expected_gen=captured_term_gen,
                conn_epoch=conn_epoch,
                conn_sid=conn_sid,
                session_exp_ts=session_exp_ts,
            ):
                return
            await self.terminal_manager.resize(
                str(tmsg.get("term_id") or ""),
                tmsg.get("cols", 80),
                tmsg.get("rows", 24),
                requester_ws=ws,
                requester_sid=conn_sid,
            )

        async def _run_term_close(tmsg: dict[str, Any]) -> None:
            if not _is_ws_valid():
                return
            tid = str(tmsg.get("term_id") or "")
            ok_cl, note_cl = await self.terminal_manager.close_session(
                tid, requester_ws=ws, requester_sid=conn_sid
            )
            if ok_cl:
                await asyncio.to_thread(
                    self.audit_logger.record,
                    "term_close",
                    actor_ip=ip,
                    session_id=conn_sid,
                    device_label=ua_label,
                    details={"term_id": tid, "status": "user_closed"},
                )
            elif _is_ws_valid():
                await self._safe_send(ws, {"type": "toast", "level": "info", "text": note_cl})

        async def _run_mission_control_inspect() -> None:
            if not _is_ws_valid():
                return
            ro_actions = await asyncio.to_thread(self._ide_actions_inspector, "")
            snap = build_mission_control_snapshot(
                self,
                ws=ws,
                session_id=conn_sid,
                approvals=ro_actions,
            )
            await self._safe_send(ws, {"type": "mission_control_state", **snap})

        async def _run_mission_control_dismiss_unread(dmsg: dict[str, Any]) -> None:
            if not _is_ws_valid():
                return
            target_slot = str(dmsg.get("slot") or "").strip()
            if target_slot:
                self._unread_slots.pop(target_slot, None)
            else:
                self._unread_slots.clear()
            await self._broadcast_slots_overview()
            await _run_mission_control_inspect()

        async def _run_ai_cleaner_overview(amsg: dict[str, Any]) -> None:
            if not _is_ws_valid():
                return
            refresh_zones = bool(amsg.get("refresh_zones", True))
            ov = await self.ai_cleaner_service.get_overview(refresh_zones=refresh_zones)
            if not _is_ws_valid():
                return
            await self._safe_send(ws, {"type": "ai_cleaner_overview", **ov})

        async def _run_ai_cleaner_scan(amsg: dict[str, Any]) -> None:
            if not _is_ws_valid():
                return
            zone_arg = str(amsg.get("zone") or "").strip() or None

            async def _on_scan_started(sid: str, z: str | None) -> None:
                if _is_ws_valid():
                    await self._safe_send(
                        ws,
                        {"type": "ai_cleaner_scan_started", "scan_id": sid, "zone": z},
                    )

            self.audit_logger.record(
                "ai_cleaner_scan",
                actor_ip=ip,
                session_id=conn_sid,
                device_label=ua_label,
                details={"key": zone_arg or "all", "mode": "readonly"},
            )
            res = await self.ai_cleaner_service.run_dry_run_scan(zone_arg, on_started=_on_scan_started)
            if zone_arg is None and res.get("ok") and self.bark_notifier.enabled:
                scan_obj = res.get("scan") if isinstance(res.get("scan"), dict) else {}
                scan_id_key = str(scan_obj.get("scan_id") or res.get("scan_id") or int(time.time()))
                nt_aic = asyncio.create_task(
                    asyncio.to_thread(
                        self.bark_notifier.notify_for_events,
                        [f"aic_scan:{scan_id_key}"],
                        kind="ai_cleaner_done",
                    )
                )
                self._tasks.add(nt_aic)
                nt_aic.add_done_callback(self._tasks.discard)
            if not _is_ws_valid():
                return
            await self._safe_send(ws, {"type": "ai_cleaner_scan_result", **res})
            ov = await self.ai_cleaner_service.get_overview(refresh_zones=False)
            if _is_ws_valid():
                await self._safe_send(ws, {"type": "ai_cleaner_overview", **ov})

        async def _run_ai_cleaner_scan_cancel(amsg: dict[str, Any]) -> None:
            if not _is_ws_valid():
                return
            scan_id = str(amsg.get("scan_id") or "").strip()
            res = await self.ai_cleaner_service.cancel_scan(scan_id)
            if not _is_ws_valid():
                return
            await self._safe_send(
                ws,
                {"type": "toast", "level": "info" if res.get("ok") else "err", "text": str(res.get("message") or "")},
            )
            ov = await self.ai_cleaner_service.get_overview(refresh_zones=False)
            if _is_ws_valid():
                await self._safe_send(ws, {"type": "ai_cleaner_overview", **ov})

        async def _run_ai_cleaner_launch() -> None:
            with self._revoke_exec_lock:
                if not self.execution_guard.is_ws_authorized(
                    ws,
                    conn_epoch=conn_epoch,
                    conn_sid=conn_sid,
                    session_exp_ts=session_exp_ts,
                ):
                    err_code = "revoked"
                elif not self._build_capabilities()["remote_desktop"]["enabled"]:
                    err_code = "capabilities_denied"
                else:
                    err_code = ""

            if err_code == "revoked":
                try:
                    await ws.close(code=4001, reason="Revoked")
                except Exception:
                    pass
                return
            if err_code == "capabilities_denied":
                ok_app, focused_app, note_app = False, False, "当前主机未启用远程桌面控制"
            else:
                ok_app, focused_app, note_app = await asyncio.to_thread(
                    self.ai_cleaner_service.launch_desktop_gui
                )
            if not _is_ws_valid():
                try:
                    await ws.close(code=4001, reason="Revoked")
                except Exception:
                    pass
                return
            self.audit_logger.record(
                "ai_cleaner_launch",
                actor_ip=ip,
                session_id=conn_sid,
                device_label=ua_label,
                details={"key": "ai_cleaner", "status": "ok" if ok_app else "denied"},
            )
            await self._safe_send(
                ws,
                {
                    "type": "desktop_app_launched",
                    "ok": ok_app,
                    "app_id": "ai_cleaner",
                    "focused": focused_app,
                    "note": note_app,
                    **({"code": err_code} if err_code else {}),
                },
            )

        async def _run_ai_cleaner_daily_plan(amsg: dict[str, Any]) -> None:
            if not _is_ws_valid():
                return
            mode_arg = str(amsg.get("mode") or "DailySafe").strip()
            raw_cids = amsg.get("candidate_ids")
            candidate_ids_arg = (
                [str(x).strip() for x in raw_cids if isinstance(x, str) and x.strip()][:200]
                if isinstance(raw_cids, list)
                else None
            )
            zone_arg = str(amsg.get("zone") or "").strip()
            owner_sid = conn_sid or f"ws-{id(ws)}"
            self.audit_logger.record(
                "ai_cleaner_daily_plan",
                actor_ip=ip,
                session_id=conn_sid,
                device_label=ua_label,
                details={"mode": mode_arg},
            )
            plan_fn = self.ai_cleaner_service.create_daily_safe_plan
            plan_kwargs: dict[str, Any] = {"mode": mode_arg, "owner_ws": ws}
            _, accepts_cids = self._callable_accepts_param(plan_fn, "candidate_ids", 4)
            if accepts_cids and candidate_ids_arg is not None:
                plan_kwargs["candidate_ids"] = candidate_ids_arg
            _, accepts_zone = self._callable_accepts_param(plan_fn, "zone", 5)
            if accepts_zone and zone_arg:
                plan_kwargs["zone"] = zone_arg
            res = await plan_fn(owner_sid, conn_epoch, **plan_kwargs)
            if not _is_ws_valid():
                return
            await self._safe_send(ws, {"type": "ai_cleaner_daily_plan_result", **res})

        async def _run_ai_cleaner_daily_apply(amsg: dict[str, Any]) -> None:
            def _auth_commit_check() -> bool:
                with self._revoke_exec_lock:
                    return self.execution_guard.is_ws_authorized(
                        ws,
                        conn_epoch=conn_epoch,
                        conn_sid=conn_sid,
                        session_exp_ts=session_exp_ts,
                    )

            if not _auth_commit_check():
                try:
                    await ws.close(code=4001, reason="Revoked")
                except Exception:
                    pass
                return
            owner_sid = conn_sid or f"ws-{id(ws)}"
            plan_id_arg = str(amsg.get("plan_id") or "").strip()
            selected_arg = amsg.get("selected_ids")
            confirm_large_arg = bool(amsg.get("confirm_large", False))
            self.audit_logger.record(
                "ai_cleaner_daily_apply",
                actor_ip=ip,
                session_id=conn_sid,
                device_label=ua_label,
                details={"key": plan_id_arg[:24]},
            )
            apply_fn = self.ai_cleaner_service.apply_daily_safe_plan
            apply_kwargs: dict[str, Any] = {
                "owner_sid": owner_sid,
                "owner_epoch": conn_epoch,
                "authorize_fn": _auth_commit_check,
            }
            _, accepts_confirm_large = self._callable_accepts_param(apply_fn, "confirm_large", 5)
            if accepts_confirm_large:
                apply_kwargs["confirm_large"] = confirm_large_arg
            res = await apply_fn(plan_id_arg, selected_arg, **apply_kwargs)
            if res.get("error_code") == "unauthorized":
                try:
                    await ws.close(code=4001, reason="Revoked")
                except Exception:
                    pass
                return
            if not _is_ws_valid():
                return
            await self._safe_send(ws, {"type": "ai_cleaner_daily_apply_result", **res})
            ov = await self.ai_cleaner_service.get_overview(refresh_zones=False)
            if _is_ws_valid():
                await self._safe_send(ws, {"type": "ai_cleaner_overview", **ov})

        async def _run_ai_cleaner_daily_cancel(amsg: dict[str, Any]) -> None:
            if not _is_ws_valid():
                return
            plan_id_arg = str(amsg.get("plan_id") or "").strip()
            owner_sid = conn_sid or f"ws-{id(ws)}"
            res = await self.ai_cleaner_service.cancel_daily_safe_plan(
                plan_id_arg,
                owner_sid=owner_sid,
            )
            if _is_ws_valid():
                await self._safe_send(ws, {"type": "ai_cleaner_daily_cancel_result", **res})

        async def _run_st_state() -> None:
            if not _is_ws_valid():
                return
            st_res = await self.super_teams_service.get_state()
            if not _is_ws_valid():
                return
            await self._safe_send(ws, {"type": "st_state", **st_res})

        async def _run_st_chat_detail(smsg: dict[str, Any]) -> None:
            if not _is_ws_valid():
                return
            cid = str(smsg.get("chat_id") or "").strip()
            lim = self._safe_int_param(smsg.get("limit"), 80, min_val=1, max_val=200)
            before = str(smsg.get("before") or "").strip()
            req_seq = smsg.get("req_seq")
            res = await self.super_teams_service.get_chat_detail(cid, limit=lim, before=before)
            if not _is_ws_valid():
                return
            payload_dt: dict[str, Any] = {"type": "st_chat_detail", "chat_id": cid, "before": before, **res}
            if req_seq is not None:
                payload_dt["req_seq"] = req_seq
            await self._safe_send(ws, payload_dt)

        async def _run_st_send(smsg: dict[str, Any]) -> None:
            if not _is_ws_valid():
                return
            cid = str(smsg.get("chat_id") or "").strip()
            content = str(smsg.get("content") or "")
            raw_targets = smsg.get("target_agent_ids")
            targets = [str(x) for x in raw_targets if isinstance(x, str)] if isinstance(raw_targets, list) else []
            effort = str(smsg.get("thinking_effort") or "auto").strip()
            req_ro = bool(smsg.get("force_read_only_once", False))
            extra_round = bool(smsg.get("extra_round_only", False))
            summarize = bool(smsg.get("summarize_only", False))
            client_id = str(smsg.get("client_id") or "").strip()

            res = await self.super_teams_service.send_message(
                cid,
                content,
                target_agent_ids=targets,
                thinking_effort=effort,
                force_read_only_once=req_ro,
                extra_round_only=extra_round,
                summarize_only=summarize,
                client_id=client_id,
            )
            self.audit_logger.record(
                "st_send",
                actor_ip=ip,
                session_id=conn_sid,
                device_label=ua_label,
                details={
                    "key": cid[:64],
                    "char_count": len(content),
                    "mode": "readonly" if res.get("effective_read_only_enforced", True) else "writable",
                    "status": "ok" if res.get("ok") else str(res.get("error_code") or "denied"),
                },
            )
            if _is_ws_valid():
                await self._safe_send(
                    ws,
                    {"type": "st_send_result", "chat_id": cid, "client_id": client_id, **res},
                )

        async def _run_st_stop(smsg: dict[str, Any]) -> None:
            if not _is_ws_valid():
                return
            cid = str(smsg.get("chat_id") or "").strip()
            run_token = str(smsg.get("run_token") or "").strip()
            res = await self.super_teams_service.stop_chat(cid, run_token=run_token)
            self.audit_logger.record(
                "st_stop",
                actor_ip=ip,
                session_id=conn_sid,
                device_label=ua_label,
                details={"key": cid[:64], "status": "ok" if res.get("ok") else str(res.get("reason") or "error")},
            )
            if _is_ws_valid():
                await self._safe_send(ws, {"type": "st_stop_result", "chat_id": cid, **res})

        async def _run_st_pinboard(action: str, smsg: dict[str, Any]) -> None:
            if not _is_ws_valid():
                return
            cid = str(smsg.get("chat_id") or "").strip()
            if action == "save":
                raw_ver = smsg.get("expected_version")
                exp_ver = int(raw_ver) if isinstance(raw_ver, (int, float)) and not isinstance(raw_ver, bool) else None
                res = await self.super_teams_service.save_pinboard(
                    cid, str(smsg.get("content") or ""), expected_version=exp_ver
                )
            else:
                res = await self.super_teams_service.refresh_pinboard(cid)
            self.audit_logger.record(
                f"st_pinboard_{action}",
                actor_ip=ip,
                session_id=conn_sid,
                device_label=ua_label,
                details={"key": cid[:64], "status": "ok" if res.get("ok") else str(res.get("error_code") or "error")},
            )
            if _is_ws_valid():
                await self._safe_send(ws, {"type": "st_pinboard_result", "chat_id": cid, "action": action, **res})

        async def _run_st_task(action: str, smsg: dict[str, Any]) -> None:
            if not _is_ws_valid():
                return
            cid = str(smsg.get("chat_id") or "").strip()
            if action == "upsert":
                t_obj = smsg.get("task") if isinstance(smsg.get("task"), dict) else {}
                res = await self.super_teams_service.upsert_task(cid, t_obj)
            elif action == "delete":
                res = await self.super_teams_service.delete_task(cid, str(smsg.get("task_id") or ""))
            elif action == "clear_done":
                res = await self.super_teams_service.clear_done_tasks(cid)
            else:
                res = await self.super_teams_service.extract_tasks(cid)
            self.audit_logger.record(
                f"st_task_{action}",
                actor_ip=ip,
                session_id=conn_sid,
                device_label=ua_label,
                details={"key": cid[:64], "status": "ok" if res.get("ok") else str(res.get("error_code") or "error")},
            )
            if _is_ws_valid():
                await self._safe_send(ws, {"type": "st_tasks_result", "chat_id": cid, "action": action, **res})

        async def _run_st_wake(smsg: dict[str, Any]) -> None:
            background = bool(smsg.get("background", False))
            reject_reason = ""
            with self._revoke_exec_lock:
                if not self.execution_guard.is_ws_authorized(
                    ws,
                    conn_epoch=conn_epoch,
                    conn_sid=conn_sid,
                    session_exp_ts=session_exp_ts,
                ):
                    reject_reason = "revoked"
                elif not background and not self._build_capabilities()["remote_desktop"]["enabled"]:
                    reject_reason = "desktop_disabled"
            if reject_reason == "revoked":
                try:
                    await ws.close(code=4001, reason="Revoked")
                except Exception:
                    pass
                return
            if reject_reason == "desktop_disabled":
                await _deny_capability("remote_desktop", "当前主机未启用远程桌面，无法置前桌面窗口（可使用静默唤醒）")
                return
            res = await self.super_teams_service.wake_desktop(background=background)
            self.audit_logger.record(
                "st_wake",
                actor_ip=ip,
                session_id=conn_sid,
                device_label=ua_label,
                details={
                    "key": "super_teams",
                    "mode": "background" if background else "foreground",
                    "status": "ok" if res.get("ok") else str(res.get("error_code") or "error"),
                },
            )
            if _is_ws_valid():
                await self._safe_send(ws, {"type": "st_wake_result", **res})
                if res.get("ok") and self._st_subscribers:
                    await self._ensure_super_teams_sse()

        async def _run_st_workspaces() -> None:
            if not _is_ws_valid():
                return
            res = await self.super_teams_service.get_workspaces()
            out_payload = dict(res) if isinstance(res, dict) else {"ok": False}
            if out_payload.get("ok") and isinstance(out_payload.get("workspaces"), list):
                try:
                    active_ws = self._session_for_slot(self._active_slot).workspace
                except Exception:
                    active_ws = self.config.agy_workspace
                annotated, active_lbl = self.super_teams_service.annotate_workspaces_for_stayy(
                    out_payload["workspaces"],
                    active_ws,
                )
                out_payload["workspaces"] = annotated
                out_payload["stayy_active_workspace_label"] = active_lbl
            if _is_ws_valid():
                await self._safe_send(ws, {"type": "st_workspaces", **out_payload})

        async def _run_st_chat_manage(action: str, smsg: dict[str, Any]) -> None:
            if not _is_ws_valid():
                return
            cid = str(smsg.get("chat_id") or "").strip()
            if action == "create":
                res = await self.super_teams_service.create_chat(
                    {
                        "name": smsg.get("name"),
                        "memberIds": smsg.get("member_ids"),
                        "groupMode": smsg.get("group_mode"),
                        "maxRounds": smsg.get("max_rounds"),
                        "readOnly": smsg.get("read_only", True),
                        "announcement": smsg.get("announcement"),
                        "workspaceId": smsg.get("workspace_id"),
                    }
                )
            elif action == "update":
                patch_raw = smsg.get("patch") if isinstance(smsg.get("patch"), dict) else {}
                patch_out: dict[str, Any] = {}
                key_map = {
                    "name": "name",
                    "pinned": "pinned",
                    "read_only": "readOnly",
                    "readOnly": "readOnly",
                    "member_ids": "memberIds",
                    "memberIds": "memberIds",
                    "group_mode": "groupMode",
                    "groupMode": "groupMode",
                    "max_rounds": "maxRounds",
                    "maxRounds": "maxRounds",
                    "lead_agent_id": "leadAgentId",
                    "leadAgentId": "leadAgentId",
                    "reviewer_agent_id": "reviewerAgentId",
                    "reviewerAgentId": "reviewerAgentId",
                    "announcement": "announcement",
                    "workspace_id": "workspaceId",
                    "workspaceId": "workspaceId",
                }
                for src_k, dst_k in key_map.items():
                    if src_k in patch_raw:
                        patch_out[dst_k] = patch_raw[src_k]
                res = await self.super_teams_service.update_chat(cid, patch_out)
            elif action == "delete":
                res = await self.super_teams_service.delete_chat(cid)
            elif action == "clear":
                res = await self.super_teams_service.clear_chat(cid)
            elif action == "delete_message":
                res = await self.super_teams_service.delete_message(cid, str(smsg.get("message_id") or "").strip())
            else:
                return
            self.audit_logger.record(
                "st_chat_manage",
                actor_ip=ip,
                session_id=conn_sid,
                device_label=ua_label,
                details={
                    "action": action,
                    "key": cid[:48],
                    "status": "ok" if res.get("ok") else str(res.get("error_code") or "error"),
                },
            )
            if _is_ws_valid():
                await self._safe_send(ws, {"type": "st_chat_manage_result", "action": action, "chat_id": cid, **res})
                if res.get("ok"):
                    st_res = await self.super_teams_service.get_state()
                    if _is_ws_valid():
                        await self._safe_send(ws, {"type": "st_state", **st_res})

        async def _run_st_agent_manage(action: str, smsg: dict[str, Any]) -> None:
            if not _is_ws_valid():
                return
            aid = str(smsg.get("agent_id") or "").strip()
            if action == "upsert":
                raw_ag = smsg.get("agent") if isinstance(smsg.get("agent"), dict) else {}
                # Reject forbidden dangerous CLI fields at gateway too
                if any(k in raw_ag for k in ("cliPath", "cli_path", "nodePath", "node_path", "customArgs", "custom_args")):
                    if _is_ws_valid():
                        await self._safe_send(
                            ws,
                            {
                                "type": "st_agent_manage_result",
                                "action": action,
                                "ok": False,
                                "error_code": "forbidden_agent_fields",
                                "message": "安全策略禁止通过远程管理接口配置可执行路径或自定义命令参数",
                            },
                        )
                    return
                res = await self.super_teams_service.upsert_agent(raw_ag)
                aid = str((res.get("agent") or {}).get("id") or raw_ag.get("id") or "")
            elif action == "delete":
                res = await self.super_teams_service.delete_agent(aid)
            elif action == "test":
                res = await self.super_teams_service.test_agent(aid)
            else:
                return
            self.audit_logger.record(
                "st_agent_manage",
                actor_ip=ip,
                session_id=conn_sid,
                device_label=ua_label,
                details={
                    "action": action,
                    "key": aid[:48],
                    "status": "ok" if res.get("ok") else str(res.get("error_code") or "error"),
                },
            )
            if _is_ws_valid():
                await self._safe_send(ws, {"type": "st_agent_manage_result", "action": action, "agent_id": aid, **res})
                if res.get("ok") and action in ("upsert", "delete"):
                    st_res = await self.super_teams_service.get_state()
                    if _is_ws_valid():
                        await self._safe_send(ws, {"type": "st_state", **st_res})

        async def _run_st_snapshot(action: str, smsg: dict[str, Any]) -> None:
            if not _is_ws_valid():
                return
            cid = str(smsg.get("chat_id") or "").strip()
            sid = str(smsg.get("snapshot_id") or "").strip()
            if action == "diff":
                res = await self.super_teams_service.get_snapshot_diff(cid, sid)
                if _is_ws_valid():
                    await self._safe_send(ws, {"type": "st_snapshot_diff_result", "chat_id": cid, "snapshot_id": sid, **res})
                return
            if action == "revert":
                reject_revert = ""
                with self._revoke_exec_lock:
                    if not self.execution_guard.is_ws_authorized(
                        ws,
                        conn_epoch=conn_epoch,
                        conn_sid=conn_sid,
                        session_exp_ts=session_exp_ts,
                    ):
                        reject_revert = "revoked"
                    elif not bool(self.config.stayy_allow_agent_write):
                        reject_revert = "write_disabled"
                if reject_revert == "revoked":
                    try:
                        await ws.close(code=4001, reason="Revoked")
                    except Exception:
                        pass
                    return
                if reject_revert == "write_disabled":
                    await self._safe_send(
                        ws,
                        {
                            "type": "st_snapshot_revert_result",
                            "ok": False,
                            "chat_id": cid,
                            "snapshot_id": sid,
                            "error_code": "write_disabled",
                            "message": "宿主未开启代理写权限（STAYY_ALLOW_AGENT_WRITE=false），已拒绝代码回滚",
                        },
                    )
                    return
                res = await self.super_teams_service.revert_snapshot(cid, sid)
                self.audit_logger.record(
                    "st_snapshot_revert",
                    actor_ip=ip,
                    session_id=conn_sid,
                    device_label=ua_label,
                    details={
                        "key": cid[:48],
                        "run_id": sid[:48],
                        "status": "ok" if res.get("ok") else str(res.get("error_code") or res.get("error") or "error"),
                    },
                )
                if _is_ws_valid():
                    await self._safe_send(ws, {"type": "st_snapshot_revert_result", "chat_id": cid, "snapshot_id": sid, **res})
                    if res.get("ok"):
                        dt_res = await self.super_teams_service.get_chat_detail(cid, limit=80)
                        if _is_ws_valid():
                            await self._safe_send(ws, {"type": "st_chat_detail", "chat_id": cid, **dt_res})

        upload_task: asyncio.Task[None] | None = None
        logger.info("Stayy 客户端已连接 (%s, epoch=%d)", ip, conn_epoch)
        try:
            upload_task = asyncio.create_task(_upload_worker())
            slot = self._active_slot
            session = self._session_for_slot(slot)
            meta = self._slot_meta.get(slot, {})
            active_cid, active_store = self._effective_slot_identity(slot, session)
            pub_inflight = self._public_inflight(slot)
            hello_model = self._display_model_for_store(
                active_store,
                session.model or "default",
                override=str(meta.get("model_override") or ""),
            )
            bstat = self._build_backend_status()
            full_slot_hist = self._slot_history.get(slot, [])
            can_delta_resume = False
            parsed_req_seq = -1
            if (
                replay_buf is not None
                and req_resume_boot
                and req_resume_boot == self._server_boot_id
                and req_resume_slot
                and req_resume_slot == slot
                and req_resume_seq_raw
            ):
                try:
                    parsed_req_seq = int(req_resume_seq_raw)
                except ValueError:
                    parsed_req_seq = -1
                if parsed_req_seq >= 0 and replay_buf.can_resume_from(parsed_req_seq):
                    can_delta_resume = True

            if can_delta_resume and replay_buf is not None:
                missed_frames = replay_buf.frames_after(parsed_req_seq)
                base_win_start = int(meta.get("window_start", 0) or 0)
                hello_payload: dict[str, Any] = {
                    "type": "hello",
                    "host_id": self.auth.host_id,
                    "host_label": self._host_label(),
                    "endpoints": self._public_endpoints_summary(),
                    "auth_epoch": conn_epoch,
                    "server_boot_id": self._server_boot_id,
                    "nav_seq": self._nav_seq,
                    "capabilities": self._build_capabilities(backend_status=bstat),
                    "backend_status": bstat,
                    "agents": self.agent_registry.public_catalog(),
                    "agent_write_enabled": bool(self.config.stayy_allow_agent_write),
                    "slot": slot,
                    "model": hello_model,
                    "workspace": str(session.workspace),
                    "active_conversation_id": active_cid,
                    "active_title": meta.get("title") or session.active_title or "",
                    "active_store": active_store,
                    "busy": pub_inflight is not None,
                    "inflight": None,
                    "slots_overview": self._build_slots_overview(),
                    "cooldowns": session.failover_pool.cooldown_summary(),
                    "has_more": bool(meta.get("has_more", False)),
                    "window_start": base_win_start,
                    "total_messages": max(
                        int(meta.get("total_messages", len(full_slot_hist)) or 0),
                        base_win_start + len(full_slot_hist),
                    ),
                    "history": [],
                    "resumed": True,
                    "resume_seq": parsed_req_seq,
                    "latest_seq": replay_buf.latest_seq,
                }
                await self._safe_send(ws, hello_payload, record_replay=False)
                for _f_seq, f_obj, f_raw, f_has_media in missed_frames:
                    if not _is_ws_valid():
                        break
                    if f_has_media:
                        pers = self._personalize_payload_for_client(
                            f_obj, session_id=conn_sid, session_exp_ts=session_exp_ts
                        )
                        await self._safe_send(ws, pers, record_replay=False)
                    else:
                        await self._safe_send(ws, f_raw, record_replay=False)
            else:
                hello_hist: list[dict[str, Any]] = []
                char_acc = 0
                for item in reversed(full_slot_hist[-60:]):
                    item_chars = len(str(item.get("text") or ""))
                    if len(hello_hist) >= 10 and (char_acc + item_chars) > 120_000:
                        break
                    hello_hist.append(item)
                    char_acc += item_chars
                hello_hist.reverse()
                trimmed_head = max(0, len(full_slot_hist) - len(hello_hist))
                base_win_start = int(meta.get("window_start", 0) or 0)
                hello_payload = {
                    "type": "hello",
                    "host_id": self.auth.host_id,
                    "host_label": self._host_label(),
                    "endpoints": self._public_endpoints_summary(),
                    "auth_epoch": conn_epoch,
                    "server_boot_id": self._server_boot_id,
                    "nav_seq": self._nav_seq,
                    "capabilities": self._build_capabilities(backend_status=bstat),
                    "backend_status": bstat,
                    "agents": self.agent_registry.public_catalog(),
                    "agent_write_enabled": bool(self.config.stayy_allow_agent_write),
                    "slot": slot,
                    "model": hello_model,
                    "workspace": str(session.workspace),
                    "active_conversation_id": active_cid,
                    "active_title": meta.get("title") or session.active_title or "",
                    "active_store": active_store,
                    "busy": pub_inflight is not None,
                    "inflight": pub_inflight,
                    "slots_overview": self._build_slots_overview(),
                    "cooldowns": session.failover_pool.cooldown_summary(),
                    "has_more": bool(meta.get("has_more", False) or trimmed_head > 0),
                    "window_start": base_win_start + trimmed_head,
                    "total_messages": max(
                        int(meta.get("total_messages", len(full_slot_hist)) or 0),
                        base_win_start + len(full_slot_hist),
                    ),
                    "history": self._refresh_history_media_tickets(
                        hello_hist,
                        session_id=conn_sid,
                        session_exp_ts=session_exp_ts,
                    ),
                }
                if replay_buf is not None:
                    hello_payload["resumed"] = False
                    hello_payload["resume_seq"] = replay_buf.latest_seq
                await self._safe_send(ws, hello_payload, record_replay=False)

            async for raw in ws:
                if not _is_ws_valid():
                    await ws.close(code=4001, reason="Session expired or revoked")
                    break
                if not isinstance(raw, str):
                    continue
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if not isinstance(msg, dict):
                    continue

                mtype = msg.get("type")

                if mtype == "ping":
                    await self._safe_send(ws, {"type": "pong", "ts": msg.get("ts")})

                elif mtype == "request_media_ticket":
                    req_id = str(msg.get("req_id") or "")
                    req_mid = str(msg.get("media_id") or "").strip()
                    if not _is_ws_valid():
                        await ws.close(code=4001, reason="Session expired or revoked")
                        break
                    new_ticket = self._issue_refreshed_media_ticket(
                        req_mid,
                        session_id=conn_sid,
                        session_exp_ts=session_exp_ts,
                    )
                    await self._safe_send(
                        ws,
                        {
                            "type": "media_ticket_refreshed",
                            "ok": bool(new_ticket),
                            "media_id": req_mid,
                            "media_ticket": new_ticket,
                            "req_id": req_id,
                        },
                    )

                elif mtype == "desktop_monitors":
                    mon_gen, mon_enabled = self.execution_guard.capture_desktop_generation()
                    if not mon_enabled:
                        await _deny_capability("remote_desktop", "当前主机未启用远程桌面抓取")
                        continue

                    async def _run_desktop_monitors(captured_mon_gen: int = mon_gen) -> None:
                        if not _is_ws_valid():
                            return
                        mon_enum = wp_attr("enumerate_monitors", enumerate_monitors)
                        topo = await asyncio.to_thread(mon_enum)
                        still_mon_ok = self.execution_guard.is_desktop_authorized(
                            ws,
                            expected_gen=captured_mon_gen,
                            conn_epoch=conn_epoch,
                            conn_sid=conn_sid,
                            session_exp_ts=session_exp_ts,
                        )
                        if not still_mon_ok:
                            return
                        await self._safe_send(
                            ws,
                            {
                                "type": "desktop_monitors",
                                "topology_sig": topo.topology_sig,
                                "monitors": topo.wire_list(),
                            },
                        )

                    _spawn_ws_task(_run_desktop_monitors(mon_gen), coalesce_key="desktop_monitors")

                elif mtype == "desktop_frame":
                    if not self._build_capabilities()["remote_desktop"]["enabled"]:
                        await _deny_capability("remote_desktop", "当前主机未启用远程桌面抓取")
                        continue
                    req_mid = str(msg.get("monitor_id") or "").strip() or None
                    req_tr = "binary" if str(msg.get("transport") or "").strip().lower() == "binary" else "json"
                    _spawn_ws_task(_run_desktop_frame(req_mid, transport=req_tr), coalesce_key="desktop_frame")

                elif mtype == "desktop_windows":
                    win_gen, win_ok = self.execution_guard.capture_desktop_generation()
                    if not win_ok:
                        await _deny_capability("remote_desktop", "当前主机未启用远程桌面窗口管理")
                        continue

                    async def _run_desktop_windows(captured_gen: int = win_gen) -> None:
                        if not _is_ws_valid():
                            return
                        win_fn = wp_attr("list_desktop_windows", list_desktop_windows)
                        wins = await asyncio.to_thread(win_fn, 20)
                        if not self.execution_guard.is_desktop_authorized(
                            ws,
                            expected_gen=captured_gen,
                            conn_epoch=conn_epoch,
                            conn_sid=conn_sid,
                            session_exp_ts=session_exp_ts,
                        ):
                            return
                        await self._safe_send(ws, {"type": "desktop_windows_list", "windows": wins})

                    _spawn_ws_task(_run_desktop_windows(win_gen), coalesce_key="desktop_windows")

                elif mtype == "desktop_focus_window":
                    foc_gen, foc_ok = self.execution_guard.capture_desktop_generation()
                    if not foc_ok:
                        await _deny_capability("remote_desktop", "当前主机未启用远程桌面窗口切换")
                        continue
                    req_hwnd = self._safe_int_param(msg.get("hwnd"), 0, min_val=0, max_val=1 << 62)

                    async def _run_focus_window(target_hwnd: int = req_hwnd, captured_gen: int = foc_gen) -> None:
                        if not _is_ws_valid():
                            return
                        auth_fn = lambda: self.execution_guard.is_desktop_authorized(
                            ws,
                            expected_gen=captured_gen,
                            conn_epoch=conn_epoch,
                            conn_sid=conn_sid,
                            session_exp_ts=session_exp_ts,
                        )
                        if not auth_fn():
                            return
                        focus_fn = wp_attr("focus_desktop_window", focus_desktop_window)

                        def _do_focus() -> tuple[bool, str]:
                            with desktop_input_authorization_scope(auth_fn):
                                return focus_fn(target_hwnd)

                        try:
                            ok_f, note_f = await asyncio.to_thread(_do_focus)
                        except asyncio.CancelledError:
                            raise
                        except Exception as exc:
                            ok_f, note_f = False, f"切换窗口失败：{exc}"
                        if not auth_fn():
                            return
                        self.audit_logger.record(
                            "desktop_focus_window",
                            actor_ip=ip,
                            session_id=conn_sid,
                            device_label=ua_label,
                            details={"hwnd": target_hwnd, "ok": bool(ok_f)},
                        )
                        await self._safe_send(
                            ws,
                            {
                                "type": "desktop_window_focused",
                                "ok": bool(ok_f),
                                "hwnd": target_hwnd,
                                "note": note_f,
                            },
                        )
                        if ok_f:
                            await asyncio.sleep(0.18)
                            if auth_fn() and ws not in self._screen_subs:
                                active_tr = self._screen_sub_transports.get(ws, "json")
                                await _run_desktop_frame(active_monitor_id, transport=active_tr)

                    _spawn_ws_task(_run_focus_window())

                elif mtype == "desktop_attach_snapshot":
                    snap_gen, snap_ok = self.execution_guard.capture_desktop_generation()
                    if not snap_ok:
                        await _deny_capability("remote_desktop", "当前主机未启用远程桌面截屏")
                        continue
                    req_snap_mid = str(msg.get("monitor_id") or "").strip() or active_monitor_id

                    async def _run_attach_snapshot(
                        target_mid: str = req_snap_mid, captured_gen: int = snap_gen
                    ) -> None:
                        if not _is_ws_valid():
                            return
                        cur_task = asyncio.current_task()
                        if cur_task is not None:
                            self._pending_frame_tasks[cur_task] = captured_gen
                        try:
                            cap = await asyncio.to_thread(
                                self._capture_desktop_for_monitor,
                                target_mid,
                                max_width=1600,
                                quality=85,
                            )
                            if not self.execution_guard.is_desktop_authorized(
                                ws,
                                expected_gen=captured_gen,
                                conn_epoch=conn_epoch,
                                conn_sid=conn_sid,
                                session_exp_ts=session_exp_ts,
                            ):
                                return
                            shot_path = cap.get("shot")
                            if not isinstance(shot_path, Path) or not shot_path.is_file():
                                await self._safe_send(
                                    ws,
                                    {"type": "desktop_snapshot_attached", "ok": False, "error": "截取桌面画面失败"},
                                )
                                return
                            inbox_dir = wp_attr("PROJECT_INBOX_DIR", PROJECT_INBOX_DIR)
                            inbox_dir.mkdir(parents=True, exist_ok=True)
                            snap_name = f"desk_snap_{time.strftime('%H%M%S')}_{uuid.uuid4().hex[:6]}.jpg"
                            dest_path = inbox_dir / snap_name
                            await asyncio.to_thread(shutil.copy2, shot_path, dest_path)
                            await asyncio.to_thread(prune_inbox, inbox_dir, 35, "desk_snap_")
                            if not self.execution_guard.is_desktop_authorized(
                                ws,
                                expected_gen=captured_gen,
                                conn_epoch=conn_epoch,
                                conn_sid=conn_sid,
                                session_exp_ts=session_exp_ts,
                            ):
                                return
                            mref = self._media_ref(
                                dest_path, session_id=conn_sid, session_exp_ts=session_exp_ts
                            )
                            self.audit_logger.record(
                                "desktop_attach_snapshot",
                                actor_ip=ip,
                                session_id=conn_sid,
                                device_label=ua_label,
                                details={"monitor_id": str(cap.get("monitor_id") or "all")},
                            )
                            await self._safe_send(
                                ws,
                                {
                                    "type": "desktop_snapshot_attached",
                                    "ok": True,
                                    **mref,
                                    "name": snap_name,
                                    "path": str(dest_path),
                                    "is_image": True,
                                    "monitor_id": str(cap.get("monitor_id") or "all"),
                                },
                            )
                        except asyncio.CancelledError:
                            raise
                        except Exception as exc:
                            await self._safe_send(
                                ws,
                                {"type": "desktop_snapshot_attached", "ok": False, "error": f"截屏保存失败：{exc}"},
                            )
                        finally:
                            if cur_task is not None:
                                self._pending_frame_tasks.pop(cur_task, None)

                    _spawn_ws_task(_run_attach_snapshot())

                elif mtype in {"live_screen", "desktop_screen_start"}:
                    enable = True if mtype == "desktop_screen_start" else bool(msg.get("enable"))
                    if enable:
                        if not self._build_capabilities()["remote_desktop"]["enabled"]:
                            await _deny_capability("remote_desktop", "当前主机未启用远程桌面画面流")
                            continue
                        interval = self._safe_float_param(
                            msg.get("interval_ms"), 750.0, min_val=500.0, max_val=5000.0
                        ) / 1000.0
                        req_mid = str(msg.get("monitor_id") or "").strip() or None
                        req_tr_raw = str(msg.get("transport") or "").strip().lower()
                        req_tr = req_tr_raw if req_tr_raw in {"binary", "json"} else None
                        if req_mid is not None:
                            active_monitor_id = req_mid
                        await self._subscribe_live_screen(
                            ws, interval, monitor_id=(req_mid or active_monitor_id), transport=req_tr
                        )
                    else:
                        await self._unsubscribe_live_screen(ws)

                elif mtype == "desktop_frame_ack":
                    sent_ms = self._safe_float_param(msg.get("sent_ms"), 0.0, min_val=0.0, max_val=9e15)
                    render_ms = self._safe_float_param(msg.get("render_ms"), 0.0, min_val=0.0, max_val=60000.0)
                    if sent_ms > 0:
                        tracker, ctrl = self._get_desktop_telemetry()
                        tracker.record_ack(sent_ms, render_ms)
                        s = tracker.summary()
                        ctrl.update(e2e_p95_ms=s["e2e_p95_ms"], capture_ms=s["capture_p95_ms"])

                elif mtype in {"upload_init", "upload_chunk", "upload_complete"}:
                    msg_bytes = len(str(msg.get("data") or "")) + 256
                    if (pending_upload_bytes + msg_bytes) > MAX_PENDING_UPLOAD_BYTES or upload_q.full():
                        uid_rej = str(msg.get("upload_id") or "")
                        if uid_rej and uid_rej in uploads:
                            uploads.pop(uid_rej).abort()
                        await self._safe_send(
                            ws,
                            {"type": "toast", "level": "err", "text": "待处理上传队列已达内存上限，请稍后再试"},
                        )
                        continue
                    try:
                        upload_q.put_nowait((msg, msg_bytes))
                        pending_upload_bytes += msg_bytes
                    except asyncio.QueueFull:
                        await self._safe_send(
                            ws,
                            {"type": "toast", "level": "err", "text": "上传队列繁忙，请稍后再试"},
                        )
                        continue

                elif mtype == "cancel":
                    _spawn_ws_task(_run_cancel(msg))

                elif mtype == "list_conversations":
                    _spawn_ws_task(self._handle_list_conversations(ws), coalesce_key="list_conversations")

                elif mtype == "select_conversation":
                    max_m = self._safe_int_param(msg.get("max_messages"), 200, min_val=50, max_val=3000)
                    raw_before = msg.get("before_index")
                    before_idx = (
                        self._safe_int_param(raw_before, 0, min_val=0, max_val=10_000_000)
                        if raw_before is not None
                        else None
                    )
                    only_ref = bool(msg.get("only_refresh", False))
                    nav_replace = "nav_conversation" if (not only_ref and before_idx is None) else ""
                    _spawn_ws_task(
                        self._handle_select_conversation(
                            ws,
                            str(msg.get("conversation_id") or ""),
                            str(msg.get("store") or "auto"),
                            only_refresh=only_ref,
                            max_messages=max_m,
                            before_index=before_idx,
                        ),
                        replace_key=nav_replace,
                    )

                elif mtype == "load_older_history":
                    max_m = self._safe_int_param(msg.get("max_messages"), 200, min_val=50, max_val=500)
                    before_idx = self._safe_int_param(msg.get("before_index"), 0, min_val=0, max_val=10_000_000)
                    _spawn_ws_task(
                        self._handle_load_older_history(
                            ws,
                            str(msg.get("conversation_id") or ""),
                            str(msg.get("store") or "auto"),
                            before_index=before_idx,
                            max_messages=max_m,
                        )
                    )

                elif mtype == "refresh_conversation":
                    cur_slot = self._active_slot
                    if cur_slot in self._slot_inflight:
                        continue
                    meta_cur = self._slot_meta.get(cur_slot, {})
                    target_cid = str(msg.get("conversation_id") or meta_cur.get("conversation_id") or "")
                    target_store = str(msg.get("store") or meta_cur.get("store") or "auto")
                    if target_cid:
                        _spawn_ws_task(
                            self._handle_select_conversation(
                                ws, target_cid, target_store, only_refresh=True, max_messages=80
                            )
                        )

                elif mtype == "new_conversation":
                    _spawn_ws_task(
                        self._handle_new_conversation(
                            ws,
                            str(msg.get("workspace") or ""),
                            str(msg.get("target") or "ide"),
                            str(msg.get("req_id") or ""),
                            open_pc_window=bool(msg.get("open_pc_window", True)),
                            silent_keep_view=bool(msg.get("silent_keep_view", False)),
                        ),
                        replace_key="nav_conversation",
                    )

                elif mtype == "workspace_inspect":
                    _spawn_ws_task(self._handle_workspace_inspect(ws, str(msg.get("rel_dir") or "")))

                elif mtype == "workspace_diff":
                    _spawn_ws_task(self._handle_workspace_diff(ws, str(msg.get("path") or "")))

                elif mtype == "workspace_file":
                    req_start = self._safe_int_param(msg.get("start_line"), 1, min_val=1, max_val=2_000_000)
                    req_count = self._safe_int_param(msg.get("line_count"), 0, min_val=0, max_val=800)
                    req_hl = self._safe_int_param(msg.get("highlight_line"), 0, min_val=0, max_val=2_000_000)
                    _spawn_ws_task(
                        self._handle_workspace_file(
                            ws,
                            str(msg.get("path") or ""),
                            start_line=req_start,
                            line_count=req_count,
                            highlight_line=req_hl,
                        )
                    )

                elif mtype == "workspace_search":
                    _spawn_ws_task(
                        self._handle_workspace_search(
                            ws,
                            str(msg.get("query") or ""),
                            str(msg.get("mode") or "all"),
                        ),
                        replace_key="workspace_search",
                    )

                elif mtype == "workspace_git_commit":
                    _spawn_ws_task(
                        self._handle_workspace_git_commit(ws, str(msg.get("sha") or "")),
                        replace_key="workspace_git_commit",
                    )

                elif mtype == "tasks_list":
                    _spawn_ws_task(_run_tasks_list(), coalesce_key="tasks_list")

                elif mtype == "task_run":
                    cap_gen, cap_ok = self.execution_guard.capture_task_runner_generation()
                    if not cap_ok:
                        await _deny_capability("remote_task_runner", "远程白名单任务执行默认关闭，请在电脑端开启")
                        continue
                    _spawn_ws_task(_run_task_start(msg, cap_gen))

                elif mtype == "task_cancel":
                    _spawn_ws_task(_run_task_cancel(msg))

                elif mtype in {"git_stage", "git_unstage", "git_discard", "git_commit"}:
                    git_gen, git_ok = self.execution_guard.capture_git_write_generation()
                    if not git_ok:
                        await _deny_capability("remote_git_write", "远程 Git 写操作默认关闭，请在电脑端开启")
                        continue
                    _spawn_ws_task(_run_git_write(mtype, msg, git_gen))

                elif mtype == "term_open":
                    term_gen, term_ok = self.execution_guard.capture_terminal_generation()
                    if not term_ok:
                        await _deny_capability("remote_terminal", "受控终端默认严禁开启，请在电脑端手动开启")
                        continue
                    _spawn_ws_task(_run_term_open(msg, term_gen))

                elif mtype == "term_input":
                    term_gen, term_ok = self.execution_guard.capture_terminal_generation()
                    if not term_ok:
                        await _deny_capability("remote_terminal", "受控终端默认严禁开启，请在电脑端手动开启")
                        continue
                    _spawn_ws_task(_run_term_input(msg, term_gen))

                elif mtype == "term_resize":
                    term_gen, term_ok = self.execution_guard.capture_terminal_generation()
                    if not term_ok:
                        continue
                    _spawn_ws_task(_run_term_resize(msg, term_gen))

                elif mtype == "term_close":
                    _spawn_ws_task(_run_term_close(msg))

                elif mtype == "mission_control_inspect":
                    _spawn_ws_task(_run_mission_control_inspect(), coalesce_key="mission_control_inspect")

                elif mtype == "mission_control_dismiss_unread":
                    _spawn_ws_task(_run_mission_control_dismiss_unread(msg))

                elif mtype == "ide_actions_inspect":
                    _spawn_ws_task(_run_ide_actions_inspect(str(msg.get("conversation_id") or "")))

                elif mtype == "ide_action_invoke":
                    # Branch B hard enforcement: NEVER perform blind remote button click; zero desktop input!
                    ok, code, note = deny_auto_invoke()
                    await self._safe_send(
                        ws,
                        {"type": "ide_action_result", "ok": ok, "code": code, "note": note},
                    )

                elif mtype == "desktop_input":
                    enqueue_desk_gen, enqueue_desk_ok = self.execution_guard.capture_desktop_generation()
                    if not enqueue_desk_ok:
                        await _deny_capability("remote_desktop", "当前主机未启用远程桌面触控")
                        continue
                    _spawn_ws_task(_run_desktop_input(msg, enqueue_desk_gen))

                elif mtype == "pc_system_inspect":
                    _spawn_ws_task(_run_pc_system_inspect(), coalesce_key="pc_system_inspect")

                elif mtype == "pc_clipboard_get":
                    if not self.execution_guard.is_capability_authorized(
                        ws,
                        "remote_clipboard",
                        conn_epoch=conn_epoch,
                        conn_sid=conn_sid,
                        session_exp_ts=session_exp_ts,
                    ):
                        await _deny_capability("remote_clipboard", "远程剪贴板默认关闭，请在电脑端启动器开启")
                        continue
                    _spawn_ws_task(_run_pc_clipboard_get())

                elif mtype == "pc_clipboard_set":
                    if not self.execution_guard.is_capability_authorized(
                        ws,
                        "remote_clipboard",
                        conn_epoch=conn_epoch,
                        conn_sid=conn_sid,
                        session_exp_ts=session_exp_ts,
                    ):
                        await _deny_capability("remote_clipboard", "远程剪贴板默认关闭，请在电脑端启动器开启")
                        continue
                    _spawn_ws_task(_run_pc_clipboard_set(str(msg.get("text") or "")))

                elif mtype == "agents_refresh":
                    _spawn_ws_task(_run_agents_refresh(), coalesce_key="agents_refresh")

                elif mtype == "desktop_app_launch":
                    _spawn_ws_task(_run_desktop_app_launch(str(msg.get("app_id") or "").strip().lower()))

                elif mtype == "ai_cleaner_overview":
                    _spawn_ws_task(_run_ai_cleaner_overview(msg), coalesce_key="ai_cleaner_overview")

                elif mtype == "ai_cleaner_scan":
                    _spawn_ws_task(_run_ai_cleaner_scan(msg))

                elif mtype == "ai_cleaner_scan_cancel":
                    _spawn_ws_task(_run_ai_cleaner_scan_cancel(msg))

                elif mtype == "ai_cleaner_launch":
                    _spawn_ws_task(_run_ai_cleaner_launch())

                elif mtype == "ai_cleaner_daily_plan":
                    _spawn_ws_task(_run_ai_cleaner_daily_plan(msg))

                elif mtype == "ai_cleaner_daily_apply":
                    _spawn_ws_task(_run_ai_cleaner_daily_apply(msg))

                elif mtype == "ai_cleaner_daily_cancel":
                    _spawn_ws_task(_run_ai_cleaner_daily_cancel(msg))

                elif mtype == "st_subscribe":
                    if _is_ws_valid():
                        self._st_subscribers.add(ws)
                        await self._ensure_super_teams_sse()

                elif mtype == "st_unsubscribe":
                    self._st_subscribers.discard(ws)
                    if not self._st_subscribers:
                        await self._stop_super_teams_sse()

                elif mtype == "st_state":
                    _spawn_ws_task(_run_st_state(), coalesce_key="st_state")

                elif mtype == "st_chat_detail":
                    _spawn_ws_task(_run_st_chat_detail(msg))

                elif mtype == "st_send":
                    _spawn_ws_task(_run_st_send(msg))

                elif mtype == "st_stop":
                    _spawn_ws_task(_run_st_stop(msg))

                elif mtype == "st_pinboard_save":
                    _spawn_ws_task(_run_st_pinboard("save", msg))

                elif mtype == "st_pinboard_refresh":
                    _spawn_ws_task(_run_st_pinboard("refresh", msg))

                elif mtype == "st_task_upsert":
                    _spawn_ws_task(_run_st_task("upsert", msg))

                elif mtype == "st_task_delete":
                    _spawn_ws_task(_run_st_task("delete", msg))

                elif mtype == "st_task_clear_done":
                    _spawn_ws_task(_run_st_task("clear_done", msg))

                elif mtype == "st_task_extract":
                    _spawn_ws_task(_run_st_task("extract", msg))

                elif mtype == "st_wake":
                    _spawn_ws_task(_run_st_wake(msg))

                elif mtype == "st_workspaces":
                    _spawn_ws_task(_run_st_workspaces(), coalesce_key="st_workspaces")

                elif mtype == "st_chat_create":
                    _spawn_ws_task(_run_st_chat_manage("create", msg))

                elif mtype == "st_chat_update":
                    _spawn_ws_task(_run_st_chat_manage("update", msg))

                elif mtype == "st_chat_delete":
                    _spawn_ws_task(_run_st_chat_manage("delete", msg))

                elif mtype == "st_chat_clear":
                    _spawn_ws_task(_run_st_chat_manage("clear", msg))

                elif mtype == "st_message_delete":
                    _spawn_ws_task(_run_st_chat_manage("delete_message", msg))

                elif mtype == "st_agent_upsert":
                    _spawn_ws_task(_run_st_agent_manage("upsert", msg))

                elif mtype == "st_agent_delete":
                    _spawn_ws_task(_run_st_agent_manage("delete", msg))

                elif mtype == "st_agent_test":
                    _spawn_ws_task(_run_st_agent_manage("test", msg))

                elif mtype == "st_snapshot_diff":
                    _spawn_ws_task(_run_st_snapshot("diff", msg))

                elif mtype == "st_snapshot_revert":
                    _spawn_ws_task(_run_st_snapshot("revert", msg))

                elif mtype == "chat":
                    req_slot = str(msg.get("slot") or self._active_slot)
                    t = asyncio.create_task(
                        self._handle_chat(
                            ws,
                            msg,
                            req_slot,
                            conn_epoch=conn_epoch,
                            conn_sid=conn_sid,
                            session_exp_ts=session_exp_ts,
                        )
                    )
                    self._tasks.add(t)

                    def _on_chat_done(done_task: asyncio.Task[Any]) -> None:
                        self._tasks.discard(done_task)
                        if not done_task.cancelled():
                            exc = done_task.exception()
                            if exc is not None:
                                logger.exception("Unhandled _handle_chat exception: %s", exc)

                    t.add_done_callback(_on_chat_done)
        except websockets.exceptions.ConnectionClosed:
            pass
        finally:
            try:
                if hasattr(self, "_st_subscribers"):
                    self._st_subscribers.discard(ws)
                    if not self._st_subscribers:
                        try:
                            await self._stop_super_teams_sse()
                        except Exception as exc:
                            logger.debug("Cleanup _stop_super_teams_sse error: %s", exc)
                try:
                    await self._unsubscribe_live_screen(ws)
                except Exception as exc:
                    logger.debug("Cleanup _unsubscribe_live_screen error: %s", exc)
                if hasattr(self, "task_runner"):
                    try:
                        await self.task_runner.cancel_by_ws(ws, reason="client_disconnected")
                    except Exception as exc:
                        logger.debug("Cleanup task_runner.cancel_by_ws error: %s", exc)
                if hasattr(self, "terminal_manager"):
                    try:
                        await self.terminal_manager.cancel_by_ws(ws, reason="client_disconnected")
                    except Exception as exc:
                        logger.debug("Cleanup terminal_manager.cancel_by_ws error: %s", exc)
                if hasattr(self, "ai_cleaner_service"):
                    try:
                        if hasattr(self.ai_cleaner_service, "cancel_plans_for_ws"):
                            await self.ai_cleaner_service.cancel_plans_for_ws(ws, reason="client_disconnected")
                        else:
                            await self.ai_cleaner_service.cancel_plans_for_session(
                                conn_sid or f"ws-{id(ws)}", reason="client_disconnected"
                            )
                    except Exception as exc:
                        logger.debug("Cleanup ai_cleaner_service error: %s", exc)
            finally:
                to_cancel: list[asyncio.Task[None]] = list(ws_tasks)
                if upload_task is not None:
                    to_cancel.append(upload_task)
                for wt in to_cancel:
                    wt.cancel()
                try:
                    if to_cancel:
                        try:
                            await asyncio.gather(*to_cancel, return_exceptions=True)
                        except Exception as exc:
                            logger.debug("Cleanup ws_tasks gather error: %s", exc)
                    try:
                        async with self._clients_lock:
                            self._clients.discard(ws)
                            self._client_epochs.pop(ws, None)
                            self._client_expiries.pop(ws, None)
                            self._client_session_ids.pop(ws, None)
                            self._gzip_capable_clients.discard(ws)
                            self._replay_capable_clients.discard(ws)
                            self._client_replay_keys.pop(ws, None)
                    except Exception as exc:
                        logger.debug("Cleanup _clients_lock error: %s", exc)
                    try:
                        fl_ok = await asyncio.to_thread(self.audit_logger.flush)
                        if not fl_ok:
                            logger.warning(
                                "Failed to flush audit log on WS disconnect: %s",
                                self.audit_logger.last_write_error,
                            )
                    except Exception as exc:
                        logger.warning("Audit flush error on WS disconnect: %s", exc)
                finally:
                    while not upload_q.empty():
                        try:
                            _um, _qb = upload_q.get_nowait()
                            upload_q.task_done()
                        except asyncio.QueueEmpty:
                            break
                    pending_upload_bytes = 0
                    for st in list(uploads.values()):
                        try:
                            st.abort()
                        except Exception:
                            pass
                    uploads.clear()
                    self._clients.discard(ws)
                    self._client_epochs.pop(ws, None)
                    self._client_expiries.pop(ws, None)
                    self._client_session_ids.pop(ws, None)
                    self._gzip_capable_clients.discard(ws)
                    self._replay_capable_clients.discard(ws)
                    self._client_replay_keys.pop(ws, None)
                    logger.info("Stayy 客户端已断开 (%s)", ip)
