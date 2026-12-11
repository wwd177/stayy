"""Conversation slots, workspace inspection, IDE transcript watcher, and cache cleanup mixin."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
import uuid
from pathlib import Path
from typing import Any

from websockets.asyncio.server import ServerConnection

from ..agy_session import AgySession
from ..conversations import (
    ConversationDetail,
    ConversationItem,
    build_ide_handoff_context,
    get_transcript_signature,
    list_local_conversations,
    list_recent_workspaces,
    load_conversation_detail,
)
from ..desktop_tools import (
    _resolve_inside_workspace,
    get_workspace_commit_detail,
    get_workspace_file_diff,
    inspect_workspace_git,
    is_safe_outbound_file,
    list_workspace_directory,
    read_workspace_file_preview,
    search_workspace_files,
)
from ..maintenance import discover_default_cache_targets, run_safe_cache_cleanup
from .compat import wp_attr
from .http_protocol import (
    PROJECT_ROOT,
    _extend_deduplicated_turns,
    extract_pwa_media_and_text,
)

logger = logging.getLogger(__name__)


def _safe_file_size_sync(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _prepare_detail_history_raw_sync(detail: ConversationDetail) -> list[dict[str, Any]]:
    """Pre-compute regex extraction, outbound safety checks, resolved paths, and file sizes in a worker thread."""
    prepared: list[dict[str, Any]] = []
    cid_prefix = detail.conversation_id[:8]
    for idx, m in enumerate(detail.messages):
        if m.role == "user":
            user_atts: list[tuple[Path, str]] = []
            for p in m.image_paths:
                if is_safe_outbound_file(p, image_only=True):
                    try:
                        rp = p.resolve()
                    except OSError:
                        continue
                    user_atts.append((rp, p.name))
            prepared.append(
                {
                    "role": "user",
                    "id": f"hist-u-{cid_prefix}-{m.step_index}-{idx}",
                    "text": m.text,
                    "user_atts": user_atts,
                    "ts": m.ts_ms,
                }
            )
        else:
            clean_txt, extra_imgs, extra_files = extract_pwa_media_and_text(m.text)
            imgs: list[tuple[Path, str]] = []
            seen_paths: set[Path] = set()
            for p in [*m.image_paths, *extra_imgs]:
                if is_safe_outbound_file(p, image_only=True):
                    try:
                        rp = p.resolve()
                    except OSError:
                        continue
                    if rp not in seen_paths:
                        seen_paths.add(rp)
                        imgs.append((rp, rp.name))
            fls: list[tuple[Path, str, int]] = []
            for p in extra_files:
                try:
                    rp = p.resolve()
                except OSError:
                    continue
                fls.append((rp, p.name, _safe_file_size_sync(rp)))
            prepared.append(
                {
                    "role": "assistant",
                    "id": f"hist-a-{cid_prefix}-{m.step_index}-{idx}",
                    "text": clean_txt,
                    "imgs": imgs,
                    "fls": fls,
                    "steps": list(m.steps),
                    "ts": m.ts_ms,
                }
            )
    return prepared


def _compute_watch_history_digest(
    slot: str,
    detail: ConversationDetail,
    history: list[dict[str, Any]],
) -> str:
    """Compute a deterministic SHA-256 fingerprint of user-visible watch state to drop redundant broadcasts."""
    h = hashlib.sha256()
    header = (
        slot,
        str(detail.store or ""),
        str(detail.conversation_id or ""),
        bool(detail.running),
        str(detail.title or ""),
        int(detail.total_messages or 0),
        bool(detail.has_more),
        int(getattr(detail, "window_start", 0) or 0),
        len(history),
    )
    h.update(json.dumps(header, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    for item in history:
        media_sig: list[tuple[str, str, str]] = []
        for mk in ("attachments", "images", "files"):
            arr = item.get(mk)
            if isinstance(arr, list):
                for sub in arr:
                    if isinstance(sub, dict):
                        media_sig.append((mk, str(sub.get("media_id") or ""), str(sub.get("name") or "")))
        row_sig = (
            str(item.get("id") or ""),
            str(item.get("role") or ""),
            str(item.get("text") or ""),
            [str(s) for s in (item.get("steps") or [])] if isinstance(item.get("steps"), list) else [],
            media_sig,
        )
        h.update(b"\x1e")
        h.update(json.dumps(row_sig, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    return h.hexdigest()


class ConversationsMixin:
    """Slot state, workspace browser, IDE transcript sync, and maintenance loops."""

    def _load_continuation_map(self) -> dict[str, str]:
        if self._cont_map_path.is_file():
            try:
                raw = json.loads(self._cont_map_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    return {str(k): str(v) for k, v in raw.items() if k and v}
            except Exception:
                pass
        return {}

    def _save_continuation_map(self) -> None:
        tmp_path: Path | None = None
        try:
            self._cont_map_path.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps(self._continuation_map, ensure_ascii=False, indent=2)
            tmp_path = self._cont_map_path.with_name(f".{self._cont_map_path.name}.{uuid.uuid4().hex[:8]}.tmp")
            tmp_path.write_text(payload, encoding="utf-8")
            tmp_path.replace(self._cont_map_path)
        except OSError:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def _session_for_slot(self, slot_key: str) -> AgySession:
        s = self.sessions.get(f"pwa:{slot_key}")
        s._ide_continuation_map = (
            {} if (self._pc_window_sender is not None and slot_key.startswith("ide:")) else self._continuation_map
        )
        return s

    @property
    def _history(self) -> list[dict[str, Any]]:
        return self._slot_history.setdefault(self._active_slot, [])

    def _append_slot_history(
        self, slot_key: str, item: dict[str, Any], *, persist_local: bool = True
    ) -> None:
        arr = self._slot_history.setdefault(slot_key, [])
        arr.append(item)
        trimmed = 0
        if len(arr) > 300:
            trimmed = len(arr) - 300
            self._slot_history[slot_key] = arr[-300:]
        meta = self._slot_meta.get(slot_key)
        if isinstance(meta, dict):
            prev_total = int(meta.get("total_messages") or 0)
            meta["total_messages"] = max(prev_total + 1, len(self._slot_history[slot_key]))
            if trimmed > 0:
                meta["window_start"] = int(meta.get("window_start") or 0) + trimmed
                meta["has_more"] = True
        if persist_local:
            loc = self._slot_local_turns.setdefault(slot_key, [])
            loc.append(item)
            if len(loc) > 100:
                self._slot_local_turns[slot_key] = loc[-100:]

    def _insert_slot_history_before(
        self, slot_key: str, item: dict[str, Any], before_id: str, *, persist_local: bool = True
    ) -> None:
        arr = self._slot_history.setdefault(slot_key, [])
        if before_id:
            for idx, existing in enumerate(arr):
                if existing.get("id") == before_id:
                    arr.insert(idx, item)
                    break
            else:
                arr.append(item)
        else:
            arr.append(item)
        if len(arr) > 300:
            self._slot_history[slot_key] = arr[-300:]
        if persist_local:
            loc = self._slot_local_turns.setdefault(slot_key, [])
            loc.append(item)
            if len(loc) > 100:
                self._slot_local_turns[slot_key] = loc[-100:]

    def _remove_slot_local_turn(self, slot_key: str, item_id: str) -> None:
        loc = self._slot_local_turns.get(slot_key)
        if loc:
            self._slot_local_turns[slot_key] = [x for x in loc if x.get("id") != item_id]

    def _public_inflight(self, slot_key: str) -> dict[str, Any] | None:
        inf = self._slot_inflight.get(slot_key)
        if not inf:
            return None
        return {
            "msg_id": str(inf.get("msg_id") or ""),
            "slot": str(inf.get("slot") or slot_key),
            "model": str(inf.get("model") or ""),
            "text": str(inf.get("text") or ""),
            "status": str(inf.get("status") or ""),
            "steps": list(inf.get("steps") or []),
            "started_ms": int(inf.get("started_ms") or 0),
        }

    def _build_slots_overview(self) -> dict[str, Any]:
        running_items: list[dict[str, Any]] = []
        for s_key, inf in list(self._slot_inflight.items()):
            meta = self._slot_meta.get(s_key, {})
            running_items.append(
                {
                    "slot": s_key,
                    "conversation_id": str(meta.get("conversation_id") or ""),
                    "store": str(meta.get("store") or ""),
                    "title": str(meta.get("title") or "会话执行中"),
                    "status": str(inf.get("status") or "正在生成..."),
                }
            )
        unread_items = list(self._unread_slots.values())[-15:]
        return {"running": running_items, "unread": unread_items}

    async def _broadcast_slots_overview(self) -> None:
        await self._broadcast({"type": "slots_overview", **self._build_slots_overview()})

    def _effective_slot_identity(self, slot: str, session: AgySession) -> tuple[str, str]:
        """Return `(active_conversation_id, active_store)` without leaking background CLI IDs onto empty Home slots."""
        meta = self._slot_meta.get(slot, {})
        meta_cid = str(meta.get("conversation_id") or "")
        meta_store = str(meta.get("store") or "")
        has_slot_activity = bool(self._slot_history.get(slot)) or (slot in self._slot_inflight)

        if meta_cid:
            return meta_cid, (meta_store or session.linked_store or "ide")
        if meta_store in {"ide", "codex"}:
            return (str(session.linked_ide_id or "") if has_slot_activity else ""), meta_store
        if meta_store == "cli":
            return (str(session.conversation_id or "") if has_slot_activity else ""), "cli"
        if meta_store:
            return (str(session.linked_ide_id or "") if has_slot_activity else ""), meta_store
        if not has_slot_activity:
            default_store = "ide" if self._pc_window_new_sender is not None else ""
            return "", default_store
        active_cid = str(session.linked_ide_id or session.conversation_id or "")
        active_store = str(
            session.linked_store if session.linked_ide_id else ("cli" if session.conversation_id else "")
        )
        return active_cid, active_store

    def _safe_file_size(self, path: Path) -> int:
        try:
            return path.stat().st_size
        except OSError:
            return 0

    async def _handle_workspace_inspect(self, ws: ServerConnection, rel_dir: str) -> None:
        session = self._session_for_slot(self._active_slot)
        git_info, dir_info = await asyncio.gather(
            asyncio.to_thread(inspect_workspace_git, session.workspace),
            asyncio.to_thread(list_workspace_directory, session.workspace, rel_dir),
        )
        if not self.execution_guard.is_ws_authorized(ws):
            return
        await self._safe_send(
            ws,
            {
                "type": "workspace_state",
                "workspace": str(session.workspace),
                "git": git_info,
                "dir": dir_info,
            },
        )

    async def _handle_workspace_diff(self, ws: ServerConnection, rel_path: str) -> None:
        session = self._session_for_slot(self._active_slot)
        self.audit_logger.record(
            "workspace_diff",
            session_id=self._client_session_ids.get(ws, ""),
            details={"rel_path": rel_path},
        )
        diff_res = await asyncio.to_thread(get_workspace_file_diff, session.workspace, rel_path)
        if not self.execution_guard.is_ws_authorized(ws):
            return
        await self._safe_send(ws, {"type": "workspace_diff", **diff_res})

    async def _handle_workspace_file(
        self,
        ws: ServerConnection,
        rel_path: str,
        *,
        start_line: int = 1,
        line_count: int = 0,
        highlight_line: int = 0,
    ) -> None:
        session = self._session_for_slot(self._active_slot)
        sid = self._client_session_ids.get(ws, "")
        exp_ts = self._client_expiries.get(ws, 0)
        self.audit_logger.record(
            "workspace_file",
            session_id=sid,
            details={"rel_path": rel_path},
        )
        prev = await asyncio.to_thread(
            read_workspace_file_preview,
            session.workspace,
            rel_path,
            start_line=start_line,
            line_count=line_count,
        )
        if not self.execution_guard.is_ws_authorized(ws):
            return
        if prev.get("ok"):
            resolved = _resolve_inside_workspace(session.workspace, rel_path)
            if resolved is not None and is_safe_outbound_file(resolved, image_only=False):
                prev.update(
                    self._media_ref(resolved, session_id=sid, session_exp_ts=exp_ts)
                )
        if highlight_line > 0:
            prev["highlight_line"] = int(highlight_line)
        await self._safe_send(ws, {"type": "workspace_file", **prev})

    async def _handle_workspace_search(self, ws: ServerConnection, query: str, mode: str = "all") -> None:
        session = self._session_for_slot(self._active_slot)
        sid = self._client_session_ids.get(ws, "")
        self.audit_logger.record(
            "workspace_search",
            session_id=sid,
            details={"mode": str(mode or "all")[:16], "q_len": len(str(query or ""))},
        )
        res = await asyncio.to_thread(search_workspace_files, session.workspace, query, mode=mode)
        if not self.execution_guard.is_ws_authorized(ws):
            return
        await self._safe_send(ws, {"type": "workspace_search_result", **res})

    async def _handle_workspace_git_commit(self, ws: ServerConnection, commit_sha: str) -> None:
        session = self._session_for_slot(self._active_slot)
        sid = self._client_session_ids.get(ws, "")
        self.audit_logger.record(
            "workspace_git_commit",
            session_id=sid,
            details={"commit_sha": str(commit_sha or "")[:12]},
        )
        res = await asyncio.to_thread(get_workspace_commit_detail, session.workspace, commit_sha)
        if not self.execution_guard.is_ws_authorized(ws):
            return
        await self._safe_send(ws, {"type": "workspace_git_commit_detail", **res})

    def _assemble_pwa_history_from_prepared(
        self,
        detail: ConversationDetail,
        prepared: list[dict[str, Any]],
        model_label: str,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        origin_tag = self._display_model_for_store(detail.store, model_label)
        for entry in prepared:
            if entry["role"] == "user":
                atts = [
                    self._media_ref(rp, name=name, is_image=True, already_resolved=True)
                    for rp, name in entry["user_atts"]
                ]
                out.append(
                    {
                        "role": "user",
                        "id": entry["id"],
                        "text": entry["text"],
                        "attachments": atts,
                        "ts": entry["ts"],
                    }
                )
            else:
                imgs = [
                    self._media_ref(rp, name=name, already_resolved=True)
                    for rp, name in entry["imgs"]
                ]
                fls = [
                    self._media_ref(rp, name=name, size=fsize, already_resolved=True)
                    for rp, name, fsize in entry["fls"]
                ]
                out.append(
                    {
                        "role": "assistant",
                        "id": entry["id"],
                        "text": entry["text"],
                        "images": imgs,
                        "files": fls,
                        "steps": list(entry["steps"]),
                        "model": origin_tag,
                        "ts": entry["ts"],
                    }
                )
        return out

    def _convert_detail_to_pwa_history(self, detail: ConversationDetail, model_label: str) -> list[dict[str, Any]]:
        prepared = _prepare_detail_history_raw_sync(detail)
        return self._assemble_pwa_history_from_prepared(detail, prepared, model_label)

    def _invalidate_conversations_list_cache(self) -> None:
        """Invalidate short-lived in-memory conversation scan snapshot after mutations."""
        self._conv_list_cache = None
        self._conv_list_cache_gen = int(getattr(self, "_conv_list_cache_gen", 0) or 0) + 1

    async def _build_conversations_list_payload(self, *, force_refresh: bool = False) -> dict[str, Any]:
        session = self._session_for_slot(self._active_slot)
        cache_key = (
            str(session.workspace),
            str(self.ide_store_dir),
            str(self.cli_store_dir),
            str(self.codex_store_dir),
            str(self.dsh_store_dir),
            str(self.workbuddy_store_dir),
            str(self.copilot_store_dir),
            str(self._api_sessions_dir),
        )
        now_mono = time.monotonic()
        cached = getattr(self, "_conv_list_cache", None)
        ttl_sec = float(getattr(self, "conv_list_cache_ttl_sec", 2.5))
        if (
            not force_refresh
            and cached is not None
            and cached[0] == cache_key
            and (now_mono - cached[1]) <= ttl_sec
        ):
            items, workspaces = cached[2], cached[3]
        else:
            inflight_task = getattr(self, "_conv_list_inflight_task", None)
            inflight_key = getattr(self, "_conv_list_inflight_key", None)
            if not force_refresh and inflight_task is not None and not inflight_task.done() and inflight_key == cache_key:
                items, workspaces = await asyncio.shield(inflight_task)
            else:
                gen_before = int(getattr(self, "_conv_list_cache_gen", 0) or 0)
                ws_snapshot = session.workspace

                def _collect_items_and_workspaces() -> tuple[list[ConversationItem], list[str]]:
                    scanned = list_local_conversations(
                        500,
                        self.ide_store_dir,
                        self.cli_store_dir,
                        self.codex_store_dir,
                        self.dsh_store_dir,
                        self.workbuddy_store_dir,
                        self.copilot_store_dir,
                        self._api_sessions_dir,
                    )
                    ws_list = list_recent_workspaces(
                        ws_snapshot,
                        self.ide_store_dir,
                        self.cli_store_dir,
                        self.codex_store_dir,
                        preloaded_items=scanned,
                    )
                    return scanned, ws_list

                scan_task: asyncio.Task[tuple[list[ConversationItem], list[str]]] = asyncio.create_task(
                    asyncio.to_thread(_collect_items_and_workspaces)
                )
                self._conv_list_inflight_task = scan_task
                self._conv_list_inflight_key = cache_key
                try:
                    items, workspaces = await asyncio.shield(scan_task)
                    if int(getattr(self, "_conv_list_cache_gen", 0) or 0) == gen_before:
                        self._conv_list_cache = (cache_key, time.monotonic(), items, workspaces)
                finally:
                    if getattr(self, "_conv_list_inflight_task", None) is scan_task and scan_task.done():
                        self._conv_list_inflight_task = None
                        self._conv_list_inflight_key = None

        # Hide internal CLI continuation child conversations that are already merged into their parent PC chat
        hidden_cont_ids = set(self._continuation_map.values())
        visible_items = []
        for it in items:
            if it.store == "cli" and it.conversation_id in hidden_cont_ids:
                continue
            slot_candidate = f"{it.store}:{it.conversation_id}"
            d = it.to_dict()
            if slot_candidate in self._slot_inflight:
                d["running"] = True
            visible_items.append(d)

        active_cid_for_list, _ = self._effective_slot_identity(self._active_slot, session)
        return {
            "type": "conversations_list",
            "active_id": active_cid_for_list,
            "current_workspace": str(session.workspace),
            "items": visible_items,
            "workspaces": workspaces,
        }

    async def _handle_list_conversations(self, ws: ServerConnection) -> None:
        if not self.execution_guard.is_ws_authorized(ws):
            return
        payload = await self._build_conversations_list_payload()
        if not self.execution_guard.is_ws_authorized(ws):
            return
        await self._safe_send(ws, payload)

    async def _broadcast_conversations_list(self) -> None:
        self._invalidate_conversations_list_cache()
        payload = await self._build_conversations_list_payload(force_refresh=True)
        await self._broadcast(payload)

    async def _handle_select_conversation(
        self,
        ws: ServerConnection,
        conversation_id: str,
        store: str,
        *,
        only_refresh: bool = False,
        max_messages: int = 200,
        before_index: int | None = None,
    ) -> None:
        if not self.execution_guard.is_ws_authorized(ws):
            return
        is_navigation = not only_refresh and before_index is None
        nav_token = 0
        if is_navigation:
            self._nav_seq += 1
            nav_token = self._nav_seq

        detail_loader = wp_attr("load_conversation_detail", load_conversation_detail)
        detail_kw: dict[str, Any] = {}
        if before_index is not None:
            detail_kw["before_index"] = int(before_index)
        detail = await asyncio.to_thread(
            detail_loader,
            conversation_id,
            store,
            max_messages,
            self.ide_store_dir,
            self.cli_store_dir,
            self.codex_store_dir,
            self.dsh_store_dir,
            self.workbuddy_store_dir,
            self.copilot_store_dir,
            self._api_sessions_dir,
            **detail_kw,
        )
        if not self.execution_guard.is_ws_authorized(ws):
            return
        if is_navigation and nav_token != self._nav_seq:
            return
        if detail is None:
            await self._safe_send(ws, {"type": "toast", "level": "err", "text": "未找到该对话记录"})
            return

        slot_key = f"{detail.store}:{detail.conversation_id}"
        if only_refresh and self._active_slot != slot_key:
            return
        session = self._session_for_slot(slot_key)
        slot_is_running = slot_key in self._slot_inflight

        if is_navigation:
            new_watch_sig: tuple[str, str, int, int] = ("", "", 0, 0)
            # Only initialize/attach the slot's AgySession if it is NOT currently executing a turn!
            if not slot_is_running:
                if detail.store == "cli":
                    if session.conversation_id != detail.conversation_id:
                        await session.attach_cli_conversation(
                            detail.conversation_id, workspace=detail.workspace, title=detail.title
                        )
                    if not self.execution_guard.is_ws_authorized(ws) or nav_token != self._nav_seq:
                        return
                elif detail.store in {"ide", "codex"}:
                    handoff = build_ide_handoff_context(detail)
                    if session.linked_ide_id != detail.conversation_id:
                        await session.attach_ide_conversation(
                            detail.conversation_id,
                            handoff_context=handoff,
                            workspace=detail.workspace,
                            title=detail.title,
                            store=detail.store,
                        )
                    elif not session.conversation_id:
                        session._pending_handoff_context = handoff
                    if not self.execution_guard.is_ws_authorized(ws) or nav_token != self._nav_seq:
                        return
                    sig = await asyncio.to_thread(
                        get_transcript_signature,
                        detail.conversation_id,
                        detail.store,
                        self.ide_store_dir,
                        self.cli_store_dir,
                        self.codex_store_dir,
                    )
                    if not self.execution_guard.is_ws_authorized(ws) or nav_token != self._nav_seq:
                        return
                    new_watch_sig = (detail.store, detail.conversation_id, sig[0], sig[1])
                else:
                    await session.attach_ide_conversation(
                        detail.conversation_id,
                        handoff_context="",
                        workspace=detail.workspace,
                        title=detail.title,
                        store=detail.store,
                    )
                    if not self.execution_guard.is_ws_authorized(ws) or nav_token != self._nav_seq:
                        return
            slot_is_running = slot_key in self._slot_inflight
            self._active_slot = slot_key
            self._unread_slots.pop(slot_key, None)
            if hasattr(self, "_prune_inactive_slots"):
                self._prune_inactive_slots()
            prev_ovr = str((self._slot_meta.get(slot_key) or {}).get("model_override") or "")
            self._slot_meta[slot_key] = {
                "conversation_id": detail.conversation_id,
                "title": detail.title,
                "store": detail.store,
                "has_more": bool(detail.has_more),
                "window_start": int(getattr(detail, "window_start", 0) or 0),
                "total_messages": int(detail.total_messages or 0),
                **({"model_override": prev_ovr} if prev_ovr else {}),
            }
            if not slot_is_running:
                self._ide_watch_sig = new_watch_sig

        # Re-check inflight status after any awaits; never clobber live history if a turn started mid-load!
        slot_is_running = slot_key in self._slot_inflight
        if slot_is_running and self._slot_history.get(slot_key):
            loaded_history = self._slot_history[slot_key]
        else:
            prepared_detail = await asyncio.to_thread(_prepare_detail_history_raw_sync, detail)
            if not self.execution_guard.is_ws_authorized(ws):
                return
            if is_navigation and nav_token != self._nav_seq:
                return
            loaded_history = self._assemble_pwa_history_from_prepared(
                detail, prepared_detail, session.model or "default"
            )
            # Only merge standalone CLI continuation turns when running without a live PC window sender
            # (never append forked headless CLI turns on top of live PC IDE chats!)
            allow_cont_merge = (detail.store == "codex") or (detail.store == "ide" and self._pc_window_sender is None)
            if allow_cont_merge:
                cont_cid = (
                    self._continuation_map.get(f"{detail.store}:{detail.conversation_id}")
                    or self._continuation_map.get(detail.conversation_id)
                    or session.conversation_id
                )
                if cont_cid:
                    cont_detail = await asyncio.to_thread(
                        detail_loader,
                        cont_cid,
                        "cli",
                        100,
                        self.ide_store_dir,
                        self.cli_store_dir,
                        self.codex_store_dir,
                    )
                    if not self.execution_guard.is_ws_authorized(ws):
                        return
                    if is_navigation and nav_token != self._nav_seq:
                        return
                    if cont_detail and cont_detail.messages:
                        prepared_cont = await asyncio.to_thread(_prepare_detail_history_raw_sync, cont_detail)
                        if not self.execution_guard.is_ws_authorized(ws):
                            return
                        if is_navigation and nav_token != self._nav_seq:
                            return
                        cont_hist = self._assemble_pwa_history_from_prepared(
                            cont_detail, prepared_cont, session.model or "default"
                        )
                        _extend_deduplicated_turns(loaded_history, cont_hist)
                        if any(int(x.get("ts") or 0) > 0 for x in loaded_history) and len(loaded_history) > 1:
                            # Preserve monotone order even if individual items lack `ts` by carrying forward previous timestamp
                            running_ts = 0
                            keyed: list[tuple[int, int, dict[str, Any]]] = []
                            for idx_item, item in enumerate(loaded_history):
                                raw_ts = int(item.get("ts") or 0)
                                if raw_ts > 0:
                                    running_ts = raw_ts
                                keyed.append((running_ts, idx_item, item))
                            loaded_history = [it for _, _, it in sorted(keyed, key=lambda t: (t[0], t[1]))]
                    if self._slot_local_turns.get(slot_key):
                        _extend_deduplicated_turns(loaded_history, self._slot_local_turns[slot_key])
                elif self._slot_local_turns.get(slot_key):
                    _extend_deduplicated_turns(loaded_history, self._slot_local_turns[slot_key])
            elif self._slot_local_turns.get(slot_key) and detail.store != "ide":
                _extend_deduplicated_turns(loaded_history, self._slot_local_turns[slot_key])

            slot_is_running = slot_key in self._slot_inflight
            if slot_is_running:
                if self._slot_history.get(slot_key):
                    loaded_history = self._slot_history[slot_key]
            elif before_index is None:
                self._slot_history[slot_key] = loaded_history[-300:]
                meta_upd = self._slot_meta.setdefault(
                    slot_key,
                    {"conversation_id": detail.conversation_id, "title": detail.title, "store": detail.store},
                )
                meta_upd["has_more"] = bool(detail.has_more)
                meta_upd["window_start"] = int(getattr(detail, "window_start", 0) or 0)
                meta_upd["total_messages"] = int(detail.total_messages or len(loaded_history))

        if not self.execution_guard.is_ws_authorized(ws):
            return
        if (is_navigation and nav_token != self._nav_seq) or (
            only_refresh and self._active_slot != slot_key
        ):
            return

        slot_is_running = slot_key in self._slot_inflight
        if slot_is_running and before_index is None and self._slot_history.get(slot_key):
            loaded_history = self._slot_history[slot_key]

        payload_loaded = {
            "type": "conversation_loaded",
            "server_boot_id": self._server_boot_id,
            "nav_seq": self._nav_seq,
            "slot": slot_key,
            "conversation_id": detail.conversation_id,
            "title": detail.title,
            "store": detail.store,
            "running": detail.running or slot_is_running,
            "busy": slot_is_running,
            "inflight": self._public_inflight(slot_key),
            "workspace": str(session.workspace),
            "silent": only_refresh,
            "has_more": detail.has_more,
            "window_start": int(getattr(detail, "window_start", 0) or 0),
            "total_messages": detail.total_messages,
            "slots_overview": self._build_slots_overview(),
            "history": loaded_history,
        }
        if before_index is not None:
            payload_loaded["history"] = self._refresh_history_media_tickets(
                loaded_history,
                session_id=self._client_session_ids.get(ws, ""),
                session_exp_ts=self._client_expiries.get(ws, 0),
            )
            await self._safe_send(ws, payload_loaded)
            return

        if before_index is None and self._active_slot == slot_key:
            self._ide_watch_last_digest = _compute_watch_history_digest(slot_key, detail, loaded_history)

        await self._broadcast(payload_loaded)

    async def _handle_load_older_history(
        self,
        ws: ServerConnection,
        conversation_id: str,
        store: str,
        before_index: int,
        max_messages: int = 200,
    ) -> None:
        if not self.execution_guard.is_ws_authorized(ws):
            return
        cid = (conversation_id or "").strip()
        if not cid:
            return
        detail_loader = wp_attr("load_conversation_detail", load_conversation_detail)
        detail = await asyncio.to_thread(
            detail_loader,
            cid,
            store,
            max_messages,
            self.ide_store_dir,
            self.cli_store_dir,
            self.codex_store_dir,
            self.dsh_store_dir,
            self.workbuddy_store_dir,
            self.copilot_store_dir,
            self._api_sessions_dir,
            before_index=max(0, int(before_index)),
        )
        if not self.execution_guard.is_ws_authorized(ws):
            return
        if detail is None:
            return
        slot_key = f"{detail.store}:{detail.conversation_id}"
        session = self._session_for_slot(slot_key)
        meta_cur = self._slot_meta.get(slot_key, {})
        model_lbl = self._display_model_for_store(
            detail.store,
            session.model or "default",
            override=str(meta_cur.get("model_override") or ""),
        )
        prepared_page = await asyncio.to_thread(_prepare_detail_history_raw_sync, detail)
        if not self.execution_guard.is_ws_authorized(ws):
            return
        page_hist = self._assemble_pwa_history_from_prepared(detail, prepared_page, model_lbl)
        # Keep in-memory `_slot_history` bounded to trailing 300 entries so reconnect `hello` frames stay small.
        if slot_key in self._slot_history and len(self._slot_history[slot_key]) > 300:
            self._slot_history[slot_key] = self._slot_history[slot_key][-300:]
        await self._safe_send(
            ws,
            {
                "type": "older_history_loaded",
                "slot": slot_key,
                "conversation_id": detail.conversation_id,
                "store": detail.store,
                "window_start": int(getattr(detail, "window_start", 0) or 0),
                "has_more": detail.has_more,
                "total_messages": detail.total_messages,
                "history": self._refresh_history_media_tickets(
                    page_hist,
                    session_id=self._client_session_ids.get(ws, ""),
                    session_exp_ts=self._client_expiries.get(ws, 0),
                ),
            },
        )

    async def _handle_new_conversation(
        self,
        ws: ServerConnection,
        workspace: str,
        target: str = "ide",
        req_id: str = "",
        *,
        open_pc_window: bool = True,
        silent_keep_view: bool = False,
    ) -> None:
        if not self.execution_guard.is_ws_authorized(ws):
            return
        self._nav_seq += 1
        nav_token = self._nav_seq
        new_slot = f"new:{uuid.uuid4().hex[:8]}"
        session = self._session_for_slot(new_slot)
        try:
            await session.start_new_conversation(workspace=workspace)
        except FileNotFoundError as exc:
            if self.execution_guard.is_ws_authorized(ws):
                await self._safe_send(ws, {"type": "toast", "level": "err", "text": str(exc), "req_id": req_id})
            return

        if not self.execution_guard.is_ws_authorized(ws) or nav_token != self._nav_seq:
            return

        req_target = (target or "ide").strip().lower()
        store_mode = ""
        title_label = "Stayy"
        toast_note = ""
        need_open_pc_window = False

        if req_target == "ide" and not open_pc_window:
            store_mode = "ide" if self._pc_window_new_sender is not None else ""
            title_label = "Stayy"
        elif req_target == "ide" and self._pc_window_new_opener is not None:
            store_mode = "ide"
            title_label = "新建电脑对话"
            need_open_pc_window = True
        elif req_target == "ide":
            store_mode = "ide" if self._pc_window_new_sender is not None else ""
            title_label = "Stayy"
        elif req_target == "codex":
            store_mode = "codex"
            title_label = "新建 Codex 对话"
            toast_note = "已准备新建 Codex 电脑会话"
        elif req_target == "cli":
            store_mode = "cli"
            title_label = "新建远程会话"
        else:
            ag_spec = self.agent_registry.get_agent(req_target)
            if ag_spec is not None and ag_spec.kind in {"native_cli", "openai_api"}:
                store_mode = ag_spec.store
                title_label = f"新建 {ag_spec.name} 对话"
                toast_note = f"已切换至 {ag_spec.name}"
                if not ag_spec.configured:
                    toast_note = f"{toast_note}（提示：{ag_spec.description}）"
                await session.attach_ide_conversation(
                    "",
                    handoff_context="",
                    workspace=str(session.workspace),
                    title=title_label,
                    store=store_mode,
                )
                if not self.execution_guard.is_ws_authorized(ws) or nav_token != self._nav_seq:
                    return
            else:
                store_mode = "cli"
                title_label = "新建远程会话"
                toast_note = f"未找到代理「{req_target}」，已切回随身远程会话"

        if not self.execution_guard.is_ws_authorized(ws) or nav_token != self._nav_seq:
            return

        self._active_slot = new_slot
        self._slot_history[new_slot] = []
        self._slot_meta[new_slot] = {
            "conversation_id": "",
            "title": title_label,
            "store": store_mode,
            "has_more": False,
            "window_start": 0,
            "total_messages": 0,
        }
        self._ide_watch_sig = ("", "", 0, 0)
        self._ide_watch_last_digest = ""
        self._invalidate_conversations_list_cache()

        model_disp = self._display_model_for_store(store_mode, session.model or "default")

        await self._broadcast(
            {
                "type": "clear_history",
                "server_boot_id": self._server_boot_id,
                "nav_seq": self._nav_seq,
                "slot": new_slot,
                "target_store": store_mode,
                "req_id": req_id,
                "keep_view": silent_keep_view,
            }
        )
        await self._broadcast_slots_overview()
        await self._broadcast(
            {
                "type": "meta_update",
                "slot": new_slot,
                "model": model_disp,
                "workspace": str(session.workspace),
                "active_conversation_id": "",
                "active_title": title_label,
                "active_store": store_mode,
                "busy": False,
            }
        )

        if need_open_pc_window:
            # Open PC IDE new-chat window AFTER mobile has already switched cleanly so UIA latency never stalls the UI
            opened, open_note = await asyncio.to_thread(self._invoke_pc_window_new_opener, str(session.workspace))
            if (
                not self.execution_guard.is_ws_authorized(ws)
                or nav_token != self._nav_seq
                or self._active_slot != new_slot
            ):
                return
            if opened:
                if not silent_keep_view:
                    await self._safe_send(ws, {"type": "toast", "level": "info", "text": "已在电脑端打开新对话窗口"})
            else:
                fallback_store = "ide" if self._pc_window_new_sender is not None else ""
                meta_live = self._slot_meta.get(new_slot)
                if (
                    isinstance(meta_live, dict)
                    and new_slot not in self._slot_inflight
                    and not str(meta_live.get("conversation_id") or "")
                ):
                    meta_live["title"] = "Stayy"
                    meta_live["store"] = fallback_store
                    if fallback_store != store_mode or title_label != "Stayy":
                        fallback_model = self._display_model_for_store(fallback_store, session.model or "default")
                        await self._broadcast(
                            {
                                "type": "meta_update",
                                "slot": new_slot,
                                "model": fallback_model,
                                "workspace": str(session.workspace),
                                "active_conversation_id": "",
                                "active_title": "Stayy",
                                "active_store": fallback_store,
                                "busy": False,
                            }
                        )
                if not silent_keep_view:
                    await self._safe_send(ws, {"type": "toast", "level": "info", "text": f"提示：{open_note}"})
            return

        if toast_note and not silent_keep_view:
            await self._safe_send(ws, {"type": "toast", "level": "info", "text": toast_note})

    async def _poll_ide_watch_once(self) -> None:
        """Single watch tick: sync active PC transcript safely (zero-await before commit) and trigger optional Bark reminder."""
        cur_slot = self._active_slot
        meta_cur = self._slot_meta.get(cur_slot, {})
        ide_cid = str(meta_cur.get("conversation_id") or "")
        watch_store = str(meta_cur.get("store") or "")
        session = self._session_for_slot(cur_slot)
        if not ide_cid:
            ide_cid = str(session.linked_ide_id or "")
        if not watch_store:
            watch_store = str(session.linked_store or "ide")

        # Low-power optional Bark check ONLY when configured AND (active task running or throttled >=6s idle IDE watch)
        is_inflight_cur = cur_slot in self._slot_inflight
        now_bark_mono = time.monotonic()
        if self.bark_notifier.enabled and (is_inflight_cur or (watch_store == "ide" and ide_cid)):
            if is_inflight_cur or self._last_bark_scan_mono == 0.0 or (now_bark_mono - self._last_bark_scan_mono) >= 6.0:
                self._last_bark_scan_mono = now_bark_mono
                try:
                    ro_actions = await asyncio.to_thread(self._ide_actions_inspector, ide_cid)
                    event_keys = [
                        str(a.get("event_key") or "")
                        for a in (ro_actions or [])
                        if isinstance(a, dict) and a.get("event_key")
                    ]
                    await asyncio.to_thread(self.bark_notifier.notify_for_events, event_keys, kind="approval")
                except Exception as exc:
                    logger.debug("Optional Bark watcher skipped: %s", exc)

        async with self._clients_lock:
            has_clients = bool(self._clients)
        if not has_clients:
            return
        if cur_slot in self._slot_inflight:
            return
        if not ide_cid or watch_store not in {"ide", "codex"}:
            return

        snap_nav = self._nav_seq
        self._watch_gen += 1
        snap_gen = self._watch_gen
        snap = (snap_nav, cur_slot, ide_cid, watch_store)

        sig = await asyncio.to_thread(
            get_transcript_signature,
            ide_cid,
            watch_store,
            self.ide_store_dir,
            self.cli_store_dir,
            self.codex_store_dir,
        )
        if sig == (0, 0) or (watch_store, ide_cid, sig[0], sig[1]) == self._ide_watch_sig:
            return

        detail_loader = wp_attr("load_conversation_detail", load_conversation_detail)
        detail = await asyncio.to_thread(
            detail_loader,
            ide_cid,
            watch_store,
            80,
            self.ide_store_dir,
            self.cli_store_dir,
            self.codex_store_dir,
        )
        if detail is None:
            return

        prepared_detail = await asyncio.to_thread(_prepare_detail_history_raw_sync, detail)

        cont_detail: ConversationDetail | None = None
        prepared_cont: list[dict[str, Any]] | None = None
        allow_cont_merge = (detail.store == "codex") or (detail.store == "ide" and self._pc_window_sender is None)
        if allow_cont_merge:
            cont_cid = (
                self._continuation_map.get(f"{detail.store}:{detail.conversation_id}")
                or self._continuation_map.get(detail.conversation_id)
                or session.conversation_id
            )
            if cont_cid:
                cont_detail = await asyncio.to_thread(
                    detail_loader,
                    cont_cid,
                    "cli",
                    100,
                    self.ide_store_dir,
                    self.cli_store_dir,
                    self.codex_store_dir,
                )
                if cont_detail and cont_detail.messages:
                    prepared_cont = await asyncio.to_thread(_prepare_detail_history_raw_sync, cont_detail)

        # CRITICAL CONCURRENCY GUARD: re-verify full snapshot identity & perform state commit with ZERO awaits in between!
        meta_now = self._slot_meta.get(cur_slot, {})
        now_cid = str(meta_now.get("conversation_id") or session.linked_ide_id or "")
        now_store = str(meta_now.get("store") or session.linked_store or "ide")
        if (
            self._nav_seq != snap[0]
            or self._watch_gen != snap_gen
            or self._active_slot != snap[1]
            or now_cid != snap[2]
            or now_store != snap[3]
            or cur_slot in self._slot_inflight
        ):
            return

        self._ide_watch_sig = (watch_store, ide_cid, sig[0], sig[1])
        if not session.conversation_id:
            session._pending_handoff_context = build_ide_handoff_context(detail)

        loaded_history = self._assemble_pwa_history_from_prepared(
            detail, prepared_detail, session.model or "default"
        )
        if cont_detail and cont_detail.messages and prepared_cont is not None:
            cont_hist = self._assemble_pwa_history_from_prepared(
                cont_detail, prepared_cont, session.model or "default"
            )
            _extend_deduplicated_turns(loaded_history, cont_hist)
            if any(int(x.get("ts") or 0) > 0 for x in loaded_history) and len(loaded_history) > 1:
                running_ts = 0
                keyed: list[tuple[int, int, dict[str, Any]]] = []
                for idx_item, item in enumerate(loaded_history):
                    raw_ts = int(item.get("ts") or 0)
                    if raw_ts > 0:
                        running_ts = raw_ts
                    keyed.append((running_ts, idx_item, item))
                loaded_history = [it for _, _, it in sorted(keyed, key=lambda t: (t[0], t[1]))]
        if self._slot_local_turns.get(cur_slot) and detail.store != "ide":
            _extend_deduplicated_turns(loaded_history, self._slot_local_turns[cur_slot])

        self._slot_history[cur_slot] = loaded_history[-300:]
        meta_watch = self._slot_meta.setdefault(
            cur_slot,
            {"conversation_id": detail.conversation_id, "title": detail.title, "store": detail.store},
        )
        meta_watch["has_more"] = bool(detail.has_more)
        meta_watch["window_start"] = int(getattr(detail, "window_start", 0) or 0)
        meta_watch["total_messages"] = int(detail.total_messages or len(loaded_history))

        new_digest = _compute_watch_history_digest(cur_slot, detail, loaded_history)
        if new_digest == str(getattr(self, "_ide_watch_last_digest", "") or ""):
            return
        self._ide_watch_last_digest = new_digest

        outbound = {
            "type": "conversation_loaded",
            "server_boot_id": self._server_boot_id,
            "nav_seq": snap_nav,
            "slot": cur_slot,
            "conversation_id": detail.conversation_id,
            "title": detail.title,
            "store": detail.store,
            "running": detail.running,
            "busy": False,
            "workspace": str(session.workspace),
            "silent": True,
            "has_more": detail.has_more,
            "window_start": int(getattr(detail, "window_start", 0) or 0),
            "total_messages": detail.total_messages,
            "history": loaded_history,
        }
        est_bytes = sum(len(str(it.get("text") or "")) + 256 for it in loaded_history)
        t_bcast0 = time.monotonic()
        await self._broadcast(outbound)
        self._last_ide_watch_bcast_bytes = est_bytes
        self._last_ide_watch_bcast_elapsed = max(0.0, time.monotonic() - t_bcast0)

    async def _ide_watch_loop(self) -> None:
        """Auto-push live PC Antigravity / Codex transcript updates when viewing a PC chat."""
        while True:
            base_interval = float(getattr(self, "ide_watch_interval", 1.4))
            b_bytes = int(getattr(self, "_last_ide_watch_bcast_bytes", 0) or 0)
            b_elapsed = float(getattr(self, "_last_ide_watch_bcast_elapsed", 0.0) or 0.0)
            self._last_ide_watch_bcast_bytes = 0
            self._last_ide_watch_bcast_elapsed = 0.0
            if b_bytes > 131072 or b_elapsed > 0.35:
                interval = max(base_interval, min(8.0, max(2.8, b_elapsed * 3.0, b_bytes / 163840.0)))
            else:
                interval = base_interval
            await asyncio.sleep(interval)
            try:
                await self._poll_ide_watch_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.debug("PC transcript watch loop error: %s", exc)

    async def _cache_clean_loop(self) -> None:
        if self.config.cache_clean_interval_hours <= 0.0:
            return
        interval_sec = max(300.0, self.config.cache_clean_interval_hours * 3600.0)
        await asyncio.sleep(20.0)
        while True:
            try:
                targets = discover_default_cache_targets(wp_attr("PROJECT_ROOT", PROJECT_ROOT))
                rep = await asyncio.to_thread(run_safe_cache_cleanup, targets)
                if rep.deleted_files > 0:
                    logger.info(
                        "Periodic cache cleanup removed %d expired files (%.2f MB)",
                        rep.deleted_files,
                        rep.freed_mb,
                    )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.debug("Cache cleaner warning: %s", exc)
            await asyncio.sleep(interval_sec)
