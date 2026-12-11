"""Chat turn execution runtime (PC IDE window, Codex CLI, ecosystem agents, and slash commands) mixin."""

from __future__ import annotations

import asyncio
import json
import logging
import sys
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from websockets.asyncio.server import ServerConnection

from ..agents import AgentRunResult, AgentTurnCallbacks, kill_pid_tree_sync, make_composite_slot_key
from ..agents.cli_adapters import run_cli_agent_turn
from ..agents.openai_compat import run_openai_compat_turn
from ..agy_session import STREAM_BUFFER_LIMIT, AgySession, TurnResult, _kill_process_tree_win32
from ..conversations import (
    _default_cli_dir,
    _default_ide_dir,
    get_transcript_signature,
    is_safe_conv_id_segment,
)
from ..desktop_tools import (
    CREATE_NO_WINDOW,
    MODEL_ALIASES,
    PROJECT_INBOX_DIR,
    THOUGHT_TAG_RE,
    find_codex_cli_executable,
    is_safe_outbound_file,
)
from ..maintenance import discover_default_cache_targets, run_safe_cache_cleanup
from ..tunnel_utils import sanitized_subprocess_env
from .compat import wp_attr
from .http_protocol import (
    DEFAULT_SLOT_KEY,
    PROJECT_ROOT,
    _extend_deduplicated_turns,
    extract_pwa_media_and_text,
    harvest_recent_cli_turn_images,
    read_ide_live_turn_snapshot,
)

logger = logging.getLogger(__name__)


class ChatRuntimeMixin:
    """Multi-backend chat turn orchestration and slash command handlers."""

    def _exec_epoch_map(self, attr_name: str) -> dict[str, int]:
        m = getattr(self, attr_name, None)
        if not isinstance(m, dict):
            m = {}
            setattr(self, attr_name, m)
        return m

    async def _stream_pc_ide_transcript_until_idle(
        self,
        *,
        chat_slot: str = "",
        ide_root: Path,
        ide_cid: str,
        baseline_lines: int,
        base_snap: dict[str, Any],
        reply_id: str,
        inflight_state: dict[str, Any],
        turn_start_sec: float,
        on_delta: Callable[[str], Any],
        on_reset: Callable[[], Any],
        on_tool: Callable[[str], Any],
        is_authorized: Callable[[], bool] | None = None,
    ) -> tuple[TurnResult, list[Path]] | None:
        def _still_authorized() -> bool:
            if is_authorized is not None:
                return bool(is_authorized())
            inf_ep = int(inflight_state.get("auth_epoch") or 0)
            inf_sid = str(inflight_state.get("owner_sid") or "")
            inf_exp = int(inflight_state.get("owner_exp_ts") or 0)
            if inf_ep > 0 and not self.auth.is_epoch_active(inf_ep):
                return False
            if inf_sid and self.auth.is_session_revoked(inf_sid):
                return False
            if inf_exp > 0 and time.time() > inf_exp:
                return False
            return True

        inflight_state["pc_ide_cid"] = ide_cid
        poll_sec = max(0.08, float(self.pc_ide_poll_interval))
        accept_deadline = time.monotonic() + max(0.5, float(self.pc_ide_accept_timeout))
        overall_deadline = time.monotonic() + max(30.0, float(self.config.agy_timeout_seconds))
        last_sig: tuple[int, int, int, bool] = (
            baseline_lines,
            int(base_snap.get("mtime_ns") or 0),
            int(base_snap.get("size") or 0),
            bool(base_snap.get("db_running")),
        )
        last_change_mono = time.monotonic()
        emitted_text = ""
        last_tool = ""
        final_snap = base_snap
        live_cursor: dict[str, Any] = {}

        while time.monotonic() < overall_deadline:
            if not _still_authorized():
                return (
                    TurnResult(
                        status="CANCELLED",
                        response="",
                        conversation_id=ide_cid,
                        active_model="Antigravity 电脑端",
                    ),
                    [],
                )
            cur_reply_id = str(inflight_state.get("msg_id") or reply_id)
            if cur_reply_id in self._cancelled_reply_ids:
                final_snap = await asyncio.to_thread(
                    read_ide_live_turn_snapshot,
                    ide_root,
                    ide_cid,
                    baseline_lines,
                    cursor_state=live_cursor,
                )
                return (
                    TurnResult(
                        status="CANCELLED",
                        response=str(final_snap.get("text") or emitted_text),
                        conversation_id=ide_cid,
                        active_model="Antigravity 电脑端",
                    ),
                    list(final_snap.get("images") or []),
                )

            await asyncio.sleep(poll_sec)
            if not _still_authorized():
                return (
                    TurnResult(
                        status="CANCELLED",
                        response="",
                        conversation_id=ide_cid,
                        active_model="Antigravity 电脑端",
                    ),
                    [],
                )
            snap = await asyncio.to_thread(
                read_ide_live_turn_snapshot,
                ide_root,
                ide_cid,
                baseline_lines,
                cursor_state=live_cursor,
            )
            if not _still_authorized():
                return (
                    TurnResult(
                        status="CANCELLED",
                        response="",
                        conversation_id=ide_cid,
                        active_model="Antigravity 电脑端",
                    ),
                    [],
                )
            final_snap = snap

            cur_sig = (
                int(snap.get("total_lines") or 0),
                int(snap.get("mtime_ns") or 0),
                int(snap.get("size") or 0),
                bool(snap.get("db_running")),
            )
            if cur_sig != last_sig:
                last_sig = cur_sig
                last_change_mono = time.monotonic()

            saw_u = bool(snap.get("saw_user_input"))
            u_line_nos = list(snap.get("user_input_line_nos") or [])
            db_run = bool(snap.get("db_running"))
            pending_steers = int(inflight_state.get("pending_steers") or 0)
            steered_q: list[dict[str, Any]] = inflight_state.setdefault("steered_ack_queue", [])
            last_steer_mono = float(inflight_state.get("last_steer_mono") or 0.0)
            if last_steer_mono > 0:
                overall_deadline = max(
                    overall_deadline,
                    last_steer_mono + max(30.0, float(self.config.agy_timeout_seconds)),
                )

            if not saw_u and not db_run and pending_steers == 0 and time.monotonic() >= accept_deadline:
                logger.warning(
                    "PC IDE window did not record USER_INPUT within %.1fs after Enter",
                    self.pc_ide_accept_timeout,
                )
                return (
                    TurnResult(
                        status="TIMEOUT",
                        response="",
                        conversation_id=ide_cid,
                        active_model="Antigravity 电脑端",
                        error="已向电脑端 Antigravity 窗口送出按键，但暂未检测到会话记录新增（为避免重复提交与模型分叉，未启动后台重跑，请点右上角同步或查看电脑画面确认）。",
                    ),
                    [],
                )

            if saw_u:
                raw_txt = str(snap.get("text") or "")
                clean_so_far = THOUGHT_TAG_RE.sub("", raw_txt).strip()
                if clean_so_far != emitted_text:
                    if clean_so_far.startswith(emitted_text):
                        await on_delta(clean_so_far[len(emitted_text) :])
                    else:
                        await on_reset()
                        if clean_so_far:
                            await on_delta(clean_so_far)
                    emitted_text = clean_so_far

                tname = str(snap.get("latest_tool_name") or "")
                if tname and tname != last_tool:
                    last_tool = tname
                    await on_tool(tname)

                # Exact transcript-anchored pivot when a mid-turn steering USER_INPUT line (`u_line_nos[1]`) lands!
                if len(u_line_nos) >= 2 and chat_slot:
                    steer_cid = ""
                    if steered_q:
                        st_item = steered_q.pop(0)
                        steer_cid = str(st_item.get("client_id") or "")

                    seg_imgs = [p for p in (snap.get("images") or []) if is_safe_outbound_file(p, image_only=True)]
                    prev_steps = list(inflight_state.get("steps") or [])
                    if emitted_text or seg_imgs:
                        seg_clean, md_imgs, md_files = extract_pwa_media_and_text(emitted_text)
                        for p_im in seg_imgs:
                            if p_im not in md_imgs:
                                md_imgs.append(p_im)
                        seg_entry = {
                            "role": "assistant",
                            "id": cur_reply_id,
                            "text": seg_clean,
                            "images": [self._media_ref(p, name=p.name) for p in md_imgs],
                            "files": [
                                self._media_ref(p, name=p.name, size=self._safe_file_size(p))
                                for p in md_files
                            ],
                            "steps": prev_steps,
                            "duration_sec": max(1, int(round(time.time() - turn_start_sec))),
                            "model": "Antigravity 电脑端",
                            "ts": int(time.time() * 1000),
                        }
                        self._insert_slot_history_before(chat_slot, seg_entry, steer_cid, persist_local=False)
                        if self._active_slot == chat_slot:
                            await self._broadcast(
                                {
                                    "type": "stream_end",
                                    "slot": chat_slot,
                                    "item": seg_entry,
                                    "keep_busy": True,
                                    "slots_overview": self._build_slots_overview(),
                                }
                            )
                        carried_steps: list[str] = []
                    else:
                        if self._active_slot == chat_slot:
                            await self._broadcast(
                                {"type": "stream_abandon", "slot": chat_slot, "msg_id": cur_reply_id}
                            )
                        carried_steps = prev_steps

                    if steer_cid:
                        await self._broadcast(
                            {
                                "type": "chat_ack",
                                "client_id": steer_cid,
                                "slot": chat_slot,
                                "stage": "processing_pc",
                                "label": "⚡ 电脑端正在处理此引导指令",
                            }
                        )

                    next_reply_id = f"a-{uuid.uuid4().hex[:10]}"
                    inflight_state["msg_id"] = next_reply_id
                    inflight_state["text"] = ""
                    inflight_state["status"] = "正在结合引导指令继续执行..."
                    inflight_state["steps"] = carried_steps
                    baseline_lines = int(u_line_nos[1])
                    emitted_text = ""
                    last_tool = ""
                    turn_start_sec = time.time()
                    accept_deadline = time.monotonic() + max(0.5, float(self.pc_ide_accept_timeout))
                    last_change_mono = time.monotonic()
                    if self._active_slot == chat_slot:
                        await self._broadcast(
                            {
                                "type": "stream_start",
                                "slot": chat_slot,
                                "msg_id": next_reply_id,
                                "model": "Antigravity 电脑端",
                                "slots_overview": self._build_slots_overview(),
                            }
                        )
                        if carried_steps:
                            await self._broadcast(
                                {
                                    "type": "stream_status",
                                    "slot": chat_slot,
                                    "msg_id": next_reply_id,
                                    "status": "正在结合引导指令继续执行...",
                                    "steps": carried_steps,
                                }
                            )
                    continue

                # Wait while a mid-turn steering delivery is in flight or queued waiting for IDE pickup
                if pending_steers > 0 or (
                    steered_q
                    and (
                        db_run
                        or (time.monotonic() - last_steer_mono) < max(0.8, float(self.pc_ide_accept_timeout))
                    )
                ):
                    continue

                saw_act = bool(snap.get("saw_activity_after_user"))
                has_db = bool(snap.get("has_db_row"))
                quiet_elapsed = time.monotonic() - last_change_mono

                if has_db:
                    if saw_act and not db_run and quiet_elapsed >= min(1.0, poll_sec * 1.8):
                        break
                else:
                    if saw_act and not bool(snap.get("last_planner_had_tools")) and quiet_elapsed >= min(1.4, poll_sec * 2.4):
                        break
        else:
            return (
                TurnResult(
                    status="TIMEOUT",
                    response=str(final_snap.get("text") or emitted_text),
                    conversation_id=ide_cid,
                    active_model="Antigravity 电脑端",
                    error="电脑端会话执行超时，请查看电脑屏幕确认状态。",
                ),
                list(final_snap.get("images") or []),
            )

        final_snap = await asyncio.to_thread(
            read_ide_live_turn_snapshot,
            ide_root,
            ide_cid,
            baseline_lines,
            cursor_state=live_cursor,
        )
        ide_media = await asyncio.to_thread(harvest_recent_cli_turn_images, ide_root, ide_cid, turn_start_sec)
        merged_imgs: list[Path] = list(final_snap.get("images") or [])
        for mp in ide_media:
            if mp not in merged_imgs:
                merged_imgs.append(mp)

        self._ide_watch_sig = (
            "ide",
            ide_cid,
            int(final_snap.get("mtime_ns") or 0),
            int(final_snap.get("size") or 0),
        )
        return (
            TurnResult(
                status="SUCCESS",
                response=str(final_snap.get("text") or emitted_text),
                conversation_id=ide_cid,
                active_model="Antigravity 电脑端",
            ),
            merged_imgs,
        )

    async def _try_run_pc_ide_window_turn(
        self,
        *,
        chat_slot: str,
        ide_cid: str,
        title: str,
        prompt_text: str,
        reply_id: str,
        inflight_state: dict[str, Any],
        turn_start_sec: float,
        on_delta: Callable[[str], Any],
        on_reset: Callable[[], Any],
        on_tool: Callable[[str], Any],
        on_status: Callable[[str], Any],
        on_delivered: Callable[[str], Any] | None = None,
        on_delivery_failed: Callable[[str], Any] | None = None,
        already_delivered: bool = False,
        preset_baseline_lines: int | None = None,
        is_authorized: Callable[[], bool] | None = None,
    ) -> tuple[TurnResult, list[Path]] | None:
        """Deliver `prompt_text` directly into the open PC Antigravity IDE window (including mid-turn steering!) and stream its live transcript."""
        if self._pc_window_sender is None or not ide_cid or not is_safe_conv_id_segment(ide_cid):
            return None

        ide_root = self.ide_store_dir if self.ide_store_dir is not None else _default_ide_dir()
        base_snap = await asyncio.to_thread(read_ide_live_turn_snapshot, ide_root, ide_cid, 10**9)
        was_pc_running = bool(base_snap.get("db_running"))
        baseline_lines = (
            int(preset_baseline_lines)
            if preset_baseline_lines is not None
            else int(base_snap.get("total_lines") or 0)
        )

        if not already_delivered:
            await on_status(
                "正在向运行中的电脑窗口注入引导指令..." if was_pc_running else "正在向电脑端窗口发送指令..."
            )
            delivered, note = await asyncio.to_thread(self._pc_window_sender, ide_cid, title, prompt_text)
            if not delivered:
                logger.warning("PC IDE window delivery rejected (%s): %s", ide_cid[:8], note)
                if on_delivery_failed is not None:
                    await on_delivery_failed("✗ 电脑窗口投递失败")
                return (
                    TurnResult(
                        status="ERROR",
                        response="",
                        conversation_id=ide_cid,
                        active_model="Antigravity 电脑端",
                        error=f"未能投递到电脑端 Antigravity 聊天窗口：{note}\n（已阻止切换后台独立模型分叉双写，请确认电脑屏幕未锁屏且 Antigravity 窗口已打开后，点气泡下方「重填」重试。）",
                    ),
                    [],
                )

        if on_delivered is not None:
            await on_delivered("✓ 已投递至电脑窗口")

        await on_status(
            "⚡ 已送达引导指令，等待当前步骤衔接..." if was_pc_running else "电脑端窗口已接收，正在执行..."
        )
        return await self._stream_pc_ide_transcript_until_idle(
            chat_slot=chat_slot,
            ide_root=ide_root,
            ide_cid=ide_cid,
            baseline_lines=baseline_lines,
            base_snap=base_snap,
            reply_id=reply_id,
            inflight_state=inflight_state,
            turn_start_sec=turn_start_sec,
            on_delta=on_delta,
            on_reset=on_reset,
            on_tool=on_tool,
            is_authorized=is_authorized,
        )

    async def _try_run_pc_ide_new_chat_turn(
        self,
        *,
        chat_slot: str,
        session: AgySession,
        raw_title_seed: str,
        prompt_text: str,
        reply_id: str,
        inflight_state: dict[str, Any],
        turn_start_sec: float,
        on_delta: Callable[[str], Any],
        on_reset: Callable[[], Any],
        on_tool: Callable[[str], Any],
        on_status: Callable[[str], Any],
        on_delivered: Callable[[str], Any] | None = None,
        on_delivery_failed: Callable[[str], Any] | None = None,
        is_authorized: Callable[[], bool] | None = None,
    ) -> tuple[TurnResult, list[Path]] | None:
        """Create a brand-new conversation inside the open PC Antigravity window and stream its reply."""
        if self._pc_window_new_sender is None:
            return None

        await on_status("正在电脑端新建 Antigravity 对话并发送...")
        ok, new_cid, note = await asyncio.to_thread(
            self._invoke_pc_window_new_sender,
            prompt_text,
            str(session.workspace),
        )
        if not ok or not new_cid:
            logger.warning("PC IDE new-chat creation failed: %s", note)
            if slot_store_req := (self._slot_meta.get(chat_slot, {}).get("store") or ""):
                if slot_store_req == "ide":
                    if on_delivery_failed is not None:
                        await on_delivery_failed("✗ 未能在电脑端新建并投递")
                    return (
                        TurnResult(
                            status="ERROR",
                            response="",
                            conversation_id="",
                            active_model="Antigravity 电脑端",
                            error=f"未能在电脑端 Antigravity 窗口新建会话：{note}\n（若希望使用纯远程后台会话，可在新建面板切换为「远程后台」。）",
                        ),
                        [],
                    )
            return None

        new_title = (raw_title_seed or "").strip()[:38] or "电脑端新对话"
        meta_cur = self._slot_meta.setdefault(chat_slot, {})
        meta_cur["conversation_id"] = new_cid
        meta_cur["store"] = "ide"
        meta_cur["title"] = new_title
        session.linked_ide_id = new_cid
        session.linked_store = "ide"
        session.active_title = new_title
        if hasattr(self, "_invalidate_conversations_list_cache"):
            self._invalidate_conversations_list_cache()

        if self._active_slot == chat_slot:
            await self._broadcast(
                {
                    "type": "meta_update",
                    "slot": chat_slot,
                    "model": "Antigravity 电脑端",
                    "workspace": str(session.workspace),
                    "active_conversation_id": new_cid,
                    "active_title": new_title,
                    "active_store": "ide",
                    "busy": True,
                }
            )

        if on_delivered is not None:
            await on_delivered("✓ 已在电脑端新建并投递")

        await on_status("电脑端新对话已创建，正在执行...")
        ide_root = self.ide_store_dir if self.ide_store_dir is not None else _default_ide_dir()
        empty_snap = {
            "total_lines": 0,
            "mtime_ns": 0,
            "size": 0,
            "db_running": True,
        }
        return await self._stream_pc_ide_transcript_until_idle(
            chat_slot=chat_slot,
            ide_root=ide_root,
            ide_cid=new_cid,
            baseline_lines=0,
            base_snap=empty_snap,
            reply_id=reply_id,
            inflight_state=inflight_state,
            turn_start_sec=turn_start_sec,
            on_delta=on_delta,
            on_reset=on_reset,
            on_tool=on_tool,
            is_authorized=is_authorized,
        )

    async def _try_run_codex_cli_turn(
        self,
        *,
        chat_slot: str,
        codex_cid: str,
        workspace: Path,
        prompt_text: str,
        reply_id: str,
        on_delta: Callable[[str], Any],
        on_tool: Callable[[str], Any],
        on_status: Callable[[str], Any],
        on_started: Callable[[str], Any] | None = None,
        model_override: str = "",
        conn_epoch: int = 0,
        conn_sid: str = "",
        session_exp_ts: int = 0,
    ) -> TurnResult | None:
        """Start a new (`codex_cid == ""`) or resume an existing OpenAI Codex PC thread via `codex.exe exec`."""
        clean_codex_cid = (codex_cid or "").strip()
        clean_model_ovr = (model_override or "").strip()
        codex_label = f"Codex ({clean_model_ovr})" if clean_model_ovr else "Codex 电脑端"

        if clean_codex_cid and not is_safe_conv_id_segment(clean_codex_cid):
            return TurnResult(
                status="ERROR",
                response="",
                conversation_id="",
                active_model=codex_label,
                error="非法的 Codex 会话 ID，已拒绝执行",
            )
        if clean_model_ovr and (
            len(clean_model_ovr) > 128
            or clean_model_ovr.startswith("-")
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in clean_model_ovr)
        ):
            return TurnResult(
                status="ERROR",
                response="",
                conversation_id=clean_codex_cid,
                active_model="Codex 电脑端",
                error="非法的 Codex 模型名称，已拒绝执行",
            )

        def _is_codex_authorized() -> bool:
            if conn_epoch > 0 and not self.auth.is_epoch_active(conn_epoch):
                return False
            if conn_sid and self.auth.is_session_revoked(conn_sid):
                return False
            if session_exp_ts > 0 and time.time() > session_exp_ts:
                return False
            return True

        with self._revoke_exec_lock:
            if not _is_codex_authorized():
                return TurnResult(
                    status="CANCELLED",
                    response="",
                    conversation_id=clean_codex_cid,
                    active_model=codex_label,
                )

        codex_exe = self._codex_cli_override
        if codex_exe is None and self.codex_store_dir is None:
            codex_exe = await asyncio.to_thread(find_codex_cli_executable)
        if codex_exe is None or not codex_exe.is_file():
            return None

        inbox_dir = wp_attr("PROJECT_INBOX_DIR", PROJECT_INBOX_DIR)
        inbox_dir.mkdir(parents=True, exist_ok=True)
        last_msg_file = inbox_dir / f"codex_last_{uuid.uuid4().hex[:8]}.txt"
        extra_kwargs: dict[str, Any] = (
            {"creationflags": CREATE_NO_WINDOW}
            if sys.platform == "win32"
            else {"start_new_session": True}
        )

        model_flags = ["-m", clean_model_ovr] if clean_model_ovr else []

        is_new_thread = not bool(clean_codex_cid)
        await on_status("正在电脑端创建 Codex 新会话..." if is_new_thread else "正在唤醒电脑端 Codex 会话...")
        cmd_args = (
            [str(codex_exe), "exec", *model_flags, "--skip-git-repo-check", "--json", "-o", str(last_msg_file), "-"]
            if is_new_thread
            else [
                str(codex_exe),
                "exec",
                "resume",
                *model_flags,
                "--all",
                "--skip-git-repo-check",
                "--json",
                "-o",
                str(last_msg_file),
                clean_codex_cid,
                "-",
            ]
        )
        stream_limit = wp_attr("STREAM_BUFFER_LIMIT", STREAM_BUFFER_LIMIT)
        with self._revoke_exec_lock:
            if not _is_codex_authorized():
                return TurnResult(
                    status="CANCELLED",
                    response="",
                    conversation_id=clean_codex_cid,
                    active_model=codex_label,
                )
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd_args,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(workspace) if workspace.is_dir() else None,
                env=sanitized_subprocess_env(),
                limit=stream_limit,
                **extra_kwargs,
            )
        except Exception as exc:
            logger.info("Failed starting codex.exe (%s): %s", clean_codex_cid[:8] or "new", exc)
            return None

        revoked_after_spawn = False
        eff_cdx_epoch = conn_epoch if conn_epoch > 0 else self.auth.current_epoch()
        with self._revoke_exec_lock:
            self._slot_codex_procs[chat_slot] = proc
            self._exec_epoch_map("_slot_codex_proc_epochs")[chat_slot] = eff_cdx_epoch
            if not _is_codex_authorized():
                revoked_after_spawn = True

        emitted_blocks: list[str] = []
        stderr_tail: list[str] = []
        resolved_cid = clean_codex_cid
        turn_accepted = False
        saw_failure_event = False
        stream_error_msg = ""
        overall_deadline = time.monotonic() + max(15.0, float(self.config.agy_timeout_seconds))

        async def _drain_cdx_stderr() -> None:
            if proc.stderr is None:
                return
            try:
                while True:
                    sline = await proc.stderr.readline()
                    if not sline:
                        break
                    txt_err = sline.decode("utf-8", errors="replace").strip()
                    if txt_err:
                        stderr_tail.append(txt_err)
                        if len(stderr_tail) > 25:
                            del stderr_tail[:-25]
            except Exception:
                pass

        stderr_task = asyncio.create_task(_drain_cdx_stderr())

        try:
            if revoked_after_spawn or reply_id in self._cancelled_reply_ids:
                return TurnResult(
                    status="CANCELLED",
                    response="",
                    conversation_id=resolved_cid,
                    active_model=codex_label,
                )
            if proc.stdin is not None:
                proc.stdin.write(prompt_text.encode("utf-8"))
                await asyncio.wait_for(
                    proc.stdin.drain(),
                    timeout=max(1.0, overall_deadline - time.monotonic()),
                )
                proc.stdin.close()
            if on_started is not None:
                await on_started("▶ 已启动电脑 Codex 执行")

            assert proc.stdout is not None
            while True:
                remaining = overall_deadline - time.monotonic()
                if remaining <= 0:
                    raise asyncio.TimeoutError("Codex 执行超时")
                try:
                    raw_line = await asyncio.wait_for(proc.stdout.readline(), timeout=remaining)
                except ValueError as exc:
                    logger.warning(
                        "Codex stdout line exceeded buffer limit (%s): %s",
                        codex_cid[:8] or "new",
                        exc,
                    )
                    if proc.returncode is None:
                        try:
                            if sys.platform == "win32" and proc.pid:
                                await asyncio.to_thread(_kill_process_tree_win32, proc.pid)
                            else:
                                proc.kill()
                            await asyncio.wait_for(proc.wait(), timeout=2.0)
                        except Exception:
                            pass
                    return TurnResult(
                        status="ERROR",
                        response="\n\n".join(emitted_blocks),
                        conversation_id=resolved_cid,
                        active_model="Codex 电脑端",
                        error="Codex 单行输出超过 10MB 安全上限，已安全终止该轮执行",
                    )
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                ev_type = str(ev.get("type") or "")
                if ev_type == "thread.started":
                    turn_accepted = True
                    if ev.get("thread_id"):
                        resolved_cid = str(ev["thread_id"])
                elif ev_type.startswith("item.") or ev_type.startswith("turn."):
                    turn_accepted = True
                item = ev.get("item") if isinstance(ev.get("item"), dict) else {}
                itype = str(item.get("type") or "")
                if ev_type in {"turn.failed", "error"} or (ev_type == "item.completed" and itype == "error"):
                    saw_failure_event = True
                    err_obj = ev.get("error") if isinstance(ev.get("error"), dict) else {}
                    candidate_err = (
                        str(err_obj.get("message") or "")
                        or str(ev.get("message") or "")
                        or str(item.get("message") or "")
                        or str(item.get("text") or "")
                    ).strip()
                    if candidate_err:
                        stream_error_msg = candidate_err
                if ev_type in {"item.started", "item.updated"} and itype in {"command_execution", "mcp_tool_call"}:
                    await on_tool(itype)
                elif ev_type == "item.completed" and itype == "agent_message":
                    txt = str(item.get("text") or "").strip()
                    if txt:
                        prefix = "\n\n" if emitted_blocks else ""
                        emitted_blocks.append(txt)
                        await on_delta(prefix + txt)

            rc = await asyncio.wait_for(proc.wait(), timeout=15.0)
            if reply_id in self._cancelled_reply_ids:
                return TurnResult(
                    status="CANCELLED",
                    response="\n\n".join(emitted_blocks),
                    conversation_id=resolved_cid,
                    active_model=codex_label,
                )

            final_txt = "\n\n".join(emitted_blocks).strip()
            if last_msg_file.is_file():
                file_txt = (await asyncio.to_thread(last_msg_file.read_text, "utf-8", "replace")).strip()
                if file_txt:
                    final_txt = file_txt

            if rc != 0 or saw_failure_event:
                if turn_accepted or final_txt:
                    err_hint = (
                        stream_error_msg
                        or (stderr_tail[-1] if stderr_tail else f"Codex 进程异常退出 (exit={rc})")
                    )
                    return TurnResult(
                        status="ERROR",
                        response=final_txt,
                        conversation_id=resolved_cid,
                        active_model=codex_label,
                        error=err_hint,
                    )
                return None

            if resolved_cid:
                sig = await asyncio.to_thread(
                    get_transcript_signature,
                    resolved_cid,
                    "codex",
                    self.ide_store_dir,
                    self.cli_store_dir,
                    self.codex_store_dir,
                )
                self._ide_watch_sig = ("codex", resolved_cid, sig[0], sig[1])
            return TurnResult(
                status="SUCCESS",
                response=final_txt,
                conversation_id=resolved_cid,
                active_model=codex_label,
            )
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            if turn_accepted or emitted_blocks:
                return TurnResult(
                    status="TIMEOUT",
                    response="\n\n".join(emitted_blocks),
                    conversation_id=resolved_cid,
                    active_model=codex_label,
                    error="电脑端 Codex 会话执行超时，已安全中断（未重复重投）。",
                )
            return None
        except Exception as exc:
            logger.info("Codex CLI turn error (%s): %s", codex_cid[:8], exc)
            if turn_accepted or emitted_blocks:
                return TurnResult(
                    status="ERROR",
                    response="\n\n".join(emitted_blocks),
                    conversation_id=resolved_cid,
                    active_model=codex_label,
                    error=f"Codex 会话中断：{exc}",
                )
            return None
        finally:
            with self._revoke_exec_lock:
                if self._slot_codex_procs.get(chat_slot) is proc:
                    self._slot_codex_procs.pop(chat_slot, None)
                    self._exec_epoch_map("_slot_codex_proc_epochs").pop(chat_slot, None)
            if proc.returncode is None:
                try:
                    if proc.pid:
                        await asyncio.to_thread(kill_pid_tree_sync, proc.pid)
                    else:
                        proc.kill()
                    await asyncio.wait_for(proc.wait(), timeout=2.0)
                except Exception:
                    pass
            stderr_task.cancel()
            try:
                await stderr_task
            except BaseException:
                pass
            try:
                if last_msg_file.is_file():
                    last_msg_file.unlink()
            except OSError:
                pass

    async def _try_run_ecosystem_agent_turn(
        self,
        *,
        chat_slot: str,
        store: str,
        conv_id: str,
        workspace: Path,
        prompt_text: str,
        conn_epoch: int,
        conn_sid: str = "",
        session_exp_ts: int = 0,
        on_delta: Callable[[str], Any],
        on_reset: Callable[[], Any],
        on_tool: Callable[[str], Any],
        on_status: Callable[[str], Any],
        on_started: Callable[[str], Any] | None = None,
        on_delivery_failed: Callable[[str], Any] | None = None,
        raw_text: str | None = None,
        attachments: list[dict[str, Any]] | None = None,
    ) -> TurnResult | None:
        spec = self.agent_registry.get_agent(store)
        if spec is None or spec.kind not in {"native_cli", "openai_api"}:
            return None
        if not spec.configured:
            if on_delivery_failed is not None:
                await on_delivery_failed(f"✗ {spec.name} 尚未配置或未就绪")
            return TurnResult(
                response="",
                status="ERROR",
                error=f"{spec.name} 尚未配置或未在本机就绪：{spec.description}",
                conversation_id=conv_id,
                active_model=spec.name,
            )

        comp_key = make_composite_slot_key(store, str(workspace), conv_id or chat_slot)
        cancel_ev = asyncio.Event()
        busy_conflict = False
        revoked_before_start = False
        with self._revoke_exec_lock:
            if (
                not self.auth.is_epoch_active(conn_epoch)
                or (conn_sid and self.auth.is_session_revoked(conn_sid))
                or (session_exp_ts > 0 and time.time() > session_exp_ts)
            ):
                revoked_before_start = True
            elif conv_id and comp_key in self._inflight_comp_keys:
                busy_conflict = True
            else:
                if conv_id:
                    self._inflight_comp_keys.add(comp_key)
                self._active_agent_cancels[chat_slot] = cancel_ev
                self._exec_epoch_map("_active_agent_cancel_epochs")[chat_slot] = conn_epoch

        if revoked_before_start:
            return TurnResult(
                response="",
                status="CANCELLED",
                error="配对已撤销",
                conversation_id=conv_id,
                active_model=spec.name,
            )
        if busy_conflict:
            if on_delivery_failed is not None:
                await on_delivery_failed(f"✗ {spec.name} 会话忙")
            return TurnResult(
                response="",
                status="ERROR",
                error=f"该 {spec.name} 会话正在另一路执行中，请稍候再试",
                conversation_id=conv_id,
                active_model=spec.name,
            )

        discovered_sid = conv_id
        had_text = {"v": False}
        started_sent = {"v": False}
        thought_state: dict[str, Any] = {"last_emit": 0.0, "buf": []}

        async def _emit_started() -> None:
            if not started_sent["v"]:
                started_sent["v"] = True
                if on_started is not None:
                    await on_started(f"▶ 已交由 {spec.name} 处理")

        async def _cb_session(new_sid: str) -> None:
            nonlocal discovered_sid
            if new_sid:
                discovered_sid = new_sid

        async def _cb_delta(d: str) -> None:
            had_text["v"] = True
            await _emit_started()
            await on_delta(d)

        async def _cb_thought(chunk: str) -> None:
            txt = (chunk or "").strip()
            if not txt:
                return
            await _emit_started()
            thought_state["buf"].append(txt)
            now_t = time.monotonic()
            if thought_state["last_emit"] == 0.0 or (now_t - thought_state["last_emit"]) >= 1.2:
                thought_state["last_emit"] = now_t
                joined = "".join(thought_state["buf"])
                if len(thought_state["buf"]) > 24:
                    thought_state["buf"] = [joined[-160:]]
                last_ln = joined.splitlines()[-1].strip() if joined.splitlines() else joined
                snippet = (last_ln[-42:] if len(last_ln) > 42 else last_ln) or "分析中"
                await on_status(f"{spec.name} 深度思考中：{snippet}")

        async def _cb_tool(tname: str, detail: str) -> None:
            await _emit_started()
            await on_status(f"{spec.name} 正在调用 {tname}...")
            await on_tool(tname)

        async def _cb_demote() -> None:
            if had_text["v"]:
                await on_reset()
                had_text["v"] = False

        async def _cb_proc_start(p: asyncio.subprocess.Process) -> None:
            with self._revoke_exec_lock:
                self._active_agent_procs[chat_slot] = p
                self._exec_epoch_map("_active_agent_proc_epochs")[chat_slot] = conn_epoch
                if (
                    not self.auth.is_epoch_active(conn_epoch)
                    or (conn_sid and self.auth.is_session_revoked(conn_sid))
                    or (session_exp_ts > 0 and time.time() > session_exp_ts)
                ):
                    cancel_ev.set()
            if not cancel_ev.is_set():
                await _emit_started()

        async def _cb_proc_done(_p: asyncio.subprocess.Process) -> None:
            with self._revoke_exec_lock:
                if self._active_agent_procs.get(chat_slot) is _p:
                    self._active_agent_procs.pop(chat_slot, None)
                    self._exec_epoch_map("_active_agent_proc_epochs").pop(chat_slot, None)

        cbs = AgentTurnCallbacks(
            on_session=_cb_session,
            on_delta=_cb_delta,
            on_thought=_cb_thought,
            on_tool=_cb_tool,
            on_demote_to_thought=_cb_demote,
            on_proc_started=_cb_proc_start,
            on_proc_finished=_cb_proc_done,
        )

        slot_ovr = str((self._slot_meta.get(chat_slot) or {}).get("model_override") or "").strip()
        eff_label = f"{spec.name} ({slot_ovr})" if slot_ovr else spec.name
        try:
            await on_status(f"正在连接 {eff_label}...")
            if spec.kind == "native_cli":
                install_info = dict(spec.internal_meta.get("install") or {})
                res: AgentRunResult = await run_cli_agent_turn(
                    store=store,
                    install_info=install_info,
                    prompt=prompt_text,
                    workspace=workspace,
                    session_id=conv_id,
                    model=slot_ovr,
                    allow_write=bool(self.config.stayy_allow_agent_write),
                    timeout_sec=float(max(30, self.config.agy_timeout_seconds)),
                    cancel_event=cancel_ev,
                    callbacks=cbs,
                )
            else:
                meta = spec.internal_meta
                effective_api_model = slot_ovr or str(meta.get("model") or "")
                api_prompt = (raw_text if raw_text is not None else prompt_text) if attachments is not None else prompt_text
                res = await run_openai_compat_turn(
                    store=store,
                    base_url=str(meta.get("base_url") or ""),
                    api_key=str(meta.get("api_key") or ""),
                    model=effective_api_model,
                    prompt=api_prompt,
                    workspace=str(workspace),
                    session_id=conv_id,
                    system_prompt=self.config.build_session_instructions(),
                    attachments=attachments,
                    runtime_dir=(self._api_sessions_dir.parent if self._api_sessions_dir is not None else self.runtime_dir),
                    allow_local_ports=self.config.stayy_allow_local_llm_ports,
                    total_timeout_sec=float(max(30, self.config.agy_timeout_seconds)),
                    cancel_event=cancel_ev,
                    callbacks=cbs,
                )
            final_sid = res.session_id or discovered_sid or conv_id
            if res.aborted:
                return TurnResult(
                    status="CANCELLED",
                    response=res.text,
                    error=res.error,
                    conversation_id=final_sid,
                    active_model=eff_label,
                )
            if not res.ok:
                if not started_sent["v"] and on_delivery_failed is not None:
                    await on_delivery_failed(f"✗ {eff_label} 启动或请求失败")
                return TurnResult(
                    status="ERROR",
                    response=res.text,
                    error=res.error,
                    conversation_id=final_sid,
                    active_model=eff_label,
                )
            await _emit_started()
            return TurnResult(
                status="SUCCESS",
                response=res.text,
                conversation_id=final_sid,
                active_model=eff_label,
            )
        finally:
            with self._revoke_exec_lock:
                if self._active_agent_cancels.get(chat_slot) is cancel_ev:
                    self._active_agent_cancels.pop(chat_slot, None)
                    self._exec_epoch_map("_active_agent_cancel_epochs").pop(chat_slot, None)
                    self._active_agent_procs.pop(chat_slot, None)
                    self._exec_epoch_map("_active_agent_proc_epochs").pop(chat_slot, None)
                self._inflight_comp_keys.discard(comp_key)

    async def _handle_chat(
        self,
        ws: ServerConnection,
        msg: dict[str, Any],
        chat_slot: str,
        *,
        conn_epoch: int = 0,
        conn_sid: str = "",
        session_exp_ts: int = 0,
    ) -> None:
        turn_epoch = conn_epoch if conn_epoch > 0 else self.auth.current_epoch()
        owner_sid = str(conn_sid or "").strip()
        owner_exp_ts = int(session_exp_ts or 0)

        def _is_turn_authorized(
            ep: int = turn_epoch, sid: str = owner_sid, exp: int = owner_exp_ts
        ) -> bool:
            if not self.auth.is_epoch_active(ep):
                return False
            if sid and self.auth.is_session_revoked(sid):
                return False
            if exp > 0 and time.time() > exp:
                return False
            return True

        if not _is_turn_authorized():
            return
        raw_text = str(msg.get("text") or "").strip()
        explicit_client_id = str(msg.get("client_id") or "").strip()
        client_id = explicit_client_id or f"u-{uuid.uuid4().hex[:10]}"
        attachments = msg.get("attachments") or []
        if not raw_text and not attachments:
            return

        now_mono = time.monotonic()
        while self._processed_client_ids:
            oldest_cid, oldest_ts = next(iter(self._processed_client_ids.items()))
            if now_mono - oldest_ts > 900.0 or len(self._processed_client_ids) > 300:
                self._processed_client_ids.pop(oldest_cid, None)
            else:
                break

        if explicit_client_id and explicit_client_id in self._processed_client_ids:
            await self._safe_send(
                ws,
                {
                    "type": "chat_ack",
                    "client_id": client_id,
                    "slot": chat_slot,
                    "stage": "duplicate_ignored",
                    "label": "✓ 已接收（防重去重）",
                },
            )
            return

        if not chat_slot or len(chat_slot) > 200 or chat_slot.startswith("-") or ".." in chat_slot or "/" in chat_slot or "\\" in chat_slot or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in chat_slot):
            await self._safe_send(
                ws,
                {"type": "toast", "level": "err", "code": "invalid_slot", "text": "非法的会话槽位标识，已拒绝执行"},
            )
            return

        if ":" in chat_slot:
            pfx_chk, rest_cid_chk = chat_slot.rsplit(":", 1)
            known_stores = self.agent_registry.all_known_chat_stores()
            if not is_safe_conv_id_segment(rest_cid_chk) or (
                pfx_chk != "new" and pfx_chk not in known_stores and chat_slot not in self._slot_meta
            ):
                await self._safe_send(
                    ws,
                    {"type": "toast", "level": "err", "code": "invalid_slot", "text": "非法的会话槽位或对话 ID，已拒绝执行"},
                )
                return

        session = self._session_for_slot(chat_slot)
        slot_meta = self._slot_meta.get(chat_slot, {})
        slot_store = str(slot_meta.get("store") or (session.linked_store if session.linked_ide_id else ""))
        slot_cid = str(slot_meta.get("conversation_id") or session.linked_ide_id or "")
        if (not slot_store or not slot_cid) and ":" in chat_slot:
            pfx, rest_cid = chat_slot.rsplit(":", 1)
            if pfx in self.agent_registry.all_known_chat_stores() and is_safe_conv_id_segment(rest_cid):
                slot_store = slot_store or pfx
                slot_cid = slot_cid or rest_cid
                self._slot_meta.setdefault(
                    chat_slot,
                    {"conversation_id": slot_cid, "title": session.active_title or "", "store": slot_store},
                )
        if slot_cid and not is_safe_conv_id_segment(slot_cid):
            await self._safe_send(
                ws,
                {"type": "toast", "level": "err", "code": "invalid_slot", "text": "非法的对话 ID，已拒绝执行"},
            )
            return
        slot_title = str(slot_meta.get("title") or session.active_title or "")

        user_entry = {
            "role": "user",
            "id": client_id,
            "text": raw_text,
            "attachments": [
                {
                    "media_id": a.get("media_id"),
                    "media_ticket": (
                        self.auth.issue_media_ticket(str(a.get("media_id") or ""))
                        if (a.get("media_id") and str(a.get("media_id")) in self._media_registry)
                        else str(a.get("media_ticket") or "")
                    ),
                    "name": a.get("name"),
                    "is_image": bool(a.get("is_image")),
                }
                for a in attachments
                if isinstance(a, dict)
            ],
            "ts": int(time.time() * 1000),
        }

        is_quick_slash = raw_text.startswith("/") and not attachments and raw_text.split()[0].lower() in {
            "/screen",
            "/shot",
            "/status",
            "/clean",
            "/model",
        }
        if is_quick_slash:
            if explicit_client_id:
                self._processed_client_ids[explicit_client_id] = now_mono
            self._append_slot_history(chat_slot, user_entry)
            if self._active_slot == chat_slot:
                await self._broadcast({"type": "user_msg", "slot": chat_slot, "item": user_entry})
            try:
                handled = await self._handle_slash_command(
                    chat_slot,
                    session,
                    raw_text,
                    turn_epoch=turn_epoch,
                    owner_sid=owner_sid,
                    session_exp_ts=owner_exp_ts,
                )
            except asyncio.CancelledError:
                if bool(getattr(self, "_shutting_down", False)) or not _is_turn_authorized():
                    raise
                await self._send_sys_reply(chat_slot, "快捷命令已取消（权限已关闭或操作中断）。", session.model or "default")
                return
            except Exception as slash_exc:
                logger.exception("Quick slash command error (%s): %s", raw_text, slash_exc)
                await self._send_sys_reply(chat_slot, f"快捷命令执行失败：{slash_exc}", session.model or "default")
                return
            if handled:
                return

        prompt_parts: list[str] = []
        if raw_text:
            prompt_parts.append(raw_text)
        resolved_attachments: list[dict[str, Any]] = []
        for att in attachments:
            if not isinstance(att, dict):
                continue
            mid = str(att.get("media_id") or "")
            local_p = self._media_registry.get(mid)
            if local_p and local_p.is_file():
                kind = "图片" if att.get("is_image") else "文件"
                prompt_parts.append(f"[用户上传了{kind} {local_p.name}，已保存在本地，可直接读取或处理: {local_p}]")
                resolved_attachments.append(
                    {
                        "media_id": mid,
                        "name": str(att.get("name") or local_p.name),
                        "is_image": bool(att.get("is_image")),
                        "path": str(local_p),
                    }
                )
            else:
                resolved_attachments.append(dict(att))
        prompt_text = "\n".join(prompt_parts).strip()
        if not prompt_text and not resolved_attachments:
            return

        delivered_client_id: str | None = None
        preset_baseline: int | None = None
        already_persisted_user = False

        # Mid-turn Steering & Follow-Up Queueing when `chat_slot` already has an active turn!
        active_inf = self._slot_inflight.get(chat_slot)
        if active_inf is not None:
            fq = self._slot_followup_queue.setdefault(chat_slot, [])
            cur_steers = int(active_inf.get("pending_steers") or 0) + len(active_inf.get("steered_ack_queue") or [])
            if len(fq) + cur_steers >= 5:
                await self._safe_send(
                    ws,
                    {
                        "type": "chat_ack",
                        "client_id": client_id,
                        "slot": chat_slot,
                        "stage": "rejected_full",
                        "label": "⚠ 引导排队已满（最多 5 条），请稍候再发",
                    },
                )
                await self._safe_send(
                    ws,
                    {"type": "toast", "level": "err", "text": "当前引导指令排队已满，请等上一步消化后再发"},
                )
                return

            if explicit_client_id:
                self._processed_client_ids[explicit_client_id] = now_mono

            # Branch A: Live mid-turn steering directly into PC Antigravity IDE window (`slot_store == 'ide'`)
            if slot_store == "ide" and slot_cid and self._pc_window_sender is not None:
                self._append_slot_history(chat_slot, user_entry)
                if self._active_slot == chat_slot:
                    await self._broadcast({"type": "user_msg", "slot": chat_slot, "item": user_entry})
                await self._broadcast(
                    {
                        "type": "chat_ack",
                        "client_id": client_id,
                        "slot": chat_slot,
                        "stage": "gateway_accepted",
                        "label": "⚡ 正在向电脑窗口注入引导指令...",
                    }
                )
                ide_root_st = self.ide_store_dir if self.ide_store_dir is not None else _default_ide_dir()
                pre_snap_st = await asyncio.to_thread(read_ide_live_turn_snapshot, ide_root_st, slot_cid, 10**9)
                active_inf["pending_steers"] = int(active_inf.get("pending_steers") or 0) + 1
                try:
                    delivered_st, note_st = await asyncio.to_thread(
                        self._pc_window_sender, slot_cid, slot_title, prompt_text
                    )
                finally:
                    active_inf["pending_steers"] = max(0, int(active_inf.get("pending_steers") or 1) - 1)

                if not delivered_st:
                    self._remove_slot_local_turn(chat_slot, client_id)
                    await self._broadcast(
                        {
                            "type": "chat_ack",
                            "client_id": client_id,
                            "slot": chat_slot,
                            "stage": "delivery_failed",
                            "label": "✗ 引导指令未送达电脑窗口（可点重填）",
                        }
                    )
                    await self._safe_send(
                        ws, {"type": "toast", "level": "err", "text": f"引导指令未能送达电脑窗口：{note_st}"}
                    )
                    return

                if not _is_turn_authorized():
                    self._remove_slot_local_turn(chat_slot, client_id)
                    return

                self._remove_slot_local_turn(chat_slot, client_id)
                if self._slot_inflight.get(chat_slot) is active_inf:
                    active_inf.setdefault("steered_ack_queue", []).append(
                        {"client_id": client_id, "sent_mono": time.monotonic()}
                    )
                    active_inf["last_steer_mono"] = time.monotonic()
                    await self._broadcast(
                        {
                            "type": "chat_ack",
                            "client_id": client_id,
                            "slot": chat_slot,
                            "stage": "delivered_pc",
                            "label": "⚡ 已送达电脑端，本步完成后无缝继续",
                        }
                    )
                    await self._safe_send(
                        ws,
                        {"type": "toast", "level": "info", "text": "⚡ 引导指令已送达电脑窗口，无需中断直接继续"},
                    )
                    return

                # Previous turn finished right while we were pasting `prompt_text` into IDE -> seamlessly track the new turn!
                if chat_slot not in self._slot_inflight and _is_turn_authorized():
                    delivered_client_id = client_id
                    already_persisted_user = True
                    preset_baseline = int(pre_snap_st.get("total_lines") or 0)
                else:
                    return
            else:
                # Branch B: Codex / CLI subprocess (`stdin` closed) -> FIFO queue for automatic immediate continuation!
                if not _is_turn_authorized():
                    return
                self._append_slot_history(chat_slot, user_entry)
                fq.append(
                    {
                        "raw_text": raw_text,
                        "attachments": attachments,
                        "resolved_attachments": resolved_attachments,
                        "prompt_text": prompt_text,
                        "user_entry": user_entry,
                        "client_id": client_id,
                        "owner_epoch": turn_epoch,
                        "owner_sid": owner_sid,
                        "owner_exp_ts": owner_exp_ts,
                    }
                )
                if self._active_slot == chat_slot:
                    await self._broadcast({"type": "user_msg", "slot": chat_slot, "item": user_entry})
                await self._broadcast(
                    {
                        "type": "chat_ack",
                        "client_id": client_id,
                        "slot": chat_slot,
                        "stage": "queued_followup",
                        "label": "⏳ 已排队，当前轮结束后自动继续",
                    }
                )
                await self._safe_send(
                    ws,
                    {"type": "toast", "level": "info", "text": "⏳ 当前对话正在执行中，已将引导指令排入队列自动续跑"},
                )
                return

        if explicit_client_id and explicit_client_id not in self._processed_client_ids:
            self._processed_client_ids[explicit_client_id] = now_mono

        if not already_persisted_user and raw_text.startswith("/") and not attachments:
            self._append_slot_history(chat_slot, user_entry)
            if self._active_slot == chat_slot:
                await self._broadcast({"type": "user_msg", "slot": chat_slot, "item": user_entry})
            try:
                handled = await self._handle_slash_command(
                    chat_slot,
                    session,
                    raw_text,
                    turn_epoch=turn_epoch,
                    owner_sid=owner_sid,
                    session_exp_ts=owner_exp_ts,
                )
            except asyncio.CancelledError:
                if bool(getattr(self, "_shutting_down", False)) or not _is_turn_authorized():
                    raise
                await self._send_sys_reply(chat_slot, "命令已取消（权限已关闭或操作中断）。", session.model or "default")
                return
            except Exception as slash_exc:
                logger.exception("Slash command error (%s): %s", raw_text, slash_exc)
                await self._send_sys_reply(chat_slot, f"命令执行失败：{slash_exc}", session.model or "default")
                return
            if handled:
                return

        was_brand_new = not bool(slot_cid)
        prev_owned_inf: dict[str, Any] | None = None
        while True:
            if not _is_turn_authorized(turn_epoch, owner_sid, owner_exp_ts):
                if prev_owned_inf is not None and self._slot_inflight.get(chat_slot) is prev_owned_inf:
                    self._slot_inflight.pop(chat_slot, None)
                break
            # Atomically claim `self._slot_inflight[chat_slot]` BEFORE the first `await` so concurrent sends cannot slip in!
            slot_meta = self._slot_meta.get(chat_slot, {})
            slot_store = str(slot_meta.get("store") or (session.linked_store if session.linked_ide_id else ""))
            slot_cid = str(slot_meta.get("conversation_id") or session.linked_ide_id or "")
            slot_title = str(slot_meta.get("title") or session.active_title or "")

            reply_id = f"a-{uuid.uuid4().hex[:10]}"
            initial_model_label = self._display_model_for_store(
                slot_store,
                session.model or "default",
                override=str(slot_meta.get("model_override") or ""),
            )
            inflight_state: dict[str, Any] = {
                "msg_id": reply_id,
                "slot": chat_slot,
                "auth_epoch": turn_epoch,
                "owner_sid": owner_sid,
                "owner_exp_ts": owner_exp_ts,
                "model": initial_model_label,
                "text": "",
                "status": "正在思考...",
                "steps": [],
                "started_ms": int(time.time() * 1000),
            }
            self._slot_inflight[chat_slot] = inflight_state
            prev_owned_inf = inflight_state

            def _owns_turn(
                inf_obj: dict[str, Any] = inflight_state,
                cur_sid: str = owner_sid,
                cur_exp: int = owner_exp_ts,
            ) -> bool:
                return (
                    _is_turn_authorized(turn_epoch, cur_sid, cur_exp)
                    and self._slot_inflight.get(chat_slot) is inf_obj
                )

            try:
                if not already_persisted_user and not (raw_text.startswith("/") and not attachments):
                    self._append_slot_history(chat_slot, user_entry)
            except Exception:
                if self._slot_inflight.get(chat_slot) is inflight_state:
                    self._slot_inflight.pop(chat_slot, None)
                raise

            turn_start_sec = time.time()
            partial_before_finish = ""
            pc_direct_persisted = False
            extra_pc_images: list[Path] = []
            result: TurnResult | None = None

            async def _on_delta(delta: str, inf_obj: dict[str, Any] = inflight_state, cur_rid: str = reply_id) -> None:
                if not _owns_turn(inf_obj):
                    return
                cur_mid = str(inf_obj.get("msg_id") or cur_rid)
                inf_obj["text"] = str(inf_obj.get("text") or "") + delta
                inf_obj["status"] = ""
                if self._active_slot == chat_slot and _owns_turn(inf_obj):
                    await self._broadcast(
                        {"type": "stream_delta", "slot": chat_slot, "msg_id": cur_mid, "delta": delta}
                    )

            async def _on_reset(inf_obj: dict[str, Any] = inflight_state, cur_rid: str = reply_id) -> None:
                if not _owns_turn(inf_obj):
                    return
                cur_mid = str(inf_obj.get("msg_id") or cur_rid)
                inf_obj["text"] = ""
                if self._active_slot == chat_slot and _owns_turn(inf_obj):
                    await self._broadcast({"type": "stream_reset", "slot": chat_slot, "msg_id": cur_mid})

            async def _on_status(status_txt: str, inf_obj: dict[str, Any] = inflight_state, cur_rid: str = reply_id) -> None:
                if not _owns_turn(inf_obj):
                    return
                cur_mid = str(inf_obj.get("msg_id") or cur_rid)
                inf_obj["status"] = status_txt
                clean_st = status_txt.strip().rstrip(".")
                if clean_st and clean_st != "正在思考":
                    steps_arr: list[str] = inf_obj.setdefault("steps", [])
                    if not steps_arr or steps_arr[-1] != clean_st:
                        if len(steps_arr) < 16:
                            steps_arr.append(clean_st)
                if self._active_slot == chat_slot and _owns_turn(inf_obj):
                    await self._broadcast(
                        {
                            "type": "stream_status",
                            "slot": chat_slot,
                            "msg_id": cur_mid,
                            "status": status_txt,
                            "steps": list(inf_obj.get("steps") or []),
                        }
                    )

            async def _on_tool(tool_name: str) -> None:
                tlow = tool_name.lower()
                if "screenshot" in tlow or "snapshot" in tlow:
                    hint = "电脑端正在截取画面..."
                elif "edit" in tlow or "write" in tlow:
                    hint = "电脑端正在修改代码..."
                elif "mcp" in tlow or "command" in tlow:
                    hint = "电脑端正在执行命令..."
                else:
                    hint = "电脑端正在检索与处理..."
                await _on_status(hint)

            emitted_ack_stages: set[str] = set()

            async def _emit_chat_ack(stage: str, label: str, *, inf_obj: dict[str, Any] = inflight_state) -> None:
                if not _owns_turn(inf_obj):
                    return
                if stage in emitted_ack_stages:
                    return
                if stage == "delivery_failed" and (
                    "delivered_pc" in emitted_ack_stages or "started_cli" in emitted_ack_stages
                ):
                    return
                emitted_ack_stages.add(stage)
                await self._broadcast(
                    {
                        "type": "chat_ack",
                        "client_id": client_id,
                        "slot": chat_slot,
                        "stage": stage,
                        "label": label,
                    }
                )

            try:
                if not already_persisted_user:
                    await _emit_chat_ack("gateway_accepted", "✓ 网关已接收")
                else:
                    await _emit_chat_ack("processing_followup", "⚡ 正在自动执行此引导指令")
                if self._active_slot == chat_slot:
                    if not already_persisted_user and not (raw_text.startswith("/") and not attachments):
                        await self._broadcast({"type": "user_msg", "slot": chat_slot, "item": user_entry})
                    await self._broadcast(
                        {
                            "type": "stream_start",
                            "slot": chat_slot,
                            "msg_id": reply_id,
                            "model": initial_model_label,
                            "slots_overview": self._build_slots_overview(),
                        }
                    )
                else:
                    await self._broadcast_slots_overview()

                # 1. Existing PC Antigravity IDE conversation -> deliver into live PC IDE window
                if slot_store == "ide" and slot_cid:
                    pc_ide_out = await self._try_run_pc_ide_window_turn(
                        chat_slot=chat_slot,
                        ide_cid=slot_cid,
                        title=slot_title,
                        prompt_text=prompt_text,
                        reply_id=reply_id,
                        inflight_state=inflight_state,
                        turn_start_sec=turn_start_sec,
                        on_delta=_on_delta,
                        on_reset=_on_reset,
                        on_tool=_on_tool,
                        on_status=_on_status,
                        on_delivered=lambda lbl: _emit_chat_ack("delivered_pc", lbl),
                        on_delivery_failed=lambda lbl: _emit_chat_ack("delivery_failed", lbl),
                        already_delivered=(delivered_client_id == client_id),
                        preset_baseline_lines=preset_baseline,
                        is_authorized=lambda ep=turn_epoch, sid=owner_sid, exp=owner_exp_ts: _is_turn_authorized(ep, sid, exp),
                    )
                    if pc_ide_out is not None:
                        result, extra_pc_images = pc_ide_out
                        pc_direct_persisted = True

                # 2. Brand-new PC Antigravity IDE conversation (tapped `+` or sent from default home screen)
                elif not slot_cid and slot_store in {"", "ide"} and self._pc_window_new_sender is not None:
                    pc_new_out = await self._try_run_pc_ide_new_chat_turn(
                        chat_slot=chat_slot,
                        session=session,
                        raw_title_seed=raw_text,
                        prompt_text=prompt_text,
                        reply_id=reply_id,
                        inflight_state=inflight_state,
                        turn_start_sec=turn_start_sec,
                        on_delta=_on_delta,
                        on_reset=_on_reset,
                        on_tool=_on_tool,
                        on_status=_on_status,
                        on_delivered=lambda lbl: _emit_chat_ack("delivered_pc", lbl),
                        on_delivery_failed=lambda lbl: _emit_chat_ack("delivery_failed", lbl),
                        is_authorized=lambda ep=turn_epoch, sid=owner_sid, exp=owner_exp_ts: _is_turn_authorized(ep, sid, exp),
                    )
                    if pc_new_out is not None:
                        result, extra_pc_images = pc_new_out
                        pc_direct_persisted = True

                # 3. Existing OR brand-new PC OpenAI Codex conversation (`slot_store == "codex"`)
                elif slot_store == "codex":
                    cdx_out = await self._try_run_codex_cli_turn(
                        chat_slot=chat_slot,
                        codex_cid=slot_cid,
                        workspace=session.workspace,
                        prompt_text=prompt_text,
                        reply_id=reply_id,
                        on_delta=_on_delta,
                        on_tool=_on_tool,
                        on_status=_on_status,
                        on_started=lambda lbl: _emit_chat_ack("started_cli", lbl),
                        model_override=str(slot_meta.get("model_override") or ""),
                        conn_epoch=turn_epoch,
                        conn_sid=owner_sid,
                        session_exp_ts=owner_exp_ts,
                    )
                    if cdx_out is not None:
                        result = cdx_out
                        pc_direct_persisted = True
                        if not slot_cid and cdx_out.conversation_id:
                            new_title = raw_text[:38] or "Codex 新对话"
                            meta_cur = self._slot_meta.setdefault(chat_slot, {})
                            meta_cur["conversation_id"] = cdx_out.conversation_id
                            meta_cur["store"] = "codex"
                            meta_cur["title"] = new_title
                            session.linked_ide_id = cdx_out.conversation_id
                            session.linked_store = "codex"
                            session.active_title = new_title
                            if self._active_slot == chat_slot:
                                await self._broadcast(
                                    {
                                        "type": "meta_update",
                                        "slot": chat_slot,
                                        "model": cdx_out.active_model or "Codex 电脑端",
                                        "workspace": str(session.workspace),
                                        "active_conversation_id": cdx_out.conversation_id,
                                        "active_title": new_title,
                                        "active_store": "codex",
                                        "busy": True,
                                    }
                                )

                # 3b. Plugin Ecosystem Multi-Agents (`dsh`, `workbuddy`, `copilot`, `doubao_api`, `deepseek_api`, `ollama`, `api:*`)
                elif slot_store and slot_store not in {"ide", "codex", "cli"}:
                    eff_epoch = turn_epoch
                    eco_out = await self._try_run_ecosystem_agent_turn(
                        chat_slot=chat_slot,
                        store=slot_store,
                        conv_id=slot_cid,
                        workspace=session.workspace,
                        prompt_text=prompt_text,
                        conn_epoch=eff_epoch,
                        conn_sid=owner_sid,
                        session_exp_ts=owner_exp_ts,
                        on_delta=_on_delta,
                        on_reset=_on_reset,
                        on_tool=_on_tool,
                        on_status=_on_status,
                        on_started=lambda lbl: _emit_chat_ack("started_cli", lbl),
                        on_delivery_failed=lambda lbl: _emit_chat_ack("delivery_failed", lbl),
                        raw_text=raw_text,
                        attachments=resolved_attachments,
                    )
                    if eco_out is None:
                        await _emit_chat_ack("delivery_failed", f"✗ 未找到 AI 代理：{slot_store}")
                        result = TurnResult(
                            response="",
                            status="ERROR",
                            error=f"未找到已注册的 AI 代理：{slot_store}",
                            conversation_id=slot_cid,
                            active_model=slot_store,
                        )
                    else:
                        result = eco_out
                        pc_direct_persisted = slot_store not in {"dsh", "copilot"}
                        if eco_out.conversation_id and (not slot_cid or slot_cid != eco_out.conversation_id):
                            ag_label = eco_out.active_model or slot_store
                            new_title = raw_text[:38] or f"{ag_label} 对话"
                            meta_cur = self._slot_meta.setdefault(chat_slot, {})
                            meta_cur["conversation_id"] = eco_out.conversation_id
                            meta_cur["store"] = slot_store
                            meta_cur["title"] = new_title
                            session.linked_ide_id = eco_out.conversation_id
                            session.linked_store = slot_store
                            session.active_title = new_title
                            if self._active_slot == chat_slot:
                                await self._broadcast(
                                    {
                                        "type": "meta_update",
                                        "slot": chat_slot,
                                        "model": ag_label,
                                        "workspace": str(session.workspace),
                                        "active_conversation_id": eco_out.conversation_id,
                                        "active_title": new_title,
                                        "active_store": slot_store,
                                        "busy": True,
                                    }
                                )

                # 4. Fallback to standalone `agy.exe` session when in a mobile/CLI chat or when PC desktop app is closed
                if result is None:
                    final_mid_chk = str(inflight_state.get("msg_id") or reply_id)
                    if final_mid_chk in self._cancelled_reply_ids or reply_id in self._cancelled_reply_ids:
                        result = TurnResult(
                            status="CANCELLED",
                            response=str(inflight_state.get("text") or ""),
                            active_model=initial_model_label,
                        )
                    else:
                        if slot_store in {"ide", "codex"} and (self._pc_window_sender is not None or slot_store == "codex"):
                            await _on_status("桌面窗口未就绪，已切换后台引擎接力处理...")
                        await _emit_chat_ack("started_cli", "▶ 已启动后台引擎执行")
                        result = await session.ask(
                            prompt_text,
                            on_delay_notice=None,
                            on_stream_delta=_on_delta,
                            on_stream_reset=_on_reset,
                            on_tool_start=_on_tool,
                        )
            except asyncio.CancelledError:
                final_mid_chk = str(inflight_state.get("msg_id") or reply_id)
                if final_mid_chk not in self._cancelled_reply_ids and reply_id not in self._cancelled_reply_ids:
                    if self._slot_inflight.get(chat_slot) is inflight_state:
                        self._slot_inflight.pop(chat_slot, None)
                    raise
                result = TurnResult(
                    status="CANCELLED",
                    response=str(inflight_state.get("text") or ""),
                    active_model=initial_model_label,
                )
            except Exception as exc:
                logger.exception("Unhandled error during chat turn execution (slot=%s): %s", chat_slot, exc)
                result = TurnResult(
                    status="ERROR",
                    response=str(inflight_state.get("text") or ""),
                    error=f"执行过程发生异常：{exc}",
                    active_model=initial_model_label,
                )
            finally:
                partial_before_finish = str(inflight_state.get("text") or "")
                if (
                    self.auth.is_epoch_active(turn_epoch)
                    and not pc_direct_persisted
                    and self._pc_window_sender is None
                    and session.linked_ide_id
                    and session.conversation_id
                ):
                    map_key = f"{session.linked_store}:{session.linked_ide_id}" if session.linked_store else session.linked_ide_id
                    self._continuation_map[map_key] = session.conversation_id
                    self._continuation_map[session.linked_ide_id] = session.conversation_id
                    try:
                        await asyncio.to_thread(self._save_continuation_map)
                    except Exception as map_exc:
                        logger.warning("Failed saving continuation map: %s", map_exc)

            handed_off_next = False

            def _pop_next_authorized_followup() -> dict[str, Any] | None:
                fq_cur = self._slot_followup_queue.get(chat_slot)
                if not fq_cur:
                    return None
                while fq_cur:
                    cand = fq_cur.pop(0)
                    c_ep = int(cand["owner_epoch"]) if "owner_epoch" in cand else turn_epoch
                    c_sid = str(cand.get("owner_sid") or "") if "owner_sid" in cand else ""
                    c_exp = int(cand.get("owner_exp_ts") or 0) if "owner_exp_ts" in cand else 0
                    if _is_turn_authorized(c_ep, c_sid, c_exp):
                        if not fq_cur:
                            self._slot_followup_queue.pop(chat_slot, None)
                        return cand
                self._slot_followup_queue.pop(chat_slot, None)
                return None

            def _apply_followup_handoff(nxt_item: dict[str, Any]) -> bool:
                nonlocal turn_epoch, owner_sid, owner_exp_ts
                nonlocal raw_text, attachments, resolved_attachments, prompt_text, user_entry, client_id
                nonlocal already_persisted_user, delivered_client_id, preset_baseline, was_brand_new, handed_off_next
                cur_owner = self._slot_inflight.get(chat_slot)
                if cur_owner is not None and cur_owner is not inflight_state:
                    # Another active turn already claimed this slot; preserve `nxt_item` at front of queue.
                    self._slot_followup_queue.setdefault(chat_slot, []).insert(0, nxt_item)
                    return False
                nxt_ep = int(nxt_item["owner_epoch"]) if "owner_epoch" in nxt_item else turn_epoch
                nxt_sid = str(nxt_item.get("owner_sid") or "") if "owner_sid" in nxt_item else ""
                nxt_exp = int(nxt_item.get("owner_exp_ts") or 0) if "owner_exp_ts" in nxt_item else 0
                if not _is_turn_authorized(nxt_ep, nxt_sid, nxt_exp):
                    return False
                turn_epoch = nxt_ep
                owner_sid = nxt_sid
                owner_exp_ts = nxt_exp
                raw_text = str(nxt_item["raw_text"])
                attachments = nxt_item["attachments"]
                resolved_attachments = list(nxt_item.get("resolved_attachments") or [])
                prompt_text = str(nxt_item["prompt_text"])
                user_entry = nxt_item["user_entry"]
                client_id = str(nxt_item["client_id"])
                already_persisted_user = True
                delivered_client_id = None
                preset_baseline = None
                was_brand_new = False
                handed_off_next = True
                return True

            def _try_handoff_remaining_authorized() -> bool:
                while True:
                    cand = _pop_next_authorized_followup()
                    if cand is None:
                        return False
                    if _apply_followup_handoff(cand):
                        return True
                    # If slot was already claimed by another active turn, cand was re-queued -> stop here.
                    cur_owner = self._slot_inflight.get(chat_slot)
                    if cur_owner is not None and cur_owner is not inflight_state:
                        return False

            try:
                final_reply_id = str(inflight_state.get("msg_id") or reply_id)
                was_user_cancelled = final_reply_id in self._cancelled_reply_ids or reply_id in self._cancelled_reply_ids
                self._cancelled_reply_ids.discard(final_reply_id)
                self._cancelled_reply_ids.discard(reply_id)

                if not _is_turn_authorized(turn_epoch, owner_sid, owner_exp_ts):
                    logger.info("Discarding stale post-revocation turn output for slot=%s (epoch=%d)", chat_slot, turn_epoch)
                    if _try_handoff_remaining_authorized():
                        continue
                    break

                if result.status == "SUCCESS":
                    clean_text, img_paths, file_paths = extract_pwa_media_and_text(result.response or "")
                    if result.switched_from_model and result.active_model:
                        note = f"（注：{result.switched_from_model} 额度已满，已自动切到 {result.active_model}）"
                        clean_text = f"{clean_text}\n\n{note}" if clean_text else note
                elif was_user_cancelled or result.status == "CANCELLED":
                    clean_resp, img_paths, file_paths = extract_pwa_media_and_text(result.response or partial_before_finish)
                    clean_text = f"{clean_resp}\n\n⏹ 已停止生成。".strip() if clean_resp else "⏹ 已停止生成。"
                else:
                    clean_resp, img_paths, file_paths = extract_pwa_media_and_text(result.response or partial_before_finish)
                    err = result.error or f"执行未成功 ({result.status})"
                    clean_text = f"{clean_resp}\n\n刚才这步出了点状况：\n{err}".strip()

                for ep in extra_pc_images:
                    if ep not in img_paths and is_safe_outbound_file(ep, image_only=True):
                        img_paths.append(ep)

                if pc_direct_persisted:
                    # Turn was written directly into the PC IDE / Codex / WorkBuddy / API transcript — avoid duplicating in `_slot_local_turns`!
                    self._remove_slot_local_turn(chat_slot, client_id)
                elif slot_store in {"", "cli"}:
                    cli_root = self.cli_store_dir if self.cli_store_dir is not None else _default_cli_dir()
                    harvested = await asyncio.to_thread(
                        harvest_recent_cli_turn_images,
                        cli_root,
                        result.conversation_id or session.conversation_id,
                        turn_start_sec,
                    )
                    for hp in harvested:
                        if hp not in img_paths:
                            img_paths.append(hp)

                if result.status == "SUCCESS" and not clean_text and not img_paths and not file_paths:
                    clean_text = "已完成。"

                # Update slot metadata if this was a brand-new conversation that just received a CLI ID
                default_slot_key = wp_attr("DEFAULT_SLOT_KEY", DEFAULT_SLOT_KEY)
                if chat_slot.startswith("new:") or chat_slot == default_slot_key:
                    if session.conversation_id:
                        meta_cur = self._slot_meta.setdefault(chat_slot, {})
                        if not meta_cur.get("conversation_id"):
                            meta_cur["conversation_id"] = session.conversation_id
                            meta_cur["store"] = "cli"
                            meta_cur["title"] = raw_text[:36] or "新对话"

                img_items = [self._media_ref(p, name=p.name) for p in img_paths]
                file_items = [
                    self._media_ref(p, name=p.name, size=self._safe_file_size(p))
                    for p in file_paths
                ]

                if not _is_turn_authorized(turn_epoch, owner_sid, owner_exp_ts):
                    if _try_handoff_remaining_authorized():
                        continue
                    break

                assistant_entry = {
                    "role": "assistant",
                    "id": final_reply_id,
                    "text": clean_text,
                    "images": img_items,
                    "files": file_items,
                    "steps": list(inflight_state.get("steps") or []),
                    "duration_sec": max(1, int(round(time.time() - turn_start_sec))),
                    "model": result.active_model or session.model or "default",
                    "ts": int(time.time() * 1000),
                }
                self._append_slot_history(chat_slot, assistant_entry, persist_local=not pc_direct_persisted)
                turn_elapsed_sec = max(0.0, time.time() - turn_start_sec)
                if (
                    self.bark_notifier.enabled
                    and result.status == "SUCCESS"
                    and self.config.notify_min_turn_seconds > 0
                    and turn_elapsed_sec >= float(self.config.notify_min_turn_seconds)
                ):
                    try:
                        await asyncio.to_thread(
                            self.bark_notifier.notify_for_events,
                            [f"done:{chat_slot}:{final_reply_id}"],
                            kind="turn_done",
                        )
                    except Exception:
                        pass
                if not pc_direct_persisted and slot_store in {"dsh", "copilot"}:
                    meta_sync = self._slot_meta.get(chat_slot, {})
                    canon_cid = str(result.conversation_id or meta_sync.get("conversation_id") or "")
                    canon_slot = f"{slot_store}:{canon_cid}" if canon_cid else ""
                    if canon_slot and canon_slot != chat_slot:
                        loc_canon = self._slot_local_turns.setdefault(canon_slot, [])
                        _extend_deduplicated_turns(loc_canon, list(self._slot_local_turns.get(chat_slot) or []))
                        self._slot_local_turns[canon_slot] = loc_canon[-100:]

                # Atomically drop stale queued items & resolve next authorized follow-up BEFORE releasing inflight or sending `stream_end`!
                if was_user_cancelled or result.status == "CANCELLED":
                    self._slot_followup_queue.pop(chat_slot, None)
                    next_item: dict[str, Any] | None = None
                else:
                    next_item = _pop_next_authorized_followup()

                if not _is_turn_authorized(turn_epoch, owner_sid, owner_exp_ts):
                    if next_item is not None and _apply_followup_handoff(next_item):
                        continue
                    if _try_handoff_remaining_authorized():
                        continue
                    break

                has_next_queued = next_item is not None
                should_refresh_conv_list = False
                if not has_next_queued and self._slot_inflight.get(chat_slot) is inflight_state:
                    self._slot_inflight.pop(chat_slot, None)
                    if was_brand_new and self._clients:
                        was_brand_new = False
                        should_refresh_conv_list = True

                if self._active_slot == chat_slot:
                    await self._broadcast(
                        {
                            "type": "stream_end",
                            "slot": chat_slot,
                            "item": assistant_entry,
                            "keep_busy": has_next_queued,
                            "slots_overview": self._build_slots_overview(),
                        }
                    )
                else:
                    meta_done = self._slot_meta.get(chat_slot, {})
                    done_title = meta_done.get("title") or "后台会话"
                    self._unread_slots[chat_slot] = {
                        "slot": chat_slot,
                        "conversation_id": str(meta_done.get("conversation_id") or result.conversation_id or ""),
                        "store": str(meta_done.get("store") or "cli"),
                        "title": done_title,
                        "preview": clean_text[:60],
                        "ts": int(time.time() * 1000),
                    }
                    await self._broadcast_slots_overview()
                    await self._broadcast(
                        {
                            "type": "toast",
                            "level": "info",
                            "text": f"✓ 「{done_title[:18]}」已完成回复",
                        }
                    )

                if should_refresh_conv_list:
                    try:
                        await self._broadcast_conversations_list()
                    except Exception:
                        pass

                if next_item is not None:
                    if _apply_followup_handoff(next_item):
                        continue
                    if _try_handoff_remaining_authorized():
                        continue
                    # `next_item` expired/revoked during broadcast await -> clear busy state cleanly
                    if self._slot_inflight.get(chat_slot) is inflight_state:
                        self._slot_inflight.pop(chat_slot, None)
                    await self._broadcast_slots_overview()
                    if self._active_slot == chat_slot:
                        meta_cur_idle = self._slot_meta.get(chat_slot, {})
                        await self._broadcast(
                            {
                                "type": "meta_update",
                                "slot": chat_slot,
                                "model": result.active_model or session.model or "default",
                                "workspace": str(session.workspace),
                                "active_conversation_id": str(meta_cur_idle.get("conversation_id") or ""),
                                "active_title": str(meta_cur_idle.get("title") or ""),
                                "active_store": str(meta_cur_idle.get("store") or ""),
                                "busy": False,
                            }
                        )
                    break
                break
            except Exception as post_exc:
                logger.exception("Unhandled post-turn error (slot=%s): %s", chat_slot, post_exc)
                if self._slot_inflight.get(chat_slot) is inflight_state:
                    self._slot_inflight.pop(chat_slot, None)
                if _is_turn_authorized(turn_epoch, owner_sid, owner_exp_ts):
                    if self._active_slot == chat_slot:
                        err_entry = {
                            "role": "assistant",
                            "id": f"e-{uuid.uuid4().hex[:8]}",
                            "text": f"消息后处理出错：{post_exc}",
                            "images": [],
                            "files": [],
                            "model": initial_model_label,
                            "ts": int(time.time() * 1000),
                        }
                        await self._broadcast(
                            {
                                "type": "stream_end",
                                "slot": chat_slot,
                                "item": err_entry,
                                "keep_busy": False,
                                "slots_overview": self._build_slots_overview(),
                            }
                        )
                    else:
                        await self._broadcast_slots_overview()
                break
            finally:
                self._cancelled_reply_ids.discard(reply_id)
                cur_mid = str(inflight_state.get("msg_id") or "")
                if cur_mid:
                    self._cancelled_reply_ids.discard(cur_mid)
                if len(self._cancelled_reply_ids) > 512:
                    drop_cnt = len(self._cancelled_reply_ids) - 256
                    for old_id in list(self._cancelled_reply_ids)[:drop_cnt]:
                        self._cancelled_reply_ids.discard(old_id)
                if not handed_off_next and self._slot_inflight.get(chat_slot) is inflight_state:
                    self._slot_inflight.pop(chat_slot, None)
                if hasattr(self, "_prune_inactive_slots"):
                    self._prune_inactive_slots()

    async def _send_sys_reply(
        self, slot_key: str, text: str, model: str = "", images: list[dict] | None = None
    ) -> None:
        entry = {
            "role": "assistant",
            "id": f"s-{uuid.uuid4().hex[:10]}",
            "text": text,
            "images": images or [],
            "files": [],
            "model": model,
            "ts": int(time.time() * 1000),
        }
        self._append_slot_history(slot_key, entry)
        if self._active_slot == slot_key:
            await self._broadcast({"type": "stream_end", "slot": slot_key, "item": entry})

    async def _handle_slash_command(
        self,
        slot_key: str,
        session: AgySession,
        raw_text: str,
        *,
        turn_epoch: int = 0,
        owner_sid: str = "",
        session_exp_ts: int = 0,
    ) -> bool:
        parts = raw_text.strip().split(maxsplit=1)
        cmd = parts[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""
        slot_meta = self._slot_meta.get(slot_key, {})
        slot_store = str(slot_meta.get("store") or (session.linked_store if session.linked_ide_id else ""))
        cur_ovr = str(slot_meta.get("model_override") or "").strip()
        cur_model_label = self._display_model_for_store(slot_store, session.model or "default", override=cur_ovr)

        if cmd in {"/screen", "/shot"}:
            desk_gen_before, desk_ok = self.execution_guard.capture_desktop_generation()
            if not desk_ok or not self._build_capabilities()["remote_desktop"]["enabled"]:
                await self._send_sys_reply(slot_key, "当前主机未启用远程桌面截屏权限。", cur_model_label)
                return True
            inbox_dir = wp_attr("PROJECT_INBOX_DIR", PROJECT_INBOX_DIR)
            cur_task = asyncio.current_task()
            if cur_task is not None:
                self._pending_frame_tasks[cur_task] = desk_gen_before
            try:
                shot = await asyncio.to_thread(self._screen_capturer, inbox_dir, 1440, 80)
            finally:
                if cur_task is not None:
                    self._pending_frame_tasks.pop(cur_task, None)
            with self._remote_desktop_guard_lock:
                still_allowed = (
                    self.execution_guard._is_desktop_enabled_fast()
                    and int(getattr(self, "_remote_desktop_gen", 0)) == int(desk_gen_before)
                    and (turn_epoch == 0 or self.auth.is_epoch_active(turn_epoch))
                    and (not owner_sid or not self.auth.is_session_revoked(owner_sid))
                    and (session_exp_ts <= 0 or time.time() <= session_exp_ts)
                )
            if not still_allowed:
                try:
                    if shot and shot.is_file():
                        shot.unlink(missing_ok=True)
                except OSError:
                    pass
                await self._send_sys_reply(slot_key, "远程桌面截屏权限已关闭或会话已变化，已丢弃在途截图。", cur_model_label)
                return True
            await self._send_sys_reply(
                slot_key,
                "当前电脑桌面截图：",
                cur_model_label,
                images=[self._media_ref(shot, name=shot.name)],
            )
            return True

        if cmd in {"/new", "/reset"}:
            prev_store = str(self._slot_meta.get(slot_key, {}).get("store") or "")
            if not prev_store and self._pc_window_new_sender is not None:
                prev_store = "ide"
            self._nav_seq += 1
            nav_token = self._nav_seq
            new_slot = f"new:{uuid.uuid4().hex[:8]}"
            new_sess = self._session_for_slot(new_slot)
            await new_sess.start_new_conversation(workspace=str(session.workspace))
            if nav_token != self._nav_seq:
                return True
            if prev_store not in {"", "ide", "cli"}:
                await new_sess.attach_ide_conversation(
                    "",
                    handoff_context="",
                    workspace=str(session.workspace),
                    title="Stayy",
                    store=prev_store,
                )
                if nav_token != self._nav_seq:
                    return True
            self._active_slot = new_slot
            self._slot_history[new_slot] = []
            self._slot_meta[new_slot] = {"conversation_id": "", "title": "Stayy", "store": prev_store}
            if hasattr(self, "_prune_inactive_slots"):
                self._prune_inactive_slots()
            self._ide_watch_sig = ("", "", 0, 0)
            if hasattr(self, "_invalidate_conversations_list_cache"):
                self._invalidate_conversations_list_cache()
            await self._broadcast(
                {
                    "type": "clear_history",
                    "server_boot_id": self._server_boot_id,
                    "nav_seq": nav_token,
                    "slot": new_slot,
                    "target_store": prev_store,
                }
            )
            await self._broadcast_slots_overview()
            await self._broadcast(
                {
                    "type": "meta_update",
                    "slot": new_slot,
                    "model": self._display_model_for_store(prev_store, new_sess.model or "default"),
                    "workspace": str(new_sess.workspace),
                    "active_conversation_id": "",
                    "active_title": "Stayy",
                    "active_store": prev_store,
                    "busy": False,
                }
            )
            return True

        if cmd == "/model":
            if slot_store == "ide" or (not slot_store and self._pc_window_new_sender is not None and not str(slot_meta.get("conversation_id") or session.linked_ide_id or "")):
                await self._send_sys_reply(
                    slot_key,
                    "当前会话运行在 Antigravity 电脑端窗口，无法通过 `/model` 远程切换桌面端模型。\n请在电脑端 Antigravity 窗口左下角选择模型，或切换为「远程后台 / Codex / API」会话后再试。",
                    cur_model_label,
                )
                return True

            if arg and (
                len(arg) > 128
                or arg.startswith("-")
                or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in arg)
            ):
                await self._send_sys_reply(slot_key, "模型名称格式无效，已保持原配置不变。", cur_model_label)
                return True

            if slot_store in {"", "cli"}:
                if not arg:
                    chain = " -> ".join(session.failover_pool.models[:5])
                    await self._send_sys_reply(
                        slot_key,
                        f"当前模型：`{session.model or '默认'}`\n容灾链：{chain}\n\n"
                        "可点击顶栏标题切换模型，或输入：`/model fast | balanced | smart | gemini`",
                        session.model,
                    )
                    return True
                target = MODEL_ALIASES.get(arg.lower(), arg)
                await session.set_model(target)
                await self._broadcast(
                    {"type": "meta_update", "slot": slot_key, "model": session.model, "workspace": str(session.workspace)}
                )
                await self._send_sys_reply(slot_key, f"已切换到 `{target}`，上下文继续保留。", session.model)
                return True

            if slot_store == "dsh":
                await self._send_sys_reply(
                    slot_key,
                    f"当前引擎 `{cur_model_label}` 使用服务端固定模型配置，暂不支持通过 `/model` 覆盖。",
                    cur_model_label,
                )
                return True

            ag_spec = self.agent_registry.get_agent(slot_store)
            cfg_model = str((ag_spec.internal_meta or {}).get("model") or "") if ag_spec is not None else ""
            if not arg:
                active_m = cur_ovr or cfg_model or "默认"
                await self._send_sys_reply(
                    slot_key,
                    f"当前引擎 `{slot_store}` 实际模型：`{active_m}`\n输入 `/model <模型名>` 可为当前会话覆盖具体模型（例如 `/model deepseek-reasoner` 或 `/model reset` 恢复默认）。",
                    cur_model_label,
                )
                return True

            if arg.lower() == "reset":
                self._slot_meta.setdefault(slot_key, {}).pop("model_override", None)
                reset_lbl = self._display_model_for_store(slot_store, session.model or "default")
                await self._broadcast(
                    {"type": "meta_update", "slot": slot_key, "model": reset_lbl, "workspace": str(session.workspace)}
                )
                await self._send_sys_reply(slot_key, f"已恢复 `{slot_store}` 默认配置模型（`{cfg_model or reset_lbl}`）。", reset_lbl)
                return True

            if arg.lower() in MODEL_ALIASES:
                await self._send_sys_reply(
                    slot_key,
                    f"预设别名 `{arg}` 仅适用于独立远程后台 (agy)，当前会话引擎为 `{slot_store}`，直接传入该别名会导致请求失败。\n请输入该引擎实际支持的模型 ID（如 `/model <model-id>`）。",
                    cur_model_label,
                )
                return True

            if len(arg) > 128 or arg.startswith("-") or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in arg):
                await self._send_sys_reply(slot_key, "模型名称格式无效，已保持原配置不变。", cur_model_label)
                return True

            self._slot_meta.setdefault(slot_key, {})["model_override"] = arg
            new_lbl = self._display_model_for_store(slot_store, session.model or "default", override=arg)
            await self._broadcast(
                {"type": "meta_update", "slot": slot_key, "model": new_lbl, "workspace": str(session.workspace)}
            )
            await self._send_sys_reply(slot_key, f"已将当前 `{slot_store}` 会话模型切换为 `{arg}`，下一条消息起生效。", new_lbl)
            return True

        if cmd == "/clean":
            targets = discover_default_cache_targets(wp_attr("PROJECT_ROOT", PROJECT_ROOT))
            rep = await asyncio.to_thread(
                run_safe_cache_cleanup, targets, force_all_expired_zero=(arg.lower() == "all")
            )
            await self._send_sys_reply(slot_key, rep.format_human(), cur_model_label)
            return True

        if cmd == "/status":
            cooling = session.failover_pool.cooldown_summary()
            cool_str = ", ".join(f"{m}({mins}m)" for m, mins in cooling) if cooling else "全部正常可用"
            await self._send_sys_reply(
                slot_key,
                f"**Stayy 状态**\n"
                f"- 当前模型：`{cur_model_label}`\n"
                f"- 额度池：{cool_str}\n"
                f"- 会话轮次：{session.num_turns}\n"
                f"- 工作目录：`{session.workspace}`",
                cur_model_label,
            )
            return True

        if cmd == "/cd" and arg:
            target_dir = Path(arg.strip("\"'"))
            if not target_dir.is_absolute():
                target_dir = session.workspace / target_dir
            try:
                await session.set_workspace(target_dir)
                await self._broadcast(
                    {
                        "type": "meta_update",
                        "slot": slot_key,
                        "model": cur_model_label,
                        "workspace": str(session.workspace),
                    }
                )
                await self._send_sys_reply(slot_key, f"已切换工作目录：\n`{session.workspace}`", cur_model_label)
            except FileNotFoundError as exc:
                await self._send_sys_reply(slot_key, str(exc), cur_model_label)
            return True

        return False
