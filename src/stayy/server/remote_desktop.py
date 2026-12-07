"""Remote desktop capability gating, input adapter, and shared live-screen coordinator mixin."""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import os
import shutil
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from websockets.asyncio.server import ServerConnection

from ..config import resolve_agy_executable
from ..conversations import _default_ide_dir
from ..desktop_stream import (
    AdaptiveStreamController,
    DesktopLatencyTracker,
    pack_binary_desktop_frame,
)
from ..desktop_tools import (
    PROJECT_INBOX_DIR,
    capture_desktop_fast_jpeg_sync,
    find_codex_cli_executable,
    sync_desktop_input_barrier,
)
from ..monitors import enumerate_monitors, resolve_monitor_target
from .compat import wp_attr
from .http_protocol import _POINTER_DESKTOP_ACTIONS

logger = logging.getLogger("stayy.web_pwa")


class RemoteDesktopMixin:
    """Provides capability toggles, live screen producer/subscriber coordination, and input gating."""

    @staticmethod
    def _build_desktop_input_adapter(
        handler: Callable[..., tuple[bool, str]],
    ) -> Callable[..., tuple[bool, str]]:
        """Inspect and strictly lock the desktop input callback signature once at registration time."""
        sig: inspect.Signature | None
        try:
            sig = inspect.signature(handler)
        except (TypeError, ValueError):
            sig = None

        def _can_bind(*args: Any, **kwargs: Any) -> bool:
            if sig is None:
                return False
            try:
                sig.bind(*args, **kwargs)
                return True
            except TypeError:
                return False

        can_strict_pointer = _can_bind(
            "click",
            0.5,
            0.5,
            "",
            "",
            monitor_id="all",
            expected_device="",
            expected_rect_sig="",
            expected_topology_sig="",
            strict_topology=True,
        )
        can_5pos = _can_bind("type_text", 0.5, 0.5, "", "x")
        can_4pos = _can_bind("key", 0.5, 0.5, "enter")

        def _invoke(
            act_kind: str,
            xr: float,
            yr: float,
            kname: str,
            txt_payload: str,
            req_mon_id: str,
            exp_device: str,
            exp_rect_sig: str,
            exp_topo_sig: str,
            is_pointer_act: bool | None = None,
        ) -> tuple[bool, str]:
            del is_pointer_act  # Derive pointer class solely from canonical action name
            norm_act = str(act_kind or "").strip().lower()
            is_ptr = norm_act in _POINTER_DESKTOP_ACTIONS
            if is_ptr:
                if not can_strict_pointer:
                    return (False, "当前桌面输入处理器未声明严格防误触签名，已拒绝远程指针操作")
                return handler(
                    norm_act,
                    xr,
                    yr,
                    kname,
                    txt_payload,
                    monitor_id=req_mon_id,
                    expected_device=exp_device,
                    expected_rect_sig=exp_rect_sig,
                    expected_topology_sig=exp_topo_sig,
                    strict_topology=True,
                )
            if can_5pos:
                return handler(norm_act, xr, yr, kname, txt_payload)
            if norm_act != "type_text" and can_4pos:
                return handler(norm_act, xr, yr, kname)
            return (False, "当前桌面输入处理器不支持该动作参数格式，已拒绝执行")

        return _invoke

    def _build_backend_status(self) -> dict[str, bool]:
        local_app_data = os.getenv("LOCALAPPDATA", "")
        ide_exe = (
            Path(local_app_data) / "Programs" / "Antigravity" / "Antigravity.exe"
            if local_app_data
            else Path("__missing__")
        )
        ide_root = self.ide_store_dir if self.ide_store_dir is not None else _default_ide_dir()
        resolve_fn = wp_attr("resolve_agy_executable", resolve_agy_executable)
        agy_exe = resolve_fn(self.config.agy_executable)
        cache_key = (
            str(ide_exe),
            str(ide_root),
            str(self._codex_cli_override or ""),
            str(agy_exe),
        )
        now_m = time.monotonic()
        cached = getattr(self, "_backend_status_probe_cache", None)
        if (
            isinstance(cached, tuple)
            and len(cached) == 3
            and cached[0] == cache_key
            and (now_m - float(cached[1])) < 15.0
        ):
            ide_disk_avail, codex_avail, cli_avail = cached[2]
        else:
            ide_disk_avail = bool(ide_exe.is_file() or (ide_root / "brain").is_dir())
            codex_cli = self._codex_cli_override or find_codex_cli_executable()
            codex_avail = bool(codex_cli is not None)
            cli_avail = bool(shutil.which(agy_exe) or Path(agy_exe).is_file())
            self._backend_status_probe_cache = (cache_key, now_m, (ide_disk_avail, codex_avail, cli_avail))
        ide_avail = bool(self._pc_window_sender is not None or ide_disk_avail)
        return {
            "ide_available": ide_avail,
            "codex_available": codex_avail,
            "cli_available": cli_avail,
        }

    def _build_capabilities(self, *, backend_status: dict[str, bool] | None = None) -> dict[str, Any]:
        bstat = backend_status if backend_status is not None else self._build_backend_status()
        plat = getattr(self, "_platform", None)
        plat_desk_ok = True if plat is None else bool(getattr(plat, "supports_desktop_control", True))
        plat_clip_ok = True if plat is None else bool(getattr(plat, "supports_clipboard", True))
        hw_desktop = plat_desk_ok and ((sys.platform == "win32") or bool(self._custom_desktop_input))
        desk_enabled = bool(self.remote_desktop_enabled and hw_desktop)
        clip_enabled = bool(self.remote_clipboard_enabled and plat_clip_ok)
        return {
            "ide": {
                "chat": bstat["ide_available"] or self._pc_window_sender is not None,
                "approvals_readonly": sys.platform == "win32",
                "approvals_auto_invoke": False,
                "cancel": self._pc_window_canceller is not None,
            },
            "codex": {
                "chat": bstat["codex_available"],
                "approvals_readonly": False,
                "approvals_auto_invoke": False,
                "cancel": True,
            },
            "cli": {
                "chat": bstat["cli_available"],
                "approvals_readonly": False,
                "approvals_auto_invoke": False,
                "cancel": True,
            },
            "remote_desktop": {
                "enabled": desk_enabled,
                "loupe": desk_enabled,
                "trackpad": desk_enabled,
            },
            "remote_clipboard": {
                "enabled": clip_enabled,
            },
            "remote_task_runner": {
                "enabled": bool(getattr(self, "remote_task_runner_enabled", False)),
            },
            "remote_git_write": {
                "enabled": bool(getattr(self, "remote_git_write_enabled", False)),
                "hooks_disabled": True,
            },
            "remote_terminal": {
                "enabled": bool(getattr(self, "remote_terminal_enabled", False)),
                "backend": "conpty" if sys.platform == "win32" else "pty",
            },
            "history_pagination": {
                "enabled": True,
            },
            "super_teams": {
                "enabled": True,
                "embedded": bool(
                    getattr(self, "super_teams_service", None)
                    and getattr(self.super_teams_service, "_embedded_mode", False)
                ),
            },
            "ai_cleaner": {
                "enabled": True,
                "bundled": bool(
                    getattr(self, "ai_cleaner_service", None)
                    and (
                        bool((getattr(self.ai_cleaner_service, "_cached_snap", None) or {}).get("bundled"))
                        or (
                            callable(getattr(self.ai_cleaner_service, "_bundled_exe_path", None))
                            and self.ai_cleaner_service._bundled_exe_path() is not None
                        )
                    )
                ),
            },
        }

    async def _run_uninterruptible_input_barrier(self) -> tuple[bool, str, asyncio.CancelledError | None]:
        """Once the worker thread starts, wait until `sync_desktop_input_barrier()` returns or raises before releasing toggle lock."""
        loop = asyncio.get_running_loop()
        done_evt = asyncio.Event()
        worker_done = threading.Event()
        worker_exc: list[BaseException] = []
        barrier_fn = wp_attr("sync_desktop_input_barrier", sync_desktop_input_barrier)

        def _notify_done() -> None:
            done_evt.set()

        def _run_barrier_sync() -> None:
            try:
                barrier_fn()
            except BaseException as exc:
                worker_exc.append(exc)
            finally:
                worker_done.set()
                try:
                    loop.call_soon_threadsafe(_notify_done)
                except RuntimeError:
                    pass

        worker = threading.Thread(target=_run_barrier_sync, name="desktop-input-barrier", daemon=True)
        try:
            worker.start()
        except Exception as exc:
            logger.warning("Failed to start desktop input barrier thread: %s", exc)
            return False, f"input_barrier:{type(exc).__name__}:{exc}", None

        deferred_cancel: asyncio.CancelledError | None = None
        while not worker_done.is_set():
            try:
                await done_evt.wait()
            except asyncio.CancelledError as ce:
                if deferred_cancel is None:
                    deferred_cancel = ce
        if worker_exc:
            exc = worker_exc[0]
            logger.warning("sync_desktop_input_barrier failed while updating remote desktop capability: %s", exc)
            return False, f"input_barrier:{type(exc).__name__}:{exc}", deferred_cancel
        return True, "", deferred_cancel

    async def set_remote_capabilities_detailed(
        self,
        *,
        remote_desktop: bool | None = None,
        remote_clipboard: bool | None = None,
        remote_task_runner: bool | None = None,
        remote_git_write: bool | None = None,
        remote_terminal: bool | None = None,
    ) -> dict[str, Any]:
        req_desk = bool(remote_desktop) if remote_desktop is not None else None
        req_clip = bool(remote_clipboard) if remote_clipboard is not None else None
        req_task = bool(remote_task_runner) if remote_task_runner is not None else None
        req_git = bool(remote_git_write) if remote_git_write is not None else None
        req_term = bool(remote_terminal) if remote_terminal is not None else None
        await asyncio.sleep(0)
        caller_task = asyncio.current_task()
        initial_cancelling = caller_task.cancelling() if caller_task is not None else 0
        lock_entered = False
        ready_evt = asyncio.Event()
        done_evt = asyncio.Event()
        terminal_cancel: asyncio.CancelledError | None = None

        async def _apply_locked_capabilities_update() -> dict[str, Any]:
            nonlocal lock_entered, terminal_cancel
            cleanup_errors: list[str] = []
            audit_errors: list[str] = []
            broadcast_errors: list[str] = []
            target_gen = 0
            caps_snapshot: dict[str, Any] = {}
            pending_cancel: asyncio.CancelledError | None = None
            disable_committed = False

            def _cancel_stale_frames() -> list[asyncio.Task[Any]]:
                nonlocal pending_cancel
                stale = [
                    t
                    for t, fgen in list(self._pending_frame_tasks.items())
                    if fgen < target_gen and not t.done()
                ]
                for ft in stale:
                    if ft not in self._cancelled_frame_tasks:
                        try:
                            ft.cancel()
                        except asyncio.CancelledError as ce:
                            if pending_cancel is None:
                                pending_cancel = ce
                        except Exception as exc:
                            cleanup_errors.append(f"stale_frame_cancel:{type(exc).__name__}:{exc}")
                        else:
                            self._cancelled_frame_tasks.add(ft)
                            ft.add_done_callback(self._cancelled_frame_tasks.discard)
                return stale

            try:
                async with self._remote_desktop_toggle_lock:
                    if caller_task is not None and (caller_task.done() or caller_task.cancelling() > initial_cancelling):
                        raise asyncio.CancelledError
                    lock_entered = True
                    ready_evt.set()
                    if req_desk is True and self._remote_desktop_barrier_dirty:
                        bar_ok, bar_err, bar_cancel = await self._run_uninterruptible_input_barrier()
                        if bar_cancel is not None and pending_cancel is None:
                            pending_cancel = bar_cancel
                        if bar_ok:
                            self._remote_desktop_barrier_dirty = False
                        else:
                            self._remote_desktop_barrier_dirty = True
                            cleanup_errors.append(bar_err)
                        if pending_cancel is not None:
                            raise pending_cancel

                    try:
                        plat = getattr(self, "_platform", None)
                        plat_desk_ok = True if plat is None else bool(getattr(plat, "supports_desktop_control", True))
                        plat_clip_ok = True if plat is None else bool(getattr(plat, "supports_clipboard", True))
                        with self._remote_desktop_guard_lock:
                            if req_desk is not None:
                                if req_desk is True and not plat_desk_ok:
                                    self.remote_desktop_enabled = False
                                    target_gen = self._remote_desktop_gen
                                    cleanup_errors.append("unsupported_headless:remote_desktop")
                                elif req_desk is True and self._remote_desktop_barrier_dirty:
                                    target_gen = self._remote_desktop_gen
                                else:
                                    self.remote_desktop_enabled = req_desk
                                    self._remote_desktop_gen += 1
                                    target_gen = self._remote_desktop_gen
                                    if req_desk is False:
                                        self._remote_desktop_barrier_dirty = True
                                        disable_committed = True
                            if req_clip is not None:
                                if req_clip is True and not plat_clip_ok:
                                    self.remote_clipboard_enabled = False
                                    cleanup_errors.append("unsupported_headless:remote_clipboard")
                                else:
                                    self.remote_clipboard_enabled = req_clip
                            if req_task is not None:
                                self.remote_task_runner_enabled = req_task
                                self._task_runner_gen = int(getattr(self, "_task_runner_gen", 1)) + 1
                            if req_git is not None:
                                self.remote_git_write_enabled = req_git
                                self._git_write_gen = int(getattr(self, "_git_write_gen", 1)) + 1
                            if req_term is not None:
                                self.remote_terminal_enabled = req_term
                                self._terminal_gen = int(getattr(self, "_terminal_gen", 1)) + 1

                        if disable_committed:
                            # Wait budget covers live-screen unsubscribe + producer drain; barrier runs uninterruptibly below.
                            unsub_deadline = time.monotonic() + 1.5
                            async with self._screen_lock:
                                subs_ws = list(self._screen_subs.keys())
                                if self._screen_producer_task is not None:
                                    rem_prod = self._screen_producer_task
                                    self._screen_producer_task = None
                                    self._retire_screen_producer_locked(rem_prod)
                                    self._ensure_producer_stop_runner_locked(rem_prod)
                            if subs_ws:
                                unsub_tasks: list[asyncio.Task[None]] = []
                                for sws in subs_ws:
                                    ucoro = self._unsubscribe_live_screen(sws)
                                    try:
                                        unsub_tasks.append(asyncio.create_task(ucoro))
                                    except BaseException as exc:
                                        ucoro.close()
                                        if not isinstance(exc, Exception):
                                            for ut in unsub_tasks:
                                                ut.add_done_callback(lambda t: None if t.cancelled() else t.exception())
                                                ut.cancel()
                                            raise
                                        cleanup_errors.append(f"unsubscribe_screen:{type(exc).__name__}:{exc}")
                                        logger.warning("Failed to schedule unsubscribe while disabling desktop: %s", exc)
                                if unsub_tasks:
                                    rem_u = max(0.0, unsub_deadline - time.monotonic())
                                    try:
                                        done_u, pending_u = await asyncio.wait(unsub_tasks, timeout=rem_u)
                                    except asyncio.CancelledError as ce:
                                        if pending_cancel is None:
                                            pending_cancel = ce
                                        for ut in unsub_tasks:
                                            if ut.done():
                                                if not ut.cancelled():
                                                    exc_u = ut.exception()
                                                    if exc_u is not None:
                                                        cleanup_errors.append(
                                                            f"unsubscribe_screen:{type(exc_u).__name__}:{exc_u}"
                                                        )
                                            else:
                                                ut.add_done_callback(lambda t: None if t.cancelled() else t.exception())
                                                ut.cancel()
                                    else:
                                        for du in done_u:
                                            if du.cancelled():
                                                cleanup_errors.append("unsubscribe_screen:cancelled")
                                            else:
                                                exc_u = du.exception()
                                                if exc_u is not None:
                                                    cleanup_errors.append(f"unsubscribe_screen:{type(exc_u).__name__}:{exc_u}")
                                                    logger.warning(
                                                        "Failed to unsubscribe live screen while disabling desktop: %s", exc_u
                                                    )
                                        if pending_u:
                                            cleanup_errors.append(f"unsubscribe_screen_timeout:pending={len(pending_u)}")
                                            for pu in pending_u:
                                                pu.add_done_callback(lambda t: None if t.cancelled() else t.exception())
                                                pu.cancel()
                            if pending_cancel is None:
                                async with self._screen_lock:
                                    if self._screen_producer_task is not None:
                                        rem_prod2 = self._screen_producer_task
                                        self._screen_producer_task = None
                                        self._retire_screen_producer_locked(rem_prod2)
                                        self._ensure_producer_stop_runner_locked(rem_prod2)
                                try:
                                    rem_p = max(0.0, unsub_deadline - time.monotonic())
                                    await self._drain_stopping_screen_producers(timeout=rem_p)
                                except asyncio.CancelledError as ce:
                                    if pending_cancel is None:
                                        pending_cancel = ce
                                except Exception as exc:
                                    cleanup_errors.append(f"drain_screen_producer:{type(exc).__name__}:{exc}")
                                    logger.warning("Failed to drain stopping screen producer while disabling desktop: %s", exc)

                            stale_frames = _cancel_stale_frames()
                            if stale_frames and pending_cancel is None:
                                try:
                                    done_frames, pending_frames = await asyncio.wait(stale_frames, timeout=1.5)
                                except asyncio.CancelledError as ce:
                                    if pending_cancel is None:
                                        pending_cancel = ce
                                else:
                                    for df in done_frames:
                                        if not df.cancelled():
                                            exc_df = df.exception()
                                            if exc_df is not None:
                                                cleanup_errors.append(f"stale_frame_error:{type(exc_df).__name__}:{exc_df}")
                                    if pending_frames:
                                        cleanup_errors.append(f"stale_frame_timeout:pending={len(pending_frames)}")
                    finally:
                        if disable_committed:
                            try:
                                _cancel_stale_frames()
                            finally:
                                # Run barrier uninterruptibly before lock release even if screen-lock/frame-cancel raised or was cancelled.
                                bar_ok, bar_err, bar_cancel = await self._run_uninterruptible_input_barrier()
                                if bar_cancel is not None and pending_cancel is None:
                                    pending_cancel = bar_cancel
                                if bar_ok:
                                    self._remote_desktop_barrier_dirty = False
                                else:
                                    self._remote_desktop_barrier_dirty = True
                                    cleanup_errors.append(bar_err)
                                if pending_cancel is not None:
                                    raise pending_cancel

                    if req_task is False and hasattr(self, "task_runner"):
                        try:
                            await self.task_runner.cancel_all(reason="capability_disabled")
                        except Exception as exc:
                            cleanup_errors.append(f"task_runner_cancel:{type(exc).__name__}:{exc}")
                            logger.warning("Failed to cancel running tasks while disabling task runner: %s", exc)
                    if req_term is False and hasattr(self, "terminal_manager"):
                        try:
                            await self.terminal_manager.cancel_all(reason="capability_disabled")
                        except Exception as exc:
                            cleanup_errors.append(f"terminal_cancel:{type(exc).__name__}:{exc}")
                            logger.warning("Failed to close terminals while disabling remote_terminal: %s", exc)

                    with self._remote_desktop_guard_lock:
                        caps_snapshot = self._build_capabilities()

                    if req_desk is not None:
                        desk_details: dict[str, Any] = {
                            "capability": "remote_desktop",
                            "enabled": bool(caps_snapshot["remote_desktop"]["enabled"]),
                        }
                        if disable_committed or cleanup_errors:
                            desk_details["cleanup_ok"] = len(cleanup_errors) == 0
                        try:
                            rec_ok = await asyncio.to_thread(
                                self.audit_logger.record,
                                "capability_changed",
                                actor_ip="127.0.0.1",
                                details=desk_details,
                            )
                            if rec_ok is False:
                                audit_errors.append("audit_record_false:remote_desktop")
                        except Exception as exc:
                            audit_errors.append(f"audit_record:{type(exc).__name__}:{exc}")
                            logger.warning("Audit record failed for remote_desktop capability change: %s", exc)

                    if req_clip is not None:
                        try:
                            rec_ok = await asyncio.to_thread(
                                self.audit_logger.record,
                                "capability_changed",
                                actor_ip="127.0.0.1",
                                details={
                                    "capability": "remote_clipboard",
                                    "enabled": bool(caps_snapshot["remote_clipboard"]["enabled"]),
                                },
                            )
                            if rec_ok is False:
                                audit_errors.append("audit_record_false:remote_clipboard")
                        except Exception as exc:
                            audit_errors.append(f"audit_record:{type(exc).__name__}:{exc}")
                            logger.warning("Audit record failed for remote_clipboard capability change: %s", exc)

                    if req_task is not None:
                        try:
                            rec_ok = await asyncio.to_thread(
                                self.audit_logger.record,
                                "capability_changed",
                                actor_ip="127.0.0.1",
                                details={"capability": "remote_task_runner", "enabled": req_task},
                            )
                            if rec_ok is False:
                                audit_errors.append("audit_record_false:remote_task_runner")
                        except Exception as exc:
                            audit_errors.append(f"audit_record:{type(exc).__name__}:{exc}")
                            logger.warning("Audit record failed for remote_task_runner capability change: %s", exc)

                    if req_git is not None:
                        try:
                            rec_ok = await asyncio.to_thread(
                                self.audit_logger.record,
                                "capability_changed",
                                actor_ip="127.0.0.1",
                                details={"capability": "remote_git_write", "enabled": req_git},
                            )
                            if rec_ok is False:
                                audit_errors.append("audit_record_false:remote_git_write")
                        except Exception as exc:
                            audit_errors.append(f"audit_record:{type(exc).__name__}:{exc}")
                            logger.warning("Audit record failed for remote_git_write capability change: %s", exc)

                    if req_term is not None:
                        try:
                            rec_ok = await asyncio.to_thread(
                                self.audit_logger.record,
                                "capability_changed",
                                actor_ip="127.0.0.1",
                                details={"capability": "remote_terminal", "enabled": req_term},
                            )
                            if rec_ok is False:
                                audit_errors.append("audit_record_false:remote_terminal")
                        except Exception as exc:
                            audit_errors.append(f"audit_record:{type(exc).__name__}:{exc}")
                            logger.warning("Audit record failed for remote_terminal capability change: %s", exc)

                    try:
                        await self._broadcast({"type": "capabilities_update", "capabilities": caps_snapshot})
                    except Exception as exc:
                        broadcast_errors.append(f"broadcast:{type(exc).__name__}:{exc}")
                        logger.warning("Broadcast failed for capabilities_update: %s", exc)
            except asyncio.CancelledError as ce:
                terminal_cancel = ce
                raise

            cleanup_ok = len(cleanup_errors) == 0
            audit_ok = len(audit_errors) == 0
            broadcast_ok = len(broadcast_errors) == 0
            return {
                "ok": bool(cleanup_ok and audit_ok and broadcast_ok),
                "capabilities": caps_snapshot,
                "cleanup_ok": cleanup_ok,
                "audit_ok": audit_ok,
                "broadcast_ok": broadcast_ok,
                "errors": [*cleanup_errors, *audit_errors, *broadcast_errors],
            }

        toggle_coro = _apply_locked_capabilities_update()
        try:
            toggle_task = asyncio.create_task(toggle_coro)
        except BaseException:
            toggle_coro.close()
            raise

        def _on_toggle_done(done_t: asyncio.Task[dict[str, Any]]) -> None:
            ready_evt.set()
            done_evt.set()
            if not done_t.cancelled():
                exc = done_t.exception()
                if exc is not None:
                    logger.warning("Remote capability update failed: %s", exc)

        toggle_task.add_done_callback(_on_toggle_done)
        if not ready_evt.is_set():
            try:
                await ready_evt.wait()
            except asyncio.CancelledError:
                if not lock_entered and not toggle_task.done():
                    toggle_task.cancel()
                raise
        if not done_evt.is_set():
            await done_evt.wait()
        if toggle_task.cancelled():
            if terminal_cancel is not None:
                saved_ctx = terminal_cancel.__context__
                try:
                    raise terminal_cancel
                except asyncio.CancelledError:
                    terminal_cancel.__context__ = saved_ctx
                    raise
            raise asyncio.CancelledError
        return toggle_task.result()

    async def set_remote_capabilities(
        self,
        *,
        remote_desktop: bool | None = None,
        remote_clipboard: bool | None = None,
        remote_task_runner: bool | None = None,
        remote_git_write: bool | None = None,
        remote_terminal: bool | None = None,
    ) -> dict[str, Any]:
        res = await self.set_remote_capabilities_detailed(
            remote_desktop=remote_desktop,
            remote_clipboard=remote_clipboard,
            remote_task_runner=remote_task_runner,
            remote_git_write=remote_git_write,
            remote_terminal=remote_terminal,
        )
        return dict(res["capabilities"])

    def _get_desktop_telemetry(self) -> tuple[DesktopLatencyTracker, AdaptiveStreamController]:
        tracker = getattr(self, "_desktop_latency_tracker", None)
        if tracker is None:
            tracker = DesktopLatencyTracker(max_samples=120)
            self._desktop_latency_tracker = tracker
        ctrl = getattr(self, "_desktop_adaptive_ctrl", None)
        if ctrl is None:
            ctrl = AdaptiveStreamController(initial_tier="high")
            self._desktop_adaptive_ctrl = ctrl
        return tracker, ctrl

    def _get_screen_sub_transports(self) -> dict[ServerConnection, str]:
        transports = getattr(self, "_screen_sub_transports", None)
        if transports is None:
            transports = {}
            self._screen_sub_transports = transports
        return transports

    def _pack_cap_binary(self, cap: dict[str, Any]) -> bytes | None:
        shot = cap.get("shot")
        if not isinstance(shot, Path) or not shot.is_file():
            return None
        try:
            jpeg_bytes = shot.read_bytes()
        except OSError:
            return None
        if not jpeg_bytes:
            return None
        tracker, ctrl = self._get_desktop_telemetry()
        header = {
            "type": "desktop_frame",
            "binary": True,
            "ts": cap.get("ts") or int(time.time() * 1000),
            "sent_ms": int(time.time() * 1000),
            "cursor": cap.get("cursor") or {},
            "monitor_id": cap.get("monitor_id") or "all",
            "monitor_device": cap.get("monitor_device") or "",
            "monitor_rect_sig": cap.get("monitor_rect_sig") or "",
            "topology_sig": cap.get("topology_sig") or "",
            "monitors": cap.get("monitors") or [],
            "fallback_used": bool(cap.get("fallback_used", False)),
            "capture_ms": round(float(cap.get("capture_ms", 0.0)), 1),
            "stream_profile": str(cap.get("stream_profile") or ctrl.current_tier()),
            "telemetry": cap.get("telemetry") or tracker.summary(),
        }
        return pack_binary_desktop_frame(header, jpeg_bytes)

    def _capture_desktop_for_monitor(
        self, req_mid: str | None = None, *, max_width: int = 1600, quality: int = 80
    ) -> dict[str, Any]:
        enum_fn = wp_attr("enumerate_monitors", enumerate_monitors)
        cap_fn = wp_attr("capture_desktop_fast_jpeg_sync", capture_desktop_fast_jpeg_sync)
        inbox_dir = wp_attr("PROJECT_INBOX_DIR", PROJECT_INBOX_DIR)
        t_start = time.perf_counter()
        topo = enum_fn()
        chosen_mid = (req_mid or "all").strip() or "all"
        target_rect = resolve_monitor_target(topo, chosen_mid)
        fallback_used = False
        if target_rect is None:
            target_rect = topo.virtual_rect
            fallback_used = chosen_mid != "all"

        if target_rect.id == "all":
            try:
                shot = self._screen_capturer(inbox_dir, max_width, quality)
            except TypeError:
                shot = cap_fn(
                    inbox_dir, max_width=max_width, quality=quality, rect=target_rect
                )
        elif self._screen_capturer is self._default_screen_capturer:
            shot = cap_fn(
                inbox_dir, max_width=max_width, quality=quality, rect=target_rect
            )
        else:
            try:
                shot = self._screen_capturer(inbox_dir, max_width, quality, rect=target_rect)
            except TypeError:
                shot = self._screen_capturer(inbox_dir, max_width, quality)

        try:
            cur_info = self._cursor_reader(rect=target_rect)
        except TypeError:
            cur_info = self._cursor_reader()

        cap_ms = (time.perf_counter() - t_start) * 1000.0
        byte_len = 0
        if isinstance(shot, Path) and shot.is_file():
            try:
                byte_len = shot.stat().st_size
            except OSError:
                byte_len = 0
        tracker, ctrl = self._get_desktop_telemetry()
        tracker.record_capture(cap_ms, byte_len)
        summary = tracker.summary()
        profile = ctrl.update(e2e_p95_ms=summary["e2e_p95_ms"], capture_ms=cap_ms)

        return {
            "shot": shot,
            "cursor": cur_info,
            "ts": int(time.time() * 1000),
            "monitor_id": target_rect.id,
            "monitor_device": target_rect.device_name,
            "monitor_rect_sig": target_rect.rect_sig,
            "topology_sig": topo.topology_sig,
            "monitors": topo.wire_list(),
            "fallback_used": fallback_used,
            "capture_ms": round(cap_ms, 1),
            "stream_profile": str(profile["tier"]),
            "telemetry": summary,
        }

    def _format_desktop_frame_payload(
        self,
        cap: dict[str, Any],
        *,
        session_id: str = "",
        session_exp_ts: int = 0,
    ) -> dict[str, Any]:
        if cap.get("type") == "desktop_frame":
            return cap
        tracker, ctrl = self._get_desktop_telemetry()
        return {
            "type": "desktop_frame",
            **self._live_frame_ref(
                cap["shot"], session_id=session_id, session_exp_ts=session_exp_ts
            ),
            "ts": cap["ts"],
            "sent_ms": int(time.time() * 1000),
            "cursor": cap["cursor"],
            "monitor_id": cap["monitor_id"],
            "monitor_device": cap["monitor_device"],
            "monitor_rect_sig": cap["monitor_rect_sig"],
            "topology_sig": cap["topology_sig"],
            "monitors": cap["monitors"],
            "fallback_used": cap["fallback_used"],
            "capture_ms": round(float(cap.get("capture_ms", 0.0)), 1),
            "stream_profile": str(cap.get("stream_profile") or ctrl.current_tier()),
            "telemetry": cap.get("telemetry") or tracker.summary(),
        }

    async def _screen_client_sender(self, ws: ServerConnection, q: asyncio.Queue[dict[str, Any]]) -> None:
        timeout_streak = 0
        try:
            while True:
                item = await q.get()
                authorized, sid, exp_ts = self.execution_guard.authorize_screen_frame(ws)
                if not authorized:
                    break
                transport = self._get_screen_sub_transports().get(ws, "json")
                wire_payload: bytes | str
                if transport == "binary" and item.get("type") != "desktop_frame":
                    bin_bytes = await asyncio.to_thread(self._pack_cap_binary, item)
                    if bin_bytes is not None:
                        wire_payload = bin_bytes
                    else:
                        frame = self._format_desktop_frame_payload(
                            item, session_id=sid, session_exp_ts=exp_ts
                        )
                        wire_payload = json.dumps(frame, ensure_ascii=False)
                else:
                    frame = self._format_desktop_frame_payload(
                        item, session_id=sid, session_exp_ts=exp_ts
                    )
                    wire_payload = json.dumps(frame, ensure_ascii=False)
                try:
                    await asyncio.wait_for(ws.send(wire_payload), timeout=8.0)
                    timeout_streak = 0
                except asyncio.TimeoutError:
                    timeout_streak += 1
                    if timeout_streak >= 3:
                        break
                except Exception:
                    break
        except asyncio.CancelledError:
            raise
        finally:
            cur_sender = asyncio.current_task()
            if cur_sender is not None:
                self._screen_exiting_senders.add(cur_sender)
            try:
                await self._unsubscribe_live_screen(ws)
            finally:
                if cur_sender is not None:
                    self._screen_exiting_senders.discard(cur_sender)

    async def _screen_producer_loop(self) -> None:
        try:
            while True:
                async with self._screen_lock:
                    subs_snapshot = list(self._screen_subs.items())
                    sub_monitors = {cli: self._screen_sub_monitors.get(cli, "all") for cli, _ in subs_snapshot}
                    interval = self._screen_interval
                with self._remote_desktop_guard_lock:
                    prod_gen = self._remote_desktop_gen
                    desk_on = self.remote_desktop_enabled
                if not subs_snapshot or not desk_on:
                    break

                _, ctrl = self._get_desktop_telemetry()
                profile = ctrl.current_profile()
                max_w = int(profile["max_width"])
                qual = int(profile["quality"])
                eff_interval = max(interval, float(profile["interval_sec"]))

                try:
                    unique_mids = list(dict.fromkeys(sub_monitors.values())) or ["all"]
                    captured_by_mid: dict[str, dict[str, Any]] = {}
                    for mid in unique_mids:
                        captured_by_mid[mid] = await asyncio.to_thread(
                            self._capture_desktop_for_monitor,
                            mid,
                            max_width=max_w,
                            quality=qual,
                        )
                    with self._remote_desktop_guard_lock:
                        still_on = self.remote_desktop_enabled and self._remote_desktop_gen == prod_gen
                    if not still_on:
                        continue
                    tracker, _ = self._get_desktop_telemetry()
                    async with self._screen_lock:
                        subs = list(self._screen_subs.items())
                        live_mons = dict(self._screen_sub_monitors)
                    for ws_cli, q in subs:
                        if not self.execution_guard.is_ws_authorized(ws_cli):
                            continue
                        req_mid = live_mons.get(ws_cli, "all")
                        item = captured_by_mid.get(req_mid)
                        if item is None:
                            item = next(iter(captured_by_mid.values()))
                        if q.full():
                            try:
                                q.get_nowait()
                                tracker.record_drop()
                            except asyncio.QueueEmpty:
                                pass
                        try:
                            q.put_nowait(item)
                        except asyncio.QueueFull:
                            pass
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.debug("Shared live screen producer error: %s", exc)

                await asyncio.sleep(eff_interval)
        except asyncio.CancelledError:
            raise

    async def _await_shielded_task(
        self,
        task: asyncio.Task[Any],
        *,
        swallow_task_errors: bool,
        timeout: float | None = None,
    ) -> None:
        if not task.done():
            done_evt = asyncio.Event()

            def _mark_done(_t: asyncio.Task[Any]) -> None:
                done_evt.set()

            task.add_done_callback(_mark_done)
            try:
                if timeout is None:
                    await done_evt.wait()
                else:
                    await asyncio.wait_for(done_evt.wait(), timeout=timeout)
            finally:
                task.remove_done_callback(_mark_done)
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            if not swallow_task_errors:
                raise exc
            logger.debug("Live screen task exited with error during stop: %s", exc)

    def _retire_screen_producer_locked(self, prod_task: asyncio.Task[None]) -> None:
        self._screen_stopping_producers.setdefault(prod_task, None)

        def _on_prod_done(done_t: asyncio.Task[None]) -> None:
            if done_t.cancelled():
                self._screen_stopping_producers.pop(done_t, None)
                return
            exc = done_t.exception()
            if exc is None:
                self._screen_stopping_producers.pop(done_t, None)

        prod_task.add_done_callback(_on_prod_done)

    def _ensure_producer_stop_runner_locked(self, prod_task: asyncio.Task[None]) -> asyncio.Task[None]:
        existing = self._screen_stopping_producers.get(prod_task)
        if existing is not None:
            if not existing.done():
                return existing
            if prod_task.done() and not prod_task.cancelled() and prod_task.exception() is not None:
                return existing

        async def _run_stop_producer() -> None:
            my_task = asyncio.current_task()
            try:
                if not prod_task.done():
                    prod_task.cancel()  # If .cancel() raises, preserve entry with None runner for retry
            except BaseException:
                if self._screen_stopping_producers.get(prod_task) is my_task:
                    self._screen_stopping_producers[prod_task] = None
                raise
            try:
                await prod_task
            except asyncio.CancelledError:
                if prod_task.done():
                    self._screen_stopping_producers.pop(prod_task, None)
            except Exception:
                # Retain failed producer entry so new producers stay blocked until reset_failed_screen_producers()
                raise
            else:
                if prod_task.done():
                    self._screen_stopping_producers.pop(prod_task, None)

        runner_coro = _run_stop_producer()
        try:
            runner = asyncio.create_task(runner_coro)
        except BaseException:
            runner_coro.close()
            raise
        runner.add_done_callback(lambda r: None if r.cancelled() else r.exception())
        self._screen_stopping_producers[prod_task] = runner
        return runner

    async def reset_failed_screen_producers(self) -> int:
        """Clear retired producer failure records after confirming underlying resources are reusable."""
        async with self._screen_lock:
            to_clear = [
                pt
                for pt in list(self._screen_stopping_producers.keys())
                if pt.done() and not pt.cancelled() and pt.exception() is not None
            ]
            for pt in to_clear:
                self._screen_stopping_producers.pop(pt, None)
            return len(to_clear)

    async def _drain_stopping_screen_producers(self, *, timeout: float | None = None) -> None:
        deadline = (time.monotonic() + timeout) if timeout is not None else None
        while True:
            async with self._screen_lock:
                pts = list(self._screen_stopping_producers.keys())
                if not pts:
                    return
                runners = [self._ensure_producer_stop_runner_locked(pt) for pt in pts]
            first_err: Exception | None = None
            for runner in runners:
                rem = max(0.0, deadline - time.monotonic()) if deadline is not None else None
                try:
                    await self._await_shielded_task(runner, swallow_task_errors=False, timeout=rem)
                except Exception as exc:
                    if first_err is None:
                        first_err = exc
                    logger.warning("Failed to stop retiring live screen producer: %s", exc)
            if first_err is not None:
                raise first_err

    async def _subscribe_live_screen(
        self,
        ws: ServerConnection,
        interval: float,
        *,
        monitor_id: str | None = None,
        transport: str | None = None,
    ) -> None:
        clamped = max(0.5, min(5.0, float(interval)))
        req_tr = str(transport or "").strip().lower()
        while True:
            with self._remote_desktop_guard_lock:
                if (
                    not self.execution_guard._is_desktop_enabled_fast()
                    or not self._build_capabilities()["remote_desktop"]["enabled"]
                ):
                    return
                sub_gen = self._remote_desktop_gen
            wait_sender_stop: asyncio.Task[None] | None = None
            wait_exiting_sender: asyncio.Task[None] | None = None
            need_drain = False
            sub_transports = self._get_screen_sub_transports()
            async with self._screen_lock:
                cur_sender = self._screen_sender_tasks.get(ws)
                if ws in self._screen_stopping_senders:
                    wait_sender_stop = self._screen_stopping_senders[ws][0]
                elif cur_sender is not None and cur_sender.done():
                    self._screen_subs.pop(ws, None)
                    self._screen_sub_intervals.pop(ws, None)
                    self._screen_sub_monitors.pop(ws, None)
                    sub_transports.pop(ws, None)
                    self._screen_sub_gens.pop(ws, None)
                    self._screen_sender_tasks.pop(ws, None)
                    self._screen_interval = (
                        min(self._screen_sub_intervals.values()) if self._screen_sub_intervals else 0.75
                    )
                    continue
                elif cur_sender is not None and cur_sender in self._screen_exiting_senders:
                    wait_exiting_sender = cur_sender
                elif self._screen_stopping_producers:
                    need_drain = True
                else:
                    with self._remote_desktop_guard_lock:
                        if (
                            not self.execution_guard._is_desktop_enabled_fast()
                            or not self._build_capabilities()["remote_desktop"]["enabled"]
                            or self._remote_desktop_gen != sub_gen
                        ):
                            return
                    new_q: asyncio.Queue[dict[str, Any]] | None = None
                    new_stask: asyncio.Task[None] | None = None
                    new_prod: asyncio.Task[None] | None = None
                    if ws not in self._screen_subs:
                        new_q = asyncio.Queue(maxsize=1)
                        stask_coro = self._screen_client_sender(ws, new_q)
                        try:
                            new_stask = asyncio.create_task(stask_coro)
                        except BaseException:
                            stask_coro.close()
                            raise
                    if self._screen_producer_task is None or self._screen_producer_task.done():
                        prod_coro = self._screen_producer_loop()
                        try:
                            new_prod = asyncio.create_task(prod_coro)
                        except BaseException:
                            prod_coro.close()
                            if new_stask is not None:
                                new_stask.cancel()
                                new_stask.add_done_callback(lambda t: None if t.cancelled() else t.exception())
                            raise
                    self._screen_sub_intervals[ws] = clamped
                    self._screen_sub_gens[ws] = sub_gen
                    if req_tr in {"binary", "json"}:
                        sub_transports[ws] = req_tr
                    elif ws not in sub_transports:
                        sub_transports[ws] = "json"
                    if monitor_id is not None:
                        self._screen_sub_monitors[ws] = monitor_id.strip() or "all"
                    elif ws not in self._screen_sub_monitors:
                        self._screen_sub_monitors[ws] = "all"
                    self._screen_interval = (
                        min(self._screen_sub_intervals.values()) if self._screen_sub_intervals else clamped
                    )
                    if new_q is not None and new_stask is not None:
                        self._screen_subs[ws] = new_q
                        self._screen_sender_tasks[ws] = new_stask
                    if new_prod is not None:
                        self._screen_producer_task = new_prod
                    return
            if wait_sender_stop is not None:
                await self._await_shielded_task(wait_sender_stop, swallow_task_errors=False)
            elif wait_exiting_sender is not None:
                await self._await_shielded_task(wait_exiting_sender, swallow_task_errors=True)
            elif need_drain:
                await self._drain_stopping_screen_producers()

    async def _unsubscribe_live_screen(self, ws: ServerConnection, *, timeout: float | None = None) -> None:
        deadline = (time.monotonic() + timeout) if timeout is not None else None
        cur_task = asyncio.current_task()
        stop_runner: asyncio.Task[None] | None = None
        prod_runner: asyncio.Task[None] | None = None
        sub_transports = self._get_screen_sub_transports()

        async with self._screen_lock:
            existing_entry = self._screen_stopping_senders.get(ws)
            if existing_entry is not None:
                existing_runner, stopping_sender = existing_entry
                if stopping_sender is cur_task:
                    return
                stop_runner = existing_runner
            else:
                sender_task = self._screen_sender_tasks.get(ws)
                if sender_task is None or sender_task is cur_task:
                    if self._screen_sender_tasks.get(ws) is sender_task:
                        self._screen_subs.pop(ws, None)
                        self._screen_sub_intervals.pop(ws, None)
                        self._screen_sub_monitors.pop(ws, None)
                        sub_transports.pop(ws, None)
                        self._screen_sub_gens.pop(ws, None)
                        self._screen_sender_tasks.pop(ws, None)
                        self._screen_interval = (
                            min(self._screen_sub_intervals.values()) if self._screen_sub_intervals else 0.75
                        )
                    if not self._screen_subs and self._screen_producer_task is not None:
                        rem_prod = self._screen_producer_task
                        self._screen_producer_task = None
                        self._retire_screen_producer_locked(rem_prod)
                        prod_runner = self._ensure_producer_stop_runner_locked(rem_prod)
                else:
                    async def _run_stop_sender(
                        target_ws: ServerConnection = ws, target_sender: asyncio.Task[None] = sender_task
                    ) -> None:
                        my_task = asyncio.current_task()
                        local_prod_runner: asyncio.Task[None] | None = None
                        try:
                            if not target_sender.done() and target_sender not in self._screen_exiting_senders:
                                target_sender.cancel()  # Preserve .cancel() failure and keep subscription for retry
                        except BaseException:
                            cur_ent = self._screen_stopping_senders.get(target_ws)
                            if cur_ent is not None and cur_ent[0] is my_task:
                                self._screen_stopping_senders.pop(target_ws, None)
                            raise
                        try:
                            await target_sender
                        except asyncio.CancelledError:
                            pass
                        except Exception as exc:
                            logger.debug("Live screen sender exited with error during stop: %s", exc)

                        async with self._screen_lock:
                            if self._screen_sender_tasks.get(target_ws) is target_sender:
                                self._screen_subs.pop(target_ws, None)
                                self._screen_sub_intervals.pop(target_ws, None)
                                self._screen_sub_monitors.pop(target_ws, None)
                                sub_transports.pop(target_ws, None)
                                self._screen_sub_gens.pop(target_ws, None)
                                self._screen_sender_tasks.pop(target_ws, None)
                                self._screen_interval = (
                                    min(self._screen_sub_intervals.values()) if self._screen_sub_intervals else 0.75
                                )
                            cur_ent = self._screen_stopping_senders.get(target_ws)
                            if cur_ent is not None and cur_ent[0] is my_task:
                                self._screen_stopping_senders.pop(target_ws, None)
                            if not self._screen_subs and self._screen_producer_task is not None:
                                rem_prod = self._screen_producer_task
                                self._screen_producer_task = None
                                self._retire_screen_producer_locked(rem_prod)
                                local_prod_runner = self._ensure_producer_stop_runner_locked(rem_prod)

                        if local_prod_runner is not None:
                            await self._await_shielded_task(local_prod_runner, swallow_task_errors=False)

                    runner_coro = _run_stop_sender()
                    try:
                        stop_runner = asyncio.create_task(runner_coro)
                    except BaseException:
                        runner_coro.close()
                        raise
                    stop_runner.add_done_callback(lambda r: None if r.cancelled() else r.exception())
                    self._screen_stopping_senders[ws] = (stop_runner, sender_task)

        first_err: Exception | None = None
        if stop_runner is not None:
            rem_s = max(0.0, deadline - time.monotonic()) if deadline is not None else None
            try:
                await self._await_shielded_task(stop_runner, swallow_task_errors=False, timeout=rem_s)
            except Exception as exc:
                first_err = exc
        if prod_runner is not None:
            rem_p = max(0.0, deadline - time.monotonic()) if deadline is not None else None
            try:
                await self._await_shielded_task(prod_runner, swallow_task_errors=False, timeout=rem_p)
            except Exception as exc:
                if first_err is None:
                    first_err = exc
        if first_err is not None:
            raise first_err
