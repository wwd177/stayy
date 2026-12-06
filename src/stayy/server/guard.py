"""Unified execution & revocation guard shared across all WebSocket and capability handlers."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from websockets.asyncio.server import ServerConnection


class SessionExecutionGuard:
    """Central fail-closed revocation, expiry, epoch, and capability-generation guard.

    Every privileged capability path (remote desktop input, live-screen frame dequeue,
    remote clipboard, and future Phase 2 task/terminal execution) must consult this guard
    instead of duplicating ad-hoc session checks.
    """

    def __init__(self, server: Any) -> None:
        self.server = server

    def is_ws_authorized(
        self,
        ws: ServerConnection,
        *,
        conn_epoch: int | None = None,
        conn_sid: str | None = None,
        session_exp_ts: int | None = None,
    ) -> bool:
        """Return True iff the WebSocket connection still belongs to an active, non-expired, non-revoked credential."""
        ep = int(self.server._client_epochs.get(ws, 0) if conn_epoch is None else conn_epoch)
        exp_ts = int(self.server._client_expiries.get(ws, 0) if session_exp_ts is None else session_exp_ts)
        sid = str(self.server._client_session_ids.get(ws, "") if conn_sid is None else conn_sid)
        if not self.server.auth.is_epoch_active(ep):
            return False
        if exp_ts > 0 and int(time.time()) >= exp_ts:
            return False
        if sid and self.server.auth.is_session_revoked(sid):
            return False
        return True

    def _is_desktop_enabled_fast(self) -> bool:
        """Fast lock-safe capability check without PATH scanning or disk stat."""
        if not bool(getattr(self.server, "remote_desktop_enabled", False)):
            return False
        plat = getattr(self.server, "_platform", None)
        if plat is not None and not bool(getattr(plat, "supports_desktop_control", True)):
            return False
        if "_build_capabilities" in getattr(self.server, "__dict__", {}):
            try:
                caps = self.server._build_capabilities()
                if not bool((caps.get("remote_desktop") or {}).get("enabled", False)):
                    return False
            except Exception:
                return False
        if bool(getattr(self.server, "_custom_desktop_input", False)):
            return True
        return bool(self.server._desktop_input_handler is not None)

    def capture_desktop_generation(self) -> tuple[int, bool]:
        """Atomically snapshot the current remote-desktop generation token and enabled state."""
        with self.server._remote_desktop_guard_lock:
            desk_gen = int(self.server._remote_desktop_gen)
            desk_ok = self._is_desktop_enabled_fast()
        return desk_gen, desk_ok

    def capture_task_runner_generation(self) -> tuple[int, bool]:
        """Atomically snapshot the current task-runner generation token and enabled state."""
        with self.server._remote_desktop_guard_lock:
            task_gen = int(getattr(self.server, "_task_runner_gen", 1))
            task_ok = bool(getattr(self.server, "remote_task_runner_enabled", False))
        return task_gen, task_ok

    def capture_git_write_generation(self) -> tuple[int, bool]:
        """Atomically snapshot the current git-write generation token and enabled state."""
        with self.server._remote_desktop_guard_lock:
            git_gen = int(getattr(self.server, "_git_write_gen", 1))
            git_ok = bool(getattr(self.server, "remote_git_write_enabled", False))
        return git_gen, git_ok

    def capture_terminal_generation(self) -> tuple[int, bool]:
        """Atomically snapshot the current terminal generation token and enabled state."""
        with self.server._remote_desktop_guard_lock:
            term_gen = int(getattr(self.server, "_terminal_gen", 1))
            term_ok = bool(getattr(self.server, "remote_terminal_enabled", False))
        return term_gen, term_ok

    def is_desktop_authorized(
        self,
        ws: ServerConnection,
        *,
        expected_gen: int,
        conn_epoch: int | None = None,
        conn_sid: str | None = None,
        session_exp_ts: int | None = None,
    ) -> bool:
        """Return True iff remote desktop generation matches, capability is enabled, and WS credential is valid."""
        with self.server._remote_desktop_guard_lock:
            if int(self.server._remote_desktop_gen) != int(expected_gen):
                return False
            if not self._is_desktop_enabled_fast():
                return False
        return self.is_ws_authorized(
            ws,
            conn_epoch=conn_epoch,
            conn_sid=conn_sid,
            session_exp_ts=session_exp_ts,
        )

    def make_desktop_input_guard(
        self,
        ws: ServerConnection,
        *,
        expected_gen: int,
        conn_epoch: int,
        conn_sid: str,
        session_exp_ts: int,
    ) -> Callable[[], bool]:
        """Build a zero-arg callable guard for blocking Win32 desktop input barriers & thread scopes."""

        def _guard_still_authorized() -> bool:
            return self.is_desktop_authorized(
                ws,
                expected_gen=expected_gen,
                conn_epoch=conn_epoch,
                conn_sid=conn_sid,
                session_exp_ts=session_exp_ts,
            )

        return _guard_still_authorized

    def authorize_screen_frame(self, ws: ServerConnection) -> tuple[bool, str, int]:
        """Check before sending each live-screen frame that subscription generation and session remain valid."""
        with self.server._remote_desktop_guard_lock:
            sub_gen = int(self.server._screen_sub_gens.get(ws, 0))
            desk_ok = bool(
                self._is_desktop_enabled_fast()
                and sub_gen > 0
                and sub_gen == int(self.server._remote_desktop_gen)
            )
        if not desk_ok:
            return False, "", 0
        ep = int(self.server._client_epochs.get(ws, 0))
        exp_ts = int(self.server._client_expiries.get(ws, 0))
        sid = str(self.server._client_session_ids.get(ws, ""))
        if not self.is_ws_authorized(ws, conn_epoch=ep, conn_sid=sid, session_exp_ts=exp_ts):
            return False, "", 0
        return True, sid, exp_ts

    def is_capability_authorized(
        self,
        ws: ServerConnection,
        capability: str,
        *,
        expected_gen: int = 0,
        conn_epoch: int | None = None,
        conn_sid: str | None = None,
        session_exp_ts: int | None = None,
    ) -> bool:
        """Unified fail-closed capability gate extensible to Phase 2+ task/git/terminal subsystems."""
        if not self.is_ws_authorized(
            ws,
            conn_epoch=conn_epoch,
            conn_sid=conn_sid,
            session_exp_ts=session_exp_ts,
        ):
            return False
        cap = (capability or "").strip().lower()
        if cap == "remote_desktop":
            if expected_gen > 0:
                return self.is_desktop_authorized(
                    ws,
                    expected_gen=expected_gen,
                    conn_epoch=conn_epoch,
                    conn_sid=conn_sid,
                    session_exp_ts=session_exp_ts,
                )
            with self.server._remote_desktop_guard_lock:
                if not self._is_desktop_enabled_fast():
                    return False
                return bool(self.server._build_capabilities()["remote_desktop"]["enabled"])
        if cap == "remote_clipboard":
            plat = getattr(self.server, "_platform", None)
            if plat is not None and not bool(getattr(plat, "supports_clipboard", True)):
                return False
            return bool(self.server.remote_clipboard_enabled)
        if cap == "remote_task_runner":
            with self.server._remote_desktop_guard_lock:
                if expected_gen > 0 and int(getattr(self.server, "_task_runner_gen", 1)) != int(expected_gen):
                    return False
                return bool(getattr(self.server, "remote_task_runner_enabled", False))
        if cap == "remote_git_write":
            with self.server._remote_desktop_guard_lock:
                if expected_gen > 0 and int(getattr(self.server, "_git_write_gen", 1)) != int(expected_gen):
                    return False
                return bool(getattr(self.server, "remote_git_write_enabled", False))
        if cap == "remote_terminal":
            with self.server._remote_desktop_guard_lock:
                if expected_gen > 0 and int(getattr(self.server, "_terminal_gen", 1)) != int(expected_gen):
                    return False
                return bool(getattr(self.server, "remote_terminal_enabled", False))
        return False
