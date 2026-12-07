"""Controlled interactive terminal manager (Phase 2 Tier 3) via ConPTY (Windows) or POSIX PTY.

Strictly gated behind explicit `REMOTE_TERMINAL_ENABLED=true`, isolated inside workspace root,
bound to `Win32JobObject` (on Windows) / process group (on POSIX), scrubbed of Stayy secrets,
and bound to WebSocket / session revocation fences.
"""

from __future__ import annotations

import asyncio
import codecs
import contextlib
import ctypes
import logging
import os
import queue
import shutil
import signal
import struct
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .agents.base import kill_pid_tree_sync
from .task_runner import Win32JobObject, resolve_task_cwd, sanitized_task_runner_env
from .tunnel_utils import scrub_secrets_from_text

logger = logging.getLogger(__name__)

_MAX_CONCURRENT_TERMS = 2
_MAX_INPUT_BYTES = 4096
_DEFAULT_IDLE_TIMEOUT_SEC = 1800

if sys.platform == "win32":
    from ctypes import wintypes

    _PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = 0x00020016
    _EXTENDED_STARTUPINFO_PRESENT = 0x00080000
    _CREATE_UNICODE_ENVIRONMENT = 0x00000400
    _STARTF_USESTDHANDLES = 0x00000100
    _INVALID_HANDLE_VAL = ctypes.c_void_p(-1).value
    _WAIT_OBJECT_0 = 0x00000000

    class _COORD(ctypes.Structure):
        _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]

    class _STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.c_void_p),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class _STARTUPINFOEXW(ctypes.Structure):
        _fields_ = [
            ("StartupInfo", _STARTUPINFOW),
            ("lpAttributeList", ctypes.c_void_p),
        ]

    class _PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE),
            ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
        ]

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.CreatePipe.argtypes = [
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    _k32.CreatePipe.restype = wintypes.BOOL
    _k32.CreatePseudoConsole.argtypes = [
        _COORD,
        wintypes.HANDLE,
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    _k32.CreatePseudoConsole.restype = ctypes.c_long
    _k32.ResizePseudoConsole.argtypes = [wintypes.HANDLE, _COORD]
    _k32.ResizePseudoConsole.restype = ctypes.c_long
    _k32.ClosePseudoConsole.argtypes = [wintypes.HANDLE]
    _k32.ClosePseudoConsole.restype = None
    _k32.InitializeProcThreadAttributeList.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    _k32.InitializeProcThreadAttributeList.restype = wintypes.BOOL
    _k32.UpdateProcThreadAttribute.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    _k32.UpdateProcThreadAttribute.restype = wintypes.BOOL
    _k32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
    _k32.DeleteProcThreadAttributeList.restype = None
    _k32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.BOOL,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.POINTER(_STARTUPINFOEXW),
        ctypes.POINTER(_PROCESS_INFORMATION),
    ]
    _k32.CreateProcessW.restype = wintypes.BOOL
    _k32.ReadFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    _k32.ReadFile.restype = wintypes.BOOL
    _k32.WriteFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    _k32.WriteFile.restype = wintypes.BOOL
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL
    _k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _k32.WaitForSingleObject.restype = wintypes.DWORD
    _k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _k32.GetExitCodeProcess.restype = wintypes.BOOL
    _cancel_io_ex = getattr(_k32, "CancelIoEx", None)
    if _cancel_io_ex is not None:
        _cancel_io_ex.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        _cancel_io_ex.restype = wintypes.BOOL

    def _handle_int(h: Any) -> int:
        if hasattr(h, "value") and not isinstance(h, (int, bytes, str)):
            val = getattr(h, "value", None)
            return int(val) if val else 0
        if not h:
            return 0
        try:
            return int(h)
        except (TypeError, ValueError):
            return 0

    def _valid_h(h: Any) -> bool:
        val = _handle_int(h)
        return val != 0 and val != _INVALID_HANDLE_VAL
else:  # pragma: no cover
    import fcntl
    import pty
    import termios


def _clamp_dims(cols: Any, rows: Any) -> tuple[int, int]:
    try:
        c = int(cols)
    except (TypeError, ValueError):
        c = 80
    try:
        r = int(rows)
    except (TypeError, ValueError):
        r = 24
    return max(20, min(240, c)), max(8, min(120, r))


class _PtyBackend:
    """Platform PTY handle abstraction supporting ConPTY on Win32 and openpty on POSIX."""

    def __init__(self, cwd: Path, cols: int, rows: int) -> None:
        self.pid: int = 0
        self.job = Win32JobObject()
        self.job_attached: bool = False
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._closing: bool = False
        self._closed: bool = False
        self._io_in_use: int = 0

        clean_env = sanitized_task_runner_env()
        clean_env["TERM"] = "xterm-256color"

        if sys.platform == "win32":
            self._h_in_write: Any = None
            self._h_out_read: Any = None
            self._h_pc: Any = None
            self._h_proc: Any = None
            self._h_thread: Any = None
            self._deferred_win32_handles: list[Any] = []
            self._spawn_win32_conpty(cwd, cols, rows, clean_env)
        else:  # pragma: no cover
            self._master_fd: int = -1
            self._deferred_close_fd: int = -1
            self._proc_posix: subprocess.Popen[bytes] | None = None
            self._posix_exit_code: int | None = None
            self._spawn_posix_pty(cwd, cols, rows, clean_env)

    def _spawn_win32_conpty(self, cwd: Path, cols: int, rows: int, clean_env: dict[str, str]) -> None:
        in_read = wintypes.HANDLE()
        in_write = wintypes.HANDLE()
        out_read = wintypes.HANDLE()
        out_write = wintypes.HANDLE()

        if not _k32.CreatePipe(ctypes.byref(in_read), ctypes.byref(in_write), None, 0):
            raise OSError(f"CreatePipe(stdin) failed: {ctypes.get_last_error()}")
        if not _k32.CreatePipe(ctypes.byref(out_read), ctypes.byref(out_write), None, 0):
            _k32.CloseHandle(in_read)
            _k32.CloseHandle(in_write)
            raise OSError(f"CreatePipe(stdout) failed: {ctypes.get_last_error()}")

        h_pc = wintypes.HANDLE()
        coord = _COORD(int(cols), int(rows))
        hr = _k32.CreatePseudoConsole(coord, in_read, out_write, 0, ctypes.byref(h_pc))
        if hr != 0 or not _valid_h(h_pc):
            for h in (in_read, in_write, out_read, out_write):
                with contextlib.suppress(Exception):
                    _k32.CloseHandle(h)
            raise OSError(f"CreatePseudoConsole failed: HRESULT=0x{hr & 0xFFFFFFFF:08X}")

        attr_size = ctypes.c_size_t(0)
        _k32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(attr_size))
        attr_buf = ctypes.create_string_buffer(attr_size.value)
        if not _k32.InitializeProcThreadAttributeList(attr_buf, 1, 0, ctypes.byref(attr_size)):
            _k32.ClosePseudoConsole(h_pc)
            for h in (in_read, in_write, out_read, out_write):
                with contextlib.suppress(Exception):
                    _k32.CloseHandle(h)
            raise OSError(f"InitializeProcThreadAttributeList failed: {ctypes.get_last_error()}")

        ok_upd = _k32.UpdateProcThreadAttribute(
            attr_buf,
            0,
            _PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            ctypes.c_void_p(_handle_int(h_pc)),
            ctypes.sizeof(wintypes.HANDLE),
            None,
            None,
        )
        if not ok_upd:
            err = ctypes.get_last_error()
            _k32.DeleteProcThreadAttributeList(attr_buf)
            _k32.ClosePseudoConsole(h_pc)
            for h in (in_read, in_write, out_read, out_write):
                with contextlib.suppress(Exception):
                    _k32.CloseHandle(h)
            raise OSError(f"UpdateProcThreadAttribute failed: {err}")

        si_ex = _STARTUPINFOEXW()
        si_ex.StartupInfo.cb = ctypes.sizeof(_STARTUPINFOEXW)
        si_ex.StartupInfo.dwFlags = _STARTF_USESTDHANDLES
        si_ex.lpAttributeList = ctypes.cast(attr_buf, ctypes.c_void_p)
        proc_info = _PROCESS_INFORMATION()

        comspec = os.environ.get("COMSPEC") or shutil.which("cmd.exe") or "cmd.exe"
        cmd_line = f'"{comspec}" /D'
        cmd_buf = ctypes.create_unicode_buffer(cmd_line)

        env_items = sorted(clean_env.items(), key=lambda kv: kv[0].upper())
        env_block = "".join(f"{k}={v}\x00" for k, v in env_items) + "\x00"
        env_buf = ctypes.create_unicode_buffer(env_block)

        ok_proc = _k32.CreateProcessW(
            None,
            cmd_buf,
            None,
            None,
            False,
            _EXTENDED_STARTUPINFO_PRESENT | _CREATE_UNICODE_ENVIRONMENT,
            ctypes.cast(env_buf, ctypes.c_void_p),
            str(cwd),
            ctypes.byref(si_ex),
            ctypes.byref(proc_info),
        )
        create_err = ctypes.get_last_error()
        _k32.DeleteProcThreadAttributeList(attr_buf)
        # Close ConPTY's owned pipe ends immediately so ClosePseudoConsole triggers EOF on out_read
        with contextlib.suppress(Exception):
            _k32.CloseHandle(in_read)
        with contextlib.suppress(Exception):
            _k32.CloseHandle(out_write)

        if not ok_proc:
            _k32.ClosePseudoConsole(h_pc)
            with contextlib.suppress(Exception):
                _k32.CloseHandle(in_write)
            with contextlib.suppress(Exception):
                _k32.CloseHandle(out_read)
            raise OSError(f"CreateProcessW failed: {create_err}")

        self.pid = int(proc_info.dwProcessId)
        self._h_pc = wintypes.HANDLE(_handle_int(h_pc))
        self._h_in_write = wintypes.HANDLE(_handle_int(in_write))
        self._h_out_read = wintypes.HANDLE(_handle_int(out_read))
        self._h_proc = wintypes.HANDLE(_handle_int(proc_info.hProcess))
        self._h_thread = wintypes.HANDLE(_handle_int(proc_info.hThread))
        if self.pid:
            self.job_attached = self.job.assign_pid(self.pid)

    def _spawn_posix_pty(
        self, cwd: Path, cols: int, rows: int, clean_env: dict[str, str]
    ) -> None:  # pragma: no cover
        master_fd, slave_fd = pty.openpty()
        winsize = struct.pack("HHHH", rows, cols, 0, 0)
        with contextlib.suppress(Exception):
            fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, winsize)
        shell_bin = shutil.which("bash") or shutil.which("sh") or "/bin/sh"

        def _attach_ctty() -> None:
            with contextlib.suppress(OSError):
                fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        try:
            proc = subprocess.Popen(
                [shell_bin],
                cwd=str(cwd),
                env=clean_env,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                start_new_session=True,
                preexec_fn=_attach_ctty,
                close_fds=True,
            )
        except Exception:
            os.close(master_fd)
            os.close(slave_fd)
            raise
        os.close(slave_fd)
        self._master_fd = master_fd
        self._proc_posix = proc
        self._posix_exit_code = None
        self.pid = int(proc.pid)

    def _release_win32_io(self) -> None:
        handles_to_close: list[Any] = []
        with self._cond:
            self._io_in_use = max(0, self._io_in_use - 1)
            if self._io_in_use == 0:
                if self._closed and self._deferred_win32_handles:
                    handles_to_close = list(self._deferred_win32_handles)
                    self._deferred_win32_handles.clear()
                self._cond.notify_all()
        for h in handles_to_close:
            if _valid_h(h):
                with contextlib.suppress(Exception):
                    _k32.CloseHandle(h)

    def _release_posix_io(self) -> None:  # pragma: no cover
        fd_to_close = -1
        with self._cond:
            self._io_in_use = max(0, self._io_in_use - 1)
            if self._io_in_use == 0:
                if self._closed and self._deferred_close_fd >= 0:
                    fd_to_close, self._deferred_close_fd = self._deferred_close_fd, -1
                self._cond.notify_all()
        if fd_to_close >= 0:
            with contextlib.suppress(Exception):
                os.close(fd_to_close)

    def write_bytes(self, data: bytes) -> bool:
        if not data:
            return True
        if sys.platform == "win32":
            with self._cond:
                if self._closing or self._closed or not _valid_h(self._h_in_write):
                    return False
                h_in = self._h_in_write
                self._io_in_use += 1
            try:
                buf = ctypes.create_string_buffer(data)
                written = wintypes.DWORD(0)
                return bool(_k32.WriteFile(h_in, buf, len(data), ctypes.byref(written), None))
            finally:
                self._release_win32_io()
        with self._cond:  # pragma: no cover
            if self._closing or self._closed or self._master_fd < 0:
                return False
            fd = self._master_fd
            self._io_in_use += 1
        try:
            os.write(fd, data)
            return True
        except OSError:
            return False
        finally:
            self._release_posix_io()

    def read_chunk_blocking(self, max_bytes: int = 4096) -> bytes:
        if sys.platform == "win32":
            with self._cond:
                if self._closing or self._closed or not _valid_h(self._h_out_read):
                    return b""
                h_out = self._h_out_read
            buf = ctypes.create_string_buffer(max_bytes)
            n_read = wintypes.DWORD(0)
            ok = bool(_k32.ReadFile(h_out, buf, max_bytes, ctypes.byref(n_read), None))
            if not ok or n_read.value == 0:
                return b""
            return buf.raw[: int(n_read.value)]
        with self._cond:  # pragma: no cover
            if self._closing or self._closed or self._master_fd < 0:
                return b""
            fd = self._master_fd
            self._io_in_use += 1
        try:
            return os.read(fd, max_bytes)
        except OSError:
            return b""
        finally:
            self._release_posix_io()

    def resize(self, cols: int, rows: int) -> bool:
        if sys.platform == "win32":
            # Execute ResizePseudoConsole under self._cond so ClosePseudoConsole can never race/UAF HPCON
            with self._cond:
                if self._closing or self._closed or not _valid_h(self._h_pc):
                    return False
                hr = _k32.ResizePseudoConsole(self._h_pc, _COORD(int(cols), int(rows)))
                return hr == 0
        with self._cond:  # pragma: no cover
            if self._closing or self._closed or self._master_fd < 0:
                return False
            fd = self._master_fd
            self._io_in_use += 1
        try:
            fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
            return True
        except OSError:
            return False
        finally:
            self._release_posix_io()

    def wait_exit_code(self, timeout_ms: int = 1200) -> int | None:
        if sys.platform == "win32":
            with self._cond:
                if self._closing or self._closed or not _valid_h(self._h_proc):
                    return None
                h_proc = self._h_proc
                self._io_in_use += 1
            try:
                _k32.WaitForSingleObject(h_proc, int(timeout_ms))
                code = wintypes.DWORD(0)
                if _k32.GetExitCodeProcess(h_proc, ctypes.byref(code)):
                    v = int(code.value)
                    return None if v == 259 else v
                return None
            finally:
                self._release_win32_io()
        with self._cond:  # pragma: no cover
            if self._posix_exit_code is not None:
                return self._posix_exit_code
            proc = self._proc_posix
        if proc is None:
            return self._posix_exit_code
        with contextlib.suppress(subprocess.TimeoutExpired):
            rc = proc.wait(timeout=timeout_ms / 1000.0)
            with self._cond:
                self._posix_exit_code = rc
            return rc
        rc = proc.returncode
        if rc is not None:
            with self._cond:
                self._posix_exit_code = rc
        return rc

    def terminate_and_close(self) -> None:
        """Close PTY & terminate entire process tree without UAF or deadlocking blocked I/O."""
        if sys.platform == "win32":
            pid_fb = self.pid
            with self._cond:
                if self._closing or self._closed:
                    return
                self._closing = True
                h_in_cur = self._h_in_write

            # 1. Terminate Job Object + cancel pending synchronous writes FIRST so Wait/Write unblock
            self.job.terminate(pid_fallback=pid_fb)
            if _cancel_io_ex is not None and _valid_h(h_in_cur):
                with contextlib.suppress(Exception):
                    _cancel_io_ex(h_in_cur, None)

            # 2. Wait for in-flight WriteFile / WaitForSingleObject callers to drain before closing handles
            drained = True
            with self._cond:
                deadline = time.monotonic() + 2.0
                while self._io_in_use > 0:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        drained = False
                        break
                    self._cond.wait(timeout=rem)
                self._closed = True
                h_pc, self._h_pc = self._h_pc, None
                h_in, self._h_in_write = self._h_in_write, None
                h_proc, self._h_proc = self._h_proc, None
                h_thread, self._h_thread = self._h_thread, None
                if not drained:
                    for dh in (h_in, h_thread, h_proc):
                        if _valid_h(dh):
                            self._deferred_win32_handles.append(dh)

            # ClosePseudoConsole is always safe here because resize() ran inside self._cond
            if _valid_h(h_pc):
                with contextlib.suppress(Exception):
                    _k32.ClosePseudoConsole(h_pc)
            if drained:
                if _valid_h(h_in):
                    with contextlib.suppress(Exception):
                        _k32.CloseHandle(h_in)
                if _valid_h(h_thread):
                    with contextlib.suppress(Exception):
                        _k32.CloseHandle(h_thread)
                if _valid_h(h_proc):
                    with contextlib.suppress(Exception):
                        _k32.CloseHandle(h_proc)
            return

        with self._cond:  # pragma: no cover
            if self._closing or self._closed:
                return
            self._closing = True
            proc = self._proc_posix

        if self.pid:
            with contextlib.suppress(Exception):
                os.killpg(os.getpgid(self.pid), signal.SIGKILL)
            kill_pid_tree_sync(self.pid)
        if proc is not None:
            with contextlib.suppress(Exception):
                proc.kill()
            with contextlib.suppress(Exception):
                rc = proc.wait(timeout=1.5)
                with self._cond:
                    self._posix_exit_code = rc

        drained = True
        with self._cond:
            deadline = time.monotonic() + 2.0
            while self._io_in_use > 0:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    drained = False
                    break
                self._cond.wait(timeout=rem)
            self._closed = True
            fd, self._master_fd = self._master_fd, -1
            if proc is not None and proc.returncode is not None and self._posix_exit_code is None:
                self._posix_exit_code = proc.returncode
            self._proc_posix = None
            if not drained and fd >= 0:
                self._deferred_close_fd = fd
                fd = -1
        if drained and fd >= 0:
            with contextlib.suppress(Exception):
                os.close(fd)

    def close_read_end(self) -> None:
        if sys.platform == "win32":
            with self._lock:
                h_out, self._h_out_read = self._h_out_read, None
            if _valid_h(h_out):
                with contextlib.suppress(Exception):
                    _k32.CloseHandle(h_out)


@dataclass
class ControlledTerminalSession:
    term_id: str
    owner_ws: Any
    owner_sid: str
    owner_epoch: int
    captured_gen: int
    pty: _PtyBackend
    started_ms: int
    last_active_mono: float = field(default_factory=time.monotonic)
    status: str = "running"  # "running" | "closed"
    close_reason: str = ""
    done_event: asyncio.Event = field(default_factory=asyncio.Event)
    pump_task: asyncio.Task[None] | None = None
    _closing: bool = False


class ControlledTerminalManager:
    """Manages interactive ConPTY/PTY sessions under strict capability, ownership & revocation barriers."""

    def __init__(
        self,
        *,
        max_sessions: int = _MAX_CONCURRENT_TERMS,
        idle_timeout_sec: int = _DEFAULT_IDLE_TIMEOUT_SEC,
        secret_provider: Callable[[], Sequence[str]] | None = None,
    ) -> None:
        self.max_sessions = max(1, int(max_sessions))
        self.idle_timeout_sec = max(30, int(idle_timeout_sec))
        self._secret_provider = secret_provider or (lambda: ())
        self._sessions: dict[str, ControlledTerminalSession] = {}
        self._starting_count: int = 0
        self._lock = threading.Lock()

    def active_count_for(self, owner_ws: Any = None, owner_sid: str = "") -> int:
        with self._lock:
            if owner_ws is None and not owner_sid:
                return sum(1 for s in self._sessions.values() if s.status == "running")
            return sum(
                1
                for s in self._sessions.values()
                if s.status == "running"
                and (s.owner_ws is owner_ws or (bool(owner_sid) and s.owner_sid == owner_sid))
            )

    def _owns_session(self, sess: ControlledTerminalSession, ws: Any, sid: str) -> bool:
        return (ws is not None and sess.owner_ws is ws) or (bool(sid) and sess.owner_sid == sid)

    async def open_session(
        self,
        *,
        workspace: Path,
        cols: int = 80,
        rows: int = 24,
        owner_ws: Any,
        owner_sid: str = "",
        owner_epoch: int = 0,
        captured_gen: int = 0,
        still_authorized: Callable[[], bool] | None = None,
        on_started: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
        on_output: Callable[[str, str], Awaitable[None]] | None = None,
        on_closed: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
    ) -> tuple[bool, dict[str, Any]]:
        if still_authorized is not None and not still_authorized():
            return False, {"error_code": "unauthorized", "message": "会话或能力未授权"}

        cwd_path, cwd_err = await asyncio.to_thread(resolve_task_cwd, workspace, "")
        if cwd_path is None:
            return False, {"error_code": "invalid_cwd", "message": cwd_err or "无效工作区目录"}

        with self._lock:
            running_cnt = sum(1 for s in self._sessions.values() if s.status == "running")
            if running_cnt + self._starting_count >= self.max_sessions:
                return False, {
                    "error_code": "terminal_limit",
                    "message": f"并发终端会话已达上限 ({self.max_sessions})，请先关闭现有终端",
                }
            self._starting_count += 1

        reserved = True
        c_cols, c_rows = _clamp_dims(cols, rows)
        pty_backend: _PtyBackend | None = None
        try:
            try:
                pty_backend = await asyncio.to_thread(_PtyBackend, cwd_path, c_cols, c_rows)
            except Exception as exc:
                return False, {"error_code": "pty_spawn_failed", "message": f"启动受控终端失败：{exc}"}

            def _dispose_unstarted_pty(backend: _PtyBackend) -> None:
                backend.terminate_and_close()
                backend.close_read_end()

            if still_authorized is not None and not still_authorized():
                await asyncio.to_thread(_dispose_unstarted_pty, pty_backend)
                return False, {"error_code": "unauthorized", "message": "启动瞬间会话已吊销"}

            term_id = f"term_{uuid.uuid4().hex[:12]}"
            started_ms = int(time.time() * 1000)
            sess = ControlledTerminalSession(
                term_id=term_id,
                owner_ws=owner_ws,
                owner_sid=owner_sid,
                owner_epoch=int(owner_epoch),
                captured_gen=int(captured_gen),
                pty=pty_backend,
                started_ms=started_ms,
            )
            with self._lock:
                self._sessions[term_id] = sess
                self._starting_count = max(0, self._starting_count - 1)
                reserved = False
        finally:
            if reserved:
                with self._lock:
                    self._starting_count = max(0, self._starting_count - 1)

        start_info = {
            "term_id": term_id,
            "cols": c_cols,
            "rows": c_rows,
            "pid": pty_backend.pid,
            "job_attached": bool(pty_backend.job_attached),
            "backend": "conpty" if sys.platform == "win32" else "pty",
            "started_ms": started_ms,
        }
        try:
            if on_started is not None:
                await on_started(start_info)
            with self._lock:
                already_closing = bool(sess._closing or sess.status != "running")
            if already_closing or (still_authorized is not None and not still_authorized()):
                await self.close_session(term_id, force=True, reason="revoked")
                return False, {"error_code": "unauthorized", "message": "启动瞬间会话已吊销或已关闭"}
        except BaseException:
            await self.close_session(term_id, force=True, reason="startup_failed")
            raise

        loop = asyncio.get_running_loop()
        out_q: queue.Queue[bytes | None] = queue.Queue(maxsize=256)
        new_data_evt = asyncio.Event()
        eof_evt = threading.Event()

        def _notify_async() -> None:
            new_data_evt.set()

        def _reader_thread() -> None:
            try:
                while True:
                    raw = pty_backend.read_chunk_blocking(4096)
                    if not raw:
                        break
                    try:
                        out_q.put(raw, timeout=0.2)
                        with contextlib.suppress(RuntimeError):
                            loop.call_soon_threadsafe(_notify_async)
                    except queue.Full:
                        pass
            finally:
                eof_evt.set()
                pty_backend.close_read_end()
                with contextlib.suppress(queue.Full):
                    out_q.put_nowait(None)
                with contextlib.suppress(RuntimeError):
                    loop.call_soon_threadsafe(_notify_async)

        r_thread = threading.Thread(target=_reader_thread, name=f"pty-read-{term_id}", daemon=True)
        r_thread.start()

        async def _pump_session() -> None:
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            revoked_mid = False
            exit_code: int | None = None
            try:
                eof_seen = False
                while not eof_seen:
                    if still_authorized is not None and not still_authorized():
                        revoked_mid = True
                        with self._lock:
                            sess.close_reason = "revoked"
                        await asyncio.to_thread(pty_backend.terminate_and_close)
                        break

                    if (time.monotonic() - sess.last_active_mono) > float(self.idle_timeout_sec):
                        with self._lock:
                            sess.close_reason = "idle_timeout"
                        await asyncio.to_thread(pty_backend.terminate_and_close)
                        break

                    drained_any = False
                    while True:
                        try:
                            item = out_q.get_nowait()
                        except queue.Empty:
                            break
                        drained_any = True
                        if item is None:
                            eof_seen = True
                            break
                        if still_authorized is not None and not still_authorized():
                            revoked_mid = True
                            break
                        text_chunk = decoder.decode(item, final=False)
                        if text_chunk and on_output is not None:
                            secrets = tuple(self._secret_provider() or ())
                            await on_output(term_id, scrub_secrets_from_text(text_chunk, secrets))

                    if revoked_mid:
                        await asyncio.to_thread(pty_backend.terminate_and_close)
                        break
                    if eof_seen:
                        break

                    if not drained_any:
                        if eof_evt.is_set() and out_q.empty():
                            eof_seen = True
                            break
                        new_data_evt.clear()
                        if eof_evt.is_set() and out_q.empty():
                            eof_seen = True
                            break
                        if out_q.empty():
                            with contextlib.suppress(asyncio.TimeoutError):
                                await asyncio.wait_for(new_data_evt.wait(), timeout=0.5)

                tail = "" if revoked_mid else decoder.decode(b"", final=True)
                if tail and on_output is not None:
                    if still_authorized is None or still_authorized():
                        secrets = tuple(self._secret_provider() or ())
                        await on_output(term_id, scrub_secrets_from_text(tail, secrets))

                exit_code = await asyncio.to_thread(pty_backend.wait_exit_code, 800)
            except asyncio.CancelledError:
                await asyncio.to_thread(pty_backend.terminate_and_close)
                raise
            finally:
                await asyncio.to_thread(pty_backend.terminate_and_close)
                with self._lock:
                    sess.status = "closed"
                    if not sess.close_reason:
                        sess.close_reason = "revoked" if revoked_mid else "exited"
                    reason_snap = sess.close_reason
                    self._sessions.pop(term_id, None)
                sess.done_event.set()
                if on_closed is not None and not revoked_mid:
                    allow_emit = still_authorized() if still_authorized is not None else True
                    if allow_emit and reason_snap not in {
                        "revoked",
                        "session_revoked",
                        "revoke_all",
                        "session_expired",
                        "client_disconnected",
                    }:
                        with contextlib.suppress(Exception):
                            await on_closed(
                                {
                                    "term_id": term_id,
                                    "exit_code": exit_code,
                                    "reason": reason_snap,
                                    "closed_ms": int(time.time() * 1000),
                                }
                            )

        sess.pump_task = asyncio.create_task(_pump_session())
        return True, start_info

    async def write_input(
        self,
        term_id: str,
        data: str,
        *,
        requester_ws: Any,
        requester_sid: str = "",
    ) -> tuple[bool, str]:
        raw = str(data or "")
        if not raw:
            return False, "输入为空"
        raw_bytes = raw.encode("utf-8", errors="replace")[:_MAX_INPUT_BYTES]
        with self._lock:
            sess = self._sessions.get(str(term_id or "").strip())
            if sess is None or sess.status != "running":
                return False, "终端会话不存在或已关闭"
            if not self._owns_session(sess, requester_ws, requester_sid):
                return False, "无权操作其他会话的终端"
            sess.last_active_mono = time.monotonic()

        ok = await asyncio.to_thread(sess.pty.write_bytes, raw_bytes)
        return (True, "ok") if ok else (False, "终端已断开")

    async def resize(
        self,
        term_id: str,
        cols: Any,
        rows: Any,
        *,
        requester_ws: Any,
        requester_sid: str = "",
    ) -> tuple[bool, str]:
        with self._lock:
            sess = self._sessions.get(str(term_id or "").strip())
            if sess is None or sess.status != "running":
                return False, "终端会话不存在或已关闭"
            if not self._owns_session(sess, requester_ws, requester_sid):
                return False, "无权调整其他会话的终端尺寸"
            sess.last_active_mono = time.monotonic()
        c_cols, c_rows = _clamp_dims(cols, rows)
        ok = await asyncio.to_thread(sess.pty.resize, c_cols, c_rows)
        return (True, "ok") if ok else (False, "终端尺寸调整失败")

    async def close_session(
        self,
        term_id: str,
        *,
        requester_ws: Any = None,
        requester_sid: str = "",
        force: bool = False,
        reason: str = "user_closed",
    ) -> tuple[bool, str]:
        with self._lock:
            sess = self._sessions.get(str(term_id or "").strip())
            if sess is None or sess.status != "running":
                return False, "终端未运行"
            if not force and not self._owns_session(sess, requester_ws, requester_sid):
                return False, "无权关闭其他会话的终端"
            sess.close_reason = reason
            sess._closing = True
            has_pump = sess.pump_task is not None

        def _force_dispose() -> None:
            sess.pty.terminate_and_close()
            if not has_pump:
                sess.pty.close_read_end()

        await asyncio.to_thread(_force_dispose)
        if not has_pump:
            with self._lock:
                sess.status = "closed"
                if not sess.close_reason:
                    sess.close_reason = reason
                self._sessions.pop(sess.term_id, None)
            sess.done_event.set()
            return True, "终端已关闭"

        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(sess.done_event.wait(), timeout=2.5)
        return True, "终端已关闭"

    async def _cancel_matching(
        self, predicate: Callable[[ControlledTerminalSession], bool], *, reason: str
    ) -> int:
        with self._lock:
            targets = [s for s in self._sessions.values() if s.status == "running" and predicate(s)]
            for s in targets:
                s.close_reason = reason
                s._closing = True
        if not targets:
            return 0

        def _dispose_target(s: ControlledTerminalSession) -> None:
            s.pty.terminate_and_close()
            if s.pump_task is None:
                s.pty.close_read_end()

        await asyncio.gather(
            *(asyncio.to_thread(_dispose_target, s) for s in targets),
            return_exceptions=True,
        )
        unpumped = [s for s in targets if s.pump_task is None]
        pumped = [s for s in targets if s.pump_task is not None]
        if unpumped:
            with self._lock:
                for s in unpumped:
                    s.status = "closed"
                    if not s.close_reason:
                        s.close_reason = reason
                    self._sessions.pop(s.term_id, None)
            for s in unpumped:
                s.done_event.set()
        if pumped:
            await asyncio.gather(
                *(asyncio.wait_for(s.done_event.wait(), timeout=2.5) for s in pumped),
                return_exceptions=True,
            )
        return len(targets)

    async def cancel_by_session(self, session_id: str, *, reason: str = "session_revoked") -> int:
        clean_sid = str(session_id or "").strip()
        if not clean_sid:
            return 0
        return await self._cancel_matching(lambda s: s.owner_sid == clean_sid, reason=reason)

    async def cancel_below_epoch(self, min_epoch: int, *, reason: str = "revoke_all") -> int:
        return await self._cancel_matching(lambda s: s.owner_epoch < int(min_epoch), reason=reason)

    async def cancel_by_ws(self, ws: Any, *, reason: str = "client_disconnected") -> int:
        return await self._cancel_matching(lambda s: s.owner_ws is ws, reason=reason)

    async def cancel_all(self, *, reason: str = "capability_disabled") -> int:
        return await self._cancel_matching(lambda _s: True, reason=reason)
