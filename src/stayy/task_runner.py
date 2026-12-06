"""Whitelisted Task Runner (Phase 2 Tier 1) with strict no-shell execution and Win32 Job Object containment."""

from __future__ import annotations

import asyncio
import codecs
import contextlib
import ctypes
import json
import logging
import os
import re
import signal
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .agents.base import is_path_safe_no_reparse, kill_pid_tree_sync
from .desktop_tools import CREATE_NO_WINDOW, _resolve_inside_workspace
from .tunnel_utils import sanitized_subprocess_env, scrub_secrets_from_text

logger = logging.getLogger(__name__)

_TASK_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_WIN_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_MAX_TASKS_CONFIG_BYTES = 256 * 1024
_MAX_TASKS_COUNT = 100
_MAX_ARGV_LEN = 64
_MIN_TIMEOUT_SEC = 5
_MAX_TIMEOUT_SEC = 1800
_DEFAULT_TIMEOUT_SEC = 300
_DEFAULT_MAX_CONCURRENT = 3
_DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024

_EXTRA_STRIPPED_ENV_KEYS: frozenset[str] = frozenset(
    {
        "WEB_ACCESS_TOKEN",
        "STAYY_ADMIN_SECRET",
        "DEEPSEEK_API_KEY",
        "DOUBAO_ARK_API_KEY",
        "BARK_PUSH_URL",
        "CLOUDFLARE_TUNNEL_TOKEN",
        "TUNNEL_TOKEN",
    }
)


def _strip_ctrl_chars(raw: Any, max_len: int = 120) -> str:
    txt = "".join(ch for ch in str(raw or "") if ord(ch) >= 0x20 and ord(ch) != 0x7F)
    return txt.strip()[:max_len]


def _validate_rel_cwd(raw_cwd: Any) -> tuple[bool, str, str]:
    if raw_cwd is None or raw_cwd == "":
        return True, "", ""
    if not isinstance(raw_cwd, str):
        return False, "", "cwd_rel 必须为字符串"
    if "\x00" in raw_cwd or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_cwd):
        return False, "", "cwd_rel 包含非法控制字符"
    clean = raw_cwd.strip()
    if not clean or clean in {".", "./", ".\\"}:
        return True, "", ""
    if clean.startswith(("/", "\\")) or _WIN_DRIVE_PREFIX_RE.match(clean):
        return False, "", "cwd_rel 不允许使用绝对路径"
    parts = [p for p in re.split(r"[/\\]+", clean) if p and p != "."]
    if any(p == ".." for p in parts):
        return False, "", "cwd_rel 不允许包含 .. 越界路径"
    return True, "/".join(parts), ""


def resolve_trusted_task_config_path(
    project_dir: Path,
    configured_file: str = "",
    explicit_path: Path | None = None,
) -> Path:
    """Resolve the host-trusted `tasks.json` location without dereferencing symlinks."""
    if explicit_path is not None:
        return Path(explicit_path)
    raw = str(configured_file or "").strip()
    if raw:
        cand = Path(raw).expanduser()
        return cand if cand.is_absolute() else (project_dir / cand)
    return project_dir / "config" / "tasks.json"


def _scrub_command_preview(argv: Sequence[str], secrets_to_mask: Sequence[str] = ()) -> str:
    parts: list[str] = []
    for arg in argv:
        if not arg or any(ch.isspace() for ch in arg):
            parts.append(json.dumps(arg, ensure_ascii=False))
        else:
            parts.append(arg)
    joined = " ".join(parts)
    if secrets_to_mask:
        joined = scrub_secrets_from_text(joined, secrets_to_mask)
    if len(joined) > 120:
        return joined[:117] + "..."
    return joined


@dataclass(frozen=True)
class TaskSpec:
    """Validated server-side task whitelist entry."""

    id: str
    label: str
    argv: tuple[str, ...]
    description: str = ""
    cwd_rel: str = ""
    timeout_sec: int = _DEFAULT_TIMEOUT_SEC

    def to_public_dict(self, secrets_to_mask: Sequence[str] = ()) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "description": self.description,
            "cwd_rel": self.cwd_rel,
            "timeout_sec": self.timeout_sec,
            "command_preview": _scrub_command_preview(self.argv, secrets_to_mask),
        }


def load_task_catalog(config_path: Path) -> tuple[list[TaskSpec], str]:
    """Load and strictly validate trusted whitelist tasks from `config_path`.

    Never executes or trusts workspace-local `.stayy/tasks.json`; refuses symlinks/junctions.
    Returns `(tasks, error_message)`. Missing file yields `([], "")`.
    """
    try:
        os.lstat(config_path)
    except FileNotFoundError:
        return [], ""
    except OSError as exc:
        return [], f"无法检查任务白名单配置：{exc}"

    if not is_path_safe_no_reparse(config_path):
        return [], "任务白名单配置文件包含不安全的符号链接或目录联结，已拒绝加载"

    try:
        st = config_path.stat()
    except OSError as exc:
        return [], f"无法读取任务白名单文件状态：{exc}"

    if not config_path.is_file():
        return [], "任务白名单路径不是常规文件"
    if st.st_size > _MAX_TASKS_CONFIG_BYTES:
        return [], "任务白名单配置文件超过 256KB 限制"

    try:
        raw_obj = json.loads(config_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [], f"任务白名单 JSON 解析失败：{exc}"

    if not isinstance(raw_obj, dict) or not isinstance(raw_obj.get("tasks"), list):
        return [], "任务白名单格式无效：缺少 tasks 数组"

    raw_tasks = raw_obj["tasks"]
    if len(raw_tasks) > _MAX_TASKS_COUNT:
        return [], f"任务数量超过上限 ({_MAX_TASKS_COUNT})"

    specs: list[TaskSpec] = []
    seen_ids: set[str] = set()
    for idx, entry in enumerate(raw_tasks):
        if not isinstance(entry, dict):
            return [], f"任务配置第 {idx + 1} 项不是对象"
        tid = str(entry.get("id") or "").strip()
        if not _TASK_ID_RE.match(tid):
            return [], f"任务 ID 无效：{tid!r}"
        if tid in seen_ids:
            return [], f"任务 ID 重复：{tid}"
        seen_ids.add(tid)

        label = _strip_ctrl_chars(entry.get("label") or tid, max_len=80)
        if not label:
            return [], f"任务 {tid} 缺少有效的 label"
        desc = _strip_ctrl_chars(entry.get("description") or "", max_len=200)

        raw_argv = entry.get("argv")
        if not isinstance(raw_argv, list) or not (1 <= len(raw_argv) <= _MAX_ARGV_LEN):
            return [], f"任务 {tid} 的 argv 必须为 1..{_MAX_ARGV_LEN} 项字符串数组（禁止 shell 字符串）"
        cleaned_argv: list[str] = []
        for a_idx, arg in enumerate(raw_argv):
            if not isinstance(arg, str) or "\x00" in arg:
                return [], f"任务 {tid} 的 argv[{a_idx}] 存在非法非字符串或 NUL 字节"
            if a_idx == 0 and not arg.strip():
                return [], f"任务 {tid} 的可执行文件名 argv[0] 不能为空"
            cleaned_argv.append(arg)

        ok_cwd, cwd_rel, cwd_err = _validate_rel_cwd(entry.get("cwd_rel"))
        if not ok_cwd:
            return [], f"任务 {tid} 的工作子目录非法：{cwd_err}"

        raw_timeout = entry.get("timeout_sec", _DEFAULT_TIMEOUT_SEC)
        if isinstance(raw_timeout, bool):
            return [], f"任务 {tid} 的 timeout_sec 类型无效"
        try:
            t_sec = int(raw_timeout)
        except (TypeError, ValueError):
            return [], f"任务 {tid} 的 timeout_sec 必须为整数"
        t_sec = max(_MIN_TIMEOUT_SEC, min(_MAX_TIMEOUT_SEC, t_sec))

        specs.append(
            TaskSpec(
                id=tid,
                label=label,
                argv=tuple(cleaned_argv),
                description=desc,
                cwd_rel=cwd_rel,
                timeout_sec=t_sec,
            )
        )
    return specs, ""


def resolve_task_cwd(workspace: Path, cwd_rel: str) -> tuple[Path | None, str]:
    """Resolve `cwd_rel` strictly inside `workspace`, verifying no symlinks or junctions exist."""
    if not is_path_safe_no_reparse(workspace):
        return None, "工作区根目录包含不安全的符号链接或目录联结"
    if not workspace.is_dir():
        return None, "当前工作区目录不存在"

    ok_rel, norm_rel, rel_err = _validate_rel_cwd(cwd_rel)
    if not ok_rel:
        return None, rel_err

    if not norm_rel:
        return workspace.resolve(), ""

    raw_target = workspace / norm_rel
    if not is_path_safe_no_reparse(raw_target):
        return None, "任务工作子目录存在或穿过符号链接/目录联结，已拒绝执行"

    resolved = _resolve_inside_workspace(workspace, norm_rel)
    if resolved is None or not resolved.is_dir():
        return None, f"任务工作子目录不存在或越界：{norm_rel}"
    return resolved, ""


def sanitized_task_runner_env() -> dict[str, str]:
    """Return a clean subprocess env stripped of Stayy secrets and configured for UTF-8 unbuffered output."""
    base = sanitized_subprocess_env()
    cleaned = {k: v for k, v in base.items() if str(k).upper() not in _EXTRA_STRIPPED_ENV_KEYS}
    cleaned["PYTHONIOENCODING"] = "utf-8"
    cleaned["PYTHONUNBUFFERED"] = "1"
    cleaned.setdefault("CI", "true")
    return cleaned


if sys.platform == "win32":
    from ctypes import wintypes

    _PROCESS_SET_QUOTA = 0x0100
    _PROCESS_TERMINATE = 0x0001
    _SYNCHRONIZE = 0x00100000
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
    _INVALID_HANDLE_INT = ctypes.c_void_p(-1).value

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    _kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    _kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    _kernel32.SetInformationJobObject.restype = wintypes.BOOL
    _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.OpenProcess.restype = wintypes.HANDLE
    _kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    _kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _kernel32.TerminateJobObject.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL

    def _is_valid_win_handle(handle: Any) -> bool:
        if not handle:
            return False
        try:
            val = int(handle)
        except (TypeError, ValueError):
            return False
        return val != 0 and val != _INVALID_HANDLE_INT
else:  # pragma: no cover - non-Windows stubs
    _is_valid_win_handle = lambda _h: False  # noqa: E731


def _kill_process_group_fallback(pid: int) -> None:
    if not pid or pid <= 0:
        return
    if sys.platform == "win32":
        kill_pid_tree_sync(pid)
        return
    try:
        pgid = os.getpgid(int(pid))
        os.killpg(pgid, signal.SIGKILL)
    except Exception:
        kill_pid_tree_sync(pid)


class Win32JobObject:
    """Thread-safe Win32 Job Object with `KILL_ON_JOB_CLOSE` for whole-tree process containment."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._handle: Any = None
        self.attached: bool = False
        self.last_error: str = ""
        self._closed: bool = False

        if sys.platform != "win32":
            return

        h_job = _kernel32.CreateJobObjectW(None, None)
        if not _is_valid_win_handle(h_job):
            err_no = ctypes.get_last_error()
            self.last_error = f"CreateJobObjectW failed (winerr={err_no})"
            logger.warning("Task runner %s", self.last_error)
            return

        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok_set = _kernel32.SetInformationJobObject(
            h_job,
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok_set:
            err_no = ctypes.get_last_error()
            _kernel32.CloseHandle(h_job)
            self.last_error = f"SetInformationJobObject failed (winerr={err_no})"
            logger.warning("Task runner %s", self.last_error)
            return

        self._handle = h_job

    def assign_pid(self, pid: int) -> bool:
        """Bind `pid` (and all future descendants) to this Win32 Job Object."""
        if sys.platform != "win32" or not pid or pid <= 0:
            return False
        with self._lock:
            if self._closed or not _is_valid_win_handle(self._handle):
                return False
            h_proc = _kernel32.OpenProcess(
                _PROCESS_SET_QUOTA | _PROCESS_TERMINATE | _SYNCHRONIZE,
                False,
                int(pid),
            )
            if not _is_valid_win_handle(h_proc):
                err_no = ctypes.get_last_error()
                self.last_error = f"OpenProcess({pid}) failed (winerr={err_no})"
                logger.warning("Task runner %s", self.last_error)
                return False
            try:
                ok_assign = bool(_kernel32.AssignProcessToJobObject(self._handle, h_proc))
                if not ok_assign:
                    err_no = ctypes.get_last_error()
                    self.last_error = f"AssignProcessToJobObject({pid}) failed (winerr={err_no})"
                    logger.warning("Task runner %s", self.last_error)
                    return False
                self.attached = True
                return True
            finally:
                _kernel32.CloseHandle(h_proc)

    def terminate(self, *, pid_fallback: int = 0) -> None:
        """Immediately terminate all processes in the Job Object and close handles cleanly."""
        if sys.platform == "win32":
            handle_to_close = None
            with self._lock:
                if _is_valid_win_handle(self._handle):
                    handle_to_close = self._handle
                    self._handle = None
                self._closed = True
            if handle_to_close is not None:
                try:
                    _kernel32.TerminateJobObject(handle_to_close, 1)
                except Exception as exc:
                    logger.debug("TerminateJobObject error: %s", exc)
                try:
                    _kernel32.CloseHandle(handle_to_close)
                except Exception:
                    pass
        if pid_fallback and pid_fallback > 0:
            _kill_process_group_fallback(pid_fallback)

    def close(self) -> None:
        """Release handle on normal completion (`KILL_ON_JOB_CLOSE` sweeps any stray children)."""
        if sys.platform != "win32":
            return
        handle_to_close = None
        with self._lock:
            if _is_valid_win_handle(self._handle):
                handle_to_close = self._handle
                self._handle = None
            self._closed = True
        if handle_to_close is not None:
            try:
                _kernel32.CloseHandle(handle_to_close)
            except Exception:
                pass


@dataclass
class ActiveTaskRun:
    run_id: str
    task_id: str
    label: str
    owner_ws: Any
    owner_sid: str
    owner_epoch: int
    captured_gen: int
    proc: asyncio.subprocess.Process
    job: Win32JobObject
    started_ms: int
    status: str = "running"  # "running" | "succeeded" | "failed" | "cancelled" | "timeout"
    exit_code: int | None = None
    cancel_reason: str = ""
    output_bytes: int = 0
    truncated: bool = False
    done_event: asyncio.Event = field(default_factory=asyncio.Event)
    runner_task: asyncio.Task[None] | None = None
    _killed: bool = False

    def public_summary(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "task_id": self.task_id,
            "label": self.label,
            "status": self.status,
            "exit_code": self.exit_code,
            "started_ms": self.started_ms,
            "truncated": self.truncated,
            "job_attached": bool(self.job.attached),
        }


class WhitelistedTaskRunner:
    """Concurrent, job-contained whitelisted task executor bound to WebSocket session ownership."""

    def __init__(
        self,
        *,
        project_dir: Path,
        config_path: Path,
        max_concurrent: int = _DEFAULT_MAX_CONCURRENT,
        max_output_bytes: int = _DEFAULT_MAX_OUTPUT_BYTES,
        secret_provider: Callable[[], Sequence[str]] | None = None,
    ) -> None:
        self.project_dir = Path(project_dir)
        self.config_path = Path(config_path)
        self.max_concurrent = max(1, int(max_concurrent))
        self.max_output_bytes = max(4096, int(max_output_bytes))
        self._secret_provider = secret_provider or (lambda: ())
        self._runs: dict[str, ActiveTaskRun] = {}
        self._starting_count: int = 0
        self._lock = threading.Lock()

    def load_catalog(self) -> tuple[list[TaskSpec], str]:
        return load_task_catalog(self.config_path)

    def public_catalog(self) -> tuple[list[dict[str, Any]], str]:
        specs, err = self.load_catalog()
        if err:
            return [], err
        secrets = tuple(self._secret_provider() or ())
        return [s.to_public_dict(secrets) for s in specs], ""

    def active_runs_for(self, owner_ws: Any, owner_sid: str = "") -> list[dict[str, Any]]:
        with self._lock:
            out: list[dict[str, Any]] = []
            for run in self._runs.values():
                if run.status != "running":
                    continue
                if run.owner_ws is owner_ws or (owner_sid and run.owner_sid == owner_sid):
                    out.append(run.public_summary())
            return out

    def _prune_finished_locked(self) -> None:
        done_ids = [rid for rid, run in self._runs.items() if run.status != "running"]
        if len(done_ids) > 30:
            for rid in done_ids[:-30]:
                self._runs.pop(rid, None)

    def _terminate_run_tree_sync(self, run: ActiveTaskRun, *, status: str, reason: str) -> None:
        with self._lock:
            if run.status == "running":
                run.status = status
                run.cancel_reason = reason
            already_killed = run._killed
            run._killed = True
        if already_killed:
            return
        pid = int(getattr(run.proc, "pid", 0) or 0)
        run.job.terminate(pid_fallback=pid)
        with contextlib.suppress(Exception):
            if run.proc.returncode is None:
                run.proc.kill()

    async def start_task(
        self,
        *,
        workspace: Path,
        task_id: str,
        owner_ws: Any,
        owner_sid: str = "",
        owner_epoch: int = 0,
        captured_gen: int = 0,
        still_authorized: Callable[[], bool] | None = None,
        on_started: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
        on_output: Callable[[str, str], Awaitable[None]] | None = None,
        on_finished: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
    ) -> tuple[bool, dict[str, Any]]:
        clean_tid = str(task_id or "").strip()
        if not _TASK_ID_RE.match(clean_tid):
            return False, {"error_code": "invalid_task_id", "message": "无效的任务标识"}

        specs, cfg_err = await asyncio.to_thread(self.load_catalog)
        if cfg_err:
            return False, {"error_code": "invalid_config", "message": cfg_err}
        spec = next((s for s in specs if s.id == clean_tid), None)
        if spec is None:
            return False, {"error_code": "unknown_task", "message": f"未在受信任白名单中找到任务：{clean_tid}"}

        if still_authorized is not None and not still_authorized():
            return False, {"error_code": "unauthorized", "message": "会话或能力已失效，已拒绝启动任务"}

        cwd_path, cwd_err = await asyncio.to_thread(resolve_task_cwd, workspace, spec.cwd_rel)
        if cwd_path is None:
            return False, {"error_code": "invalid_cwd", "message": cwd_err or "无效的任务工作目录"}

        with self._lock:
            self._prune_finished_locked()
            running_cnt = sum(1 for r in self._runs.values() if r.status == "running")
            if running_cnt + self._starting_count >= self.max_concurrent:
                return False, {
                    "error_code": "concurrency_limit",
                    "message": f"同时运行中的任务已达上限 ({self.max_concurrent})，请等待完成后再试",
                }
            self._starting_count += 1

        reserved = True
        job: Win32JobObject | None = None
        try:
            if still_authorized is not None and not still_authorized():
                return False, {"error_code": "unauthorized", "message": "会话或能力已失效，已拒绝启动任务"}

            clean_env = sanitized_task_runner_env()
            create_kw: dict[str, Any] = {
                "cwd": str(cwd_path),
                "env": clean_env,
                "stdin": asyncio.subprocess.DEVNULL,
                "stdout": asyncio.subprocess.PIPE,
                "stderr": asyncio.subprocess.STDOUT,
            }
            if sys.platform == "win32":
                create_new_group = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
                create_kw["creationflags"] = CREATE_NO_WINDOW | create_new_group
            else:  # pragma: no cover
                create_kw["start_new_session"] = True

            job = Win32JobObject()
            try:
                proc = await asyncio.create_subprocess_exec(*spec.argv, **create_kw)
            except Exception as exc:
                job.close()
                job = None
                return False, {"error_code": "spawn_failed", "message": f"启动任务进程失败：{exc}"}

            # Zero awaits between subprocess creation and Win32 Job Object attachment + run registration
            if proc.pid:
                job.assign_pid(int(proc.pid))

            run_id = f"tr_{uuid.uuid4().hex[:12]}"
            started_ms = int(time.time() * 1000)
            run = ActiveTaskRun(
                run_id=run_id,
                task_id=spec.id,
                label=spec.label,
                owner_ws=owner_ws,
                owner_sid=owner_sid,
                owner_epoch=int(owner_epoch),
                captured_gen=int(captured_gen),
                proc=proc,
                job=job,
                started_ms=started_ms,
            )
            with self._lock:
                self._runs[run_id] = run
                self._starting_count = max(0, self._starting_count - 1)
                reserved = False
        finally:
            if reserved:
                with self._lock:
                    self._starting_count = max(0, self._starting_count - 1)

        # Re-check authorization & emit start hook safely; clean up process tree if cancelled/errored before pump starts
        try:
            if still_authorized is not None and not still_authorized():
                await asyncio.to_thread(self._terminate_run_tree_sync, run, status="cancelled", reason="revoked")
                run.done_event.set()
                return False, {"error_code": "unauthorized", "message": "启动瞬间会话已吊销，进程树已终止"}

            start_payload = {
                "run_id": run_id,
                "task_id": spec.id,
                "label": spec.label,
                "started_ms": started_ms,
                "job_attached": bool(job.attached),
                "timeout_sec": spec.timeout_sec,
            }
            if on_started is not None:
                await on_started(start_payload)
        except BaseException:
            self._terminate_run_tree_sync(run, status="cancelled", reason="startup_aborted")
            run.done_event.set()
            raise

        async def _pump_and_wait() -> None:
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            loop = asyncio.get_running_loop()
            deadline = loop.time() + float(spec.timeout_sec)
            revoked_mid_run = False
            try:
                stdout = proc.stdout
                while stdout is not None:
                    if still_authorized is not None and not still_authorized():
                        revoked_mid_run = True
                        await asyncio.to_thread(
                            self._terminate_run_tree_sync, run, status="cancelled", reason="revoked"
                        )
                        break

                    with self._lock:
                        cur_status = run.status
                    if cur_status != "running":
                        break

                    rem = deadline - loop.time()
                    if rem <= 0.0:
                        await asyncio.to_thread(
                            self._terminate_run_tree_sync, run, status="timeout", reason="timeout"
                        )
                        break

                    try:
                        chunk_bytes = await asyncio.wait_for(stdout.read(2048), timeout=min(0.4, rem))
                    except asyncio.TimeoutError:
                        continue

                    if not chunk_bytes:
                        break

                    if still_authorized is not None and not still_authorized():
                        revoked_mid_run = True
                        await asyncio.to_thread(
                            self._terminate_run_tree_sync, run, status="cancelled", reason="revoked"
                        )
                        break

                    if not run.truncated:
                        remaining_budget = self.max_output_bytes - run.output_bytes
                        if remaining_budget <= 0:
                            run.truncated = True
                            if on_output is not None:
                                await on_output(run_id, "\n[... 输出超过 256KB 上限，后续已省略 ...]\n")
                        else:
                            slice_bytes = chunk_bytes[:remaining_budget]
                            run.output_bytes += len(slice_bytes)
                            text_piece = decoder.decode(slice_bytes, final=False)
                            if len(chunk_bytes) > remaining_budget:
                                run.truncated = True
                                text_piece += decoder.decode(b"", final=True)
                                text_piece += "\n[... 输出超过 256KB 上限，后续已省略 ...]\n"
                            if text_piece and on_output is not None:
                                secrets = tuple(self._secret_provider() or ())
                                await on_output(run_id, scrub_secrets_from_text(text_piece, secrets))

                tail_text = "" if revoked_mid_run or run.truncated else decoder.decode(b"", final=True)
                if tail_text and on_output is not None:
                    if still_authorized is None or still_authorized():
                        secrets = tuple(self._secret_provider() or ())
                        await on_output(run_id, scrub_secrets_from_text(tail_text, secrets))

                try:
                    wait_rem = max(0.2, deadline - loop.time())
                    rc = await asyncio.wait_for(proc.wait(), timeout=wait_rem)
                except asyncio.TimeoutError:
                    await asyncio.to_thread(
                        self._terminate_run_tree_sync, run, status="timeout", reason="timeout"
                    )
                    with contextlib.suppress(Exception):
                        rc = await asyncio.wait_for(proc.wait(), timeout=2.0)
                    rc = proc.returncode

                with self._lock:
                    run.exit_code = rc
                    if run.status == "running":
                        run.status = "succeeded" if rc == 0 else "failed"
            except asyncio.CancelledError:
                await asyncio.to_thread(
                    self._terminate_run_tree_sync, run, status="cancelled", reason="server_cancelled"
                )
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(proc.wait(), timeout=1.5)
                raise
            except Exception as exc:
                logger.warning("Task runner pump error (%s): %s", run_id, exc)
                await asyncio.to_thread(
                    self._terminate_run_tree_sync, run, status="failed", reason=f"pump_error:{exc}"
                )
            finally:
                job.close()
                run.done_event.set()
                if on_finished is not None and not revoked_mid_run:
                    allow_emit = still_authorized() if still_authorized is not None else True
                    if allow_emit and run.cancel_reason not in {
                        "revoked",
                        "session_revoked",
                        "revoke_all",
                        "session_expired",
                        "client_disconnected",
                    }:
                        fin_payload = {
                            "run_id": run.run_id,
                            "task_id": run.task_id,
                            "label": run.label,
                            "status": run.status,
                            "exit_code": run.exit_code,
                            "reason": run.cancel_reason,
                            "truncated": run.truncated,
                            "finished_ms": int(time.time() * 1000),
                        }
                        with contextlib.suppress(Exception):
                            await on_finished(fin_payload)

        pump_task = asyncio.create_task(_pump_and_wait())
        run.runner_task = pump_task
        return True, start_payload

    async def cancel_run(
        self,
        run_id: str,
        *,
        requester_ws: Any = None,
        requester_sid: str = "",
        force: bool = False,
        reason: str = "user_cancelled",
    ) -> tuple[bool, str]:
        clean_id = str(run_id or "").strip()
        with self._lock:
            run = self._runs.get(clean_id)
            if run is None or run.status != "running":
                return False, "未找到正在运行的任务"
            if not force:
                owns = (requester_ws is not None and run.owner_ws is requester_ws) or (
                    bool(requester_sid) and run.owner_sid == requester_sid
                )
                if not owns:
                    return False, "无权取消其他会话启动的任务"

        await asyncio.to_thread(self._terminate_run_tree_sync, run, status="cancelled", reason=reason)
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(run.done_event.wait(), timeout=2.5)
        return True, "已停止任务"

    async def _cancel_matching(self, predicate: Callable[[ActiveTaskRun], bool], *, reason: str) -> int:
        with self._lock:
            targets = [r for r in self._runs.values() if r.status == "running" and predicate(r)]
        if not targets:
            return 0
        await asyncio.gather(
            *(
                asyncio.to_thread(self._terminate_run_tree_sync, r, status="cancelled", reason=reason)
                for r in targets
            ),
            return_exceptions=True,
        )
        await asyncio.gather(
            *(asyncio.wait_for(r.done_event.wait(), timeout=2.5) for r in targets),
            return_exceptions=True,
        )
        return len(targets)

    async def cancel_by_session(self, session_id: str, *, reason: str = "session_revoked") -> int:
        clean_sid = str(session_id or "").strip()
        if not clean_sid:
            return 0
        return await self._cancel_matching(lambda r: r.owner_sid == clean_sid, reason=reason)

    async def cancel_below_epoch(self, min_epoch: int, *, reason: str = "revoke_all") -> int:
        return await self._cancel_matching(lambda r: r.owner_epoch < int(min_epoch), reason=reason)

    async def cancel_by_ws(self, ws: Any, *, reason: str = "client_disconnected") -> int:
        return await self._cancel_matching(lambda r: r.owner_ws is ws, reason=reason)

    async def cancel_all(self, *, reason: str = "capability_disabled") -> int:
        return await self._cancel_matching(lambda _r: True, reason=reason)
