"""Read-only integration service for local AI Cleaner v3.5.0 CLI & audit logs."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Awaitable, Callable

from ..agents.base import (
    CREATE_NO_WINDOW,
    is_path_safe_no_reparse,
    is_process_elevated,
    kill_pid_tree_sync,
)
from ..agents.desktop_apps import (
    _focus_window_by_process_win32,
    _running_process_names_win32,
    is_pe_executable_file,
)
from ..task_runner import Win32JobObject
from ..tunnel_utils import sanitized_subprocess_env

logger = logging.getLogger(__name__)

VALID_ZONE_SLUGS: frozenset[str] = frozenset(
    {
        "antigravity",
        "gpt-codex",
        "deepseek-harness",
        "claude-code",
        "ai-toolchains",
        "ai-ides",
        "local-ai-ecosystem",
        "system-drives",
    }
)
ALLOWED_AUTOMATION_MODES: frozenset[str] = frozenset({"DailySafe", "ScheduledTemp"})

MAX_STDOUT_BYTES = 8 * 1024 * 1024
MAX_AUTOMATION_LINE_BYTES = 2 * 1024 * 1024
MAX_STDERR_BYTES = 256 * 1024
MAX_SETTINGS_BYTES = 256 * 1024
MAX_LOG_FILE_BYTES = 512 * 1024
DEFAULT_LIST_TIMEOUT_SEC = 15.0
DEFAULT_SCAN_TIMEOUT_SEC = 180.0
DEFAULT_PLAN_TTL_SEC = 90.0
TRUSTED_DEFAULT_AIC_EXE = Path(r"F:\Codex\Tools\AICleaner\app-v32\AICleaner.exe")


def _full_file_sha256_and_size(path: Path) -> tuple[int, str]:
    """Compute exact full-file `(byte_size, sha256_hex)` for tamper detection before execution."""
    try:
        st = path.stat()
        h = hashlib.sha256()
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
        return int(st.st_size), h.hexdigest()
    except OSError:
        return -1, ""


def _redact_candidate_path(raw_path: str) -> str:
    """Redact host-identifying path prefixes and usernames while keeping trailing folder structure readable on mobile."""
    raw = str(raw_path or "").strip()
    if not raw:
        return ""
    home_orig = str(Path.home()).rstrip("\\/")
    home_norm = os.path.normcase(os.path.abspath(home_orig))
    norm_raw = os.path.normcase(raw)
    if norm_raw == home_norm:
        return "~"
    if norm_raw.startswith(home_norm + os.sep) or norm_raw.startswith(home_norm + "/"):
        rel = raw[len(home_orig) :].lstrip("\\/")
        return f"~\\{rel}" if rel else "~"
    parts = Path(raw).parts
    if len(parts) >= 3 and parts[1].lower() in {"users", "home"}:
        drive = parts[0].rstrip("\\/")
        root_seg = parts[1]
        prefix = f"{drive}\\{root_seg}\\<user>" if drive else f"{root_seg}\\<user>"
        tail = parts[3:]
        if not tail:
            return prefix
        if len(tail) <= 2:
            return prefix + "\\" + "\\".join(tail)
        return f"{prefix}\\...\\{tail[-2]}\\{tail[-1]}"
    if len(parts) <= 3:
        drive = parts[0].rstrip("\\/")
        rest = "\\".join(parts[1:])
        return f"{drive}\\{rest}" if rest else drive
    drive = parts[0].rstrip("\\/")
    return f"{drive}\\...\\{parts[-2]}\\{parts[-1]}"


_WIN_ABS_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Za-z]:[\\/][^\\/\s'\"<>|:,;)]+(?:[\\/][^\\/\s'\"<>|:,;)]+)*)"
)
_WIN_USERS_RE = re.compile(r"([A-Za-z]:[\\/][Uu]sers[\\/])[^\\/\s'\"<>|:,;)]+")
_UNIX_HOME_RE = re.compile(r"(?<![A-Za-z0-9_])(/[Hh]ome/)[^/\s'\"<>|:,;)]+")


def _redact_text_paths(text: str) -> str:
    """Redact home directory, Windows/Unix usernames, and absolute drive path prefixes from arbitrary free text."""
    out = str(text or "")
    if not out:
        return ""
    home_orig = str(Path.home()).rstrip("\\/")
    if home_orig:
        home_pat = re.escape(home_orig).replace(r"\\", r"[\\/]")
        out = re.sub(
            home_pat + r"(?=$|[\\/\s'\"<>|:,;)])",
            lambda _m: "~",
            out,
            flags=re.IGNORECASE,
        )
    out = _WIN_ABS_PATH_RE.sub(lambda m: _redact_candidate_path(m.group(1)), out)
    out = _WIN_USERS_RE.sub(r"\1<user>", out)
    out = _UNIX_HOME_RE.sub(r"\1<user>", out)
    return out


def _extract_nonneg_int(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, (int, float)):
        return max(0, int(val))
    return None


def _project_zone_meta(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    procs = raw.get("runningProcesses")
    safe_procs = [str(p)[:48] for p in (procs if isinstance(procs, list) else []) if isinstance(p, str)]
    return {
        "slug": str(raw.get("slug") or ""),
        "id": str(raw.get("id") or ""),
        "displayName": str(raw.get("displayName") or raw.get("slug") or ""),
        "isReadOnlyZone": bool(raw.get("isReadOnlyZone")),
        "detected": bool(raw.get("detected")),
        "running": bool(raw.get("running")),
        "runningProcessCount": max(0, int(raw.get("runningProcessCount") or 0)),
        "runningProcesses": safe_procs[:12],
    }


def _project_candidate(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    reasons_raw = raw.get("scanSkippedReasons")
    reasons: dict[str, int] = {}
    if isinstance(reasons_raw, dict):
        for k, v in list(reasons_raw.items())[:12]:
            iv = _extract_nonneg_int(v)
            if k and iv is not None:
                reasons[str(k)[:48]] = iv
    return {
        "title": str(raw.get("title") or "")[:160],
        "category": str(raw.get("category") or "")[:64],
        "pathLabel": _redact_candidate_path(str(raw.get("path") or ""))[:200],
        "tier": str(raw.get("tier") or ""),
        "tierBadge": str(raw.get("tierBadge") or "")[:40],
        "actionType": str(raw.get("actionType") or ""),
        "canSelect": bool(raw.get("canSelect")),
        "isReadOnlyDiagnostic": bool(raw.get("isReadOnlyDiagnostic")),
        "isCautionAlert": bool(raw.get("isCautionAlert")),
        "sizeBytes": _extract_nonneg_int(raw.get("sizeBytes")),
        "sizeFormatted": str(raw.get("sizeFormatted") or "")[:40],
        "fileCount": _extract_nonneg_int(raw.get("fileCount")),
        "junctionCount": max(0, int(raw.get("junctionCount") or 0)),
        "recentSkippedCount": max(0, int(raw.get("recentSkippedCount") or 0)),
        "officialCommand": _redact_text_paths(str(raw.get("officialCommand") or ""))[:240],
        "reason": _redact_text_paths(str(raw.get("reason") or ""))[:300],
        "scanSkippedReasons": reasons,
    }


def _project_zone_report(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    cands_raw = raw.get("candidates")
    cands = [
        pc
        for c in (cands_raw if isinstance(cands_raw, list) else [])[:200]
        if (pc := _project_candidate(c)) is not None
    ]
    return {
        "slug": str(raw.get("slug") or ""),
        "id": str(raw.get("id") or ""),
        "displayName": str(raw.get("displayName") or raw.get("slug") or ""),
        "isReadOnlyZone": bool(raw.get("isReadOnlyZone")),
        "detected": bool(raw.get("detected")),
        "status": str(raw.get("status") or "unknown"),
        "accessDeniedCount": max(0, int(raw.get("accessDeniedCount") or 0)),
        "ioErrorCount": max(0, int(raw.get("ioErrorCount") or 0)),
        "elapsedMs": max(0, int(raw.get("elapsedMs") or 0)),
        "errorMessage": _redact_text_paths(str(raw.get("errorMessage") or ""))[:240] if raw.get("errorMessage") else "",
        "running": bool(raw.get("running")),
        "runningProcessCount": max(0, int(raw.get("runningProcessCount") or 0)),
        "safeOnlineBytes": _extract_nonneg_int(raw.get("safeOnlineBytes")),
        "recycleCandidateBytes": _extract_nonneg_int(raw.get("recycleCandidateBytes")),
        "offlineCacheBytes": _extract_nonneg_int(raw.get("offlineCacheBytes")),
        "diagnosticBytes": _extract_nonneg_int(raw.get("diagnosticBytes")),
        "candidates": cands,
    }


def _project_dry_run_scan(
    raw: dict[str, Any],
    *,
    scan_id: str,
    zone: str | None,
    exit_code: int,
) -> dict[str, Any]:
    rb = raw.get("recycleBin") if isinstance(raw.get("recycleBin"), dict) else {}
    sm = raw.get("summary") if isinstance(raw.get("summary"), dict) else {}
    zones_raw = raw.get("zones") if isinstance(raw.get("zones"), list) else []
    zones = [pz for z in zones_raw if (pz := _project_zone_report(z)) is not None]

    # Strict rule: NEVER fold diagnosticBytes into reclaimable totals!
    safe_b = _extract_nonneg_int(sm.get("safeOnlineBytes"))
    recycle_b = _extract_nonneg_int(sm.get("recycleCandidateBytes"))
    offline_b = _extract_nonneg_int(sm.get("offlineCacheBytes"))
    diag_b = _extract_nonneg_int(sm.get("diagnosticBytes"))
    reclaimable_total = (
        (safe_b + recycle_b + offline_b)
        if (safe_b is not None and recycle_b is not None and offline_b is not None)
        else None
    )

    return {
        "scan_id": scan_id,
        "scope": "zone" if zone else "full",
        "zone": zone,
        "schemaVersion": str(raw.get("schemaVersion") or ""),
        "appVersion": str(raw.get("appVersion") or ""),
        "generatedAt": str(raw.get("generatedAt") or ""),
        "readOnly": bool(raw.get("readOnly", True)),
        "status": str(raw.get("status") or ("partial" if exit_code == 3 else "ok")),
        "exitCode": int(exit_code),
        "recycleBin": {
            "available": bool(rb.get("available")),
            "bytes": _extract_nonneg_int(rb.get("bytes")),
            "items": _extract_nonneg_int(rb.get("items")),
            "formatted": str(rb.get("formatted") or "")[:40],
        },
        "summary": {
            "safeOnlineBytes": safe_b,
            "recycleCandidateBytes": recycle_b,
            "offlineCacheBytes": offline_b,
            "diagnosticBytes": diag_b,
            "reclaimableBytesExclDiagnostic": reclaimable_total,
        },
        "zones": zones,
    }


async def _read_stream_capped(stream: asyncio.StreamReader | None, limit: int) -> tuple[bytes, bool]:
    """Read `stream` cleanly up to `limit` bytes without buffering unbounded CLI output."""
    if stream is None:
        return b"", False
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await stream.read(65536)
        if not chunk:
            return b"".join(chunks), False
        total += len(chunk)
        if total > limit:
            return b"", True
        chunks.append(chunk)


async def _drain_stream_capped(stream: asyncio.StreamReader | None, max_keep: int) -> tuple[bytes, bool]:
    """Keep up to `max_keep` leading bytes while continuing to drain `stream` to EOF to prevent pipe deadlock."""
    if stream is None:
        return b"", False
    kept = bytearray()
    truncated = False
    while True:
        chunk = await stream.read(65536)
        if not chunk:
            return bytes(kept), truncated
        remain = max_keep - len(kept)
        if remain > 0:
            kept.extend(chunk[:remain])
        if len(chunk) > remain:
            truncated = True


async def _read_capped_line(stream: asyncio.StreamReader | None, limit: int) -> tuple[bytes, bool]:
    """Read one newline-terminated line cleanly up to `limit` bytes without hitting StreamReader's 64KB readline cap.
    Preserves any trailing bytes after `\n` back into the StreamReader buffer so subsequent reads never lose data.
    """
    if stream is None:
        return b"", False
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await stream.read(65536)
        if not chunk:
            return b"".join(chunks), False
        nl = chunk.find(b"\n")
        if nl >= 0:
            line_part = chunk[: nl + 1]
            leftover = chunk[nl + 1 :]
            if leftover:
                buf = getattr(stream, "_buffer", None)
                if isinstance(buf, bytearray):
                    buf[:0] = leftover
            total += len(line_part)
            if total > limit:
                return b"", True
            chunks.append(line_part)
            return b"".join(chunks), False
        total += len(chunk)
        if total > limit:
            return b"", True
        chunks.append(chunk)


def _format_bytes_compact(size_bytes: int) -> str:
    val = float(max(0, int(size_bytes)))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(val)} B"
            return f"{val:.1f} {unit}" if val >= 10 else f"{val:.2f} {unit}"
        val /= 1024.0
    return "0 B"


class AiCleanerService:
    """Trusted adapter around bundled/local AI Cleaner v3.5.0 CLI, frozen safe cleanup & audit logs."""

    def __init__(
        self,
        *,
        configured_exe: str = "",
        local_app_data: Path | None = None,
        project_dir: Path | None = None,
        isolated_test: bool = False,
        list_timeout_sec: float = DEFAULT_LIST_TIMEOUT_SEC,
        scan_timeout_sec: float = DEFAULT_SCAN_TIMEOUT_SEC,
        command_override: list[str] | None = None,
    ) -> None:
        self.configured_exe = (configured_exe or "").strip()
        self.local_app_data = local_app_data
        self._project_dir = Path(project_dir) if project_dir is not None else None
        self.isolated_test = bool(isolated_test)
        self.list_timeout_sec = max(2.0, float(list_timeout_sec))
        self.scan_timeout_sec = max(5.0, float(scan_timeout_sec))
        self._command_override = list(command_override) if command_override else None

        self._scan_lock = asyncio.Lock()
        self._state_lock = asyncio.Lock()
        self._busy_kind: str = ""  # "" | "scan" | "plan"
        self._active_proc: asyncio.subprocess.Process | None = None
        self._active_scan_id: str = ""
        self._active_zone: str | None = None
        self._cancel_requested: bool = False
        self._pending_plan: dict[str, Any] | None = None

        self._cached_snap: dict[str, Any] | None = None  # {exe_path, exe_size, exe_sha256, bundled}
        self._last_zones: list[dict[str, Any]] = []
        self._last_zones_at: str = ""
        self._last_app_version: str = ""
        self._last_full_scan: dict[str, Any] | None = None
        self._zone_scans: dict[str, dict[str, Any]] = {}
        self._last_stats: dict[str, Any] = {
            "cumulativeFreedBytes": 0,
            "cumulativeRecycledBytes": 0,
            "history": [],
        }

        self.discover_trusted_binary()

    def _effective_local_app_data(self) -> Path | None:
        if self.local_app_data is not None:
            return self.local_app_data
        if self.isolated_test:
            return None
        raw = os.getenv("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(raw)

    def _bundled_exe_path(self) -> Path | None:
        if self._project_dir is None:
            return None
        return self._project_dir / "bin" / "aicleaner" / "AICleaner.exe"

    def _candidate_exe_paths(self) -> list[Path]:
        cands: list[Path] = []
        if self.configured_exe:
            p = Path(self.configured_exe).expanduser()
            # Reject bare command names (PATH lookup bypass): explicit config MUST be a concrete file path
            if p.is_absolute():
                cands.append(p)
            return cands
        if not self.isolated_test:
            bundled = self._bundled_exe_path()
            if bundled is not None:
                cands.append(bundled)
            cands.append(TRUSTED_DEFAULT_AIC_EXE)
        la = self._effective_local_app_data()
        if la is not None:
            cands.append(la / "Programs" / "AICleaner" / "AICleaner.exe")
        return cands

    def discover_trusted_binary(self) -> dict[str, Any] | None:
        """Locate and hash-snapshot the trusted `AICleaner.exe` binary without searching arbitrary PATH."""
        if self._command_override:
            snap = {
                "exe_path": self._command_override[0],
                "exe_size": 0,
                "exe_sha256": "override",
                "override": True,
                "bundled": False,
            }
            self._cached_snap = snap
            return snap

        bundled_ref = self._bundled_exe_path()
        bundled_norm = ""
        if bundled_ref is not None:
            try:
                bundled_norm = os.path.normcase(os.path.abspath(str(bundled_ref)))
            except Exception:
                bundled_norm = ""

        for cand in self._candidate_exe_paths():
            if not is_pe_executable_file(cand):
                continue
            resolved = Path(os.path.abspath(str(cand))).resolve()
            if not is_path_safe_no_reparse(resolved):
                continue
            size, digest = _full_file_sha256_and_size(resolved)
            if size <= 0 or not digest:
                continue
            res_str = str(resolved)
            snap = {
                "exe_path": res_str,
                "exe_size": size,
                "exe_sha256": digest,
                "override": False,
                "bundled": bool(bundled_norm and os.path.normcase(res_str) == bundled_norm),
            }
            self._cached_snap = snap
            return snap

        self._cached_snap = None
        return None

    def _verify_snapshot_before_exec(self) -> tuple[bool, list[str], str]:
        snap = self.discover_trusted_binary() if self._cached_snap is None else self._cached_snap
        if snap is None:
            return False, [], "未在本机受信位置检测到 AI 清理助手（AICleaner.exe）"
        if snap.get("override"):
            return True, list(self._command_override or []), ""

        exe_path = Path(snap["exe_path"])
        if not is_pe_executable_file(exe_path):
            self._cached_snap = None
            return False, [], "AI 清理助手程序校验失败（文件缺失或存在重解析点/符号链接）"
        resolved = Path(os.path.abspath(str(exe_path))).resolve()
        if str(resolved) != snap["exe_path"]:
            self._cached_snap = None
            return False, [], "AI 清理助手路径发生变化，已拒绝执行"
        cur_size, cur_digest = _full_file_sha256_and_size(resolved)
        if cur_size != int(snap["exe_size"]) or cur_digest != snap["exe_sha256"]:
            self._cached_snap = None
            return False, [], "AI 清理助手程序内容校验和发生变化，已阻止启动"
        return True, [str(resolved)], ""

    async def _exec_json_cli(
        self,
        args: list[str],
        *,
        timeout_sec: float,
        allowed_exit_codes: set[int],
        track_active: bool = False,
    ) -> dict[str, Any]:
        ok_bin, cmd_prefix, err_bin = await asyncio.to_thread(self._verify_snapshot_before_exec)
        if not ok_bin:
            return {"ok": False, "error_code": "binary_unavailable", "message": err_bin}

        if track_active and self._cancel_requested:
            return {"ok": False, "error_code": "cancelled", "message": "已取消本次空间体检扫描"}

        full_cmd = [*cmd_prefix, *args]
        try:
            proc = await asyncio.create_subprocess_exec(
                *full_cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                stdin=asyncio.subprocess.DEVNULL,
                env=sanitized_subprocess_env(),
                creationflags=CREATE_NO_WINDOW if sys.platform == "win32" else 0,
            )
        except OSError:
            return {"ok": False, "error_code": "spawn_failed", "message": "无法启动 AI 清理助手，请检查本机安装完整性"}

        if track_active:
            self._active_proc = proc
            if self._cancel_requested:
                if proc.pid:
                    await asyncio.to_thread(kill_pid_tree_sync, proc.pid)
                try:
                    await proc.wait()
                except Exception:
                    pass
                return {"ok": False, "error_code": "cancelled", "message": "已取消本次空间体检扫描"}

        out_task = asyncio.create_task(_read_stream_capped(proc.stdout, MAX_STDOUT_BYTES))
        err_task = asyncio.create_task(_read_stream_capped(proc.stderr, MAX_STDERR_BYTES))
        try:
            deadline = asyncio.get_running_loop().time() + float(timeout_sec)
            pending: set[asyncio.Task[Any]] = {out_task, err_task}
            overflowed = False
            while pending:
                rem = deadline - asyncio.get_running_loop().time()
                if rem <= 0:
                    raise asyncio.TimeoutError()
                done, pending = await asyncio.wait(pending, timeout=rem, return_when=asyncio.FIRST_COMPLETED)
                if not done:
                    raise asyncio.TimeoutError()
                for dt in done:
                    _, ov = dt.result()
                    if ov:
                        overflowed = True
                        break
                if overflowed:
                    for pt in pending:
                        pt.cancel()
                    if proc.pid:
                        await asyncio.to_thread(kill_pid_tree_sync, proc.pid)
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=3.0)
                    except Exception:
                        pass
                    await asyncio.gather(*pending, return_exceptions=True)
                    return {
                        "ok": False,
                        "error_code": "output_overflow",
                        "message": "AI 清理助手返回输出超过安全大小上限，已中止读取",
                    }
            out_bytes, out_overflow = out_task.result()
            err_bytes, err_overflow = err_task.result()
            if out_overflow or err_overflow:
                if proc.pid:
                    await asyncio.to_thread(kill_pid_tree_sync, proc.pid)
                await proc.wait()
                return {
                    "ok": False,
                    "error_code": "output_overflow",
                    "message": "AI 清理助手返回输出超过安全大小上限，已中止读取",
                }
            exit_code = await proc.wait()
        except asyncio.TimeoutError:
            for t in (out_task, err_task):
                if not t.done():
                    t.cancel()
            if proc.pid:
                await asyncio.to_thread(kill_pid_tree_sync, proc.pid)
            try:
                await asyncio.wait_for(proc.wait(), timeout=3.0)
            except Exception:
                pass
            await asyncio.gather(out_task, err_task, return_exceptions=True)
            return {
                "ok": False,
                "error_code": "timeout",
                "message": f"AI 清理助手只读体检超时（>{int(timeout_sec)}s），已终止扫描进程",
            }
        except asyncio.CancelledError:
            for t in (out_task, err_task):
                if not t.done():
                    t.cancel()
            if proc.pid:
                await asyncio.to_thread(kill_pid_tree_sync, proc.pid)
            try:
                await asyncio.wait_for(proc.wait(), timeout=3.0)
            except Exception:
                pass
            await asyncio.gather(out_task, err_task, return_exceptions=True)
            raise

        if track_active and self._cancel_requested:
            return {"ok": False, "error_code": "cancelled", "message": "已取消本次空间体检扫描"}

        if exit_code not in allowed_exit_codes:
            err_msg = _redact_text_paths(err_bytes.decode("utf-8-sig", errors="replace").strip())[:200]
            return {
                "ok": False,
                "error_code": f"exit_{exit_code}",
                "exit_code": exit_code,
                "message": f"AI 清理助手返回非预期退出码 {exit_code}" + (f"：{err_msg}" if err_msg else ""),
            }

        raw_text = out_bytes.decode("utf-8-sig", errors="replace").strip()
        if not raw_text:
            return {"ok": False, "error_code": "empty_output", "message": "AI 清理助手未输出有效的 JSON 结果"}
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            return {"ok": False, "error_code": "invalid_json", "message": "AI 清理助手 JSON 解析失败"}
        if not isinstance(parsed, dict) or str(parsed.get("schemaVersion") or "") != "1.0":
            return {"ok": False, "error_code": "unsupported_schema", "message": "AI 清理助手返回了不兼容的 Schema 版本"}

        return {"ok": True, "exit_code": exit_code, "data": parsed}

    async def list_zones(self) -> dict[str, Any]:
        """Run fast read-only `--list-zones --json` check."""
        res = await self._exec_json_cli(
            ["--list-zones", "--json"],
            timeout_sec=self.list_timeout_sec,
            allowed_exit_codes={0},
            track_active=False,
        )
        if not res.get("ok"):
            return res
        data = res["data"]
        zones_raw = data.get("zones") if isinstance(data.get("zones"), list) else []
        zones = [pz for z in zones_raw if (pz := _project_zone_meta(z)) is not None]
        self._last_zones = zones
        self._last_zones_at = str(data.get("generatedAt") or "")
        self._last_app_version = str(data.get("appVersion") or "")
        return {
            "ok": True,
            "appVersion": self._last_app_version,
            "generatedAt": self._last_zones_at,
            "zones": zones,
        }

    async def run_dry_run_scan(
        self,
        zone: str | None = None,
        *,
        on_started: Callable[[str, str | None], Awaitable[None]] | None = None,
    ) -> dict[str, Any]:
        """Run single-flight read-only `--dry-run --json [--zone <slug>]` without mixing zone/full caches."""
        clean_zone = str(zone).strip() if zone is not None else ""
        if clean_zone and clean_zone not in VALID_ZONE_SLUGS:
            return {"ok": False, "error_code": "invalid_zone", "message": f"非法专区标识：{clean_zone}"}
        target_zone: str | None = clean_zone or None

        async with self._state_lock:
            if self._scan_lock.locked() or self._busy_kind:
                return {
                    "ok": False,
                    "error_code": "scan_in_progress",
                    "scan_id": self._active_scan_id,
                    "zone": self._active_zone,
                    "message": "已有空间体检或冻结清理任务正在运行中，请等待完成或先取消",
                }
            self._busy_kind = "scan"
            await self._scan_lock.acquire()

        scan_id = f"scan-{uuid.uuid4().hex[:10]}"
        self._active_scan_id = scan_id
        self._active_zone = target_zone
        self._cancel_requested = False
        try:
            if on_started is not None:
                await on_started(scan_id, target_zone)
            args = ["--dry-run", "--json"]
            if target_zone is not None:
                args.extend(["--zone", target_zone])
            res = await self._exec_json_cli(
                args,
                timeout_sec=self.scan_timeout_sec,
                allowed_exit_codes={0, 3},
                track_active=True,
            )
            if not res.get("ok"):
                return {**res, "scan_id": scan_id, "zone": target_zone}

            projected = _project_dry_run_scan(
                res["data"],
                scan_id=scan_id,
                zone=target_zone,
                exit_code=int(res["exit_code"]),
            )
            if projected["appVersion"]:
                self._last_app_version = projected["appVersion"]
            if target_zone is None:
                self._last_full_scan = projected
            else:
                self._zone_scans[target_zone] = projected
            return {"ok": True, "scan_id": scan_id, "zone": target_zone, "scan": projected}
        finally:
            self._active_proc = None
            self._active_scan_id = ""
            self._active_zone = None
            self._cancel_requested = False
            self._busy_kind = ""
            if self._scan_lock.locked():
                self._scan_lock.release()

    async def cancel_scan(self, scan_id: str = "") -> dict[str, Any]:
        """Kill active read-only scan process tree; handles early cancel before subprocess spawn."""
        req_id = str(scan_id or "").strip()
        proc = self._active_proc
        cur_id = self._active_scan_id
        if not cur_id:
            return {"ok": False, "error_code": "no_active_scan", "message": "当前没有进行中的体检扫描"}
        if req_id and req_id != cur_id:
            return {"ok": False, "error_code": "scan_id_mismatch", "message": "扫描编号已变更，无法取消"}
        self._cancel_requested = True
        if proc is not None and proc.pid:
            await asyncio.to_thread(kill_pid_tree_sync, proc.pid)
        return {"ok": True, "scan_id": cur_id, "message": "已终止 AI 清理助手扫描进程"}

    @staticmethod
    async def _terminate_plan_process(plan: dict[str, Any]) -> None:
        th = plan.get("timeout_handle")
        if th is not None:
            try:
                th.cancel()
            except Exception:
                pass
        proc: asyncio.subprocess.Process | None = plan.get("proc")
        job: Win32JobObject | None = plan.get("job")
        stderr_task: asyncio.Task[Any] | None = plan.get("stderr_task")
        if proc is not None and proc.stdin is not None:
            try:
                proc.stdin.close()
            except Exception:
                pass
        pid = int(proc.pid) if proc and proc.pid else 0
        if job is not None:
            use_fast_job_kill = bool(sys.platform == "win32" and getattr(job, "attached", False))
            await asyncio.to_thread(job.terminate, pid_fallback=0 if use_fast_job_kill else pid)
            if use_fast_job_kill and proc is not None:
                try:
                    await asyncio.wait_for(proc.wait(), timeout=1.5)
                except Exception:
                    if pid:
                        await asyncio.to_thread(kill_pid_tree_sync, pid)
        elif pid:
            await asyncio.to_thread(kill_pid_tree_sync, pid)
        if proc is not None and proc.returncode is None:
            try:
                await asyncio.wait_for(proc.wait(), timeout=3.0)
            except Exception:
                pass
        if stderr_task is not None and not stderr_task.done():
            stderr_task.cancel()
            try:
                await stderr_task
            except BaseException:
                pass

    async def create_daily_safe_plan(
        self,
        owner_sid: str,
        owner_epoch: int,
        *,
        mode: str = "DailySafe",
        timeout_sec: float = DEFAULT_PLAN_TTL_SEC,
        owner_ws: Any = None,
    ) -> dict[str, Any]:
        """Spawn single-process frozen cleanup preview via `--automation-apply` (zero client path input)."""
        if is_process_elevated():
            return {
                "ok": False,
                "error_code": "elevated_denied",
                "message": "出于权限隔离策略，Stayy 在管理员权限进程下禁止执行自动清理",
            }
        clean_mode = str(mode or "DailySafe").strip()
        if clean_mode not in ALLOWED_AUTOMATION_MODES:
            return {
                "ok": False,
                "error_code": "forbidden_mode",
                "message": f"仅允许 DailySafe 或 ScheduledTemp 安全清理模式，已拒绝：{clean_mode}",
            }

        async with self._state_lock:
            # Auto-reclaim expired un-committed plan if present
            stale = self._pending_plan
            if stale is not None and stale.get("state") == "READY" and time.monotonic() >= float(stale.get("expires_mono") or 0):
                self._pending_plan = None
                self._busy_kind = ""
            else:
                stale = None
            if self._scan_lock.locked() or self._busy_kind:
                return {
                    "ok": False,
                    "error_code": "busy",
                    "message": "当前已有空间体检或冻结清理计划在运行，请先完成或取消",
                }
            self._busy_kind = "plan"
            plan_id = f"plan-{uuid.uuid4().hex[:10]}"
            planning_done = asyncio.Event()
            plan_ref: dict[str, Any] = {
                "plan_id": plan_id,
                "state": "PLANNING",
                "mode": clean_mode,
                "owner_sid": str(owner_sid or ""),
                "owner_ws": owner_ws,
                "owner_epoch": int(owner_epoch),
                "created_at": time.time(),
                "expires_mono": time.monotonic() + max(15.0, float(timeout_sec)),
                "proc": None,
                "job": None,
                "stderr_task": None,
                "timeout_handle": None,
                "planning_done": planning_done,
                "rows": [],
                "valid_ids": frozenset(),
                "aborted_by": "",
            }
            self._pending_plan = plan_ref

        proc: asyncio.subprocess.Process | None = None
        job = Win32JobObject()
        stderr_task: asyncio.Task[Any] | None = None
        keep_ready_slot = False
        try:
            if stale is not None:
                await self._terminate_plan_process(stale)

            ok_bin, cmd_prefix, err_bin = await asyncio.to_thread(self._verify_snapshot_before_exec)
            if not ok_bin:
                return {"ok": False, "error_code": "binary_unavailable", "message": err_bin}

            if plan_ref.get("aborted_by") or plan_ref.get("state") == "ABORTING":
                return {"ok": False, "error_code": "cancelled", "message": "清理计划在创建过程中已被取消"}

            full_cmd = [*cmd_prefix, "--automation-apply"]
            proc = await asyncio.create_subprocess_exec(
                *full_cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                limit=MAX_AUTOMATION_LINE_BYTES + 1024,
                env=sanitized_subprocess_env(),
                creationflags=CREATE_NO_WINDOW if sys.platform == "win32" else 0,
            )
            if sys.platform == "win32" and proc.pid and not job.assign_pid(proc.pid):
                await asyncio.to_thread(job.terminate, pid_fallback=proc.pid)
                try:
                    await asyncio.wait_for(proc.wait(), timeout=2.0)
                except Exception:
                    pass
                return {
                    "ok": False,
                    "error_code": "job_bind_failed",
                    "message": "无法为清理子进程绑定安全 Job Object 容器，已中止启动",
                }

            stderr_task = asyncio.create_task(_drain_stream_capped(proc.stderr, MAX_STDERR_BYTES))
            async with self._state_lock:
                if (
                    self._pending_plan is not plan_ref
                    or plan_ref.get("aborted_by")
                    or plan_ref.get("state") == "ABORTING"
                ):
                    aborted = True
                else:
                    aborted = False
                    plan_ref["proc"] = proc
                    plan_ref["job"] = job
                    plan_ref["stderr_task"] = stderr_task
            if aborted:
                await self._terminate_plan_process({"proc": proc, "job": job, "stderr_task": stderr_task})
                return {"ok": False, "error_code": "cancelled", "message": "清理计划在创建过程中已被取消"}

            assert proc.stdin is not None
            proc.stdin.write((json.dumps({"mode": clean_mode}) + "\n").encode("utf-8"))
            await proc.stdin.drain()

            line_bytes, line_overflow = await asyncio.wait_for(
                _read_capped_line(proc.stdout, MAX_AUTOMATION_LINE_BYTES),
                timeout=45.0,
            )
            if line_overflow:
                await self._terminate_plan_process({"proc": proc, "job": job, "stderr_task": stderr_task})
                return {"ok": False, "error_code": "output_overflow", "message": "清理助手输出计划体积超限，已安全终止"}

            line_text = line_bytes.decode("utf-8-sig", errors="replace").strip()
            if not line_text:
                try:
                    err_b, _ = await asyncio.wait_for(stderr_task, timeout=5.0)
                except (asyncio.CancelledError, asyncio.TimeoutError):
                    if asyncio.current_task() and asyncio.current_task().cancelling():
                        raise
                    err_b = b""
                err_msg_raw = err_b.decode("utf-8-sig", errors="replace").strip()
                err_msg_safe = _redact_text_paths(err_msg_raw)
                try:
                    rc = await asyncio.wait_for(proc.wait(), timeout=5.0)
                except asyncio.TimeoutError:
                    await self._terminate_plan_process({"proc": proc, "job": job, "stderr_task": stderr_task})
                    rc = -1
                job.close()
                aborted_reason = str(plan_ref.get("aborted_by") or "")
                if aborted_reason:
                    return {"ok": False, "error_code": "cancelled", "message": "清理计划在创建过程中已被取消"}
                low_err = err_msg_raw.lower()
                if "incomplete" in low_err and "partial" in low_err:
                    return {
                        "ok": False,
                        "error_code": "partial_scan_blocked",
                        "mode": clean_mode,
                        "fallback_mode": "ScheduledTemp" if clean_mode == "DailySafe" else "",
                        "message": "检测到后台或受保护目录访问受限（Partial），为避免基于不完整扫描执行清理，本次自动计划已中止。可尝试「仅扫过期临时缓存」或打开内置清理助手桌面窗口人工审核。",
                    }
                if "settings could not be read" in low_err:
                    return {
                        "ok": False,
                        "error_code": "settings_corrupted",
                        "mode": clean_mode,
                        "message": "AI 清理助手设置文件异常，请先打开桌面窗口检查设置后重试",
                    }
                return {
                    "ok": False,
                    "error_code": f"exit_{rc}",
                    "mode": clean_mode,
                    "message": err_msg_safe[:220] or f"无法生成清理计划（退出码 {rc}）",
                }

            parsed = json.loads(line_text)
            raw_rows = parsed.get("rows") if isinstance(parsed, dict) and isinstance(parsed.get("rows"), list) else None
            if raw_rows is None:
                raise ValueError("Missing rows array in automation preview response")

            redacted_rows: list[dict[str, Any]] = []
            valid_ids: set[int] = set()
            total_bytes = 0
            for idx, r in enumerate(raw_rows, start=1):
                if not isinstance(r, dict):
                    continue
                rid = int(r.get("id") or idx)
                sz = _extract_nonneg_int(r.get("sizeBytes")) or 0
                total_bytes += sz
                valid_ids.add(rid)
                redacted_rows.append(
                    {
                        "id": rid,
                        "title": str(r.get("title") or "安全清理项")[:160],
                        "pathLabel": _redact_candidate_path(str(r.get("path") or ""))[:200],
                        "sizeBytes": sz,
                        "sizeFormatted": _format_bytes_compact(sz),
                        "fileCount": _extract_nonneg_int(r.get("fileCount")) or 0,
                        "action": str(r.get("action") or "SweepExpiredFiles")[:48],
                    }
                )

            if not redacted_rows:
                # Nothing to clean: tear down cleanly immediately with zero deletions
                await self._terminate_plan_process({"proc": proc, "job": job, "stderr_task": stderr_task})
                return {
                    "ok": True,
                    "mode": clean_mode,
                    "empty": True,
                    "plan_id": "",
                    "rows": [],
                    "totalBytes": 0,
                    "message": "当前范围内暂无需要处理的过期安全项",
                }

            ttl_sec = max(15.0, float(timeout_sec))
            loop = asyncio.get_running_loop()

            def _on_ttl_expire() -> None:
                asyncio.create_task(self.cancel_daily_safe_plan(plan_id, force=True, reason="expired"))

            async with self._state_lock:
                if (
                    self._pending_plan is not plan_ref
                    or plan_ref.get("aborted_by")
                    or plan_ref.get("state") == "ABORTING"
                ):
                    aborted_late = True
                else:
                    aborted_late = False
                    plan_ref["state"] = "READY"
                    plan_ref["rows"] = redacted_rows
                    plan_ref["valid_ids"] = frozenset(valid_ids)
                    plan_ref["expires_mono"] = time.monotonic() + ttl_sec
                    plan_ref["timeout_handle"] = loop.call_later(ttl_sec, _on_ttl_expire)
                    keep_ready_slot = True
            if aborted_late:
                await self._terminate_plan_process({"proc": proc, "job": job, "stderr_task": stderr_task})
                return {"ok": False, "error_code": "cancelled", "message": "清理计划在准备完成前已取消"}

            return {
                "ok": True,
                "empty": False,
                "plan_id": plan_id,
                "mode": clean_mode,
                "ttlSec": int(ttl_sec),
                "rows": redacted_rows,
                "totalBytes": total_bytes,
                "totalFormatted": _format_bytes_compact(total_bytes),
            }
        except asyncio.CancelledError:
            try:
                await asyncio.shield(
                    self._terminate_plan_process({"proc": proc, "job": job, "stderr_task": stderr_task})
                )
            except Exception:
                pass
            raise
        except asyncio.TimeoutError:
            await self._terminate_plan_process({"proc": proc, "job": job, "stderr_task": stderr_task})
            return {"ok": False, "error_code": "timeout", "message": "生成安全清理预览超时，已取消"}
        except Exception:
            await self._terminate_plan_process({"proc": proc, "job": job, "stderr_task": stderr_task})
            return {"ok": False, "error_code": "plan_error", "message": "生成冻结清理计划失败，请稍后重试或打开桌面端核实"}
        finally:
            if not keep_ready_slot:
                job.close()
                if self._pending_plan is plan_ref:
                    self._pending_plan = None
                    self._busy_kind = ""
            planning_done.set()

    async def apply_daily_safe_plan(
        self,
        plan_id: str,
        selected_ids: Any,
        *,
        owner_sid: str,
        owner_epoch: int,
        authorize_fn: Callable[[], bool],
    ) -> dict[str, Any]:
        """Commit selected rows on the frozen process with strict single-point atomic validation."""
        pid_req = str(plan_id or "").strip()
        if not pid_req:
            return {"ok": False, "error_code": "invalid_plan_id", "message": "缺少清理计划编号"}
        if not isinstance(selected_ids, list) or len(selected_ids) == 0:
            return {"ok": False, "error_code": "invalid_selection", "message": "请选择至少一项要执行的安全清理项目"}
        norm_ids: list[int] = []
        seen_ids: set[int] = set()
        for raw_id in selected_ids:
            if isinstance(raw_id, bool) or not isinstance(raw_id, int):
                return {"ok": False, "error_code": "invalid_selection", "message": "所选项目编号格式非法"}
            if raw_id in seen_ids:
                return {"ok": False, "error_code": "invalid_selection", "message": "存在重复的项目编号"}
            seen_ids.add(raw_id)
            norm_ids.append(raw_id)

        plan_to_teardown: dict[str, Any] | None = None
        active_plan: dict[str, Any] | None = None
        reject_res: dict[str, Any] | None = None

        async with self._state_lock:
            cur = self._pending_plan
            if cur is None:
                reject_res = {"ok": False, "error_code": "plan_not_found", "message": "冻结清理计划不存在或已过期，请重新生成预览"}
            elif cur.get("plan_id") != pid_req:
                reject_res = {"ok": False, "error_code": "plan_mismatch", "message": "清理计划已变更，请使用最新预览"}
            elif cur.get("owner_sid") != str(owner_sid or "") or int(cur.get("owner_epoch") or 0) != int(owner_epoch):
                reject_res = {"ok": False, "error_code": "plan_owner_mismatch", "message": "清理计划只能由原发起会话与凭据代次提交"}
            elif cur.get("state") != "READY":
                reject_res = {"ok": False, "error_code": "plan_not_ready", "message": "该清理计划当前不可重复提交"}
            elif time.monotonic() >= float(cur.get("expires_mono") or 0):
                plan_to_teardown = cur
                self._pending_plan = None
                self._busy_kind = ""
                reject_res = {"ok": False, "error_code": "plan_expired", "message": "冻结清理计划已超时失效（90 秒），未执行任何删除"}
            elif not authorize_fn():
                # Revoked BEFORE commit transition -> tear down immediately, zero bytes written to stdin, ZERO deletions
                plan_to_teardown = cur
                self._pending_plan = None
                self._busy_kind = ""
                reject_res = {"ok": False, "error_code": "unauthorized", "message": "设备授权已失效，已阻止本次清理提交"}
            elif not seen_ids.issubset(cur.get("valid_ids") or frozenset()):
                reject_res = {"ok": False, "error_code": "invalid_selection", "message": "所选编号超出冻结计划允许范围"}
            else:
                th = cur.get("timeout_handle")
                if th is not None:
                    try:
                        th.cancel()
                    except Exception:
                        pass
                cur["state"] = "COMMITTING"
                active_plan = cur

        if plan_to_teardown is not None:
            await self._terminate_plan_process(plan_to_teardown)
        if reject_res is not None:
            return reject_res
        assert active_plan is not None

        proc: asyncio.subprocess.Process = active_plan["proc"]
        job: Win32JobObject = active_plan["job"]
        stderr_task: asyncio.Task[Any] = active_plan["stderr_task"]
        clean_mode = str(active_plan.get("mode") or "DailySafe")

        try:
            assert proc.stdin is not None
            proc.stdin.write((json.dumps(norm_ids) + "\n").encode("utf-8"))
            await proc.stdin.drain()
            proc.stdin.close()

            out_bytes, out_overflow = await asyncio.wait_for(
                _read_stream_capped(proc.stdout, MAX_AUTOMATION_LINE_BYTES),
                timeout=180.0,
            )
            if out_overflow:
                await self._terminate_plan_process(active_plan)
                return {"ok": False, "error_code": "output_overflow", "message": "清理审计回执体积超限"}
            try:
                err_bytes, _ = await asyncio.wait_for(stderr_task, timeout=10.0)
            except (asyncio.CancelledError, asyncio.TimeoutError):
                if asyncio.current_task() and asyncio.current_task().cancelling():
                    raise
                err_bytes = b""
            try:
                exit_code = await asyncio.wait_for(proc.wait(), timeout=10.0)
            except asyncio.TimeoutError:
                await self._terminate_plan_process(active_plan)
                exit_code = -1

            aborted_by = str(active_plan.get("aborted_by") or "")
            if aborted_by:
                return {
                    "ok": False,
                    "error_code": "interrupted",
                    "interrupted": True,
                    "mode": clean_mode,
                    "message": f"清理在执行中因授权撤销或断开被中止（{aborted_by}），不会自动重放；请查看清理历史核实实际状态",
                }

            err_msg = err_bytes.decode("utf-8-sig", errors="replace").strip()
            err_msg_safe = _redact_text_paths(err_msg)
            if "RequiresLargeCleanupConfirmation" in err_msg or "second confirmation in the GUI" in err_msg:
                return {
                    "ok": False,
                    "error_code": "large_confirm_required",
                    "largeConfirmRequired": True,
                    "mode": clean_mode,
                    "message": "所选清理包含较大体积项目，安全准则禁止无弹窗直接执行，请打开内置清理助手桌面窗口重新审核确认",
                }

            out_text = out_bytes.decode("utf-8-sig", errors="replace").strip()
            if exit_code not in {0, 3}:
                return {
                    "ok": False,
                    "error_code": f"exit_{exit_code}",
                    "mode": clean_mode,
                    "message": err_msg_safe[:220] or f"清理助手异常退出（退出码 {exit_code}）",
                }
            if not out_text:
                return {
                    "ok": False,
                    "error_code": f"exit_{exit_code}",
                    "mode": clean_mode,
                    "message": err_msg_safe[:220] or f"清理助手未返回回执（退出码 {exit_code}）",
                }

            audit_obj = json.loads(out_text)
            if not isinstance(audit_obj, dict):
                return {
                    "ok": False,
                    "error_code": "invalid_audit_json",
                    "mode": clean_mode,
                    "message": "清理助手返回了无效的审计回执格式",
                }
            outcomes = audit_obj.get("Outcomes") if isinstance(audit_obj.get("Outcomes"), list) else []
            ok_cnt = 0
            skipped_cnt = 0
            err_cnt = 0
            for o in outcomes:
                if not isinstance(o, dict):
                    continue
                if o.get("Succeeded"):
                    ok_cnt += 1
                elif o.get("Blocked") or o.get("SkippedLocked") or o.get("SkippedJunctions"):
                    skipped_cnt += 1
                else:
                    err_cnt += 1

            total_freed = _extract_nonneg_int(audit_obj.get("TotalFreedBytes")) or 0
            total_recycled = _extract_nonneg_int(audit_obj.get("TotalRecycledBytes")) or 0
            await asyncio.to_thread(self.read_local_stats_and_history)

            status_txt = "partial" if exit_code == 3 or skipped_cnt > 0 or err_cnt > 0 else "ok"
            return {
                "ok": True,
                "status": status_txt,
                "exitCode": int(exit_code),
                "mode": clean_mode,
                "selectedCount": int(audit_obj.get("SelectedCount") or len(norm_ids)),
                "totalFreedBytes": total_freed,
                "totalRecycledBytes": total_recycled,
                "totalFreedFormatted": _format_bytes_compact(total_freed),
                "okCount": ok_cnt,
                "skippedCount": skipped_cnt,
                "errorCount": err_cnt,
                "message": f"已完成安全清理：成功 {ok_cnt} 项"
                + (f"，跳过 {skipped_cnt} 项" if skipped_cnt else "")
                + f"，释放 {_format_bytes_compact(total_freed)}",
            }
        except asyncio.CancelledError:
            try:
                await asyncio.shield(self._terminate_plan_process(active_plan))
            except Exception:
                pass
            raise
        except asyncio.TimeoutError:
            await self._terminate_plan_process(active_plan)
            return {
                "ok": False,
                "error_code": "timeout",
                "interrupted": True,
                "message": "执行安全清理回执超时，已强制终止子进程",
            }
        except Exception:
            await self._terminate_plan_process(active_plan)
            return {"ok": False, "error_code": "apply_error", "message": "执行清理时发生异常，请查看清理历史确认状态"}
        finally:
            if stderr_task is not None and not stderr_task.done():
                stderr_task.cancel()
            job.close()
            if self._pending_plan and self._pending_plan.get("plan_id") == pid_req:
                self._pending_plan = None
                self._busy_kind = ""

    async def _finalize_plan_abort(self, target: dict[str, Any], prev_state: str) -> None:
        try:
            await self._terminate_plan_process(target)
            if prev_state == "PLANNING":
                planning_done = target.get("planning_done")
                if isinstance(planning_done, asyncio.Event):
                    try:
                        await asyncio.wait_for(planning_done.wait(), timeout=5.0)
                    except asyncio.TimeoutError:
                        pass
        finally:
            if prev_state != "COMMITTING" and self._pending_plan is target:
                self._pending_plan = None
                self._busy_kind = ""

    async def cancel_daily_safe_plan(
        self,
        plan_id: str = "",
        *,
        owner_sid: str = "",
        force: bool = False,
        reason: str = "cancelled",
    ) -> dict[str, Any]:
        req_pid = str(plan_id or "").strip()
        target: dict[str, Any] | None = None
        prev_state = ""
        async with self._state_lock:
            cur = self._pending_plan
            if cur is None:
                return {"ok": False, "error_code": "no_active_plan", "message": "当前没有待处理的清理计划"}
            if req_pid and cur.get("plan_id") != req_pid:
                return {"ok": False, "error_code": "plan_mismatch", "message": "清理计划编号不匹配"}
            if not force and owner_sid and cur.get("owner_sid") != str(owner_sid):
                return {"ok": False, "error_code": "plan_owner_mismatch", "message": "无权取消其他会话创建的清理计划"}
            prev_state = str(cur.get("state") or "")
            if reason == "expired" and prev_state == "COMMITTING":
                return {"ok": False, "error_code": "already_committing", "message": "清理计划已进入提交阶段，忽略超时回调"}
            cur["aborted_by"] = reason
            if prev_state != "COMMITTING":
                cur["state"] = "ABORTING"
            target = cur
        if target is not None:
            await self._finalize_plan_abort(target, prev_state)
        return {"ok": True, "plan_id": str((target or {}).get("plan_id") or ""), "message": "已取消本次冻结清理计划"}

    async def cancel_plans_for_ws(self, ws: Any, *, reason: str = "client_disconnected") -> None:
        if ws is None:
            return
        target: dict[str, Any] | None = None
        prev_state = ""
        async with self._state_lock:
            cur = self._pending_plan
            if cur is not None and cur.get("owner_ws") is ws:
                prev_state = str(cur.get("state") or "")
                cur["aborted_by"] = reason
                if prev_state != "COMMITTING":
                    cur["state"] = "ABORTING"
                target = cur
        if target is not None:
            await self._finalize_plan_abort(target, prev_state)

    async def cancel_plans_for_session(self, session_id: str, *, reason: str = "session_revoked") -> None:
        clean_sid = str(session_id or "").strip()
        if not clean_sid:
            return
        target: dict[str, Any] | None = None
        prev_state = ""
        async with self._state_lock:
            cur = self._pending_plan
            if cur is not None and cur.get("owner_sid") == clean_sid:
                prev_state = str(cur.get("state") or "")
                cur["aborted_by"] = reason
                if prev_state != "COMMITTING":
                    cur["state"] = "ABORTING"
                target = cur
        if target is not None:
            await self._finalize_plan_abort(target, prev_state)

    async def cancel_plans_below_epoch(self, min_epoch: int, *, reason: str = "revoke_all") -> None:
        target: dict[str, Any] | None = None
        prev_state = ""
        async with self._state_lock:
            cur = self._pending_plan
            if cur is not None and int(cur.get("owner_epoch") or 0) < int(min_epoch):
                prev_state = str(cur.get("state") or "")
                cur["aborted_by"] = reason
                if prev_state != "COMMITTING":
                    cur["state"] = "ABORTING"
                target = cur
        if target is not None:
            await self._finalize_plan_abort(target, prev_state)

    async def cancel_all_plans(self, *, reason: str = "shutdown") -> None:
        target: dict[str, Any] | None = None
        prev_state = ""
        async with self._state_lock:
            cur = self._pending_plan
            if cur is not None:
                prev_state = str(cur.get("state") or "")
                cur["aborted_by"] = reason
                if prev_state != "COMMITTING":
                    cur["state"] = "ABORTING"
                target = cur
        if target is not None:
            await self._finalize_plan_abort(target, prev_state)

    async def shutdown(self) -> None:
        await self.cancel_all_plans(reason="shutdown")
        if self._active_scan_id:
            self._cancel_requested = True
        if self._active_proc is not None and self._active_proc.pid:
            self._cancel_requested = True
            await asyncio.to_thread(kill_pid_tree_sync, self._active_proc.pid)

    def read_local_stats_and_history(self) -> dict[str, Any]:
        """Read-only redacted cumulative freed stats and up to 40 bounded audit history entries."""
        la = self._effective_local_app_data()
        cum_freed = 0
        cum_recycled = 0
        history: list[dict[str, Any]] = []
        if la is None:
            return {
                "cumulativeFreedBytes": 0,
                "cumulativeRecycledBytes": 0,
                "history": [],
            }

        data_root = la / "AICleaner"
        settings_file = data_root / "settings.json"
        prev_stats = self._last_stats or {}
        cum_freed = int(prev_stats.get("cumulativeFreedBytes") or 0)
        cum_recycled = int(prev_stats.get("cumulativeRecycledBytes") or 0)
        if not settings_file.exists():
            cum_freed = 0
            cum_recycled = 0
        elif settings_file.is_file() and is_path_safe_no_reparse(settings_file):
            try:
                with settings_file.open("rb") as fh:
                    f_sz = os.fstat(fh.fileno()).st_size
                    if f_sz <= MAX_SETTINGS_BYTES:
                        raw_bytes = fh.read(MAX_SETTINGS_BYTES + 1)
                        if len(raw_bytes) <= MAX_SETTINGS_BYTES:
                            raw_s = json.loads(raw_bytes.decode("utf-8-sig"))
                            if isinstance(raw_s, dict):
                                cf = _extract_nonneg_int(raw_s.get("CumulativeFreedBytes"))
                                cr = _extract_nonneg_int(raw_s.get("CumulativeRecycledBytes"))
                                if cf is not None:
                                    cum_freed = cf
                                if cr is not None:
                                    cum_recycled = cr
            except Exception:
                pass

        logs_dir = data_root / "logs"
        if logs_dir.is_dir() and is_path_safe_no_reparse(logs_dir):
            cand_pairs: list[tuple[float, Path]] = []
            try:
                for p_log in logs_dir.glob("clean-*.json"):
                    try:
                        cand_pairs.append((float(p_log.stat().st_mtime), p_log))
                    except OSError:
                        continue
            except OSError:
                cand_pairs = []
            cand_pairs.sort(key=lambda pair: pair[0], reverse=True)
            candidates = [p for _, p in cand_pairs]

            for lf in candidates[:40]:
                if not is_path_safe_no_reparse(lf):
                    continue
                try:
                    with lf.open("rb") as fh:
                        f_sz = os.fstat(fh.fileno()).st_size
                        if f_sz > MAX_LOG_FILE_BYTES:
                            continue
                        raw_lb = fh.read(MAX_LOG_FILE_BYTES + 1)
                        if len(raw_lb) > MAX_LOG_FILE_BYTES:
                            continue
                    obj = json.loads(raw_lb.decode("utf-8-sig"))
                    if not isinstance(obj, dict):
                        continue
                    outcomes = obj.get("Outcomes") if isinstance(obj.get("Outcomes"), list) else []
                    ok_cnt = 0
                    skipped_cnt = 0
                    err_cnt = 0
                    for o in outcomes:
                        if not isinstance(o, dict):
                            continue
                        if o.get("Succeeded"):
                            ok_cnt += 1
                        elif o.get("Blocked") or o.get("SkippedLocked") or o.get("SkippedJunctions"):
                            skipped_cnt += 1
                        else:
                            err_cnt += 1
                    history.append(
                        {
                            "timestamp": str(obj.get("Timestamp") or "")[:48],
                            "displayTime": str(obj.get("DisplayTime") or "")[:48],
                            "zone": str(obj.get("Zone") or "")[:40],
                            "zoneLabel": str(obj.get("ZoneLabel") or obj.get("Zone") or "")[:64],
                            "selectedCount": _extract_nonneg_int(obj.get("SelectedCount")) or 0,
                            "totalFreedBytes": _extract_nonneg_int(obj.get("TotalFreedBytes")) or 0,
                            "totalRecycledBytes": _extract_nonneg_int(obj.get("TotalRecycledBytes")) or 0,
                            "freedText": str(obj.get("FreedText") or "")[:40],
                            "okCount": ok_cnt,
                            "skippedCount": skipped_cnt,
                            "errorCount": err_cnt,
                        }
                    )
                except Exception:
                    continue

        stats_res = {
            "cumulativeFreedBytes": cum_freed,
            "cumulativeRecycledBytes": cum_recycled,
            "history": history,
        }
        self._last_stats = stats_res
        return stats_res

    def cached_telemetry_summary(self) -> dict[str, Any]:
        """Lightweight cached summary for Mission Control (strictly in-memory; never reads disk)."""
        return {
            "configured": self._cached_snap is not None,
            "scanning": self._scan_lock.locked(),
            "active_scan_id": self._active_scan_id,
            "cumulative_freed_bytes": int(self._last_stats.get("cumulativeFreedBytes") or 0),
            "last_full_scan_at": (self._last_full_scan or {}).get("generatedAt") or "",
        }

    def health_summary(self) -> dict[str, Any]:
        """Sanitized in-memory health snapshot for `/admin/health` & desktop Launcher (zero secrets/paths)."""
        snap = self._cached_snap
        configured = snap is not None
        return {
            "configured": configured,
            "bundled": bool((snap or {}).get("bundled")),
            "app_version": self._last_app_version or ("3.5.0" if configured else ""),
            "scanning": bool(self._scan_lock.locked() or self._busy_kind == "scan"),
            "plan_active": self._pending_plan is not None,
            "zones_count": len(self._last_zones),
            "cumulative_freed_bytes": int(self._last_stats.get("cumulativeFreedBytes") or 0),
        }

    async def get_overview(self, *, refresh_zones: bool = True) -> dict[str, Any]:
        """Collect sanitized AI Cleaner overview: zones status, cached scans, stats & history."""
        snap = self._cached_snap
        if snap is None:
            snap = await asyncio.to_thread(self.discover_trusted_binary)
        zones_res: dict[str, Any] = {"ok": False}
        if snap is not None and refresh_zones:
            zones_res = await self.list_zones()
        stats = await asyncio.to_thread(self.read_local_stats_and_history)
        return {
            "ok": True,
            "installed": snap is not None,
            "bundled": bool((snap or {}).get("bundled")),
            "appVersion": self._last_app_version or ("3.5.0" if snap is not None else ""),
            "scanning": self._scan_lock.locked() or (self._busy_kind == "scan"),
            "planActive": self._pending_plan is not None,
            "activeScanId": self._active_scan_id,
            "activeZone": self._active_zone,
            "zones": zones_res.get("zones") if zones_res.get("ok") else self._last_zones,
            "zonesUpdatedAt": zones_res.get("generatedAt") if zones_res.get("ok") else self._last_zones_at,
            "zonesError": "" if (snap is None or not refresh_zones or zones_res.get("ok")) else str(zones_res.get("message") or ""),
            "cumulativeFreedBytes": stats["cumulativeFreedBytes"],
            "cumulativeRecycledBytes": stats["cumulativeRecycledBytes"],
            "history": stats["history"],
            "lastFullScan": self._last_full_scan,
            "zoneScans": dict(self._zone_scans),
        }

    def launch_desktop_gui(self) -> tuple[bool, bool, str]:
        """Launch or focus desktop `AICleaner.exe` with strictly zero arguments."""
        if is_process_elevated():
            return False, False, "出于权限隔离策略，Stayy 在管理员权限进程下禁止直接启动外部桌面应用"

        ok_bin, cmd_prefix, err_bin = self._verify_snapshot_before_exec()
        if not ok_bin:
            return False, False, err_bin
        if self._command_override:
            return True, False, "测试模式下已模拟唤醒 AI 清理助手桌面窗口"

        exe_path = Path(cmd_prefix[0])
        running_imgs = _running_process_names_win32()
        if exe_path.name.lower() in running_imgs:
            focused = _focus_window_by_process_win32(exe_path.stem)
            if focused:
                return True, True, "已将「AI 清理助手」置前到电脑屏幕，请在放大镜中确认清理"
            return True, False, "「AI 清理助手」已在运行但未能自动置前（请在放大镜中核对窗口或系统托盘）"

        try:
            subprocess.Popen(
                [str(exe_path)],
                cwd=str(exe_path.parent),
                env=sanitized_subprocess_env(),
                close_fds=True,
            )
            return True, True, "正在电脑端打开「AI 清理助手」，请用 3.2× 放大镜亲自确认清理"
        except Exception:
            return False, False, "启动「AI 清理助手」失败，请检查本机安装权限与文件完整性"
