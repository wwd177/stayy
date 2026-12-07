"""Stayy 100% 纯 Python 原生内置 8 大 AI 专区空间清理服务（零外部 EXE 依赖）。"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Awaitable, Callable

from ..agents.base import (
    is_path_safe_no_reparse,
    is_process_elevated,
    kill_pid_tree_sync,
)
from ..task_runner import Win32JobObject
from .cleaner_catalog import (
    ALLOWED_AUTOMATION_MODES,
    VALID_ZONE_SLUGS,
    CleanerSandboxRoots,
    ResolvedCleanerRoots,
    format_bytes_compact,
    resolve_cleaner_roots,
)
from .cleaner_executor import (
    FrozenPlanRow,
    append_cleaner_audit_entry,
    build_frozen_plan_rows,
    execute_frozen_rows,
    read_native_cleaner_audit,
)
from .cleaner_scanner import NativeCleanerScanner, ScanCancelledError

logger = logging.getLogger(__name__)

MAX_STDOUT_BYTES = 8 * 1024 * 1024
MAX_AUTOMATION_LINE_BYTES = 2 * 1024 * 1024
MAX_STDERR_BYTES = 256 * 1024
MAX_SETTINGS_BYTES = 256 * 1024
MAX_LOG_FILE_BYTES = 512 * 1024
DEFAULT_LIST_TIMEOUT_SEC = 15.0
DEFAULT_SCAN_TIMEOUT_SEC = 180.0
DEFAULT_PLAN_TTL_SEC = 90.0


def _redact_candidate_path(raw_path: str, *, extra_home: Path | None = None) -> str:
    """对候选项路径执行严格前缀与用户名脱敏（兼容双反斜杠转义、含空格用户名与 `/` 根路径），仅保留移动端可读的末尾结构。"""
    raw = str(raw_path or "").strip()
    if not raw:
        return ""
    # 将 repr/JSON 双反斜杠（如 C:\\Users\\foo）归一化为单反斜杠再脱敏
    norm_slashes = re.sub(r"\\{2,}", r"\\", raw)
    norm_slashes = re.sub(r"/{2,}", "/", norm_slashes)

    candidate_homes: list[str] = []
    for hp in (extra_home, Path.home()):
        if hp is None:
            continue
        hs = str(hp)
        if hs and hs not in {"/", "\\"}:
            hs_clean = hs.rstrip("\\/")
            if hs_clean and hs_clean not in candidate_homes:
                candidate_homes.append(hs_clean)

    norm_raw = os.path.normcase(norm_slashes)
    for home_orig in candidate_homes:
        home_norm = os.path.normcase(os.path.abspath(home_orig))
        if norm_raw == home_norm:
            return "~"
        if norm_raw.startswith(home_norm + os.sep) or norm_raw.startswith(home_norm + "/"):
            rel = norm_slashes[len(home_orig) :].lstrip("\\/")
            return f"~\\{rel}" if rel else "~"

    parts = Path(norm_slashes).parts
    if len(parts) >= 3 and parts[1].lower() in {"users", "home"}:
        drive = parts[0].rstrip("\\/")
        root_seg = parts[1]
        prefix = f"{drive}\\{root_seg}\\<user>" if drive else f"/{root_seg}/<user>"
        tail = parts[3:]
        if not tail:
            return prefix
        if len(tail) <= 2:
            return prefix + "\\" + "\\".join(tail)
        return f"{prefix}\\...\\{tail[-2]}\\{tail[-1]}"
    if len(parts) <= 3:
        drive = parts[0].rstrip("\\/")
        rest = "\\".join(parts[1:])
        return f"{drive}\\{rest}" if (drive and rest) else (norm_slashes if not drive else drive)
    drive = parts[0].rstrip("\\/")
    return f"{drive}\\...\\{parts[-2]}\\{parts[-1]}" if drive else f"/.../{parts[-2]}/{parts[-1]}"


_QUOTED_WIN_PATH_RE = re.compile(
    r"(['\"])([A-Za-z]:(?:\\+|/+)[^'\"\r\n<>|]+?)\1"
)
_QUOTED_UNIX_HOME_RE = re.compile(
    r"(['\"])(/+[Hh]ome/+[^'\"\r\n<>|]+?)\1"
)
_WIN_ABS_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Za-z]:(?:\\+|/+)[^\\/\s'\"<>|:,;)]+(?:(?:\\+|/+)[^\\/\s'\"<>|:,;)]+)*)"
)
_WIN_USERS_RE = re.compile(r"([A-Za-z]:(?:\\+|/+)[Uu]sers(?:\\+|/+))[^\\/\s'\"<>|:,;)]+")
_UNIX_HOME_RE = re.compile(r"(?<![A-Za-z0-9_])(/+[Hh]ome/+)[^/\s'\"<>|:,;)]+")


def _redact_text_paths(text: str, *, extra_home: Path | None = None) -> str:
    """从任意错误/日志文本中剥离主目录、系统用户名与绝对盘符前缀（兼容 Python OSError repr 双反斜杠与含空格用户名）。"""
    out = str(text or "")
    if not out:
        return ""
    for hp in (extra_home, Path.home()):
        if hp is None:
            continue
        home_orig = str(hp)
        if not home_orig or home_orig in {"/", "\\"}:
            continue
        home_clean = home_orig.rstrip("\\/")
        if not home_clean:
            continue
        # 兼容单反斜杠、双/四反斜杠转义及正斜杠
        home_pat = re.escape(home_clean).replace(r"\\", r"(?:\\+|/+)")
        out = re.sub(
            home_pat + r"(?=$|[\\/\s'\"<>|:,;)])",
            lambda _m: "~",
            out,
            flags=re.IGNORECASE,
        )
    # 先整体脱敏带引号的路径（完整覆盖如 'C:\\Users\\John Doe\\Desktop\\secrets.txt'）
    out = _QUOTED_WIN_PATH_RE.sub(
        lambda m: f"{m.group(1)}{_redact_candidate_path(m.group(2), extra_home=extra_home)}{m.group(1)}",
        out,
    )
    out = _QUOTED_UNIX_HOME_RE.sub(
        lambda m: f"{m.group(1)}{_redact_candidate_path(m.group(2), extra_home=extra_home)}{m.group(1)}",
        out,
    )
    out = _WIN_ABS_PATH_RE.sub(lambda m: _redact_candidate_path(m.group(1), extra_home=extra_home), out)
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
        "candidateId": str(raw.get("candidateId") or "")[:64],
        "title": str(raw.get("title") or "")[:160],
        "category": str(raw.get("category") or "")[:64],
        "pathLabel": _redact_candidate_path(str(raw.get("path") or ""))[:200],
        "tier": str(raw.get("tier") or ""),
        "tierBadge": str(raw.get("tierBadge") or "")[:40],
        "actionType": str(raw.get("actionType") or ""),
        "canSelect": bool(raw.get("canSelect")),
        "isRecommended": bool(raw.get("isRecommended")),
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
        "errorMessage": _redact_text_paths(str(raw.get("errorMessage") or ""))[:240]
        if raw.get("errorMessage")
        else "",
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

    # 严格铁律：绝不将 diagnosticBytes 计入可释放总额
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
        "schemaVersion": str(raw.get("schemaVersion") or "1.0"),
        "appVersion": str(raw.get("appVersion") or "3.0.0-native"),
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
    """有界读取 StreamReader，保留供既有回归测试及内部复用。"""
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
    """保留头部最多 `max_keep` 字节并持续抽干剩余流至 EOF，防止管道死锁。"""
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
    """无 64KB 限制地按行读取 StreamReader，并将换行后的余量字节无损放回缓冲区。"""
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
    return format_bytes_compact(size_bytes)


class AiCleanerService:
    """Stayy 100% 纯 Python 原生内置空间清理服务（支持 8 专区扫描、自定义勾选冻结清理与系统回收站）。"""

    def __init__(
        self,
        *,
        configured_exe: str = "",
        local_app_data: Path | None = None,
        project_dir: Path | None = None,
        runtime_dir: Path | None = None,
        isolated_test: bool = False,
        list_timeout_sec: float = DEFAULT_LIST_TIMEOUT_SEC,
        scan_timeout_sec: float = DEFAULT_SCAN_TIMEOUT_SEC,
        command_override: list[str] | None = None,
        sandbox_roots: CleanerSandboxRoots | None = None,
        protected_paths_fn: Callable[[], set[Path]] | None = None,
    ) -> None:
        self.configured_exe = (configured_exe or "").strip()
        self.local_app_data = local_app_data
        self._project_dir = Path(project_dir) if project_dir is not None else None
        self._runtime_dir = (
            Path(runtime_dir)
            if runtime_dir is not None
            else ((self._project_dir / ".runtime") if self._project_dir is not None else None)
        )
        self.isolated_test = bool(isolated_test)
        self.list_timeout_sec = max(2.0, float(list_timeout_sec))
        self.scan_timeout_sec = max(5.0, float(scan_timeout_sec))
        self._command_override = list(command_override) if command_override else None
        self._sandbox_roots = sandbox_roots
        self._protected_paths_fn = protected_paths_fn

        self._scan_lock = asyncio.Lock()
        self._state_lock = asyncio.Lock()
        self._busy_kind: str = ""  # "" | "scan" | "plan"
        self._active_scan_id: str = ""
        self._active_zone: str | None = None
        self._scan_cancel_event: threading.Event | None = None
        self._cancel_requested: bool = False
        self._pending_plan: dict[str, Any] | None = None
        self._bg_tasks: set[asyncio.Task[Any]] = set()

        # 原生纯 Python 引擎始终内建就绪
        self._cached_snap: dict[str, Any] = {
            "native": True,
            "bundled": True,
            "override": False,
        }
        self._last_zones: list[dict[str, Any]] = []
        self._last_zones_at: str = ""
        self._last_app_version: str = "3.0.0-native"
        self._last_full_scan: dict[str, Any] | None = None
        self._zone_scans: dict[str, dict[str, Any]] = {}
        # 缓存最近一次扫描的原始候选项（按 candidateId 索引），供 CustomSelection 勾选冻结使用
        self._raw_candidates_by_id: dict[str, dict[str, Any]] = {}
        self._last_stats: dict[str, Any] = {
            "cumulativeFreedBytes": 0,
            "cumulativeRecycledBytes": 0,
            "history": [],
        }

    def _resolve_roots(self) -> ResolvedCleanerRoots:
        sb = self._sandbox_roots
        if sb is None and self.isolated_test:
            # 隔离测试未传 sandbox_roots 时构造安全空沙盒，绝不扫宿主机真实用户目录
            base = self._runtime_dir or self._project_dir or Path.cwd()
            sb = CleanerSandboxRoots(
                user_home=base / "_isolated_home",
                roaming=base / "_isolated_roaming",
                local_app=self.local_app_data or (base / "_isolated_local"),
                downloads=base / "_isolated_downloads",
                stayy_inbox_dir=(self._project_dir / "inbox") if self._project_dir else None,
                check_system_drives=False,
            )
        return resolve_cleaner_roots(
            sandbox=sb,
            local_app_data=self.local_app_data,
            project_dir=self._project_dir,
        )

    def _build_scanner(self) -> NativeCleanerScanner:
        return NativeCleanerScanner(
            self._resolve_roots(),
            protected_paths_fn=self._protected_paths_fn,
        )

    def _effective_local_app_data(self) -> Path | None:
        if self._sandbox_roots is not None and self._sandbox_roots.local_app is not None:
            return self._sandbox_roots.local_app
        if self.local_app_data is not None:
            return self.local_app_data
        if self.isolated_test:
            return None
        raw = os.getenv("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(raw)

    def _bundled_exe_path(self) -> Path | None:
        """向后兼容方法：原生纯 Python 引擎不再依赖外部 EXE，返回模块路径表示内置就绪。"""
        return Path(__file__).resolve()

    def discover_trusted_binary(self) -> dict[str, Any]:
        """向后兼容方法：原生纯 Python 引擎恒返回就绪状态快照。"""
        return self._cached_snap

    async def list_zones(self) -> dict[str, Any]:
        """快速获取 8 大 AI 专区状态与运行进程快照。"""
        scanner = self._build_scanner()
        data = await asyncio.to_thread(scanner.list_zones)
        zones_raw = data.get("zones") if isinstance(data.get("zones"), list) else []
        zones = [pz for z in zones_raw if (pz := _project_zone_meta(z)) is not None]
        self._last_zones = zones
        self._last_zones_at = str(data.get("generatedAt") or "")
        self._last_app_version = str(data.get("appVersion") or "3.0.0-native")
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
        """单飞执行全盘或单区只读体检扫描，支持毫秒级协作取消。"""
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
        cancel_ev = threading.Event()
        self._active_scan_id = scan_id
        self._active_zone = target_zone
        self._scan_cancel_event = cancel_ev
        self._cancel_requested = False
        try:
            if on_started is not None:
                await on_started(scan_id, target_zone)
            if self._cancel_requested or cancel_ev.is_set():
                return {
                    "ok": False,
                    "error_code": "cancelled",
                    "scan_id": scan_id,
                    "zone": target_zone,
                    "message": "已取消本次空间体检扫描",
                }

            scanner = self._build_scanner()
            scan_fut = asyncio.ensure_future(
                asyncio.to_thread(scanner.run_scan, target_zone, cancel_event=cancel_ev)
            )
            try:
                raw_data, exit_code = await asyncio.wait_for(
                    asyncio.shield(scan_fut),
                    timeout=self.scan_timeout_sec,
                )
            except ScanCancelledError:
                return {
                    "ok": False,
                    "error_code": "cancelled",
                    "scan_id": scan_id,
                    "zone": target_zone,
                    "message": "已取消本次空间体检扫描",
                }
            except asyncio.TimeoutError:
                cancel_ev.set()
                try:
                    await asyncio.wait_for(scan_fut, timeout=2.0)
                except Exception:
                    pass
                return {
                    "ok": False,
                    "error_code": "timeout",
                    "scan_id": scan_id,
                    "zone": target_zone,
                    "message": f"空间体检超时（>{int(self.scan_timeout_sec)}s），已安全停止扫描",
                }
            except asyncio.CancelledError:
                cancel_ev.set()
                try:
                    await asyncio.wait_for(scan_fut, timeout=1.5)
                except Exception:
                    pass
                raise

            if self._cancel_requested or cancel_ev.is_set():
                return {
                    "ok": False,
                    "error_code": "cancelled",
                    "scan_id": scan_id,
                    "zone": target_zone,
                    "message": "已取消本次空间体检扫描",
                }

            # 清理过时候选，彻底杜绝已进入 72h 保护期的幽灵 candidateId 残留
            if target_zone is None:
                self._raw_candidates_by_id.clear()
            else:
                stale_ids = [
                    k for k, v in self._raw_candidates_by_id.items() if str(v.get("zone") or "") == target_zone
                ]
                for sid_k in stale_ids:
                    self._raw_candidates_by_id.pop(sid_k, None)

            # 索引最新原始候选项（供 CustomSelection 按 candidateId 冻结，绝不信任客户端传路径）
            for z_rep in raw_data.get("zones") or []:
                for c in z_rep.get("candidates") or []:
                    cid = str(c.get("candidateId") or "")
                    if cid:
                        self._raw_candidates_by_id[cid] = c

            projected = _project_dry_run_scan(
                raw_data,
                scan_id=scan_id,
                zone=target_zone,
                exit_code=exit_code,
            )
            if projected["appVersion"]:
                self._last_app_version = projected["appVersion"]
            if target_zone is None:
                self._last_full_scan = projected
                self._zone_scans.clear()
            else:
                self._zone_scans[target_zone] = projected
            return {"ok": True, "scan_id": scan_id, "zone": target_zone, "scan": projected}
        finally:
            cancel_ev.set()
            self._scan_cancel_event = None
            self._active_scan_id = ""
            self._active_zone = None
            self._cancel_requested = False
            self._busy_kind = ""
            if self._scan_lock.locked():
                self._scan_lock.release()

    async def cancel_scan(self, scan_id: str = "") -> dict[str, Any]:
        """置位扫描线程取消令牌，秒级终止当前体检扫描。"""
        req_id = str(scan_id or "").strip()
        cur_id = self._active_scan_id
        if not cur_id:
            return {"ok": False, "error_code": "no_active_scan", "message": "当前没有进行中的体检扫描"}
        if req_id and req_id != cur_id:
            return {"ok": False, "error_code": "scan_id_mismatch", "message": "扫描编号已变更，无法取消"}
        self._cancel_requested = True
        ev = self._scan_cancel_event
        if ev is not None:
            ev.set()
        return {"ok": True, "scan_id": cur_id, "message": "已终止本次空间体检扫描"}

    @staticmethod
    async def _terminate_plan_process(plan: dict[str, Any]) -> None:
        """取消超时句柄与 PLANNING 协作取消事件，并向后兼容清理 mock `proc`/`job`。"""
        plan_cancel_ev = plan.get("cancel_ev")
        if isinstance(plan_cancel_ev, threading.Event):
            plan_cancel_ev.set()
        th = plan.get("timeout_handle")
        if th is not None:
            try:
                th.cancel()
            except Exception:
                pass
        proc: Any = plan.get("proc")
        job: Win32JobObject | Any = plan.get("job")
        stderr_task: asyncio.Task[Any] | None = plan.get("stderr_task")
        if proc is not None and getattr(proc, "stdin", None) is not None:
            try:
                proc.stdin.close()
            except Exception:
                pass
        pid = int(getattr(proc, "pid", 0) or 0) if proc is not None else 0
        if job is not None:
            try:
                use_fast_job_kill = bool(sys.platform == "win32" and getattr(job, "attached", False))
                await asyncio.to_thread(job.terminate, pid_fallback=0 if use_fast_job_kill else pid)
            except Exception:
                pass
        elif pid:
            await asyncio.to_thread(kill_pid_tree_sync, pid)
        if proc is not None and getattr(proc, "returncode", 0) is None:
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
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
        candidate_ids: list[str] | None = None,
        zone: str = "",
    ) -> dict[str, Any]:
        """创建两阶段 90s TTL 内存冻结清理计划（支持 DailySafe / ScheduledTemp / CustomSelection）。"""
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
                "message": f"仅允许 DailySafe、ScheduledTemp 或 CustomSelection 清理模式，已拒绝：{clean_mode}",
            }

        selected_raw_cands: list[dict[str, Any]] = []
        if clean_mode == "CustomSelection":
            req_cids = [str(x).strip() for x in (candidate_ids or []) if isinstance(x, str) and str(x).strip()]
            clean_zone = str(zone or "").strip()
            if req_cids:
                for cid in req_cids:
                    cand = self._raw_candidates_by_id.get(cid)
                    if cand is not None and cand.get("canSelect") and not cand.get("isReadOnlyDiagnostic"):
                        if not clean_zone or cand.get("zone") == clean_zone:
                            selected_raw_cands.append(cand)
            elif clean_zone:
                for cand in self._raw_candidates_by_id.values():
                    if (
                        cand.get("zone") == clean_zone
                        and cand.get("canSelect")
                        and not cand.get("isReadOnlyDiagnostic")
                    ):
                        selected_raw_cands.append(cand)
            if not selected_raw_cands:
                return {
                    "ok": False,
                    "error_code": "invalid_selection",
                    "message": "请先执行空间体检并勾选至少一项允许清理的目标",
                }

        async with self._state_lock:
            stale = self._pending_plan
            if (
                stale is not None
                and stale.get("state") == "READY"
                and time.monotonic() >= float(stale.get("expires_mono") or 0)
            ):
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
            plan_cancel_ev = threading.Event()
            plan_ref: dict[str, Any] = {
                "plan_id": plan_id,
                "state": "PLANNING",
                "mode": clean_mode,
                "owner_sid": str(owner_sid or ""),
                "owner_ws": owner_ws,
                "owner_epoch": int(owner_epoch),
                "created_at": time.time(),
                "expires_mono": time.monotonic() + max(15.0, float(timeout_sec)),
                "timeout_handle": None,
                "planning_done": planning_done,
                "cancel_ev": plan_cancel_ev,
                "rows": [],
                "frozen_rows": {},
                "valid_ids": frozenset(),
                "aborted_by": "",
            }
            self._pending_plan = plan_ref

        keep_ready_slot = False
        try:
            if stale is not None:
                await self._terminate_plan_process(stale)

            if plan_ref.get("aborted_by") or plan_ref.get("state") == "ABORTING":
                return {"ok": False, "error_code": "cancelled", "message": "清理计划在创建过程中已被取消"}

            roots = self._resolve_roots()
            scanner = NativeCleanerScanner(roots, protected_paths_fn=self._protected_paths_fn)
            active_prot = scanner._active_protected_norm()

            frozen_rows, build_err = await asyncio.to_thread(
                build_frozen_plan_rows,
                clean_mode,
                roots=roots,
                extra_protected_norm=active_prot,
                custom_candidates=selected_raw_cands,
                running_procs_fn=scanner._get_process_counts,
                cancel_event=plan_cancel_ev,
            )

            if plan_ref.get("aborted_by") or plan_ref.get("state") == "ABORTING":
                return {"ok": False, "error_code": "cancelled", "message": "清理计划在创建过程中已被取消"}

            if build_err == "partial_scan_blocked":
                return {
                    "ok": False,
                    "error_code": "partial_scan_blocked",
                    "mode": clean_mode,
                    "fallback_mode": "ScheduledTemp" if clean_mode == "DailySafe" else "",
                    "message": "检测到部分目录访问受限（Partial），为避免基于不完整扫描执行清理，本次自动计划已中止。可改试「仅扫过期临时缓存」或在下方专区报告中按项勾选清理。",
                }
            if build_err:
                return {"ok": False, "error_code": build_err, "mode": clean_mode, "message": f"无法生成冻结清理计划：{build_err}"}

            if not frozen_rows:
                return {
                    "ok": True,
                    "mode": clean_mode,
                    "empty": True,
                    "plan_id": "",
                    "rows": [],
                    "totalBytes": 0,
                    "message": "当前范围内暂无需要处理的过期安全项",
                }

            redacted_rows: list[dict[str, Any]] = []
            frozen_map: dict[int, FrozenPlanRow] = {}
            valid_ids: set[int] = set()
            total_bytes = 0
            for fr in frozen_rows:
                valid_ids.add(fr.row_id)
                frozen_map[fr.row_id] = fr
                total_bytes += fr.size_bytes
                redacted_rows.append(
                    {
                        "id": fr.row_id,
                        "title": fr.title[:160],
                        "pathLabel": _redact_candidate_path(fr.path, extra_home=roots.user_home)[:200],
                        "sizeBytes": fr.size_bytes,
                        "sizeFormatted": format_bytes_compact(fr.size_bytes),
                        "fileCount": fr.file_count,
                        "action": fr.action[:48],
                        "recycleMode": bool(fr.recycle_mode),
                    }
                )

            ttl_sec = max(15.0, float(timeout_sec))
            loop = asyncio.get_running_loop()

            def _on_ttl_expire() -> None:
                t = asyncio.create_task(self.cancel_daily_safe_plan(plan_id, force=True, reason="expired"))
                self._bg_tasks.add(t)
                t.add_done_callback(self._bg_tasks.discard)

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
                    plan_ref["frozen_rows"] = frozen_map
                    plan_ref["valid_ids"] = frozenset(valid_ids)
                    plan_ref["expires_mono"] = time.monotonic() + ttl_sec
                    plan_ref["timeout_handle"] = loop.call_later(ttl_sec, _on_ttl_expire)
                    keep_ready_slot = True

            if aborted_late:
                return {"ok": False, "error_code": "cancelled", "message": "清理计划在准备完成前已取消"}

            return {
                "ok": True,
                "empty": False,
                "plan_id": plan_id,
                "mode": clean_mode,
                "ttlSec": int(ttl_sec),
                "rows": redacted_rows,
                "totalBytes": total_bytes,
                "totalFormatted": format_bytes_compact(total_bytes),
            }
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.debug("create_daily_safe_plan error: %s", exc)
            return {
                "ok": False,
                "error_code": "plan_error",
                "message": "生成冻结清理计划失败，请刷新空间状态后重试",
            }
        finally:
            if not keep_ready_slot:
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
        confirm_large: bool = False,
    ) -> dict[str, Any]:
        """单点原子校验并提交冻结清理计划（内置支持大清理二次确认，无需外部桌面窗口）。"""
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

        roots = self._resolve_roots()
        plan_to_teardown: dict[str, Any] | None = None
        active_plan: dict[str, Any] | None = None
        reject_res: dict[str, Any] | None = None
        chosen_rows: list[FrozenPlanRow] = []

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
                plan_to_teardown = cur
                self._pending_plan = None
                self._busy_kind = ""
                reject_res = {"ok": False, "error_code": "unauthorized", "message": "设备授权已失效，已阻止本次清理提交"}
            elif not seen_ids.issubset(cur.get("valid_ids") or frozenset()):
                reject_res = {"ok": False, "error_code": "invalid_selection", "message": "所选编号超出冻结计划允许范围"}
            else:
                fmap: dict[int, FrozenPlanRow] = cur.get("frozen_rows") or {}
                chosen_rows = [fmap[rid] for rid in norm_ids if rid in fmap]
                direct_bytes = sum(r.size_bytes for r in chosen_rows if not r.recycle_mode)
                direct_files = sum(r.file_count for r in chosen_rows if not r.recycle_mode)
                if not confirm_large and (
                    direct_bytes > roots.large_bytes_threshold
                    or direct_files > roots.large_files_threshold
                ):
                    # 保留计划处于 READY 状态，供用户在内置界面直接完成内联二次确认
                    reject_res = {
                        "ok": False,
                        "error_code": "large_confirm_required",
                        "largeConfirmRequired": True,
                        "plan_id": pid_req,
                        "mode": str(cur.get("mode") or "DailySafe"),
                        "totalBytes": direct_bytes,
                        "totalFormatted": format_bytes_compact(direct_bytes),
                        "fileCount": direct_files,
                        "message": f"本次清理涉及较大体积（{format_bytes_compact(direct_bytes)} / {direct_files} 项），请在下方卡片二次确认后继续执行",
                    }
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

        clean_mode = str(active_plan.get("mode") or "DailySafe")
        scanner = NativeCleanerScanner(roots, protected_paths_fn=self._protected_paths_fn)
        active_prot = scanner._active_protected_norm()
        try:
            exec_res = await asyncio.to_thread(
                execute_frozen_rows,
                chosen_rows,
                roots=roots,
                abort_check_fn=lambda: str(active_plan.get("aborted_by") or ""),
                running_procs_fn=scanner._get_process_counts,
                extra_protected_norm=active_prot,
            )
            aborted_by = str(exec_res.get("interruptedBy") or active_plan.get("aborted_by") or "")
            total_freed = int(exec_res.get("totalFreedBytes") or 0)
            total_recycled = int(exec_res.get("totalRecycledBytes") or 0)
            ok_cnt = int(exec_res.get("okCount") or 0)
            skipped_cnt = int(exec_res.get("skippedCount") or 0)
            err_cnt = int(exec_res.get("errorCount") or 0)

            # 所有进入实际提交执行的清理（含部分跳过/失败/中断）均写入脱敏审计，确保历史可核查
            if total_freed > 0 or ok_cnt > 0 or skipped_cnt > 0 or err_cnt > 0 or aborted_by:
                prev_stats = await asyncio.to_thread(self.read_local_stats_and_history)
                await asyncio.to_thread(
                    append_cleaner_audit_entry,
                    self._runtime_dir,
                    plan_id=pid_req,
                    mode=clean_mode,
                    selected_count=len(norm_ids),
                    total_freed_bytes=total_freed,
                    total_recycled_bytes=total_recycled,
                    ok_count=ok_cnt,
                    skipped_count=skipped_cnt,
                    error_count=err_cnt,
                    prev_cumulative_freed=int(prev_stats.get("cumulativeFreedBytes") or 0),
                    prev_cumulative_recycled=int(prev_stats.get("cumulativeRecycledBytes") or 0),
                )
                await asyncio.to_thread(self.read_local_stats_and_history)

            # 清理完成后剔除已处理路径对应的缓存候选项，避免重复勾选陈旧项
            if ok_cnt > 0:
                cleaned_norms = {
                    os.path.normcase(os.path.abspath(str(r.path))) for r in chosen_rows if r.path
                }
                for cid_k in [
                    k
                    for k, cobj in self._raw_candidates_by_id.items()
                    if os.path.normcase(os.path.abspath(str(cobj.get("path") or ""))) in cleaned_norms
                ]:
                    self._raw_candidates_by_id.pop(cid_k, None)

            if aborted_by:
                return {
                    "ok": False,
                    "error_code": "interrupted",
                    "interrupted": True,
                    "mode": clean_mode,
                    "message": f"清理在执行中因授权撤销或断开被中止（{aborted_by}），不会自动重放；请查看清理历史核实实际状态",
                }

            status_txt = "partial" if (skipped_cnt > 0 or err_cnt > 0) else "ok"
            exit_code = 3 if status_txt == "partial" else 0
            recycle_note = (
                f"（其中 {format_bytes_compact(total_recycled)} 已移入系统回收站）"
                if total_recycled > 0
                else ""
            )
            return {
                "ok": True,
                "status": status_txt,
                "exitCode": exit_code,
                "mode": clean_mode,
                "selectedCount": len(norm_ids),
                "totalFreedBytes": total_freed,
                "totalRecycledBytes": total_recycled,
                "totalFreedFormatted": format_bytes_compact(total_freed),
                "okCount": ok_cnt,
                "skippedCount": skipped_cnt,
                "errorCount": err_cnt,
                "message": f"已完成安全清理：成功 {ok_cnt} 项"
                + (f"，跳过 {skipped_cnt} 项" if skipped_cnt else "")
                + (f"，失败 {err_cnt} 项" if err_cnt else "")
                + f"，释放 {format_bytes_compact(total_freed)}{recycle_note}",
            }
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.debug("apply_daily_safe_plan error: %s", exc)
            return {
                "ok": False,
                "error_code": "apply_error",
                "message": "执行清理时发生异常，请查看清理历史确认状态",
            }
        finally:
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
        if self._scan_cancel_event is not None:
            self._scan_cancel_event.set()
        if self._scan_lock.locked():
            try:
                await asyncio.wait_for(self._scan_lock.acquire(), timeout=1.0)
                self._scan_lock.release()
            except Exception:
                pass

    def _read_legacy_local_history(self) -> tuple[int, int, list[dict[str, Any]]]:
        """只读兼容合并旧版 `%LOCALAPPDATA%/AICleaner` 历史战绩与日志，无外部二进制依赖。"""
        la = self._effective_local_app_data()
        if la is None:
            return 0, 0, []
        data_root = la / "AICleaner"
        cum_freed = 0
        cum_recycled = 0
        history: list[dict[str, Any]] = []
        settings_file = data_root / "settings.json"
        if settings_file.is_file() and is_path_safe_no_reparse(settings_file):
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
            for _, lf in cand_pairs[:40]:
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
        return cum_freed, cum_recycled, history

    def read_local_stats_and_history(self) -> dict[str, Any]:
        """读取原生 `.runtime/cleaner_audit.jsonl` 并平滑合并旧历史战绩（最多 40 条）。"""
        nat_freed, nat_rec, nat_hist = read_native_cleaner_audit(self._runtime_dir)
        leg_freed, leg_rec, leg_hist = self._read_legacy_local_history()

        cum_freed = max(nat_freed, leg_freed)
        cum_recycled = max(nat_rec, leg_rec)
        merged = [*nat_hist, *leg_hist]
        merged.sort(key=lambda r: str(r.get("timestamp") or ""), reverse=True)
        stats_res = {
            "cumulativeFreedBytes": cum_freed,
            "cumulativeRecycledBytes": cum_recycled,
            "history": merged[:40],
        }
        self._last_stats = stats_res
        return stats_res

    def cached_telemetry_summary(self) -> dict[str, Any]:
        """供 Mission Control 使用的纯内存轻量摘要。"""
        return {
            "configured": True,
            "native": True,
            "scanning": self._scan_lock.locked(),
            "active_scan_id": self._active_scan_id,
            "cumulative_freed_bytes": int(self._last_stats.get("cumulativeFreedBytes") or 0),
            "last_full_scan_at": (self._last_full_scan or {}).get("generatedAt") or "",
        }

    def health_summary(self) -> dict[str, Any]:
        """供 `/admin/health` 与桌面启动器展示的零路径脱敏健康摘要。"""
        return {
            "configured": True,
            "bundled": True,
            "native": True,
            "app_version": self._last_app_version or "3.0.0-native",
            "scanning": bool(self._scan_lock.locked() or self._busy_kind == "scan"),
            "plan_active": self._pending_plan is not None,
            "zones_count": len(self._last_zones),
            "cumulative_freed_bytes": int(self._last_stats.get("cumulativeFreedBytes") or 0),
        }

    async def get_overview(self, *, refresh_zones: bool = True) -> dict[str, Any]:
        """采集脱敏空间清理总览：8 大专区实时状态、扫描缓存、累计战绩与历史。"""
        zones_res: dict[str, Any] = {"ok": False}
        if refresh_zones:
            zones_res = await self.list_zones()
        stats = await asyncio.to_thread(self.read_local_stats_and_history)
        return {
            "ok": True,
            "installed": True,
            "bundled": True,
            "native": True,
            "appVersion": self._last_app_version or "3.0.0-native",
            "scanning": self._scan_lock.locked() or (self._busy_kind == "scan"),
            "planActive": self._pending_plan is not None,
            "activeScanId": self._active_scan_id,
            "activeZone": self._active_zone,
            "zones": zones_res.get("zones") if zones_res.get("ok") else self._last_zones,
            "zonesUpdatedAt": zones_res.get("generatedAt") if zones_res.get("ok") else self._last_zones_at,
            "zonesError": "" if (not refresh_zones or zones_res.get("ok")) else str(zones_res.get("message") or ""),
            "cumulativeFreedBytes": stats["cumulativeFreedBytes"],
            "cumulativeRecycledBytes": stats["cumulativeRecycledBytes"],
            "history": stats["history"],
            "lastFullScan": self._last_full_scan,
            "zoneScans": dict(self._zone_scans),
        }

    def launch_desktop_gui(self) -> tuple[bool, bool, str]:
        """保留向后兼容方法：原生内置化后不再依赖外部 `AICleaner.exe` 窗口。"""
        if is_process_elevated():
            return False, False, "出于权限隔离策略，Stayy 在管理员权限进程下禁止直接启动外部桌面应用"
        return True, False, "Stayy 已原生内置纯 Python 空间清理引擎，请直接在当前「空间清理」面板中勾选核验并安全移入系统回收站"
