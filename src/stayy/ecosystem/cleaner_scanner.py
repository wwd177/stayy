"""Stayy 纯 Python 原生 8 专区非递归扫描器、进程快照与秒级取消引擎。"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..agents.base import CREATE_NO_WINDOW, is_path_safe_no_reparse
from .cleaner_catalog import (
    CLOUD_PLACEHOLDER_MASK,
    DEFAULT_PACKAGE_CACHE_MIN_AGE_DAYS,
    ELECTRON_CACHE_12,
    ELECTRON_IDE_CACHE_8,
    FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_REPARSE_POINT,
    HARD_ACTIVE_FLOOR_HOURS,
    HIGH_CONFIDENCE_DIR_RE,
    MAX_PLAN_ENTRIES,
    PARTITION_CACHE_6,
    WORKSPACE_SCRATCH_DIR_NAMES,
    WORKSPACE_SKIP_WALK_DIRS,
    ZONE_BY_SLUG,
    ZONE_DEFINITIONS,
    ResolvedCleanerRoots,
    ZoneDefinition,
    build_hard_protected_roots,
    format_bytes_compact,
    is_norm_path_under,
    is_semantic_sensitive_name,
    is_semantic_sensitive_path,
    is_under_protected_roots,
    make_candidate_id,
    normalize_path_key,
)

if sys.platform == "win32":

    class _SCAN_PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    class _SCAN_SHQUERYRBINFO(ctypes.Structure):
        if ctypes.sizeof(ctypes.c_void_p) == 4:
            _pack_ = 1
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("i64Size", ctypes.c_int64),
            ("i64NumItems", ctypes.c_int64),
        ]

    class _SCAN_WIN32_FIND_DATAW(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", wintypes.FILETIME),
            ("ftLastAccessTime", wintypes.FILETIME),
            ("ftLastWriteTime", wintypes.FILETIME),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("dwReserved0", wintypes.DWORD),
            ("dwReserved1", wintypes.DWORD),
            ("cFileName", wintypes.WCHAR * 260),
            ("cAlternateFileName", wintypes.WCHAR * 14),
        ]

    _scan_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _scan_shell32 = ctypes.WinDLL("shell32", use_last_error=True)

    _scan_k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _scan_k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _scan_k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_SCAN_PROCESSENTRY32W)]
    _scan_k32.Process32FirstW.restype = wintypes.BOOL
    _scan_k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_SCAN_PROCESSENTRY32W)]
    _scan_k32.Process32NextW.restype = wintypes.BOOL
    _scan_k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _scan_k32.CloseHandle.restype = wintypes.BOOL
    _scan_k32.FindFirstFileW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(_SCAN_WIN32_FIND_DATAW)]
    _scan_k32.FindFirstFileW.restype = wintypes.HANDLE
    _scan_k32.FindClose.argtypes = [wintypes.HANDLE]
    _scan_k32.FindClose.restype = wintypes.BOOL
    _scan_k32.GetLogicalDrives.argtypes = []
    _scan_k32.GetLogicalDrives.restype = wintypes.DWORD
    _scan_k32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    _scan_k32.GetDriveTypeW.restype = wintypes.UINT
    _scan_shell32.SHQueryRecycleBinW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(_SCAN_SHQUERYRBINFO)]
    _scan_shell32.SHQueryRecycleBinW.restype = ctypes.c_long


class ScanCancelledError(Exception):
    """扫描期间收到协作取消信号时抛出的受控异常。"""


@dataclass
class MeasureStats:
    """单目录或单目标扫描测量结果。"""

    eligible_bytes: int = 0
    eligible_files: int = 0
    total_bytes: int = 0
    total_files: int = 0
    junction_count: int = 0
    recent_skipped: int = 0
    access_denied_count: int = 0
    io_error_count: int = 0
    newest_write_ts: float = 0.0
    has_semantic_asset: bool = False
    skipped_reasons: dict[str, int] = field(default_factory=dict)

    def add_skip(self, reason: str, count: int = 1) -> None:
        self.skipped_reasons[reason] = self.skipped_reasons.get(reason, 0) + count


def _dir_may_intersect_roots(dir_norm: str, roots_norm: frozenset[str]) -> bool:
    if not roots_norm:
        return False
    dir_prefix = dir_norm if dir_norm.endswith(os.sep) else (dir_norm + os.sep)
    for r in roots_norm:
        if not r:
            continue
        r_prefix = r if r.endswith(os.sep) else (r + os.sep)
        if dir_norm == r or dir_norm.startswith(r_prefix) or r.startswith(dir_prefix):
            return True
    return False


def snapshot_running_processes_counts() -> dict[str, int]:
    """高速获取当前运行进程名计数字典（小写且不含 .exe 后缀，线程安全无全局 windll 原型竞态）。"""
    counts: dict[str, int] = {}
    if sys.platform == "win32":
        try:
            TH32CS_SNAPPROCESS = 0x00000002
            INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
            snap = _scan_k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            if snap and snap != INVALID_HANDLE_VALUE:
                try:
                    pe = _SCAN_PROCESSENTRY32W()
                    pe.dwSize = ctypes.sizeof(_SCAN_PROCESSENTRY32W)
                    ok = _scan_k32.Process32FirstW(snap, ctypes.byref(pe))
                    while ok:
                        raw = str(pe.szExeFile or "").strip().lower()
                        if raw:
                            stem = raw[:-4] if raw.endswith(".exe") else raw
                            counts[stem] = counts.get(stem, 0) + 1
                        ok = _scan_k32.Process32NextW(snap, ctypes.byref(pe))
                    return counts
                finally:
                    _scan_k32.CloseHandle(snap)
        except Exception:
            pass
        return counts

    # POSIX 路径：优先读 /proc，失败回退 ps
    proc_root = Path("/proc")
    if proc_root.is_dir():
        try:
            for ent in os.scandir(proc_root):
                if not ent.name.isdigit():
                    continue
                try:
                    comm = Path(ent.path, "comm").read_text(encoding="utf-8", errors="replace").strip().lower()
                    if comm:
                        counts[comm] = counts.get(comm, 0) + 1
                except OSError:
                    continue
            return counts
        except OSError:
            pass
    try:
        res = subprocess.run(
            ["ps", "-eo", "comm="],
            capture_output=True,
            text=True,
            timeout=3,
            creationflags=CREATE_NO_WINDOW if sys.platform == "win32" else 0,
        )
        for line in (res.stdout or "").splitlines():
            stem = Path(line.strip()).name.lower()
            if stem:
                counts[stem] = counts.get(stem, 0) + 1
    except Exception:
        pass
    return counts


def _is_entry_reparse_or_cloud(st: os.stat_result) -> tuple[bool, bool]:
    """检测单个 lstat 结果是否为重解析点/符号链接或云盘离线占位符。"""
    is_link = stat.S_ISLNK(st.st_mode)
    attrs = getattr(st, "st_file_attributes", 0)
    is_reparse = bool(is_link or (attrs & FILE_ATTRIBUTE_REPARSE_POINT))
    is_cloud = bool(attrs & CLOUD_PLACEHOLDER_MASK)
    return is_reparse, is_cloud


def _match_zone_processes(
    zdef: ZoneDefinition, proc_counts: dict[str, int]
) -> tuple[bool, int, list[str]]:
    matched_names: list[str] = []
    total_cnt = 0
    for pname in zdef.process_names:
        key = pname.strip().lower()
        if key.endswith(".exe"):
            key = key[:-4]
        cnt = int(proc_counts.get(key) or 0)
        if cnt > 0:
            total_cnt += cnt
            matched_names.append(pname)
    return total_cnt > 0, total_cnt, matched_names


def _is_zone_detected(zdef: ZoneDefinition, roots: ResolvedCleanerRoots) -> bool:
    u = roots.user_home
    r = roots.roaming
    la = roots.local_app
    slug = zdef.slug
    if slug == "antigravity":
        return bool(
            (u / ".gemini" / "antigravity").is_dir()
            or (r / "Antigravity").is_dir()
            or (la / "antigravity-updater").is_dir()
            or (roots.stayy_inbox_dir is not None and roots.stayy_inbox_dir.is_dir())
        )
    if slug == "gpt-codex":
        return bool(
            (u / ".codex").is_dir()
            or (roots.custom_codex_cache_root is not None and roots.custom_codex_cache_root.is_dir())
            or any(p.is_dir() for p in roots.extra_workspace_roots)
            or (la / "CodexCleaner").is_dir()
        )
    if slug == "deepseek-harness":
        return bool((u / ".dsh").is_dir() or (r / "@deepseek-ai" / "dsh-desktop").is_dir())
    if slug == "claude-code":
        return bool((u / ".claude").is_dir() or (u / ".claude.json").is_file() or (r / "Claude").is_dir())
    if slug == "ai-toolchains":
        cands = (
            la / "uv" / "cache",
            la / "pip" / "Cache",
            la / "npm-cache",
            r / "npm-cache",
            la / "NuGet" / "v3-cache",
            la / "NuGet" / "Cache",
            la / "go-build",
            la / "pnpm" / "store",
            u / ".bun" / "install" / "cache",
            la / "ms-playwright",
            u / ".cache" / "huggingface",
            u / ".cache" / "torch",
            u / ".cargo" / "registry",
            u / ".gradle" / "caches",
            u / ".nuget" / "packages",
            u / ".ollama",
            u / ".cache" / "lm-studio",
        )
        return any(p.is_dir() for p in cands)
    if slug == "ai-ides":
        return any((r / name).is_dir() for name in ("Cursor", "Windsurf", "Trae"))
    if slug == "local-ai-ecosystem":
        cands = (
            u / ".continue",
            la / "Docker" / "wsl",
            la / "wsl",
            u / "ComfyUI",
            r / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev",
            r / "Code" / "User" / "globalStorage" / "rooveterinaryinc.roo-cline",
        )
        return any(p.is_dir() for p in cands)
    if slug == "system-drives":
        return True
    return False


def _query_recycle_bin_stats() -> dict[str, Any]:
    """查询 Windows 系统回收站占用统计；非 Windows 返回温和占位对象。"""
    if sys.platform != "win32":
        return {"available": False, "bytes": 0, "items": 0, "formatted": "0 B"}
    try:
        info = _SCAN_SHQUERYRBINFO()
        info.cbSize = ctypes.sizeof(_SCAN_SHQUERYRBINFO)
        hr = _scan_shell32.SHQueryRecycleBinW(None, ctypes.byref(info))
        if hr == 0:
            sz = max(0, int(info.i64Size))
            cnt = max(0, int(info.i64NumItems))
            return {
                "available": True,
                "bytes": sz,
                "items": cnt,
                "formatted": format_bytes_compact(sz),
            }
    except Exception:
        pass
    return {"available": False, "bytes": 0, "items": 0, "formatted": "0 B"}


def _probe_root_file_size(path: Path) -> tuple[str, int]:
    """O(1) 探测系统核心单文件（如 hiberfil.sys / pagefile.sys），不打开句柄。"""
    if sys.platform == "win32":
        try:
            fd = _SCAN_WIN32_FIND_DATAW()
            INVALID_HANDLE = ctypes.c_void_p(-1).value
            h = _scan_k32.FindFirstFileW(str(path), ctypes.byref(fd))
            if h and h != INVALID_HANDLE:
                try:
                    size = (int(fd.nFileSizeHigh) << 32) | int(fd.nFileSizeLow)
                    return "ok", max(0, size)
                finally:
                    _scan_k32.FindClose(h)
            err = int(ctypes.get_last_error())
            if err in {5, 32}:  # ERROR_ACCESS_DENIED / ERROR_SHARING_VIOLATION
                return "access_denied", 0
            return "missing", 0
        except Exception:
            return "missing", 0
    try:
        st = os.lstat(path)
        return "ok", max(0, int(st.st_size))
    except PermissionError:
        return "access_denied", 0
    except OSError:
        return "missing", 0


def _list_fixed_drives() -> list[Path]:
    """列出主机所有固定本地盘符（Windows）或根分区（POSIX）。"""
    if sys.platform != "win32":
        return [Path("/")]
    drives: list[Path] = []
    try:
        mask = int(_scan_k32.GetLogicalDrives())
        for idx in range(26):
            if mask & (1 << idx):
                root = f"{chr(65 + idx)}:\\"
                if int(_scan_k32.GetDriveTypeW(root)) == 3:  # DRIVE_FIXED
                    drives.append(Path(root))
    except Exception:
        pass
    return drives or [Path("C:\\")]


class NativeCleanerScanner:
    """100% 纯 Python 原生 8 大 AI 专区扫描器，零外部进程依赖。"""

    def __init__(
        self,
        roots: ResolvedCleanerRoots,
        *,
        protected_paths_fn: Callable[[], set[Path]] | None = None,
    ) -> None:
        self.roots = roots
        self._protected_paths_fn = protected_paths_fn
        self._hard_protected = build_hard_protected_roots(roots)

    def _get_process_counts(self) -> dict[str, int]:
        if self.roots.running_processes_fn is not None:
            raw = self.roots.running_processes_fn()
            return {k.strip().lower().removesuffix(".exe"): int(v) for k, v in raw.items()}
        return snapshot_running_processes_counts()

    def _active_protected_norm(self) -> frozenset[str]:
        if self._protected_paths_fn is None:
            return frozenset()
        try:
            items = self._protected_paths_fn() or set()
            return frozenset(normalize_path_key(p) for p in items if str(p or "").strip())
        except Exception:
            return frozenset()

    def _is_simulated_denied(self, path: Path | str) -> bool:
        if not self.roots.simulate_access_denied_norm:
            return False
        sim_norm = frozenset(normalize_path_key(p) for p in self.roots.simulate_access_denied_norm if p)
        return is_norm_path_under(normalize_path_key(path), sim_norm)

    @staticmethod
    def _record_measure_errors(counters: dict[str, int], ms: MeasureStats) -> None:
        counters["access_denied"] += ms.access_denied_count
        counters["io_errors"] += ms.io_error_count

    def _check_cancel(self, cancel_event: threading.Event | None) -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelledError("cancelled")

    def list_zones(self) -> dict[str, Any]:
        """极速列出 8 大专区安装检测与运行中进程状态。"""
        proc_counts = self._get_process_counts()
        zones: list[dict[str, Any]] = []
        for zdef in ZONE_DEFINITIONS:
            running, cnt, procs = _match_zone_processes(zdef, proc_counts)
            zones.append(
                {
                    "slug": zdef.slug,
                    "id": zdef.id,
                    "displayName": zdef.display_name,
                    "isReadOnlyZone": zdef.is_read_only_zone,
                    "detected": _is_zone_detected(zdef, self.roots),
                    "running": running,
                    "runningProcessCount": cnt,
                    "runningProcesses": procs,
                }
            )
        return {
            "schemaVersion": "1.0",
            "appVersion": "3.0.0-native",
            "generatedAt": datetime.now(timezone.utc).isoformat(),
            "zones": zones,
        }

    def measure_sweep_dir(
        self,
        root_dir: Path,
        *,
        min_age_days: int,
        cancel_event: threading.Event | None = None,
        extra_protected_norm: frozenset[str] = frozenset(),
        include_dirs_only: bool = False,
        max_depth: int = 32,
    ) -> MeasureStats:
        """栈式 os.scandir 测量可安全清理的过期普通文件（严格防重解析点/硬链接/语义资产）。"""
        st_out = MeasureStats()
        self._check_cancel(cancel_event)
        if self._is_simulated_denied(root_dir):
            st_out.access_denied_count += 1
            return st_out
        if not root_dir.exists():
            return st_out
        if not is_path_safe_no_reparse(root_dir):
            st_out.junction_count += 1
            st_out.add_skip("SkippedReparsePoint")
            return st_out

        cutoff_ts = time.time() - max(0, int(min_age_days)) * 86400.0
        all_protected = self._hard_protected | frozenset(
            normalize_path_key(p) for p in extra_protected_norm if p
        )
        sim_norm = frozenset(normalize_path_key(p) for p in self.roots.simulate_access_denied_norm if p)
        stack: list[tuple[Path, int]] = [(root_dir, 0)]
        step_counter = 0

        while stack:
            cur_dir, depth = stack.pop()
            self._check_cancel(cancel_event)
            cur_norm = normalize_path_key(cur_dir)
            if sim_norm and is_norm_path_under(cur_norm, sim_norm):
                st_out.access_denied_count += 1
                continue
            if is_norm_path_under(cur_norm, all_protected):
                st_out.add_skip("SkippedProtected")
                continue
            check_prot = _dir_may_intersect_roots(cur_norm, all_protected)
            check_sim = _dir_may_intersect_roots(cur_norm, sim_norm)
            try:
                it = os.scandir(cur_dir)
            except PermissionError:
                st_out.access_denied_count += 1
                continue
            except OSError:
                st_out.io_error_count += 1
                continue

            with it:
                for ent in it:
                    step_counter += 1
                    if (step_counter & 63) == 0:
                        self._check_cancel(cancel_event)
                    if check_sim and is_norm_path_under(normalize_path_key(ent.path), sim_norm):
                        st_out.access_denied_count += 1
                        continue
                    try:
                        lst = ent.stat(follow_symlinks=False)
                    except PermissionError:
                        st_out.access_denied_count += 1
                        continue
                    except OSError:
                        st_out.io_error_count += 1
                        continue

                    is_rep, is_cloud = _is_entry_reparse_or_cloud(lst)
                    if is_rep:
                        st_out.junction_count += 1
                        st_out.add_skip("SkippedReparsePoint")
                        continue
                    if is_cloud:
                        st_out.add_skip("SkippedCloudPlaceholder")
                        continue
                    if is_semantic_sensitive_name(ent.name):
                        st_out.add_skip("SkippedSemanticAsset")
                        continue

                    if stat.S_ISDIR(lst.st_mode):
                        if not include_dirs_only and depth < max_depth:
                            stack.append((Path(ent.path), depth + 1))
                        continue
                    if not stat.S_ISREG(lst.st_mode):
                        continue

                    st_out.total_files += 1
                    st_out.total_bytes += int(lst.st_size)
                    wt = float(lst.st_mtime)
                    if wt > st_out.newest_write_ts:
                        st_out.newest_write_ts = wt

                    if check_prot and is_norm_path_under(normalize_path_key(ent.path), all_protected):
                        st_out.add_skip("SkippedProtected")
                        continue
                    attrs = getattr(lst, "st_file_attributes", 0)
                    if attrs & FILE_ATTRIBUTE_READONLY:
                        st_out.add_skip("SkippedReadOnly")
                        continue
                    if int(getattr(lst, "st_nlink", 1) or 1) > 1:
                        st_out.add_skip("SkippedHardLink")
                        continue
                    if min_age_days > 0 and wt > cutoff_ts:
                        st_out.recent_skipped += 1
                        st_out.add_skip("SkippedRecent")
                        continue

                    # 优雅分批截断：单批最多冻结 MAX_PLAN_ENTRIES 项，保留已统计的可释放容量
                    if st_out.eligible_files >= MAX_PLAN_ENTRIES:
                        st_out.add_skip("DeferredNextBatch")
                        continue

                    st_out.eligible_files += 1
                    st_out.eligible_bytes += int(lst.st_size)

        return st_out

    def measure_dir_total(
        self,
        root_dir: Path,
        *,
        cancel_event: threading.Event | None = None,
        max_depth: int = 32,
    ) -> MeasureStats:
        """只读统计目录全量大小、文件数、联接数与最新修改时间（零跟随符号链接）。"""
        st_out = MeasureStats()
        self._check_cancel(cancel_event)
        if self._is_simulated_denied(root_dir):
            st_out.access_denied_count += 1
            return st_out
        if not root_dir.exists():
            return st_out
        try:
            top_st = os.lstat(root_dir)
            is_rep, _ = _is_entry_reparse_or_cloud(top_st)
            if is_rep:
                st_out.junction_count += 1
                return st_out
            if stat.S_ISREG(top_st.st_mode):
                st_out.total_files = 1
                st_out.total_bytes = int(top_st.st_size)
                st_out.newest_write_ts = float(top_st.st_mtime)
                return st_out
        except PermissionError:
            st_out.access_denied_count += 1
            return st_out
        except OSError:
            st_out.io_error_count += 1
            return st_out

        stack: list[tuple[Path, int]] = [(root_dir, 0)]
        step_counter = 0
        while stack:
            cur_dir, depth = stack.pop()
            self._check_cancel(cancel_event)
            if self._is_simulated_denied(cur_dir):
                st_out.access_denied_count += 1
                continue
            try:
                it = os.scandir(cur_dir)
            except PermissionError:
                st_out.access_denied_count += 1
                continue
            except OSError:
                st_out.io_error_count += 1
                continue
            with it:
                for ent in it:
                    step_counter += 1
                    if (step_counter & 63) == 0:
                        self._check_cancel(cancel_event)
                    ent_path = Path(ent.path)
                    try:
                        lst = ent.stat(follow_symlinks=False)
                    except PermissionError:
                        st_out.access_denied_count += 1
                        continue
                    except OSError:
                        st_out.io_error_count += 1
                        continue
                    if is_semantic_sensitive_name(ent.name):
                        st_out.has_semantic_asset = True
                    is_rep, _ = _is_entry_reparse_or_cloud(lst)
                    if is_rep:
                        st_out.junction_count += 1
                        continue
                    if stat.S_ISDIR(lst.st_mode):
                        if depth < max_depth:
                            stack.append((ent_path, depth + 1))
                    elif stat.S_ISREG(lst.st_mode):
                        st_out.total_files += 1
                        st_out.total_bytes += int(lst.st_size)
                        wt = float(lst.st_mtime)
                        if wt > st_out.newest_write_ts:
                            st_out.newest_write_ts = wt
        return st_out

    def _make_cand(
        self,
        *,
        zone_slug: str,
        title: str,
        category: str,
        path: Path,
        tier: str,
        action_type: str,
        size_bytes: int,
        file_count: int = 0,
        can_select: bool = False,
        is_recommended: bool = False,
        is_readonly_diag: bool = False,
        is_caution: bool = False,
        min_age_days: int = 0,
        prune_empty: bool = False,
        junction_count: int = 0,
        recent_skipped: int = 0,
        official_command: str = "",
        reason: str = "",
        size_override: str = "",
        skipped_reasons: dict[str, int] | None = None,
        extra_paths: list[str] | None = None,
        process_lock_names: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        # 逐文件扫描超出单批上限时已在 measure_sweep_dir 优雅截断，此处仅附加可读提示（绝不归零误杀目录回收）
        skips = dict(skipped_reasons or {})
        eff_tier = tier
        eff_action = action_type
        eff_can_select = bool(can_select)
        eff_rec = bool(is_recommended)
        eff_reason = reason
        deferred_cnt = int(skips.get("DeferredNextBatch") or 0)
        if deferred_cnt > 0 and eff_action in {"SweepExpiredFiles", "OfflineSweepFilesKeepSkeleton"}:
            eff_reason = f"{eff_reason}（单批安全冻结前 {MAX_PLAN_ENTRIES:,} 项，剩余 {deferred_cnt:,} 项可再次清理）"

        if eff_tier == "SafeOnline":
            badge = "绿 · 在线安全"
        elif eff_tier == "RecycleCandidate":
            badge = "黄 · 推荐回收" if eff_rec else "黄 · 移入回收站"
        elif eff_tier == "OfflineCache":
            badge = "蓝 · 离线可清" if eff_can_select else "灰 · 需先退出"
        elif is_caution:
            badge = "警戒 · 勿手删"
        elif is_readonly_diag:
            badge = "只读 · 诊断雷达"
        else:
            badge = "红 · 硬保护"

        cid = make_candidate_id(zone_slug, path, eff_action)
        return {
            "candidateId": cid,
            "zone": zone_slug,
            "title": title,
            "category": category,
            "path": str(path),
            "tier": eff_tier,
            "tierBadge": badge,
            "actionType": eff_action,
            "canSelect": eff_can_select,
            "isRecommended": eff_rec,
            "isReadOnlyDiagnostic": bool(is_readonly_diag),
            "isCautionAlert": bool(is_caution),
            "sizeBytes": max(0, int(size_bytes)),
            "sizeFormatted": size_override or format_bytes_compact(size_bytes),
            "fileCount": max(0, int(file_count)),
            "junctionCount": max(0, int(junction_count)),
            "recentSkippedCount": max(0, int(recent_skipped)),
            "officialCommand": official_command,
            "reason": eff_reason,
            "scanSkippedReasons": skips,
            # 内部执行元数据（仅内存保留，绝不直接透传给前端）
            "_minAgeDays": int(min_age_days),
            "_pruneEmpty": bool(prune_empty),
            "_extraPaths": list(extra_paths or []),
            "_processLockNames": list(process_lock_names),
        }

    def _add_online_sweep(
        self,
        cands: list[dict[str, Any]],
        counters: dict[str, int],
        *,
        zone_slug: str,
        title: str,
        category: str,
        target: Path,
        min_age_days: int,
        prune_empty: bool,
        reason: str,
        cancel_event: threading.Event | None,
        extra_protected_norm: frozenset[str] = frozenset(),
        min_bytes: int = 1,
        min_files: int = 1,
        reparse_as_radar: bool = False,
    ) -> None:
        if not target.exists():
            return
        if not is_path_safe_no_reparse(target):
            if reparse_as_radar:
                cands.append(
                    self._make_cand(
                        zone_slug=zone_slug,
                        title=title,
                        category="只读联接保护",
                        path=target,
                        tier="ProtectedSkipped",
                        action_type="None",
                        size_bytes=0,
                        is_readonly_diag=True,
                        junction_count=1,
                        reason="目录或祖先链含符号链接/目录联接，已自动降级只读保护跳过",
                    )
                )
            return
        st = self.measure_sweep_dir(
            target,
            min_age_days=min_age_days,
            cancel_event=cancel_event,
            extra_protected_norm=extra_protected_norm,
        )
        counters["access_denied"] += st.access_denied_count
        counters["io_errors"] += st.io_error_count
        if st.eligible_bytes < min_bytes and st.eligible_files < min_files:
            return
        if st.eligible_files <= 0:
            return
        extra_note = f"（自动保留近 {min_age_days} 天 {st.recent_skipped} 项）" if st.recent_skipped > 0 else ""
        cands.append(
            self._make_cand(
                zone_slug=zone_slug,
                title=title,
                category=category,
                path=target,
                tier="SafeOnline",
                action_type="SweepExpiredFiles",
                size_bytes=st.eligible_bytes,
                file_count=st.eligible_files,
                can_select=True,
                is_recommended=True,
                min_age_days=min_age_days,
                prune_empty=prune_empty,
                junction_count=st.junction_count,
                recent_skipped=st.recent_skipped,
                reason=f"{reason}{extra_note}",
                skipped_reasons=st.skipped_reasons,
            )
        )

    def _add_recycle_expired_children(
        self,
        cands: list[dict[str, Any]],
        counters: dict[str, int],
        *,
        zone_slug: str,
        title: str,
        category: str,
        target: Path,
        min_age_days: int,
        tier: str,
        reason: str,
        cancel_event: threading.Event | None,
    ) -> None:
        if not target.is_dir() or not is_path_safe_no_reparse(target):
            return
        cutoff_ts = time.time() - max(1, int(min_age_days)) * 86400.0
        total_b = 0
        total_f = 0
        junc_cnt = 0
        recent_cnt = 0
        try:
            it_rec = os.scandir(target)
        except PermissionError:
            counters["access_denied"] += 1
            return
        except OSError:
            counters["io_errors"] += 1
            return
        with it_rec:
            for ent in it_rec:
                self._check_cancel(cancel_event)
                ep = Path(ent.path)
                if is_semantic_sensitive_name(ent.name):
                    continue
                try:
                    lst = ent.stat(follow_symlinks=False)
                except OSError:
                    continue
                is_rep, is_cloud = _is_entry_reparse_or_cloud(lst)
                if is_rep or is_cloud:
                    junc_cnt += 1
                    continue
                if stat.S_ISDIR(lst.st_mode):
                    ms = self.measure_dir_total(ep, cancel_event=cancel_event)
                    self._record_measure_errors(counters, ms)
                    junc_cnt += ms.junction_count
                    if ms.junction_count > 0 or ms.access_denied_count > 0 or ms.io_error_count > 0 or ms.has_semantic_asset:
                        continue
                    if ms.newest_write_ts > cutoff_ts:
                        recent_cnt += 1
                        continue
                    total_b += ms.total_bytes
                    total_f += max(1, ms.total_files)
                elif stat.S_ISREG(lst.st_mode):
                    wt = float(lst.st_mtime)
                    if wt > cutoff_ts:
                        recent_cnt += 1
                        continue
                    total_b += int(lst.st_size)
                    total_f += 1
        if total_b <= 0 or total_f <= 0:
            return
        cands.append(
            self._make_cand(
                zone_slug=zone_slug,
                title=title,
                category=category,
                path=target,
                tier=tier,
                action_type="RecycleExpiredChildren",
                size_bytes=total_b,
                file_count=total_f,
                can_select=True,
                is_recommended=(tier == "SafeOnline"),
                min_age_days=min_age_days,
                junction_count=junc_cnt,
                recent_skipped=recent_cnt,
                reason=reason,
            )
        )

    def _add_offline_caches(
        self,
        cands: list[dict[str, Any]],
        counters: dict[str, int],
        *,
        zone_slug: str,
        app_running: bool,
        base_dir: Path,
        rel_subdirs: tuple[str, ...],
        label_prefix: str,
        cancel_event: threading.Event | None,
        process_lock_names: tuple[str, ...] = (),
        min_bytes: int = 1024 * 1024,
    ) -> None:
        if not base_dir.is_dir() or not is_path_safe_no_reparse(base_dir):
            return
        for rel in rel_subdirs:
            sub = base_dir / rel
            if not sub.is_dir() or not is_path_safe_no_reparse(sub):
                continue
            st = self.measure_sweep_dir(sub, min_age_days=0, cancel_event=cancel_event)
            counters["access_denied"] += st.access_denied_count
            counters["io_errors"] += st.io_error_count
            if st.eligible_bytes < min_bytes or st.eligible_files <= 0:
                continue
            cands.append(
                self._make_cand(
                    zone_slug=zone_slug,
                    title=f"{label_prefix} ({rel.replace(os.sep, '/')})",
                    category="离线缓存",
                    path=sub,
                    tier="OfflineCache",
                    action_type="OfflineSweepFilesKeepSkeleton",
                    size_bytes=st.eligible_bytes,
                    file_count=st.eligible_files,
                    can_select=not app_running,
                    is_recommended=False,
                    min_age_days=0,
                    prune_empty=False,
                    junction_count=st.junction_count,
                    reason=(
                        "应用正在运行，退出后即可在 Stayy 中安全清理（保留目录骨架与登录态）"
                        if app_running
                        else "仅清缓存文件并完整保留目录骨架，不影响账号登录与本地配置"
                    ),
                    skipped_reasons=st.skipped_reasons,
                    process_lock_names=process_lock_names,
                )
            )

    def _add_protected_info(
        self,
        cands: list[dict[str, Any]],
        *,
        zone_slug: str,
        title: str,
        path: Path,
        reason: str,
        size_bytes: int = 0,
        size_override: str = "硬保护",
        is_readonly_diag: bool = False,
        is_caution: bool = False,
        official_command: str = "",
        category: str = "红区保护",
    ) -> None:
        if not path.exists() and size_bytes <= 0 and not is_caution:
            return
        cands.append(
            self._make_cand(
                zone_slug=zone_slug,
                title=title,
                category=category,
                path=path,
                tier="ProtectedSkipped",
                action_type="None",
                size_bytes=size_bytes,
                can_select=False,
                is_readonly_diag=is_readonly_diag,
                is_caution=is_caution,
                official_command=official_command,
                reason=reason,
                size_override=size_override if size_bytes <= 0 else "",
            )
        )

    def _scan_antigravity(
        self,
        proc_running: bool,
        cancel_event: threading.Event | None,
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        cands: list[dict[str, Any]] = []
        counters = {"access_denied": 0, "io_errors": 0}
        u, r, la = self.roots.user_home, self.roots.roaming, self.roots.local_app
        td = self.roots.temp_min_age_days
        z = "antigravity"

        # 1. 更新器残留
        self._add_recycle_expired_children(
            cands,
            counters,
            zone_slug=z,
            title="旧版更新安装包残留 (antigravity-updater/pending)",
            category="更新器残留",
            target=la / "antigravity-updater" / "pending",
            min_age_days=1,
            tier="SafeOnline",
            reason="安装新版本后超 1 天残留的离线安装包，移入回收站可撤销",
            cancel_event=cancel_event,
        )

        # 2. 运行缓存与日志
        for title, cat, p in (
            ("Antigravity 内部缓存 (.gemini/antigravity/cache)", "运行缓存", u / ".gemini" / "antigravity" / "cache"),
            ("崩溃转储与日志 (.gemini/antigravity/crashes)", "崩溃日志", u / ".gemini" / "antigravity" / "crashes"),
            ("Gemini 日志 (.gemini/logs)", "运行日志", u / ".gemini" / "logs"),
            ("桌面客户端日志 (Roaming/Antigravity/logs)", "运行日志", r / "Antigravity" / "logs"),
        ):
            self._add_online_sweep(
                cands,
                counters,
                zone_slug=z,
                title=title,
                category=cat,
                target=p,
                min_age_days=td,
                prune_empty=True,
                reason=f"超 {td} 天未占用的临时缓存或日志，在线可安全清理",
                cancel_event=cancel_event,
            )

        # 3. Stayy 自身 inbox 临时缓存联动（严格豁免活跃媒体与在途上传）
        if self.roots.stayy_inbox_dir is not None and self.roots.stayy_inbox_dir.is_dir():
            active_prot = self._active_protected_norm()
            self._add_online_sweep(
                cands,
                counters,
                zone_slug=z,
                title="Stayy 临时媒体与预览缓存 (inbox)",
                category="Stayy 缓存",
                target=self.roots.stayy_inbox_dir,
                min_age_days=max(1, td),
                prune_empty=False,
                reason=f"超 {max(1, td)} 天的历史临时截图/附件缓存（自动跳过活跃会话媒体）",
                cancel_event=cancel_event,
                extra_protected_norm=active_prot,
            )

        # 4. 红区硬保护：.gemini/antigravity/scratch
        ag_scratch = u / ".gemini" / "antigravity" / "scratch"
        if ag_scratch.is_dir():
            self._add_protected_info(
                cands,
                zone_slug=z,
                title="Antigravity 默认项目源码工作区 (.gemini/antigravity/scratch)",
                path=ag_scratch,
                reason="红区硬保护：默认项目源码与 Git 仓库存放目录，严禁自动清理",
                size_override="源码保护",
                is_readonly_diag=True,
                category="红区源码保护",
            )

        # 5. 黄区：历史会话产物 brain/* (>10MB 且超宽限期)
        brain_dir = u / ".gemini" / "antigravity" / "brain"
        if brain_dir.is_dir() and is_path_safe_no_reparse(brain_dir):
            now_ts = time.time()
            try:
                with os.scandir(brain_dir) as it_brain:
                    for ent in it_brain:
                        self._check_cancel(cancel_event)
                        try:
                            blst = ent.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        is_rep, is_cloud = _is_entry_reparse_or_cloud(blst)
                        if is_rep or is_cloud or not stat.S_ISDIR(blst.st_mode):
                            continue
                        sub = Path(ent.path)
                        ms = self.measure_dir_total(sub, cancel_event=cancel_event)
                        self._record_measure_errors(counters, ms)
                        if ms.total_bytes < 10 * 1024 * 1024:
                            continue
                        age_hours = (now_ts - ms.newest_write_ts) / 3600.0
                        age_days = age_hours / 24.0
                        short_name = ent.name[:8]
                        if age_hours < HARD_ACTIVE_FLOOR_HOURS or age_days < self.roots.workspace_min_age_days:
                            cands.append(
                                self._make_cand(
                                    zone_slug=z,
                                    title=f"会话产物 brain/{short_name}...",
                                    category="会话产物",
                                    path=sub,
                                    tier="ProtectedSkipped",
                                    action_type="None",
                                    size_bytes=ms.total_bytes,
                                    file_count=ms.total_files,
                                    can_select=False,
                                    reason=(
                                        "72 小时内活跃会话，硬保护跳过"
                                        if age_hours < HARD_ACTIVE_FLOOR_HOURS
                                        else f"不足 {self.roots.workspace_min_age_days} 天宽限期，暂保护跳过"
                                    ),
                                )
                            )
                        else:
                            cands.append(
                                self._make_cand(
                                    zone_slug=z,
                                    title=f"历史会话产物 brain/{short_name}...",
                                    category="历史会话产物",
                                    path=sub,
                                    tier="RecycleCandidate",
                                    action_type="RecycleDirectoryOrFile",
                                    size_bytes=ms.total_bytes,
                                    file_count=ms.total_files,
                                    can_select=(
                                        ms.junction_count == 0
                                        and ms.access_denied_count == 0
                                        and ms.io_error_count == 0
                                        and not ms.has_semantic_asset
                                    ),
                                    min_age_days=self.roots.workspace_min_age_days,
                                    junction_count=ms.junction_count,
                                    reason=f"超 {self.roots.workspace_min_age_days} 天未活动的会话附件/产物，移入回收站可恢复",
                                )
                            )
            except PermissionError:
                counters["access_denied"] += 1
            except OSError:
                counters["io_errors"] += 1

        # 6. 离线 Electron 缓存
        ag_procs = ZONE_BY_SLUG[z].process_names
        ag_roaming = r / "Antigravity"
        self._add_offline_caches(
            cands,
            counters,
            zone_slug=z,
            app_running=proc_running,
            base_dir=ag_roaming,
            rel_subdirs=ELECTRON_CACHE_12,
            label_prefix="Antigravity 浏览器缓存",
            cancel_event=cancel_event,
            process_lock_names=ag_procs,
        )
        ag_parts = ag_roaming / "Partitions"
        if ag_parts.is_dir() and is_path_safe_no_reparse(ag_parts):
            try:
                for p_ent in os.scandir(ag_parts):
                    if p_ent.is_dir(follow_symlinks=False):
                        self._add_offline_caches(
                            cands,
                            counters,
                            zone_slug=z,
                            app_running=proc_running,
                            base_dir=Path(p_ent.path),
                            rel_subdirs=PARTITION_CACHE_6,
                            label_prefix=f"内置浏览器分区 ({p_ent.name})",
                            cancel_event=cancel_event,
                            process_lock_names=ag_procs,
                        )
            except OSError:
                pass
        self._add_offline_caches(
            cands,
            counters,
            zone_slug=z,
            app_running=proc_running,
            base_dir=r / "Antigravity IDE",
            rel_subdirs=ELECTRON_IDE_CACHE_8,
            label_prefix="Antigravity IDE 缓存",
            cancel_event=cancel_event,
            process_lock_names=ag_procs,
        )

        # 7. 红区透明展示
        self._add_protected_info(
            cands,
            zone_slug=z,
            title="核心对话记录 (.gemini/antigravity/conversations)",
            path=u / ".gemini" / "antigravity" / "conversations",
            reason="红区硬保护：包含全部历史对话，永不触碰",
        )
        self._add_protected_info(
            cands,
            zone_slug=z,
            title="账号与扩展配置 (.gemini/config)",
            path=u / ".gemini" / "config",
            reason="红区硬保护：包含配置与自定义技能",
        )
        return cands, counters

    def _scan_gpt_codex(
        self,
        proc_running: bool,
        cancel_event: threading.Event | None,
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        cands: list[dict[str, Any]] = []
        counters = {"access_denied": 0, "io_errors": 0}
        u, la = self.roots.user_home, self.roots.local_app
        td = self.roots.temp_min_age_days
        z = "gpt-codex"
        custom = self.roots.custom_codex_cache_root

        if custom is not None and custom.is_dir() and is_path_safe_no_reparse(custom):
            self._add_online_sweep(
                cands,
                counters,
                zone_slug=z,
                title="Codex 临时缓存 (temp)",
                category="运行临时文件",
                target=custom / "temp",
                min_age_days=td,
                prune_empty=True,
                reason=f"超 {td} 天且未被占用的临时文件，自动跳过联接",
                cancel_event=cancel_event,
            )
            for sub_name, label in (("pip", "Pip 下载缓存"), ("npm", "NPM 下载缓存"), ("uv", "UV 下载缓存")):
                self._add_online_sweep(
                    cands,
                    counters,
                    zone_slug=z,
                    title=f"{label} ({sub_name})",
                    category="包管理缓存",
                    target=custom / sub_name,
                    min_age_days=DEFAULT_PACKAGE_CACHE_MIN_AGE_DAYS,
                    prune_empty=True,
                    reason="超过 14 天的包管理下载缓存",
                    cancel_event=cancel_event,
                )
            self._add_offline_caches(
                cands,
                counters,
                zone_slug=z,
                app_running=proc_running,
                base_dir=custom,
                rel_subdirs=("browser-cache", "desktop-logs"),
                label_prefix="ChatGPT/Codex 离线缓存",
                cancel_event=cancel_event,
                process_lock_names=ZONE_BY_SLUG[z].process_names,
                min_bytes=1,
            )
        else:
            self._add_online_sweep(
                cands,
                counters,
                zone_slug=z,
                title="Codex 临时缓存 (CodexCleaner/temp)",
                category="运行临时文件",
                target=la / "CodexCleaner" / "temp",
                min_age_days=td,
                prune_empty=False,
                reason=f"超过 {td} 天的 CodexCleaner 临时文件",
                cancel_event=cancel_event,
            )

        # 融合扫描工作区：先评估一级子目录（严格豁免含 .git/语义敏感资产的源码仓库），非整目录回收子树内再搜集约定临时缓存，避免双重遍历与重复计费
        scratch_paths: list[str] = []
        scratch_bytes = 0
        scratch_files = 0
        now_ts = time.time()
        min_ws_bytes = self.roots.workspace_min_size_mb * 1024 * 1024
        for ws_root in self.roots.extra_workspace_roots:
            if not ws_root.is_dir() or not is_path_safe_no_reparse(ws_root):
                continue
            try:
                it_ws = os.scandir(ws_root)
            except PermissionError:
                counters["access_denied"] += 1
                continue
            except OSError:
                counters["io_errors"] += 1
                continue

            sub_roots_for_scratch: list[Path] = []
            with it_ws:
                for ent in it_ws:
                    self._check_cancel(cancel_event)
                    try:
                        elst = ent.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    is_rep, is_cloud = _is_entry_reparse_or_cloud(elst)
                    if is_rep or is_cloud or not stat.S_ISDIR(elst.st_mode):
                        continue
                    low = ent.name.lower()
                    if low in WORKSPACE_SKIP_WALK_DIRS:
                        continue
                    ep = Path(ent.path)
                    if low in WORKSPACE_SCRATCH_DIR_NAMES:
                        ms = self.measure_dir_total(ep, cancel_event=cancel_event)
                        self._record_measure_errors(counters, ms)
                        age_h = (now_ts - ms.newest_write_ts) / 3600.0 if ms.newest_write_ts > 0 else 999.0
                        if (
                            ms.total_bytes > 0
                            and ms.junction_count == 0
                            and ms.access_denied_count == 0
                            and ms.io_error_count == 0
                            and not ms.has_semantic_asset
                            and age_h >= HARD_ACTIVE_FLOOR_HOURS
                        ):
                            scratch_paths.append(str(ep))
                            scratch_bytes += ms.total_bytes
                            scratch_files += max(1, ms.total_files)
                        continue
                    if is_semantic_sensitive_name(ent.name):
                        continue
                    # 快速探针：如果顶层目录直接包含 .git，立即识别为源码仓库，绝不整目录推荐回收，仅在其内部收集安全临时缓存
                    if os.path.lexists(ep / ".git"):
                        sub_roots_for_scratch.append(ep)
                        continue
                    ms = self.measure_dir_total(ep, cancel_event=cancel_event)
                    self._record_measure_errors(counters, ms)
                    is_recyclable_archive = (
                        ms.total_bytes >= min_ws_bytes
                        and ms.junction_count == 0
                        and ms.access_denied_count == 0
                        and ms.io_error_count == 0
                        and not ms.has_semantic_asset
                    )
                    if is_recyclable_archive:
                        age_days = (now_ts - ms.newest_write_ts) / 86400.0 if ms.newest_write_ts > 0 else 999.0
                        if age_days >= self.roots.workspace_min_age_days and (age_days * 24.0) >= HARD_ACTIVE_FLOOR_HOURS:
                            cands.append(
                                self._make_cand(
                                    zone_slug=z,
                                    title=f"工作区过期大目录 ({ent.name})",
                                    category="工作区归档",
                                    path=ep,
                                    tier="RecycleCandidate",
                                    action_type="RecycleDirectoryOrFile",
                                    size_bytes=ms.total_bytes,
                                    file_count=ms.total_files,
                                    can_select=True,
                                    is_recommended=bool(HIGH_CONFIDENCE_DIR_RE.match(ent.name)),
                                    min_age_days=self.roots.workspace_min_age_days,
                                    reason=f"超过 {self.roots.workspace_min_age_days} 天未修改的超大非代码归档目录，移入回收站可撤销",
                                )
                            )
                            # 已纳入整目录回收的归档不再重复归集其内部 scratch 子目录
                            continue
                    sub_roots_for_scratch.append(ep)

            stack: list[tuple[Path, int]] = [(sr, 1) for sr in sub_roots_for_scratch]
            while stack:
                cur, depth = stack.pop()
                self._check_cancel(cancel_event)
                if depth > 5:
                    continue
                try:
                    it_sub = os.scandir(cur)
                except OSError:
                    continue
                with it_sub:
                    for ent in it_sub:
                        self._check_cancel(cancel_event)
                        try:
                            slst = ent.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        is_rep, is_cloud = _is_entry_reparse_or_cloud(slst)
                        if is_rep or is_cloud or not stat.S_ISDIR(slst.st_mode):
                            continue
                        low = ent.name.lower()
                        if low in WORKSPACE_SKIP_WALK_DIRS:
                            continue
                        ep = Path(ent.path)
                        if low in WORKSPACE_SCRATCH_DIR_NAMES:
                            ms = self.measure_dir_total(ep, cancel_event=cancel_event)
                            self._record_measure_errors(counters, ms)
                            age_h = (now_ts - ms.newest_write_ts) / 3600.0 if ms.newest_write_ts > 0 else 999.0
                            if (
                                ms.total_bytes > 0
                                and ms.junction_count == 0
                                and ms.access_denied_count == 0
                                and ms.io_error_count == 0
                                and not ms.has_semantic_asset
                                and age_h >= HARD_ACTIVE_FLOOR_HOURS
                            ):
                                scratch_paths.append(str(ep))
                                scratch_bytes += ms.total_bytes
                                scratch_files += max(1, ms.total_files)
                        else:
                            stack.append((ep, depth + 1))

        if scratch_paths and scratch_bytes > 0:
            cands.append(
                self._make_cand(
                    zone_slug=z,
                    title=f"工作区约定临时目录汇总 ({len(scratch_paths)} 处)",
                    category="临时缓存目录",
                    path=Path(scratch_paths[0]),
                    tier="SafeOnline",
                    action_type="RecycleBatchDirectories",
                    size_bytes=scratch_bytes,
                    file_count=scratch_files,
                    can_select=True,
                    is_recommended=True,
                    reason="72 小时以上未修改且 0 联接的 _tmp/__pycache__/pytest 等临时目录，移入回收站",
                    extra_paths=scratch_paths,
                )
            )

        # ~/.codex 核心 SQLite O(1) 红区保护
        codex_home = u / ".codex"
        if codex_home.is_dir():
            sql_total = 0
            for fn in (
                "thread_history_1.sqlite",
                "thread_history_1.sqlite-wal",
                "logs_2.sqlite",
                "logs_2.sqlite-wal",
                "state_5.sqlite",
                "state_5.sqlite-wal",
            ):
                fp = codex_home / fn
                if fp.is_file():
                    try:
                        sql_total += int(os.lstat(fp).st_size)
                    except OSError:
                        pass
            self._add_protected_info(
                cands,
                zone_slug=z,
                title="Codex 核心状态与对话数据库 (~/.codex)",
                path=codex_home,
                size_bytes=sql_total,
                reason="红区硬保护：包含 Codex 历史线程 SQLite 数据库与认证态，严禁删除",
            )
        return cands, counters

    def _scan_deepseek_harness(
        self,
        proc_running: bool,
        cancel_event: threading.Event | None,
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        cands: list[dict[str, Any]] = []
        counters = {"access_denied": 0, "io_errors": 0}
        u, r, la = self.roots.user_home, self.roots.roaming, self.roots.local_app
        td = self.roots.temp_min_age_days
        z = "deepseek-harness"

        self._add_recycle_expired_children(
            cands,
            counters,
            zone_slug=z,
            title="DSH 更新器残留 (@deepseek-aidsh-desktop-updater/pending)",
            category="更新器残留",
            target=la / "@deepseek-aidsh-desktop-updater" / "pending",
            min_age_days=1,
            tier="SafeOnline",
            reason="超 1 天残留安装包，移入回收站可撤销",
            cancel_event=cancel_event,
        )
        self._add_online_sweep(
            cands,
            counters,
            zone_slug=z,
            title="DeepSeek Harness 缓存 (.dsh/cache)",
            category="运行缓存",
            target=u / ".dsh" / "cache",
            min_age_days=max(td, 7),
            prune_empty=True,
            reason=f"超 {max(td, 7)} 天的 DSH 缓存文件",
            cancel_event=cancel_event,
        )
        self._add_online_sweep(
            cands,
            counters,
            zone_slug=z,
            title="DSH 桌面日志 (@deepseek-ai/dsh-desktop/logs)",
            category="运行日志",
            target=r / "@deepseek-ai" / "dsh-desktop" / "logs",
            min_age_days=td,
            prune_empty=True,
            reason=f"超 {td} 天的 DSH 桌面运行日志",
            cancel_event=cancel_event,
        )

        # ~/.dsh/profile-backups/*
        pb_dir = u / ".dsh" / "profile-backups"
        if pb_dir.is_dir() and is_path_safe_no_reparse(pb_dir):
            now_ts = time.time()
            try:
                for ent in os.scandir(pb_dir):
                    self._check_cancel(cancel_event)
                    ep = Path(ent.path)
                    ms = self.measure_dir_total(ep, cancel_event=cancel_event)
                    self._record_measure_errors(counters, ms)
                    if (
                        ms.total_bytes < 1024 * 1024
                        or ms.junction_count > 0
                        or ms.access_denied_count > 0
                        or ms.io_error_count > 0
                        or ms.has_semantic_asset
                    ):
                        continue
                    age_h = (now_ts - ms.newest_write_ts) / 3600.0 if ms.newest_write_ts > 0 else 999.0
                    if age_h >= HARD_ACTIVE_FLOOR_HOURS:
                        cands.append(
                            self._make_cand(
                                zone_slug=z,
                                title=f"历史配置备份 ({ent.name})",
                                category="历史备份",
                                path=ep,
                                tier="RecycleCandidate",
                                action_type="RecycleDirectoryOrFile",
                                size_bytes=ms.total_bytes,
                                file_count=ms.total_files,
                                can_select=True,
                                reason="超 72 小时历史配置备份，移入回收站可恢复",
                            )
                        )
            except OSError:
                pass

        self._add_recycle_expired_children(
            cands,
            counters,
            zone_slug=z,
            title="DSH 过期历史附件 (.dsh/attachments)",
            category="历史附件",
            target=u / ".dsh" / "attachments",
            min_age_days=14,
            tier="RecycleCandidate",
            reason="超 14 天旧附件，移入回收站可撤销",
            cancel_event=cancel_event,
        )

        dsh_roaming = r / "@deepseek-ai" / "dsh-desktop"
        dsh_procs = ZONE_BY_SLUG[z].process_names
        self._add_offline_caches(
            cands,
            counters,
            zone_slug=z,
            app_running=proc_running,
            base_dir=dsh_roaming,
            rel_subdirs=ELECTRON_CACHE_12,
            label_prefix="DSH 桌面缓存",
            cancel_event=cancel_event,
            process_lock_names=dsh_procs,
        )
        self._add_protected_info(
            cands,
            zone_slug=z,
            title="DSH 配置档案与技能 (.dsh/profiles)",
            path=u / ".dsh" / "profiles",
            reason="红区硬保护：含 profiles、skills 联接与凭据",
        )
        self._add_protected_info(
            cands,
            zone_slug=z,
            title="DSH 运行时环境 (.dsh/dsh-runtimes)",
            path=u / ".dsh" / "dsh-runtimes",
            reason="红区硬保护：DSH 内置运行时环境",
        )
        return cands, counters

    def _scan_claude_code(
        self,
        cancel_event: threading.Event | None,
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        """严格只读诊断区（0 可删候选）。"""
        cands: list[dict[str, Any]] = []
        counters = {"access_denied": 0, "io_errors": 0}
        u, r = self.roots.user_home, self.roots.roaming
        z = "claude-code"

        claude_home = u / ".claude"
        known_labels = {
            "debug": "Claude 调试日志 (.claude/debug)",
            "file-history": "文件编辑历史 (.claude/file-history)",
            "shell-snapshots": "Shell 快照 (.claude/shell-snapshots)",
            "projects": "项目会话索引 (.claude/projects)",
            "todos": "任务缓存 (.claude/todos)",
            "plans": "规划记录 (.claude/plans)",
            "cache": "Claude 缓存 (.claude/cache)",
        }
        if claude_home.is_dir():
            try:
                for ent in os.scandir(claude_home):
                    self._check_cancel(cancel_event)
                    ep = Path(ent.path)
                    try:
                        lst = ent.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    is_rep, _ = _is_entry_reparse_or_cloud(lst)
                    if is_rep:
                        cands.append(
                            self._make_cand(
                                zone_slug=z,
                                title=f"联接目录 (.claude/{ent.name})",
                                category="只读雷达",
                                path=ep,
                                tier="ProtectedSkipped",
                                action_type="None",
                                size_bytes=0,
                                is_readonly_diag=True,
                                junction_count=1,
                                reason="只读诊断：检测到目录联接/符号链接，不穿越不删除",
                            )
                        )
                        continue
                    if stat.S_ISDIR(lst.st_mode):
                        ms = self.measure_dir_total(ep, cancel_event=cancel_event)
                        self._record_measure_errors(counters, ms)
                        if ms.total_bytes > 0:
                            cands.append(
                                self._make_cand(
                                    zone_slug=z,
                                    title=known_labels.get(ent.name, f"其他子目录 (.claude/{ent.name})"),
                                    category="只读诊断",
                                    path=ep,
                                    tier="ProtectedSkipped",
                                    action_type="None",
                                    size_bytes=ms.total_bytes,
                                    file_count=ms.total_files,
                                    is_readonly_diag=True,
                                    reason="Claude 专区保持严格只读空间雷达，绝不自动删除",
                                )
                            )
            except PermissionError:
                counters["access_denied"] += 1
            except OSError:
                pass
            if (claude_home / "settings.json").is_file():
                self._add_protected_info(
                    cands,
                    zone_slug=z,
                    title="Claude 配置文件 (.claude/settings.json)",
                    path=claude_home / "settings.json",
                    reason="红区硬保护：Claude 核心设置",
                )

        for rel, title, cmd in (
            (r / "Claude" / "vm_bundles", "Claude Desktop 沙盒虚机 (vm_bundles)", 'explorer "%APPDATA%\\Claude"'),
            (r / "Claude" / "Cache", "Claude Desktop 缓存 (Cache)", ""),
            (r / "Claude" / "Code Cache", "Claude Desktop 代码缓存 (Code Cache)", ""),
            (r / "Claude" / "GPUCache", "Claude Desktop GPU 缓存 (GPUCache)", ""),
            (u / ".local" / "share" / "claude" / "versions", "Claude 历史版本 (.local/share/claude/versions)", ""),
        ):
            if rel.is_dir():
                ms = self.measure_dir_total(rel, cancel_event=cancel_event)
                self._record_measure_errors(counters, ms)
                if ms.total_bytes > 0:
                    cands.append(
                        self._make_cand(
                            zone_slug=z,
                            title=title,
                            category="只读诊断",
                            path=rel,
                            tier="ProtectedSkipped",
                            action_type="None",
                            size_bytes=ms.total_bytes,
                            file_count=ms.total_files,
                            is_readonly_diag=True,
                            official_command=cmd,
                            reason="严格只读空间雷达盘点，不计入可释放总额",
                        )
                    )
        return cands, counters

    def _scan_ai_toolchains(
        self,
        cancel_event: threading.Event | None,
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        cands: list[dict[str, Any]] = []
        counters = {"access_denied": 0, "io_errors": 0}
        u, r, la = self.roots.user_home, self.roots.roaming, self.roots.local_app
        td = self.roots.temp_min_age_days
        pd = DEFAULT_PACKAGE_CACHE_MIN_AGE_DAYS
        z = "ai-toolchains"

        # 1. 绿区可清下载/编译缓存
        safe_caches = (
            ("uv Python 包缓存 (Local/uv/cache)", la / "uv" / "cache", max(td, 7)),
            ("pip 下载缓存 (Local/pip/Cache)", la / "pip" / "Cache", pd),
            ("npm 缓存 (Local/npm-cache)", la / "npm-cache", pd),
            ("npm 缓存 (Roaming/npm-cache)", r / "npm-cache", pd),
            ("NuGet HTTP 缓存 (NuGet/v3-cache)", la / "NuGet" / "v3-cache", pd),
            ("NuGet 旧缓存 (NuGet/Cache)", la / "NuGet" / "Cache", pd),
            ("Go 编译构建缓存 (Local/go-build)", la / "go-build", pd),
        )
        for title, path, min_d in safe_caches:
            self._add_online_sweep(
                cands,
                counters,
                zone_slug=z,
                title=title,
                category="工具链缓存",
                target=path,
                min_age_days=min_d,
                prune_empty=True,
                reason=f"超 {min_d} 天的公共包下载或编译缓存，在线可安全清理",
                cancel_event=cancel_event,
                reparse_as_radar=True,
            )

        # 2. 只读空间雷达（附官方命令，绝不自动删）
        radar_targets = (
            ("pnpm 硬链接包库 (Local/pnpm/store)", la / "pnpm" / "store", "pnpm store prune"),
            ("Bun 依赖缓存 (.bun/install/cache)", u / ".bun" / "install" / "cache", "bun pm cache rm"),
            ("NuGet 全局包库 (.nuget/packages)", u / ".nuget" / "packages", "dotnet nuget locals all --clear"),
            ("Cargo 注册表缓存 (.cargo/registry)", u / ".cargo" / "registry", "cargo clean"),
            ("Gradle 缓存 (.gradle/caches)", u / ".gradle" / "caches", "gradle --stop"),
            ("Go 模块缓存 (go/pkg/mod)", u / "go" / "pkg" / "mod", "go clean -modcache"),
            ("Playwright 浏览器内核 (ms-playwright)", la / "ms-playwright", ""),
            ("Puppeteer 浏览器缓存 (.cache/puppeteer)", u / ".cache" / "puppeteer", ""),
            ("Hugging Face 本地模型缓存 (.cache/huggingface)", u / ".cache" / "huggingface", "hf cache delete"),
            ("PyTorch 模型权重 (.cache/torch)", u / ".cache" / "torch", ""),
            ("ModelScope 模型缓存 (.cache/modelscope)", u / ".cache" / "modelscope", ""),
            ("Ollama 本地大模型 (.ollama/models)", u / ".ollama" / "models", "ollama list"),
            ("LM Studio 本地模型 (.cache/lm-studio)", u / ".cache" / "lm-studio", ""),
        )
        for title, path, cmd in radar_targets:
            self._check_cancel(cancel_event)
            if not path.is_dir():
                continue
            ms = self.measure_dir_total(path, cancel_event=cancel_event)
            self._record_measure_errors(counters, ms)
            if ms.total_bytes <= 0:
                continue
            disp_title = title
            if path.name == "ms-playwright":
                try:
                    vers = sorted(e.name for e in os.scandir(path) if e.is_dir(follow_symlinks=False))[:6]
                    if vers:
                        disp_title = f"{title} [{', '.join(vers)}]"
                except OSError:
                    pass
            cands.append(
                self._make_cand(
                    zone_slug=z,
                    title=disp_title,
                    category="只读模型/包雷达",
                    path=path,
                    tier="ProtectedSkipped",
                    action_type="None",
                    size_bytes=ms.total_bytes,
                    file_count=ms.total_files,
                    is_readonly_diag=True,
                    official_command=cmd,
                    reason="硬链接库或模型权重属于高价值资产，仅做只读空间雷达统计",
                )
            )
        return cands, counters

    def _scan_ai_ides(
        self,
        proc_counts: dict[str, int],
        cancel_event: threading.Event | None,
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        """Cursor / Windsurf / Trae 按对应 IDE 进程独立加锁。"""
        cands: list[dict[str, Any]] = []
        counters = {"access_denied": 0, "io_errors": 0}
        r = self.roots.roaming
        z = "ai-ides"

        for ide_name in ("Cursor", "Windsurf", "Trae"):
            ide_dir = r / ide_name
            if not ide_dir.is_dir():
                continue
            ide_running = int(proc_counts.get(ide_name.lower()) or 0) > 0
            self._add_offline_caches(
                cands,
                counters,
                zone_slug=z,
                app_running=ide_running,
                base_dir=ide_dir,
                rel_subdirs=ELECTRON_CACHE_12,
                label_prefix=f"{ide_name} 离线缓存",
                cancel_event=cancel_event,
                process_lock_names=(ide_name,),
            )
            # state.vscdb O(1) 只读统计
            gs_dir = ide_dir / "User" / "globalStorage"
            db_bytes = 0
            for suffix in ("state.vscdb", "state.vscdb-wal", "state.vscdb-shm", "state.vscdb.backup"):
                fp = gs_dir / suffix
                if fp.is_file():
                    try:
                        db_bytes += int(os.lstat(fp).st_size)
                    except OSError:
                        pass
            if db_bytes > 0:
                cands.append(
                    self._make_cand(
                        zone_slug=z,
                        title=f"{ide_name} 状态数据库 (state.vscdb)",
                        category="只读诊断",
                        path=gs_dir / "state.vscdb",
                        tier="ProtectedSkipped",
                        action_type="None",
                        size_bytes=db_bytes,
                        file_count=1,
                        is_readonly_diag=True,
                        reason="只读诊断：存储 IDE 历史会话与扩展状态，严禁自动删除",
                    )
                )
            ws_store = ide_dir / "User" / "workspaceStorage"
            if ws_store.is_dir():
                ms = self.measure_dir_total(ws_store, cancel_event=cancel_event)
                self._record_measure_errors(counters, ms)
                if ms.total_bytes > 0:
                    cands.append(
                        self._make_cand(
                            zone_slug=z,
                            title=f"{ide_name} 工作区索引 (workspaceStorage)",
                            category="只读诊断",
                            path=ws_store,
                            tier="ProtectedSkipped",
                            action_type="None",
                            size_bytes=ms.total_bytes,
                            file_count=ms.total_files,
                            is_readonly_diag=True,
                            reason="只读诊断：工作区索引数据",
                        )
                    )
            self._add_protected_info(
                cands,
                zone_slug=z,
                title=f"{ide_name} 用户设置与扩展 ({ide_name}/User)",
                path=ide_dir / "User",
                reason="红区硬保护：保护 User 设置、登录态、扩展与 CachedExtensionVSIXs",
            )
        return cands, counters

    def _scan_local_ai_ecosystem(
        self,
        cancel_event: threading.Event | None,
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        """严格只读生态与 VHDX 虚拟盘雷达（0 可删候选）。"""
        cands: list[dict[str, Any]] = []
        counters = {"access_denied": 0, "io_errors": 0}
        u, r, la = self.roots.user_home, self.roots.roaming, self.roots.local_app
        z = "local-ai-ecosystem"

        # 1. Cline / Roo Code / Continue
        plugin_dirs: list[tuple[str, Path]] = [("Continue 插件数据 (~/.continue)", u / ".continue")]
        for ide in ("Code", "Cursor", "Windsurf", "Trae"):
            plugin_dirs.append(
                (f"Cline 插件数据 ({ide})", r / ide / "User" / "globalStorage" / "saoudrizwan.claude-dev")
            )
            plugin_dirs.append(
                (f"Roo Code 插件数据 ({ide})", r / ide / "User" / "globalStorage" / "rooveterinaryinc.roo-cline")
            )
        for title, p in plugin_dirs:
            self._check_cancel(cancel_event)
            if p.is_dir():
                ms = self.measure_dir_total(p, cancel_event=cancel_event)
                self._record_measure_errors(counters, ms)
                if ms.total_bytes > 0:
                    cands.append(
                        self._make_cand(
                            zone_slug=z,
                            title=title,
                            category="AI 插件雷达",
                            path=p,
                            tier="ProtectedSkipped",
                            action_type="None",
                            size_bytes=ms.total_bytes,
                            file_count=ms.total_files,
                            is_readonly_diag=True,
                            reason="只读诊断：本地 AI 插件对话与配置数据",
                        )
                    )

        # 2. WSL2 / Docker *.vhdx 浅层扫描 (depth <= 3)
        vhdx_roots = (
            (la / "Docker" / "wsl", "Docker WSL2 虚拟盘", "docker system prune && wsl --shutdown"),
            (la / "wsl", "WSL2 虚拟盘", "wsl --shutdown"),
        )
        for vroot, label, cmd in vhdx_roots:
            if not vroot.is_dir():
                continue
            stack: list[tuple[Path, int]] = [(vroot, 0)]
            while stack:
                cur, depth = stack.pop()
                self._check_cancel(cancel_event)
                if depth > 3:
                    continue
                try:
                    with os.scandir(cur) as it_v:
                        for ent in it_v:
                            self._check_cancel(cancel_event)
                            try:
                                vlst = ent.stat(follow_symlinks=False)
                            except OSError:
                                continue
                            is_rep, _ = _is_entry_reparse_or_cloud(vlst)
                            if is_rep:
                                continue
                            ep = Path(ent.path)
                            if stat.S_ISDIR(vlst.st_mode):
                                stack.append((ep, depth + 1))
                            elif stat.S_ISREG(vlst.st_mode) and ent.name.lower().endswith(".vhdx"):
                                sz = int(vlst.st_size)
                                if sz > 0:
                                    cands.append(
                                        self._make_cand(
                                            zone_slug=z,
                                            title=f"{label} ({ent.name})",
                                            category="VHDX 虚拟盘",
                                            path=ep,
                                            tier="ProtectedSkipped",
                                            action_type="None",
                                            size_bytes=sz,
                                            file_count=1,
                                            is_readonly_diag=True,
                                            official_command=cmd,
                                            reason="虚拟盘文件严禁直接删除，请按官方命令停机压缩瘦身",
                                        )
                                    )
                except OSError:
                    continue

        # 3. ComfyUI models / output
        comfy_roots = [
            u / "ComfyUI",
            la / "Programs" / "@comfyorgcomfyui-electron",
            *(ws / "ComfyUI" for ws in self.roots.extra_workspace_roots),
        ]
        seen_comfy: set[str] = set()
        for cr in comfy_roots:
            if not cr.is_dir():
                continue
            norm = os.path.normcase(os.path.abspath(str(cr)))
            if norm in seen_comfy:
                continue
            seen_comfy.add(norm)
            for sub_name in ("models", "output"):
                sp = cr / sub_name
                if sp.is_dir():
                    ms = self.measure_dir_total(sp, cancel_event=cancel_event)
                    self._record_measure_errors(counters, ms)
                    if ms.total_bytes > 0:
                        cands.append(
                            self._make_cand(
                                zone_slug=z,
                                title=f"ComfyUI 本地资产 ({sub_name})",
                                category="ComfyUI 资产",
                                path=sp,
                                tier="ProtectedSkipped",
                                action_type="None",
                                size_bytes=ms.total_bytes,
                                file_count=ms.total_files,
                                is_readonly_diag=True,
                                reason="只读诊断：ComfyUI 模型或生成产物",
                            )
                        )
        return cands, counters

    def _scan_system_drives(
        self,
        cancel_event: threading.Event | None,
    ) -> tuple[list[dict[str, Any]], dict[str, int]]:
        cands: list[dict[str, Any]] = []
        counters = {"access_denied": 0, "io_errors": 0}
        la = self.roots.local_app
        td = max(self.roots.temp_min_age_days, 3)
        z = "system-drives"

        # 1. 绿区用户态 Temp / CrashDumps / WER / GPU 着色器缓存
        sys_safe = (
            ("用户临时目录 (Local/Temp)", "系统临时文件", la / "Temp", td, True),
            ("程序崩溃转储 (Local/CrashDumps)", "崩溃转储", la / "CrashDumps", td, True),
            ("Windows 错误报告归档 (WER/ReportArchive)", "错误报告", la / "Microsoft" / "Windows" / "WER" / "ReportArchive", 7, True),
            ("Windows 错误报告队列 (WER/ReportQueue)", "错误报告", la / "Microsoft" / "Windows" / "WER" / "ReportQueue", 7, True),
            ("DirectX 着色器缓存 (D3DSCache)", "着色器缓存", la / "D3DSCache", 7, False),
            ("NVIDIA DXCache 着色器缓存", "着色器缓存", la / "NVIDIA" / "DXCache", 7, False),
            ("NVIDIA GLCache 着色器缓存", "着色器缓存", la / "NVIDIA" / "GLCache", 7, False),
            ("NVIDIA NV_Cache 着色器缓存", "着色器缓存", la / "NVIDIA Corporation" / "NV_Cache", 7, False),
            ("AMD DxCache 着色器缓存", "着色器缓存", la / "AMD" / "DxCache", 7, False),
            ("AMD GLCache 着色器缓存", "着色器缓存", la / "AMD" / "GLCache", 7, False),
            ("Intel ShaderCache 着色器缓存", "着色器缓存", la / "Intel" / "ShaderCache", 7, False),
        )
        for title, cat, p, min_d, prune_e in sys_safe:
            self._add_online_sweep(
                cands,
                counters,
                zone_slug=z,
                title=title,
                category=cat,
                target=p,
                min_age_days=min_d,
                prune_empty=prune_e,
                reason=f"超 {min_d} 天的用户态安全缓存，在线可清理",
                cancel_event=cancel_event,
                min_bytes=1024 * 1024,
                min_files=10,
                reparse_as_radar=True,
            )

        # 2. 黄区：Downloads 根目录超 14 天大安装包
        dl_dir = self.roots.downloads
        if dl_dir.is_dir() and is_path_safe_no_reparse(dl_dir):
            now_ts = time.time()
            min_dl_days = max(self.roots.workspace_min_age_days, 14)
            try:
                for ent in os.scandir(dl_dir):
                    self._check_cancel(cancel_event)
                    if not ent.is_file(follow_symlinks=False):
                        continue
                    ext = Path(ent.name).suffix.lower()
                    if ext not in {".msi", ".msix", ".msixbundle", ".appx", ".exe", ".iso"}:
                        continue
                    try:
                        lst = ent.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    sz = int(lst.st_size)
                    min_sz = (50 if ext in {".msi", ".msix", ".msixbundle", ".appx"} else 100) * 1024 * 1024
                    age_days = (now_ts - float(lst.st_mtime)) / 86400.0
                    if sz >= min_sz and age_days >= min_dl_days:
                        cands.append(
                            self._make_cand(
                                zone_slug=z,
                                title=f"下载区旧安装包 ({ent.name})",
                                category="下载大安装包",
                                path=Path(ent.path),
                                tier="RecycleCandidate",
                                action_type="RecycleDirectoryOrFile",
                                size_bytes=sz,
                                file_count=1,
                                can_select=True,
                                is_recommended=False,
                                min_age_days=min_dl_days,
                                reason=f"下载目录存放超 {min_dl_days} 天的大体积安装包，移入回收站可撤销",
                            )
                        )
            except OSError:
                pass

        # 3. 橙红系统盘低空间与核心系统目录警戒（绝不递归 WinSxS）
        if self.roots.check_system_drives:
            for drv in _list_fixed_drives():
                try:
                    usage = shutil.disk_usage(drv)
                    free_gb = usage.free / (1024**3)
                    free_pct = (usage.free / usage.total * 100.0) if usage.total > 0 else 100.0
                    low_space = free_gb < 30.0 or free_pct < 15.0
                    cands.append(
                        self._make_cand(
                            zone_slug=z,
                            title=f"磁盘 {drv} 可用 {free_gb:.1f} GB ({free_pct:.0f}%)",
                            category="磁盘空间雷达",
                            path=drv,
                            tier="ProtectedSkipped",
                            action_type="None",
                            size_bytes=0,
                            is_readonly_diag=True,
                            is_caution=low_space,
                            size_override=f"余 {free_gb:.1f} GB",
                            reason=(
                                "磁盘可用空间低于安全警戒线（<30GB 或 <15%），建议清理缓存或迁移大文件"
                                if low_space
                                else "磁盘空间状态健康"
                            ),
                        )
                    )
                except OSError:
                    continue

            for fn, cmd in (
                ("hiberfil.sys", "powercfg /h /type reduced"),
                ("pagefile.sys", ""),
                ("swapfile.sys", ""),
            ):
                kp = self.roots.system_drive / fn
                status_k, sz_k = _probe_root_file_size(kp)
                if status_k == "missing":
                    continue
                cands.append(
                    self._make_cand(
                        zone_slug=z,
                        title=f"系统内核文件 ({fn})",
                        category="系统警戒",
                        path=kp,
                        tier="ProtectedSkipped",
                        action_type="None",
                        size_bytes=sz_k if status_k == "ok" else 0,
                        is_readonly_diag=True,
                        is_caution=True,
                        size_override="需管理员查看" if status_k == "access_denied" else "",
                        official_command=cmd,
                        reason="Windows 系统核心文件严禁手动删除，请使用系统命令调整",
                    )
                )

            sys_caution_dirs = (
                ("Windows.old 旧系统备份", self.roots.system_drive / "Windows.old", "cleanmgr"),
                ("WinSxS 组件存储", self.roots.windows_dir / "WinSxS", "Dism.exe /Online /Cleanup-Image /StartComponentCleanup"),
                ("Windows Installer 缓存", self.roots.windows_dir / "Installer", ""),
                ("ProgramData Package Cache", self.roots.program_data / "Package Cache", ""),
                ("Windows 更新下载缓存", self.roots.windows_dir / "SoftwareDistribution" / "Download", "cleanmgr"),
                (
                    "传递优化缓存 (DeliveryOptimization)",
                    self.roots.program_data / "Microsoft" / "Windows" / "DeliveryOptimization" / "Cache",
                    "Delete-DeliveryOptimizationCache -Force",
                ),
            )
            for title, p, cmd in sys_caution_dirs:
                if p.is_dir():
                    cands.append(
                        self._make_cand(
                            zone_slug=z,
                            title=title,
                            category="系统警戒",
                            path=p,
                            tier="ProtectedSkipped",
                            action_type="None",
                            size_bytes=0,
                            is_readonly_diag=True,
                            is_caution=True,
                            size_override="勿手删",
                            official_command=cmd,
                            reason="受 Windows 保护的系统目录，请通过官方命令维护，严禁直接删除",
                        )
                    )
        return cands, counters

    def scan_zone(
        self,
        zone_slug: str,
        *,
        proc_counts: dict[str, int] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """扫描单个专区并返回未脱敏原始报告（由门面层执行脱敏投影）。"""
        t0 = time.monotonic()
        zdef = ZONE_BY_SLUG[zone_slug]
        pc = proc_counts if proc_counts is not None else self._get_process_counts()
        running, proc_cnt, _ = _match_zone_processes(zdef, pc)

        try:
            self._check_cancel(cancel_event)
            if self.roots.scan_delay_sec > 0:
                deadline = time.monotonic() + self.roots.scan_delay_sec
                while time.monotonic() < deadline:
                    self._check_cancel(cancel_event)
                    time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))

            if zone_slug == "antigravity":
                cands, counters = self._scan_antigravity(running, cancel_event)
            elif zone_slug == "gpt-codex":
                cands, counters = self._scan_gpt_codex(running, cancel_event)
            elif zone_slug == "deepseek-harness":
                cands, counters = self._scan_deepseek_harness(running, cancel_event)
            elif zone_slug == "claude-code":
                cands, counters = self._scan_claude_code(cancel_event)
            elif zone_slug == "ai-toolchains":
                cands, counters = self._scan_ai_toolchains(cancel_event)
            elif zone_slug == "ai-ides":
                cands, counters = self._scan_ai_ides(pc, cancel_event)
            elif zone_slug == "local-ai-ecosystem":
                cands, counters = self._scan_local_ai_ecosystem(cancel_event)
            elif zone_slug == "system-drives":
                cands, counters = self._scan_system_drives(cancel_event)
            else:
                cands, counters = [], {"access_denied": 0, "io_errors": 0}

            # 按安全级别与容量排序
            tier_rank = {"SafeOnline": 0, "RecycleCandidate": 1, "OfflineCache": 2, "ProtectedSkipped": 3}
            cands.sort(key=lambda c: (tier_rank.get(c["tier"], 9), not c["isRecommended"], -int(c["sizeBytes"])))

            safe_b = sum(int(c["sizeBytes"]) for c in cands if c["tier"] == "SafeOnline")
            recycle_b = sum(int(c["sizeBytes"]) for c in cands if c["tier"] == "RecycleCandidate")
            offline_b = sum(int(c["sizeBytes"]) for c in cands if c["tier"] == "OfflineCache")
            # 严格排除 isCautionAlert，防止整盘占用污染 diagnosticBytes
            diag_b = sum(
                int(c["sizeBytes"])
                for c in cands
                if c["isReadOnlyDiagnostic"] and not c["isCautionAlert"]
            )
            acc_d = int(counters.get("access_denied") or 0)
            io_e = int(counters.get("io_errors") or 0)
            status = "partial" if (acc_d > 0 or io_e > 0) else "ok"
            return {
                "slug": zdef.slug,
                "id": zdef.id,
                "displayName": zdef.display_name,
                "isReadOnlyZone": zdef.is_read_only_zone,
                "detected": _is_zone_detected(zdef, self.roots) or len(cands) > 0,
                "status": status,
                "accessDeniedCount": acc_d,
                "ioErrorCount": io_e,
                "elapsedMs": int((time.monotonic() - t0) * 1000),
                "errorMessage": "",
                "running": running,
                "runningProcessCount": proc_cnt,
                "safeOnlineBytes": safe_b,
                "recycleCandidateBytes": recycle_b,
                "offlineCacheBytes": offline_b,
                "diagnosticBytes": diag_b,
                "candidates": cands,
            }
        except ScanCancelledError:
            raise
        except Exception as exc:
            return {
                "slug": zdef.slug,
                "id": zdef.id,
                "displayName": zdef.display_name,
                "isReadOnlyZone": zdef.is_read_only_zone,
                "detected": _is_zone_detected(zdef, self.roots),
                "status": "error",
                "accessDeniedCount": 0,
                "ioErrorCount": 1,
                "elapsedMs": int((time.monotonic() - t0) * 1000),
                "errorMessage": str(exc)[:200],
                "running": running,
                "runningProcessCount": proc_cnt,
                "safeOnlineBytes": 0,
                "recycleCandidateBytes": 0,
                "offlineCacheBytes": 0,
                "diagnosticBytes": 0,
                "candidates": [],
            }

    def run_scan(
        self,
        zone: str | None = None,
        *,
        cancel_event: threading.Event | None = None,
    ) -> tuple[dict[str, Any], int]:
        """执行全盘或单区只读扫描，返回 `(raw_report, exit_code)`。"""
        proc_counts = self._get_process_counts()
        slugs = [zone] if zone else [z.slug for z in ZONE_DEFINITIONS]
        reports: list[dict[str, Any]] = []
        for s in slugs:
            self._check_cancel(cancel_event)
            reports.append(self.scan_zone(s, proc_counts=proc_counts, cancel_event=cancel_event))

        safe_b = sum(int(r["safeOnlineBytes"]) for r in reports)
        recycle_b = sum(int(r["recycleCandidateBytes"]) for r in reports)
        offline_b = sum(int(r["offlineCacheBytes"]) for r in reports)
        diag_b = sum(int(r["diagnosticBytes"]) for r in reports)

        if any(r["status"] == "error" for r in reports):
            overall = "error"
            exit_code = 1
        elif any(r["status"] == "partial" for r in reports):
            overall = "partial"
            exit_code = 3
        else:
            overall = "ok"
            exit_code = 0

        self._check_cancel(cancel_event)
        raw = {
            "schemaVersion": "1.0",
            "appVersion": "3.0.0-native",
            "generatedAt": datetime.now(timezone.utc).isoformat(),
            "readOnly": True,
            "status": overall,
            "recycleBin": _query_recycle_bin_stats(),
            "summary": {
                "safeOnlineBytes": safe_b,
                "recycleCandidateBytes": recycle_b,
                "offlineCacheBytes": offline_b,
                "diagnosticBytes": diag_b,
            },
            "zones": reports,
        }
        return raw, exit_code
