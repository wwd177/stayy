"""Stayy 纯 Python 原生两阶段冻结计划、TOCTOU 校验、系统回收站移入与脱敏审计落盘。"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import datetime
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import threading
import time
from typing import Any, Callable
import uuid

from ..agents.base import is_path_safe_no_reparse
from ..auth import restrict_directory_to_current_user, restrict_file_to_current_user
from .cleaner_catalog import (
    CLOUD_PLACEHOLDER_MASK,
    DEFAULT_PACKAGE_CACHE_MIN_AGE_DAYS,
    FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_REPARSE_POINT,
    HARD_ACTIVE_FLOOR_HOURS,
    MAX_PLAN_ENTRIES,
    ResolvedCleanerRoots,
    build_hard_protected_roots,
    format_bytes_compact,
    is_norm_path_under,
    is_semantic_sensitive_name,
    is_semantic_sensitive_path,
    is_under_protected_roots,
    normalize_path_key,
)

MAX_AUDIT_FILE_BYTES = 1 * 1024 * 1024  # 1 MiB 轮转

if sys.platform == "win32":

    class _EXEC_SHFILEOPSTRUCTW(ctypes.Structure):
        if ctypes.sizeof(ctypes.c_void_p) == 4:
            _pack_ = 1
        _fields_ = [
            ("hwnd", wintypes.HWND),
            ("wFunc", wintypes.UINT),
            ("pFrom", wintypes.LPCWSTR),
            ("pTo", wintypes.LPCWSTR),
            ("fFlags", wintypes.WORD),
            ("fAnyOperationsAborted", wintypes.BOOL),
            ("hNameMappings", ctypes.c_void_p),
            ("lpszProgressTitle", wintypes.LPCWSTR),
        ]

    _exec_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _exec_shell32 = ctypes.WinDLL("shell32", use_last_error=True)

    _exec_k32.GetVolumePathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    _exec_k32.GetVolumePathNameW.restype = wintypes.BOOL
    _exec_k32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    _exec_k32.GetDriveTypeW.restype = wintypes.UINT
    _exec_k32.GetVolumeNameForVolumeMountPointW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    _exec_k32.GetVolumeNameForVolumeMountPointW.restype = wintypes.BOOL
    _exec_shell32.SHFileOperationW.argtypes = [ctypes.POINTER(_EXEC_SHFILEOPSTRUCTW)]
    _exec_shell32.SHFileOperationW.restype = ctypes.c_int


@dataclass(frozen=True)
class FrozenTarget:
    """单条不可变冻结目标指纹，提交前执行最后一刻 TOCTOU 核验。"""

    abs_path: str
    authorized_root: str
    st_dev: int
    st_ino: int
    size_bytes: int
    mtime_ns: int
    ctime_ns: int
    is_dir: bool = False
    recycle: bool = False


@dataclass
class FrozenPlanRow:
    """冻结清理计划中的单个可勾选行（对应前端 `rows` 中一项）。"""

    row_id: int
    title: str
    path: str
    action: str
    size_bytes: int
    file_count: int
    prune_empty: bool = False
    recycle_mode: bool = False
    process_lock_names: tuple[str, ...] = ()
    targets: list[FrozenTarget] = field(default_factory=list)


def _check_recycle_volume_policy_win32(
    abs_str: str,
    *,
    expected_bytes: int = 0,
    policy_cache: dict[str, tuple[bool, str, int]] | None = None,
) -> tuple[bool, str]:
    """正向解析路径真实挂载卷（支持 NTFS 目录挂载点），校验固定磁盘、组策略、NukeOnDelete 与 MaxCapacity。"""
    if sys.platform != "win32":
        return True, "ok"
    try:
        mount_buf = ctypes.create_unicode_buffer(1024)
        if not _exec_k32.GetVolumePathNameW(abs_str, mount_buf, 1024):
            return False, "无法解析目标所属卷挂载点，已安全阻止移入回收站"
        mount_point = mount_buf.value
        if not mount_point:
            return False, "目标卷挂载点为空，已安全阻止移入回收站"
        if not mount_point.endswith("\\"):
            mount_point += "\\"
        cache_key = os.path.normcase(mount_point)

        cached = policy_cache.get(cache_key) if policy_cache is not None else None
        if cached is None:
            if int(_exec_k32.GetDriveTypeW(mount_point)) != 3:  # DRIVE_FIXED
                cached = (False, "仅允许本地固定磁盘路径移入回收站（防可移动盘/网络盘永久删除）", 0)
            else:
                import winreg

                # 1. 检查系统/用户组策略是否全局禁用了回收站 (NoRecycleFiles=1)
                policy_blocked = False
                for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                    try:
                        with winreg.OpenKey(
                            hive,
                            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
                        ) as pk:
                            val, _ = winreg.QueryValueEx(pk, "NoRecycleFiles")
                            if int(val) == 1:
                                policy_blocked = True
                                break
                    except OSError:
                        continue
                if policy_blocked:
                    cached = (False, "系统组策略已禁用回收站（NoRecycleFiles=1），已安全中止", 0)
                else:
                    # 2. 正向查询该挂载卷的 Volume GUID（O(1) 耗时 ~1ms）
                    vol_buf = ctypes.create_unicode_buffer(128)
                    if not _exec_k32.GetVolumeNameForVolumeMountPointW(mount_point, vol_buf, 128):
                        cached = (False, "无法获取目标卷 GUID，已安全阻止移入回收站", 0)
                    else:
                        vol_raw = vol_buf.value.strip()
                        lbrace = vol_raw.find("{")
                        rbrace = vol_raw.find("}", lbrace + 1) if lbrace >= 0 else -1
                        guid_str = vol_raw[lbrace : rbrace + 1] if (lbrace >= 0 and rbrace > lbrace) else ""
                        if not guid_str:
                            cached = (False, "目标卷 GUID 格式无效，已安全阻止移入回收站", 0)
                        else:
                            nuke = False
                            max_cap_bytes = 0
                            # 检查 BitBucket 根键全局 NukeOnDelete
                            try:
                                with winreg.OpenKey(
                                    winreg.HKEY_CURRENT_USER,
                                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket",
                                ) as rk:
                                    v_root, _ = winreg.QueryValueEx(rk, "NukeOnDelete")
                                    if int(v_root) == 1:
                                        nuke = True
                            except OSError:
                                pass
                            # 检查该卷专属 NukeOnDelete 与 MaxCapacity (MiB)
                            if not nuke:
                                sub_paths = (
                                    rf"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\{guid_str}",
                                    rf"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\{guid_str.lower()}",
                                    rf"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\{guid_str.upper()}",
                                )
                                for sp in sub_paths:
                                    try:
                                        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sp) as vk:
                                            try:
                                                v_nuke, _ = winreg.QueryValueEx(vk, "NukeOnDelete")
                                                if int(v_nuke) == 1:
                                                    nuke = True
                                            except OSError:
                                                pass
                                            try:
                                                v_cap, _ = winreg.QueryValueEx(vk, "MaxCapacity")
                                                if int(v_cap) > 0:
                                                    max_cap_bytes = int(v_cap) * 1024 * 1024
                                            except OSError:
                                                pass
                                            break
                                    except OSError:
                                        continue
                            if nuke:
                                cached = (
                                    False,
                                    f"检测到目标卷 ({mount_point}) 回收站已设为直接永久删除，已安全中止",
                                    0,
                                )
                            else:
                                cached = (True, "ok", max_cap_bytes)
            if policy_cache is not None:
                policy_cache[cache_key] = cached

        allowed, reason, max_cap_bytes = cached
        if not allowed:
            return False, reason
        if expected_bytes > 0 and max_cap_bytes > 0 and expected_bytes > max_cap_bytes:
            return (
                False,
                f"待回收目标 ({format_bytes_compact(expected_bytes)}) 超出该卷回收站配额上限 ({format_bytes_compact(max_cap_bytes)})，为防静默永久销毁已安全中止",
            )
        return True, "ok"
    except Exception as exc:
        return False, f"校验回收站卷策略失败，已安全中止：{exc}"


def safe_move_to_recycle_bin(
    path: Path,
    *,
    expected_bytes: int = 0,
    recycle_override: Callable[[Path], tuple[bool, str]] | None = None,
    volume_policy_cache: dict[str, tuple[bool, str, int]] | None = None,
) -> tuple[bool, str]:
    """安全将文件或目录移入操作系统回收站；禁止退化为静默物理销毁。"""
    if recycle_override is not None:
        return recycle_override(path)

    abs_str = os.path.abspath(str(path))
    if not abs_str or abs_str.startswith("\\\\?\\") or abs_str.startswith("\\\\"):
        return False, "拒绝将扩展前缀或 UNC 网络路径移入回收站"
    if not os.path.lexists(abs_str):
        return False, "目标已不存在"
    if not is_path_safe_no_reparse(Path(abs_str)):
        return False, "检测到符号链接或目录联接，已阻止回收"

    if sys.platform == "win32":
        if len(abs_str) < 3 or abs_str[1] != ":" or not abs_str[0].isalpha():
            return False, "仅允许本地盘符路径移入 Windows 回收站"
        if len(abs_str) >= 260:
            return False, "路径长度超过 MAX_PATH (260)，为避免 SHFileOperationW 兼容性风险已阻止移入回收站"
        ok_vol, vol_msg = _check_recycle_volume_policy_win32(
            abs_str,
            expected_bytes=expected_bytes,
            policy_cache=volume_policy_cache,
        )
        if not ok_vol:
            return False, vol_msg

        FO_DELETE = 0x0003
        FOF_SILENT = 0x0004
        FOF_NOCONFIRMATION = 0x0010
        FOF_ALLOWUNDO = 0x0040
        FOF_NOERRORUI = 0x0400

        # 必须使用显式双 NUL 结尾宽字符缓冲区
        buf = ctypes.create_unicode_buffer(abs_str + "\0\0")
        op = _EXEC_SHFILEOPSTRUCTW()
        op.hwnd = None
        op.wFunc = FO_DELETE
        op.pFrom = ctypes.cast(buf, wintypes.LPCWSTR)
        op.pTo = None
        op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT
        op.fAnyOperationsAborted = False
        op.hNameMappings = None
        op.lpszProgressTitle = None

        try:
            rc = int(_exec_shell32.SHFileOperationW(ctypes.byref(op)))
        except Exception as exc:
            return False, f"调用 Windows 回收站失败：{exc}"

        if rc == 0 and not op.fAnyOperationsAborted and not os.path.lexists(abs_str):
            return True, "ok"
        return False, f"Windows 回收站未确认收件（rc={rc}, aborted={bool(op.fAnyOperationsAborted)}）"

    # 非 Windows 平台：仅同卷原子移入 Trash，跨卷或不可用时 Fail-Closed 绝不静默 rm
    target_p = Path(abs_str)
    try:
        src_dev = os.lstat(target_p).st_dev
        if sys.platform == "darwin":
            trash_dir = Path.home() / ".Trash"
        else:
            xdg = Path(os.getenv("XDG_DATA_HOME") or (Path.home() / ".local" / "share"))
            trash_dir = xdg / "Trash" / "files"
        trash_dir.mkdir(parents=True, exist_ok=True)
        if os.lstat(trash_dir).st_dev != src_dev:
            return False, "跨卷移动不支持原子移入回收站，已安全跳过"
        dest = trash_dir / f"{target_p.name}.{uuid.uuid4().hex[:6]}"
        os.replace(target_p, dest)
        return True, "ok"
    except Exception as exc:
        return False, f"移入系统回收站失败：{exc}"


def _verify_frozen_target_toctou(
    target: FrozenTarget,
    hard_protected: frozenset[str],
    *,
    verified_safe_dirs: dict[str, tuple[int, int]] | None = None,
) -> tuple[bool, str]:
    """删除/回收前最后一刻 TOCTOU 复核，支持祖先目录安全缓存，阻断竞态替换、符号链接逃逸与硬链接误伤。"""
    p = Path(target.abs_path)
    if is_under_protected_roots(p, hard_protected) or is_semantic_sensitive_path(p):
        return False, "protected"

    # 利用单批父目录安全缓存减少 ~95% 冗余祖先 lstat，仍对直接父目录与目标本身执行实时 lstat
    parent_p = p.parent
    parent_key = normalize_path_key(parent_p)
    parent_ok = False
    if verified_safe_dirs is not None and parent_key in verified_safe_dirs:
        try:
            pst = os.lstat(parent_p)
            p_attrs = getattr(pst, "st_file_attributes", 0)
            if (
                not stat.S_ISLNK(pst.st_mode)
                and not (p_attrs & FILE_ATTRIBUTE_REPARSE_POINT)
                and (int(pst.st_dev), int(pst.st_ino)) == verified_safe_dirs[parent_key]
            ):
                parent_ok = True
        except OSError:
            parent_ok = False
    if not parent_ok:
        if not is_path_safe_no_reparse(parent_p):
            return False, "reparse_point"
        if verified_safe_dirs is not None:
            try:
                pst = os.lstat(parent_p)
                verified_safe_dirs[parent_key] = (int(pst.st_dev), int(pst.st_ino))
            except OSError:
                return False, "reparse_point"

    try:
        st = os.lstat(p)
    except OSError:
        return False, "missing"
    attrs = getattr(st, "st_file_attributes", 0)
    if stat.S_ISLNK(st.st_mode) or (attrs & FILE_ATTRIBUTE_REPARSE_POINT) or (attrs & CLOUD_PLACEHOLDER_MASK):
        return False, "reparse_point"

    if target.is_dir:
        if not stat.S_ISDIR(st.st_mode):
            return False, "type_changed"
        if (
            st.st_dev != target.st_dev
            or st.st_ino != target.st_ino
            or int(st.st_mtime_ns) != target.mtime_ns
        ):
            return False, "inode_changed"
        return True, "ok"

    if not stat.S_ISREG(st.st_mode):
        return False, "type_changed"
    if attrs & FILE_ATTRIBUTE_READONLY:
        return False, "readonly"
    if int(getattr(st, "st_nlink", 1) or 1) > 1:
        return False, "hardlink"
    if (
        st.st_dev != target.st_dev
        or st.st_ino != target.st_ino
        or int(st.st_size) != target.size_bytes
        or int(st.st_mtime_ns) != target.mtime_ns
    ):
        return False, "toctou_drift"
    return True, "ok"


def _prune_empty_subdirs(root_dir: Path, touched_parents: set[Path]) -> None:
    """自底向上移除清理后变空的子目录，绝不删除容器根目录本身。"""
    root_norm = normalize_path_key(root_dir)
    root_prefix = root_norm if root_norm.endswith(os.sep) else (root_norm + os.sep)
    ordered = sorted(touched_parents, key=lambda p: len(p.parts), reverse=True)
    for d in ordered:
        cur = d
        while True:
            cur_norm = normalize_path_key(cur)
            if cur_norm == root_norm or not cur_norm.startswith(root_prefix):
                break
            if not is_path_safe_no_reparse(cur):
                break
            try:
                cur.rmdir()
            except OSError:
                break
            cur = cur.parent


def _dir_may_intersect_roots(dir_norm: str, roots_norm: frozenset[str]) -> bool:
    """判断目录本身或其子孙路径是否可能命中给定规范化路径集合（用于热循环剪枝）。"""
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


def _inspect_recycle_directory(
    dir_path: Path,
    *,
    hard_protected: frozenset[str],
    cutoff_ts: float | None = None,
    forbid_semantic_assets: bool = True,
    cancel_event: threading.Event | None = None,
    max_depth: int = 32,
) -> tuple[bool, int, int]:
    """深度核验待整目录移入回收站的目标：确认 0 联接/云占位/拒访/硬保护/敏感资产且满足时间底线，返回 `(ok, bytes, files)`。"""
    if not dir_path.is_dir() or not is_path_safe_no_reparse(dir_path):
        return False, 0, 0
    if is_under_protected_roots(dir_path, hard_protected) or (
        forbid_semantic_assets and is_semantic_sensitive_path(dir_path)
    ):
        return False, 0, 0

    total_bytes = 0
    total_files = 0
    newest_write = 0.0
    stack: list[tuple[Path, int]] = [(dir_path, 0)]
    step = 0
    while stack:
        cur, depth = stack.pop()
        if cancel_event is not None and cancel_event.is_set():
            return False, 0, 0
        if is_under_protected_roots(cur, hard_protected):
            return False, 0, 0
        try:
            it = os.scandir(cur)
        except OSError:
            return False, 0, 0
        with it:
            for ent in it:
                step += 1
                if (step & 63) == 0 and cancel_event is not None and cancel_event.is_set():
                    return False, 0, 0
                if forbid_semantic_assets and is_semantic_sensitive_name(ent.name):
                    return False, 0, 0
                try:
                    lst = ent.stat(follow_symlinks=False)
                except OSError:
                    return False, 0, 0
                attrs = getattr(lst, "st_file_attributes", 0)
                if (
                    stat.S_ISLNK(lst.st_mode)
                    or (attrs & FILE_ATTRIBUTE_REPARSE_POINT)
                    or (attrs & CLOUD_PLACEHOLDER_MASK)
                ):
                    return False, 0, 0
                ep = Path(ent.path)
                if is_under_protected_roots(ep, hard_protected):
                    return False, 0, 0
                if stat.S_ISDIR(lst.st_mode):
                    if depth >= max_depth:
                        return False, 0, 0
                    stack.append((ep, depth + 1))
                elif stat.S_ISREG(lst.st_mode):
                    wt = float(lst.st_mtime)
                    if wt > newest_write:
                        newest_write = wt
                    if cutoff_ts is not None and wt > cutoff_ts:
                        return False, 0, 0
                    total_bytes += int(lst.st_size)
                    total_files += 1
    if cutoff_ts is not None and newest_write > cutoff_ts:
        return False, 0, 0
    return True, total_bytes, total_files


def freeze_sweep_targets(
    root_dir: Path,
    *,
    min_age_days: int,
    roots: ResolvedCleanerRoots,
    hard_protected: frozenset[str],
    extra_protected_norm: frozenset[str] = frozenset(),
    recycle: bool = False,
    cancel_event: threading.Event | None = None,
) -> tuple[list[FrozenTarget], int, int]:
    """冻结指定目录下符合条件的普通文件指纹列表（超 MAX_PLAN_ENTRIES 优雅分批截断），返回 `(targets, access_denied, io_errors)`。"""
    targets: list[FrozenTarget] = []
    acc_denied = 0
    io_errs = 0
    if cancel_event is not None and cancel_event.is_set():
        return [], 0, 0
    if not root_dir.is_dir():
        return targets, 0, 0
    all_protected = hard_protected | extra_protected_norm
    sim_denied = roots.simulate_access_denied_norm
    norm_root = normalize_path_key(root_dir)
    if is_norm_path_under(norm_root, sim_denied):
        return [], 1, 0
    if not is_path_safe_no_reparse(root_dir):
        return [], 0, 0

    cutoff_ts = time.time() - max(0, int(min_age_days)) * 86400.0
    stack: list[Path] = [root_dir]
    step = 0
    while stack:
        if len(targets) >= MAX_PLAN_ENTRIES:
            break
        cur = stack.pop()
        if cancel_event is not None and cancel_event.is_set():
            return [], acc_denied, io_errs
        norm_c = normalize_path_key(cur)
        if is_norm_path_under(norm_c, sim_denied):
            acc_denied += 1
            continue
        if is_norm_path_under(norm_c, all_protected):
            continue
        check_prot_children = _dir_may_intersect_roots(norm_c, all_protected)
        check_sim_children = _dir_may_intersect_roots(norm_c, sim_denied)
        try:
            it = os.scandir(cur)
        except PermissionError:
            acc_denied += 1
            continue
        except OSError:
            io_errs += 1
            continue
        with it:
            for ent in it:
                step += 1
                if (step & 63) == 0 and cancel_event is not None and cancel_event.is_set():
                    return [], acc_denied, io_errs
                if len(targets) >= MAX_PLAN_ENTRIES:
                    break
                if is_semantic_sensitive_name(ent.name):
                    continue
                if check_sim_children and is_norm_path_under(normalize_path_key(ent.path), sim_denied):
                    acc_denied += 1
                    continue
                try:
                    lst = ent.stat(follow_symlinks=False)
                except PermissionError:
                    acc_denied += 1
                    continue
                except OSError:
                    io_errs += 1
                    continue
                attrs = getattr(lst, "st_file_attributes", 0)
                if stat.S_ISLNK(lst.st_mode) or (attrs & FILE_ATTRIBUTE_REPARSE_POINT) or (attrs & CLOUD_PLACEHOLDER_MASK):
                    continue
                if stat.S_ISDIR(lst.st_mode):
                    stack.append(Path(ent.path))
                    continue
                if not stat.S_ISREG(lst.st_mode):
                    continue
                if attrs & FILE_ATTRIBUTE_READONLY:
                    continue
                if min_age_days > 0 and float(lst.st_mtime) > cutoff_ts:
                    continue
                ep = Path(ent.path)
                if check_prot_children and is_under_protected_roots(ep, all_protected):
                    continue
                # Windows 上 DirEntry.stat() 复用 FindNextFileW 缓存，st_dev/st_ino/st_nlink 恒为 0；
                # 对即将冻结的候选项执行真实 os.lstat() 以获得准确的 NTFS 卷号、文件索引与硬链接计数。
                try:
                    full_st = os.lstat(ep)
                except PermissionError:
                    acc_denied += 1
                    continue
                except OSError:
                    io_errs += 1
                    continue
                full_attrs = getattr(full_st, "st_file_attributes", 0)
                if (
                    not stat.S_ISREG(full_st.st_mode)
                    or stat.S_ISLNK(full_st.st_mode)
                    or (full_attrs & FILE_ATTRIBUTE_REPARSE_POINT)
                    or (full_attrs & CLOUD_PLACEHOLDER_MASK)
                    or (full_attrs & FILE_ATTRIBUTE_READONLY)
                    or int(getattr(full_st, "st_nlink", 1) or 1) > 1
                ):
                    continue
                if min_age_days > 0 and float(full_st.st_mtime) > cutoff_ts:
                    continue
                targets.append(
                    FrozenTarget(
                        abs_path=str(ep),
                        authorized_root=str(root_dir),
                        st_dev=int(full_st.st_dev),
                        st_ino=int(full_st.st_ino),
                        size_bytes=int(full_st.st_size),
                        mtime_ns=int(full_st.st_mtime_ns),
                        ctime_ns=int(full_st.st_ctime_ns),
                        is_dir=False,
                        recycle=recycle,
                    )
                )
    return targets, acc_denied, io_errs


def freeze_single_recycle_target(
    path: Path,
    *,
    hard_protected: frozenset[str],
    size_bytes: int,
) -> FrozenTarget | None:
    """冻结单个文件或目录用于移入系统回收站。"""
    if not path.exists() or not is_path_safe_no_reparse(path):
        return None
    if is_under_protected_roots(path, hard_protected) or is_semantic_sensitive_path(path):
        return None
    try:
        lst = os.lstat(path)
    except OSError:
        return None
    attrs = getattr(lst, "st_file_attributes", 0)
    if stat.S_ISLNK(lst.st_mode) or (attrs & FILE_ATTRIBUTE_REPARSE_POINT) or (attrs & CLOUD_PLACEHOLDER_MASK):
        return None
    is_dir = stat.S_ISDIR(lst.st_mode)
    if not is_dir and not stat.S_ISREG(lst.st_mode):
        return None
    if not is_dir and int(getattr(lst, "st_nlink", 1) or 1) > 1:
        return None
    return FrozenTarget(
        abs_path=str(path),
        authorized_root=str(path.parent),
        st_dev=int(lst.st_dev),
        st_ino=int(lst.st_ino),
        size_bytes=int(size_bytes if is_dir else lst.st_size),
        mtime_ns=int(lst.st_mtime_ns),
        ctime_ns=int(lst.st_ctime_ns),
        is_dir=is_dir,
        recycle=True,
    )


def build_frozen_plan_rows(
    mode: str,
    *,
    roots: ResolvedCleanerRoots,
    extra_protected_norm: frozenset[str] = frozenset(),
    custom_candidates: list[dict[str, Any]] | None = None,
    running_procs_fn: Callable[[], dict[str, int]] | None = None,
    cancel_event: threading.Event | None = None,
) -> tuple[list[FrozenPlanRow], str]:
    """根据清理模式现场冻结待清理目标，返回 `(rows, error_code)`。"""
    norm_extra = frozenset(normalize_path_key(p) for p in extra_protected_norm if p)
    hard_protected = build_hard_protected_roots(roots) | norm_extra
    rows: list[FrozenPlanRow] = []
    next_id = 1
    td = roots.temp_min_age_days

    if mode == "ScheduledTemp":
        specs: list[tuple[str, Path, int, bool, frozenset[str]]] = []
        if roots.custom_codex_cache_root and roots.custom_codex_cache_root.is_dir():
            specs.append(("Codex 过期临时缓存 (temp)", roots.custom_codex_cache_root / "temp", max(7, td), True, frozenset()))
        else:
            specs.append(("Codex 过期临时缓存 (CodexCleaner/temp)", roots.local_app / "CodexCleaner" / "temp", max(7, td), False, frozenset()))
        if roots.stayy_inbox_dir is not None and roots.stayy_inbox_dir.is_dir():
            specs.append(("Stayy 过期临时缓存 (inbox)", roots.stayy_inbox_dir, max(7, td), False, norm_extra))

        for title, p, min_d, prune_e, prot in specs:
            if cancel_event is not None and cancel_event.is_set():
                return [], "cancelled"
            tlist, _, _ = freeze_sweep_targets(
                p,
                min_age_days=min_d,
                roots=roots,
                hard_protected=hard_protected,
                extra_protected_norm=prot,
                cancel_event=cancel_event,
            )
            if tlist:
                rows.append(
                    FrozenPlanRow(
                        row_id=next_id,
                        title=title,
                        path=str(p),
                        action="SweepExpiredFiles",
                        size_bytes=sum(t.size_bytes for t in tlist),
                        file_count=len(tlist),
                        prune_empty=prune_e,
                        targets=tlist,
                    )
                )
                next_id += 1
        return rows, ""

    if mode == "DailySafe":
        specs_daily: list[tuple[str, Path, int, bool, frozenset[str]]] = []
        if roots.custom_codex_cache_root and roots.custom_codex_cache_root.is_dir():
            specs_daily.append(("Codex 临时缓存 (temp)", roots.custom_codex_cache_root / "temp", td, True, frozenset()))
        else:
            specs_daily.append(("Codex 临时缓存 (CodexCleaner/temp)", roots.local_app / "CodexCleaner" / "temp", td, False, frozenset()))
        if roots.stayy_inbox_dir is not None and roots.stayy_inbox_dir.is_dir():
            specs_daily.append(("Stayy 临时媒体与预览缓存 (inbox)", roots.stayy_inbox_dir, max(1, td), False, norm_extra))
        specs_daily.extend(
            [
                ("uv Python 包下载缓存", roots.local_app / "uv" / "cache", max(7, td), True, frozenset()),
                ("pip 下载缓存", roots.local_app / "pip" / "Cache", DEFAULT_PACKAGE_CACHE_MIN_AGE_DAYS, True, frozenset()),
                ("Antigravity 内部缓存 (.gemini/antigravity/cache)", roots.user_home / ".gemini" / "antigravity" / "cache", max(7, td), True, frozenset()),
                ("Antigravity 崩溃日志 (.gemini/antigravity/crashes)", roots.user_home / ".gemini" / "antigravity" / "crashes", max(7, td), True, frozenset()),
                ("Gemini 运行日志 (.gemini/logs)", roots.user_home / ".gemini" / "logs", max(7, td), True, frozenset()),
                ("DeepSeek Harness 缓存 (.dsh/cache)", roots.user_home / ".dsh" / "cache", max(7, td), True, frozenset()),
            ]
        )
        for title, p, min_d, prune_e, prot in specs_daily:
            if cancel_event is not None and cancel_event.is_set():
                return [], "cancelled"
            tlist, acc_d, io_e = freeze_sweep_targets(
                p,
                min_age_days=min_d,
                roots=roots,
                hard_protected=hard_protected,
                extra_protected_norm=prot,
                cancel_event=cancel_event,
            )
            if cancel_event is not None and cancel_event.is_set():
                return [], "cancelled"
            if acc_d > 0 or io_e > 0:
                return [], "partial_scan_blocked"
            if tlist:
                rows.append(
                    FrozenPlanRow(
                        row_id=next_id,
                        title=title,
                        path=str(p),
                        action="SweepExpiredFiles",
                        size_bytes=sum(t.size_bytes for t in tlist),
                        file_count=len(tlist),
                        prune_empty=prune_e,
                        targets=tlist,
                    )
                )
                next_id += 1
        return rows, ""

    if mode == "CustomSelection":
        procs = running_procs_fn() if running_procs_fn is not None else {}
        now_ts = time.time()
        for cand in custom_candidates or []:
            if cancel_event is not None and cancel_event.is_set():
                return [], "cancelled"
            if not cand.get("canSelect") or cand.get("isReadOnlyDiagnostic"):
                continue
            action = str(cand.get("actionType") or "None")
            if action == "None":
                continue
            # 若为离线缓存，二次确认目标进程目前确实未运行
            lock_names = tuple(cand.get("_processLockNames") or ())
            if action == "OfflineSweepFilesKeepSkeleton" and lock_names:
                still_running = any(
                    int(procs.get(n.strip().lower().removesuffix(".exe")) or 0) > 0 for n in lock_names
                )
                if still_running:
                    continue

            c_path = Path(str(cand.get("path") or ""))
            min_d = int(cand.get("_minAgeDays") or 0)
            prune_e = bool(cand.get("_pruneEmpty"))

            if action in {"SweepExpiredFiles", "OfflineSweepFilesKeepSkeleton"}:
                tlist, _, _ = freeze_sweep_targets(
                    c_path,
                    min_age_days=min_d,
                    roots=roots,
                    hard_protected=hard_protected,
                    extra_protected_norm=norm_extra,
                    recycle=False,
                    cancel_event=cancel_event,
                )
                if tlist:
                    rows.append(
                        FrozenPlanRow(
                            row_id=next_id,
                            title=str(cand.get("title") or "自定义清理项")[:160],
                            path=str(c_path),
                            action=action,
                            size_bytes=sum(t.size_bytes for t in tlist),
                            file_count=len(tlist),
                            prune_empty=prune_e,
                            recycle_mode=False,
                            process_lock_names=lock_names,
                            targets=tlist,
                        )
                    )
                    next_id += 1
            elif action == "RecycleExpiredChildren":
                cutoff_ts = now_ts - max(1, min_d) * 86400.0
                tlist = []
                total_item_files = 0
                if c_path.is_dir() and is_path_safe_no_reparse(c_path):
                    try:
                        with os.scandir(c_path) as it:
                            for ent in it:
                                if cancel_event is not None and cancel_event.is_set():
                                    return [], "cancelled"
                                if len(tlist) >= MAX_PLAN_ENTRIES:
                                    break
                                if is_semantic_sensitive_name(ent.name):
                                    continue
                                ep = Path(ent.path)
                                try:
                                    lst = ent.stat(follow_symlinks=False)
                                except OSError:
                                    continue
                                attrs = getattr(lst, "st_file_attributes", 0)
                                if (
                                    stat.S_ISLNK(lst.st_mode)
                                    or (attrs & FILE_ATTRIBUTE_REPARSE_POINT)
                                    or (attrs & CLOUD_PLACEHOLDER_MASK)
                                ):
                                    continue
                                if stat.S_ISDIR(lst.st_mode):
                                    ok_dir, real_b, real_f = _inspect_recycle_directory(
                                        ep,
                                        hard_protected=hard_protected,
                                        cutoff_ts=cutoff_ts,
                                        forbid_semantic_assets=True,
                                        cancel_event=cancel_event,
                                    )
                                    if not ok_dir or real_b <= 0:
                                        continue
                                    ft = freeze_single_recycle_target(ep, hard_protected=hard_protected, size_bytes=real_b)
                                    if ft is not None:
                                        tlist.append(ft)
                                        total_item_files += max(1, real_f)
                                elif stat.S_ISREG(lst.st_mode):
                                    if float(lst.st_mtime) > cutoff_ts:
                                        continue
                                    ft = freeze_single_recycle_target(
                                        ep, hard_protected=hard_protected, size_bytes=int(lst.st_size)
                                    )
                                    if ft is not None:
                                        tlist.append(ft)
                                        total_item_files += 1
                    except OSError:
                        pass
                if tlist:
                    rows.append(
                        FrozenPlanRow(
                            row_id=next_id,
                            title=str(cand.get("title") or "回收站清理项")[:160],
                            path=str(c_path),
                            action=action,
                            size_bytes=sum(t.size_bytes for t in tlist),
                            file_count=max(len(tlist), total_item_files),
                            recycle_mode=True,
                            targets=tlist,
                        )
                    )
                    next_id += 1
            elif action == "RecycleDirectoryOrFile":
                age_sec = max(min_d * 86400.0, HARD_ACTIVE_FLOOR_HOURS * 3600.0)
                cutoff_ts = now_ts - age_sec
                if c_path.is_dir():
                    ok_dir, real_b, real_f = _inspect_recycle_directory(
                        c_path,
                        hard_protected=hard_protected,
                        cutoff_ts=cutoff_ts,
                        forbid_semantic_assets=True,
                        cancel_event=cancel_event,
                    )
                    if not ok_dir or real_b <= 0:
                        continue
                    ft = freeze_single_recycle_target(c_path, hard_protected=hard_protected, size_bytes=real_b)
                    item_files = max(1, real_f)
                else:
                    try:
                        fst = os.lstat(c_path)
                    except OSError:
                        continue
                    if float(fst.st_mtime) > cutoff_ts:
                        continue
                    ft = freeze_single_recycle_target(
                        c_path, hard_protected=hard_protected, size_bytes=int(fst.st_size)
                    )
                    item_files = 1
                if ft is not None:
                    rows.append(
                        FrozenPlanRow(
                            row_id=next_id,
                            title=str(cand.get("title") or "移入回收站项")[:160],
                            path=str(c_path),
                            action=action,
                            size_bytes=ft.size_bytes,
                            file_count=item_files,
                            recycle_mode=True,
                            targets=[ft],
                        )
                    )
                    next_id += 1
            elif action == "RecycleBatchDirectories":
                cutoff_ts = now_ts - max(min_d * 86400.0, HARD_ACTIVE_FLOOR_HOURS * 3600.0)
                tlist = []
                total_item_files = 0
                for raw_ep in (cand.get("_extraPaths") or [])[:MAX_PLAN_ENTRIES]:
                    if cancel_event is not None and cancel_event.is_set():
                        return [], "cancelled"
                    ep = Path(str(raw_ep))
                    ok_dir, real_b, real_f = _inspect_recycle_directory(
                        ep,
                        hard_protected=hard_protected,
                        cutoff_ts=cutoff_ts,
                        forbid_semantic_assets=True,
                        cancel_event=cancel_event,
                    )
                    if not ok_dir or real_b <= 0:
                        continue
                    ft = freeze_single_recycle_target(ep, hard_protected=hard_protected, size_bytes=real_b)
                    if ft is not None:
                        tlist.append(ft)
                        total_item_files += max(1, real_f)
                if tlist:
                    rows.append(
                        FrozenPlanRow(
                            row_id=next_id,
                            title=str(cand.get("title") or "工作区临时目录清理")[:160],
                            path=str(c_path),
                            action=action,
                            size_bytes=sum(t.size_bytes for t in tlist),
                            file_count=max(len(tlist), total_item_files),
                            recycle_mode=True,
                            targets=tlist,
                        )
                    )
                    next_id += 1
        return rows, ""

    return [], "forbidden_mode"


def execute_frozen_rows(
    rows: list[FrozenPlanRow],
    *,
    roots: ResolvedCleanerRoots,
    abort_check_fn: Callable[[], str],
    running_procs_fn: Callable[[], dict[str, int]] | None = None,
    extra_protected_norm: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """逐项执行已冻结且二次校验的清理目标，严格支持中断停手、父目录安全缓存与回收站配额保护。"""
    norm_extra = frozenset(normalize_path_key(p) for p in extra_protected_norm if p)
    hard_protected = build_hard_protected_roots(roots) | norm_extra
    verified_safe_dirs: dict[str, tuple[int, int]] = {}
    volume_policy_cache: dict[str, tuple[bool, str, int]] = {}
    total_freed = 0
    total_recycled = 0
    ok_cnt = 0
    skipped_cnt = 0
    err_cnt = 0
    interrupted_by = ""

    for row in rows:
        reason_ab = abort_check_fn()
        if reason_ab:
            interrupted_by = reason_ab
            break

        # 离线缓存执行前再核查一次目标进程状态
        if row.process_lock_names and running_procs_fn is not None:
            procs = running_procs_fn()
            if any(int(procs.get(n.strip().lower().removesuffix(".exe")) or 0) > 0 for n in row.process_lock_names):
                skipped_cnt += 1
                continue

        row_freed = 0
        row_recycled = 0
        row_ok = 0
        row_skip = 0
        row_err = 0
        touched_parents: set[Path] = set()

        for target in row.targets:
            reason_ab = abort_check_fn()
            if reason_ab:
                interrupted_by = reason_ab
                break
            valid, _why = _verify_frozen_target_toctou(
                target,
                hard_protected,
                verified_safe_dirs=verified_safe_dirs,
            )
            if not valid:
                row_skip += 1
                continue
            tp = Path(target.abs_path)
            if target.recycle or row.recycle_mode:
                ok_rb, _note = safe_move_to_recycle_bin(
                    tp,
                    expected_bytes=target.size_bytes,
                    recycle_override=roots.recycle_fn,
                    volume_policy_cache=volume_policy_cache,
                )
                if ok_rb:
                    row_ok += 1
                    row_freed += target.size_bytes
                    row_recycled += target.size_bytes
                else:
                    row_err += 1
            else:
                try:
                    os.unlink(tp)
                    row_ok += 1
                    row_freed += target.size_bytes
                    if row.prune_empty:
                        touched_parents.add(tp.parent)
                except (PermissionError, FileNotFoundError):
                    row_skip += 1
                except OSError:
                    row_err += 1

        if row.prune_empty and touched_parents:
            _prune_empty_subdirs(Path(row.path), touched_parents)

        total_freed += row_freed
        total_recycled += row_recycled
        if row_ok > 0:
            ok_cnt += 1
            if row_err > 0:
                err_cnt += 1
        elif row_err > 0:
            err_cnt += 1
        else:
            skipped_cnt += 1

        if interrupted_by:
            break

    return {
        "interruptedBy": interrupted_by,
        "totalFreedBytes": total_freed,
        "totalRecycledBytes": total_recycled,
        "okCount": ok_cnt,
        "skippedCount": skipped_cnt,
        "errorCount": err_cnt,
    }


def append_cleaner_audit_entry(
    runtime_dir: Path | None,
    *,
    plan_id: str,
    mode: str,
    selected_count: int,
    total_freed_bytes: int,
    total_recycled_bytes: int,
    ok_count: int,
    skipped_count: int,
    error_count: int,
    prev_cumulative_freed: int,
    prev_cumulative_recycled: int,
) -> dict[str, Any]:
    """向 `<runtime_dir>/cleaner_audit.jsonl` 原子追加脱敏审计记录并执行 1 MiB 轮转。"""
    now = datetime.now().astimezone()
    cum_freed = max(0, int(prev_cumulative_freed)) + max(0, int(total_freed_bytes))
    cum_recycled = max(0, int(prev_cumulative_recycled)) + max(0, int(total_recycled_bytes))
    zone_labels = {
        "DailySafe": "日常安全清理 (DailySafe)",
        "ScheduledTemp": "过期临时缓存 (ScheduledTemp)",
        "CustomSelection": "自定义勾选清理",
    }
    entry = {
        "timestamp": now.isoformat(timespec="seconds"),
        "displayTime": now.strftime("%Y-%m-%d %H:%M:%S"),
        "planId": str(plan_id or "")[:32],
        "zone": str(mode or "DailySafe")[:40],
        "zoneLabel": zone_labels.get(mode, str(mode or "安全清理"))[:64],
        "selectedCount": max(0, int(selected_count)),
        "totalFreedBytes": max(0, int(total_freed_bytes)),
        "totalRecycledBytes": max(0, int(total_recycled_bytes)),
        "freedText": format_bytes_compact(total_freed_bytes),
        "okCount": max(0, int(ok_count)),
        "skippedCount": max(0, int(skipped_count)),
        "errorCount": max(0, int(error_count)),
        "cumulativeFreedBytes": cum_freed,
        "cumulativeRecycledBytes": cum_recycled,
    }
    if runtime_dir is None:
        return entry
    try:
        runtime_dir.mkdir(parents=True, exist_ok=True)
        restrict_directory_to_current_user(runtime_dir)
        if not is_path_safe_no_reparse(runtime_dir):
            return entry
        audit_file = runtime_dir / "cleaner_audit.jsonl"
        if audit_file.exists():
            if not is_path_safe_no_reparse(audit_file):
                return entry
            try:
                if audit_file.stat().st_size >= MAX_AUDIT_FILE_BYTES:
                    rot = runtime_dir / "cleaner_audit.jsonl.1"
                    if not rot.exists() or is_path_safe_no_reparse(rot):
                        os.replace(audit_file, rot)
            except OSError:
                pass
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        with audit_file.open("a", encoding="utf-8") as fh:
            fh.write(line)
        restrict_file_to_current_user(audit_file)
    except Exception:
        pass
    return entry


def read_native_cleaner_audit(runtime_dir: Path | None) -> tuple[int, int, list[dict[str, Any]]]:
    """读取 `<runtime_dir>/cleaner_audit.jsonl`（含轮转 `.1`）最近 40 条记录与累计释放总额。"""
    if runtime_dir is None or not runtime_dir.is_dir() or not is_path_safe_no_reparse(runtime_dir):
        return 0, 0, []
    rows: list[dict[str, Any]] = []
    max_cum_freed = 0
    max_cum_recycled = 0
    for fname in ("cleaner_audit.jsonl.1", "cleaner_audit.jsonl"):
        fp = runtime_dir / fname
        if not fp.is_file() or not is_path_safe_no_reparse(fp):
            continue
        try:
            raw_text = fp.read_text(encoding="utf-8")
        except OSError:
            continue
        for ln in raw_text.splitlines():
            ln = ln.strip()
            if not ln:
                continue
            try:
                obj = json.loads(ln)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            cf = max(0, int(obj.get("cumulativeFreedBytes") or 0))
            cr = max(0, int(obj.get("cumulativeRecycledBytes") or 0))
            if cf > max_cum_freed:
                max_cum_freed = cf
            if cr > max_cum_recycled:
                max_cum_recycled = cr
            rows.append(
                {
                    "timestamp": str(obj.get("timestamp") or "")[:48],
                    "displayTime": str(obj.get("displayTime") or "")[:48],
                    "zone": str(obj.get("zone") or "")[:40],
                    "zoneLabel": str(obj.get("zoneLabel") or obj.get("zone") or "")[:64],
                    "selectedCount": max(0, int(obj.get("selectedCount") or 0)),
                    "totalFreedBytes": max(0, int(obj.get("totalFreedBytes") or 0)),
                    "totalRecycledBytes": max(0, int(obj.get("totalRecycledBytes") or 0)),
                    "freedText": str(obj.get("freedText") or "")[:40],
                    "okCount": max(0, int(obj.get("okCount") or 0)),
                    "skippedCount": max(0, int(obj.get("skippedCount") or 0)),
                    "errorCount": max(0, int(obj.get("errorCount") or 0)),
                }
            )
    rows.sort(key=lambda r: r["timestamp"], reverse=True)
    return max_cum_freed, max_cum_recycled, rows[:40]
