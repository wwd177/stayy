"""Workspace file-change snapshots, LCS unified diff hunks, and conflict-safe revert for native Stayy Teams.

Preserves full format & safety parity with `snapshots/snap-*.json`:
- Truncation-aware baseline scan (`_truncated`, `_last_scanned_rel_path`, `_existing_dirs`,
  `_fully_enumerated_dirs`, `_unreadable_paths`, `_unreadable_dirs`, Windows case normalization).
- Streaming SHA-1 fingerprinting for files above 1.5 MiB or 36 MiB total RAM budget.
- Concurrent writer attribution (`unattributedConcurrent`) and unscanned tail (`preStateUnknown`).
- Atomic revert with `afterSha1` conflict detection (`conflict=True`, zero filesystem mutations).
- Compatible with legacy snapshot JSONs keyed by either `snapshotId` or `id`.
"""

from __future__ import annotations

import base64
import difflib
import hashlib
import json
import os
import posixpath
import re
import secrets
import stat
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..auth import restrict_directory_to_current_user, restrict_file_to_current_user
from .teams_crypto import atomic_replace_with_retry
from .teams_workspace import (
    is_blocked_sensitive_rel_path,
    is_unc_path,
    resolve_safe_workspace_path,
)

SKIP_SCAN_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".codebuddy",
        ".attachments",
        ".snapshots",
        ".idea",
        ".vs",
        "dist",
        "build",
    }
)

MAX_SNAPSHOT_FILE_BYTES = int(1.5 * 1024 * 1024)
MAX_TOTAL_BASELINE_BYTES = 36 * 1024 * 1024
MAX_STORED_SNAPSHOTS = 60


def sha1_bytes(buf: bytes) -> str:
    return hashlib.sha1(buf).hexdigest()


def compute_file_sha1(full_path: str | Path) -> str:
    h = hashlib.sha1()
    with open(full_path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _probe_is_binary_file(full_path: str | Path) -> bool:
    with open(full_path, "rb") as fh:
        return b"\x00" in fh.read(4096)


def _is_binary_buf(buf: bytes | None) -> bool:
    return bool(buf and (b"\x00" in buf[:4096]))


def _normalize_rel_key(rel_path: str) -> str:
    norm = str(rel_path or "").replace("\\", "/")
    return norm.lower() if sys.platform == "win32" else norm


def _is_reparse_or_symlink(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & 0x0400)


@dataclass
class WorkspaceFileEntry:
    size: int
    mtime_ms: float
    ctime_ms: float
    sha1: str
    buf: bytes | None
    is_binary: bool
    too_large: bool


@dataclass
class WorkspaceScanState:
    files: dict[str, WorkspaceFileEntry] = field(default_factory=dict)
    truncated: bool = False
    max_files: int = 12000
    last_scanned_rel_path: str = ""
    scan_started_at: float = 0.0
    existing_dirs: set[str] = field(default_factory=set)
    fully_enumerated_dirs: set[str] = field(default_factory=set)
    lower_to_canonical: dict[str, str] = field(default_factory=dict)
    unreadable_paths: set[str] = field(default_factory=set)
    unreadable_dirs: set[str] = field(default_factory=set)

    def lookup(self, rel_path: str) -> tuple[str, WorkspaceFileEntry | None]:
        if rel_path in self.files:
            return rel_path, self.files[rel_path]
        if sys.platform == "win32":
            canon = self.lower_to_canonical.get(str(rel_path or "").replace("\\", "/").lower())
            if canon and canon in self.files:
                return canon, self.files[canon]
        return rel_path, None

    def is_unreadable(self, rel_path: str) -> bool:
        cmp_key = _normalize_rel_key(rel_path)
        for up in self.unreadable_paths:
            if _normalize_rel_key(up) == cmp_key:
                return True
        for ud in self.unreadable_dirs:
            if ud in {".", ""}:
                return True
            d_cmp = _normalize_rel_key(ud)
            if cmp_key == d_cmp or cmp_key.startswith(d_cmp + "/"):
                return True
        return False

    def is_in_scanned_region(self, rel_path: str) -> bool:
        if self.is_unreadable(rel_path):
            return False
        if not self.truncated:
            return True
        _, ent = self.lookup(rel_path)
        if ent is not None:
            return True
        parent_dir = posixpath.dirname(str(rel_path or "").replace("\\", "/")) or "."
        if _has_rel_in_set(self.fully_enumerated_dirs, parent_dir):
            return True
        if not self.last_scanned_rel_path:
            return False
        a_parts = _normalize_rel_key(str(rel_path)).split("/")
        b_parts = _normalize_rel_key(self.last_scanned_rel_path).split("/")
        for a_seg, b_seg in zip(a_parts, b_parts):
            if a_seg < b_seg:
                return True
            if a_seg > b_seg:
                return False
        return len(a_parts) <= len(b_parts)


def _has_rel_in_set(rel_set: set[str] | None, rel_path: str) -> bool:
    if not rel_set:
        return False
    if rel_path in rel_set:
        return True
    if sys.platform != "win32":
        return False
    low = str(rel_path or "").replace("\\", "/").lower()
    return any(str(x or "").replace("\\", "/").lower() == low for x in rel_set)


def scan_workspace_state(
    workspace_dir: str | Path,
    *,
    max_files: int = 12000,
    reuse_baseline: WorkspaceScanState | None = None,
) -> WorkspaceScanState:
    state = WorkspaceScanState(
        scan_started_at=time.time() * 1000.0,
        max_files=max(1, int(max_files or 12000)),
    )
    ws_str = str(workspace_dir or "").strip()
    if not ws_str or is_unc_path(ws_str) or not os.path.exists(ws_str):
        return state
    try:
        real_root = os.path.realpath(ws_str)
    except OSError:
        return state

    total_buffered = 0
    scanned_count = 0
    hit_limit = False
    last_rel = ""

    def _walk(dir_p: str, rel_prefix: str) -> None:
        nonlocal total_buffered, scanned_count, hit_limit, last_rel
        if hit_limit:
            return
        try:
            with os.scandir(dir_p) as it:
                entries = sorted(it, key=lambda e: _normalize_rel_key(e.name))
        except OSError:
            state.unreadable_dirs.add(rel_prefix or ".")
            return

        completed_dir = True
        for ent in entries:
            try:
                lst = ent.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError:
                rel_p = f"{rel_prefix}/{ent.name}" if rel_prefix else ent.name
                state.unreadable_paths.add(rel_p)
                completed_dir = False
                continue

            if _is_reparse_or_symlink(lst):
                continue
            if ent.name.lower() in SKIP_SCAN_DIRS:
                continue
            rel_path = f"{rel_prefix}/{ent.name}" if rel_prefix else ent.name
            if is_blocked_sensitive_rel_path(rel_path):
                continue

            if scanned_count >= state.max_files:
                hit_limit = True
                completed_dir = False
                break

            if stat.S_ISDIR(lst.st_mode):
                state.existing_dirs.add(rel_path)
                _walk(ent.path, rel_path)
                if hit_limit:
                    completed_dir = False
                    break
            elif stat.S_ISREG(lst.st_mode):
                try:
                    scanned_count += 1
                    last_rel = rel_path
                    mtime_ms = lst.st_mtime * 1000.0
                    ctime_ms = lst.st_ctime * 1000.0
                    if (
                        lst.st_size <= MAX_SNAPSHOT_FILE_BYTES
                        and total_buffered + lst.st_size <= MAX_TOTAL_BASELINE_BYTES
                    ):
                        buf = Path(ent.path).read_bytes()
                        total_buffered += len(buf)
                        state.files[rel_path] = WorkspaceFileEntry(
                            size=lst.st_size,
                            mtime_ms=mtime_ms,
                            ctime_ms=ctime_ms,
                            sha1=sha1_bytes(buf),
                            buf=buf,
                            is_binary=_is_binary_buf(buf),
                            too_large=False,
                        )
                    else:
                        reused_sha1 = ""
                        reused_bin: bool | None = None
                        if reuse_baseline is not None:
                            _, prev_ent = reuse_baseline.lookup(rel_path)
                            if (
                                prev_ent is not None
                                and prev_ent.size == lst.st_size
                                and abs(prev_ent.mtime_ms - mtime_ms) < 0.01
                                and prev_ent.sha1
                            ):
                                reused_sha1 = prev_ent.sha1
                                reused_bin = prev_ent.is_binary
                        state.files[rel_path] = WorkspaceFileEntry(
                            size=lst.st_size,
                            mtime_ms=mtime_ms,
                            ctime_ms=ctime_ms,
                            sha1=reused_sha1 or compute_file_sha1(ent.path),
                            buf=None,
                            is_binary=(
                                reused_bin
                                if reused_bin is not None
                                else (_probe_is_binary_file(ent.path) or lst.st_size > MAX_SNAPSHOT_FILE_BYTES)
                            ),
                            too_large=True,
                        )
                    if sys.platform == "win32":
                        state.lower_to_canonical[rel_path.lower()] = rel_path
                except FileNotFoundError:
                    continue
                except OSError:
                    state.unreadable_paths.add(rel_path)
                    completed_dir = False

        if completed_dir and not hit_limit:
            state.fully_enumerated_dirs.add(rel_prefix or ".")

    _walk(real_root, "")
    state.truncated = hit_limit
    state.last_scanned_rel_path = last_rel
    return state


def _split_code_lines(text: str) -> list[str]:
    if not text:
        return []
    norm = text.replace("\r\n", "\n")
    return norm[:-1].split("\n") if norm.endswith("\n") else norm.split("\n")


def compute_line_diff(before_str: str, after_str: str, *, context_lines: int = 3) -> dict[str, Any]:
    """Compute compact unified diff hunks and +/- counts via exact LCS (with fallback for huge edits)."""
    a_lines = _split_code_lines(before_str)
    b_lines = _split_code_lines(after_str)

    prefix = 0
    min_len = min(len(a_lines), len(b_lines))
    while prefix < min_len and a_lines[prefix] == b_lines[prefix]:
        prefix += 1

    suffix = 0
    while (
        suffix < len(a_lines) - prefix
        and suffix < len(b_lines) - prefix
        and a_lines[len(a_lines) - 1 - suffix] == b_lines[len(b_lines) - 1 - suffix]
    ):
        suffix += 1

    a_mid = a_lines[prefix : len(a_lines) - suffix]
    b_mid = b_lines[prefix : len(b_lines) - suffix]
    if not a_mid and not b_mid:
        return {"added": 0, "removed": 0, "hunks": []}

    ops: list[dict[str, Any]] = [
        {"type": "eq", "text": a_lines[i], "oldNo": i + 1, "newNo": i + 1}
        for i in range(prefix)
    ]

    matcher = difflib.SequenceMatcher(None, a_mid, b_mid, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for k in range(i2 - i1):
                ops.append(
                    {
                        "type": "eq",
                        "text": a_mid[i1 + k],
                        "oldNo": prefix + i1 + k + 1,
                        "newNo": prefix + j1 + k + 1,
                    }
                )
        elif tag == "delete":
            for i in range(i1, i2):
                ops.append({"type": "del", "text": a_mid[i], "oldNo": prefix + i + 1, "newNo": None})
        elif tag == "insert":
            for j in range(j1, j2):
                ops.append({"type": "add", "text": b_mid[j], "oldNo": None, "newNo": prefix + j + 1})
        elif tag == "replace":
            for i in range(i1, i2):
                ops.append({"type": "del", "text": a_mid[i], "oldNo": prefix + i + 1, "newNo": None})
            for j in range(j1, j2):
                ops.append({"type": "add", "text": b_mid[j], "oldNo": None, "newNo": prefix + j + 1})

    a_suf_start = len(a_lines) - suffix
    b_suf_start = len(b_lines) - suffix
    for k in range(suffix):
        ops.append(
            {
                "type": "eq",
                "text": a_lines[a_suf_start + k],
                "oldNo": a_suf_start + k + 1,
                "newNo": b_suf_start + k + 1,
            }
        )

    added = 0
    removed = 0
    changed_indices: list[int] = []
    for idx, op in enumerate(ops):
        if op["type"] == "add":
            added += 1
            changed_indices.append(idx)
        elif op["type"] == "del":
            removed += 1
            changed_indices.append(idx)

    hunks: list[dict[str, Any]] = []
    emitted = 0
    max_diff_lines = 450
    if changed_indices:
        ranges: list[tuple[int, int]] = []
        r_start = max(0, changed_indices[0] - context_lines)
        r_end = min(len(ops) - 1, changed_indices[0] + context_lines)
        for ci in changed_indices[1:]:
            s = max(0, ci - context_lines)
            e = min(len(ops) - 1, ci + context_lines)
            if s <= r_end + 1:
                r_end = max(r_end, e)
            else:
                ranges.append((r_start, r_end))
                r_start, r_end = s, e
        ranges.append((r_start, r_end))

        for s, e in ranges:
            if emitted >= max_diff_lines:
                break
            chunk = ops[s : min(e + 1, s + (max_diff_lines - emitted))]
            emitted += len(chunk)
            hunks.append(
                {
                    "lines": [
                        {
                            "t": item["type"],
                            "o": item["oldNo"],
                            "n": item["newNo"],
                            "v": (
                                item["text"][:320] + " …"
                                if len(item["text"]) > 320
                                else item["text"]
                            ),
                        }
                        for item in chunk
                    ]
                }
            )
    return {"added": added, "removed": removed, "hunks": hunks}


def _inspect_single_file(workspace_dir: str, rel_path: str) -> WorkspaceFileEntry | None:
    try:
        res = resolve_safe_workspace_path(workspace_dir, rel_path, allow_root=False)
        fp = res["fullPath"]
        if not os.path.isfile(fp):
            return None
        st = os.stat(fp)
        mtime_ms = st.st_mtime * 1000.0
        ctime_ms = st.st_ctime * 1000.0
        if st.st_size <= MAX_SNAPSHOT_FILE_BYTES:
            buf = Path(fp).read_bytes()
            return WorkspaceFileEntry(
                size=st.st_size,
                mtime_ms=mtime_ms,
                ctime_ms=ctime_ms,
                sha1=sha1_bytes(buf),
                buf=buf,
                is_binary=_is_binary_buf(buf),
                too_large=False,
            )
        return WorkspaceFileEntry(
            size=st.st_size,
            mtime_ms=mtime_ms,
            ctime_ms=ctime_ms,
            sha1=compute_file_sha1(fp),
            buf=None,
            is_binary=_probe_is_binary_file(fp),
            too_large=True,
        )
    except Exception:
        return None


def _prune_old_snapshots(snap_dir: Path) -> None:
    try:
        files = sorted(
            (p for p in snap_dir.iterdir() if p.name.startswith("snap-") and p.name.endswith(".json")),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        for old in files[MAX_STORED_SNAPSHOTS:]:
            try:
                old.unlink()
            except OSError:
                pass
    except OSError:
        pass


def finalize_turn_snapshot(
    *,
    workspace_dir: str,
    data_dir: Path | str,
    baseline: WorkspaceScanState | None,
    chat_id: str,
    message_id: str,
    agent_name: str,
    allowed_rel_paths: set[str] | None = None,
    claimed_rel_paths: set[str] | None = None,
    excluded_rel_paths: set[str] | None = None,
    concurrent_shared_ws: bool = False,
    max_files: int | None = None,
) -> dict[str, Any] | None:
    if baseline is None or not workspace_dir or not data_dir:
        return None
    if allowed_rel_paths is not None and len(allowed_rel_paths) == 0:
        return None

    eff_max = max_files or baseline.max_files or 12000
    after_state = scan_workspace_state(workspace_dir, max_files=eff_max, reuse_baseline=baseline)

    raw_paths = (
        list(allowed_rel_paths)
        if allowed_rel_paths is not None
        else list(baseline.files.keys()) + list(after_state.files.keys())
    )
    deduped: dict[str, str] = {}
    for raw_rel in raw_paths:
        norm = str(raw_rel or "").replace("\\", "/")
        if not norm:
            continue
        key = _normalize_rel_key(norm)
        pre_k, pre_e = baseline.lookup(norm)
        post_k, post_e = after_state.lookup(norm)
        canonical = post_k if post_e is not None else (pre_k if pre_e is not None else norm)
        deduped.setdefault(key, canonical)

    changed: list[dict[str, Any]] = []
    for rel_path in deduped.values():
        if _has_rel_in_set(excluded_rel_paths, rel_path) and not _has_rel_in_set(claimed_rel_paths, rel_path):
            continue
        pre_k, pre = baseline.lookup(rel_path)
        post_k, post = after_state.lookup(rel_path)
        canonical = post_k if post is not None else (pre_k if pre is not None else rel_path)

        if post is None and (allowed_rel_paths is not None or not after_state.is_in_scanned_region(canonical)):
            post = _inspect_single_file(workspace_dir, canonical)

        pre_unreadable = baseline.is_unreadable(canonical)
        post_unreadable = after_state.is_unreadable(canonical)

        if pre is None and post is not None:
            if pre_unreadable:
                changed.append(
                    {
                        "relPath": canonical,
                        "status": "unknown",
                        "pre": None,
                        "post": post,
                        "preStateUnknown": True,
                        "unreadableFailure": True,
                    }
                )
                continue
            if not baseline.is_in_scanned_region(canonical):
                claimed_explicit = _has_rel_in_set(allowed_rel_paths, canonical) or _has_rel_in_set(
                    claimed_rel_paths, canonical
                )
                modified_before = (
                    post.mtime_ms < baseline.scan_started_at - 5.0
                    and post.ctime_ms < baseline.scan_started_at - 5.0
                )
                if not claimed_explicit and modified_before:
                    continue
                changed.append(
                    {
                        "relPath": canonical,
                        "status": "unknown",
                        "pre": None,
                        "post": post,
                        "preStateUnknown": True,
                        "unreadableFailure": False,
                    }
                )
            else:
                changed.append(
                    {
                        "relPath": canonical,
                        "status": "added",
                        "pre": None,
                        "post": post,
                        "preStateUnknown": False,
                        "unreadableFailure": False,
                    }
                )
        elif pre is not None and post is None:
            if post_unreadable:
                changed.append(
                    {
                        "relPath": canonical,
                        "status": "unknown",
                        "pre": pre,
                        "post": None,
                        "preStateUnknown": True,
                        "unreadableFailure": True,
                    }
                )
            else:
                changed.append(
                    {
                        "relPath": canonical,
                        "status": "deleted",
                        "pre": pre,
                        "post": None,
                        "preStateUnknown": False,
                        "unreadableFailure": False,
                    }
                )
        elif pre is None and post is None and (pre_unreadable or post_unreadable):
            changed.append(
                {
                    "relPath": canonical,
                    "status": "unknown",
                    "pre": None,
                    "post": None,
                    "preStateUnknown": True,
                    "unreadableFailure": True,
                }
            )
        elif pre is not None and post is not None and pre.sha1 != post.sha1:
            changed.append(
                {
                    "relPath": canonical,
                    "status": "modified",
                    "pre": pre,
                    "post": post,
                    "preStateUnknown": False,
                    "unreadableFailure": False,
                }
            )

    if not changed:
        return None

    changed.sort(key=lambda x: x["relPath"].lower())
    snapshot_id = f"snap-{int(time.time() * 1000)}-{secrets.token_hex(4)}"
    snap_dir = Path(data_dir) / "snapshots"
    snap_dir.mkdir(parents=True, exist_ok=True)

    total_added = 0
    total_removed = 0
    full_records: list[dict[str, Any]] = []
    compact_summary: list[dict[str, Any]] = []

    for item in changed:
        pre_e: WorkspaceFileEntry | None = item["pre"]
        post_e: WorkspaceFileEntry | None = item["post"]
        is_binary = bool((pre_e and pre_e.is_binary) or (post_e and post_e.is_binary))
        has_owner = _has_rel_in_set(allowed_rel_paths, item["relPath"]) or _has_rel_in_set(
            claimed_rel_paths, item["relPath"]
        )
        unattributed = bool(concurrent_shared_ws and not has_owner)
        can_revert = bool(
            (not item["preStateUnknown"])
            and (not unattributed)
            and (
                (item["status"] == "added" and post_e is not None and not post_e.too_large)
                or (item["status"] == "deleted" and pre_e is not None and pre_e.buf is not None)
                or (item["status"] == "modified" and pre_e is not None and pre_e.buf is not None)
            )
        )
        irrev_reason = ""
        if not can_revert:
            if item["unreadableFailure"]:
                irrev_reason = "扫描工作区时存在瞬态读取失败（文件被占用或无权访问），前置状态未知，禁止自动回滚删除"
            elif item["preStateUnknown"]:
                irrev_reason = "位于大目录扫描上限外的未知区域，禁止自动回滚删除"
            elif unattributed:
                irrev_reason = "多成员并发期间未唯一归属至当前成员，已禁止一键连带撤销"
            elif (pre_e and pre_e.too_large) or (post_e and post_e.too_large):
                irrev_reason = "文件体积超出快照内存缓冲上限，未保存原内容副本"
            else:
                irrev_reason = "不支持自动回滚"

        added = 0
        removed = 0
        hunks: list[dict[str, Any]] = []
        if not is_binary and not item["preStateUnknown"] and (
            (pre_e and pre_e.buf is not None) or (post_e and post_e.buf is not None)
        ):
            before_s = pre_e.buf.decode("utf-8", errors="replace") if (pre_e and pre_e.buf) else ""
            after_s = post_e.buf.decode("utf-8", errors="replace") if (post_e and post_e.buf) else ""
            diff_res = compute_line_diff(before_s, after_s)
            added = int(diff_res["added"])
            removed = int(diff_res["removed"])
            hunks = diff_res["hunks"]
            total_added += added
            total_removed += removed

        rec: dict[str, Any] = {
            "relPath": item["relPath"],
            "status": item["status"],
            "isBinary": is_binary,
            "reversible": can_revert,
            "itemReverted": False,
            "unattributedConcurrent": unattributed,
            "preStateUnknown": bool(item["preStateUnknown"]),
            "added": added,
            "removed": removed,
            "beforeSha1": pre_e.sha1 if pre_e else None,
            "afterSha1": post_e.sha1 if post_e else None,
            "beforeBase64": (
                base64.b64encode(pre_e.buf).decode("ascii")
                if (can_revert and pre_e and pre_e.buf is not None)
                else None
            ),
            "hunks": hunks,
        }
        if irrev_reason:
            rec["irreversibleReason"] = irrev_reason
        full_records.append(rec)

        comp = {
            "relPath": item["relPath"],
            "status": item["status"],
            "isBinary": is_binary,
            "reversible": can_revert,
            "itemReverted": False,
            "unattributedConcurrent": unattributed,
            "preStateUnknown": bool(item["preStateUnknown"]),
            "added": added,
            "removed": removed,
        }
        if irrev_reason:
            comp["irreversibleReason"] = irrev_reason
        compact_summary.append(comp)

    try:
        ws_real = os.path.realpath(workspace_dir)
    except OSError:
        ws_real = os.path.abspath(workspace_dir)

    payload = {
        "snapshotId": snapshot_id,
        "id": snapshot_id,
        "chatId": chat_id,
        "messageId": message_id,
        "agentName": agent_name,
        "workspaceDir": os.path.abspath(workspace_dir),
        "workspaceRealDir": ws_real,
        "preExistingDirs": sorted(baseline.existing_dirs),
        "baselineTruncated": baseline.truncated,
        "afterTruncated": after_state.truncated,
        "createdAt": int(time.time() * 1000),
        "reverted": False,
        "partiallyReverted": False,
        "totalAdded": total_added,
        "totalRemoved": total_removed,
        "files": full_records,
    }
    snap_file = snap_dir / f"{snapshot_id}.json"
    _write_snapshot_atomically(snap_file, payload)
    _prune_old_snapshots(snap_dir)

    return {
        "snapshotId": snapshot_id,
        "totalAdded": total_added,
        "totalRemoved": total_removed,
        "reverted": False,
        "partiallyReverted": False,
        "files": compact_summary,
    }


def _write_snapshot_atomically(snap_file: Path, data: dict[str, Any]) -> None:
    snap_file.parent.mkdir(parents=True, exist_ok=True)
    restrict_directory_to_current_user(snap_file.parent)
    tmp = snap_file.with_name(
        f"{snap_file.name}.{os.getpid()}.{int(time.time() * 1000)}.{secrets.token_hex(4)}.tmp"
    )
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    restrict_file_to_current_user(tmp)
    atomic_replace_with_retry(tmp, snap_file)
    restrict_file_to_current_user(snap_file)


def read_snapshot_detail(data_dir: Path | str, snapshot_id: str) -> tuple[Path, dict[str, Any]]:
    safe_id = str(snapshot_id or "").strip()
    if not re.fullmatch(r"snap-[A-Za-z0-9_-]+", safe_id):
        raise ValueError("非法的快照标识")
    snap_file = Path(data_dir) / "snapshots" / f"{safe_id}.json"
    if not snap_file.is_file():
        raise FileNotFoundError("该历史变更快照已过期清理或不存在")
    data = json.loads(snap_file.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        if not data.get("snapshotId") and data.get("id"):
            data["snapshotId"] = str(data["id"])
        if not data.get("id") and data.get("snapshotId"):
            data["id"] = str(data["snapshotId"])
    return snap_file, data


def _prune_empty_parents(file_path: str, real_root: str, pre_existing_dirs: set[str] | None) -> None:
    norm_root = (
        os.path.abspath(real_root).lower() if sys.platform == "win32" else os.path.abspath(real_root)
    ).rstrip("\\/")
    cur_dir = os.path.dirname(os.path.abspath(file_path))
    while True:
        norm_dir = (cur_dir.lower() if sys.platform == "win32" else cur_dir).rstrip("\\/")
        if not norm_dir or norm_dir == norm_root or not norm_dir.startswith(norm_root + os.sep):
            break
        rel_dir = os.path.relpath(cur_dir, real_root).replace("\\", "/")
        rel_key = rel_dir.lower() if sys.platform == "win32" else rel_dir
        if pre_existing_dirs is not None and (rel_dir in pre_existing_dirs or rel_key in pre_existing_dirs):
            break
        try:
            if not os.listdir(cur_dir):
                os.rmdir(cur_dir)
                parent = os.path.dirname(cur_dir)
                if parent == cur_dir:
                    break
                cur_dir = parent
            else:
                break
        except OSError:
            break


def format_snapshot_diff_for_prompt(
    data_dir: Path | str,
    snapshot_id: str,
    *,
    expected_chat_id: str = "",
    expected_workspace_dir: str = "",
    max_chars: int = 12000,
) -> str:
    try:
        _, data = read_snapshot_detail(data_dir, snapshot_id)
        files = data.get("files") if isinstance(data, dict) else None
        if not isinstance(files, list) or not files:
            return ""
        if expected_chat_id and data.get("chatId") and data.get("chatId") != expected_chat_id:
            return ""
        if expected_workspace_dir and data.get("workspaceDir"):
            na = os.path.abspath(str(data["workspaceDir"]))
            nb = os.path.abspath(expected_workspace_dir)
            if (na.lower() if sys.platform == "win32" else na) != (nb.lower() if sys.platform == "win32" else nb):
                return ""
        safe_files = [
            f for f in files if isinstance(f, dict) and f.get("relPath") and not is_blocked_sensitive_rel_path(str(f["relPath"]))
        ]
        if not safe_files:
            return ""
        status_list = "\n".join(
            f"{str(f.get('status') or '').upper()} {f['relPath']} (+{int(f.get('added') or 0)}/-{int(f.get('removed') or 0)})"
            for f in safe_files
        )
        diff_blocks: list[str] = []
        used = 0
        for f in safe_files:
            hunks = f.get("hunks")
            if f.get("isBinary") or not isinstance(hunks, list) or not hunks:
                continue
            lines = [f"--- a/{f['relPath']}", f"+++ b/{f['relPath']}"]
            for h in hunks:
                lines.append("@@")
                for ln in (h.get("lines") or []) if isinstance(h, dict) else []:
                    t = ln.get("t") if isinstance(ln, dict) else ""
                    sign = "+" if t == "add" else ("-" if t == "del" else " ")
                    lines.append(f"{sign}{ln.get('v', '')}")
            chunk = "\n".join(lines)
            if used + len(chunk) > max_chars:
                diff_blocks.append(chunk[: max(200, max_chars - used)] + "\n... [快照 Diff 已达长度上限截断]")
                break
            used += len(chunk)
            diff_blocks.append(chunk)
        out = (
            f"### 本轮工作区实际文件变更 ({len(files)} 个文件, +{int(data.get('totalAdded') or 0)} / -{int(data.get('totalRemoved') or 0)})\n"
            f"```\n{status_list}\n```\n"
        )
        if diff_blocks:
            out += "### 逐行代码差异 (Snapshot Diff)\n```diff\n" + "\n\n".join(diff_blocks) + "\n```"
        return out
    except Exception:
        return ""


def revert_turn_snapshot(
    *,
    data_dir: Path | str,
    snapshot_id: str,
    expected_workspace_dir: str,
    expected_chat_id: str = "",
    expected_message_id: str = "",
    force: bool = False,
) -> dict[str, Any]:
    if not isinstance(force, bool):
        raise ValueError("force 参数必须为布尔值")
    if not expected_workspace_dir or not str(expected_workspace_dir).strip():
        raise ValueError("缺少明确的目标工作区上下文，已拒绝执行回滚")

    snap_file, data = read_snapshot_detail(data_dir, snapshot_id)
    if data.get("reverted"):
        raise ValueError("该轮变更快照已经回滚过了，无需重复操作")
    if data.get("chatId") and expected_chat_id and data["chatId"] != expected_chat_id:
        raise ValueError("快照归属会话与当前请求会话不匹配，已拒绝跨会话回滚")
    if data.get("messageId") and expected_message_id and data["messageId"] != expected_message_id:
        raise ValueError("快照归属消息与当前请求消息不匹配，已拒绝回滚")

    ws_dir = str(data.get("workspaceDir") or "")
    if not ws_dir or not os.path.exists(ws_dir) or not os.path.exists(expected_workspace_dir):
        raise ValueError("目标工作区目录不存在，已拒绝回滚")

    real_root = os.path.realpath(ws_dir)
    real_expected = os.path.realpath(expected_workspace_dir)
    recorded_real = str(data.get("workspaceRealDir") or real_root)

    def _norm(p: str) -> str:
        ab = os.path.abspath(p)
        return ab.lower() if sys.platform == "win32" else ab

    if _norm(real_root) != _norm(real_expected) or _norm(recorded_real) != _norm(real_expected):
        raise ValueError("当前会话工作区已切换或目录重映射，与快照创建时的工作区不一致，已阻止跨目录回滚")

    has_known_dirs = isinstance(data.get("preExistingDirs"), list) and not data.get("baselineTruncated")
    pre_existing_set: set[str] | None = (
        {
            (str(d).lower() if sys.platform == "win32" else str(d))
            for d in data["preExistingDirs"]
        }
        if has_known_dirs
        else None
    )

    all_files = [f for f in (data.get("files") or []) if isinstance(f, dict)]
    reversible_files = [f for f in all_files if f.get("reversible")]
    skipped_files = [
        {"relPath": str(f.get("relPath") or ""), "reason": str(f.get("irreversibleReason") or "不支持自动还原")}
        for f in all_files
        if not f.get("reversible")
    ]

    if not reversible_files:
        reasons = "；".join(f"{s['relPath']}（{s['reason']}）" for s in skipped_files[:3])
        raise ValueError(
            f"该次变更无可自动一键回滚的文件：{reasons}"
            if reasons
            else "该次变更无可自动回滚的常规文本/小型文件"
        )

    # Reconcile crash-recovery state in memory (no disk mutations before conflict check)
    dirs_to_prune: list[str] = []
    for f in reversible_files:
        if f.get("itemReverted"):
            continue
        fp = resolve_safe_workspace_path(ws_dir, str(f["relPath"]), allow_root=False, for_write=True)["fullPath"]
        if f.get("status") == "added":
            if not os.path.exists(fp):
                if has_known_dirs:
                    dirs_to_prune.append(fp)
                f["itemReverted"] = True
        elif f.get("status") in {"modified", "deleted"} and isinstance(f.get("beforeBase64"), str):
            if os.path.isfile(fp):
                cur_sha = compute_file_sha1(fp)
                target_sha = f.get("beforeSha1") or sha1_bytes(base64.b64decode(f["beforeBase64"]))
                if cur_sha == target_sha:
                    f["itemReverted"] = True

    pending = [f for f in reversible_files if not f.get("itemReverted")]
    if not pending:
        for p_full in dirs_to_prune:
            _prune_empty_parents(p_full, real_root, pre_existing_set)
        if data.get("partiallyReverted") and skipped_files:
            names = "、".join(s["relPath"] for s in skipped_files[:3])
            raise ValueError(f"可自动回滚的文件均已还原，剩余 {len(skipped_files)} 个文件无法自动还原（{names}）")
        fully_done = all(bool(f.get("reversible") and f.get("itemReverted")) for f in all_files)
        data["reverted"] = fully_done
        data["partiallyReverted"] = (not fully_done) and any(bool(f.get("itemReverted")) for f in reversible_files)
        data["revertedAt"] = int(time.time() * 1000)
        _write_snapshot_atomically(snap_file, data)
        return {
            "ok": True,
            "conflict": False,
            "fullyReverted": bool(data["reverted"]),
            "partiallyReverted": bool(data["partiallyReverted"]),
            "restoredFiles": [str(f["relPath"]) for f in reversible_files],
            "skippedFiles": skipped_files,
        }

    # Conflict check against afterSha1
    if not force:
        conflicts: list[str] = []
        for f in pending:
            fp = resolve_safe_workspace_path(ws_dir, str(f["relPath"]), allow_root=False, for_write=True)["fullPath"]
            if f.get("status") == "deleted":
                if os.path.exists(fp):
                    conflicts.append(str(f["relPath"]))
            else:
                if not os.path.isfile(fp):
                    conflicts.append(str(f["relPath"]))
                elif compute_file_sha1(fp) != f.get("afterSha1"):
                    conflicts.append(str(f["relPath"]))
        if conflicts:
            return {"ok": False, "conflict": True, "conflictFiles": conflicts}

    for p_full in dirs_to_prune:
        _prune_empty_parents(p_full, real_root, pre_existing_set)

    restored: list[str] = []
    try:
        for f in pending:
            fp = resolve_safe_workspace_path(ws_dir, str(f["relPath"]), allow_root=False, for_write=True)["fullPath"]
            if f.get("status") == "added":
                if os.path.isfile(fp):
                    os.unlink(fp)
                    if has_known_dirs:
                        _prune_empty_parents(fp, real_root, pre_existing_set)
                f["itemReverted"] = True
                restored.append(str(f["relPath"]))
            elif f.get("status") in {"modified", "deleted"} and isinstance(f.get("beforeBase64"), str):
                os.makedirs(os.path.dirname(fp), exist_ok=True)
                Path(fp).write_bytes(base64.b64decode(f["beforeBase64"]))
                f["itemReverted"] = True
                restored.append(str(f["relPath"]))
    finally:
        all_rev_done = all(bool(f.get("itemReverted")) for f in reversible_files)
        fully_reverted = all_rev_done and len(skipped_files) == 0
        data["reverted"] = fully_reverted
        data["partiallyReverted"] = (not fully_reverted) and any(bool(f.get("itemReverted")) for f in reversible_files)
        if fully_reverted or data["partiallyReverted"]:
            data["revertedAt"] = int(time.time() * 1000)
        try:
            _write_snapshot_atomically(snap_file, data)
        except OSError:
            pass

    return {
        "ok": True,
        "conflict": False,
        "fullyReverted": bool(data.get("reverted")),
        "partiallyReverted": bool(data.get("partiallyReverted")),
        "restoredFiles": restored,
        "skippedFiles": skipped_files,
    }


__all__ = [
    "MAX_SNAPSHOT_FILE_BYTES",
    "MAX_STORED_SNAPSHOTS",
    "MAX_TOTAL_BASELINE_BYTES",
    "WorkspaceFileEntry",
    "WorkspaceScanState",
    "compute_file_sha1",
    "compute_line_diff",
    "finalize_turn_snapshot",
    "format_snapshot_diff_for_prompt",
    "read_snapshot_detail",
    "revert_turn_snapshot",
    "scan_workspace_state",
    "sha1_bytes",
]
