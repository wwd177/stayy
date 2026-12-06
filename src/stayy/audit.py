"""Structured, redacted, append-only security audit logger with safe rotation and move coalescing."""

from __future__ import annotations

import json
import logging
import math
import os
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .auth import (
    _lstat_dir_state,
    _lstat_file_state,
    _open_private_temp_fd,
    _open_verified_regular_fd_readonly,
    restrict_directory_to_current_user,
    restrict_directory_to_current_user_with_id,
    restrict_file_to_current_user,
    verify_file_acl_current_user,
    verify_handle_acl_current_user,
)

_DEFAULT_RESTRICT_DIR_FN = restrict_directory_to_current_user


def _stat_or_none(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None

logger = logging.getLogger(__name__)

# Strict field whitelist for `details` — free-text prompts, clipboard bodies, tokens, cookies,
# pairing codes, and arbitrary filesystem paths MUST NEVER be accepted here.
ALLOWED_DETAIL_KEYS: frozenset[str] = frozenset(
    {
        "action",
        "monitor_id",
        "key",
        "char_count",
        "byte_len",
        "rel_path",
        "capability",
        "enabled",
        "auth_epoch",
        "closed_clients",
        "matched_clients",
        "cleanup_ok",
        "clicks_completed",
        "target_sid",
        "move_count",
        "window_sec",
        "reason",
        "store",
        "status",
        "mode",
        "task_id",
        "run_id",
        "exit_code",
        "path_count",
        "commit_sha",
        "killed_tasks",
        "term_id",
        "hwnd",
        "ok",
        "error_code",
        "q_len",
    }
)


_WIN_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


def _sanitize_str(value: Any, max_len: int = 160) -> str:
    raw = str(value or "")
    cleaned_chars: list[str] = []
    for ch in raw:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            if ch in {"\t", "\r", "\n"}:
                cleaned_chars.append(" ")
            continue
        cleaned_chars.append(ch)
    return "".join(cleaned_chars).strip()[:max_len]


def _sanitize_rel_path(value: Any, max_len: int = 160) -> str:
    """Allow only safe workspace-relative paths (reject NUL, control chars, drive/root prefixes, and `..`)."""
    if not isinstance(value, str):
        return ""
    if "\x00" in value or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return ""
    full = value.strip()
    if not full:
        return ""
    if full.startswith(("/", "\\")) or _WIN_DRIVE_PREFIX_RE.match(full):
        return ""
    full_parts = [p for p in re.split(r"[/\\]+", full) if p]
    if not full_parts or any(p == ".." for p in full_parts):
        return ""
    s = full[:max_len].strip()
    if not s:
        return ""
    parts = [p for p in re.split(r"[/\\]+", s) if p]
    if not parts or any(p == ".." for p in parts):
        return ""
    return s


def _sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(details, dict):
        return {}
    out: dict[str, Any] = {}
    for k, v in details.items():
        if k not in ALLOWED_DETAIL_KEYS or v is None:
            continue
        if isinstance(v, bool):
            out[k] = v
        elif isinstance(v, int):
            out[k] = v
        elif isinstance(v, float):
            if math.isfinite(v):
                out[k] = round(v, 3)
        elif isinstance(v, str):
            if k == "rel_path":
                s = _sanitize_rel_path(v, max_len=160)
                if s:
                    out[k] = s
            elif k == "reason":
                s = _sanitize_str(v, max_len=80)
                if s and not s.startswith(("{", "[")):
                    out[k] = s
            else:
                s = _sanitize_str(v, max_len=160)
                if s:
                    out[k] = s
        # Drop containers (dict/list/tuple/set) and non-scalar objects instead of stringifying nested secrets.
    return out


class AuditLogger:
    """Thread-safe JSONL audit logger with strict field allowlisting, ACLs, and size rotation.

    Single-writer assumption: production runtime enforces a single process owning each `runtime_dir`
    via `launcher.py`'s Windows single-instance `CreateMutexW` lock.
    """

    DEFAULT_MAX_BYTES = 2 * 1024 * 1024
    MOVE_FLUSH_COUNT = 50
    MOVE_FLUSH_INTERVAL_SEC = 10.0
    MAX_MOVE_BUCKETS = 128
    OVERFLOW_MOVE_KEY: tuple[str, str, str, str] = ("", "", "overflow", "all")

    def __init__(
        self,
        runtime_dir: Path | None,
        *,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        self.runtime_dir = runtime_dir
        self.log_path: Path | None = (runtime_dir / "audit.jsonl") if runtime_dir is not None else None
        self.backup_path: Path | None = (runtime_dir / "audit.jsonl.1") if runtime_dir is not None else None
        self.max_bytes = max(1024, int(max_bytes))
        self._lock = threading.Lock()
        self._dir_acl_done = False
        self._dir_id: tuple[int, int] | None = None
        self._file_acl_done = False
        self._log_file_id: tuple[int, int] | None = None
        self._backup_file_id: tuple[int, int] | None = None
        try:
            has_bak = self.backup_path is not None and _stat_or_none(self.backup_path) is not None
        except OSError:
            has_bak = True
        self._backup_acl_pending: bool = has_bak
        self.last_write_error: str = ""
        self.last_record_written: bool = True
        self.write_error_count: int = 0
        self.rotation_error_count: int = 0
        self._move_retry_after_mono: float = 0.0
        self._move_last_error: str = ""
        self._move_agg: dict[tuple[str, str, str, str], dict[str, Any]] = {}

    def _ensure_dir_acl_locked(self) -> None:
        if self.runtime_dir is None:
            return
        dir_state = _lstat_dir_state(self.runtime_dir)
        if dir_state == "invalid":
            self._dir_id = None
            self._dir_acl_done = False
            raise OSError(f"Refusing symlink or non-directory audit runtime_dir ({self.runtime_dir})")
        st_before = _stat_or_none(self.runtime_dir) if dir_state == "dir" else None
        before_id = (int(st_before.st_dev), int(st_before.st_ino)) if st_before is not None else None
        if self._dir_acl_done and before_id is not None and before_id == self._dir_id:
            return
        self._dir_acl_done = False
        if restrict_directory_to_current_user is _DEFAULT_RESTRICT_DIR_FN:
            ok_dir, dir_info, applied_id = restrict_directory_to_current_user_with_id(self.runtime_dir)
        else:
            res = restrict_directory_to_current_user(self.runtime_dir)
            if isinstance(res, tuple) and len(res) == 3:
                ok_dir, dir_info, applied_id = res
            else:
                ok_dir, dir_info = res
                applied_id = None
        if not ok_dir:
            self._dir_id = None
            self._dir_acl_done = False
            raise OSError(f"Failed to restrict audit directory ACL ({self.runtime_dir}): {dir_info}")
        st_after = _stat_or_none(self.runtime_dir)
        if st_after is None or _lstat_dir_state(self.runtime_dir) != "dir":
            self._dir_id = None
            self._dir_acl_done = False
            raise OSError(f"Audit directory missing or invalid after ACL verification ({self.runtime_dir})")
        after_id = (int(st_after.st_dev), int(st_after.st_ino))
        if applied_id is not None:
            if after_id != applied_id:
                self._dir_id = None
                self._dir_acl_done = False
                raise OSError(
                    f"Audit directory replaced concurrently during ACL verification ({self.runtime_dir})"
                )
            self._dir_id = applied_id
            self._dir_acl_done = True
            return
        # Unbound 2-tuple helper callbacks do not prove object identity; allow single pass without caching.
        self._dir_id = None
        self._dir_acl_done = False

    def _ensure_backup_acl_locked(self) -> None:
        if self.backup_path is None:
            return
        bak_state = _lstat_file_state(self.backup_path)
        if bak_state == "missing":
            self._backup_file_id = None
            self._backup_acl_pending = False
            return
        if bak_state != "regular":
            self._backup_acl_pending = True
            self._backup_file_id = None
            raise OSError(f"Refusing non-regular or symlink audit backup ({self.backup_path})")
        st_bak = self.backup_path.stat()
        cur_bak_id = (int(st_bak.st_dev), int(st_bak.st_ino))
        acl_ok = False
        if not self._backup_acl_pending and self._backup_file_id == cur_bak_id:
            acl_ok, _ = verify_file_acl_current_user(self.backup_path)
        if not acl_ok:
            ok_bak, bak_info = restrict_file_to_current_user(self.backup_path)
            if not ok_bak:
                self._backup_acl_pending = True
                self._backup_file_id = None
                raise OSError(f"Failed to restrict audit backup ACL ({self.backup_path}): {bak_info}")
            st_after = self.backup_path.stat()
            after_id = (int(st_after.st_dev), int(st_after.st_ino))
            if after_id != cur_bak_id:
                self._backup_acl_pending = True
                self._backup_file_id = None
                raise OSError(f"Audit backup replaced concurrently during ACL verification ({self.backup_path})")
            self._backup_file_id = after_id
            self._backup_acl_pending = False

    def _create_empty_log_if_missing_locked(self) -> None:
        if self.log_path is None:
            return
        log_state = _lstat_file_state(self.log_path)
        if log_state == "regular":
            return
        if log_state == "invalid":
            raise OSError(f"Refusing non-regular or symlink audit log target ({self.log_path})")
        try:
            fd = _open_private_temp_fd(self.log_path)
        except FileExistsError:
            return
        created_id: tuple[int, int] | None = None
        try:
            st_fd = os.fstat(fd)
            created_id = (int(st_fd.st_dev), int(st_fd.st_ino))
        finally:
            os.close(fd)
        try:
            ok_log, log_info = restrict_file_to_current_user(self.log_path)
            if not ok_log:
                raise OSError(f"Failed to restrict audit log ACL ({self.log_path}): {log_info}")
        except Exception:
            try:
                st_cur = _stat_or_none(self.log_path)
                cur_id = (int(st_cur.st_dev), int(st_cur.st_ino)) if st_cur is not None else None
                if (
                    st_cur is not None
                    and created_id is not None
                    and cur_id == created_id
                    and st_cur.st_size == 0
                ):
                    self.log_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def _rotate_if_needed_locked(self) -> None:
        if self.log_path is None or self.backup_path is None:
            return
        try:
            st_cur = _stat_or_none(self.log_path)
            if st_cur is None or st_cur.st_size < self.max_bytes:
                return
            os.replace(self.log_path, self.backup_path)
            self._file_acl_done = False
            self._log_file_id = None
            self._backup_acl_pending = True
            self._backup_file_id = None
            self._ensure_backup_acl_locked()
        except OSError:
            self.rotation_error_count += 1
            raise

    def _write_record_locked(
        self,
        event: str,
        *,
        actor_ip: str = "",
        session_id: str = "",
        device_label: str = "",
        details: dict[str, Any] | None = None,
    ) -> bool:
        # Accounting: `rotation_error_count` is a subset of `write_error_count` triggered during rotation;
        # ACL verification protects against other local accounts under the single-owner runtime assumption.
        if self.log_path is None:
            return True
        try:
            clean_event = _sanitize_str(event, max_len=64) or "unknown"
            now_unix = int(time.time())
            ts_iso = datetime.fromtimestamp(now_unix, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            entry = {
                "ts": now_unix,
                "ts_iso": ts_iso,
                "event": clean_event,
                "actor_ip": _sanitize_str(actor_ip, max_len=64),
                "session_id": _sanitize_str(session_id, max_len=40),
                "device_label": _sanitize_str(device_label, max_len=48),
                "details": _sanitize_details(details),
            }
            line = json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n"
            self._ensure_dir_acl_locked()
            self._ensure_backup_acl_locked()
            self._rotate_if_needed_locked()
            self._create_empty_log_if_missing_locked()
            with self.log_path.open("a", encoding="utf-8", newline="\n") as fh:
                fd_st = os.fstat(fh.fileno())
                fd_id = (int(fd_st.st_dev), int(fd_st.st_ino))
                acl_cached_ok = self._file_acl_done and (self._log_file_id == fd_id)
                handle_acl_ok = verify_handle_acl_current_user(fh.fileno())[0] if acl_cached_ok else False
                if not acl_cached_ok or not handle_acl_ok:
                    ok_log, log_info = restrict_file_to_current_user(self.log_path)
                    if not ok_log:
                        self._file_acl_done = False
                        self._log_file_id = None
                        raise OSError(f"Failed to restrict audit log ACL ({self.log_path}): {log_info}")
                    ok_hdl, hdl_info = verify_handle_acl_current_user(fh.fileno())
                    if not ok_hdl:
                        self._file_acl_done = False
                        self._log_file_id = None
                        raise OSError(f"Failed to verify audit log handle ACL ({self.log_path}): {hdl_info}")
                # Unconditionally verify live path identity before every write
                path_st = self.log_path.stat()
                path_id = (int(path_st.st_dev), int(path_st.st_ino))
                if path_id != fd_id:
                    self._file_acl_done = False
                    self._log_file_id = None
                    raise OSError(
                        f"Audit log replaced concurrently during ACL verification ({self.log_path})"
                    )
                self._log_file_id = fd_id
                self._file_acl_done = True
                fh.write(line)
                fh.flush()
            self.last_write_error = ""
            return True
        except (OSError, TypeError, ValueError) as exc:
            self.last_write_error = str(exc)
            self.write_error_count += 1
            logger.warning("Audit log write/rotation aborted (%s): %s", self.log_path, exc)
            return False

    def _flush_single_move_locked(self, key: tuple[str, str, str, str], *, now_mono: float) -> bool:
        st = self._move_agg.get(key)
        if st is None:
            return True
        cnt = int(st.get("count") or 0)
        if cnt <= 0:
            self._move_agg.pop(key, None)
            return True
        ip, sid, label, mon_id = key
        win = max(0.0, round(float(st.get("last_mono", now_mono)) - float(st.get("first_mono", now_mono)), 2))
        ok_item = self._write_record_locked(
            "desktop_move_summary",
            actor_ip=ip,
            session_id=sid,
            device_label=label,
            details={
                "action": "move",
                "monitor_id": mon_id,
                "move_count": cnt,
                "window_sec": win,
            },
        )
        if ok_item:
            self._move_agg.pop(key, None)
            return True
        return False

    def _flush_moves_locked(
        self,
        *,
        only_expired: bool = False,
        now_mono: float | None = None,
        respect_backoff: bool = False,
    ) -> bool:
        if not self._move_agg:
            return True
        now = time.monotonic() if now_mono is None else float(now_mono)
        if respect_backoff and now < self._move_retry_after_mono:
            return False
        all_ok = True
        flushed_any = False
        first_err = ""
        for k, st in list(self._move_agg.items()):
            if only_expired and ((now - float(st["first_mono"])) < self.MOVE_FLUSH_INTERVAL_SEC):
                continue
            self.last_write_error = ""
            if not self._flush_single_move_locked(k, now_mono=now):
                all_ok = False
                if not first_err and self.last_write_error:
                    first_err = self.last_write_error
                if respect_backoff:
                    break
            else:
                flushed_any = True
        if all_ok:
            if flushed_any or not self._move_agg:
                self._move_retry_after_mono = 0.0
            if not self._move_agg:
                self._move_last_error = ""
        else:
            self._move_retry_after_mono = now + self.MOVE_FLUSH_INTERVAL_SEC
            eff_err = first_err or "move_flush_failed"
            self.last_write_error = eff_err
            self._move_last_error = eff_err
        return all_ok

    def record_detailed(
        self,
        event: str,
        *,
        actor_ip: str = "",
        session_id: str = "",
        device_label: str = "",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record an audit event and manage move-summary backlog recovery.

        During retry backoff (`now < _move_retry_after_mono`), move-only storms and failing
        writes keep the backoff window and isolate `_move_last_error` from transient normal-write
        errors; a successful normal record write acts as a recovery probe that resets backoff and
        immediately flushes expired move summaries.
        """
        with self._lock:
            now = time.monotonic()
            if now < self._move_retry_after_mono:
                rec_ok = self._write_record_locked(
                    event,
                    actor_ip=actor_ip,
                    session_id=session_id,
                    device_label=device_label,
                    details=details,
                )
                rec_err = self.last_write_error if not rec_ok else ""
                self.last_record_written = bool(rec_ok)
                if rec_ok:
                    self._move_retry_after_mono = 0.0
                    flush_ok = self._flush_moves_locked(
                        only_expired=True, now_mono=now, respect_backoff=True
                    )
                    flush_err = (self._move_last_error or self.last_write_error) if not flush_ok else ""
                    first_error = flush_err
                    backlog_error = flush_err
                else:
                    flush_ok = not bool(self._move_agg)
                    backlog_error = self._move_last_error if not flush_ok else ""
                    if not flush_ok and not backlog_error:
                        backlog_error = "move_backlog_retry_backoff"
                    first_error = rec_err or backlog_error
                if not (flush_ok and rec_ok) and first_error:
                    self.last_write_error = first_error
                return {
                    "ok": bool(flush_ok and rec_ok),
                    "flush_ok": bool(flush_ok),
                    "record_written": bool(rec_ok),
                    "first_error": first_error,
                    "backlog_error": backlog_error,
                }

            flush_ok = self._flush_moves_locked(only_expired=True, now_mono=now, respect_backoff=True)
            flush_err = self.last_write_error if not flush_ok else ""
            rec_ok = self._write_record_locked(
                event,
                actor_ip=actor_ip,
                session_id=session_id,
                device_label=device_label,
                details=details,
            )
            rec_err = self.last_write_error if not rec_ok else ""
            self.last_record_written = bool(rec_ok)
            first_error = flush_err or rec_err
            if not (flush_ok and rec_ok) and first_error:
                self.last_write_error = first_error
            return {
                "ok": bool(flush_ok and rec_ok),
                "flush_ok": bool(flush_ok),
                "record_written": bool(rec_ok),
                "first_error": first_error,
                "backlog_error": flush_err,
            }

    def record(
        self,
        event: str,
        *,
        actor_ip: str = "",
        session_id: str = "",
        device_label: str = "",
        details: dict[str, Any] | None = None,
    ) -> bool:
        """Append one strictly allowlisted and sanitized audit event."""
        return bool(
            self.record_detailed(
                event,
                actor_ip=actor_ip,
                session_id=session_id,
                device_label=device_label,
                details=details,
            )["ok"]
        )

    def record_desktop_move(
        self,
        *,
        actor_ip: str = "",
        session_id: str = "",
        device_label: str = "",
        monitor_id: str = "all",
    ) -> bool:
        """Coalesce high-frequency cursor moves into <= 128 bounded buckets with backoff on write failures."""
        key = (
            _sanitize_str(actor_ip, max_len=64),
            _sanitize_str(session_id, max_len=40),
            _sanitize_str(device_label, max_len=48),
            _sanitize_str(monitor_id, max_len=16) or "all",
        )
        with self._lock:
            now = time.monotonic()
            flush_exp_ok = self._flush_moves_locked(only_expired=True, now_mono=now, respect_backoff=True)
            exp_err = (self._move_last_error or "move_backlog_retry_backoff") if not flush_exp_ok else ""
            backpressure_ok = True
            bp_err = ""
            st = self._move_agg.get(key)
            if st is None:
                overflow_key = self.OVERFLOW_MOVE_KEY
                if key != overflow_key and len(self._move_agg) >= (self.MAX_MOVE_BUCKETS - 1):
                    if now >= self._move_retry_after_mono:
                        backpressure_ok = self._flush_moves_locked(
                            only_expired=False, now_mono=now, respect_backoff=True
                        )
                        if not backpressure_ok:
                            bp_err = self._move_last_error or "move_flush_failed"
                    else:
                        backpressure_ok = False
                        bp_err = self._move_last_error or "move_backlog_retry_backoff"
                if key not in self._move_agg and len(self._move_agg) >= (self.MAX_MOVE_BUCKETS - 1):
                    key = overflow_key
                    st = self._move_agg.get(key)
                if st is None:
                    st = {"count": 0, "first_mono": now, "last_mono": now}
                    self._move_agg[key] = st
            st["count"] = int(st["count"]) + 1
            st["last_mono"] = now
            flush_cur_ok = True
            cur_err = ""
            if int(st["count"]) >= self.MOVE_FLUSH_COUNT or (now - float(st["first_mono"])) >= self.MOVE_FLUSH_INTERVAL_SEC:
                if now < self._move_retry_after_mono:
                    flush_cur_ok = False
                    cur_err = self._move_last_error or "move_backlog_retry_backoff"
                else:
                    self.last_write_error = ""
                    flush_cur_ok = self._flush_single_move_locked(key, now_mono=now)
                    if not flush_cur_ok:
                        cur_err = self.last_write_error or "move_flush_failed"
                        self._move_last_error = cur_err
                        self._move_retry_after_mono = now + self.MOVE_FLUSH_INTERVAL_SEC
                    else:
                        self._move_retry_after_mono = 0.0
                        if not self._move_agg:
                            self._move_last_error = ""
            all_ok = bool(flush_exp_ok and backpressure_ok and flush_cur_ok)
            first_error = exp_err or bp_err or cur_err
            if not all_ok and first_error:
                self.last_write_error = first_error
            return all_ok

    def flush_expired(self) -> bool:
        """Flush expired coalesced move summaries when otherwise idle."""
        with self._lock:
            return self._flush_moves_locked(only_expired=True, respect_backoff=True)

    def flush(self) -> bool:
        """Flush all pending coalesced move summaries immediately."""
        with self._lock:
            return self._flush_moves_locked(only_expired=False, respect_backoff=False)

    @staticmethod
    def _read_tail_lines(path: Path, max_bytes: int = 262144) -> list[str]:
        """Read complete LF-terminated JSONL lines from the tail of `path` within a strict `max_bytes` application budget.

        Disables Python-level buffering (`buffering=0`) so each `read()` requests at most the remaining
        budget and total application bytes read never exceed `max_bytes`; returns only complete lines
        explicitly terminated by `\n` (0x0A). When the file exceeds `max_bytes`, uses the leading byte
        as the LF delimiter probe and scans the remaining `max_bytes - 1` byte window (returning `[]` if no
        complete LF-terminated line fits within budget).
        """
        if max_bytes <= 0 or _lstat_file_state(path) != "regular":
            return []
        try:
            fd = _open_verified_regular_fd_readonly(path, allow_fix_acl=False)
        except OSError:
            if _lstat_file_state(path) != "regular":
                return []
            try:
                fd = _open_verified_regular_fd_readonly(path, allow_fix_acl=True)
            except OSError as exc:
                logger.warning("Refusing to read audit log with unverified ACL/type (%s): %s", path, exc)
                return []

        def _read_exact_budget(file_obj: Any, budget: int) -> bytes:
            buf = bytearray()
            while len(buf) < budget:
                chunk = file_obj.read(budget - len(buf))
                if not chunk:
                    break
                buf.extend(chunk)
            return bytes(buf)

        try:
            with os.fdopen(fd, "rb", buffering=0) as fh:
                sz = os.fstat(fh.fileno()).st_size
                if sz > max_bytes:
                    if max_bytes <= 1:
                        return []
                    start_pos = sz - max_bytes
                    fh.seek(start_pos)
                    raw_budget = _read_exact_budget(fh, max_bytes)
                    if not raw_budget:
                        return []
                    prev_byte = raw_budget[:1]
                    raw = raw_budget[1:]
                    if prev_byte != b"\n":
                        # Drop partial leading line unless the probed byte at start_pos was LF
                        nl = raw.find(b"\n")
                        if nl < 0:
                            return []
                        raw = raw[nl + 1 :]
                else:
                    raw = _read_exact_budget(fh, sz)
            # Split strictly on JSONL ASCII newline (0x0A) and drop any unterminated trailing fragment.
            lines: list[str] = []
            for raw_ln in raw.split(b"\n")[:-1]:
                stripped_b = raw_ln.rstrip(b"\r")
                if not stripped_b:
                    continue
                dec_ln = stripped_b.decode("utf-8", errors="replace")
                if dec_ln.strip():
                    lines.append(dec_ln)
            return lines
        except OSError:
            return []

    def tail(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return up to `limit` (clamped 1..200) latest audit entries, newest first."""
        n = max(1, min(200, int(limit)))
        with self._lock:
            self._flush_moves_locked(only_expired=False, respect_backoff=False)
            lines: list[str] = []
            if self.log_path is not None and _lstat_file_state(self.log_path) == "regular":
                lines = self._read_tail_lines(self.log_path)
            if (
                len(lines) < n
                and self.backup_path is not None
                and _lstat_file_state(self.backup_path) == "regular"
            ):
                older = self._read_tail_lines(self.backup_path)
                lines = older + lines
        out: list[dict[str, Any]] = []
        for raw in reversed(lines):
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    out.append(obj)
                    if len(out) >= n:
                        break
            except Exception:
                continue
        return out
