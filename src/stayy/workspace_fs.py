"""Cross-platform workspace file browsing, search, safe media validation, and read-only Git inspection."""

from __future__ import annotations

import codecs
import contextlib
import logging
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from .tunnel_utils import sanitized_stayy_subprocess_env

logger = logging.getLogger(__name__)
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

ALLOWED_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"}
MAX_SEND_IMAGE_BYTES = 20 * 1024 * 1024
MAX_SEND_FILE_BYTES = 100 * 1024 * 1024
SENSITIVE_FILENAMES = {
    ".env",
    ".env.local",
    ".env.production",
    "agents.local.json",
    "admin.json",
    "beacon_state.json",
    "auth_state.json",
    ".auth_epoch_hwm",
    ".auth_state.initialized",
    ".auth_rotation_pending",
    "audit.jsonl",
    ".continuation_map.json",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "auth.json",
    "passkey.json",
    "cookies.sqlite",
    "credentials.json",
}
SENSITIVE_KEY_SUFFIXES = {".pem", ".key", ".p12", ".pfx"}


def is_sensitive_path(path_or_rel: Path | str) -> bool:
    """Return True when filename, parent dir, or suffix matches credentials, private keys, or Stayy runtime secrets."""
    p = Path(str(path_or_rel))
    if any(part.strip().lower() in {".runtime", ".git"} for part in p.parts):
        return True
    name_low = p.name.strip().lower()
    if not name_low:
        return False
    if name_low in SENSITIVE_FILENAMES or name_low.startswith(".env"):
        return True
    return Path(name_low).suffix in SENSITIVE_KEY_SUFFIXES

HIDDEN_DIR_SKIP = {
    ".git",
    ".runtime",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
}

MODEL_ALIASES: dict[str, str] = {
    "fast": "claude-sonnet-5-5-low",
    "balanced": "claude-sonnet-5-5-medium",
    "smart": "claude-opus-5-5-medium",
    "opus": "claude-opus-5-5-medium",
    "sonnet": "claude-sonnet-5-5-medium",
    "gemini": "gemini-4-neon-medium",
    "flash": "gemini-3.8-flash-medium",
}


def sanitize_filename(name: str) -> str:
    """Keep a safe basename without path traversal characters."""
    base = Path(name or "file.bin").name
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", base).strip(" .")
    return (cleaned or "file.bin")[:120]


def is_safe_outbound_file(path: Path, *, image_only: bool = False) -> bool:
    """Block sensitive credential files and enforce extension / size limits."""
    try:
        resolved = path.resolve()
        if not resolved.is_file():
            return False
        name_low = resolved.name.lower()
        if is_sensitive_path(resolved):
            logger.warning("Blocked sending sensitive file: %s", resolved)
            return False
        size = resolved.stat().st_size
        if image_only:
            if resolved.suffix.lower() not in ALLOWED_IMAGE_EXTS:
                return False
            return 0 < size <= MAX_SEND_IMAGE_BYTES
        return 0 < size <= MAX_SEND_FILE_BYTES
    except OSError:
        return False


def prune_inbox(inbox_dir: Path, keep: int = 35, prefix_only: str = "") -> None:
    if not inbox_dir.is_dir():
        return
    files = sorted(
        (
            p
            for p in inbox_dir.iterdir()
            if p.is_file() and (not prefix_only or p.name.startswith(prefix_only))
        ),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for old in files[keep:]:
        try:
            old.unlink()
        except OSError:
            pass


def _resolve_inside_workspace(workspace: Path, rel_path: str) -> Path | None:
    """Resolve a relative path strictly inside `workspace`, preventing path traversal."""
    try:
        ws_root = workspace.resolve()
        clean_rel = (rel_path or "").strip().lstrip("/\\")
        target = (ws_root / clean_rel).resolve() if clean_rel else ws_root
        if target != ws_root and ws_root not in target.parents:
            return None
        return target
    except OSError:
        return None


_READONLY_GIT_EXTRA_STRIP_ENV_KEYS: tuple[str, ...] = (
    "GIT_EXEC_PATH",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "GIT_EDITOR",
    "VISUAL",
    "EDITOR",
    "GIT_PAGER",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_EXTERNAL_DIFF",
)


def _safe_readonly_git_env() -> dict[str, str]:
    env = sanitized_stayy_subprocess_env(extra_strip=_READONLY_GIT_EXTRA_STRIP_ENV_KEYS)
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _build_readonly_git_argv(*subargs: str) -> list[str]:
    return [
        "git",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "diff.external=",
        "-c",
        "core.pager=cat",
        "-c",
        "credential.helper=",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.mnemonicPrefix=false",
        *subargs,
    ]


def _unescape_git_c_quoted(token: str) -> str | None:
    if len(token) < 2 or not (token.startswith('"') and token.endswith('"')):
        return None
    inner = token[1:-1]
    out = bytearray()
    i = 0
    n = len(inner)
    simple_escapes = {
        "a": 7,
        "b": 8,
        "t": 9,
        "n": 10,
        "v": 11,
        "f": 12,
        "r": 13,
        '"': ord('"'),
        "\\": ord("\\"),
    }
    while i < n:
        ch = inner[i]
        if ch != "\\":
            out.extend(ch.encode("utf-8"))
            i += 1
            continue
        if i + 1 >= n:
            return None
        nxt = inner[i + 1]
        if nxt in simple_escapes:
            out.append(simple_escapes[nxt])
            i += 2
        elif "0" <= nxt <= "7":
            oct_str = inner[i + 1 : i + 4]
            if len(oct_str) != 3 or not all("0" <= c <= "7" for c in oct_str):
                return None
            val = int(oct_str, 8)
            if val > 255:
                return None
            out.append(val)
            i += 4
        else:
            return None
    return out.decode("utf-8", errors="surrogateescape")


def _parse_diff_git_header_paths(line: str) -> tuple[str, str] | None:
    """Strictly parse `diff --git a/<p1> b/<p2>`; return None (fail-closed) if ambiguous or malformed."""
    if not line.startswith("diff --git "):
        return None
    rest = line[len("diff --git ") :]
    if not rest:
        return None

    def _consume_quoted(text: str, start: int) -> tuple[str, int] | None:
        if start >= len(text) or text[start] != '"':
            return None
        i = start + 1
        while i < len(text):
            if text[i] == "\\":
                i += 2
                continue
            if text[i] == '"':
                decoded = _unescape_git_c_quoted(text[start : i + 1])
                if decoded is None:
                    return None
                return decoded, i + 1
            i += 1
        return None

    def _strip_prefix(raw_p: str, prefix: str) -> str | None:
        if not raw_p.startswith(prefix):
            return None
        clean = raw_p[len(prefix) :]
        if not clean or "\x00" in clean or clean.startswith("/"):
            return None
        return clean

    if rest.startswith('"'):
        first = _consume_quoted(rest, 0)
        if first is None:
            return None
        raw1, idx = first
        if idx >= len(rest) or rest[idx] != " ":
            return None
        second_part = rest[idx + 1 :]
        if second_part.startswith('"'):
            second = _consume_quoted(second_part, 0)
            if second is None or second[1] != len(second_part):
                return None
            raw2 = second[0]
        else:
            if '"' in second_part:
                return None
            raw2 = second_part
        p1 = _strip_prefix(raw1, "a/")
        p2 = _strip_prefix(raw2, "b/")
        return (p1, p2) if (p1 and p2) else None

    if rest.endswith('"') and ' "b/' in rest:
        split_at = rest.rfind(' "b/')
        raw1 = rest[:split_at]
        second_part = rest[split_at + 1 :]
        if '"' in raw1:
            return None
        second = _consume_quoted(second_part, 0)
        if second is None or second[1] != len(second_part):
            return None
        p1 = _strip_prefix(raw1, "a/")
        p2 = _strip_prefix(second[0], "b/")
        return (p1, p2) if (p1 and p2) else None

    if '"' in rest or not rest.startswith("a/"):
        return None
    candidates: list[tuple[str, str]] = []
    search_pos = 2
    while True:
        idx = rest.find(" b/", search_pos)
        if idx < 0:
            break
        p1 = _strip_prefix(rest[:idx], "a/")
        p2 = _strip_prefix(rest[idx + 1 :], "b/")
        if p1 and p2:
            candidates.append((p1, p2))
        search_pos = idx + 1
    if len(candidates) == 1:
        return candidates[0]
    if len(candidates) > 1:
        exact = [pair for pair in candidates if pair[0] == pair[1]]
        if len(exact) == 1:
            return exact[0]
    return None


def inspect_workspace_git(workspace: Path) -> dict[str, Any]:
    """Return branch name and changed/untracked files for `workspace` (like Termote / Claude Code UI)."""
    ws = workspace.resolve()
    if not ws.is_dir():
        return {"is_git": False, "branch": "", "changes": []}

    extra: dict[str, Any] = {"env": _safe_readonly_git_env()}
    if sys.platform == "win32":
        extra["creationflags"] = CREATE_NO_WINDOW
    try:
        branch_res = subprocess.run(
            _build_readonly_git_argv("rev-parse", "--abbrev-ref", "HEAD"),
            cwd=str(ws),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=4,
            **extra,
        )
        if branch_res.returncode != 0:
            inside_res = subprocess.run(
                _build_readonly_git_argv("rev-parse", "--is-inside-work-tree"),
                cwd=str(ws),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
                **extra,
            )
            if inside_res.returncode != 0 or (inside_res.stdout or "").strip().lower() != "true":
                return {"is_git": False, "branch": "", "changes": []}
            sym_res = subprocess.run(
                _build_readonly_git_argv("symbolic-ref", "--short", "HEAD"),
                cwd=str(ws),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
                **extra,
            )
            branch = (sym_res.stdout or "").strip() or "HEAD"
        else:
            branch = branch_res.stdout.strip()

        st_res = subprocess.run(
            _build_readonly_git_argv("-c", "core.quotepath=false", "status", "--porcelain=v1", "-uall"),
            cwd=str(ws),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            **extra,
        )
        changes: list[dict[str, Any]] = []
        for raw in (st_res.stdout or "").splitlines():
            if len(raw) < 4:
                continue
            xy = raw[:2]
            code = xy.strip() or "M"
            idx_st = xy[0]
            wt_st = xy[1]
            is_untracked = xy == "??"
            is_staged = idx_st not in {" ", "?", "!"}
            is_unstaged = (wt_st not in {" ", "!"}) or is_untracked
            rel = raw[3:].strip()
            if " -> " in rel:
                old_rel, new_rel = rel.split(" -> ", 1)
                old_rel = old_rel.strip().strip('"')
                new_rel = new_rel.strip().strip('"')
                if is_sensitive_path(old_rel) or is_sensitive_path(new_rel):
                    continue
                rel = new_rel
            else:
                rel = rel.strip('"')
                if is_sensitive_path(rel):
                    continue
            changes.append(
                {
                    "status": code,
                    "path": rel,
                    "index_status": idx_st,
                    "worktree_status": wt_st,
                    "staged": is_staged,
                    "unstaged": is_unstaged,
                    "untracked": is_untracked,
                }
            )
            if len(changes) >= 120:
                truncated = True
                break
        ahead = 0
        behind = 0
        try:
            ab_res = subprocess.run(
                _build_readonly_git_argv("rev-list", "--left-right", "--count", "@{u}...HEAD"),
                cwd=str(ws),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=2.5,
                **extra,
            )
            if ab_res.returncode == 0:
                parts = (ab_res.stdout or "").strip().split()
                if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                    behind = int(parts[0])
                    ahead = int(parts[1])
        except Exception:
            pass

        recent_commits: list[dict[str, str]] = []
        try:
            log_res = subprocess.run(
                _build_readonly_git_argv(
                    "-c",
                    "core.quotepath=false",
                    "log",
                    "-n",
                    "12",
                    "--format=%H%x1f%h%x1f%s%x1f%an%x1f%cr",
                ),
                cwd=str(ws),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3.0,
                **extra,
            )
            if log_res.returncode == 0:
                for raw_ln in (log_res.stdout or "").splitlines():
                    cols = raw_ln.split("\x1f")
                    if len(cols) >= 5 and re.fullmatch(r"[0-9a-fA-F]{7,40}", cols[0].strip()):
                        recent_commits.append(
                            {
                                "sha": cols[0].strip(),
                                "short_sha": cols[1].strip()[:12],
                                "subject": cols[2].strip()[:180],
                                "author": cols[3].strip()[:64],
                                "rel_time": cols[4].strip()[:48],
                            }
                        )
        except Exception:
            pass

        return {
            "is_git": True,
            "branch": branch,
            "ahead": ahead,
            "behind": behind,
            "changes": changes,
            "recent_commits": recent_commits,
            "truncated": locals().get("truncated", False),
        }
    except Exception:
        return {"is_git": False, "branch": "", "ahead": 0, "behind": 0, "changes": [], "recent_commits": []}


_SAFE_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")


def get_workspace_commit_detail(workspace: Path, commit_sha: str, max_chars: int = 24000) -> dict[str, Any]:
    """Read bounded commit metadata, diffstat, and redacted patch for a validated commit hash."""
    sha = str(commit_sha or "").strip()
    if not _SAFE_COMMIT_SHA_RE.fullmatch(sha):
        return {"ok": False, "sha": sha, "error": "无效的提交哈希格式。"}
    ws = workspace.resolve()
    if not ws.is_dir():
        return {"ok": False, "sha": sha, "error": "工作区目录不存在。"}

    extra: dict[str, Any] = {"env": _safe_readonly_git_env()}
    if sys.platform == "win32":
        extra["creationflags"] = CREATE_NO_WINDOW
    try:
        meta_res = subprocess.run(
            _build_readonly_git_argv(
                "-c",
                "core.quotepath=false",
                "show",
                "-s",
                "--no-ext-diff",
                "--no-textconv",
                "--format=%H%x1f%h%x1f%s%x1f%an%x1f%ai%x1f%cr",
                sha,
                "--",
            ),
            cwd=str(ws),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=4.0,
            **extra,
        )
        if meta_res.returncode != 0:
            return {"ok": False, "sha": sha, "error": "未找到该提交或当前目录非 Git 仓库。"}
        cols = (meta_res.stdout or "").strip().split("\x1f")
        full_sha = cols[0].strip() if len(cols) > 0 else sha
        short_sha = cols[1].strip()[:12] if len(cols) > 1 else sha[:8]
        subject = cols[2].strip()[:200] if len(cols) > 2 else ""
        author = cols[3].strip()[:64] if len(cols) > 3 else ""
        date_iso = cols[4].strip()[:32] if len(cols) > 4 else ""
        rel_time = cols[5].strip()[:48] if len(cols) > 5 else ""

        safe_max = min(max(2048, int(max_chars)), 64000)
        raw_patch = _run_git_diff_bounded(
            _build_readonly_git_argv(
                "-c",
                "core.quotepath=false",
                "show",
                "--no-color",
                "--no-ext-diff",
                "--no-textconv",
                "--stat",
                "--patch",
                "--format=",
                sha,
                "--",
            ),
            ws,
            extra,
            max_bytes=safe_max * 2,
            timeout_sec=5.0,
        )
        # Filter out any diff sections belonging to sensitive files (or unparseable headers fail-closed)
        filtered_lines: list[str] = []
        skip_section = False
        for ln in raw_patch.splitlines():
            if ln.startswith("diff --git "):
                skip_section = False
                parsed_pair = _parse_diff_git_header_paths(ln)
                if (
                    parsed_pair is None
                    or is_sensitive_path(parsed_pair[0])
                    or is_sensitive_path(parsed_pair[1])
                ):
                    skip_section = True
                    filtered_lines.append("diff --git [受保护敏感文件变更已隐藏]")
                    continue
            if skip_section:
                continue
            if ln.startswith(("--- a/", "+++ b/", "rename from ", "rename to ")):
                ref_p = ln.split(" ", 1)[1].strip().strip('"')
                if ref_p.startswith(("a/", "b/")):
                    ref_p = ref_p[2:]
                if ref_p and is_sensitive_path(ref_p):
                    skip_section = True
                    filtered_lines.append("[受保护敏感文件差异已隐藏]")
                    continue
            filtered_lines.append(ln)
        diff_txt = "\n".join(filtered_lines)
        if len(diff_txt) > safe_max:
            diff_txt = diff_txt[:safe_max] + "\n\n... (提交差异较长，已截断显示)"
        return {
            "ok": True,
            "sha": full_sha,
            "short_sha": short_sha,
            "subject": subject,
            "author": author,
            "date": date_iso,
            "rel_time": rel_time,
            "diff": diff_txt or "（无文本差异）",
        }
    except Exception as exc:
        return {"ok": False, "sha": sha, "error": f"读取提交详情失败：{exc}"}


def _run_git_diff_bounded(args: list[str], cwd: Path, extra: dict[str, Any], max_bytes: int, timeout_sec: float = 5.0) -> str:
    """Capture `git diff` stdout up to `max_bytes` without pipe deadlock or hanging processes."""
    proc = subprocess.Popen(
        args,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        **extra,
    )
    buf = bytearray()
    timed_out = threading.Event()

    def _kill_on_timeout() -> None:
        timed_out.set()
        with contextlib.suppress(Exception):
            if proc.poll() is None:
                proc.kill()

    timer = threading.Timer(max(0.5, float(timeout_sec)), _kill_on_timeout)
    timer.daemon = True
    timer.start()
    try:
        assert proc.stdout is not None
        while len(buf) < max_bytes and not timed_out.is_set():
            chunk = proc.stdout.read(min(8192, max_bytes - len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
    finally:
        timer.cancel()
        if proc.poll() is None:
            with contextlib.suppress(Exception):
                proc.kill()
        if proc.stdout:
            with contextlib.suppress(Exception):
                proc.stdout.close()
        with contextlib.suppress(Exception):
            proc.wait(timeout=1.5)
    return buf.decode("utf-8", errors="replace")


def get_workspace_file_diff(workspace: Path, rel_path: str, max_chars: int = 24000) -> dict[str, Any]:
    """Return bounded unified git diff (or bounded new-file preview for untracked files) inside `workspace`."""
    target = _resolve_inside_workspace(workspace, rel_path)
    if target is None or is_sensitive_path(target):
        return {"ok": False, "path": rel_path, "diff": "无法读取该路径或敏感配置文件已受保护。"}

    ws = workspace.resolve()
    rel_clean = str(target.relative_to(ws)).replace("\\", "/")
    extra: dict[str, Any] = {"env": _safe_readonly_git_env()}
    if sys.platform == "win32":
        extra["creationflags"] = CREATE_NO_WINDOW
    try:
        st_chk = subprocess.run(
            _build_readonly_git_argv("-c", "core.quotepath=false", "status", "--porcelain=v1"),
            cwd=str(ws),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=4,
            **extra,
        )
        for st_line in (st_chk.stdout or "").splitlines():
            if len(st_line) < 4:
                continue
            rel_st = st_line[3:].strip()
            if " -> " in rel_st:
                old_st, new_st = rel_st.split(" -> ", 1)
                old_clean = old_st.strip().strip('"')
                new_clean = new_st.strip().strip('"')
                if (new_clean == rel_clean or old_clean == rel_clean) and (
                    is_sensitive_path(old_clean) or is_sensitive_path(new_clean)
                ):
                    return {"ok": False, "path": rel_clean, "diff": "无法读取该路径或敏感配置文件已受保护。"}

        max_diff_bytes = max(max_chars * 4, 65536)
        diff_txt = _run_git_diff_bounded(
            _build_readonly_git_argv(
                "-c",
                "core.quotepath=false",
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "HEAD",
                "--",
                rel_clean,
            ),
            ws,
            extra,
            max_diff_bytes,
        ).strip()
        if not diff_txt:
            # Might be untracked or repo has no HEAD commit yet
            diff_txt = _run_git_diff_bounded(
                _build_readonly_git_argv(
                    "-c",
                    "core.quotepath=false",
                    "diff",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--",
                    rel_clean,
                ),
                ws,
                extra,
                max_diff_bytes,
            ).strip()
        if not diff_txt and target.is_file():
            with target.open("rb") as fh:
                raw_bytes = fh.read(max_diff_bytes + 1)
            if b"\x00" in raw_bytes[:2048]:
                return {"ok": True, "path": rel_clean, "diff": "（二进制文件，不支持文本 Diff 预览）"}
            raw_truncated = len(raw_bytes) > max_diff_bytes
            raw_txt = raw_bytes[:max_diff_bytes].decode("utf-8", errors="replace")
            raw_lines = raw_txt.splitlines()
            lines_truncated = len(raw_lines) > 300
            added = "\n".join(f"+{ln}" for ln in raw_lines[:300])
            suffix_note = "\n... (文件较长，已截断预览前部内容)" if (raw_truncated or lines_truncated) else ""
            diff_txt = f"--- /dev/null\n+++ b/{rel_clean}\n@@ 新文件预览 @@\n{added}{suffix_note}"
        for dline in diff_txt.splitlines():
            if dline.startswith("diff --git "):
                parsed_pair = _parse_diff_git_header_paths(dline)
                if (
                    parsed_pair is None
                    or is_sensitive_path(parsed_pair[0])
                    or is_sensitive_path(parsed_pair[1])
                ):
                    return {"ok": False, "path": rel_clean, "diff": "无法读取该路径或敏感配置文件已受保护。"}
                continue
            ref_path = ""
            if dline.startswith("--- a/"):
                ref_path = dline[6:].strip()
            elif dline.startswith("+++ b/"):
                ref_path = dline[6:].strip()
            elif dline.startswith("rename from "):
                ref_path = dline[12:].strip()
            elif dline.startswith("rename to "):
                ref_path = dline[10:].strip()
            if ref_path and is_sensitive_path(ref_path.strip('"')):
                return {"ok": False, "path": rel_clean, "diff": "无法读取该路径或敏感配置文件已受保护。"}
        if len(diff_txt) > max_chars:
            diff_txt = diff_txt[:max_chars] + "\n\n... (Diff 较长，已截断显示前 24KB)"
        return {"ok": True, "path": rel_clean, "diff": diff_txt or "（无文本差异或二进制文件）"}
    except Exception as exc:
        return {"ok": False, "path": rel_clean, "diff": f"读取 Diff 失败：{exc}"}


def list_workspace_directory(workspace: Path, rel_dir: str = "") -> dict[str, Any]:
    """List directories and safe files inside `workspace / rel_dir` for mobile file explorer."""
    target = _resolve_inside_workspace(workspace, rel_dir)
    ws = workspace.resolve()
    if target is None or not target.is_dir():
        return {"ok": False, "rel_dir": "", "entries": []}

    rel_norm = "" if target == ws else str(target.relative_to(ws)).replace("\\", "/")
    dirs: list[dict[str, Any]] = []
    files: list[dict[str, Any]] = []

    try:
        for child in sorted(target.iterdir(), key=lambda p: p.name.lower()):
            name = child.name
            if is_sensitive_path(child):
                continue
            child_rel = str(child.relative_to(ws)).replace("\\", "/")
            if child.is_dir():
                if name in HIDDEN_DIR_SKIP:
                    continue
                dirs.append({"name": name, "rel_path": child_rel, "is_dir": True, "size": 0})
            elif child.is_file():
                try:
                    sz = child.stat().st_size
                except OSError:
                    sz = 0
                files.append({"name": name, "rel_path": child_rel, "is_dir": False, "size": sz})
    except OSError:
        pass

    return {
        "ok": True,
        "workspace": str(ws),
        "rel_dir": rel_norm,
        "entries": (dirs + files)[:180],
    }


def search_workspace_files(
    workspace: Path,
    query: str,
    *,
    mode: str = "all",
    max_matches: int = 60,
    max_files: int = 2500,
    timeout_sec: float = 3.5,
) -> dict[str, Any]:
    """Bounded read-only filename + content search inside `workspace`, skipping sensitive/binary/reparse paths."""
    q = str(query or "").strip()
    if not q:
        return {"ok": False, "query": "", "error": "请输入要搜索的文件名或代码关键词。", "files": [], "matches": []}
    if len(q) > 120:
        return {"ok": False, "query": q[:120], "error": "搜索关键词过长（最多 120 字符）。", "files": [], "matches": []}

    ws = workspace.resolve()
    if not ws.is_dir():
        return {"ok": False, "query": q, "error": "工作区目录不存在。", "files": [], "matches": []}

    clean_mode = str(mode or "all").strip().lower()
    if clean_mode not in {"all", "files", "content"}:
        clean_mode = "all"

    q_low = q.lower()
    safe_max_matches = min(max(10, int(max_matches)), 120)
    safe_max_files = min(max(100, int(max_files)), 5000)
    deadline = time.monotonic() + max(0.5, min(float(timeout_sec), 6.0))

    matched_files: list[dict[str, Any]] = []
    content_matches: list[dict[str, Any]] = []
    scanned_files = 0
    truncated = False

    def _is_reparse(path: Path) -> bool:
        try:
            if path.is_symlink():
                return True
            st = os.lstat(path)
            attrs = getattr(st, "st_file_attributes", 0)
            return bool(attrs & 0x0400)
        except OSError:
            return True

    for root_str, dirnames, filenames in os.walk(str(ws), topdown=True, followlinks=False):
        if time.monotonic() >= deadline:
            truncated = True
            break
        root_p = Path(root_str)
        # Prune hidden/heavy/sensitive/reparse directories in-place
        kept_dirs: list[str] = []
        for dname in sorted(dirnames, key=str.lower):
            if dname in HIDDEN_DIR_SKIP:
                continue
            dp = root_p / dname
            if _is_reparse(dp) or is_sensitive_path(dp):
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames, key=str.lower):
            if time.monotonic() >= deadline or scanned_files >= safe_max_files:
                truncated = True
                break
            fp = root_p / fname
            if _is_reparse(fp) or is_sensitive_path(fp):
                continue
            try:
                rel_p = str(fp.relative_to(ws)).replace("\\", "/")
            except ValueError:
                continue
            scanned_files += 1
            try:
                st = fp.stat()
                fsize = int(st.st_size)
            except OSError:
                continue

            if clean_mode in {"all", "files"} and len(matched_files) < 30 and q_low in rel_p.lower():
                matched_files.append({"path": rel_p, "name": fname, "size": fsize})

            if clean_mode in {"all", "content"} and len(content_matches) < safe_max_matches:
                if fsize == 0 or fsize > 512 * 1024:
                    continue
                if fp.suffix.lower() in ALLOWED_IMAGE_EXTS:
                    continue
                try:
                    with fp.open("rb") as fh:
                        raw = fh.read(512 * 1024)
                except OSError:
                    continue
                if b"\x00" in raw[:2048]:
                    continue
                text = raw.decode("utf-8", errors="replace")
                if q_low not in text.lower():
                    continue
                per_file_hits = 0
                for lineno, line_txt in enumerate(text.splitlines(), start=1):
                    idx = line_txt.lower().find(q_low)
                    if idx >= 0:
                        start_col = max(0, idx - 36)
                        snippet = line_txt[start_col : start_col + 200].strip()
                        content_matches.append(
                            {
                                "path": rel_p,
                                "line": lineno,
                                "col": idx + 1,
                                "preview": snippet[:220],
                            }
                        )
                        per_file_hits += 1
                        if len(content_matches) >= safe_max_matches or per_file_hits >= 6:
                            if len(content_matches) >= safe_max_matches:
                                truncated = True
                            break
        if truncated and len(content_matches) >= safe_max_matches and len(matched_files) >= 30:
            break

    return {
        "ok": True,
        "query": q,
        "mode": clean_mode,
        "files": matched_files,
        "matches": content_matches,
        "scanned_files": scanned_files,
        "truncated": truncated,
    }


def read_workspace_file_preview(
    workspace: Path,
    rel_path: str,
    max_chars: int = 24000,
    *,
    start_line: int = 1,
    line_count: int = 0,
) -> dict[str, Any]:
    """Read a safe UTF-8 text preview (or image metadata) of a file inside `workspace`, with optional line windowing."""
    safe_max_chars = min(max(1024, int(max_chars)), 128000)
    safe_start_line = max(1, int(start_line or 1))
    safe_line_count = min(max(0, int(line_count or 0)), 800)
    target = _resolve_inside_workspace(workspace, rel_path)
    ws = workspace.resolve()
    if target is None or not target.is_file() or is_sensitive_path(target):
        return {"ok": False, "path": rel_path, "error": "文件不存在或属于受保护的隐私配置。"}

    rel_clean = str(target.relative_to(ws)).replace("\\", "/")
    ext = target.suffix.lower()
    is_img = ext in ALLOWED_IMAGE_EXTS
    try:
        size = int(target.stat().st_size)
    except OSError as exc:
        return {"ok": False, "path": rel_clean, "error": str(exc)}
    if size > MAX_SEND_FILE_BYTES:
        return {"ok": False, "path": rel_clean, "error": "文件体积过大，超过安全预览上限。"}
    if is_img:
        if size <= 0 or size > MAX_SEND_IMAGE_BYTES:
            return {"ok": False, "path": rel_clean, "error": "图片文件为空或超过安全预览上限。"}
        return {"ok": True, "path": rel_clean, "name": target.name, "size": size, "is_image": True, "content": ""}

    if size == 0:
        return {
            "ok": True,
            "path": rel_clean,
            "name": target.name,
            "size": 0,
            "is_image": False,
            "is_binary": False,
            "truncated": False,
            "start_line": 1,
            "total_lines": 0,
            "content": "",
        }

    try:
        with target.open("rb") as fh:
            head_probe = fh.read(2048)
            if b"\x00" in head_probe:
                return {
                    "ok": True,
                    "path": rel_clean,
                    "name": target.name,
                    "size": size,
                    "is_image": False,
                    "is_binary": True,
                    "content": "",
                }
            fh.seek(0)
            window_mode = safe_start_line > 1 or safe_line_count > 0
            max_scan_bytes = min(size, 4 * 1024 * 1024) if window_mode else min(size, max(safe_max_chars * 3, 256 * 1024))
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            bytes_read = 0
            carry = ""
            total_lines = 0
            selected_lines: list[str] = []
            win_end = (safe_start_line - 1) + (safe_line_count or 300) if window_mode else 0
            hit_scan_cap = False

            while bytes_read < max_scan_bytes:
                chunk = fh.read(min(65536, max_scan_bytes - bytes_read))
                if not chunk:
                    break
                bytes_read += len(chunk)
                is_eof = bytes_read >= size
                text_chunk = decoder.decode(chunk, final=is_eof)
                combined = carry + text_chunk
                parts = combined.splitlines(keepends=True)
                if parts and not (parts[-1].endswith("\n") or parts[-1].endswith("\r")) and not is_eof:
                    carry = parts.pop()
                else:
                    carry = ""
                for raw_ln in parts:
                    line_txt = raw_ln.rstrip("\r\n")
                    idx0 = total_lines
                    total_lines += 1
                    if window_mode:
                        if (safe_start_line - 1) <= idx0 < win_end:
                            selected_lines.append(line_txt)
                    else:
                        selected_lines.append(line_txt)
            if carry:
                idx0 = total_lines
                total_lines += 1
                if not window_mode or ((safe_start_line - 1) <= idx0 < win_end):
                    selected_lines.append(carry.rstrip("\r\n"))
            if bytes_read < size:
                hit_scan_cap = True

        txt = "\n".join(selected_lines)
        if window_mode:
            actual_start = safe_start_line if total_lines >= safe_start_line else max(1, total_lines + 1)
            truncated = (win_end < total_lines) or hit_scan_cap or (len(txt) > safe_max_chars)
        else:
            actual_start = 1
            truncated = hit_scan_cap or (len(txt) > safe_max_chars)
        if len(txt) > safe_max_chars:
            txt = txt[:safe_max_chars]
        return {
            "ok": True,
            "path": rel_clean,
            "name": target.name,
            "size": size,
            "is_image": False,
            "is_binary": False,
            "truncated": truncated,
            "start_line": actual_start,
            "total_lines": total_lines,
            "content": txt,
        }
    except OSError as exc:
        return {"ok": False, "path": rel_clean, "error": str(exc)}

