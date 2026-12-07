"""Controlled Git write primitives (Phase 2 Tier 2) with strict hook & execution isolation."""

from __future__ import annotations

import contextlib
import os
import re
import stat
import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from .agents.base import is_path_safe_no_reparse
from .auth import restrict_directory_to_current_user
from .desktop_tools import (
    CREATE_NO_WINDOW,
    _resolve_inside_workspace,
    inspect_workspace_git,
    is_sensitive_path,
)
from .tunnel_utils import STAYY_SECRET_ENV_KEYS_TO_STRIP, sanitized_stayy_subprocess_env

_WIN_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_FILTER_KEY_RE = re.compile(r"^filter\.(.+)\.(clean|smudge|process)$", re.IGNORECASE)
_MAX_COMMIT_MSG_LEN = 500
_MAX_REL_PATH_LEN = 512

_EXTRA_STRIPPED_GIT_ENV_KEYS: frozenset[str] = frozenset(
    {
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
        "GIT_TEMPLATE_DIR",
        "GIT_EXTERNAL_DIFF",
        *STAYY_SECRET_ENV_KEYS_TO_STRIP,
    }
)


def ensure_disabled_hooks_dir(runtime_dir: Path) -> Path:
    """Ensure an empty, non-reparse directory exists to override `core.hooksPath` and disable all Git hooks."""
    hooks_dir = runtime_dir / "disabled_git_hooks"
    try:
        st_parent = os.lstat(runtime_dir)
    except FileNotFoundError:
        hooks_dir.mkdir(parents=True, exist_ok=True)
    else:
        _ = st_parent
        if not is_path_safe_no_reparse(runtime_dir):
            raise RuntimeError("runtime_dir 包含不安全的符号链接或目录联结")
        hooks_dir.mkdir(parents=True, exist_ok=True)

    if not is_path_safe_no_reparse(hooks_dir) or not hooks_dir.is_dir():
        raise RuntimeError("disabled_git_hooks 目录校验失败")
    if any(hooks_dir.iterdir()):
        raise RuntimeError("disabled_git_hooks 目录非空，已阻止执行 Git 写操作")
    with contextlib.suppress(Exception):
        restrict_directory_to_current_user(hooks_dir)
    return hooks_dir


def _safe_git_env() -> dict[str, str]:
    env = sanitized_stayy_subprocess_env(extra_strip=_EXTRA_STRIPPED_GIT_ENV_KEYS)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env.setdefault("LC_ALL", "C.UTF-8")
    return env


def _build_safe_git_argv(disabled_hooks_dir: Path, *subargs: str) -> list[str]:
    hooks_posix = disabled_hooks_dir.resolve().as_posix()
    return [
        "git",
        "-c",
        f"core.hooksPath={hooks_posix}",
        "-c",
        "core.attributesFile=",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "credential.helper=",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "gpg.program=",
        "-c",
        "core.editor=false",
        "-c",
        "sequence.editor=false",
        "-c",
        "diff.external=",
        "-c",
        "core.pager=cat",
        *subargs,
    ]


def _inspect_git_filters(ws: Path, hooks_dir: Path) -> tuple[bool, list[str], str]:
    """Block repo-local/worktree custom `filter.*` executors fail-closed and neutralize global/system filters."""
    res = _run_git(
        ws,
        hooks_dir,
        "config",
        "--show-scope",
        "--get-regexp",
        r"^filter\..*\.(clean|smudge|process)$",
    )
    override_names: set[str] = set()
    if res.returncode in {0, 1}:
        if res.returncode == 0:
            for raw_ln in (res.stdout or "").splitlines():
                ln = raw_ln.strip()
                if not ln:
                    continue
                scope, sep, rest = ln.partition("\t")
                if not sep:
                    scope, _, rest = ln.partition(" ")
                scope_low = scope.strip().lower()
                key, _, val = rest.strip().partition(" ")
                m = _FILTER_KEY_RE.match(key.strip())
                if not m or not val.strip():
                    continue
                if scope_low in {"local", "worktree"}:
                    return False, [], f"检测到仓库本地自定义 Git 过滤器 ({key.strip()})，为防止执行外部命令已拒绝写操作"
                override_names.add(m.group(1))
    else:
        local_res = _run_git(
            ws,
            hooks_dir,
            "config",
            "--local",
            "--get-regexp",
            r"^filter\..*\.(clean|smudge|process)$",
        )
        if local_res.returncode == 0:
            for ln in (local_res.stdout or "").splitlines():
                key, _, val = ln.strip().partition(" ")
                if _FILTER_KEY_RE.match(key.strip()) and val.strip():
                    return False, [], f"检测到仓库本地自定义 Git 过滤器 ({key.strip()})，为防止执行外部命令已拒绝写操作"
        all_res = _run_git(
            ws,
            hooks_dir,
            "config",
            "--get-regexp",
            r"^filter\..*\.(clean|smudge|process)$",
        )
        if all_res.returncode == 0:
            for ln in (all_res.stdout or "").splitlines():
                key, _, val = ln.strip().partition(" ")
                m = _FILTER_KEY_RE.match(key.strip())
                if m and val.strip():
                    override_names.add(m.group(1))

    disable_args: list[str] = []
    for fname in sorted(override_names):
        disable_args.extend(
            [
                "-c",
                f"filter.{fname}.clean=",
                "-c",
                f"filter.{fname}.smudge=",
                "-c",
                f"filter.{fname}.process=",
                "-c",
                f"filter.{fname}.required=false",
            ]
        )
    return True, disable_args, ""


def _run_git(
    ws: Path,
    disabled_hooks_dir: Path,
    *subargs: str,
    timeout: int = 12,
) -> subprocess.CompletedProcess[str]:
    extra: dict[str, Any] = {"env": _safe_git_env()}
    if sys.platform == "win32":
        extra["creationflags"] = CREATE_NO_WINDOW
    return subprocess.run(
        _build_safe_git_argv(disabled_hooks_dir, *subargs),
        cwd=str(ws),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        **extra,
    )


def _is_lstat_reparse_or_link(p: Path) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if p.is_symlink() or stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(reparse_flag and (attrs & reparse_flag))


def validate_git_rel_path(workspace: Path, raw_rel: Any) -> tuple[bool, str, str]:
    """Strictly validate a workspace-relative path against traversal, flag injection, `.git`, reparse links, and secrets."""
    if not isinstance(raw_rel, str):
        return False, "", "路径参数必须为字符串"
    if not raw_rel or len(raw_rel) > _MAX_REL_PATH_LEN:
        return False, "", "路径长度无效"
    if "\x00" in raw_rel or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_rel):
        return False, "", "路径包含非法控制字符"
    if ":" in raw_rel:
        return False, "", "路径不允许包含 ':'（已拦截盘符或 NTFS 备用数据流）"
    raw_segments = [p for p in re.split(r"[/\\]+", raw_rel) if p]
    if any(p not in {".", ".."} and (p.endswith(".") or p.endswith(" ")) for p in raw_segments):
        return False, "", "路径段不允许以 '.' 或空格结尾"
    clean = raw_rel.strip()
    if not clean or clean in {".", "./", ".\\"}:
        return False, "", "必须指定具体文件路径"
    if clean.startswith("-"):
        return False, "", "路径不能以 '-' 开头"
    if clean.startswith(("/", "\\")) or _WIN_DRIVE_PREFIX_RE.match(clean):
        return False, "", "不允许使用绝对路径或盘符路径"

    parts = [p for p in re.split(r"[/\\]+", clean) if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        return False, "", "不允许使用 '..' 跨目录路径"
    if any(p not in {".", ".."} and (p.endswith(".") or p.endswith(" ")) for p in parts):
        return False, "", "路径段不允许以 '.' 或空格结尾"
    if parts[0].lower() == ".git" or any(p.lower() == ".git" for p in parts):
        return False, "", "禁止修改或提交 .git 元数据目录"
    norm_rel = "/".join(parts)
    if is_sensitive_path(norm_rel) or any(is_sensitive_path(p) for p in parts):
        return False, "", f"敏感凭据/配置路径已受保护：{norm_rel}"

    if not is_path_safe_no_reparse(workspace):
        return False, "", "工作区根目录包含不安全的符号链接或目录联结"

    cur = Path(os.path.abspath(str(workspace)))
    for part in parts:
        cur = cur / part
        if _is_lstat_reparse_or_link(cur):
            return False, "", f"禁止对符号链接或目录联结执行 Git 写操作：{norm_rel}"
    if cur.is_dir():
        return False, "", f"单文件 Git 写操作不允许指定目录：{norm_rel}"

    resolved = _resolve_inside_workspace(workspace, norm_rel)
    if resolved is None:
        return False, "", f"路径越界工作区范围：{norm_rel}"
    if is_sensitive_path(resolved):
        return False, "", f"敏感凭据/配置路径已受保护：{norm_rel}"

    return True, norm_rel, ""


def _validate_paths_list(
    workspace: Path, paths: Sequence[Any]
) -> tuple[bool, list[str], str]:
    if not isinstance(paths, (list, tuple)) or not paths:
        return False, [], "未选择任何文件"
    seen: set[str] = set()
    validated: list[str] = []
    for raw_p in paths[:200]:
        ok, norm_p, err = validate_git_rel_path(workspace, raw_p)
        if not ok:
            return False, [], err
        if norm_p not in seen:
            seen.add(norm_p)
            validated.append(norm_p)
    return True, validated, ""


def _has_head_commit(ws: Path, hooks_dir: Path) -> bool:
    res = _run_git(ws, hooks_dir, "rev-parse", "--verify", "HEAD")
    return res.returncode == 0


def _resolve_repo_root(ws: Path, hooks_dir: Path) -> Path | None:
    res = _run_git(ws, hooks_dir, "rev-parse", "--show-toplevel")
    if res.returncode != 0:
        return None
    top = (res.stdout or "").strip()
    if not top:
        return None
    try:
        return Path(top).resolve()
    except OSError:
        return Path(os.path.abspath(top))


def _repo_rel_to_ws_rel(repo_root: Path, ws: Path, repo_rel: str) -> tuple[bool, str]:
    clean = str(repo_rel or "").strip().strip('"').replace("\\", "/")
    if not clean:
        return False, ""
    candidate = Path(os.path.normpath(os.path.abspath(str(repo_root / clean))))
    ws_norm = Path(os.path.normpath(os.path.abspath(str(ws))))
    try:
        rel = candidate.relative_to(ws_norm)
    except ValueError:
        return False, ""
    rel_posix = rel.as_posix()
    if not rel_posix or rel_posix == ".":
        return False, ""
    return True, rel_posix


def _run_git_batched_paths(
    ws: Path,
    hooks_dir: Path,
    prefix_args: Sequence[str],
    paths: Sequence[str],
    *,
    batch_size: int = 100,
    max_arg_chars: int = 16000,
    timeout: int = 20,
) -> subprocess.CompletedProcess[str]:
    batch: list[str] = []
    char_budget = 0
    last_res: subprocess.CompletedProcess[str] | None = None
    for p in paths:
        p_len = len(p) + 4
        if batch and (len(batch) >= batch_size or char_budget + p_len > max_arg_chars):
            last_res = _run_git(ws, hooks_dir, *prefix_args, *batch, timeout=timeout)
            if last_res.returncode != 0:
                return last_res
            batch = []
            char_budget = 0
        batch.append(p)
        char_budget += p_len
    if batch or last_res is None:
        last_res = _run_git(ws, hooks_dir, *prefix_args, *batch, timeout=timeout)
    return last_res


def _parse_porcelain_z_entries(stdout: str) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    tokens = (stdout or "").split("\x00")
    i = 0
    while i < len(tokens):
        entry = tokens[i]
        i += 1
        if not entry or len(entry) < 4:
            continue
        xy = entry[:2]
        path1 = entry[3:]
        path2 = ""
        if xy[0] in {"R", "C"} or xy[1] in {"R", "C"}:
            if i < len(tokens):
                path2 = tokens[i]
                i += 1
        out.append((xy, path1, path2))
    return out


def _list_all_ws_git_paths(
    ws: Path,
    hooks_dir: Path,
    repo_root: Path,
    *,
    mode: str,
) -> tuple[list[str], bool]:
    st_res = _run_git(ws, hooks_dir, "-c", "core.quotepath=false", "status", "--porcelain=v1", "-z", "-uall", "--", ".")
    if st_res.returncode != 0:
        return [], False
    seen: set[str] = set()
    result: list[str] = []
    skipped_protected = False

    def _maybe_add(repo_rel: str) -> None:
        nonlocal skipped_protected
        if not repo_rel:
            return
        in_ws, ws_rel = _repo_rel_to_ws_rel(repo_root, ws, repo_rel)
        if not in_ws:
            return
        ok_p, norm_p, _ = validate_git_rel_path(ws, ws_rel)
        if ok_p:
            if norm_p not in seen:
                seen.add(norm_p)
                result.append(norm_p)
        else:
            skipped_protected = True

    for xy, path1, path2 in _parse_porcelain_z_entries(st_res.stdout):
        if mode == "stage":
            if xy == "??" or xy[1] not in {" ", "!"}:
                _maybe_add(path1)
                if path2 and xy[1] in {"R", "C"}:
                    _maybe_add(path2)
        elif mode == "unstage":
            if xy[0] not in {" ", "?", "!"}:
                _maybe_add(path1)
                if path2:
                    _maybe_add(path2)

    if mode == "unstage":
        diff_res = _run_git(ws, hooks_dir, "-c", "core.quotepath=false", "diff", "--cached", "--name-only", "-z", "--", ".")
        if diff_res.returncode == 0:
            for item in (diff_res.stdout or "").split("\x00"):
                if item:
                    _maybe_add(item)

    return result, skipped_protected


def _fail(action: str, error_code: str, message: str, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False,
        "action": action,
        "error_code": error_code,
        "message": message,
    }
    out.update(extra)
    return out


def _has_git_marker_on_disk(ws: Path) -> bool:
    cur = ws
    for _ in range(16):
        if (cur / ".git").exists():
            return True
        if cur.parent == cur:
            break
        cur = cur.parent
    return False


def _is_git_worktree_fast(ws: Path, disabled_hooks_dir: Path) -> bool:
    """Single-process fast check replacing 4-process `inspect_workspace_git()` on write entrypoints."""
    try:
        res = _run_git(ws, disabled_hooks_dir, "rev-parse", "--is-inside-work-tree", timeout=4)
        if res.returncode == 0:
            return (res.stdout or "").strip().lower() == "true"
        err_low = f"{res.stderr or ''} {res.stdout or ''}".lower()
        if "not a git repository" in err_low:
            return False
        # Non-zero git error (e.g. corrupt index) inside an actual git repo must propagate as `git_error`, not `not_git`
        return _has_git_marker_on_disk(ws)
    except Exception:
        return False


def git_stage_paths(
    workspace: Path,
    paths: Sequence[str] = (),
    *,
    stage_all: bool = False,
    runtime_dir: Path,
    auth_check: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Stage specific workspace-relative paths (or all non-sensitive unstaged paths), hooks disabled."""
    if auth_check is not None and not auth_check():
        return _fail("stage", "unauthorized", "会话或能力已失效，暂存已取消")
    ws = workspace.resolve()
    try:
        hooks_dir = ensure_disabled_hooks_dir(runtime_dir)
    except Exception as exc:
        return _fail("stage", "hooks_guard_failed", str(exc))
    if not _is_git_worktree_fast(ws, hooks_dir):
        return _fail("stage", "not_git", "当前工作区不是有效的 Git 仓库")

    ok_flt, filter_disable_args, flt_err = _inspect_git_filters(ws, hooks_dir)
    if not ok_flt:
        return _fail("stage", "unsafe_git_filter", flt_err)

    target_paths: list[str] = []
    skipped_protected = False
    if stage_all:
        repo_root = _resolve_repo_root(ws, hooks_dir)
        if repo_root is None:
            return _fail("stage", "git_error", "无法解析 Git 仓库根目录")
        target_paths, skipped_protected = _list_all_ws_git_paths(ws, hooks_dir, repo_root, mode="stage")
        if not target_paths:
            msg = (
                "没有可暂存的普通变更（敏感或链接文件已受保护跳过）"
                if skipped_protected
                else "当前没有待暂存的变更"
            )
            return _fail("stage", "nothing_to_stage", msg)
    else:
        ok_list, target_paths, err_msg = _validate_paths_list(ws, paths)
        if not ok_list:
            return _fail("stage", "invalid_path", err_msg)

    if auth_check is not None and not auth_check():
        return _fail("stage", "unauthorized", "会话或能力已失效，暂存已取消")

    res = _run_git_batched_paths(
        ws,
        hooks_dir,
        (*filter_disable_args, "--literal-pathspecs", "-c", "core.quotepath=false", "add", "--"),
        target_paths,
    )
    if res.returncode != 0:
        err_txt = (res.stderr or res.stdout or "git add 失败").strip()
        return _fail("stage", "git_error", f"暂存失败：{err_txt}", paths=target_paths)

    note = f"已暂存 {len(target_paths)} 项改动"
    if skipped_protected:
        note += "（敏感/受保护路径已自动跳过）"
    return {"ok": True, "action": "stage", "paths": target_paths, "message": note, "error_code": ""}


def git_unstage_paths(
    workspace: Path,
    paths: Sequence[str] = (),
    *,
    unstage_all: bool = False,
    runtime_dir: Path,
    auth_check: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Unstage specific paths (or all currently staged paths), supporting unborn HEAD repos."""
    if auth_check is not None and not auth_check():
        return _fail("unstage", "unauthorized", "会话或能力已失效，取消暂存已拦截")
    ws = workspace.resolve()
    try:
        hooks_dir = ensure_disabled_hooks_dir(runtime_dir)
    except Exception as exc:
        return _fail("unstage", "hooks_guard_failed", str(exc))
    if not _is_git_worktree_fast(ws, hooks_dir):
        return _fail("unstage", "not_git", "当前工作区不是有效的 Git 仓库")

    ok_flt, filter_disable_args, flt_err = _inspect_git_filters(ws, hooks_dir)
    if not ok_flt:
        return _fail("unstage", "unsafe_git_filter", flt_err)

    target_paths: list[str] = []
    if unstage_all:
        repo_root = _resolve_repo_root(ws, hooks_dir)
        if repo_root is None:
            return _fail("unstage", "git_error", "无法解析 Git 仓库根目录")
        target_paths, _ = _list_all_ws_git_paths(ws, hooks_dir, repo_root, mode="unstage")
        if not target_paths:
            return _fail("unstage", "nothing_staged", "当前没有已暂存的改动")
    else:
        ok_list, target_paths, err_msg = _validate_paths_list(ws, paths)
        if not ok_list:
            return _fail("unstage", "invalid_path", err_msg)

    if auth_check is not None and not auth_check():
        return _fail("unstage", "unauthorized", "会话或能力已失效，取消暂存已拦截")

    if _has_head_commit(ws, hooks_dir):
        res = _run_git_batched_paths(
            ws, hooks_dir, (*filter_disable_args, "--literal-pathspecs", "reset", "HEAD", "--"), target_paths
        )
    else:
        res = _run_git_batched_paths(
            ws,
            hooks_dir,
            (*filter_disable_args, "--literal-pathspecs", "rm", "--cached", "--ignore-unmatch", "--"),
            target_paths,
        )
    if res.returncode != 0:
        err_txt = (res.stderr or res.stdout or "取消暂存失败").strip()
        return _fail("unstage", "git_error", f"取消暂存失败：{err_txt}", paths=target_paths)

    return {
        "ok": True,
        "action": "unstage",
        "paths": target_paths,
        "message": f"已取消暂存 {len(target_paths)} 项改动",
        "error_code": "",
    }


def git_discard_paths(
    workspace: Path,
    paths: Sequence[str],
    *,
    runtime_dir: Path,
    auth_check: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Safely discard worktree changes for explicitly specified non-sensitive tracked or untracked files."""
    if auth_check is not None and not auth_check():
        return _fail("discard", "unauthorized", "会话或能力已失效，还原操作已拦截")
    ws = workspace.resolve()
    try:
        hooks_dir = ensure_disabled_hooks_dir(runtime_dir)
    except Exception as exc:
        return _fail("discard", "hooks_guard_failed", str(exc))
    if not _is_git_worktree_fast(ws, hooks_dir):
        return _fail("discard", "not_git", "当前工作区不是有效的 Git 仓库")

    ok_list, target_paths, err_msg = _validate_paths_list(ws, paths)
    if not ok_list:
        return _fail("discard", "invalid_path", err_msg)

    ok_flt, filter_disable_args, flt_err = _inspect_git_filters(ws, hooks_dir)
    if not ok_flt:
        return _fail("discard", "unsafe_git_filter", flt_err)

    tracked_to_checkout: list[str] = []
    untracked_to_delete: list[tuple[str, Path]] = []
    for norm_p in target_paths:
        ls_res = _run_git(ws, hooks_dir, "--literal-pathspecs", "ls-files", "-z", "--", norm_p)
        if ls_res.returncode != 0:
            err_txt = (ls_res.stderr or ls_res.stdout or "git ls-files 查询失败").strip()
            return _fail("discard", "git_error", f"无法核实文件跟踪状态，已中止还原：{err_txt}", paths=[norm_p])
        matched_tracked = [item for item in ls_res.stdout.split("\x00") if item]
        if matched_tracked:
            if matched_tracked != [norm_p]:
                return _fail(
                    "discard",
                    "invalid_path",
                    f"路径命中多个或非精确叶文件条目，已拒绝批量还原：{norm_p}",
                )
            tracked_to_checkout.append(norm_p)
        else:
            raw_cand = Path(os.path.abspath(str(workspace))) / norm_p
            if _is_lstat_reparse_or_link(raw_cand) or is_sensitive_path(raw_cand):
                return _fail("discard", "invalid_path", f"拒绝删除受保护或链接路径：{norm_p}")
            resolved_cand = _resolve_inside_workspace(workspace, norm_p)
            if resolved_cand is None:
                return _fail("discard", "invalid_path", f"路径越界：{norm_p}")
            if not resolved_cand.exists():
                return _fail("discard", "not_found", f"未找到待还原/删除的文件：{norm_p}")
            if not resolved_cand.is_file():
                return _fail("discard", "invalid_path", f"仅支持删除普通未跟踪文件：{norm_p}")
            untracked_res = _run_git(
                ws, hooks_dir, "--literal-pathspecs", "ls-files", "--others", "--exclude-standard", "-z", "--", norm_p
            )
            if untracked_res.returncode != 0:
                err_txt = (untracked_res.stderr or untracked_res.stdout or "git ls-files --others 查询失败").strip()
                return _fail("discard", "git_error", f"无法核实未跟踪文件状态，已中止删除：{err_txt}", paths=[norm_p])
            matched_untracked = [item for item in untracked_res.stdout.split("\x00") if item]
            if matched_untracked != [norm_p]:
                return _fail("discard", "invalid_path", f"文件未被确认为单一普通未跟踪文件，已中止删除：{norm_p}")
            untracked_to_delete.append((norm_p, resolved_cand))

    if auth_check is not None and not auth_check():
        return _fail("discard", "unauthorized", "会话或能力已失效，还原操作已拦截")

    if tracked_to_checkout:
        chk_res = _run_git(
            ws, hooks_dir, *filter_disable_args, "--literal-pathspecs", "checkout", "--", *tracked_to_checkout
        )
        if chk_res.returncode != 0:
            err_txt = (chk_res.stderr or chk_res.stdout or "git checkout 失败").strip()
            return _fail("discard", "git_error", f"还原已跟踪改动失败：{err_txt}", paths=tracked_to_checkout)

    deleted_names: list[str] = []
    for norm_p, fpath in untracked_to_delete:
        try:
            fpath.unlink()
            deleted_names.append(norm_p)
        except OSError as exc:
            return _fail("discard", "io_error", f"删除未跟踪文件 {norm_p} 失败：{exc}", paths=deleted_names)

    return {
        "ok": True,
        "action": "discard",
        "paths": target_paths,
        "message": f"已还原 {len(target_paths)} 项工作区更改",
        "error_code": "",
    }


def _sanitize_commit_message(raw_msg: Any) -> tuple[bool, str, str]:
    if not isinstance(raw_msg, str):
        return False, "", "提交说明必须为文本"
    if "\x00" in raw_msg:
        return False, "", "提交说明包含非法 NUL 字符"
    normalized = raw_msg.replace("\r\n", "\n").replace("\r", "\n")
    for ch in normalized:
        code = ord(ch)
        if code < 0x20 and ch not in {"\n", "\t"}:
            return False, "", "提交说明包含非法控制字符"
        if code == 0x7F:
            return False, "", "提交说明包含非法控制字符"
    clean = normalized.strip()
    if not clean:
        return False, "", "请输入提交说明后再提交"
    if len(clean) > _MAX_COMMIT_MSG_LEN:
        return False, "", f"提交说明不能超过 {_MAX_COMMIT_MSG_LEN} 字符"
    return True, clean, ""


def git_commit_staged(
    workspace: Path,
    message: str,
    *,
    runtime_dir: Path,
    auth_check: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Commit already-staged non-sensitive files with hooks & external executors strictly disabled."""
    if auth_check is not None and not auth_check():
        return _fail("commit", "unauthorized", "会话或能力已失效，提交已拦截")
    ws = workspace.resolve()
    try:
        hooks_dir = ensure_disabled_hooks_dir(runtime_dir)
    except Exception as exc:
        return _fail("commit", "hooks_guard_failed", str(exc))
    if not _is_git_worktree_fast(ws, hooks_dir):
        return _fail("commit", "not_git", "当前工作区不是有效的 Git 仓库")

    ok_msg, clean_msg, msg_err = _sanitize_commit_message(message)
    if not ok_msg:
        return _fail("commit", "invalid_message", msg_err)

    ok_flt, filter_disable_args, flt_err = _inspect_git_filters(ws, hooks_dir)
    if not ok_flt:
        return _fail("commit", "unsafe_git_filter", flt_err)

    repo_root = _resolve_repo_root(ws, hooks_dir)
    if repo_root is None:
        return _fail("commit", "git_error", "无法解析 Git 仓库根目录")

    staged_res = _run_git(ws, hooks_dir, "-c", "core.quotepath=false", "diff", "--cached", "--name-only", "-z")
    if staged_res.returncode != 0:
        err_txt = (staged_res.stderr or staged_res.stdout or "读取暂存区失败").strip()
        return _fail("commit", "git_error", f"无法检查暂存区：{err_txt}")

    repo_staged_files = [ln for ln in (staged_res.stdout or "").split("\x00") if ln]
    if not repo_staged_files:
        return _fail("commit", "nothing_staged", "暂存区为空，请先暂存要提交的文件")

    outside_files: list[str] = []
    ws_staged_files: list[str] = []
    for sp in repo_staged_files:
        in_ws, ws_rel = _repo_rel_to_ws_rel(repo_root, ws, sp)
        if not in_ws:
            outside_files.append(sp)
            continue
        ok_p, norm_p, err_p = validate_git_rel_path(ws, ws_rel)
        if not ok_p:
            return _fail(
                "commit",
                "protected_staged_file",
                f"已拦截提交：暂存区包含受保护或越界文件 ({ws_rel}：{err_p})",
            )
        ws_staged_files.append(norm_p)

    if outside_files:
        preview = ", ".join(outside_files[:3])
        if len(outside_files) > 3:
            preview += f" 等共 {len(outside_files)} 项"
        return _fail(
            "commit",
            "out_of_workspace_staged_file",
            f"已拦截提交：暂存区包含当前工作区之外的文件 ({preview})，请先取消暂存或在仓库根目录提交",
        )

    u_name = _run_git(ws, hooks_dir, "config", "user.name")
    u_email = _run_git(ws, hooks_dir, "config", "user.email")
    if not (u_name.stdout or "").strip() or not (u_email.stdout or "").strip():
        return _fail(
            "commit",
            "missing_git_identity",
            "电脑端 Git 未配置 user.name 或 user.email，请先在本机配置后再试",
        )

    if auth_check is not None and not auth_check():
        return _fail("commit", "unauthorized", "会话或能力已失效，提交已拦截")

    commit_res = _run_git(
        ws, hooks_dir, *filter_disable_args, "commit", "--no-verify", "-m", clean_msg, timeout=20
    )
    if commit_res.returncode != 0:
        err_txt = (commit_res.stderr or commit_res.stdout or "git commit 失败").strip()
        return _fail("commit", "git_error", f"提交失败：{err_txt}")

    sha_res = _run_git(ws, hooks_dir, "rev-parse", "--short", "HEAD")
    sha = (sha_res.stdout or "").strip()[:16] if sha_res.returncode == 0 else ""
    return {
        "ok": True,
        "action": "commit",
        "commit_sha": sha,
        "paths": ws_staged_files,
        "message": f"已创建提交 {sha or 'HEAD'}（包含 {len(ws_staged_files)} 个文件，已禁用 Git Hooks）",
        "error_code": "",
    }
