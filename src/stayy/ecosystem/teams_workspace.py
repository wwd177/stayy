"""Workspace security sandbox and Function Calling file tools for native Stayy Teams.

Enforces:
- Strict workspace boundary containment, zero UNC, zero control chars, zero NTFS ADS colons.
- Segment-by-segment `os.lstat` walk blocking both live and dangling symlinks/junctions.
- Sensitive path denylist (`.git`, `.ssh`, `.venv`, `.env*`, `*.pem`, `*.key`, etc.).
- 5 workspace tools (`list_workspace_files`, `read_workspace_file`, `search_workspace`,
  `write_workspace_file`, `edit_workspace_file`) with BOM/CRLF preservation and read-only lock.
"""

from __future__ import annotations

import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

IGNORED_DIR_NAMES: frozenset[str] = frozenset(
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
    }
)

ALLOWED_ENV_TEMPLATES: frozenset[str] = frozenset(
    {".env.example", ".env.sample", ".env.template"}
)

WIN_RESERVED_DEVICE_RE = re.compile(
    r"^(con|prn|aux|nul|com[1-9\u00b9\u00b2\u00b3]|lpt[1-9\u00b9\u00b2\u00b3])(\..*)?$",
    re.IGNORECASE,
)

CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def is_unc_path(p: str | os.PathLike[str] | None) -> bool:
    s = str(p or "")
    return s.startswith("\\\\") or s.startswith("//")


def _normalize_for_compare(p: str) -> str:
    resolved = os.path.abspath(p)
    return resolved.lower() if sys.platform == "win32" else resolved


def _is_inside_root(real_root: str, target_real: str) -> bool:
    norm_root = _normalize_for_compare(real_root).rstrip("\\/")
    norm_target = _normalize_for_compare(target_real).rstrip("\\/")
    if norm_target == norm_root:
        return True
    return norm_target.startswith(norm_root + os.sep)


def _is_reparse_or_symlink(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & 0x0400)


def is_blocked_sensitive_rel_path(rel_path: str) -> bool:
    """Return True if a workspace-relative path targets sensitive credentials or disallowed segments."""
    norm = str(rel_path or "").replace("\\", "/").lstrip("/")
    if not norm:
        return False
    segments = norm.split("/")
    for seg in segments:
        if (
            not seg
            or ":" in seg
            or CONTROL_CHAR_RE.search(seg)
            or (sys.platform == "win32" and seg[-1] in {".", " "})
        ):
            return True
        lower = seg.lower()
        if WIN_RESERVED_DEVICE_RE.match(lower):
            return True
        if lower in {
            ".git",
            ".codebuddy",
            ".snapshots",
            ".ssh",
            ".attachments",
            "node_modules",
            ".venv",
        }:
            return True

    base = segments[-1].lower()
    if (base == ".env" or base.startswith(".env.")) and base not in ALLOWED_ENV_TEMPLATES:
        return True
    if (
        base.endswith(".pem")
        or base.endswith(".key")
        or base.endswith(".pfx")
        or base.endswith(".p12")
        or base in {"id_rsa", "id_ed25519", "credentials.json"}
    ):
        return True
    return False


def is_safe_directory_no_reparse(dir_path: str | Path | None) -> str | None:
    """Verify `dir_path` is a real directory with zero symlink/junction ancestors; returns realpath or None."""
    raw = str(dir_path or "").strip()
    if not raw or is_unc_path(raw):
        return None
    try:
        abs_p = os.path.abspath(raw)
        drive, tail = os.path.splitdrive(abs_p)
        cur = drive + os.sep if drive else os.sep
        parts = [seg for seg in tail.replace("\\", "/").split("/") if seg]
        for part in parts:
            cur = os.path.join(cur, part)
            lst = os.lstat(cur)
            if _is_reparse_or_symlink(lst):
                return None
        st = os.lstat(abs_p)
        if not stat.S_ISDIR(st.st_mode) or _is_reparse_or_symlink(st):
            return None
        real_p = os.path.realpath(abs_p)
        if _normalize_for_compare(abs_p) != _normalize_for_compare(real_p):
            return None
        return real_p
    except OSError:
        return None


def resolve_safe_workspace_path(
    workspace_dir: str | Path,
    input_path: str,
    *,
    allow_root: bool = False,
    for_write: bool = False,
) -> dict[str, str]:
    """Resolve a model/user-supplied path strictly within `workspace_dir`."""
    ws_str = str(workspace_dir or "").strip()
    if not ws_str or is_unc_path(ws_str) or not os.path.exists(ws_str):
        raise ValueError("当前会话未绑定有效的工作区目录")
    real_root = os.path.realpath(ws_str)

    raw_input = str(input_path or ".").strip() or "."
    if is_unc_path(raw_input):
        raise ValueError("安全沙箱已拦截远程 UNC 路径访问")
    if CONTROL_CHAR_RE.search(raw_input):
        raise ValueError("安全沙箱已拦截包含控制字符的非法路径")

    colon_idx = raw_input.find(":")
    if colon_idx != -1:
        is_valid_win_drive = (
            sys.platform == "win32"
            and bool(re.match(r"^[A-Za-z]:[\\/]", raw_input))
            and raw_input.find(":", 2) == -1
        )
        if not is_valid_win_drive:
            raise ValueError("安全沙箱已拦截 NTFS 数据流或非法冒号路径访问")

    if os.path.isabs(raw_input):
        candidate = os.path.abspath(raw_input)
    else:
        candidate = os.path.abspath(os.path.join(real_root, raw_input))

    if not _is_inside_root(real_root, candidate):
        raise ValueError(f"路径越界拦截：不允许访问工作区目录以外的路径 ({raw_input})")

    try:
        rel_from_root = os.path.relpath(candidate, real_root)
    except ValueError as exc:
        raise ValueError(f"路径越界拦截：({raw_input})") from exc

    if rel_from_root == ".":
        rel_from_root = ""

    if not allow_root and not rel_from_root:
        raise ValueError("请指定工作区内的具体文件路径")
    if (
        rel_from_root == ".."
        or rel_from_root.startswith(".." + os.sep)
        or os.path.isabs(rel_from_root)
    ):
        raise ValueError(f"路径越界拦截：({raw_input})")
    if rel_from_root and is_blocked_sensitive_rel_path(rel_from_root):
        rel_disp = rel_from_root.replace("\\", "/")
        raise ValueError(f"安全沙箱保护：禁止访问敏感凭据或受保护系统路径 ({rel_disp})")

    parts = [p for p in rel_from_root.split(os.sep) if p] if rel_from_root else []
    canonical_full = real_root
    hit_non_existent = False
    for idx, seg in enumerate(parts):
        if hit_non_existent:
            canonical_full = os.path.join(canonical_full, seg)
            continue
        walk = os.path.join(canonical_full, seg)
        try:
            lst = os.lstat(walk)
        except FileNotFoundError:
            if not for_write and idx == len(parts) - 1:
                raise ValueError(f"文件或目录不存在: {rel_from_root.replace(os.sep, '/')}")
            hit_non_existent = True
            canonical_full = walk
            continue
        if _is_reparse_or_symlink(lst):
            raise ValueError(
                f"安全沙箱拦截：禁止通过符号链接或目录联结读写文件 ({rel_from_root})"
            )
        real_walk = os.path.realpath(walk)
        if not _is_inside_root(real_root, real_walk):
            raise ValueError("安全沙箱拦截：目标真实路径超出工作区边界")
        canonical_full = real_walk

    if not _is_inside_root(real_root, canonical_full):
        raise ValueError("安全沙箱拦截：目标真实路径超出工作区边界")

    canonical_rel = (
        os.path.relpath(canonical_full, real_root).replace("\\", "/") if rel_from_root else "."
    )
    return {
        "realRoot": real_root,
        "fullPath": canonical_full,
        "relPath": canonical_rel or ".",
    }


def _is_probably_binary(buf: bytes) -> bool:
    if not buf:
        return False
    return b"\x00" in buf[:4096]


def _format_byte_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes}B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f}KB"
    return f"{num_bytes / (1024 * 1024):.2f}MB"


def _parse_strict_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    return default


# ---------------------------------------------------------------------------
# Workspace tool implementations
# ---------------------------------------------------------------------------


def tool_list_workspace_files(workspace_dir: str, args: dict[str, Any] | None = None) -> str:
    a = args or {}
    sub_dir = str(a.get("sub_dir") or ".").strip() or "."
    try:
        max_depth = max(1, min(4, int(a.get("max_depth") or 2)))
    except (TypeError, ValueError):
        max_depth = 2
    res = resolve_safe_workspace_path(workspace_dir, sub_dir, allow_root=True)
    full_path, rel_path = res["fullPath"], res["relPath"]
    if not os.path.isdir(full_path):
        raise ValueError(f"目标不是目录: {rel_path}")

    lines: list[str] = []
    max_items = 220

    def _walk(dir_p: str, cur_rel: str, depth: int, indent: str) -> None:
        if depth > max_depth or len(lines) >= max_items:
            return
        try:
            entries = list(os.scandir(dir_p))
        except OSError:
            return
        entries.sort(key=lambda e: (not e.is_dir(follow_symlinks=False), e.name.lower()))
        for ent in entries:
            if len(lines) >= max_items:
                break
            try:
                lst = ent.stat(follow_symlinks=False)
            except OSError:
                continue
            if _is_reparse_or_symlink(lst):
                continue
            child_rel = ent.name if cur_rel == "." else f"{cur_rel}/{ent.name}"
            if ent.name.lower() in IGNORED_DIR_NAMES or is_blocked_sensitive_rel_path(child_rel):
                continue
            if stat.S_ISDIR(lst.st_mode):
                lines.append(f"{indent}📁 {ent.name}/")
                _walk(ent.path, child_rel, depth + 1, indent + "  ")
            elif stat.S_ISREG(lst.st_mode):
                lines.append(f"{indent}📄 {ent.name} ({_format_byte_size(lst.st_size)})")

    _walk(full_path, rel_path, 1, "")
    if not lines:
        return f"工作区目录 ({rel_path}) 当前为空。"
    trunc = (
        f"\n...(已达单次展示上限 {max_items} 项，可指定更具体的 sub_dir 查看子目录)"
        if len(lines) >= max_items
        else ""
    )
    return f"工作区目录结构 ({rel_path}):\n" + "\n".join(lines) + trunc


def tool_read_workspace_file(workspace_dir: str, args: dict[str, Any] | None = None) -> str:
    a = args or {}
    file_path = str(a.get("file_path") or "").strip()
    if not file_path:
        raise ValueError("请提供 file_path 参数")
    res = resolve_safe_workspace_path(workspace_dir, file_path, allow_root=False)
    full_path, rel_path = res["fullPath"], res["relPath"]
    st = os.stat(full_path)
    if stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{rel_path} 是目录而非文件，请改用 list_workspace_files 查看")
    if st.st_size > 2 * 1024 * 1024:
        raise ValueError(f"文件过大 ({_format_byte_size(st.st_size)})，超过 2MB 文本读取上限")
    raw_buf = Path(full_path).read_bytes()
    if _is_probably_binary(raw_buf):
        return f"[二进制文件: {rel_path}，大小 {_format_byte_size(st.st_size)}，无法作为纯文本读取]"

    raw_text = raw_buf.decode("utf-8-sig", errors="replace")
    all_lines = re.split(r"\r?\n", raw_text)
    total_lines = len(all_lines)
    try:
        start_line = max(1, int(a.get("start_line") or 1))
    except (TypeError, ValueError):
        start_line = 1
    try:
        req_end = int(a.get("end_line") or (start_line + 249))
    except (TypeError, ValueError):
        req_end = start_line + 249
    end_line = min(total_lines, min(req_end, start_line + 349))

    sliced = all_lines[start_line - 1 : end_line]
    numbered = "\n".join(f"{start_line + i}: {ln}" for i, ln in enumerate(sliced))
    if len(numbered) > 28000:
        numbered = numbered[:28000] + "\n...(单行/单页字符超 28KB 已截断)"
    return f"文件: {rel_path} (显示第 {start_line}-{end_line} 行，共 {total_lines} 行)\n{numbered}"


def tool_search_workspace(workspace_dir: str, args: dict[str, Any] | None = None) -> str:
    a = args or {}
    keyword = str(a.get("keyword") or "").strip()
    if not keyword:
        raise ValueError("请提供要搜索的 keyword 关键词")
    sub_dir = str(a.get("sub_dir") or ".").strip() or "."
    res = resolve_safe_workspace_path(workspace_dir, sub_dir, allow_root=True)
    full_path, rel_path = res["fullPath"], res["relPath"]

    try:
        max_hits = max(1, int(a.get("max_hits") or 50))
    except (TypeError, ValueError):
        max_hits = 50
    try:
        max_scanned_files = max(1, int(a.get("max_files") or 300))
    except (TypeError, ValueError):
        max_scanned_files = 300

    hits: list[str] = []
    scanned_files = 0
    hit_file_limit = False
    hit_match_limit = False
    skipped_large: list[str] = []
    needle = keyword.lower()

    def _search_file(fp: str, rel: str, sz: int) -> None:
        nonlocal scanned_files, hit_file_limit, hit_match_limit
        if sz > 1024 * 1024:
            skipped_large.append(f"{rel} ({_format_byte_size(sz)})")
            return
        if scanned_files >= max_scanned_files:
            hit_file_limit = True
            return
        scanned_files += 1
        try:
            buf = Path(fp).read_bytes()
        except OSError:
            return
        if _is_probably_binary(buf):
            return
        for idx, line in enumerate(re.split(r"\r?\n", buf.decode("utf-8-sig", errors="replace")), start=1):
            if needle in line.lower():
                if len(hits) < max_hits:
                    hits.append(f"{rel}:{idx}: {line.strip()[:160]}")
                else:
                    hit_match_limit = True
                    return

    def _walk(dir_p: str, cur_rel: str) -> None:
        if hit_match_limit or hit_file_limit:
            return
        try:
            entries = sorted(os.scandir(dir_p), key=lambda e: e.name.lower())
        except OSError:
            return
        for ent in entries:
            if hit_match_limit or hit_file_limit:
                break
            try:
                lst = ent.stat(follow_symlinks=False)
            except OSError:
                continue
            if _is_reparse_or_symlink(lst):
                continue
            child_rel = ent.name if cur_rel == "." else f"{cur_rel}/{ent.name}"
            if ent.name.lower() in IGNORED_DIR_NAMES or is_blocked_sensitive_rel_path(child_rel):
                continue
            if stat.S_ISDIR(lst.st_mode):
                _walk(ent.path, child_rel)
            elif stat.S_ISREG(lst.st_mode):
                _search_file(ent.path, child_rel, lst.st_size)

    root_st = os.stat(full_path)
    if stat.S_ISREG(root_st.st_mode):
        if root_st.st_size > 2 * 1024 * 1024:
            raise ValueError(f"目标搜索文件过大 ({_format_byte_size(root_st.st_size)})，超过 2MB 文本检索上限")
        scanned_files = 1
        buf = Path(full_path).read_bytes()
        if not _is_probably_binary(buf):
            for idx, line in enumerate(re.split(r"\r?\n", buf.decode("utf-8-sig", errors="replace")), start=1):
                if needle in line.lower():
                    if len(hits) < max_hits:
                        hits.append(f"{rel_path}:{idx}: {line.strip()[:160]}")
                    else:
                        hit_match_limit = True
                        break
    else:
        _walk(full_path, rel_path)

    partial_reasons: list[str] = []
    if hit_file_limit:
        partial_reasons.append(f"已达单次最多扫描 {max_scanned_files} 个文件的上限，后续目录尚未扫描")
    if skipped_large:
        partial_reasons.append(
            f"已跳过 {len(skipped_large)} 个超过 1MB 的大文件（如 {', '.join(skipped_large[:3])}）"
        )
    if hit_match_limit:
        partial_reasons.append(f"命中数已达单次展示上限 {max_hits} 处")

    if not hits:
        if partial_reasons:
            return (
                f'【部分扫描 · 暂未命中】在前 {scanned_files} 个已扫描文本文件中未找到关键词 "{keyword}"（范围: {rel_path}）。\n'
                f"⚠️ 未覆盖范围说明：{'；'.join(partial_reasons)}。\n"
                "💡 建议：传入更具体的 sub_dir 子目录缩小搜索范围，或使用 read_workspace_file 直接按行读取目标大文件。"
            )
        return f'已在工作区 ({rel_path}) 完整扫描全部 {scanned_files} 个合格文本文件，确认未命中关键词 "{keyword}"。'

    tail = (
        f"\n\n[扫描覆盖说明: 本次共扫描 {scanned_files} 个文件；{'；'.join(partial_reasons)}。如需精确检索其余子目录可指定 sub_dir]"
        if partial_reasons
        else ""
    )
    return f'搜索 "{keyword}" 共命中 {len(hits)} 处:\n' + "\n".join(hits) + tail


def tool_write_workspace_file(
    workspace_dir: str,
    args: dict[str, Any] | None = None,
    *,
    read_only: bool = False,
) -> tuple[str, str]:
    """Write file inside workspace; returns `(summary_text, canonical_rel_path)`."""
    if read_only:
        raise PermissionError("当前会话已开启「仅讨论(只读)」锁，禁止创建或修改工作区文件。")
    a = args or {}
    file_path = a.get("file_path")
    if not isinstance(file_path, str) or not file_path.strip():
        raise ValueError("请提供非空字符串类型的 file_path 参数")
    content = a.get("content")
    if not isinstance(content, str):
        raise ValueError("请显式提供字符串类型的 content 参数")
    encoded = content.encode("utf-8")
    if len(encoded) > int(1.5 * 1024 * 1024):
        raise ValueError("单次写入内容超过 1.5MB 安全上限")

    res = resolve_safe_workspace_path(workspace_dir, file_path.strip(), allow_root=False, for_write=True)
    full_path, rel_path = res["fullPath"], res["relPath"]
    if os.path.isdir(full_path):
        raise ValueError(f"目标路径已存在同名目录，无法写入文件: {rel_path}")
    os.makedirs(os.path.dirname(full_path), exist_ok=True)
    # Re-verify no symlink race before writing
    res2 = resolve_safe_workspace_path(workspace_dir, file_path.strip(), allow_root=False, for_write=True)
    full_path, rel_path = res2["fullPath"], res2["relPath"]
    existed = os.path.exists(full_path)
    Path(full_path).write_bytes(encoded)
    line_count = len(re.split(r"\r?\n", content))
    action = "更新" if existed else "新建"
    return f"已成功{action}文件 {rel_path}（共 {line_count} 行，{_format_byte_size(len(encoded))}）。", rel_path


def tool_edit_workspace_file(
    workspace_dir: str,
    args: dict[str, Any] | None = None,
    *,
    read_only: bool = False,
) -> tuple[str, str]:
    """Edit existing UTF-8 file preserving BOM and CRLF; returns `(summary_text, canonical_rel_path)`."""
    if read_only:
        raise PermissionError("当前会话已开启「仅讨论(只读)」锁，禁止修改工作区文件。")
    a = args or {}
    file_path = a.get("file_path")
    if not isinstance(file_path, str) or not file_path.strip():
        raise ValueError("请提供非空字符串类型的 file_path 参数")
    old_text = a.get("old_text")
    if not isinstance(old_text, str) or not old_text:
        raise ValueError("请提供非空字符串类型的 old_text 参数")
    new_text = a.get("new_text")
    if not isinstance(new_text, str):
        raise ValueError("请提供字符串类型的 new_text 参数")
    replace_all = _parse_strict_bool(a.get("replace_all"), False)

    res = resolve_safe_workspace_path(workspace_dir, file_path.strip(), allow_root=False, for_write=False)
    full_path, rel_path = res["fullPath"], res["relPath"]
    st = os.stat(full_path)
    if stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{rel_path} 是目录，无法按文件编辑")
    if st.st_size > int(1.5 * 1024 * 1024):
        raise ValueError(f"文件过大 ({_format_byte_size(st.st_size)})，超过 1.5MB 安全编辑上限")

    raw_buf = Path(full_path).read_bytes()
    if _is_probably_binary(raw_buf):
        raise ValueError(f"{rel_path} 为二进制文件，禁止纯文本替换")

    has_bom = raw_buf.startswith(b"\xef\xbb\xbf")
    payload_bytes = raw_buf[3:] if has_bom else raw_buf
    try:
        orig_text = payload_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{rel_path} 不是合法 UTF-8 编码文本，已拒绝替换以防破坏原文件编码") from exc

    crlf_cnt = orig_text.count("\r\n")
    lf_only_cnt = orig_text.count("\n") - crlf_cnt
    uses_crlf = crlf_cnt > lf_only_cnt
    norm_text = orig_text.replace("\r\n", "\n")
    norm_old = old_text.lstrip("\ufeff").replace("\r\n", "\n")
    norm_new = new_text.lstrip("\ufeff").replace("\r\n", "\n")

    occurrences = norm_text.count(norm_old)
    if occurrences == 0:
        raise ValueError(f"在 {rel_path} 中未找到与 old_text 精确匹配的片段，请先调用 read_workspace_file 核对上下文")
    if occurrences > 1 and not replace_all:
        raise ValueError(
            f"在 {rel_path} 中找到 {occurrences} 处匹配。请提供更长上下文确保唯一，或传 replace_all=true 全部替换"
        )

    updated_norm = norm_text.replace(norm_old, norm_new) if replace_all else norm_text.replace(norm_old, norm_new, 1)
    updated_text = updated_norm.replace("\n", "\r\n") if uses_crlf else updated_norm
    out_bytes = (b"\xef\xbb\xbf" if has_bom else b"") + updated_text.encode("utf-8")
    if len(out_bytes) > int(1.5 * 1024 * 1024):
        raise ValueError("替换后文件体积超过 1.5MB 安全上限")

    # Re-verify symlink safety before write
    resolve_safe_workspace_path(workspace_dir, file_path.strip(), allow_root=False, for_write=True)
    Path(full_path).write_bytes(out_bytes)
    replaced_cnt = occurrences if replace_all else 1
    return f"已成功修改文件 {rel_path}（共替换 {replaced_cnt} 处，当前体积 {_format_byte_size(len(out_bytes))}）。", rel_path


def build_openai_workspace_tools(*, read_only: bool = True) -> list[dict[str, Any]]:
    """Build OpenAI Function Calling tool schemas (omitting write tools in read-only mode)."""
    tools: list[dict[str, Any]] = [
        {
            "type": "function",
            "function": {
                "name": "list_workspace_files",
                "description": "列出当前工作区目录结构（只读）。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "sub_dir": {"type": "string", "description": "相对工作区的子目录，默认 '.'"},
                        "max_depth": {"type": "integer", "description": "递归深度 1-4，默认 2"},
                    },
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "read_workspace_file",
                "description": "按行号范围读取当前工作区中的文本文件（只读）。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_path": {"type": "string", "description": "相对工作区的文件路径"},
                        "start_line": {"type": "integer", "description": "起始行号（从 1 开始）"},
                        "end_line": {"type": "integer", "description": "结束行号（含）"},
                    },
                    "required": ["file_path"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "search_workspace",
                "description": "在当前工作区文本文件中搜索关键词（只读）。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "keyword": {"type": "string", "description": "搜索关键词（不区分大小写）"},
                        "sub_dir": {"type": "string", "description": "限定子目录或单文件，默认 '.'"},
                        "max_hits": {"type": "integer", "description": "最大返回条数，默认 50"},
                    },
                    "required": ["keyword"],
                },
            },
        },
    ]
    if not read_only:
        tools.extend(
            [
                {
                    "type": "function",
                    "function": {
                        "name": "write_workspace_file",
                        "description": "在当前工作区新建或完整覆盖写入文本文件。",
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "file_path": {"type": "string", "description": "相对工作区的文件路径"},
                                "content": {"type": "string", "description": "完整 UTF-8 文本内容"},
                            },
                            "required": ["file_path", "content"],
                        },
                    },
                },
                {
                    "type": "function",
                    "function": {
                        "name": "edit_workspace_file",
                        "description": "精确替换当前工作区中已有 UTF-8 文本文件的指定片段。",
                        "parameters": {
                            "type": "object",
                            "properties": {
                                "file_path": {"type": "string", "description": "相对工作区的文件路径"},
                                "old_text": {"type": "string", "description": "待替换的原文本片段"},
                                "new_text": {"type": "string", "description": "替换后的新文本片段"},
                                "replace_all": {"type": "boolean", "description": "是否替换全部匹配项，默认 false"},
                            },
                            "required": ["file_path", "old_text", "new_text"],
                        },
                    },
                },
            ]
        )
    return tools


def build_gemini_workspace_tools(*, read_only: bool = True) -> list[dict[str, Any]]:
    """Build Gemini `functionDeclarations` tool payload."""
    oa = build_openai_workspace_tools(read_only=read_only)
    return [{"functionDeclarations": [item["function"] for item in oa]}]


def execute_workspace_tool(
    workspace_dir: str,
    tool_name: str,
    args: dict[str, Any] | None,
    *,
    read_only: bool = True,
) -> tuple[str, str | None]:
    """Execute one workspace tool; returns `(output_text, touched_rel_path_or_none)`."""
    name = str(tool_name or "").strip()
    if name == "list_workspace_files":
        return tool_list_workspace_files(workspace_dir, args), None
    if name == "read_workspace_file":
        return tool_read_workspace_file(workspace_dir, args), None
    if name == "search_workspace":
        return tool_search_workspace(workspace_dir, args), None
    if name == "write_workspace_file":
        return tool_write_workspace_file(workspace_dir, args, read_only=read_only)
    if name == "edit_workspace_file":
        return tool_edit_workspace_file(workspace_dir, args, read_only=read_only)
    raise ValueError(f"不支持的工具调用: {name}")


__all__ = [
    "ALLOWED_ENV_TEMPLATES",
    "IGNORED_DIR_NAMES",
    "build_gemini_workspace_tools",
    "build_openai_workspace_tools",
    "execute_workspace_tool",
    "is_blocked_sensitive_rel_path",
    "is_safe_directory_no_reparse",
    "is_unc_path",
    "resolve_safe_workspace_path",
    "tool_edit_workspace_file",
    "tool_list_workspace_files",
    "tool_read_workspace_file",
    "tool_search_workspace",
    "tool_write_workspace_file",
]
