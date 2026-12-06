"""Trusted Loopback Bridge client, SSE subscriber, and offline read-only fallback for Super Teams."""

from __future__ import annotations

import asyncio
import ctypes
import hashlib
import http.client
import json
import logging
import os
import re
import secrets
import subprocess
import sys
import time
from collections.abc import Awaitable, Callable, Sequence
from ctypes import wintypes
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

from ..agents.base import is_path_safe_no_reparse, is_process_elevated
from ..agents.desktop_apps import is_pe_executable_file
from ..task_runner import Win32JobObject
from ..tunnel_utils import sanitized_stayy_subprocess_env, sanitized_subprocess_env

logger = logging.getLogger(__name__)

DEFAULT_SUPER_TEAMS_DIR = Path.home() / ".gemini" / "antigravity" / "scratch" / "agent-wechat"
MAX_RUNTIME_FILE_BYTES = 16 * 1024
MAX_STATE_FILE_BYTES = 32 * 1024 * 1024
MAX_HTTP_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_SSE_LINE_BYTES = 512 * 1024
MAX_CHAT_LIMIT = 200
DEFAULT_CHAT_LIMIT = 80


def _full_file_sha256(path: Path) -> str:
    try:
        h = hashlib.sha256()
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


_WIN_ABS_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Za-z]:[\\/][^\\/\s'\"<>|:,;)]+(?:[\\/][^\\/\s'\"<>|:,;)]+)*)"
)
_WIN_USERS_RE = re.compile(r"([A-Za-z]:[\\/][Uu]sers[\\/])[^\\/\s'\"<>|:,;)]+")
_UNIX_HOME_RE = re.compile(r"(?<![A-Za-z0-9_])(/[Hh]ome/)[^/\s'\"<>|:,;)]+")


def _redact_single_path(raw_path: str) -> str:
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


def _redact_text_paths(text: str) -> str:
    """Redact host home directory, Windows/Unix usernames, and drive-prefixed paths from error/log messages."""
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
    out = _WIN_ABS_PATH_RE.sub(lambda m: _redact_single_path(m.group(1)), out)
    out = _WIN_USERS_RE.sub(r"\1<user>", out)
    out = _UNIX_HOME_RE.sub(r"\1<user>", out)
    return out


def _extract_workspace_label(ws: str) -> str:
    raw = str(ws or "").strip().rstrip("\\/")
    if not raw:
        return ""
    return Path(raw).name or raw


def _project_attachment_offline(att: Any) -> dict[str, Any] | None:
    if not isinstance(att, dict):
        return None
    return {
        "type": "image" if att.get("type") == "image" else "file",
        "mimeType": str(att.get("mimeType") or "") if isinstance(att.get("mimeType"), str) else "",
        "name": str(att.get("name") or "附件"),
        "size": int(att.get("size") or 0),
    }


def _project_file_changes_offline(fc: Any) -> dict[str, Any] | None:
    if not isinstance(fc, dict):
        return None
    raw_files = fc.get("files") if isinstance(fc.get("files"), list) else []
    files: list[dict[str, Any]] = []
    for f in raw_files[:60]:
        if not isinstance(f, dict):
            continue
        files.append(
            {
                "relPath": str(f.get("relPath") or ""),
                "status": str(f.get("status") or ""),
                "added": int(f.get("added") or 0),
                "removed": int(f.get("removed") or 0),
                "itemReverted": bool(f.get("itemReverted")),
                "irreversibleReason": str(f.get("irreversibleReason") or "")
                if isinstance(f.get("irreversibleReason"), str)
                else "",
            }
        )
    return {
        "totalAdded": int(fc.get("totalAdded") or 0),
        "totalRemoved": int(fc.get("totalRemoved") or 0),
        "reverted": bool(fc.get("reverted")),
        "partiallyReverted": bool(fc.get("partiallyReverted")),
        "files": files,
    }


def _project_message_offline(msg: Any) -> dict[str, Any] | None:
    if not isinstance(msg, dict):
        return None
    tools_raw = msg.get("tools") if isinstance(msg.get("tools"), list) else []
    tools = [
        {
            "name": str(t.get("name") or ""),
            "detail": str(t.get("detail") or "")[:160],
            "time": int(t.get("time") or 0),
        }
        for t in tools_raw[:40]
        if isinstance(t, dict)
    ]
    atts_raw = msg.get("attachments") if isinstance(msg.get("attachments"), list) else []
    attachments = [pa for a in atts_raw if (pa := _project_attachment_offline(a)) is not None]
    refs_raw = msg.get("contextRefs") if isinstance(msg.get("contextRefs"), list) else []
    context_refs = [str(x)[:180] for x in refs_raw if isinstance(x, str)][:10]
    q_raw = msg.get("quote")
    quote = (
        {
            "messageId": str(q_raw.get("messageId") or ""),
            "senderName": str(q_raw.get("senderName") or ""),
            "content": str(q_raw.get("content") or "")[:400],
        }
        if isinstance(q_raw, dict)
        else None
    )
    _raw_bg = str(msg.get("avatarBg") or "").strip()
    _safe_bg = _raw_bg if re.fullmatch(r"#[0-9a-fA-F]{3,8}", _raw_bg) else ""
    return {
        "id": str(msg.get("id") or ""),
        "role": str(msg.get("role") or "assistant"),
        "senderName": str(msg.get("senderName") or ""),
        "agentId": str(msg.get("agentId") or ""),
        "avatarText": str(msg.get("avatarText") or ""),
        "avatarBg": _safe_bg,
        "adapter": str(msg.get("adapter") or ""),
        "content": str(msg.get("content") or ""),
        "thought": str(msg.get("thought") or "") if isinstance(msg.get("thought"), str) else "",
        "tools": tools,
        "streaming": False,
        "isError": bool(msg.get("isError")),
        "interrupted": bool(msg.get("interrupted")),
        "effortUsed": str(msg.get("effortUsed") or "") if isinstance(msg.get("effortUsed"), str) else "",
        "readOnlyUsed": bool(msg.get("readOnlyUsed")),
        "durationMs": int(msg.get("durationMs") or 0),
        "timestamp": int(msg.get("timestamp") or 0),
        "starred": bool(msg.get("starred")),
        "regeneratedAt": int(msg.get("regeneratedAt") or 0),
        "regeneratedFromId": str(msg.get("regeneratedFromId") or "")
        if isinstance(msg.get("regeneratedFromId"), str)
        else "",
        "quote": quote,
        "attachments": attachments,
        "contextRefs": context_refs,
        "fileChanges": _project_file_changes_offline(msg.get("fileChanges")),
    }


def _project_pinboard_offline(pb: Any) -> dict[str, Any] | None:
    if not isinstance(pb, dict) or not str(pb.get("content") or "").strip():
        return None
    return {
        "version": max(1, int(pb.get("version") or 1)),
        "content": str(pb.get("content") or "")[:8000],
        "updatedAt": int(pb.get("updatedAt") or 0),
        "updatedBy": str(pb.get("updatedBy") or ""),
    }


def _project_task_offline(task: Any) -> dict[str, Any] | None:
    if not isinstance(task, dict):
        return None
    return {
        "id": str(task.get("id") or ""),
        "title": str(task.get("title") or ""),
        "status": str(task.get("status") or "todo"),
        "assigneeId": str(task.get("assigneeId") or ""),
        "sourceMsgId": str(task.get("sourceMsgId") or ""),
        "createdAt": int(task.get("createdAt") or 0),
        "updatedAt": int(task.get("updatedAt") or 0),
    }


def _project_agent_offline(agent: Any) -> dict[str, Any] | None:
    if not isinstance(agent, dict):
        return None
    cred_ref = str(agent.get("credentialRef") or "").strip()
    has_key = bool(str(agent.get("apiKey") or "").strip() or cred_ref)
    _raw_ag_bg = str(agent.get("avatarBg") or "").strip()
    _safe_ag_bg = _raw_ag_bg if re.fullmatch(r"#[0-9a-fA-F]{3,8}", _raw_ag_bg) else "#6366f1"
    return {
        "id": str(agent.get("id") or ""),
        "name": str(agent.get("name") or ""),
        "role": str(agent.get("role") or ""),
        "avatarText": str(agent.get("avatarText") or ""),
        "avatarBg": _safe_ag_bg,
        "adapter": str(agent.get("adapter") or ""),
        "enabled": bool(agent.get("enabled")),
        "model": str(agent.get("model") or ""),
        "thinkingEffort": str(agent.get("thinkingEffort") or "auto"),
        "readOnlySafe": bool(agent.get("readOnlySafe")),
        "hasApiKey": has_key,
        "ready": bool(agent.get("enabled")),
    }


def _project_chat_summary_offline(chat: Any, default_ws: str = "") -> dict[str, Any] | None:
    if not isinstance(chat, dict):
        return None
    msgs = chat.get("messages") if isinstance(chat.get("messages"), list) else []
    last_msg = None
    for m in reversed(msgs):
        if isinstance(m, dict) and (m.get("content") or m.get("attachments")):
            last_msg = m
            break
    if last_msg is None and msgs and isinstance(msgs[-1], dict):
        last_msg = msgs[-1]
    last_preview = ""
    if last_msg is not None:
        raw_p = str(last_msg.get("content") or ("[附件]" if last_msg.get("attachments") else ""))
        last_preview = " ".join(raw_p.split()).strip()[:140]
    tasks = chat.get("tasks") if isinstance(chat.get("tasks"), list) else []
    pb = chat.get("pinboard") if isinstance(chat.get("pinboard"), dict) else None
    pb_ver = max(1, int(pb.get("version") or 1)) if (pb and str(pb.get("content") or "").strip()) else 0
    return {
        "id": str(chat.get("id") or ""),
        "type": "group" if chat.get("type") == "group" else "dm",
        "name": str(chat.get("name") or ""),
        "pinned": bool(chat.get("pinned")),
        "readOnly": bool(chat.get("readOnly")),
        "unread": max(0, int(chat.get("unread") or 0)),
        "updatedAt": int(chat.get("updatedAt") or 0),
        "scenarioId": str(chat.get("scenarioId") or "") if isinstance(chat.get("scenarioId"), str) else "",
        "announcement": str(chat.get("announcement") or "")[:400]
        if isinstance(chat.get("announcement"), str)
        else "",
        "memberIds": [str(m) for m in (chat.get("memberIds") or [])] if isinstance(chat.get("memberIds"), list) else [],
        "groupMode": str(chat.get("groupMode") or "roundtable"),
        "leadAgentId": str(chat.get("leadAgentId") or ""),
        "reviewerAgentId": str(chat.get("reviewerAgentId") or ""),
        "maxRounds": max(1, min(4, int(chat.get("maxRounds") or 2))),
        "agentId": str(chat.get("agentId") or ""),
        "workspaceLabel": _extract_workspace_label(str(chat.get("workspaceDir") or default_ws)),
        "messageCount": len(msgs),
        "lastPreview": last_preview,
        "pinboardVersion": pb_ver,
        "taskCount": len(tasks),
        "openTaskCount": sum(1 for t in tasks if isinstance(t, dict) and t.get("status") != "done"),
        "busy": False,
        "activeRunToken": "",
    }


def project_state_summary_offline(raw_state: dict[str, Any]) -> dict[str, Any]:
    """Build exact-schema redacted summary from persisted `agent-wechat-state.json`."""
    default_ws = str((raw_state.get("settings") or {}).get("defaultWorkspace") or "")
    agents_raw = raw_state.get("agents") if isinstance(raw_state.get("agents"), list) else []
    chats_raw = raw_state.get("chats") if isinstance(raw_state.get("chats"), list) else []
    profile = raw_state.get("userProfile") if isinstance(raw_state.get("userProfile"), dict) else {}
    return {
        "userName": str(profile.get("name") or "我"),
        "agents": [pa for a in agents_raw if (pa := _project_agent_offline(a)) is not None],
        "chats": [pc for c in chats_raw if (pc := _project_chat_summary_offline(c, default_ws)) is not None],
    }


def project_chat_detail_offline(
    chat: dict[str, Any],
    raw_state: dict[str, Any],
    *,
    limit: int = DEFAULT_CHAT_LIMIT,
    before: str = "",
) -> dict[str, Any]:
    """Build exact-schema redacted chat detail from persisted state."""
    default_ws = str((raw_state.get("settings") or {}).get("defaultWorkspace") or "")
    summary = _project_chat_summary_offline(chat, default_ws) or {}
    all_msgs = chat.get("messages") if isinstance(chat.get("messages"), list) else []
    safe_limit = max(1, min(MAX_CHAT_LIMIT, int(limit or DEFAULT_CHAT_LIMIT)))

    slice_end = len(all_msgs)
    before_s = str(before or "").strip()
    if before_s:
        idx = next((i for i, m in enumerate(all_msgs) if isinstance(m, dict) and m.get("id") == before_s), -1)
        if idx >= 0:
            slice_end = idx
        elif before_s.isdigit():
            slice_end = min(len(all_msgs), max(0, int(before_s)))
        else:
            slice_end = 0
    slice_start = max(0, slice_end - safe_limit)
    sliced = [pm for m in all_msgs[slice_start:slice_end] if (pm := _project_message_offline(m)) is not None]
    tasks_raw = chat.get("tasks") if isinstance(chat.get("tasks"), list) else []
    tasks = [pt for t in tasks_raw if (pt := _project_task_offline(t)) is not None]
    return {
        **summary,
        "pinboard": _project_pinboard_offline(chat.get("pinboard")),
        "tasks": tasks,
        "messages": sliced,
        "totalMessages": len(all_msgs),
        "hasMore": slice_start > 0,
        "oldestMessageId": sliced[0]["id"] if sliced else "",
    }


def _query_process_image_win32(pid: int) -> str:
    if sys.platform != "win32" or pid <= 0:
        return ""
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        h = kernel32.OpenProcess(0x1000, False, int(pid))
        if not h:
            return ""
        try:
            buf = ctypes.create_unicode_buffer(1024)
            sz = wintypes.DWORD(1024)
            if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(sz)):
                return str(buf.value)
            return ""
        finally:
            kernel32.CloseHandle(h)
    except Exception:
        return ""


def _loopback_port_owner_matches_win32(port: int, expected_pid: int) -> bool:
    """Verify via iphlpapi GetExtendedTcpTable that `127.0.0.1:<port>` is owned by `expected_pid`."""
    if sys.platform != "win32":
        return True
    try:
        import ctypes
        import socket
        from ctypes import wintypes

        iphlpapi = ctypes.windll.iphlpapi
        size = wintypes.DWORD(0)
        af_inet = 2
        tcp_table_owner_pid_listener = 3

        buf = None
        for _ in range(3):
            iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, af_inet, tcp_table_owner_pid_listener, 0)
            if size.value <= 0:
                return False
            buf = (ctypes.c_ubyte * size.value)()
            rc = iphlpapi.GetExtendedTcpTable(
                buf, ctypes.byref(size), False, af_inet, tcp_table_owner_pid_listener, 0
            )
            if rc == 0:
                break
        else:
            return False

        raw = bytes(buf)
        if len(raw) < 4:
            return False
        num_entries = int.from_bytes(raw[:4], "little")
        row_size = 24
        if len(raw) < 4 + num_entries * row_size:
            return False

        loopback_ip = socket.inet_aton("127.0.0.1")
        for idx in range(num_entries):
            base = 4 + idx * row_size
            local_addr = raw[base + 4 : base + 8]
            local_port_raw = int.from_bytes(raw[base + 8 : base + 12], "little")
            local_port = socket.ntohs(local_port_raw & 0xFFFF)
            owning_pid = int.from_bytes(raw[base + 20 : base + 24], "little")
            if local_port == port and local_addr == loopback_ip and owning_pid == expected_pid:
                return True
        return False
    except Exception:
        return False


def protect_bytes_dpapi(raw: bytes, *, description: str = "StayySuperTeamsVault") -> bytes:
    """Protect bytes using Win32 CryptProtectData bound to the current Windows user."""
    if sys.platform != "win32":
        raise RuntimeError("Win32 DPAPI is only supported on Windows")
    if not isinstance(raw, (bytes, bytearray)) or len(raw) == 0:
        raise ValueError("DPAPI plaintext cannot be empty")

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        wintypes.LPCWSTR,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL

    raw_bytes = bytes(raw)
    buf = (ctypes.c_ubyte * len(raw_bytes)).from_buffer_copy(raw_bytes)
    in_blob = _DATA_BLOB(len(raw_bytes), buf)
    out_blob = _DATA_BLOB()
    cryptprotect_ui_forbidden = 0x01
    if not crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        description,
        None,
        None,
        None,
        cryptprotect_ui_forbidden,
        ctypes.byref(out_blob),
    ):
        err = ctypes.get_last_error()
        raise OSError(f"CryptProtectData failed (winerr={err})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def unprotect_bytes_dpapi(blob: bytes) -> bytes:
    """Decrypt bytes previously protected by Win32 CryptProtectData."""
    if sys.platform != "win32":
        raise RuntimeError("Win32 DPAPI is only supported on Windows")
    if not isinstance(blob, (bytes, bytearray)) or len(blob) == 0:
        raise ValueError("DPAPI ciphertext cannot be empty")

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL

    raw_blob = bytes(blob)
    buf = (ctypes.c_ubyte * len(raw_blob)).from_buffer_copy(raw_blob)
    in_blob = _DATA_BLOB(len(raw_blob), buf)
    out_blob = _DATA_BLOB()
    cryptprotect_ui_forbidden = 0x01
    if not crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        cryptprotect_ui_forbidden,
        ctypes.byref(out_blob),
    ):
        err = ctypes.get_last_error()
        raise OSError(f"CryptUnprotectData failed (winerr={err})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def _vault_has_dpapi_entries(vault_path: Path) -> bool:
    if not vault_path.is_file():
        return False
    try:
        parsed = json.loads(vault_path.read_text(encoding="utf-8"))
        entries = parsed.get("entries") if isinstance(parsed, dict) else None
        if isinstance(entries, dict):
            return any(isinstance(v, dict) and v.get("scheme") == "stayy-dpapi-aes256gcm" for v in entries.values())
    except Exception:
        # Malformed vault file must also fail-closed!
        return True
    return False


def ensure_or_load_vault_master_key(data_dir: Path) -> bytes:
    """Load or atomically initialize the DPAPI-protected 32-byte master key, failing closed on missing/corrupt state."""
    data_dir.mkdir(parents=True, exist_ok=True)
    if not is_path_safe_no_reparse(data_dir):
        raise RuntimeError("Super Teams 数据目录存在不安全的符号链接或目录联结")
    master_file = data_dir / ".vault_master.dpapi"
    vault_file = data_dir / "credentials.vault.json"

    if master_file.is_symlink():
        raise RuntimeError("Super Teams 主密钥文件存在不安全的符号链接")
    if master_file.is_file():
        if not is_path_safe_no_reparse(master_file):
            raise RuntimeError("Super Teams 主密钥文件存在不安全的符号链接或目录联结")
        blob = master_file.read_bytes()
        if sys.platform == "win32":
            key_bytes = unprotect_bytes_dpapi(blob)
        else:
            key_bytes = blob
        if len(key_bytes) != 32:
            raise RuntimeError("Super Teams 主密钥长度校验失败（必须为 32 字节），拒绝覆盖密钥库")
        return key_bytes

    if _vault_has_dpapi_entries(vault_file):
        raise RuntimeError(
            "检测到 credentials.vault.json 已包含 DPAPI 托管密钥但缺失 .vault_master.dpapi；严禁生成替代密钥，已拒绝启动（Fail-Closed）"
        )

    new_key = secrets.token_bytes(32)
    out_blob = protect_bytes_dpapi(new_key) if sys.platform == "win32" else new_key
    tmp_file = data_dir / f".vault_master.dpapi.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    if sys.platform != "win32":
        fd = os.open(str(tmp_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, out_blob)
        finally:
            os.close(fd)
    else:
        tmp_file.write_bytes(out_blob)
    tmp_file.replace(master_file)
    if sys.platform != "win32":
        try:
            os.chmod(master_file, 0o600)
        except OSError:
            pass
    return new_key


def _discover_trusted_node_exe(override_path: str = "") -> Path | None:
    cands: list[Path] = []
    if override_path and override_path.strip():
        p = Path(override_path.strip()).expanduser()
        if p.is_absolute():
            cands.append(p)
    else:
        if sys.platform == "win32":
            la = Path(os.getenv("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local"))
            pf = Path(os.getenv("ProgramFiles") or r"C:\Program Files")
            pfx86 = Path(os.getenv("ProgramFiles(x86)") or r"C:\Program Files (x86)")
            cands.extend(
                [
                    la / "Programs" / "nodejs" / "node.exe",
                    pf / "nodejs" / "node.exe",
                    pfx86 / "nodejs" / "node.exe",
                    la
                    / "Programs"
                    / "DeepSeek Harness"
                    / "resources"
                    / "runtime"
                    / "primary-runtime"
                    / "dependencies"
                    / "node"
                    / "bin"
                    / "node.exe",
                ]
            )
        else:
            cands.extend([Path("/usr/bin/node"), Path("/usr/local/bin/node")])

    for cand in cands:
        if not cand.is_file():
            continue
        if sys.platform == "win32" and not is_pe_executable_file(cand):
            continue
        if not is_path_safe_no_reparse(cand):
            continue
        try:
            return cand.resolve()
        except OSError:
            continue
    return None


EMBEDDED_REQUIRED_FILES: tuple[str, ...] = (
    "daemon.js",
    "store.js",
    "adapters.js",
    "orchestrator.js",
    "local_bridge.js",
    "snapshot_diff.js",
    "workspace_tools.js",
    "antigravity_bridge.py",
)


class SuperTeamsBridgeService:
    """Zero-trust Bridge client, embedded headless Node daemon manager, SSE relay & offline reader for Super Teams."""

    def __init__(
        self,
        *,
        configured_dir: str = "",
        project_dir: Path | None = None,
        embedded_data_dir: Path | None = None,
        embedded_mode: bool | None = None,
        allow_agent_write_fn: Callable[[], bool] | None = None,
        allowed_workspace_roots: Sequence[Path | str] = (),
        allowed_local_llm_ports: Sequence[int] = (11434, 1234),
        node_exe_override: str = "",
        isolated_test: bool = False,
        listener_verifier: Callable[[int, int, Path | None], bool] | None = None,
    ) -> None:
        self.configured_dir = (configured_dir or "").strip()
        self._project_dir = Path(project_dir) if project_dir is not None else None
        self._embedded_data_dir_override = Path(embedded_data_dir) if embedded_data_dir is not None else None
        self._allow_agent_write_fn = allow_agent_write_fn or (lambda: False)
        self._allowed_workspace_roots = [str(Path(p)) for p in allowed_workspace_roots if str(p or "").strip()]
        self._allowed_local_llm_ports = [int(p) for p in allowed_local_llm_ports if 1 <= int(p) <= 65535]
        self._node_exe_override = (node_exe_override or "").strip()
        self.isolated_test = bool(isolated_test)
        self._listener_verifier = listener_verifier

        self._verified_snapshot: dict[str, Any] | None = None
        self._embedded_snapshot: dict[str, Any] | None = None
        self._cached_online: bool = False
        self._cached_busy_count: int = 0

        # Embedded daemon lifecycle fields
        self._daemon_lock = asyncio.Lock()
        self._restart_lock = asyncio.Lock()
        self._daemon_proc: asyncio.subprocess.Process | None = None
        self._starting_proc: asyncio.subprocess.Process | None = None
        self._starting_job: Win32JobObject | None = None
        self._daemon_job: Win32JobObject | None = None
        self._daemon_stderr_task: asyncio.Task[Any] | None = None
        self._daemon_stdout_task: asyncio.Task[Any] | None = None
        self._daemon_watch_task: asyncio.Task[Any] | None = None
        self._daemon_gen: int = 0
        self._stop_seq: int = 0
        self._daemon_stopping: bool = False
        self._daemon_last_error: str = ""
        self._daemon_restarts: list[float] = []
        self._embedded_runtime: dict[str, Any] | None = None

        if embedded_mode is not None:
            self._embedded_mode = bool(embedded_mode)
        else:
            self._embedded_mode = bool((not self.configured_dir) and (self._project_dir is not None or not self.isolated_test))

        if self._embedded_mode:
            self._discover_embedded_root()
        if not self._embedded_mode or self.configured_dir:
            self._discover_trusted_root()

    def is_embedded_enabled(self) -> bool:
        return bool(self._embedded_mode and self._embedded_snapshot is not None)

    def _effective_embedded_root(self) -> Path | None:
        base = self._project_dir or Path(__file__).resolve().parents[3]
        cand = base / "src" / "stayy" / "embedded" / "super_teams"
        if cand.is_dir():
            return cand
        meipass = getattr(sys, "_MEIPASS", None)
        if getattr(sys, "frozen", False) and meipass:
            frozen_cand = Path(str(meipass)) / "stayy" / "embedded" / "super_teams"
            if frozen_cand.is_dir():
                return frozen_cand
        return None

    def _effective_embedded_data_dir(self) -> Path:
        if self._embedded_data_dir_override is not None:
            return self._embedded_data_dir_override
        base = self._project_dir or Path(__file__).resolve().parents[3]
        return base / "data" / "super_teams"

    def _discover_embedded_root(self) -> dict[str, Any] | None:
        emb_dir = self._effective_embedded_root()
        node_exe = _discover_trusted_node_exe(self._node_exe_override)
        if emb_dir is None or node_exe is None:
            self._embedded_snapshot = None
            return None
        if not is_path_safe_no_reparse(emb_dir):
            self._embedded_snapshot = None
            return None
        file_hashes: dict[str, str] = {}
        for fname in EMBEDDED_REQUIRED_FILES:
            fp = emb_dir / fname
            if not fp.is_file() or not is_path_safe_no_reparse(fp):
                self._embedded_snapshot = None
                return None
            dig = _full_file_sha256(fp)
            if not dig:
                self._embedded_snapshot = None
                return None
            file_hashes[fname] = dig
        node_sha = _full_file_sha256(node_exe)
        if not node_sha:
            self._embedded_snapshot = None
            return None
        data_dir = self._effective_embedded_data_dir()
        app_root = self._project_dir or Path(__file__).resolve().parents[3]
        snap = {
            "embedded_dir": str(emb_dir.resolve()),
            "app_root": str(app_root.resolve()),
            "data_dir": str(data_dir),
            "node_exe": str(node_exe),
            "node_sha256": node_sha,
            "file_hashes": file_hashes,
        }
        self._embedded_snapshot = snap
        return snap

    def _candidate_root(self) -> Path | None:
        if self.configured_dir:
            p = Path(self.configured_dir).expanduser()
            return p if p.is_absolute() else None
        if not self.isolated_test:
            return DEFAULT_SUPER_TEAMS_DIR
        return None

    def _discover_trusted_root(self) -> dict[str, Any] | None:
        root = self._candidate_root()
        if root is None or not root.is_dir():
            self._verified_snapshot = None
            return None
        pkg_path = root / "package.json"
        main_js = root / "src" / "main" / "main.js"
        bridge_js = root / "src" / "main" / "local_bridge.js"
        nm_dir = root / "node_modules"
        electron_exe = nm_dir / "electron" / "dist" / "electron.exe"

        if not is_path_safe_no_reparse(root):
            self._verified_snapshot = None
            return None
        for fpath in (pkg_path, main_js, bridge_js):
            if not fpath.is_file() or not is_path_safe_no_reparse(fpath):
                self._verified_snapshot = None
                return None
        try:
            pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
        except Exception:
            self._verified_snapshot = None
            return None
        if not isinstance(pkg, dict) or pkg.get("name") != "super-teams" or pkg.get("main") != "src/main/main.js":
            self._verified_snapshot = None
            return None

        has_electron = False
        electron_sha = ""
        resolved_electron = ""
        if nm_dir.is_dir() and is_path_safe_no_reparse(nm_dir):
            try:
                nm_resolved = nm_dir.resolve()
                cand_resolved = electron_exe.resolve()
                if (
                    cand_resolved.is_relative_to(nm_resolved)
                    and cand_resolved.name.lower() == "electron.exe"
                    and cand_resolved.parent.name.lower() == "dist"
                    and cand_resolved.is_file()
                    and is_path_safe_no_reparse(cand_resolved)
                ):
                    with cand_resolved.open("rb") as fh:
                        if fh.read(2) == b"MZ":
                            electron_sha = _full_file_sha256(cand_resolved)
                            if electron_sha:
                                has_electron = True
                                resolved_electron = str(cand_resolved)
            except OSError:
                has_electron = False
                electron_sha = ""
                resolved_electron = ""

        snap = {
            "app_root": str(root.resolve()),
            "data_dir": str((root / "data").resolve()),
            "main_sha256": _full_file_sha256(main_js),
            "bridge_sha256": _full_file_sha256(bridge_js),
            "electron_exe": resolved_electron if has_electron else "",
            "electron_sha256": electron_sha,
        }
        self._verified_snapshot = snap
        return snap

    def is_configured(self) -> bool:
        return self._embedded_snapshot is not None or self._verified_snapshot is not None

    def cached_telemetry_summary(self) -> dict[str, Any]:
        return {
            "configured": self.is_configured(),
            "embedded": self.is_embedded_enabled(),
            "online": self._cached_online,
            "busy_count": self._cached_busy_count,
        }

    def health_summary(self) -> dict[str, Any]:
        """Sanitized in-memory health snapshot for `/admin/health` & desktop Launcher (zero secrets/paths)."""
        pid_alive = bool(self._daemon_proc is not None and self._daemon_proc.returncode is None)
        embedded = self.is_embedded_enabled()
        online = bool(self._cached_online or (embedded and pid_alive and self._embedded_runtime is not None))
        mode = "embedded_daemon" if embedded else ("desktop_bridge" if self._verified_snapshot is not None else "unconfigured")
        return {
            "configured": self.is_configured(),
            "embedded": embedded,
            "online": online,
            "pid_alive": pid_alive,
            "busy_count": int(self._cached_busy_count),
            "mode": mode,
        }

    @staticmethod
    def compute_workspace_id(workspace_path: str | Path) -> str:
        """Compute deterministic workspace ID matching embedded `local_bridge.js` without leaking host paths."""
        raw = str(workspace_path or "").strip()
        if not raw:
            return ""
        try:
            real_str = os.path.realpath(raw)
        except OSError:
            real_str = os.path.abspath(raw)
        norm = real_str.lower() if sys.platform == "win32" else real_str
        digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:12]
        return f"ws-{digest}"

    @classmethod
    def annotate_workspaces_for_stayy(
        cls,
        workspaces: list[dict[str, Any]],
        active_workspace: str | Path | None,
    ) -> tuple[list[dict[str, Any]], str]:
        """Tag & prioritize the workspace matching Stayy's active project (zero host paths returned)."""
        active_raw = str(active_workspace or "").strip()
        active_label = _extract_workspace_label(active_raw)
        active_id = cls.compute_workspace_id(active_raw) if active_raw else ""

        cleaned: list[dict[str, Any]] = []
        matched_idx = -1
        for raw_item in workspaces if isinstance(workspaces, list) else []:
            if not isinstance(raw_item, dict):
                continue
            wid = str(raw_item.get("id") or "").strip()
            wlabel = str(raw_item.get("label") or "").strip()
            if not wid and not wlabel:
                continue
            entry = {"id": wid, "label": wlabel, "is_stayy_active": False}
            cleaned.append(entry)
            if matched_idx < 0 and active_id and wid == active_id:
                matched_idx = len(cleaned) - 1

        if matched_idx < 0 and active_label:
            # Only fall back to label match for entries without deterministic `ws-<12hex>` IDs
            # so a different host directory sharing the same basename is never mislabeled active.
            lower_lbl = active_label.lower()
            for i, entry in enumerate(cleaned):
                wid_s = entry["id"]
                is_det_hash = bool(re.fullmatch(r"ws-[0-9a-f]{12}", wid_s))
                if (not is_det_hash) and entry["label"].lower() == lower_lbl:
                    matched_idx = i
                    break

        if matched_idx >= 0:
            cleaned[matched_idx]["is_stayy_active"] = True
            if matched_idx > 0:
                hit = cleaned.pop(matched_idx)
                cleaned.insert(0, hit)
            return cleaned, cleaned[0]["label"]

        return cleaned, active_label

    async def restart_embedded_daemon(self) -> dict[str, Any]:
        """Cleanly stop and restart the embedded Super Teams daemon (serialized & resetting crash throttle)."""
        if not self._embedded_mode:
            return {
                "ok": False,
                "embedded": False,
                "error_code": "not_embedded",
                "message": "当前未运行在内置 Super Teams 模式",
            }
        async with self._restart_lock:
            await self.stop_embedded_daemon()
            seq_after_stop = self._stop_seq
            self._daemon_restarts.clear()
            if self._stop_seq != seq_after_stop:
                return {
                    "ok": False,
                    "embedded": True,
                    "online": False,
                    "error_code": "cancelled_by_stop",
                    "message": "重启已被新的停止指令中止",
                }
            started = await self.start_embedded_daemon(expected_stop_seq=seq_after_stop)
            if not started.get("ok"):
                return {
                    "ok": False,
                    "embedded": True,
                    "online": False,
                    "error_code": str(started.get("error_code") or "daemon_start_failed"),
                    "message": str(started.get("message") or "重启内置 Super Teams 引擎失败"),
                }
            return {
                "ok": True,
                "embedded": True,
                "online": True,
                "message": "已重启 Stayy 内置 Super Teams 引擎",
                "health": self.health_summary(),
            }

    def _active_data_dir(self) -> Path | None:
        if self._embedded_mode and self._embedded_snapshot is not None:
            return Path(self._embedded_snapshot["data_dir"])
        snap = self._verified_snapshot or self._discover_trusted_root()
        if snap is not None:
            return Path(snap["data_dir"])
        return None

    @staticmethod
    def _verify_embedded_integrity_sync(snap: dict[str, Any]) -> tuple[bool, str]:
        """Verify Node binary & embedded JS/PY module SHA-256 hashes off the asyncio event loop."""
        emb_dir = Path(snap["embedded_dir"])
        node_exe = Path(snap["node_exe"])
        if not is_path_safe_no_reparse(node_exe) or _full_file_sha256(node_exe) != snap["node_sha256"]:
            return False, "Node.js 运行时完整性校验失败"
        for fname, exp_hash in snap["file_hashes"].items():
            fp = emb_dir / fname
            if not fp.is_file() or not is_path_safe_no_reparse(fp) or _full_file_sha256(fp) != exp_hash:
                return False, f"内置引擎模块校验失败 ({fname})，已阻止启动"
        return True, ""

    async def start_embedded_daemon(self, *, expected_stop_seq: int | None = None) -> dict[str, Any]:
        """Verify hashes & DPAPI key, then spawn embedded headless `node.exe daemon.js` inside Win32 Job Object."""
        if not self._embedded_mode:
            return {"ok": False, "error_code": "not_embedded", "message": "未启用内置 Super Teams 模式"}
        if is_process_elevated():
            self._daemon_last_error = "管理员权限进程下禁止直接拉起内置 Node 守护引擎"
            return {"ok": False, "error_code": "elevated_denied", "message": self._daemon_last_error}

        req_stop_seq = self._stop_seq if expected_stop_seq is None else int(expected_stop_seq)
        async with self._daemon_lock:
            if self._stop_seq != req_stop_seq:
                return {"ok": False, "error_code": "cancelled_by_stop", "message": "守护进程在启动前已收到停止指令"}
            if (
                self._daemon_proc is not None
                and self._daemon_proc.returncode is None
                and self._embedded_runtime is not None
            ):
                return {"ok": True, "already_running": True, **self._embedded_runtime}

            snap = self._embedded_snapshot
            if snap is None:
                snap = await asyncio.to_thread(self._discover_embedded_root)
            if self._stop_seq != req_stop_seq:
                return {"ok": False, "error_code": "cancelled_by_stop", "message": "守护进程启动已被停止指令取消"}
            if snap is None:
                self._daemon_last_error = "未检测到内置 Super Teams 引擎文件或 Node.js 运行时"
                return {"ok": False, "error_code": "embedded_unavailable", "message": self._daemon_last_error}

            emb_dir = Path(snap["embedded_dir"])
            node_exe = Path(snap["node_exe"])
            ok_integrity, err_integrity = await asyncio.to_thread(self._verify_embedded_integrity_sync, snap)
            if self._stop_seq != req_stop_seq:
                return {"ok": False, "error_code": "cancelled_by_stop", "message": "守护进程启动已被停止指令取消"}
            if not ok_integrity:
                self._embedded_snapshot = None
                self._daemon_last_error = err_integrity
                return {"ok": False, "error_code": "hash_mismatch", "message": self._daemon_last_error}

            data_dir = Path(snap["data_dir"])
            try:
                master_key_bytes = await asyncio.to_thread(ensure_or_load_vault_master_key, data_dir)
            except Exception as exc:
                self._daemon_last_error = _redact_text_paths(str(exc))[:300]
                return {"ok": False, "error_code": "vault_key_failed", "message": self._daemon_last_error}

            if self._stop_seq != req_stop_seq:
                return {"ok": False, "error_code": "cancelled_by_stop", "message": "守护进程启动已被停止指令取消"}

            self._daemon_stopping = False
            self._daemon_gen += 1
            cur_gen = self._daemon_gen
            bridge_token = secrets.token_hex(32)

            daemon_js = emb_dir / "daemon.js"
            proc: asyncio.subprocess.Process | None = None
            job = Win32JobObject()
            stderr_lines: list[str] = []
            stderr_task: asyncio.Task[Any] | None = None
            stdout_task: asyncio.Task[Any] | None = None

            async def _cleanup_failed_start() -> None:
                self._starting_proc = None
                self._starting_job = None
                if proc is not None and proc.pid:
                    await asyncio.to_thread(job.terminate, pid_fallback=proc.pid)
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=2.0)
                    except Exception:
                        pass
                else:
                    job.close()
                for t in (stderr_task, stdout_task):
                    if t is not None and not t.done():
                        t.cancel()
                self._daemon_proc = None
                self._daemon_job = None
                self._embedded_runtime = None
                self._cached_online = False

            async def _drain_stream(stream: asyncio.StreamReader | None, buf_list: list[str] | None = None) -> None:
                if stream is None:
                    return
                pending = bytearray()
                line_cap = 1024
                discarding_tail = False
                try:
                    while True:
                        chunk = await stream.read(65536)
                        if not chunk:
                            break
                        if buf_list is None:
                            continue
                        pos = 0
                        while pos < len(chunk):
                            nl = chunk.find(b"\n", pos)
                            if nl < 0:
                                if not discarding_tail:
                                    rem = line_cap - len(pending)
                                    if rem > 0:
                                        pending.extend(chunk[pos : pos + rem])
                                    if len(chunk) - pos > rem:
                                        discarding_tail = True
                                break
                            if not discarding_tail:
                                rem = line_cap - len(pending)
                                if rem > 0:
                                    pending.extend(chunk[pos : min(nl, pos + rem)])
                            txt = bytes(pending).decode("utf-8", errors="replace").strip()
                            pending.clear()
                            discarding_tail = False
                            if txt:
                                buf_list.append(_redact_text_paths(txt)[:300])
                                if len(buf_list) > 20:
                                    del buf_list[0]
                            pos = nl + 1
                    if buf_list is not None and pending:
                        txt = bytes(pending).decode("utf-8", errors="replace").strip()
                        if txt:
                            buf_list.append(_redact_text_paths(txt)[:300])
                            if len(buf_list) > 20:
                                del buf_list[0]
                except asyncio.CancelledError:
                    raise
                except Exception:
                    pass

            try:
                proc = await asyncio.create_subprocess_exec(
                    str(node_exe),
                    str(daemon_js),
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    cwd=str(emb_dir),
                    env=sanitized_stayy_subprocess_env(),
                    creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0,
                )
                self._starting_proc = proc
                self._starting_job = job
                if sys.platform == "win32" and proc.pid and not job.assign_pid(proc.pid):
                    await _cleanup_failed_start()
                    self._daemon_last_error = "无法将内置 Super Teams 守护进程加入 Win32 Job Object"
                    return {"ok": False, "error_code": "job_bind_failed", "message": self._daemon_last_error}

                if self._stop_seq != req_stop_seq:
                    await _cleanup_failed_start()
                    return {"ok": False, "error_code": "cancelled_by_stop", "message": "守护进程启动已被停止指令取消"}

                stderr_task = asyncio.create_task(_drain_stream(proc.stderr, stderr_lines))
                bootstrap_obj = {
                    "vaultMasterKeyHex": master_key_bytes.hex(),
                    "bridgeToken": bridge_token,
                    "dataDir": str(data_dir),
                    "appRoot": snap["app_root"],
                    "pythonExe": sys.executable,
                    "allowedWorkspaceRoots": list(self._allowed_workspace_roots),
                    "allowedLocalLlmPorts": list(self._allowed_local_llm_ports),
                }
                assert proc.stdin is not None
                proc.stdin.write((json.dumps(bootstrap_obj, ensure_ascii=False) + "\n").encode("utf-8"))
                await proc.stdin.drain()
                proc.stdin.close()

                assert proc.stdout is not None
                first_line_b = await asyncio.wait_for(proc.stdout.readline(), timeout=15.0)
                if self._stop_seq != req_stop_seq:
                    await _cleanup_failed_start()
                    return {"ok": False, "error_code": "cancelled_by_stop", "message": "守护进程启动已被停止指令取消"}
                first_line = first_line_b.decode("utf-8", errors="replace").strip()
                if not first_line:
                    await asyncio.sleep(0.05)
                    rc = proc.returncode if proc.returncode is not None else await asyncio.wait_for(proc.wait(), timeout=2.0)
                    err_hint = " | ".join(stderr_lines[-3:])
                    raise RuntimeError(err_hint or f"守护进程启动后未返回就绪信令 (exit={rc})")
                ready = json.loads(first_line)
                if not isinstance(ready, dict) or not ready.get("ready"):
                    raise RuntimeError("无效的守护进程就绪响应")
                r_port = int(ready.get("port") or 0)
                r_pid = int(ready.get("pid") or 0)
                r_inst = str(ready.get("instanceId") or "")
                if not (1 <= r_port <= 65535) or r_pid <= 0 or (proc.pid and r_pid != proc.pid):
                    raise RuntimeError("守护进程端口或 PID 校对不一致")

                stdout_task = asyncio.create_task(_drain_stream(proc.stdout, None))
                old_job = self._daemon_job
                old_stdout_task = self._daemon_stdout_task
                old_stderr_task = self._daemon_stderr_task
                self._starting_proc = None
                self._starting_job = None
                self._daemon_proc = proc
                self._daemon_job = job
                self._daemon_stderr_task = stderr_task
                self._daemon_stdout_task = stdout_task
                if old_job is not None and old_job is not job:
                    try:
                        old_job.close()
                    except Exception:
                        pass
                for old_t in (old_stdout_task, old_stderr_task):
                    if old_t is not None and not old_t.done():
                        old_t.cancel()
                self._daemon_last_error = ""
                self._embedded_runtime = {
                    "port": r_port,
                    "pid": r_pid,
                    "token": bridge_token,
                    "instance_id": r_inst,
                    "gen": cur_gen,
                    "expected_exe": node_exe,
                }
                self._cached_online = True

                async def _watch_daemon_exit() -> None:
                    try:
                        await proc.wait()
                    except asyncio.CancelledError:
                        return
                    if self._daemon_stopping or self._daemon_gen != cur_gen or self._stop_seq != req_stop_seq:
                        return
                    self._embedded_runtime = None
                    self._cached_online = False
                    self._daemon_last_error = "内置 Super Teams 守护进程意外退出"
                    if self._daemon_job is job:
                        try:
                            job.close()
                        except Exception:
                            pass
                        self._daemon_job = None
                    for dt in (self._daemon_stdout_task, self._daemon_stderr_task):
                        if dt is not None and not dt.done():
                            dt.cancel()
                    now_m = time.monotonic()
                    self._daemon_restarts = [t for t in self._daemon_restarts if now_m - t < 300.0]
                    if len(self._daemon_restarts) >= 5:
                        logger.error("Super Teams embedded daemon exceeded restart budget (5/5m)")
                        return
                    delay = min(8.0, 1.0 * (2 ** len(self._daemon_restarts)))
                    self._daemon_restarts.append(now_m)
                    await asyncio.sleep(delay)
                    if not self._daemon_stopping and self._daemon_gen == cur_gen and self._stop_seq == req_stop_seq:
                        await self.start_embedded_daemon(expected_stop_seq=req_stop_seq)

                if (
                    self._daemon_watch_task is not None
                    and self._daemon_watch_task is not asyncio.current_task()
                    and not self._daemon_watch_task.done()
                ):
                    self._daemon_watch_task.cancel()
                self._daemon_watch_task = asyncio.create_task(_watch_daemon_exit())
                return {"ok": True, "port": r_port, "pid": r_pid, "instance_id": r_inst}
            except asyncio.CancelledError:
                try:
                    await asyncio.shield(_cleanup_failed_start())
                except Exception:
                    pass
                raise
            except Exception as exc:
                self._daemon_last_error = _redact_text_paths(str(exc))[:300]
                await _cleanup_failed_start()
                return {"ok": False, "error_code": "daemon_start_failed", "message": self._daemon_last_error}

    async def stop_embedded_daemon(self) -> None:
        """Stop auto-restart watcher cleanly and terminate embedded Node process tree via Win32 Job Object."""
        self._stop_seq += 1
        self._daemon_stopping = True
        self._daemon_gen += 1
        self._embedded_runtime = None
        self._cached_online = False

        # Abort any in-flight startup subprocess so waiting on _daemon_lock cannot stall for 15s
        sp = self._starting_proc
        sj = self._starting_job
        if sp is not None and sp.returncode is None:
            try:
                sp.terminate()
            except Exception:
                pass
        if sj is not None:
            try:
                await asyncio.to_thread(sj.terminate, pid_fallback=int(sp.pid) if sp and sp.pid else 0)
            except Exception:
                pass

        watch = self._daemon_watch_task
        self._daemon_watch_task = None
        if watch is not None and not watch.done():
            watch.cancel()

        async with self._daemon_lock:
            self._stop_seq += 1
            self._daemon_stopping = True
            self._daemon_gen += 1
            self._embedded_runtime = None
            self._cached_online = False
            watch2 = self._daemon_watch_task
            self._daemon_watch_task = None
            if watch2 is not None and not watch2.done():
                watch2.cancel()
            for w in (watch, watch2):
                if w is not None and w is not asyncio.current_task() and not w.done():
                    try:
                        await asyncio.wait_for(asyncio.gather(w, return_exceptions=True), timeout=1.0)
                    except Exception:
                        pass
            proc = self._daemon_proc
            job = self._daemon_job
            t_out = self._daemon_stdout_task
            t_err = self._daemon_stderr_task
            self._daemon_proc = None
            self._daemon_job = None
            self._daemon_stdout_task = None
            self._daemon_stderr_task = None

            pid = int(proc.pid) if proc and proc.pid else 0
            if proc is not None and proc.returncode is None:
                try:
                    proc.terminate()
                except Exception:
                    pass
                try:
                    await asyncio.wait_for(proc.wait(), timeout=1.5)
                except Exception:
                    pass
            if job is not None:
                await asyncio.to_thread(job.terminate, pid_fallback=pid)
            for t in (t_out, t_err):
                if t is not None and not t.done():
                    t.cancel()
                    try:
                        await t
                    except BaseException:
                        pass

    def _read_runtime_descriptor(self) -> dict[str, Any] | None:
        emb_rt = self._embedded_runtime
        if emb_rt is not None and self._daemon_proc is not None and self._daemon_proc.returncode is None:
            port = int(emb_rt["port"])
            pid = int(emb_rt["pid"])
            expected_exe: Path | None = emb_rt.get("expected_exe")
            if self._listener_verifier is not None:
                if not self._listener_verifier(port, pid, expected_exe):
                    return None
            elif sys.platform == "win32":
                if not _loopback_port_owner_matches_win32(port, pid):
                    return None
                proc_img = _query_process_image_win32(pid)
                if not proc_img or expected_exe is None:
                    return None
                if os.path.normcase(os.path.abspath(proc_img)) != os.path.normcase(str(expected_exe)):
                    return None
            return {
                "port": port,
                "pid": pid,
                "token": str(emb_rt["token"]),
                "instance_id": str(emb_rt["instance_id"]),
            }

        snap = self._verified_snapshot or self._discover_trusted_root()
        if snap is None:
            return None
        data_dir = Path(snap["data_dir"])
        rt_path = data_dir / "bridge.runtime.json"
        if not rt_path.is_file() or not is_path_safe_no_reparse(rt_path):
            return None
        try:
            st = rt_path.stat()
            if st.st_size <= 0 or st.st_size > MAX_RUNTIME_FILE_BYTES:
                return None
            raw = json.loads(rt_path.read_text(encoding="utf-8"))
        except Exception:
            return None
        if not isinstance(raw, dict):
            return None
        if int(raw.get("protocolVersion") or 0) != 1:
            return None
        port = int(raw.get("port") or 0)
        pid = int(raw.get("pid") or 0)
        token = str(raw.get("token") or "").strip()
        instance_id = str(raw.get("instanceId") or "").strip()
        if not (1 <= port <= 65535) or pid <= 0 or not token:
            return None

        expected_exe = Path(snap["electron_exe"]) if snap.get("electron_exe") else None
        if self._listener_verifier is not None:
            if not self._listener_verifier(port, pid, expected_exe):
                return None
        else:
            if sys.platform == "win32":
                if not _loopback_port_owner_matches_win32(port, pid):
                    return None
                proc_img = _query_process_image_win32(pid)
                if not proc_img:
                    return None
                if not (self.isolated_test and pid == os.getpid()):
                    if expected_exe is None:
                        return None
                    if os.path.normcase(os.path.abspath(proc_img)) != os.path.normcase(str(expected_exe)):
                        return None

        return {
            "port": port,
            "pid": pid,
            "token": token,
            "instance_id": instance_id,
        }

    def _http_call_sync(
        self,
        method: str,
        req_path: str,
        body_obj: dict[str, Any] | None = None,
        *,
        timeout: float = 10.0,
    ) -> tuple[str, int, dict[str, Any] | None, str]:
        """Execute direct `127.0.0.1` HTTP request without proxy or redirect following.

        Returns `(kind, http_status, json_body, error_message)` where `kind` is:
        `'ok' | 'auth_failed' | 'api_error' | 'offline'`.
        """
        rt = self._read_runtime_descriptor()
        if rt is None:
            self._cached_online = False
            return "offline", 0, None, "Super Teams 桌面端未运行"

        port = int(rt["port"])
        token = str(rt["token"])
        raw_body: bytes | None = None
        headers = {
            "Host": f"127.0.0.1:{port}",
            "Authorization": f"Bearer {token}",
            "Connection": "close",
        }
        if body_obj is not None:
            raw_body = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
            headers["Content-Length"] = str(len(raw_body))

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        try:
            conn.request(method, req_path, body=raw_body, headers=headers)
            resp = conn.getresponse()
            status = int(resp.status)
            data_bytes = resp.read(MAX_HTTP_RESPONSE_BYTES + 1)
            if len(data_bytes) > MAX_HTTP_RESPONSE_BYTES:
                return "api_error", 502, None, "Super Teams 响应体积超过 8MB 安全上限"
        except (OSError, http.client.HTTPException) as exc:
            self._cached_online = False
            return "offline", 0, None, f"Super Teams 桌面端未连接：{_redact_text_paths(str(exc))[:200]}"
        finally:
            try:
                conn.close()
            except Exception:
                pass

        parsed: dict[str, Any] | None = None
        try:
            maybe = json.loads(data_bytes.decode("utf-8", errors="replace"))
            if isinstance(maybe, dict):
                parsed = maybe
        except Exception:
            parsed = None

        if status in (401, 403):
            self._cached_online = False
            return (
                "auth_failed",
                status,
                parsed,
                str((parsed or {}).get("message") or "Super Teams 本地桥接鉴权未通过，请重启桌面端"),
            )
        if 200 <= status < 300 and parsed is not None:
            self._cached_online = True
            return "ok", status, parsed, ""
        err_msg = str((parsed or {}).get("message") or f"Super Teams Bridge HTTP {status}")
        return "api_error", status, parsed, err_msg

    def _read_offline_raw_state(self) -> dict[str, Any] | None:
        data_dir = self._active_data_dir()
        if data_dir is None:
            return None
        for fname in ("agent-wechat-state.json", "agent-wechat-state.json.bak"):
            fpath = data_dir / fname
            for attempt in range(2):
                if not fpath.is_file() or not is_path_safe_no_reparse(fpath):
                    break
                try:
                    with fpath.open("rb") as fh:
                        st = os.fstat(fh.fileno())
                        if st.st_size <= 0 or st.st_size > MAX_STATE_FILE_BYTES:
                            break
                        raw = json.loads(fh.read().decode("utf-8"))
                    if isinstance(raw, dict) and isinstance(raw.get("chats"), list) and isinstance(raw.get("agents"), list):
                        return raw
                except Exception:
                    if attempt == 0:
                        time.sleep(0.08)
        return None

    async def get_state(self) -> dict[str, Any]:
        """Get Super Teams overview (live Bridge first, strict fail-closed on 401/403, offline fallback)."""
        stayy_write_allowed = bool(self._allow_agent_write_fn())
        if self._embedded_mode:
            if self._embedded_snapshot is None:
                await asyncio.to_thread(self._discover_embedded_root)
        elif self._verified_snapshot is None:
            await asyncio.to_thread(self._discover_trusted_root)
        embedded = self.is_embedded_enabled()
        if not self.is_configured():
            return {
                "ok": False,
                "configured": False,
                "embedded": False,
                "online": False,
                "mode": "unconfigured",
                "stayy_write_allowed": stayy_write_allowed,
                "error_code": "unconfigured",
                "message": "未在本机配置或检测到 Super Teams",
            }

        kind, _status, body, err_msg = await asyncio.to_thread(self._http_call_sync, "GET", "/api/v1/state", None, timeout=6.0)
        if kind == "auth_failed":
            return {
                "ok": False,
                "configured": True,
                "embedded": embedded,
                "online": False,
                "mode": "auth_failed",
                "stayy_write_allowed": stayy_write_allowed,
                "error_code": "bridge_auth_failed",
                "message": err_msg,
            }
        if kind == "ok" and body is not None:
            chats = body.get("chats") if isinstance(body.get("chats"), list) else []
            self._cached_busy_count = sum(1 for c in chats if isinstance(c, dict) and c.get("busy"))
            return {
                "ok": True,
                "configured": True,
                "embedded": embedded,
                "online": True,
                "mode": "online",
                "stayy_write_allowed": stayy_write_allowed,
                "instanceId": str(body.get("instanceId") or ""),
                "rev": int(body.get("rev") or 0),
                "userName": str(body.get("userName") or "我"),
                "agents": body.get("agents") or [],
                "chats": chats,
            }

        raw_offline = await asyncio.to_thread(self._read_offline_raw_state)
        self._cached_busy_count = 0
        if raw_offline is None:
            return {
                "ok": False,
                "configured": True,
                "embedded": embedded,
                "online": False,
                "mode": "daemon_error" if (embedded and self._daemon_last_error) else "offline_unavailable",
                "stayy_write_allowed": stayy_write_allowed,
                "error_code": "daemon_failed" if (embedded and self._daemon_last_error) else "desktop_offline",
                "message": self._daemon_last_error or "Super Teams 服务未启动，且本地状态快照暂不可读",
            }
        projected = project_state_summary_offline(raw_offline)
        return {
            "ok": True,
            "configured": True,
            "embedded": embedded,
            "online": False,
            "mode": "offline_readonly",
            "stayy_write_allowed": stayy_write_allowed,
            "instanceId": "",
            "rev": 0,
            **({"daemonError": self._daemon_last_error} if embedded and self._daemon_last_error else {}),
            **projected,
        }

    async def get_chat_detail(
        self,
        chat_id: str,
        *,
        limit: int = DEFAULT_CHAT_LIMIT,
        before: str = "",
    ) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        if not cid:
            return {"ok": False, "error_code": "invalid_chat_id", "message": "缺少会话 ID"}
        safe_limit = max(1, min(MAX_CHAT_LIMIT, int(limit or DEFAULT_CHAT_LIMIT)))
        qs = urlencode({"limit": safe_limit, **({"before": before} if before else {})})
        req_path = f"/api/v1/chats/{quote(cid, safe='')}?{qs}"

        kind, status, body, err_msg = await asyncio.to_thread(self._http_call_sync, "GET", req_path, None, timeout=8.0)
        if kind == "auth_failed":
            return {"ok": False, "error_code": "bridge_auth_failed", "message": err_msg}
        if kind == "ok" and body is not None:
            return {
                "ok": True,
                "online": True,
                "mode": "online",
                "stayy_write_allowed": bool(self._allow_agent_write_fn()),
                "instanceId": str(body.get("instanceId") or ""),
                "rev": int(body.get("rev") or 0),
                "chat": body.get("chat"),
            }
        if kind == "api_error" and status == 404:
            return {"ok": False, "error_code": "chat_not_found", "message": "目标 Super Teams 会话不存在"}

        raw_offline = await asyncio.to_thread(self._read_offline_raw_state)
        if raw_offline is None:
            return {"ok": False, "error_code": "desktop_offline", "message": "Super Teams 桌面端未运行"}
        chat_obj = next(
            (c for c in (raw_offline.get("chats") or []) if isinstance(c, dict) and c.get("id") == cid),
            None,
        )
        if chat_obj is None:
            return {"ok": False, "error_code": "chat_not_found", "message": "目标 Super Teams 会话不存在"}
        return {
            "ok": True,
            "online": False,
            "mode": "offline_readonly",
            "stayy_write_allowed": bool(self._allow_agent_write_fn()),
            "instanceId": "",
            "rev": 0,
            "chat": project_chat_detail_offline(chat_obj, raw_offline, limit=safe_limit, before=before),
        }

    def _map_write_result(self, kind: str, status: int, body: dict[str, Any] | None, err_msg: str) -> dict[str, Any]:
        if kind == "ok" and body is not None:
            return body
        if kind == "auth_failed":
            return {"ok": False, "error_code": "bridge_auth_failed", "message": err_msg}
        if kind == "offline":
            return {
                "ok": False,
                "error_code": "desktop_offline",
                "message": "Super Teams 电脑端未运行，请先点击「唤醒桌面端」后再操作",
            }
        return {
            "ok": False,
            "error_code": str((body or {}).get("error") or f"http_{status}"),
            "message": err_msg,
            **(
                {"pinboard": body.get("pinboard")}
                if isinstance(body, dict) and "pinboard" in body
                else {}
            ),
            **(
                {"reason": body.get("reason")}
                if isinstance(body, dict) and "reason" in body
                else {}
            ),
            **(
                {"currentRunToken": body.get("currentRunToken")}
                if isinstance(body, dict) and "currentRunToken" in body
                else {}
            ),
        }

    async def send_message(
        self,
        chat_id: str,
        content: str,
        *,
        target_agent_ids: list[str] | None = None,
        thinking_effort: str = "auto",
        force_read_only_once: bool = False,
        extra_round_only: bool = False,
        summarize_only: bool = False,
        client_id: str = "",
    ) -> dict[str, Any]:
        """Dispatch chat message via Bridge while server-enforcing `stayy_allow_agent_write` policy."""
        cid = (chat_id or "").strip()
        if not cid:
            return {"ok": False, "error_code": "invalid_chat_id", "message": "缺少目标会话 ID"}
        stayy_allows_write = bool(self._allow_agent_write_fn())
        # Astra P0-1 hard enforcement: client can only tighten read-only, NEVER relax host policy
        effective_force_read_only = (not stayy_allows_write) or bool(force_read_only_once)
        payload: dict[str, Any] = {
            "content": str(content or "")[:16000],
            "targetAgentIds": [str(x) for x in (target_agent_ids or []) if isinstance(x, str)][:20],
            "thinkingEffort": str(thinking_effort or "auto"),
            "forceReadOnlyOnce": effective_force_read_only,
            "extraRoundOnly": bool(extra_round_only),
            "summarizeOnly": bool(summarize_only),
        }
        if client_id:
            payload["clientId"] = str(client_id)[:80]

        req_path = f"/api/v1/chats/{quote(cid, safe='')}/messages"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", req_path, payload, timeout=12.0
        )
        res = self._map_write_result(kind, status, body, err_msg)
        res["effective_read_only_enforced"] = effective_force_read_only
        return res

    async def stop_chat(self, chat_id: str, *, run_token: str = "") -> dict[str, Any]:
        cid = (chat_id or "").strip()
        req_path = f"/api/v1/chats/{quote(cid, safe='')}/stop"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync,
            "POST",
            req_path,
            {"runToken": str(run_token or "").strip()},
            timeout=8.0,
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def save_pinboard(
        self,
        chat_id: str,
        content: str,
        *,
        expected_version: int | None = None,
    ) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        req_path = f"/api/v1/chats/{quote(cid, safe='')}/pinboard"
        payload: dict[str, Any] = {"content": str(content or "")[:8000]}
        if expected_version is not None:
            payload["expectedVersion"] = int(expected_version)
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "PUT", req_path, payload, timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def refresh_pinboard(self, chat_id: str) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        req_path = f"/api/v1/chats/{quote(cid, safe='')}/pinboard/refresh"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", req_path, {}, timeout=60.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def upsert_task(self, chat_id: str, task: dict[str, Any]) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        req_path = f"/api/v1/chats/{quote(cid, safe='')}/tasks"
        clean_task: dict[str, Any] = {}
        if isinstance(task.get("id"), str):
            clean_task["id"] = task["id"]
        if task.get("title") is not None:
            clean_task["title"] = str(task["title"])
        if task.get("status") is not None:
            clean_task["status"] = str(task["status"])
        if task.get("assigneeId") is not None:
            clean_task["assigneeId"] = str(task["assigneeId"])
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", req_path, clean_task, timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def delete_task(self, chat_id: str, task_id: str) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        tid = (task_id or "").strip()
        req_path = f"/api/v1/chats/{quote(cid, safe='')}/tasks/{quote(tid, safe='')}"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "DELETE", req_path, None, timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def clear_done_tasks(self, chat_id: str) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        req_path = f"/api/v1/chats/{quote(cid, safe='')}/tasks/clear-done"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", req_path, {}, timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def extract_tasks(self, chat_id: str) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        req_path = f"/api/v1/chats/{quote(cid, safe='')}/tasks/extract"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", req_path, {}, timeout=60.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    def _launch_or_focus_sync(self, *, background: bool) -> tuple[bool, str, str]:
        if is_process_elevated():
            return False, "elevated_denied", "出于权限隔离策略，Stayy 在管理员权限进程下禁止启动外部桌面程序"

        snap = self._verified_snapshot or self._discover_trusted_root()
        if snap is None or not snap.get("electron_exe"):
            return False, "binary_unavailable", "未在本机受信位置检测到 Super Teams 可执行文件"

        # If bridge is already online and user requested foreground focus, call window/focus directly
        kind, _st, _body, err = self._http_call_sync("GET", "/api/v1/health", None, timeout=2.0)
        if kind == "auth_failed":
            return False, "bridge_auth_failed", err
        if kind == "ok":
            if background:
                return True, "", "Super Teams 后台桥接已在线"
            fk, fst, fbody, ferr = self._http_call_sync("POST", "/api/v1/window/focus", {}, timeout=4.0)
            if fk == "ok":
                return True, "", "已将「Super Teams」置前到电脑屏幕，可在放大镜中查看或操作"
            return False, f"http_{fst}", str((fbody or {}).get("message") or ferr)

        electron_exe = Path(snap["electron_exe"])
        app_root = Path(snap["app_root"])
        pkg_json = app_root / "package.json"
        main_js = app_root / "src" / "main" / "main.js"
        bridge_js = app_root / "src" / "main" / "local_bridge.js"
        for p_chk in (electron_exe, app_root, pkg_json, main_js, bridge_js):
            if not p_chk.exists() or not is_path_safe_no_reparse(p_chk):
                self._verified_snapshot = None
                return False, "unsafe_path", "Super Teams 目录存在重解析点、符号链接或缺失关键文件，已阻止启动"
        if (
            _full_file_sha256(electron_exe) != snap["electron_sha256"]
            or _full_file_sha256(main_js) != snap["main_sha256"]
            or _full_file_sha256(bridge_js) != snap["bridge_sha256"]
        ):
            self._verified_snapshot = None
            return False, "hash_mismatch", "Super Teams 核心代码自发现后发生变化，已阻止启动"

        cmd = [str(electron_exe), str(app_root)]
        if background:
            cmd.append("--background")
        try:
            subprocess.Popen(
                cmd,
                cwd=str(app_root),
                env=sanitized_subprocess_env(),
                close_fds=True,
            )
        except Exception as exc:
            return False, "spawn_failed", f"启动 Super Teams 失败：{_redact_text_paths(str(exc))[:200]}"

        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            hk, _hst, _hbody, _herr = self._http_call_sync("GET", "/api/v1/health", None, timeout=1.5)
            if hk == "ok":
                return (
                    True,
                    "",
                    "已静默唤醒「Super Teams」后台协作桥接"
                    if background
                    else "已打开「Super Teams」桌面端，可通过放大镜查看",
                )
            if hk == "auth_failed":
                return False, "bridge_auth_failed", "Super Teams 启动后桥接鉴权失败"
            time.sleep(0.25)

        return False, "wake_timeout", "Super Teams 进程已拉起，但等待本地桥接就绪超时，请稍后刷新状态"

    async def wake_desktop(self, *, background: bool = False) -> dict[str, Any]:
        if self._embedded_mode:
            started = await self.start_embedded_daemon()
            if not started.get("ok"):
                return {
                    "ok": False,
                    "embedded": True,
                    "background": True,
                    "error_code": str(started.get("error_code") or "daemon_start_failed"),
                    "message": str(started.get("message") or "无法启动内置 Super Teams 服务"),
                }
            return {
                "ok": True,
                "embedded": True,
                "background": True,
                "message": "已启动 Stayy 内置 Super Teams 引擎（无需单独桌面窗口）",
                "state": await self.get_state(),
            }
        ok, err_code, message = await asyncio.to_thread(self._launch_or_focus_sync, background=background)
        res: dict[str, Any] = {"ok": ok, "background": bool(background), "message": message}
        if err_code:
            res["error_code"] = err_code
        if ok:
            res["state"] = await self.get_state()
        return res

    async def get_workspaces(self) -> dict[str, Any]:
        kind, status, body, err_msg = await asyncio.to_thread(self._http_call_sync, "GET", "/api/v1/workspaces", None, timeout=6.0)
        return self._map_write_result(kind, status, body, err_msg)

    async def create_chat(self, payload: dict[str, Any]) -> dict[str, Any]:
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", "/api/v1/chats", dict(payload or {}), timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def update_chat(self, chat_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        req_path = f"/api/v1/chats/{quote(cid, safe='')}"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "PATCH", req_path, dict(patch or {}), timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def delete_chat(self, chat_id: str) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        req_path = f"/api/v1/chats/{quote(cid, safe='')}"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "DELETE", req_path, None, timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def clear_chat(self, chat_id: str) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        req_path = f"/api/v1/chats/{quote(cid, safe='')}/clear"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", req_path, {}, timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def delete_message(self, chat_id: str, message_id: str) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        mid = (message_id or "").strip()
        req_path = f"/api/v1/chats/{quote(cid, safe='')}/messages/{quote(mid, safe='')}"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "DELETE", req_path, None, timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def upsert_agent(self, agent_patch: dict[str, Any]) -> dict[str, Any]:
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", "/api/v1/agents", dict(agent_patch or {}), timeout=10.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def delete_agent(self, agent_id: str) -> dict[str, Any]:
        aid = (agent_id or "").strip()
        req_path = f"/api/v1/agents/{quote(aid, safe='')}"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "DELETE", req_path, None, timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def test_agent(self, agent_id: str) -> dict[str, Any]:
        aid = (agent_id or "").strip()
        req_path = f"/api/v1/agents/{quote(aid, safe='')}/test"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", req_path, {}, timeout=25.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def get_snapshot_diff(self, chat_id: str, snapshot_id: str) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        sid = (snapshot_id or "").strip()
        req_path = f"/api/v1/chats/{quote(cid, safe='')}/snapshots/{quote(sid, safe='')}"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "GET", req_path, None, timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def revert_snapshot(self, chat_id: str, snapshot_id: str) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        sid = (snapshot_id or "").strip()
        allow_write = bool(self._allow_agent_write_fn())
        if not allow_write:
            return {"ok": False, "error_code": "write_disabled", "message": "宿主未开启代理写权限（STAYY_ALLOW_AGENT_WRITE=false），禁止回滚代码"}
        req_path = f"/api/v1/chats/{quote(cid, safe='')}/snapshots/{quote(sid, safe='')}/revert"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", req_path, {"allowWrite": True}, timeout=12.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def stream_events_loop(
        self,
        on_event: Callable[[dict[str, Any]], Awaitable[None]],
        stop_event: asyncio.Event,
    ) -> None:
        """Maintain single authenticated loopback SSE subscription while Stayy subscribers exist."""
        last_instance_id = ""
        last_rev = -1
        backoff = 0.6

        was_ever_online = False
        offline_notified = False
        while not stop_event.is_set():
            rt = await asyncio.to_thread(self._read_runtime_descriptor)
            if rt is None:
                self._cached_online = False
                if was_ever_online and not offline_notified:
                    offline_notified = True
                    try:
                        await on_event({"type": "st_resync_required", "reason": "bridge_offline"})
                    except Exception:
                        pass
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    pass
                continue

            port = int(rt["port"])
            token = str(rt["token"])
            reader: asyncio.StreamReader | None = None
            writer: asyncio.StreamWriter | None = None
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", port, limit=MAX_SSE_LINE_BYTES),
                    timeout=5.0,
                )
                req_raw = (
                    f"GET /api/v1/events HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Authorization: Bearer {token}\r\n"
                    f"Accept: text/event-stream\r\n"
                    f"Connection: keep-alive\r\n\r\n"
                ).encode("utf-8")
                writer.write(req_raw)
                await writer.drain()

                status_line_b = await asyncio.wait_for(reader.readline(), timeout=6.0)
                status_line = status_line_b.decode("utf-8", errors="replace").strip()
                if " 401 " in status_line or " 403 " in status_line:
                    self._cached_online = False
                    await on_event(
                        {
                            "type": "st_error",
                            "error_code": "bridge_auth_failed",
                            "message": "Super Teams 实时事件订阅鉴权失败，请重启桌面端",
                        }
                    )
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=3.0)
                    except asyncio.TimeoutError:
                        pass
                    continue
                if " 200 " not in status_line:
                    raise OSError(f"Unexpected SSE status: {status_line}")

                # Consume HTTP response headers cleanly and inspect Transfer-Encoding
                is_chunked = False
                while True:
                    hdr_b = await asyncio.wait_for(reader.readline(), timeout=5.0)
                    if hdr_b in (b"\r\n", b"\n", b""):
                        break
                    hdr_s = hdr_b.decode("latin1", errors="ignore").strip()
                    if ":" in hdr_s:
                        hk, hv = hdr_s.split(":", 1)
                        if hk.strip().lower() == "transfer-encoding" and "chunked" in hv.lower():
                            is_chunked = True

                self._cached_online = True
                was_ever_online = True
                offline_notified = False
                backoff = 0.6
                if last_instance_id:
                    await on_event({"type": "st_resync_required", "reason": "reconnected"})

                chunk_line_buf = bytearray()

                async def _await_or_stop(coro: Awaitable[Any], timeout_s: float) -> tuple[bool, Any]:
                    if stop_event.is_set():
                        close_fn = getattr(coro, "close", None)
                        if callable(close_fn):
                            close_fn()
                        return True, None
                    read_task = asyncio.create_task(coro)  # type: ignore[arg-type]
                    stop_task = asyncio.create_task(stop_event.wait())
                    try:
                        done, pending = await asyncio.wait(
                            {read_task, stop_task},
                            timeout=timeout_s,
                            return_when=asyncio.FIRST_COMPLETED,
                        )
                        for p in pending:
                            p.cancel()
                        if pending:
                            await asyncio.gather(*pending, return_exceptions=True)
                        if not done:
                            raise asyncio.TimeoutError()
                        if stop_task in done and stop_event.is_set():
                            if read_task in done:
                                try:
                                    read_task.result()
                                except BaseException:
                                    pass
                            return True, None
                        return False, read_task.result()
                    except asyncio.CancelledError:
                        for t in (read_task, stop_task):
                            if not t.done():
                                t.cancel()
                        await asyncio.gather(read_task, stop_task, return_exceptions=True)
                        raise

                async def _read_next_line() -> str | None:
                    if not is_chunked:
                        try:
                            stopped, raw_b = await _await_or_stop(reader.readline(), 35.0)
                        except asyncio.TimeoutError:
                            return ": keepalive"
                        except ValueError:
                            raise OverflowError("SSE frame exceeds reader limit")
                        if stopped or not raw_b:
                            return None
                        if len(raw_b) > MAX_SSE_LINE_BYTES:
                            raise OverflowError("SSE frame too large")
                        return raw_b.decode("utf-8", errors="replace").rstrip("\r\n")

                    while True:
                        nl_idx = chunk_line_buf.find(b"\n")
                        if nl_idx >= 0:
                            one = bytes(chunk_line_buf[:nl_idx])
                            del chunk_line_buf[: nl_idx + 1]
                            return one.decode("utf-8", errors="replace").rstrip("\r")
                        if len(chunk_line_buf) > MAX_SSE_LINE_BYTES:
                            raise OverflowError("SSE chunked line too large")
                        try:
                            stopped, sz_line_b = await _await_or_stop(reader.readline(), 35.0)
                        except asyncio.TimeoutError:
                            return ": keepalive"
                        if stopped or not sz_line_b:
                            return None
                        sz_hex = sz_line_b.decode("latin1", errors="ignore").split(";", 1)[0].strip()
                        if not sz_hex:
                            continue
                        chunk_len = int(sz_hex, 16)
                        if chunk_len == 0:
                            # Drain trailing CRLF / trailers
                            return None
                        if chunk_len > MAX_SSE_LINE_BYTES * 2:
                            raise OverflowError("SSE chunk exceeds max frame limit")
                        stopped_c, chunk_bytes = await _await_or_stop(reader.readexactly(chunk_len), 10.0)
                        if stopped_c or chunk_bytes is None:
                            return None
                        # Consume chunk-terminating CRLF
                        stopped_nl, _ = await _await_or_stop(reader.readline(), 5.0)
                        if stopped_nl:
                            return None
                        chunk_line_buf.extend(chunk_bytes)

                event_name = ""
                data_lines: list[str] = []
                data_bytes = 0
                stream_ended_reason = ""
                while not stop_event.is_set():
                    try:
                        line = await _read_next_line()
                    except OverflowError:
                        await on_event({"type": "st_resync_required", "reason": "frame_too_large"})
                        stream_ended_reason = "frame_too_large"
                        break
                    if line is None:
                        stream_ended_reason = "eof"
                        break
                    if line == "":
                        if data_lines:
                            raw_json = "\n".join(data_lines)
                            data_lines.clear()
                            data_bytes = 0
                            try:
                                ev = json.loads(raw_json)
                            except json.JSONDecodeError:
                                ev = None
                            if isinstance(ev, dict):
                                ev_inst = str(ev.get("instanceId") or "")
                                ev_rev = int(ev.get("rev") or 0)
                                if ev.get("event") == "ready":
                                    if last_instance_id and ev_inst != last_instance_id:
                                        await on_event({"type": "st_resync_required", "reason": "instance_changed"})
                                    last_instance_id = ev_inst
                                    last_rev = ev_rev
                                else:
                                    gap = (
                                        (bool(last_instance_id) and bool(ev_inst) and ev_inst != last_instance_id)
                                        or (last_rev >= 0 and ev_rev > last_rev + 1)
                                    )
                                    if ev_inst:
                                        last_instance_id = ev_inst
                                    last_rev = ev_rev
                                    if gap:
                                        await on_event({"type": "st_resync_required", "reason": "rev_gap"})
                                    await on_event(
                                        {
                                            "type": "st_event",
                                            "event_name": event_name or ev.get("event"),
                                            "payload": ev,
                                        }
                                    )
                        event_name = ""
                        continue
                    if line.startswith(":"):
                        continue
                    if line.startswith("event:"):
                        event_name = line[6:].strip()
                    elif line.startswith("data:"):
                        seg = line[5:].lstrip(" ")
                        data_bytes += len(seg.encode("utf-8", errors="ignore"))
                        if data_bytes > MAX_SSE_LINE_BYTES:
                            data_lines.clear()
                            data_bytes = 0
                            await on_event({"type": "st_resync_required", "reason": "frame_too_large"})
                            stream_ended_reason = "frame_too_large"
                            break
                        data_lines.append(seg)
                if not stop_event.is_set() and stream_ended_reason:
                    self._cached_online = False
                    if stream_ended_reason == "eof" and was_ever_online and not offline_notified:
                        offline_notified = True
                        try:
                            await on_event({"type": "st_resync_required", "reason": "bridge_offline"})
                        except Exception:
                            pass
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=backoff)
                    except asyncio.TimeoutError:
                        pass
                    backoff = min(5.0, backoff * 1.6)
            except asyncio.CancelledError:
                raise
            except Exception:
                self._cached_online = False
                if was_ever_online and not offline_notified:
                    offline_notified = True
                    try:
                        await on_event({"type": "st_resync_required", "reason": "bridge_offline"})
                    except Exception:
                        pass
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=backoff)
                except asyncio.TimeoutError:
                    pass
                backoff = min(5.0, backoff * 1.6)
            finally:
                if writer is not None:
                    try:
                        writer.close()
                    except Exception:
                        pass
                    try:
                        await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
                    except Exception:
                        pass
