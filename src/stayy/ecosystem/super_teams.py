"""Native pure-Python Stayy Teams service (in-process engine + event bus + legacy external bridge fallback).

In default native/embedded mode:
- Zero `node.exe`, zero `daemon.js`, zero external subprocesses, zero `bridge.runtime.json`.
- Directly runs `NativeTeamsStore` + `NativeTeamsOrchestrator` + `CredentialVault` (Win32 DPAPI + AES-256-GCM)
  inside Stayy's Python process, seamlessly sharing Stayy's `.env`, `AgentRegistry`, and active workspace.
- Streams real-time updates through an in-process `asyncio.Queue` event bus with 250ms `state_changed` coalescing
  and 320KB streaming patch capping.
"""

from __future__ import annotations

import asyncio
import copy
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
import uuid
from collections.abc import Awaitable, Callable, Sequence
from ctypes import wintypes
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode, urlparse

from ..agents.base import is_path_safe_no_reparse, is_process_elevated
from ..tunnel_utils import sanitized_subprocess_env
from .teams_adapters import (
    assert_valid_model_name,
    invoke_agent_adapter,
    is_likely_configured,
    resolve_runtime_api_key,
    validate_and_resolve_api_url,
)
from .teams_crypto import (
    ensure_or_load_vault_master_key,
    protect_bytes_dpapi,
    unprotect_bytes_dpapi,
)
from .teams_orchestrator import NativeTeamsOrchestrator
from .teams_snapshot import _normalize_rel_key, read_snapshot_detail, revert_turn_snapshot
from .teams_store import BUILTIN_AGENT_IDS, NativeTeamsStore
from .teams_workspace import is_safe_directory_no_reparse

logger = logging.getLogger(__name__)

DEFAULT_SUPER_TEAMS_DIR = Path.home() / ".gemini" / "antigravity" / "scratch" / "agent-wechat"
MAX_RUNTIME_FILE_BYTES = 16 * 1024
MAX_STATE_FILE_BYTES = 32 * 1024 * 1024
MAX_HTTP_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_SSE_LINE_BYTES = 512 * 1024
MAX_PATCH_TOTAL_UTF8_BYTES = 320 * 1024
MAX_CHAT_LIMIT = 200
DEFAULT_CHAT_LIMIT = 80
IDEMPOTENCY_TTL_SEC = 300.0
MAX_IDEMPOTENCY_ENTRIES = 128

VALID_EFFORTS: frozenset[str] = frozenset({"auto", "minimal", "low", "medium", "high", "xhigh", "max"})
VALID_GROUP_MODES: frozenset[str] = frozenset(
    {"dual_core", "blind_debate", "moderator", "roundtable", "parallel", "mention_only"}
)

# Retained as empty tuple for backward compatibility with legacy imports
EMBEDDED_REQUIRED_FILES: tuple[str, ...] = ()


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


def _truncate_utf8_bytes(raw_text: str, max_bytes: int, suffix: str = "") -> str:
    text = str(raw_text or "")
    if max_bytes <= 0:
        return ""
    enc = text.encode("utf-8")
    if len(enc) <= max_bytes:
        return text
    suf_b = suffix.encode("utf-8")
    budget = max(0, max_bytes - len(suf_b))
    if budget <= 0:
        return suffix[:max_bytes]
    trimmed = enc[:budget].decode("utf-8", errors="ignore")
    return trimmed + suffix


# ---------------------------------------------------------------------------
# Projection helpers (sanitized schema shared by live native & offline views)
# ---------------------------------------------------------------------------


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
    out: dict[str, Any] = {
        "totalAdded": int(fc.get("totalAdded") or 0),
        "totalRemoved": int(fc.get("totalRemoved") or 0),
        "reverted": bool(fc.get("reverted")),
        "partiallyReverted": bool(fc.get("partiallyReverted")),
        "files": files,
    }
    if isinstance(fc.get("snapshotId"), str) and fc["snapshotId"]:
        out["snapshotId"] = fc["snapshotId"]
    return out


def _project_message_offline(msg: Any, *, preserve_streaming: bool = False) -> dict[str, Any] | None:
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
    raw_bg = str(msg.get("avatarBg") or "").strip()
    safe_bg = raw_bg if re.fullmatch(r"#[0-9a-fA-F]{3,8}", raw_bg) else ""
    return {
        "id": str(msg.get("id") or ""),
        "role": str(msg.get("role") or "assistant"),
        "senderName": str(msg.get("senderName") or ""),
        "agentId": str(msg.get("agentId") or ""),
        "avatarText": str(msg.get("avatarText") or ""),
        "avatarBg": safe_bg,
        "adapter": str(msg.get("adapter") or ""),
        "content": str(msg.get("content") or ""),
        "thought": str(msg.get("thought") or "") if isinstance(msg.get("thought"), str) else "",
        "tools": tools,
        "streaming": bool(msg.get("streaming")) if preserve_streaming else False,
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


def _project_agent_offline(
    agent: Any,
    *,
    all_agents: Sequence[dict[str, Any]] = (),
    config: Any | None = None,
    agent_registry: Any | None = None,
    live: bool = False,
) -> dict[str, Any] | None:
    if not isinstance(agent, dict):
        return None
    cred_ref = str(agent.get("credentialRef") or "").strip()
    own_key = str(agent.get("apiKey") or "").strip()
    env_key = ""
    if live and not own_key:
        try:
            env_key = resolve_runtime_api_key(agent, config=config, agent_registry=agent_registry)
        except Exception:
            env_key = ""
    has_key = bool(own_key or cred_ref or env_key)
    raw_bg = str(agent.get("avatarBg") or "").strip()
    safe_bg = raw_bg if re.fullmatch(r"#[0-9a-fA-F]{3,8}", raw_bg) else "#6366f1"
    adapter = str(agent.get("adapter") or "")
    aid = str(agent.get("id") or "")

    safe_base_url = ""
    raw_base = str(agent.get("baseUrl") or "").strip()
    if raw_base:
        try:
            u = urlparse(raw_base)
            if u.scheme and u.netloc:
                safe_base_url = f"{u.scheme}://{u.netloc}{u.path.rstrip('/')}"
        except Exception:
            safe_base_url = ""

    ready = (
        is_likely_configured(agent, all_agents, config=config, agent_registry=agent_registry)
        if live
        else bool(agent.get("enabled"))
    )
    out: dict[str, Any] = {
        "id": aid,
        "name": str(agent.get("name") or ""),
        "role": str(agent.get("role") or ""),
        "avatarText": str(agent.get("avatarText") or ""),
        "avatarBg": safe_bg,
        "adapter": adapter,
        "enabled": bool(agent.get("enabled")),
        "model": str(agent.get("model") or ""),
        "thinkingEffort": str(agent.get("thinkingEffort") or "auto"),
        "readOnlySafe": bool(agent.get("readOnlySafe")),
        "hasApiKey": has_key,
        "ready": ready,
    }
    if live:
        out["baseUrl"] = safe_base_url
        out["systemPrompt"] = str(agent.get("systemPrompt") or "")[:1200]
        out["isApiAdapter"] = adapter in {"openai_api", "gemini_api"}
        out["isBuiltin"] = aid in BUILTIN_AGENT_IDS
        out["sharedFromStayy"] = bool(agent.get("sharedFromStayy"))
        out["hasOwnApiKey"] = bool(own_key or cred_ref)
    return out


def _project_chat_summary_offline(
    chat: Any,
    default_ws: str = "",
    *,
    orchestrator: NativeTeamsOrchestrator | None = None,
    workspace_resolver: Callable[[str], str] | None = None,
) -> dict[str, Any] | None:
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

    cid = str(chat.get("id") or "")
    ws_dir = str(chat.get("workspaceDir") or default_ws)
    run_info = orchestrator.get_active_run_info(cid) if orchestrator is not None else {"busy": False, "runToken": ""}
    out: dict[str, Any] = {
        "id": cid,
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
        "workspaceLabel": _extract_workspace_label(ws_dir),
        "messageCount": len(msgs),
        "lastPreview": last_preview,
        "pinboardVersion": pb_ver,
        "taskCount": len(tasks),
        "openTaskCount": sum(1 for t in tasks if isinstance(t, dict) and t.get("status") != "done"),
        "busy": bool(run_info.get("busy")),
        "activeRunToken": str(run_info.get("runToken") or ""),
    }
    if workspace_resolver is not None:
        out["workspaceId"] = workspace_resolver(ws_dir)
    return out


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


def _project_message_patch(patch: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    has_c = isinstance(patch.get("content"), str)
    has_t = isinstance(patch.get("thought"), str)
    c_bytes = len(patch["content"].encode("utf-8")) if has_c else 0
    t_bytes = len(patch["thought"].encode("utf-8")) if has_t else 0
    trunc_suf = "\n…（流式帧过长，完成后自动同步全文）"

    if c_bytes + t_bytes <= MAX_PATCH_TOTAL_UTF8_BYTES:
        if has_c:
            out["content"] = patch["content"]
        if has_t:
            out["thought"] = patch["thought"]
    else:
        c_budget = min(c_bytes, max(220 * 1024, MAX_PATCH_TOTAL_UTF8_BYTES - t_bytes)) if has_c else 0
        t_budget = max(0, MAX_PATCH_TOTAL_UTF8_BYTES - c_budget) if has_t else 0
        if has_c:
            out["content"] = (
                _truncate_utf8_bytes(patch["content"], c_budget, trunc_suf)
                if c_bytes > c_budget
                else patch["content"]
            )
        if has_t:
            out["thought"] = (
                _truncate_utf8_bytes(patch["thought"], t_budget)
                if t_bytes > t_budget
                else patch["thought"]
            )
    if isinstance(patch.get("tools"), list):
        out["tools"] = [
            {
                "name": str(t.get("name") or ""),
                "detail": str(t.get("detail") or "")[:160],
                "time": int(t.get("time") or 0),
            }
            for t in patch["tools"][:40]
            if isinstance(t, dict)
        ]
    for bkey in ("streaming", "isError", "interrupted", "readOnlyUsed"):
        if bkey in patch:
            out[bkey] = bool(patch[bkey])
    for ikey in ("durationMs", "timestamp", "regeneratedAt"):
        if ikey in patch:
            out[ikey] = int(patch[ikey] or 0)
    if isinstance(patch.get("effortUsed"), str):
        out["effortUsed"] = patch["effortUsed"]
    if "fileChanges" in patch:
        out["fileChanges"] = _project_file_changes_offline(patch.get("fileChanges"))
    return out


# ---------------------------------------------------------------------------
# Legacy external Bridge verification helpers (retained for configured_dir fallback)
# ---------------------------------------------------------------------------


def _query_process_image_win32(pid: int) -> str:
    if sys.platform != "win32" or pid <= 0:
        return ""
    try:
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
    if sys.platform != "win32":
        return True
    try:
        import socket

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


# ---------------------------------------------------------------------------
# SuperTeamsNativeService (primary pure-Python service + alias SuperTeamsBridgeService)
# ---------------------------------------------------------------------------


class SuperTeamsNativeService:
    """Native pure-Python Stayy multi-agent group chat engine (zero Node.js, zero external daemons)."""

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
        node_exe_override: str = "",  # retained for call-site compatibility, unused in native mode
        isolated_test: bool = False,
        listener_verifier: Callable[[int, int, Path | None], bool] | None = None,
        config: Any | None = None,
        agent_registry: Any | None = None,
        active_workspace_fn: Callable[[], str | Path | None] | None = None,
        adapter_invoker: Callable[..., Any] | None = None,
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
        self._config = config
        self._agent_registry = agent_registry
        self._active_workspace_fn = active_workspace_fn
        self._adapter_invoker = adapter_invoker

        self._verified_snapshot: dict[str, Any] | None = None
        self._embedded_snapshot: dict[str, Any] | None = None
        self._cached_online: bool = False
        self._cached_busy_count: int = 0

        # Lifecycle & in-process native runtime state
        self._daemon_lock = asyncio.Lock()
        self._restart_lock = asyncio.Lock()
        self._daemon_gen: int = 0
        self._stop_seq: int = 0
        self._daemon_stopping: bool = False
        self._daemon_last_error: str = ""
        self._daemon_restarts: list[float] = []
        self._embedded_runtime: dict[str, Any] | None = None

        self._store: NativeTeamsStore | None = None
        self._orchestrator: NativeTeamsOrchestrator | None = None
        self._instance_id: str = ""
        self._rev: int = 0
        self._event_subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._state_coalesce_handle: asyncio.TimerHandle | None = None
        self._idempotency_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._session_trusted_workspaces: set[str] = set()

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

    def _effective_embedded_data_dir(self) -> Path:
        if self._embedded_data_dir_override is not None:
            return self._embedded_data_dir_override
        base = self._project_dir or Path(__file__).resolve().parents[3]
        return base / "data" / "super_teams"

    def _discover_embedded_root(self) -> dict[str, Any] | None:
        data_dir = self._effective_embedded_data_dir()
        app_root = self._project_dir or Path(__file__).resolve().parents[3]
        snap = {
            "native": True,
            "app_root": str(app_root.resolve()),
            "data_dir": str(data_dir),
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
            "native": self.is_embedded_enabled(),
            "online": self._cached_online,
            "busy_count": self._cached_busy_count,
        }

    def health_summary(self) -> dict[str, Any]:
        embedded = self.is_embedded_enabled()
        running_native = bool(embedded and self._embedded_runtime is not None and self._store is not None)
        online = bool(running_native or self._cached_online)
        mode = "native_builtin" if embedded else ("desktop_bridge" if self._verified_snapshot is not None else "unconfigured")
        return {
            "configured": self.is_configured(),
            "embedded": embedded,
            "native": embedded,
            "online": online,
            "pid_alive": running_native,
            "busy_count": int(self._cached_busy_count),
            "mode": mode,
            "last_error": self._daemon_last_error,
        }

    @staticmethod
    def compute_workspace_id(workspace_path: str | Path) -> str:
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

    # -----------------------------------------------------------------------
    # Trusted workspace resolution (merging allowed roots + Stayy active workspace)
    # -----------------------------------------------------------------------

    def _build_trusted_workspaces(self) -> tuple[dict[str, dict[str, str]], list[dict[str, str]]]:
        raw_roots: list[str] = list(self._allowed_workspace_roots)
        if self._active_workspace_fn is not None:
            try:
                active_ws = self._active_workspace_fn()
                if active_ws and str(active_ws).strip():
                    safe_active = is_safe_directory_no_reparse(str(active_ws))
                    if safe_active:
                        self._session_trusted_workspaces.add(safe_active)
                    raw_roots.insert(0, str(active_ws))
            except Exception:
                pass
        for hist_ws in sorted(self._session_trusted_workspaces):
            raw_roots.append(hist_ws)
        if not raw_roots and self._store is not None:
            def_ws = str(self._store.get_state().get("settings", {}).get("defaultWorkspace") or "").strip()
            if def_ws:
                raw_roots.append(def_ws)

        by_id: dict[str, dict[str, str]] = {}
        seen_norms: set[str] = set()
        out_list: list[dict[str, str]] = []
        for raw in raw_roots:
            safe_real = is_safe_directory_no_reparse(raw)
            if not safe_real:
                continue
            norm = safe_real.lower() if sys.platform == "win32" else safe_real
            if norm in seen_norms:
                continue
            seen_norms.add(norm)
            wid = self.compute_workspace_id(safe_real)
            lbl = _extract_workspace_label(safe_real)
            entry = {"id": wid, "label": lbl, "path": safe_real, "norm": norm}
            by_id[wid] = entry
            out_list.append({"id": wid, "label": lbl})
        return by_id, out_list

    def _resolve_workspace_id(self, ws_dir: str, ws_map: dict[str, dict[str, str]]) -> str:
        raw = str(ws_dir or "").strip().rstrip("\\/")
        if not raw or not ws_map:
            return ""
        try:
            real_s = os.path.realpath(raw)
        except OSError:
            real_s = os.path.abspath(raw)
        norm = real_s.lower() if sys.platform == "win32" else real_s
        for wid, ent in ws_map.items():
            if ent.get("norm") == norm:
                return wid
        return ""

    def _is_chat_workspace_trusted(self, chat: dict[str, Any], ws_map: dict[str, dict[str, str]]) -> bool:
        if not self._allowed_workspace_roots and not ws_map:
            return True
        def_ws = str((self._store.get_state().get("settings") or {}).get("defaultWorkspace") or "") if self._store else ""
        raw_ws = str(chat.get("workspaceDir") or def_ws).strip()
        safe_ws = is_safe_directory_no_reparse(raw_ws)
        if not safe_ws:
            return False
        norm_ws = safe_ws.lower() if sys.platform == "win32" else safe_ws
        for ent in ws_map.values():
            en = ent.get("norm") or ""
            if norm_ws == en or norm_ws.startswith(en + os.sep):
                return True
        return False

    # -----------------------------------------------------------------------
    # In-process event bus (replaces loopback SSE for native mode)
    # -----------------------------------------------------------------------

    def _publish_bus_event(self, event_name: str, payload: dict[str, Any]) -> None:
        if not self._event_subscribers:
            return
        self._rev += 1
        envelope = {
            "type": "st_event",
            "event_name": event_name,
            "payload": {
                **payload,
                "event": event_name,
                "instanceId": self._instance_id,
                "rev": self._rev,
            },
        }
        for q in list(self._event_subscribers):
            try:
                if q.full():
                    try:
                        q.get_nowait()
                    except asyncio.QueueEmpty:
                        pass
                q.put_nowait(envelope)
            except Exception:
                pass

    def _on_orchestrator_event(self, channel: str, payload: dict[str, Any]) -> None:
        if self._daemon_stopping or self._embedded_runtime is None:
            return
        if not isinstance(payload, dict):
            return
        if channel == "app:state-changed":
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                return
            if self._state_coalesce_handle is not None:
                return

            expected_gen = self._daemon_gen

            def _flush_state_changed() -> None:
                self._state_coalesce_handle = None
                if self._daemon_stopping or self._daemon_gen != expected_gen or self._embedded_runtime is None:
                    return
                if self._orchestrator is not None:
                    self._cached_busy_count = len(self._orchestrator.get_busy_chat_ids())
                self._publish_bus_event("state_changed", {})

            self._state_coalesce_handle = loop.call_later(0.25, _flush_state_changed)
            return

        if channel == "chat:message-added":
            self._publish_bus_event(
                "chat_message_added",
                {
                    "chatId": str(payload.get("chatId") or ""),
                    "message": _project_message_offline(payload.get("message"), preserve_streaming=True),
                },
            )
            return
        if channel == "chat:message-updated":
            self._publish_bus_event(
                "chat_message_updated",
                {
                    "chatId": str(payload.get("chatId") or ""),
                    "messageId": str(payload.get("messageId") or ""),
                    "patch": _project_message_patch(payload.get("patch") or {}),
                },
            )
            return
        if channel == "chat:status":
            cid = str(payload.get("chatId") or "")
            run_info = self._orchestrator.get_active_run_info(cid) if self._orchestrator else {"runToken": ""}
            if self._orchestrator is not None:
                self._cached_busy_count = len(self._orchestrator.get_busy_chat_ids())
            busy_flag = bool(payload.get("busy"))
            self._publish_bus_event(
                "chat_status",
                {
                    "chatId": cid,
                    "busy": busy_flag,
                    "activeAgentName": payload.get("activeAgentName"),
                    "activeAgentId": payload.get("activeAgentId"),
                    "runToken": str(run_info.get("runToken") or "") if busy_flag else "",
                },
            )
            return
        if channel == "chat:pipeline":
            self._publish_bus_event("chat_pipeline", dict(payload))

    # -----------------------------------------------------------------------
    # Native Engine Lifecycle (start / stop / restart — zero subprocesses)
    # -----------------------------------------------------------------------

    async def start_embedded_daemon(self, *, expected_stop_seq: int | None = None) -> dict[str, Any]:
        """Initialize the in-process pure-Python Teams engine with DPAPI Vault (zero Node.js/subprocesses)."""
        if not self._embedded_mode:
            return {"ok": False, "error_code": "not_embedded", "message": "未启用内置团队群聊模式"}

        req_stop_seq = self._stop_seq if expected_stop_seq is None else int(expected_stop_seq)
        async with self._daemon_lock:
            if self._stop_seq != req_stop_seq:
                return {
                    "ok": False,
                    "error_code": "cancelled_by_stop",
                    "message": "内置团队群聊引擎在启动前已收到停止指令",
                }
            if self._embedded_runtime is not None and self._store is not None and self._orchestrator is not None:
                return {"ok": True, "already_running": True, **self._embedded_runtime}

            snap = self._embedded_snapshot or await asyncio.to_thread(self._discover_embedded_root)
            if self._stop_seq != req_stop_seq:
                return {
                    "ok": False,
                    "error_code": "cancelled_by_stop",
                    "message": "内置团队群聊引擎启动已被停止指令取消",
                }
            if snap is None:
                self._daemon_last_error = "内置团队群聊数据目录不可用"
                return {"ok": False, "error_code": "embedded_unavailable", "message": self._daemon_last_error}

            data_dir = Path(snap["data_dir"])
            try:
                master_key_bytes = await asyncio.to_thread(ensure_or_load_vault_master_key, data_dir)
            except Exception as exc:
                self._daemon_last_error = _redact_text_paths(str(exc))[:300]
                return {"ok": False, "error_code": "vault_key_failed", "message": self._daemon_last_error}

            # Crucial race guard: if stop_embedded_daemon() ran while loading vault master key, abort cleanly
            if self._stop_seq != req_stop_seq:
                return {
                    "ok": False,
                    "error_code": "cancelled_by_stop",
                    "message": "内置团队群聊引擎启动已被停止指令取消",
                }

            trusted_ws_map, _ = self._build_trusted_workspaces()
            store_roots = [ent["path"] for ent in trusted_ws_map.values()] or list(self._allowed_workspace_roots)
            try:
                store = await asyncio.to_thread(
                    NativeTeamsStore,
                    data_dir,
                    master_key_bytes=master_key_bytes,
                    allowed_workspace_roots=store_roots,
                    config=self._config,
                    agent_registry=self._agent_registry,
                )
            except Exception as exc:
                self._daemon_last_error = _redact_text_paths(str(exc))[:300]
                return {"ok": False, "error_code": "store_init_failed", "message": self._daemon_last_error}

            if self._stop_seq != req_stop_seq:
                return {
                    "ok": False,
                    "error_code": "cancelled_by_stop",
                    "message": "内置团队群聊引擎启动已被停止指令取消",
                }

            self._daemon_stopping = False
            self._daemon_gen += 1
            cur_gen = self._daemon_gen
            self._instance_id = str(uuid.uuid4())
            self._rev = 0
            self._store = store
            self._orchestrator = NativeTeamsOrchestrator(
                store,
                emit_event=self._on_orchestrator_event,
                allowed_local_ports=self._allowed_local_llm_ports,
                config=self._config,
                agent_registry=self._agent_registry,
                adapter_invoker=self._adapter_invoker,
                allow_agent_write_fn=self._allow_agent_write_fn,
            )
            self._daemon_last_error = ""
            self._embedded_runtime = {
                "native": True,
                "port": 0,
                "pid": 0,
                "instance_id": self._instance_id,
                "gen": cur_gen,
            }
            self._cached_online = True
            self._cached_busy_count = 0
            return {
                "ok": True,
                "native": True,
                "port": 0,
                "pid": 0,
                "instance_id": self._instance_id,
            }

    async def stop_embedded_daemon(self) -> None:
        """Stop all active in-process team orchestrations and flush clean state."""
        self._stop_seq += 1
        self._daemon_stopping = True
        self._daemon_gen += 1
        self._embedded_runtime = None
        self._cached_online = False
        self._cached_busy_count = 0

        async with self._daemon_lock:
            self._stop_seq += 1
            self._daemon_stopping = True
            self._daemon_gen += 1
            self._embedded_runtime = None
            self._cached_online = False
            self._cached_busy_count = 0
            if self._state_coalesce_handle is not None:
                try:
                    self._state_coalesce_handle.cancel()
                except Exception:
                    pass
                self._state_coalesce_handle = None
            orch = self._orchestrator
            self._orchestrator = None
            if orch is not None:
                await orch.stop_all()
            if self._state_coalesce_handle is not None:
                try:
                    self._state_coalesce_handle.cancel()
                except Exception:
                    pass
                self._state_coalesce_handle = None
            self._idempotency_cache.clear()
            if self._store is not None:
                try:
                    await asyncio.shield(asyncio.to_thread(self._store.save_now))
                except Exception:
                    pass
            self._store = None

    async def abort_all_active_runs(self) -> int:
        """Immediately cancel all active team orchestrations without tearing down the native engine."""
        orch = self._orchestrator
        if orch is None:
            return 0
        busy_ids = orch.get_busy_chat_ids()
        if not busy_ids:
            return 0
        await orch.stop_all()
        self._cached_busy_count = 0
        if self._store is not None:
            try:
                await asyncio.shield(asyncio.to_thread(self._store.save_now))
            except Exception:
                pass
        return len(busy_ids)

    async def restart_embedded_daemon(self) -> dict[str, Any]:
        if not self._embedded_mode:
            return {
                "ok": False,
                "embedded": False,
                "error_code": "not_embedded",
                "message": "当前未运行在内置团队群聊模式",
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
                    "message": str(started.get("message") or "重启内置团队群聊引擎失败"),
                }
            return {
                "ok": True,
                "embedded": True,
                "native": True,
                "online": True,
                "message": "已重启 Stayy 内置团队群聊引擎",
                "health": self.health_summary(),
            }

    async def _ensure_native_ready(self) -> tuple[bool, str, str]:
        """Ensure in-process engine is started in native mode."""
        if self._store is not None and self._orchestrator is not None and self._embedded_runtime is not None:
            return True, "", ""
        if self._daemon_stopping:
            return False, "engine_stopped", "内置团队群聊引擎已暂停"
        started = await self.start_embedded_daemon()
        if started.get("ok") and self._store is not None and self._orchestrator is not None:
            return True, "", ""
        return (
            False,
            str(started.get("error_code") or "engine_init_failed"),
            str(started.get("message") or "内置团队群聊引擎初始化失败"),
        )

    # -----------------------------------------------------------------------
    # Public API (native in-process path first, legacy external bridge fallback)
    # -----------------------------------------------------------------------

    def _active_data_dir(self) -> Path | None:
        if self._embedded_mode and self._embedded_snapshot is not None:
            return Path(self._embedded_snapshot["data_dir"])
        snap = self._verified_snapshot or self._discover_trusted_root()
        if snap is not None:
            return Path(snap["data_dir"])
        return None

    async def get_state(self) -> dict[str, Any]:
        stayy_write_allowed = bool(self._allow_agent_write_fn())
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None or self._orchestrator is None:
                return {
                    "ok": False,
                    "configured": True,
                    "embedded": True,
                    "native": True,
                    "online": False,
                    "mode": "engine_error",
                    "stayy_write_allowed": stayy_write_allowed,
                    "error_code": err_code,
                    "message": err_msg,
                }
            raw_state = self._store.get_state()
            ws_map, _ = self._build_trusted_workspaces()
            default_ws = str((raw_state.get("settings") or {}).get("defaultWorkspace") or "")
            agents_raw = raw_state.get("agents") or []
            chats_raw = raw_state.get("chats") or []
            agents_proj = [
                pa
                for a in agents_raw
                if (
                    pa := _project_agent_offline(
                        a,
                        all_agents=agents_raw,
                        config=self._config,
                        agent_registry=self._agent_registry,
                        live=True,
                    )
                )
                is not None
            ]
            chats_proj = [
                pc
                for c in chats_raw
                if (
                    pc := _project_chat_summary_offline(
                        c,
                        default_ws,
                        orchestrator=self._orchestrator,
                        workspace_resolver=lambda d: self._resolve_workspace_id(d, ws_map),
                    )
                )
                is not None
            ]
            self._cached_busy_count = sum(1 for c in chats_proj if c.get("busy"))
            self._cached_online = True
            return {
                "ok": True,
                "configured": True,
                "embedded": True,
                "native": True,
                "online": True,
                "mode": "online",
                "stayy_write_allowed": stayy_write_allowed,
                "instanceId": self._instance_id,
                "rev": self._rev,
                "userName": str((raw_state.get("userProfile") or {}).get("name") or "我"),
                "agents": agents_proj,
                "chats": chats_proj,
            }

        # Legacy external desktop bridge fallback
        if self._verified_snapshot is None:
            await asyncio.to_thread(self._discover_trusted_root)
        if not self.is_configured():
            return {
                "ok": False,
                "configured": False,
                "embedded": False,
                "online": False,
                "mode": "unconfigured",
                "stayy_write_allowed": stayy_write_allowed,
                "error_code": "unconfigured",
                "message": "未在本机配置或检测到外部团队协作目录",
            }
        kind, _status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "GET", "/api/v1/state", None, timeout=6.0
        )
        if kind == "auth_failed":
            return {
                "ok": False,
                "configured": True,
                "embedded": False,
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
                "embedded": False,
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
                "embedded": False,
                "online": False,
                "mode": "offline_unavailable",
                "stayy_write_allowed": stayy_write_allowed,
                "error_code": "desktop_offline",
                "message": "服务未启动，且本地状态快照暂不可读",
            }
        projected = project_state_summary_offline(raw_offline)
        return {
            "ok": True,
            "configured": True,
            "embedded": False,
            "online": False,
            "mode": "offline_readonly",
            "stayy_write_allowed": stayy_write_allowed,
            "instanceId": "",
            "rev": 0,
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

        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None or self._orchestrator is None:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            chat = self._store.get_chat(cid)
            if chat is None:
                return {"ok": False, "error_code": "chat_not_found", "message": "目标团队会话不存在"}
            raw_state = self._store.get_state()
            ws_map, _ = self._build_trusted_workspaces()
            default_ws = str((raw_state.get("settings") or {}).get("defaultWorkspace") or "")
            summary = _project_chat_summary_offline(
                chat,
                default_ws,
                orchestrator=self._orchestrator,
                workspace_resolver=lambda d: self._resolve_workspace_id(d, ws_map),
            ) or {}
            all_msgs = chat.get("messages") if isinstance(chat.get("messages"), list) else []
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
            sliced = [
                pm
                for m in all_msgs[slice_start:slice_end]
                if (pm := _project_message_offline(m, preserve_streaming=True)) is not None
            ]
            tasks = [pt for t in (chat.get("tasks") or []) if (pt := _project_task_offline(t)) is not None]
            return {
                "ok": True,
                "online": True,
                "native": True,
                "mode": "online",
                "stayy_write_allowed": bool(self._allow_agent_write_fn()),
                "instanceId": self._instance_id,
                "rev": self._rev,
                "chat": {
                    **summary,
                    "pinboard": _project_pinboard_offline(chat.get("pinboard")),
                    "tasks": tasks,
                    "messages": sliced,
                    "totalMessages": len(all_msgs),
                    "hasMore": slice_start > 0,
                    "oldestMessageId": sliced[0]["id"] if sliced else "",
                },
            }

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
            return {"ok": False, "error_code": "chat_not_found", "message": "目标会话不存在"}
        raw_offline = await asyncio.to_thread(self._read_offline_raw_state)
        if raw_offline is None:
            return {"ok": False, "error_code": "desktop_offline", "message": "外部服务未运行"}
        chat_obj = next(
            (c for c in (raw_offline.get("chats") or []) if isinstance(c, dict) and c.get("id") == cid),
            None,
        )
        if chat_obj is None:
            return {"ok": False, "error_code": "chat_not_found", "message": "目标会话不存在"}
        return {
            "ok": True,
            "online": False,
            "mode": "offline_readonly",
            "stayy_write_allowed": bool(self._allow_agent_write_fn()),
            "instanceId": "",
            "rev": 0,
            "chat": project_chat_detail_offline(chat_obj, raw_offline, limit=safe_limit, before=before),
        }

    def _prune_idempotency(self) -> None:
        now = time.monotonic()
        expired = [k for k, (ts, _) in self._idempotency_cache.items() if now - ts > IDEMPOTENCY_TTL_SEC]
        for k in expired:
            self._idempotency_cache.pop(k, None)
        while len(self._idempotency_cache) >= MAX_IDEMPOTENCY_ENTRIES:
            oldest = next(iter(self._idempotency_cache))
            self._idempotency_cache.pop(oldest, None)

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
        cid = (chat_id or "").strip()
        if not cid:
            return {"ok": False, "error_code": "invalid_chat_id", "message": "缺少目标会话 ID"}
        stayy_allows_write = bool(self._allow_agent_write_fn())
        # Host policy enforcement: client can only tighten read-only, NEVER relax host policy
        effective_force_ro = (not stayy_allows_write) or bool(force_read_only_once)

        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None or self._orchestrator is None:
                return {"ok": False, "error_code": err_code, "message": err_msg, "effective_read_only_enforced": effective_force_ro}
            chat = self._store.get_chat(cid)
            if chat is None:
                return {"ok": False, "error_code": "chat_not_found", "message": "会话不存在", "effective_read_only_enforced": effective_force_ro}
            ws_map, _ = self._build_trusted_workspaces()
            if not self._is_chat_workspace_trusted(chat, ws_map):
                return {
                    "ok": False,
                    "error_code": "untrusted_workspace",
                    "message": "当前会话工作区不在宿主允许白名单内，已拒绝派发消息",
                    "effective_read_only_enforced": effective_force_ro,
                }
            clean_content = str(content or "")[:16000]
            if not extra_round_only and not summarize_only and not clean_content.strip():
                return {"ok": False, "error_code": "empty_content", "message": "消息内容不能为空", "effective_read_only_enforced": effective_force_ro}
            clean_effort = str(thinking_effort or "auto").strip()
            if clean_effort not in VALID_EFFORTS:
                clean_effort = "auto"
            clean_targets = [str(x) for x in (target_agent_ids or []) if isinstance(x, str)][:20]
            clean_cid = str(client_id or "").strip()[:80]

            if clean_cid:
                self._prune_idempotency()
                ckey = f"{cid}:{clean_cid}"
                if ckey in self._idempotency_cache:
                    prev_res = copy.deepcopy(self._idempotency_cache[ckey][1])
                    prev_res["deduplicated"] = True
                    return prev_res

            try:
                res = await self._orchestrator.send_user_message(
                    chat_id=cid,
                    content=clean_content,
                    target_agent_ids=clean_targets,
                    thinking_effort=clean_effort,
                    force_read_only_once=effective_force_ro,
                    extra_round_only=bool(extra_round_only),
                    summarize_only=bool(summarize_only),
                )
            except PermissionError as exc:
                return {
                    "ok": False,
                    "error_code": "read_only_rejected",
                    "message": str(exc),
                    "effective_read_only_enforced": effective_force_ro,
                }
            except Exception as exc:
                return {
                    "ok": False,
                    "error_code": "send_failed",
                    "message": str(exc),
                    "effective_read_only_enforced": effective_force_ro,
                }

            out = {
                "ok": True,
                "accepted": True,
                "interjected": bool(res.get("interjected")),
                "runToken": str(res.get("runToken") or ""),
                "effectiveReadOnly": bool(res.get("effectiveReadOnly")),
                "effective_read_only_enforced": effective_force_ro,
            }
            if clean_cid:
                self._idempotency_cache[f"{cid}:{clean_cid}"] = (time.monotonic(), copy.deepcopy(out))
            return out

        payload: dict[str, Any] = {
            "content": str(content or "")[:16000],
            "targetAgentIds": [str(x) for x in (target_agent_ids or []) if isinstance(x, str)][:20],
            "thinkingEffort": str(thinking_effort or "auto"),
            "forceReadOnlyOnce": effective_force_ro,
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
        res["effective_read_only_enforced"] = effective_force_ro
        return res

    async def stop_chat(self, chat_id: str, *, run_token: str = "") -> dict[str, Any]:
        cid = (chat_id or "").strip()
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._orchestrator is None:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            res_stop = self._orchestrator.stop_chat_checked(cid, str(run_token or "").strip())
            if not res_stop.get("ok"):
                return {
                    "ok": False,
                    "stopped": False,
                    "error_code": str(res_stop.get("reason") or "run_changed"),
                    "reason": str(res_stop.get("reason") or "run_changed"),
                    "currentRunToken": str(res_stop.get("currentRunToken") or ""),
                    "message": "当前讨论轮次已切换，未停止新的轮次",
                }
            return {"ok": True, "stopped": bool(res_stop.get("stopped"))}

        req_path = f"/api/v1/chats/{quote(cid, safe='')}/stop"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", req_path, {"runToken": str(run_token or "").strip()}, timeout=8.0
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
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None or self._orchestrator is None:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            chat = self._store.get_chat(cid)
            if chat is None:
                return {"ok": False, "error_code": "chat_not_found", "message": "会话不存在"}
            if self._orchestrator.is_busy(cid):
                return {"ok": False, "error_code": "chat_busy", "message": "当前会话正在运行或提炼黑板，请稍后再保存"}
            old_pb = chat.get("pinboard")
            cur_ver = max(1, int(old_pb.get("version") or 1)) if isinstance(old_pb, dict) and old_pb.get("content") else 0
            if expected_version is not None and int(expected_version) != cur_ver:
                return {
                    "ok": False,
                    "error_code": "version_conflict",
                    "message": f"共享黑板已被其他端更新至 v{cur_ver}，请先查看最新内容后再合并保存",
                    "pinboard": _project_pinboard_offline(old_pb),
                }
            trimmed = str(content or "").strip()[:8000]
            next_pb = (
                {
                    "version": cur_ver + 1,
                    "content": trimmed,
                    "updatedAt": int(time.time() * 1000),
                    "updatedBy": "Stayy",
                }
                if trimmed
                else None
            )
            self._store.update_chat(cid, {"pinboard": next_pb})
            self._on_orchestrator_event("app:state-changed", {})
            return {"ok": True, "pinboard": _project_pinboard_offline(next_pb)}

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
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None or self._orchestrator is None:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            chat = self._store.get_chat(cid)
            if chat is None:
                return {"ok": False, "error_code": "chat_not_found", "message": "会话不存在"}
            ws_map, _ = self._build_trusted_workspaces()
            if not self._is_chat_workspace_trusted(chat, ws_map):
                return {"ok": False, "error_code": "untrusted_workspace", "message": "当前会话工作区不在白名单内"}
            try:
                pb = await self._orchestrator.refresh_pinboard_by_lead(chat_id=cid)
                return {"ok": True, "pinboard": _project_pinboard_offline(pb)}
            except Exception as exc:
                return {"ok": False, "error_code": "pinboard_refresh_failed", "message": str(exc)}

        req_path = f"/api/v1/chats/{quote(cid, safe='')}/pinboard/refresh"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", req_path, {}, timeout=60.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def upsert_task(self, chat_id: str, task: dict[str, Any]) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            try:
                updated = self._store.upsert_chat_task(cid, dict(task or {}))
                self._on_orchestrator_event("app:state-changed", {})
                return {
                    "ok": True,
                    "tasks": [pt for t in (updated.get("tasks") or []) if (pt := _project_task_offline(t)) is not None],
                }
            except Exception as exc:
                return {"ok": False, "error_code": "task_upsert_failed", "message": str(exc)}

        req_path = f"/api/v1/chats/{quote(cid, safe='')}/tasks"
        clean_task: dict[str, Any] = {}
        for k in ("id", "title", "status", "assigneeId"):
            if task.get(k) is not None:
                clean_task[k] = str(task[k])
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", req_path, clean_task, timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def delete_task(self, chat_id: str, task_id: str) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        tid = (task_id or "").strip()
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            try:
                updated = self._store.delete_chat_task(cid, tid)
                self._on_orchestrator_event("app:state-changed", {})
                return {
                    "ok": True,
                    "tasks": [pt for t in (updated.get("tasks") or []) if (pt := _project_task_offline(t)) is not None],
                }
            except Exception as exc:
                return {"ok": False, "error_code": "task_delete_failed", "message": str(exc)}

        req_path = f"/api/v1/chats/{quote(cid, safe='')}/tasks/{quote(tid, safe='')}"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "DELETE", req_path, None, timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def clear_done_tasks(self, chat_id: str) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            try:
                updated = self._store.clear_completed_tasks(cid)
                self._on_orchestrator_event("app:state-changed", {})
                return {
                    "ok": True,
                    "tasks": [pt for t in (updated.get("tasks") or []) if (pt := _project_task_offline(t)) is not None],
                }
            except Exception as exc:
                return {"ok": False, "error_code": "task_clear_failed", "message": str(exc)}

        req_path = f"/api/v1/chats/{quote(cid, safe='')}/tasks/clear-done"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", req_path, {}, timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def extract_tasks(self, chat_id: str) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None or self._orchestrator is None:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            chat = self._store.get_chat(cid)
            if chat is None:
                return {"ok": False, "error_code": "chat_not_found", "message": "会话不存在"}
            ws_map, _ = self._build_trusted_workspaces()
            if not self._is_chat_workspace_trusted(chat, ws_map):
                return {"ok": False, "error_code": "untrusted_workspace", "message": "当前会话工作区不在白名单内"}
            try:
                res_ex = await self._orchestrator.extract_tasks_by_lead(chat_id=cid)
                return {
                    "ok": True,
                    "addedCount": int(res_ex.get("addedCount") or 0),
                    "tasks": [pt for t in (res_ex.get("tasks") or []) if (pt := _project_task_offline(t)) is not None],
                }
            except Exception as exc:
                return {"ok": False, "error_code": "tasks_extract_failed", "message": str(exc)}

        req_path = f"/api/v1/chats/{quote(cid, safe='')}/tasks/extract"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", req_path, {}, timeout=60.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def wake_desktop(self, *, background: bool = False) -> dict[str, Any]:
        if self._embedded_mode:
            started = await self.start_embedded_daemon()
            if not started.get("ok"):
                return {
                    "ok": False,
                    "embedded": True,
                    "native": True,
                    "background": True,
                    "error_code": str(started.get("error_code") or "engine_start_failed"),
                    "message": str(started.get("message") or "无法启动内置团队群聊引擎"),
                }
            return {
                "ok": True,
                "embedded": True,
                "native": True,
                "background": True,
                "message": "Stayy 内置团队群聊引擎已就绪",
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
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            _, ws_list = self._build_trusted_workspaces()
            return {"ok": True, "workspaces": ws_list}

        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "GET", "/api/v1/workspaces", None, timeout=6.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def create_chat(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None or self._orchestrator is None:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            body = dict(payload or {})
            name = str(body.get("name") or "").strip()[:80]
            if not name:
                return {"ok": False, "error_code": "invalid_name", "message": "群聊名称不能为空"}
            gm = str(body.get("groupMode") or "roundtable").strip()
            if gm not in VALID_GROUP_MODES:
                gm = "roundtable"
            max_rounds = max(1, min(4, int(body.get("maxRounds") or 2)))
            known_ids = {str(a.get("id") or "") for a in self._store.get_state().get("agents", [])}
            raw_mems = body.get("memberIds") if isinstance(body.get("memberIds"), list) else []
            member_ids = list(dict.fromkeys(str(x) for x in raw_mems if isinstance(x, str) and x in known_ids))
            if not member_ids:
                return {"ok": False, "error_code": "empty_members", "message": "请至少选择 1 名群聊 Agent 成员"}

            ws_map, ws_list = self._build_trusted_workspaces()
            target_ws = ws_map[ws_list[0]["id"]]["path"] if ws_list else ""
            req_wid = str(body.get("workspaceId") or "").strip()
            if req_wid:
                if req_wid not in ws_map:
                    return {"ok": False, "error_code": "untrusted_workspace", "message": "所选工作区不在宿主允许白名单内"}
                target_ws = ws_map[req_wid]["path"]
            if not target_ws:
                return {
                    "ok": False,
                    "error_code": "untrusted_workspace",
                    "message": "当前没有可用的宿主受信工作区目录，已禁止创建越界群聊",
                }
            created = self._store.create_group(
                name=name,
                member_ids=member_ids,
                group_mode=gm,
                max_rounds=max_rounds,
                workspace_dir=target_ws,
                announcement=str(body.get("announcement") or "")[:1200],
                read_only=bool(body["readOnly"]) if "readOnly" in body else True,
            )
            self._on_orchestrator_event("app:state-changed", {})
            default_ws = str((self._store.get_state().get("settings") or {}).get("defaultWorkspace") or "")
            return {
                "ok": True,
                "chat": _project_chat_summary_offline(
                    created,
                    default_ws,
                    orchestrator=self._orchestrator,
                    workspace_resolver=lambda d: self._resolve_workspace_id(d, ws_map),
                ),
            }

        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", "/api/v1/chats", dict(payload or {}), timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def update_chat(self, chat_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None or self._orchestrator is None:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            chat = self._store.get_chat(cid)
            if chat is None:
                return {"ok": False, "error_code": "chat_not_found", "message": "会话不存在"}
            body = dict(patch or {})
            runtime_keys = {"readOnly", "workspaceId", "memberIds", "groupMode", "maxRounds", "leadAgentId", "reviewerAgentId"}
            if any(k in body for k in runtime_keys) and self._orchestrator.is_busy(cid):
                return {
                    "ok": False,
                    "error_code": "chat_busy",
                    "message": "当前会话正在运行中，禁止修改只读锁、工作区或调度策略，请先停止后再调整",
                }
            safe_patch: dict[str, Any] = {}
            known_ids = {str(a.get("id") or "") for a in self._store.get_state().get("agents", [])}
            ws_map, _ = self._build_trusted_workspaces()

            if "name" in body:
                cname = str(body["name"] or "").strip()[:80]
                if not cname:
                    return {"ok": False, "error_code": "invalid_name", "message": "会话名称不能为空"}
                safe_patch["name"] = cname
            if "pinned" in body:
                if not isinstance(body["pinned"], bool):
                    return {"ok": False, "error_code": "invalid_param", "message": "pinned 必须为布尔值"}
                safe_patch["pinned"] = body["pinned"]
            if "readOnly" in body:
                if not isinstance(body["readOnly"], bool):
                    return {"ok": False, "error_code": "invalid_param", "message": "readOnly 必须为布尔值"}
                safe_patch["readOnly"] = body["readOnly"]
            if "memberIds" in body:
                if not isinstance(body["memberIds"], list):
                    return {"ok": False, "error_code": "invalid_param", "message": "memberIds 必须为数组"}
                clean_m = list(dict.fromkeys(str(x) for x in body["memberIds"] if isinstance(x, str) and x in known_ids))
                if chat.get("type") == "group" and not clean_m:
                    return {"ok": False, "error_code": "empty_members", "message": "群聊至少需要保留 1 名 Agent 成员"}
                safe_patch["memberIds"] = clean_m
            if "groupMode" in body:
                gm = str(body["groupMode"] or "").strip()
                if gm not in VALID_GROUP_MODES:
                    return {"ok": False, "error_code": "invalid_group_mode", "message": "非法的群聊调度模式"}
                safe_patch["groupMode"] = gm
            if "maxRounds" in body:
                safe_patch["maxRounds"] = max(1, min(4, int(body["maxRounds"] or 2)))
            if "leadAgentId" in body:
                lid = str(body["leadAgentId"] or "").strip()
                if lid and lid not in known_ids:
                    return {"ok": False, "error_code": "invalid_agent_id", "message": "主控成员不存在"}
                safe_patch["leadAgentId"] = lid
            if "reviewerAgentId" in body:
                rid = str(body["reviewerAgentId"] or "").strip()
                if rid and rid not in known_ids:
                    return {"ok": False, "error_code": "invalid_agent_id", "message": "审校成员不存在"}
                safe_patch["reviewerAgentId"] = rid
            if "announcement" in body:
                safe_patch["announcement"] = str(body["announcement"] or "")[:1200]
            if isinstance(body.get("workspaceId"), str) and body["workspaceId"].strip():
                wid = body["workspaceId"].strip()
                if wid not in ws_map:
                    return {"ok": False, "error_code": "untrusted_workspace", "message": "目标工作区不在宿主允许白名单内"}
                safe_patch["workspaceDir"] = ws_map[wid]["path"]

            updated = self._store.update_chat(cid, safe_patch)
            self._on_orchestrator_event("app:state-changed", {})
            default_ws = str((self._store.get_state().get("settings") or {}).get("defaultWorkspace") or "")
            return {
                "ok": True,
                "chat": _project_chat_summary_offline(
                    updated,
                    default_ws,
                    orchestrator=self._orchestrator,
                    workspace_resolver=lambda d: self._resolve_workspace_id(d, ws_map),
                ),
            }

        req_path = f"/api/v1/chats/{quote(cid, safe='')}"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "PATCH", req_path, dict(patch or {}), timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def delete_chat(self, chat_id: str) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None or self._orchestrator is None:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            chat = self._store.get_chat(cid)
            if chat is None:
                return {"ok": False, "error_code": "chat_not_found", "message": "会话不存在"}
            if cid == "group-all" or chat.get("type") == "dm":
                return {"ok": False, "error_code": "protected_chat", "message": "主协作群或成员私聊会话受保护不可删除"}
            if self._orchestrator.is_busy(cid):
                return {"ok": False, "error_code": "chat_busy", "message": "会话正在讨论中，请先停止再删除"}
            self._store.delete_chat(cid)
            self._on_orchestrator_event("app:state-changed", {})
            return {"ok": True, "deletedId": cid}

        req_path = f"/api/v1/chats/{quote(cid, safe='')}"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "DELETE", req_path, None, timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def clear_chat(self, chat_id: str) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None or self._orchestrator is None:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            chat = self._store.get_chat(cid)
            if chat is None:
                return {"ok": False, "error_code": "chat_not_found", "message": "会话不存在"}
            if self._orchestrator.is_busy(cid):
                return {"ok": False, "error_code": "chat_busy", "message": "会话正在讨论中，请先停止后再清空"}
            self._store.clear_chat_messages(cid)
            self._on_orchestrator_event("app:state-changed", {})
            detail = await self.get_chat_detail(cid)
            return {"ok": True, "chat": detail.get("chat")}

        req_path = f"/api/v1/chats/{quote(cid, safe='')}/clear"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", req_path, {}, timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def delete_message(self, chat_id: str, message_id: str) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        mid = (message_id or "").strip()
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            try:
                chat_obj = self._store.get_chat(cid)
                if chat_obj is None:
                    return {"ok": False, "error_code": "chat_not_found", "message": "会话不存在"}
                target_msg = next(
                    (m for m in (chat_obj.get("messages") or []) if isinstance(m, dict) and m.get("id") == mid),
                    None,
                )
                if isinstance(target_msg, dict) and target_msg.get("streaming") is True:
                    return {
                        "ok": False,
                        "error_code": "message_streaming",
                        "message": "消息正在流式生成中，请先停止当前回合再删除",
                    }
                updated = self._store.delete_message(cid, mid)
                self._on_orchestrator_event("app:state-changed", {})
                return {"ok": True, "deletedMessageId": mid, "totalMessages": len(updated.get("messages") or [])}
            except KeyError:
                return {"ok": False, "error_code": "chat_not_found", "message": "会话不存在"}

        req_path = f"/api/v1/chats/{quote(cid, safe='')}/messages/{quote(mid, safe='')}"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "DELETE", req_path, None, timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def upsert_agent(self, agent_patch: dict[str, Any]) -> dict[str, Any]:
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            body = dict(agent_patch or {})
            if any(k in body for k in ("cliPath", "nodePath", "customArgs")):
                return {
                    "ok": False,
                    "error_code": "forbidden_agent_fields",
                    "message": "安全策略禁止通过远程管理接口设置或修改可执行路径与自定义命令参数",
                }
            if "id" in body and body["id"] is not None and not isinstance(body["id"], str):
                return {"ok": False, "error_code": "invalid_agent_id", "message": "Agent ID 格式非法"}
            raw_id = str(body.get("id") or "").strip()
            existing = self._store.get_agent(raw_id) if raw_id else None
            if existing is None and raw_id and not re.fullmatch(r"[a-zA-Z0-9_-]{2,48}", raw_id):
                return {"ok": False, "error_code": "invalid_agent_id", "message": "Agent ID 格式非法"}
            if existing is not None:
                if "adapter" in body and str(body["adapter"]) != str(existing.get("adapter")):
                    return {"ok": False, "error_code": "adapter_immutable", "message": "禁止修改已有成员的底层适配器类型"}
                eff_adapter = str(existing.get("adapter") or "openai_api")
            else:
                eff_adapter = str(body.get("adapter") or "openai_api")
                if eff_adapter not in {"openai_api", "gemini_api"}:
                    return {
                        "ok": False,
                        "error_code": "forbidden_adapter",
                        "message": "远程新增成员仅允许接入 OpenAI 兼容 API 或 Gemini API，禁止远程新建 CLI 适配器",
                    }
            if "model" in body:
                try:
                    assert_valid_model_name(body["model"])
                except ValueError as exc:
                    return {"ok": False, "error_code": "invalid_model", "message": str(exc)}
            if isinstance(body.get("baseUrl"), str) and body["baseUrl"].strip():
                if eff_adapter in {"openai_api", "gemini_api"}:
                    try:
                        await asyncio.to_thread(
                            validate_and_resolve_api_url,
                            body["baseUrl"].strip(),
                            self._allowed_local_llm_ports,
                        )
                    except ValueError as exc:
                        return {"ok": False, "error_code": "invalid_base_url", "message": str(exc)}
                else:
                    return {"ok": False, "error_code": "invalid_field", "message": "非 API 适配器不支持自定义 Base URL"}

            safe_patch: dict[str, Any] = {}
            if existing is not None:
                safe_patch["id"] = str(existing["id"])
            else:
                safe_patch["id"] = raw_id or f"agent-{secrets.token_hex(4)}"
                safe_patch["adapter"] = eff_adapter
            if isinstance(body.get("name"), str) and body["name"].strip():
                safe_patch["name"] = body["name"].strip()[:60]
            if isinstance(body.get("role"), str):
                safe_patch["role"] = body["role"].strip()[:80]
            if isinstance(body.get("avatarText"), str) and body["avatarText"].strip():
                safe_patch["avatarText"] = body["avatarText"].strip()[:4]
            if isinstance(body.get("avatarBg"), str) and re.fullmatch(r"#[0-9a-fA-F]{3,8}", body["avatarBg"].strip()):
                safe_patch["avatarBg"] = body["avatarBg"].strip()
            if "enabled" in body:
                safe_patch["enabled"] = bool(body["enabled"])
            if isinstance(body.get("model"), str):
                safe_patch["model"] = body["model"].strip()[:120]
            if isinstance(body.get("thinkingEffort"), str) and body["thinkingEffort"].strip() in VALID_EFFORTS:
                safe_patch["thinkingEffort"] = body["thinkingEffort"].strip()
            if isinstance(body.get("systemPrompt"), str):
                safe_patch["systemPrompt"] = body["systemPrompt"][:4000]
            if isinstance(body.get("baseUrl"), str):
                safe_patch["baseUrl"] = body["baseUrl"].strip()[:400]
            if body.get("clearApiKey") is True:
                safe_patch["clearApiKey"] = True
            elif isinstance(body.get("apiKey"), str) and body["apiKey"].strip():
                safe_patch["apiKey"] = body["apiKey"].strip()[:512]

            saved = self._store.upsert_agent(safe_patch)
            self._on_orchestrator_event("app:state-changed", {})
            return {
                "ok": True,
                "agent": _project_agent_offline(
                    saved,
                    all_agents=self._store.get_state().get("agents", []),
                    config=self._config,
                    agent_registry=self._agent_registry,
                    live=True,
                ),
            }

        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", "/api/v1/agents", dict(agent_patch or {}), timeout=10.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def delete_agent(self, agent_id: str) -> dict[str, Any]:
        aid = (agent_id or "").strip()
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            target = self._store.get_agent(aid)
            if target is None:
                return {"ok": False, "error_code": "agent_not_found", "message": "成员不存在"}
            is_api = str(target.get("adapter") or "") in {"openai_api", "gemini_api"}
            if aid in BUILTIN_AGENT_IDS or not is_api:
                return {
                    "ok": False,
                    "error_code": "protected_builtin",
                    "message": "系统内置成员或本地 CLI 引擎不可删除，可点击停用",
                }
            self._store.delete_agent(aid)
            self._on_orchestrator_event("app:state-changed", {})
            return {"ok": True, "deletedId": aid}

        req_path = f"/api/v1/agents/{quote(aid, safe='')}"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "DELETE", req_path, None, timeout=8.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def test_agent(self, agent_id: str) -> dict[str, Any]:
        aid = (agent_id or "").strip()
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            target = self._store.get_agent(aid)
            if target is None:
                return {"ok": False, "error_code": "agent_not_found", "message": "成员不存在"}
            adapter = str(target.get("adapter") or "")
            if adapter == "custom_cli":
                return {"ok": False, "error_code": "forbidden_adapter", "message": "禁止测试自定义 CLI 适配器"}
            if adapter in {"openai_api", "gemini_api"}:
                eff_url = str(target.get("baseUrl") or "").strip() or (
                    "https://generativelanguage.googleapis.com/v1beta"
                    if adapter == "gemini_api"
                    else "https://api.openai.com/v1"
                )
                try:
                    await asyncio.to_thread(validate_and_resolve_api_url, eff_url, self._allowed_local_llm_ports)
                except ValueError as exc:
                    return {"ok": False, "error_code": "invalid_base_url", "message": str(exc)}
            t0 = time.monotonic()
            cancel_ev = asyncio.Event()
            invoker = self._adapter_invoker or invoke_agent_adapter
            try:
                res = await asyncio.wait_for(
                    invoker(
                        agent=target,
                        all_agents=self._store.get_state().get("agents", []),
                        messages=[{"role": "user", "content": "请只回复 OK 二字，不要调用任何工具。"}],
                        prompt="请只回复 OK 二字，不要调用任何工具。",
                        workspace_dir="",
                        thinking_effort="minimal",
                        read_only=True,
                        disable_tools=True,
                        allowed_local_ports=self._allowed_local_llm_ports,
                        config=self._config,
                        agent_registry=self._agent_registry,
                        cancel_event=cancel_ev,
                        callbacks={},
                    ),
                    timeout=20.0,
                )
                return {
                    "ok": True,
                    "agentId": aid,
                    "latencyMs": int((time.monotonic() - t0) * 1000),
                    "sample": str(res.get("text") or "OK").strip()[:120] or "OK",
                }
            except asyncio.TimeoutError:
                cancel_ev.set()
                return {
                    "ok": False,
                    "error_code": "agent_test_timeout",
                    "latencyMs": int((time.monotonic() - t0) * 1000),
                    "message": "成员连通性测试超时（>20s）",
                }
            except Exception as exc:
                return {
                    "ok": False,
                    "error_code": "agent_test_failed",
                    "latencyMs": int((time.monotonic() - t0) * 1000),
                    "message": _redact_text_paths(str(exc))[:300],
                }

        req_path = f"/api/v1/agents/{quote(aid, safe='')}/test"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", req_path, {}, timeout=25.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    async def get_snapshot_diff(self, chat_id: str, snapshot_id: str) -> dict[str, Any]:
        cid = (chat_id or "").strip()
        sid = (snapshot_id or "").strip()
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            if self._store.get_chat(cid) is None:
                return {"ok": False, "error_code": "chat_not_found", "message": "会话不存在"}
            try:
                _, data = await asyncio.to_thread(read_snapshot_detail, self._store.data_dir, sid)
            except Exception as exc:
                return {"ok": False, "error_code": "snapshot_not_found", "message": str(exc)}
            if data.get("chatId") and data["chatId"] != cid:
                return {"ok": False, "error_code": "snapshot_chat_mismatch", "message": "该快照不属于当前会话"}

            def _fmt_diff(f: dict[str, Any]) -> str:
                if isinstance(f.get("diffText"), str) and f["diffText"]:
                    return f["diffText"][:24000]
                hunks = f.get("hunks")
                if not isinstance(hunks, list) or not hunks:
                    return ""
                rel = str(f.get("relPath") or "")
                lines = [f"--- a/{rel}", f"+++ b/{rel}"]
                for h in hunks:
                    lines.append("@@")
                    for ln in (h.get("lines") or []) if isinstance(h, dict) else []:
                        t = ln.get("t") if isinstance(ln, dict) else ""
                        sign = "+" if t == "add" else ("-" if t == "del" else " ")
                        lines.append(f"{sign}{ln.get('v', '')}")
                return "\n".join(lines)[:24000]

            files = [
                {
                    "relPath": str(f.get("relPath") or ""),
                    "status": str(f.get("status") or ""),
                    "added": int(f.get("added") or 0),
                    "removed": int(f.get("removed") or 0),
                    "reversible": bool(f.get("reversible")),
                    "itemReverted": bool(f.get("itemReverted")),
                    "irreversibleReason": str(f.get("irreversibleReason") or ""),
                    "diffText": _fmt_diff(f),
                }
                for f in (data.get("files") or [])[:60]
                if isinstance(f, dict)
            ]
            return {
                "ok": True,
                "snapshot": {
                    "id": sid,
                    "chatId": str(data.get("chatId") or cid),
                    "totalAdded": int(data.get("totalAdded") or 0),
                    "totalRemoved": int(data.get("totalRemoved") or 0),
                    "reverted": bool(data.get("reverted")),
                    "partiallyReverted": bool(data.get("partiallyReverted")),
                    "files": files,
                },
            }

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
            return {
                "ok": False,
                "error_code": "write_disabled",
                "message": "宿主未开启代理写权限（STAYY_ALLOW_AGENT_WRITE=false），禁止回滚代码",
            }
        if self._embedded_mode:
            ok_ready, err_code, err_msg = await self._ensure_native_ready()
            if not ok_ready or self._store is None or self._orchestrator is None:
                return {"ok": False, "error_code": err_code, "message": err_msg}
            chat = self._store.get_chat(cid)
            if chat is None:
                return {"ok": False, "error_code": "chat_not_found", "message": "会话不存在"}
            if self._orchestrator.is_busy(cid):
                return {
                    "ok": False,
                    "error_code": "chat_busy",
                    "message": "当前会话正在运行中，请先停止本轮任务再执行代码回滚",
                }
            def_ws = str((self._store.get_state().get("settings") or {}).get("defaultWorkspace") or "").strip()
            safe_ws = is_safe_directory_no_reparse(chat.get("workspaceDir") or def_ws)
            ws_map, _ = self._build_trusted_workspaces()
            if not safe_ws or not self._is_chat_workspace_trusted(chat, ws_map):
                return {
                    "ok": False,
                    "error_code": "untrusted_workspace",
                    "message": "该会话工作区不在受信工作区白名单内，禁止回滚",
                }
            target_msg = next(
                (
                    m
                    for m in (chat.get("messages") or [])
                    if isinstance(m, dict)
                    and isinstance(m.get("fileChanges"), dict)
                    and m["fileChanges"].get("snapshotId") == sid
                ),
                None,
            )
            try:
                rv = await asyncio.to_thread(
                    revert_turn_snapshot,
                    data_dir=self._store.data_dir,
                    snapshot_id=sid,
                    expected_workspace_dir=safe_ws,
                    expected_chat_id=cid,
                    expected_message_id=str(target_msg["id"]) if target_msg else "",
                    force=False,
                )
            except Exception as exc:
                return {"ok": False, "error_code": "revert_failed", "message": str(exc)}
            if not rv.get("ok") and rv.get("conflict"):
                cfiles = rv.get("conflictFiles") or []
                return {
                    "ok": False,
                    "conflict": True,
                    "error_code": "revert_conflict",
                    "conflictFiles": cfiles,
                    "message": f"检测到文件在 AI 写入后被人工修改（{', '.join(cfiles)}），已停止回滚以防覆盖新改动",
                }
            if not rv.get("ok"):
                return {
                    "ok": False,
                    "error_code": str(rv.get("error") or "revert_failed"),
                    "message": str(rv.get("message") or "快照回滚失败"),
                }
            if target_msg and isinstance(target_msg.get("fileChanges"), dict):
                fc = target_msg["fileChanges"]
                fc["reverted"] = bool(rv.get("fullyReverted"))
                fc["partiallyReverted"] = bool(rv.get("partiallyReverted"))
                restored_set = {_normalize_rel_key(str(p)) for p in (rv.get("restoredFiles") or [])}
                for f in fc.get("files") or []:
                    if isinstance(f, dict) and _normalize_rel_key(str(f.get("relPath") or "")) in restored_set:
                        f["itemReverted"] = True
                self._store.save_now()
            self._on_orchestrator_event("app:state-changed", {})
            return {**rv, "snapshotId": sid}

        req_path = f"/api/v1/chats/{quote(cid, safe='')}/snapshots/{quote(sid, safe='')}/revert"
        kind, status, body, err_msg = await asyncio.to_thread(
            self._http_call_sync, "POST", req_path, {"allowWrite": True}, timeout=12.0
        )
        return self._map_write_result(kind, status, body, err_msg)

    # -----------------------------------------------------------------------
    # Event streaming (in-process asyncio.Queue in native mode, HTTP SSE in legacy mode)
    # -----------------------------------------------------------------------

    async def stream_events_loop(
        self,
        on_event: Callable[[dict[str, Any]], Awaitable[None]],
        stop_event: asyncio.Event,
    ) -> None:
        if self._embedded_mode:
            q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=256)
            self._event_subscribers.add(q)
            try:
                await self._ensure_native_ready()
                while not stop_event.is_set():
                    get_task = asyncio.create_task(q.get())
                    stop_task = asyncio.create_task(stop_event.wait())
                    try:
                        done, pending = await asyncio.wait(
                            {get_task, stop_task},
                            timeout=20.0,
                            return_when=asyncio.FIRST_COMPLETED,
                        )
                        for p in pending:
                            p.cancel()
                        if pending:
                            await asyncio.gather(*pending, return_exceptions=True)
                        if stop_task in done and stop_event.is_set():
                            break
                        if get_task in done:
                            ev = get_task.result()
                            await on_event(ev)
                    except asyncio.CancelledError:
                        for t in (get_task, stop_task):
                            if not t.done():
                                t.cancel()
                        await asyncio.gather(get_task, stop_task, return_exceptions=True)
                        raise
            finally:
                self._event_subscribers.discard(q)
            return

        await self._stream_external_sse_loop(on_event, stop_event)

    # -----------------------------------------------------------------------
    # Legacy external Bridge client methods (only used when embedded_mode=False)
    # -----------------------------------------------------------------------

    def _read_runtime_descriptor(self) -> dict[str, Any] | None:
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
        if not isinstance(raw, dict) or int(raw.get("protocolVersion") or 0) != 1:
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
        elif sys.platform == "win32":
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

        return {"port": port, "pid": pid, "token": token, "instance_id": instance_id}

    def _http_call_sync(
        self,
        method: str,
        req_path: str,
        body_obj: dict[str, Any] | None = None,
        *,
        timeout: float = 10.0,
    ) -> tuple[str, int, dict[str, Any] | None, str]:
        rt = self._read_runtime_descriptor()
        if rt is None:
            self._cached_online = False
            return "offline", 0, None, "外部协作服务未运行"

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
                return "api_error", 502, None, "响应体积超过 8MB 安全上限"
        except (OSError, http.client.HTTPException) as exc:
            self._cached_online = False
            return "offline", 0, None, f"外部协作服务未连接：{_redact_text_paths(str(exc))[:200]}"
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
            return "auth_failed", status, parsed, str((parsed or {}).get("message") or "本地桥接鉴权未通过")
        if 200 <= status < 300 and parsed is not None:
            self._cached_online = True
            return "ok", status, parsed, ""
        return "api_error", status, parsed, str((parsed or {}).get("message") or f"Bridge HTTP {status}")

    def _map_write_result(self, kind: str, status: int, body: dict[str, Any] | None, err_msg: str) -> dict[str, Any]:
        if kind == "ok" and body is not None:
            return body
        if kind == "auth_failed":
            return {"ok": False, "error_code": "bridge_auth_failed", "message": err_msg}
        if kind == "offline":
            return {"ok": False, "error_code": "desktop_offline", "message": "外部服务未运行"}
        res: dict[str, Any] = {
            "ok": False,
            "error_code": str((body or {}).get("error") or f"http_{status}"),
            "message": err_msg,
        }
        if isinstance(body, dict):
            for extra in ("pinboard", "reason", "currentRunToken", "conflict", "conflictFiles"):
                if extra in body:
                    res[extra] = body[extra]
        return res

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

    def _launch_or_focus_sync(self, *, background: bool) -> tuple[bool, str, str]:
        if is_process_elevated():
            return False, "elevated_denied", "管理员权限进程下禁止启动外部桌面程序"
        snap = self._verified_snapshot or self._discover_trusted_root()
        if snap is None or not snap.get("electron_exe"):
            return False, "binary_unavailable", "未在本机受信位置检测到外部可执行文件"
        kind, _st, _body, err = self._http_call_sync("GET", "/api/v1/health", None, timeout=2.0)
        if kind == "auth_failed":
            return False, "bridge_auth_failed", err
        if kind == "ok":
            if background:
                return True, "", "后台协作服务已在线"
            fk, fst, fbody, ferr = self._http_call_sync("POST", "/api/v1/window/focus", {}, timeout=4.0)
            if fk == "ok":
                return True, "", "已聚焦窗口"
            return False, f"http_{fst}", str((fbody or {}).get("message") or ferr)
        electron_exe = Path(snap["electron_exe"])
        app_root = Path(snap["app_root"])
        main_js = app_root / "src" / "main" / "main.js"
        bridge_js = app_root / "src" / "main" / "local_bridge.js"
        for p_chk in (electron_exe, app_root, app_root / "package.json", main_js, bridge_js):
            if not p_chk.exists() or not is_path_safe_no_reparse(p_chk):
                self._verified_snapshot = None
                return False, "unsafe_path", "目录存在重解析点或缺失关键文件，已阻止启动"
        if (
            _full_file_sha256(electron_exe) != snap["electron_sha256"]
            or _full_file_sha256(main_js) != snap["main_sha256"]
            or _full_file_sha256(bridge_js) != snap["bridge_sha256"]
        ):
            self._verified_snapshot = None
            return False, "hash_mismatch", "核心代码校验和已变更，已阻止启动"
        cmd = [str(electron_exe), str(app_root)]
        if background:
            cmd.append("--background")
        try:
            subprocess.Popen(cmd, cwd=str(app_root), env=sanitized_subprocess_env(), close_fds=True)
        except Exception as exc:
            return False, "spawn_failed", f"启动失败：{_redact_text_paths(str(exc))[:200]}"
        return True, "", "已启动外部服务"

    async def _stream_external_sse_loop(
        self,
        on_event: Callable[[dict[str, Any]], Awaitable[None]],
        stop_event: asyncio.Event,
    ) -> None:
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

                status_line = (await asyncio.wait_for(reader.readline(), timeout=6.0)).decode("utf-8", errors="replace").strip()
                if " 401 " in status_line or " 403 " in status_line:
                    self._cached_online = False
                    await on_event({"type": "st_error", "error_code": "bridge_auth_failed", "message": "鉴权失败"})
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=3.0)
                    except asyncio.TimeoutError:
                        pass
                    continue
                if " 200 " not in status_line:
                    raise OSError(f"Unexpected SSE status: {status_line}")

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
                            {read_task, stop_task}, timeout=timeout_s, return_when=asyncio.FIRST_COMPLETED
                        )
                        for p in pending:
                            p.cancel()
                        if pending:
                            await asyncio.gather(*pending, return_exceptions=True)
                        if not done:
                            raise asyncio.TimeoutError()
                        if stop_task in done and stop_event.is_set():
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
                            return None
                        if chunk_len > MAX_SSE_LINE_BYTES * 2:
                            raise OverflowError("SSE chunk exceeds max frame limit")
                        stopped_c, chunk_bytes = await _await_or_stop(reader.readexactly(chunk_len), 10.0)
                        if stopped_c or chunk_bytes is None:
                            return None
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


# Backward-compatible class alias across Stayy codebase and tests
SuperTeamsBridgeService = SuperTeamsNativeService


__all__ = [
    "DEFAULT_CHAT_LIMIT",
    "DEFAULT_SUPER_TEAMS_DIR",
    "EMBEDDED_REQUIRED_FILES",
    "MAX_CHAT_LIMIT",
    "MAX_HTTP_RESPONSE_BYTES",
    "MAX_RUNTIME_FILE_BYTES",
    "MAX_SSE_LINE_BYTES",
    "MAX_STATE_FILE_BYTES",
    "SuperTeamsBridgeService",
    "SuperTeamsNativeService",
    "_extract_workspace_label",
    "_loopback_port_owner_matches_win32",
    "_query_process_image_win32",
    "_redact_single_path",
    "_redact_text_paths",
    "ensure_or_load_vault_master_key",
    "project_chat_detail_offline",
    "project_state_summary_offline",
    "protect_bytes_dpapi",
    "unprotect_bytes_dpapi",
]
