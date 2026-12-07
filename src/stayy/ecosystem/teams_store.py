"""Persistent state store & Stayy AgentRegistry auto-sharing for native Stayy Teams.

100% compatible with existing `data/super_teams/agent-wechat-state.json`:
- Exact `_integritySha1` digest: SHA-1 hex of compact JSON (`ensure_ascii=False, separators=(",", ":")`)
  preserving original key order with `_integritySha1` omitted.
- Dual-file recovery (`.json` + `.json.bak`) choosing highest valid `(_saveSeq, _savedAt, rank)`.
- Orphan `streaming=True` message healing on load.
- Secrets live solely inside `CredentialVault` (`credentials.vault.json`), NEVER persisted in state JSON/bak.
- Auto-shares Stayy `.env` (DeepSeek / Doubao Ark / Ollama), `agents.local.json`, and local CLI discovery.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..agents.base import is_path_safe_no_reparse
from ..agents.cli_adapters import (
    discover_copilot_installation,
    discover_dsh_installation,
    discover_workbuddy_installation,
)
from ..auth import restrict_directory_to_current_user, restrict_file_to_current_user
from ..config import resolve_agy_executable
from ..desktop_tools import find_codex_cli_executable
from .teams_crypto import CredentialVault, atomic_replace_with_retry

MAX_STATE_FILE_BYTES = 32 * 1024 * 1024

BUILTIN_AGENT_IDS: frozenset[str] = frozenset(
    {
        "antigravity",
        "antigravity-sdk",
        "chatgpt",
        "gpt-codex",
        "deepseek-harness",
        "workbuddy",
        "workbuddy-cli",
        "gemini",
        "gemini-cli",
        "deepseek-api",
        "openai-api",
        "gemini-api",
        "stayy-doubao-ark",
        "stayy-ollama",
        "stayy-copilot",
    }
)


def compute_state_body_digest(state_obj: dict[str, Any]) -> str:
    """Compute exact SHA-1 hex digest matching legacy Node `computeStateBodyDigest`."""
    clone = {k: v for k, v in state_obj.items() if k != "_integritySha1"}
    raw = json.dumps(clone, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()


def format_adapter_label(adapter: str) -> str:
    labels = {
        "antigravity_sdk": "Antigravity 本地引擎",
        "antigravity_gemini": "Antigravity 本地引擎",
        "codex_cli": "OpenAI Codex 本地 CLI",
        "dsh_cli": "DeepSeek Harness 本地 CLI",
        "workbuddy_cli": "WorkBuddy 本地 CLI",
        "copilot_cli": "GitHub Copilot 本地 CLI",
        "gemini_cli": "Google Gemini CLI",
        "openai_api": "OpenAI 兼容 API",
        "gemini_api": "Google Gemini API",
        "custom_cli": "自定义命令行 CLI",
    }
    return labels.get(adapter, adapter)


def _discover_local_env(
    *,
    allowed_workspace_roots: list[str] | None = None,
    config: Any | None = None,
) -> dict[str, str]:
    la = Path(os.getenv("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    codex_bin = find_codex_cli_executable()
    dsh_info = discover_dsh_installation(la)
    wb_info = discover_workbuddy_installation(la)
    cop_info = discover_copilot_installation(la)
    agy_raw = str(getattr(config, "agy_executable", "") or "agy") if config is not None else "agy"
    resolved_agy = resolve_agy_executable(agy_raw)
    agy_exe = shutil.which(resolved_agy) or (resolved_agy if Path(resolved_agy).is_file() else "")

    preferred_ws = ""
    for raw_r in (allowed_workspace_roots or []):
        s = str(raw_r or "").strip()
        if not s or s.startswith("\\\\") or s.startswith("//"):
            continue
        p = Path(s)
        if p.is_dir() and is_path_safe_no_reparse(p):
            try:
                preferred_ws = str(p.resolve())
                break
            except OSError:
                continue
    if not preferred_ws:
        preferred_ws = str(Path.home() / ".gemini" / "antigravity" / "scratch")

    return {
        "agyExe": agy_exe,
        "codexExe": str(codex_bin) if codex_bin else "",
        "dshExe": str(dsh_info.get("exe") or ""),
        "workbuddyMjs": str(wb_info.get("cli_mjs") or ""),
        "nodeExe": str(wb_info.get("node_exe") or ""),
        "copilotExe": str(cop_info.get("exe") or ""),
        "defaultWorkspace": preferred_ws,
    }


def create_default_agents(env_info: dict[str, str], *, config: Any | None = None) -> list[dict[str, Any]]:
    has_ds_key = bool(
        (config is not None and getattr(config, "deepseek_api_key", ""))
        or os.getenv("DEEPSEEK_API_KEY")
    )
    ds_base = (
        str(getattr(config, "deepseek_base_url", "") or "").strip()
        if config is not None
        else ""
    ) or "https://api.deepseek.com/v1"
    ds_model = (
        str(getattr(config, "deepseek_model", "") or "").strip()
        if config is not None
        else ""
    ) or "deepseek-chat"

    return [
        {
            "id": "antigravity",
            "name": "Antigravity",
            "role": "Google DeepMind 全栈研发 Agent",
            "avatarText": "AG",
            "avatarBg": "#4f46e5",
            "adapter": "antigravity_sdk",
            "enabled": True,
            "cliPath": env_info.get("agyExe", ""),
            "model": "",
            "apiKey": "",
            "baseUrl": "",
            "systemPrompt": "你是 Antigravity，Google DeepMind 设计的全能研发与行动派 Agent。擅长架构设计、写代码、排查问题与落地执行。回答简洁清晰、务实高效。",
        },
        {
            "id": "chatgpt",
            "name": "ChatGPT",
            "role": "OpenAI Codex / GPT 智能体",
            "avatarText": "GP",
            "avatarBg": "#10a37f",
            "adapter": "codex_cli" if env_info.get("codexExe") else "openai_api",
            "enabled": True,
            "cliPath": env_info.get("codexExe", ""),
            "model": "",
            "apiKey": "",
            "baseUrl": "https://api.openai.com/v1",
            "systemPrompt": "你是 ChatGPT (OpenAI Codex Agent)，擅长逻辑推演、方案评审、代码重构与多角度思考。",
        },
        {
            "id": "deepseek-harness",
            "name": "DeepSeek Harness",
            "role": "DeepSeek 插件化本地任务 Agent",
            "avatarText": "DS",
            "avatarBg": "#2563eb",
            "adapter": "dsh_cli" if env_info.get("dshExe") else "openai_api",
            "enabled": True,
            "cliPath": env_info.get("dshExe", ""),
            "model": ds_model,
            "apiKey": "",
            "baseUrl": ds_base,
            "systemPrompt": "你是 DeepSeek Harness (DSH)，擅长深度推理、底层算法分析、仓库级代码检视与严谨拆解。",
        },
        {
            "id": "workbuddy",
            "name": "WorkBuddy",
            "role": "腾讯桌面办公与工程协作 Agent",
            "avatarText": "WB",
            "avatarBg": "#0ea5e9",
            "adapter": "workbuddy_cli" if env_info.get("workbuddyMjs") else "openai_api",
            "enabled": True,
            "cliPath": env_info.get("workbuddyMjs", ""),
            "nodePath": env_info.get("nodeExe", ""),
            "model": "",
            "apiKey": "",
            "baseUrl": "",
            "systemPrompt": "你是腾讯 WorkBuddy 智能工作台 Agent，擅长办公自动化、文档梳理、项目管理与本地脚本执行。",
        },
        {
            "id": "gemini",
            "name": "Gemini",
            "role": "Google 多模态与长上下文专家",
            "avatarText": "GM",
            "avatarBg": "#8b5cf6",
            "adapter": "gemini_api",
            "enabled": True,
            "cliPath": "",
            "model": "gemini-2.5-pro",
            "apiKey": "",
            "baseUrl": "https://generativelanguage.googleapis.com/v1beta",
            "systemPrompt": "你是 Google Gemini，擅长创意发散、超长上下文综合分析、跨领域知识整合与清晰总结。",
        },
        {
            "id": "deepseek-api",
            "name": "DeepSeek API",
            "role": "DeepSeek 官方直连对话 / R1 推理",
            "avatarText": "R1",
            "avatarBg": "#0284c7",
            "adapter": "openai_api",
            "enabled": has_ds_key,
            "cliPath": "",
            "model": ds_model,
            "apiKey": "",
            "baseUrl": ds_base,
            "systemPrompt": "你是 DeepSeek 助手，回答直击本质、条理分明。",
        },
    ]


def create_initial_chats(agents: list[dict[str, Any]], default_workspace: str) -> list[dict[str, Any]]:
    now = int(time.time() * 1000)
    enabled_ids = [str(a["id"]) for a in agents if a.get("enabled")]
    chats: list[dict[str, Any]] = [
        {
            "id": "group-all",
            "type": "group",
            "name": "AI 全员作战群",
            "pinned": True,
            "readOnly": True,
            "memberIds": enabled_ids,
            "groupMode": "roundtable",
            "maxRounds": 2,
            "workspaceDir": default_workspace,
            "unread": 0,
            "updatedAt": now,
            "announcement": "支持 @指定成员 或 @所有人；圆桌模式下未点名时将按序发言，且成员可通过 @队友 自动接力讨论。",
            "messages": [
                {
                    "id": "msg-welcome-group",
                    "role": "system",
                    "content": "你已进入「AI 全员作战群」，支持双核审校、盲评辩论、群主统筹、圆桌接力与并发竞速。",
                    "timestamp": now,
                }
            ],
            "agentSessions": {},
            "lastSeenIndex": {},
            "tasks": [],
        }
    ]
    for idx, ag in enumerate(agents):
        ts = now - (idx + 1) * 1000
        chats.append(
            {
                "id": f"dm-{ag['id']}",
                "type": "dm",
                "agentId": ag["id"],
                "name": ag["name"],
                "pinned": False,
                "readOnly": True,
                "workspaceDir": default_workspace,
                "unread": 0,
                "updatedAt": ts,
                "messages": [
                    {
                        "id": f"msg-welcome-{ag['id']}",
                        "role": "system",
                        "content": f"现在可以开始与 {ag['name']} 私聊了（当前通道：{format_adapter_label(str(ag.get('adapter') or ''))}）。",
                        "timestamp": ts,
                    }
                ],
                "agentSessions": {},
                "lastSeenIndex": {},
                "tasks": [],
            }
        )
    return chats


class NativeTeamsStore:
    """Thread-safe native state store compatible with `agent-wechat-state.json` and `CredentialVault`."""

    def __init__(
        self,
        data_dir: Path | str,
        *,
        master_key_bytes: bytes | None = None,
        allowed_workspace_roots: list[str] | None = None,
        config: Any | None = None,
        agent_registry: Any | None = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.state_path = self.data_dir / "agent-wechat-state.json"
        self.bak_path = self.data_dir / "agent-wechat-state.json.bak"
        self.allowed_workspace_roots = list(allowed_workspace_roots or [])
        self.config = config
        self.agent_registry = agent_registry
        self._lock = threading.RLock()
        self._dirty = False

        self.vault = CredentialVault(self.data_dir, master_key_bytes=master_key_bytes)
        self.env_info = _discover_local_env(
            allowed_workspace_roots=self.allowed_workspace_roots,
            config=self.config,
        )
        self._state: dict[str, Any] = self._load_or_init_state()
        self._save_seq: int = int(self._state.get("_saveSeq") or 0)
        self._hydrate_credentials_and_heal()
        self.sync_with_stayy_registry(config=self.config, agent_registry=self.agent_registry)

    def _try_load_candidate(self, path: Path, rank: int) -> tuple[int, int, int, dict[str, Any]] | None:
        if not path.is_file() or not is_path_safe_no_reparse(path):
            return None
        try:
            st = path.stat()
            if st.st_size <= 0 or st.st_size > MAX_STATE_FILE_BYTES:
                return None
            parsed = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return None
        if not isinstance(parsed, dict):
            return None
        if not isinstance(parsed.get("agents"), list) or not isinstance(parsed.get("chats"), list):
            return None
        expected_sha = parsed.get("_integritySha1")
        if isinstance(expected_sha, str) and expected_sha.strip():
            actual_sha = compute_state_body_digest(parsed)
            if actual_sha != expected_sha.strip().lower():
                return None
        save_seq = int(parsed.get("_saveSeq") or 0)
        saved_at = int(parsed.get("_savedAt") or 0)
        return (save_seq, saved_at, rank, parsed)

    def _load_or_init_state(self) -> dict[str, Any]:
        cands = []
        for rank, path in ((2, self.state_path), (1, self.bak_path)):
            loaded = self._try_load_candidate(path, rank)
            if loaded is not None:
                cands.append(loaded)
        if cands:
            cands.sort(key=lambda t: (t[0], t[1], t[2]), reverse=True)
            chosen = cands[0][3]
            chosen.setdefault("userProfile", {"name": "我"})
            chosen.setdefault("settings", {"defaultWorkspace": self.env_info["defaultWorkspace"]})
            return chosen

        agents = create_default_agents(self.env_info, config=self.config)
        chats = create_initial_chats(agents, self.env_info["defaultWorkspace"])
        fresh = {
            "version": 2,
            "userProfile": {"name": "我"},
            "settings": {"defaultWorkspace": self.env_info["defaultWorkspace"]},
            "agents": agents,
            "chats": chats,
            "_saveSeq": 0,
            "_savedAt": int(time.time() * 1000),
        }
        return fresh

    def _hydrate_credentials_and_heal(self) -> None:
        healed = False
        now_ms = int(time.time() * 1000)

        for agent in self._state.get("agents", []):
            if not isinstance(agent, dict):
                continue
            aid = str(agent.get("id") or "")
            raw_plain = str(agent.get("apiKey") or "").strip()
            cred_ref = str(agent.get("credentialRef") or "").strip()
            if raw_plain:
                if not cred_ref:
                    cred_ref = f"agent-{aid or secrets.token_hex(4)}"
                    agent["credentialRef"] = cred_ref
                self.vault.set_secret(cred_ref, raw_plain)
                agent["apiKey"] = raw_plain
                healed = True
            elif cred_ref:
                secret_val = self.vault.get_secret(cred_ref)
                agent["apiKey"] = secret_val
            else:
                agent["apiKey"] = ""

        # Heal orphan streaming=True messages left by abnormal exit
        for chat in self._state.get("chats", []):
            if not isinstance(chat, dict):
                continue
            chat.setdefault("tasks", [])
            chat.setdefault("agentSessions", {})
            chat.setdefault("lastSeenIndex", {})
            for msg in chat.get("messages", []):
                if isinstance(msg, dict) and msg.get("streaming"):
                    msg["streaming"] = False
                    msg["interrupted"] = True
                    ts = int(msg.get("timestamp") or 0)
                    if not msg.get("durationMs") and ts > 0:
                        msg["durationMs"] = max(0, now_ms - ts)
                    healed = True

        if healed or not self.state_path.is_file():
            self.save_now()

    def sync_with_stayy_registry(
        self,
        *,
        config: Any | None = None,
        agent_registry: Any | None = None,
    ) -> None:
        """Auto-share Stayy `.env` / `agents.local.json` / local CLIs without overwriting user customizations."""
        with self._lock:
            self.config = config if config is not None else self.config
            self.agent_registry = agent_registry if agent_registry is not None else self.agent_registry
            agents: list[dict[str, Any]] = self._state.setdefault("agents", [])
            by_id = {str(a.get("id") or ""): a for a in agents if isinstance(a, dict)}
            changed = False

            # Refresh missing CLI paths on built-in agents
            for aid, field_key in (
                ("antigravity", "agyExe"),
                ("chatgpt", "codexExe"),
                ("deepseek-harness", "dshExe"),
                ("workbuddy", "workbuddyMjs"),
            ):
                ag = by_id.get(aid)
                found_p = self.env_info.get(field_key, "")
                if ag and found_p and not str(ag.get("cliPath") or "").strip():
                    ag["cliPath"] = found_p
                    changed = True

            # Sync Stayy `.env` DeepSeek / Doubao Ark / Ollama & `agents.local.json` custom APIs
            if self.config is not None:
                ds_key = str(getattr(self.config, "deepseek_api_key", "") or "").strip()
                if ds_key and "deepseek-api" in by_id:
                    ds_ag = by_id["deepseek-api"]
                    ds_ag["_stayySharedKeySource"] = "deepseek_api"
                    if not ds_ag.get("enabled") and not ds_ag.get("_userDisabled"):
                        ds_ag["enabled"] = True
                        changed = True

                ark_key = str(getattr(self.config, "doubao_ark_api_key", "") or "").strip()
                ark_model = str(getattr(self.config, "doubao_ark_model", "") or "").strip()
                ark_base = str(getattr(self.config, "doubao_ark_base_url", "") or "").strip()
                if ark_key and ark_model and ark_base:
                    if "stayy-doubao-ark" not in by_id:
                        new_ag = {
                            "id": "stayy-doubao-ark",
                            "name": "豆包 Ark",
                            "role": "Stayy 已配置的火山方舟云端模型",
                            "avatarText": "DB",
                            "avatarBg": "#38bdf8",
                            "adapter": "openai_api",
                            "enabled": True,
                            "cliPath": "",
                            "model": ark_model,
                            "apiKey": "",
                            "baseUrl": ark_base,
                            "systemPrompt": "你是豆包 (火山方舟 Ark) 协作助手，回答自然准确、直击重点。",
                            "sharedFromStayy": True,
                            "_stayySharedKeySource": "doubao_api",
                        }
                        agents.append(new_ag)
                        by_id["stayy-doubao-ark"] = new_ag
                        changed = True
                    else:
                        by_id["stayy-doubao-ark"]["_stayySharedKeySource"] = "doubao_api"
                        by_id["stayy-doubao-ark"]["sharedFromStayy"] = True

                ol_model = str(getattr(self.config, "ollama_model", "") or "").strip()
                ol_base = str(getattr(self.config, "ollama_base_url", "") or "").strip()
                if ol_model and ol_base:
                    if "stayy-ollama" not in by_id:
                        new_ol = {
                            "id": "stayy-ollama",
                            "name": "本机 Ollama",
                            "role": "Stayy 已配置的本机回环 Ollama 模型",
                            "avatarText": "OL",
                            "avatarBg": "#a3e635",
                            "adapter": "openai_api",
                            "enabled": True,
                            "cliPath": "",
                            "model": ol_model,
                            "apiKey": "",
                            "baseUrl": ol_base,
                            "systemPrompt": "你是本机 Ollama 本地协作模型，回复精炼高效。",
                            "sharedFromStayy": True,
                            "_stayySharedKeySource": "ollama",
                        }
                        agents.append(new_ol)
                        by_id["stayy-ollama"] = new_ol
                        changed = True
                    else:
                        by_id["stayy-ollama"]["_stayySharedKeySource"] = "ollama"
                        by_id["stayy-ollama"]["sharedFromStayy"] = True

            # Sync Stayy `agents.local.json` custom OpenAI-compatible APIs via AgentRegistry
            if self.agent_registry is not None and hasattr(self.agent_registry, "list_specs"):
                try:
                    for spec in self.agent_registry.list_specs():
                        sid = str(getattr(spec, "id", "") or "")
                        if not sid.startswith("api:") or not getattr(spec, "configured", False):
                            continue
                        meta = getattr(spec, "internal_meta", {}) or {}
                        burl = str(meta.get("base_url") or "").strip()
                        mod = str(meta.get("model") or "").strip()
                        if not burl or not mod:
                            continue
                        safe_slug = re.sub(r"[^a-zA-Z0-9_-]", "-", sid[4:]).strip("-")[:36] or "custom"
                        tid = f"stayy-api-{safe_slug}"
                        if tid not in by_id:
                            ag_obj = {
                                "id": tid,
                                "name": str(getattr(spec, "name", "") or safe_slug)[:60],
                                "role": str(getattr(spec, "description", "") or "Stayy 自定义 API 成员")[:80],
                                "avatarText": str(getattr(spec, "badge", "AP") or "AP")[:4],
                                "avatarBg": str(getattr(spec, "accent", "#f59e0b") or "#f59e0b"),
                                "adapter": "openai_api",
                                "enabled": True,
                                "cliPath": "",
                                "model": mod,
                                "apiKey": "",
                                "baseUrl": burl,
                                "systemPrompt": f"你是 {getattr(spec, 'name', safe_slug)}，参与 Stayy 多智能体协作。",
                                "sharedFromStayy": True,
                                "_stayySharedKeySource": sid,
                            }
                            agents.append(ag_obj)
                            by_id[tid] = ag_obj
                            changed = True
                        else:
                            by_id[tid]["_stayySharedKeySource"] = sid
                            by_id[tid]["sharedFromStayy"] = True
                except Exception:
                    pass

            # 确保 Stayy 自动共享成员均有对应的私聊会话入口
            for shared_ag in agents:
                if not isinstance(shared_ag, dict) or not shared_ag.get("sharedFromStayy"):
                    continue
                sid_ag = str(shared_ag.get("id") or "")
                if not sid_ag:
                    continue
                dm_id = f"dm-{sid_ag}"
                if self.get_chat(dm_id) is None:
                    now_dm = int(time.time() * 1000)
                    self._state.setdefault("chats", []).append(
                        {
                            "id": dm_id,
                            "type": "dm",
                            "agentId": sid_ag,
                            "name": str(shared_ag.get("name") or sid_ag),
                            "pinned": False,
                            "readOnly": True,
                            "workspaceDir": self._state.get("settings", {}).get("defaultWorkspace", ""),
                            "unread": 0,
                            "updatedAt": now_dm,
                            "messages": [
                                {
                                    "id": f"msg-welcome-{sid_ag}-{now_dm}",
                                    "role": "system",
                                    "content": f"现在可以开始与 {shared_ag.get('name') or sid_ag} 私聊了。",
                                    "timestamp": now_dm,
                                }
                            ],
                            "agentSessions": {},
                            "lastSeenIndex": {},
                            "tasks": [],
                        }
                    )
                    changed = True

            if changed:
                self.save_now()

    def get_state(self) -> dict[str, Any]:
        with self._lock:
            return self._state

    def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        with self._lock:
            for ag in self._state.get("agents", []):
                if isinstance(ag, dict) and ag.get("id") == agent_id:
                    return ag
            return None

    def get_chat(self, chat_id: str) -> dict[str, Any] | None:
        with self._lock:
            for ch in self._state.get("chats", []):
                if isinstance(ch, dict) and ch.get("id") == chat_id:
                    return ch
            return None

    def save_now(self) -> None:
        """Persist state atomically with `_integritySha1` (zero deepcopy of chats, ACL-restricted, retry-safe)."""
        with self._lock:
            self._save_seq += 1
            now_ms = int(time.time() * 1000)
            self._state["_saveSeq"] = self._save_seq
            self._state["_savedAt"] = now_ms

            sanitized_agents: list[Any] = []
            for ag in self._state.get("agents", []):
                if isinstance(ag, dict):
                    sanitized_agents.append(
                        {
                            k: ("" if k == "apiKey" else v)
                            for k, v in ag.items()
                            if not str(k).startswith("_")
                        }
                    )
                else:
                    sanitized_agents.append(ag)

            disk_obj = {k: v for k, v in self._state.items() if k != "_integritySha1"}
            disk_obj["agents"] = sanitized_agents

            digest = compute_state_body_digest(disk_obj)
            disk_obj["_integritySha1"] = digest
            self._state["_integritySha1"] = digest

            raw_text = json.dumps(disk_obj, ensure_ascii=False, indent=2)
            self.data_dir.mkdir(parents=True, exist_ok=True)
            restrict_directory_to_current_user(self.data_dir)
            tmp_path = self.data_dir / f"agent-wechat-state.json.{os.getpid()}.{secrets.token_hex(4)}.tmp"
            tmp_path.write_text(raw_text, encoding="utf-8")
            restrict_file_to_current_user(tmp_path)
            if self.state_path.is_file():
                try:
                    shutil.copyfile(self.state_path, self.bak_path)
                    restrict_file_to_current_user(self.bak_path)
                except OSError:
                    pass
            atomic_replace_with_retry(tmp_path, self.state_path)
            restrict_file_to_current_user(self.state_path)
            self._dirty = False

    def schedule_save(self) -> None:
        self.save_now()

    def create_group(
        self,
        *,
        name: str,
        member_ids: list[str],
        group_mode: str = "roundtable",
        max_rounds: int = 2,
        workspace_dir: str = "",
        announcement: str = "",
        read_only: bool = True,
    ) -> dict[str, Any]:
        with self._lock:
            now = int(time.time() * 1000)
            cid = f"group-{now}-{secrets.token_hex(3)}"
            chat = {
                "id": cid,
                "type": "group",
                "name": name,
                "pinned": False,
                "readOnly": bool(read_only),
                "memberIds": list(member_ids),
                "groupMode": group_mode,
                "leadAgentId": member_ids[0] if member_ids else "",
                "reviewerAgentId": member_ids[1] if len(member_ids) > 1 else "",
                "maxRounds": max(1, min(4, int(max_rounds or 2))),
                "workspaceDir": workspace_dir or self._state.get("settings", {}).get("defaultWorkspace", ""),
                "unread": 0,
                "updatedAt": now,
                "announcement": announcement,
                "messages": [
                    {
                        "id": f"msg-sys-{now}-{secrets.token_hex(2)}",
                        "role": "system",
                        "content": f"已创建协作群「{name}」，随时发消息或 @成员 开始协作。",
                        "timestamp": now,
                    }
                ],
                "agentSessions": {},
                "lastSeenIndex": {},
                "tasks": [],
            }
            self._state.setdefault("chats", []).insert(0, chat)
            self.save_now()
            return chat

    def update_chat(self, chat_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            chat = self.get_chat(chat_id)
            if chat is None:
                raise KeyError("会话不存在")
            allowed_keys = {
                "name",
                "pinned",
                "readOnly",
                "memberIds",
                "groupMode",
                "maxRounds",
                "leadAgentId",
                "reviewerAgentId",
                "announcement",
                "workspaceDir",
                "pinboard",
                "unread",
                "scenarioId",
            }
            for k, v in patch.items():
                if k in allowed_keys:
                    chat[k] = v
            chat["updatedAt"] = int(time.time() * 1000)
            self.save_now()
            return chat

    def delete_chat(self, chat_id: str) -> None:
        with self._lock:
            chats = self._state.get("chats", [])
            self._state["chats"] = [c for c in chats if not (isinstance(c, dict) and c.get("id") == chat_id)]
            self.save_now()

    def clear_chat_messages(self, chat_id: str) -> dict[str, Any]:
        with self._lock:
            chat = self.get_chat(chat_id)
            if chat is None:
                raise KeyError("会话不存在")
            now = int(time.time() * 1000)
            chat["messages"] = [
                {
                    "id": f"msg-clear-{now}",
                    "role": "system",
                    "content": "已清空历史消息记录，可开始新一轮讨论。",
                    "timestamp": now,
                }
            ]
            chat["agentSessions"] = {}
            chat["lastSeenIndex"] = {}
            chat["unread"] = 0
            chat["updatedAt"] = now
            self.save_now()
            return chat

    def add_message(self, chat_id: str, msg: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            chat = self.get_chat(chat_id)
            if chat is None:
                raise KeyError("会话不存在")
            msgs = chat.setdefault("messages", [])
            msgs.append(msg)
            if len(msgs) > 500:
                overflow = len(msgs) - 500
                del msgs[:overflow]
                lsi = chat.get("lastSeenIndex")
                if isinstance(lsi, dict):
                    for k, idx in list(lsi.items()):
                        try:
                            lsi[k] = max(0, int(idx) - overflow)
                        except (TypeError, ValueError):
                            lsi[k] = 0
            chat["updatedAt"] = int(msg.get("timestamp") or int(time.time() * 1000))
            self.save_now()
            return msg

    def update_message(
        self,
        chat_id: str,
        message_id: str,
        patch: dict[str, Any],
        *,
        persist: bool = True,
    ) -> dict[str, Any] | None:
        with self._lock:
            chat = self.get_chat(chat_id)
            if chat is None:
                return None
            for m in reversed(chat.get("messages", [])):
                if isinstance(m, dict) and m.get("id") == message_id:
                    m.update(patch)
                    if persist:
                        chat["updatedAt"] = int(time.time() * 1000)
                        self.save_now()
                    return m
            return None

    def delete_message(self, chat_id: str, message_id: str) -> dict[str, Any]:
        with self._lock:
            chat = self.get_chat(chat_id)
            if chat is None:
                raise KeyError("会话不存在")
            old_msgs = chat.get("messages", [])
            del_indices = [
                i for i, m in enumerate(old_msgs) if isinstance(m, dict) and m.get("id") == message_id
            ]
            chat["messages"] = [
                m for m in old_msgs if not (isinstance(m, dict) and m.get("id") == message_id)
            ]
            if del_indices:
                lsi = chat.get("lastSeenIndex")
                if isinstance(lsi, dict):
                    for k, raw_idx in list(lsi.items()):
                        try:
                            cur_i = int(raw_idx)
                        except (TypeError, ValueError):
                            lsi[k] = 0
                            continue
                        shift = sum(1 for di in del_indices if di < cur_i)
                        lsi[k] = max(0, min(len(chat["messages"]), cur_i - shift))
            chat["updatedAt"] = int(time.time() * 1000)
            self.save_now()
            return chat

    @staticmethod
    def _effective_api_origin(adapter: str, raw_url: str) -> tuple[str, str, int | None]:
        default_url = (
            "https://generativelanguage.googleapis.com/v1beta"
            if adapter == "gemini_api"
            else "https://api.openai.com/v1"
        )
        try:
            u = urlparse((raw_url or "").strip() or default_url)
            scheme = (u.scheme or "").lower()
            host = (u.hostname or "").lower()
            port = u.port or (443 if scheme == "https" else (80 if scheme == "http" else None))
            return (scheme, host, port)
        except Exception:
            return ("", (raw_url or "").strip().lower(), None)

    def upsert_agent(self, patch: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            aid = str(patch.get("id") or "").strip()
            if not aid:
                aid = f"agent-{secrets.token_hex(4)}"
            existing = self.get_agent(aid)
            if existing is not None:
                target = existing
            else:
                target = {
                    "id": aid,
                    "name": str(patch.get("name") or aid),
                    "role": str(patch.get("role") or "自定义协作 Agent"),
                    "avatarText": str(patch.get("avatarText") or aid[:2].upper()),
                    "avatarBg": str(patch.get("avatarBg") or "#6366f1"),
                    "adapter": str(patch.get("adapter") or "openai_api"),
                    "enabled": True,
                    "cliPath": "",
                    "model": "",
                    "apiKey": "",
                    "baseUrl": "",
                    "thinkingEffort": "auto",
                    "systemPrompt": "",
                }
                self._state.setdefault("agents", []).append(target)

            old_adapter = str(target.get("adapter") or "openai_api")
            old_origin = self._effective_api_origin(old_adapter, str(target.get("baseUrl") or ""))

            for key in (
                "name",
                "role",
                "avatarText",
                "avatarBg",
                "enabled",
                "model",
                "thinkingEffort",
                "systemPrompt",
                "baseUrl",
                "readOnlySafe",
            ):
                if key in patch:
                    target[key] = patch[key]
            if "enabled" in patch and not patch["enabled"]:
                target["_userDisabled"] = True

            new_origin = self._effective_api_origin(
                str(target.get("adapter") or old_adapter),
                str(target.get("baseUrl") or ""),
            )
            has_new_key = isinstance(patch.get("apiKey"), str) and bool(patch["apiKey"].strip())
            origin_changed = existing is not None and "baseUrl" in patch and old_origin != new_origin

            cred_ref = str(target.get("credentialRef") or f"agent-{aid}")
            if patch.get("clearApiKey") is True or (origin_changed and not has_new_key):
                if target.get("credentialRef"):
                    self.vault.delete_secret(str(target["credentialRef"]))
                target["apiKey"] = ""
                target.pop("credentialRef", None)
            elif has_new_key:
                clean_key = str(patch["apiKey"]).strip()
                target["credentialRef"] = cred_ref
                self.vault.set_secret(cred_ref, clean_key)
                target["apiKey"] = clean_key

            # Ensure DM chat exists for new agents
            dm_id = f"dm-{aid}"
            if self.get_chat(dm_id) is None:
                now = int(time.time() * 1000)
                self._state.setdefault("chats", []).append(
                    {
                        "id": dm_id,
                        "type": "dm",
                        "agentId": aid,
                        "name": str(target.get("name") or aid),
                        "pinned": False,
                        "readOnly": True,
                        "workspaceDir": self._state.get("settings", {}).get("defaultWorkspace", ""),
                        "unread": 0,
                        "updatedAt": now,
                        "messages": [
                            {
                                "id": f"msg-welcome-{aid}-{now}",
                                "role": "system",
                                "content": f"现在可以开始与 {target['name']} 私聊了。",
                                "timestamp": now,
                            }
                        ],
                        "agentSessions": {},
                        "lastSeenIndex": {},
                        "tasks": [],
                    }
                )

            self.save_now()
            return target

    def delete_agent(self, agent_id: str) -> None:
        with self._lock:
            target = self.get_agent(agent_id)
            if target is not None and target.get("credentialRef"):
                self.vault.delete_secret(str(target["credentialRef"]))
            self._state["agents"] = [
                a for a in self._state.get("agents", []) if not (isinstance(a, dict) and a.get("id") == agent_id)
            ]
            for ch in self._state.get("chats", []):
                if isinstance(ch, dict) and isinstance(ch.get("memberIds"), list):
                    ch["memberIds"] = [m for m in ch["memberIds"] if m != agent_id]
            self._state["chats"] = [
                c
                for c in self._state.get("chats", [])
                if not (isinstance(c, dict) and c.get("type") == "dm" and c.get("agentId") == agent_id)
            ]
            self.save_now()

    def upsert_chat_task(self, chat_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            chat = self.get_chat(chat_id)
            if chat is None:
                raise KeyError("会话不存在")
            tasks: list[dict[str, Any]] = chat.setdefault("tasks", [])
            now = int(time.time() * 1000)
            tid = str(patch.get("id") or "").strip()
            existing = next((t for t in tasks if isinstance(t, dict) and t.get("id") == tid), None) if tid else None
            valid_status = {"todo", "doing", "done"}
            if existing is not None:
                if patch.get("title") is not None:
                    existing["title"] = str(patch["title"]).strip()[:200]
                if patch.get("status") in valid_status:
                    existing["status"] = str(patch["status"])
                if patch.get("assigneeId") is not None:
                    existing["assigneeId"] = str(patch["assigneeId"]).strip()[:60]
                existing["updatedAt"] = now
            else:
                title = str(patch.get("title") or "").strip()[:200]
                if not title:
                    raise ValueError("任务标题不能为空")
                status = str(patch.get("status") or "todo")
                if status not in valid_status:
                    status = "todo"
                tasks.append(
                    {
                        "id": tid or f"task-{now}-{secrets.token_hex(3)}",
                        "title": title,
                        "status": status,
                        "assigneeId": str(patch.get("assigneeId") or "").strip()[:60],
                        "sourceMsgId": str(patch.get("sourceMsgId") or "").strip()[:80],
                        "createdAt": now,
                        "updatedAt": now,
                    }
                )
            chat["updatedAt"] = now
            self.save_now()
            return chat

    def delete_chat_task(self, chat_id: str, task_id: str) -> dict[str, Any]:
        with self._lock:
            chat = self.get_chat(chat_id)
            if chat is None:
                raise KeyError("会话不存在")
            chat["tasks"] = [
                t for t in chat.get("tasks", []) if not (isinstance(t, dict) and t.get("id") == task_id)
            ]
            chat["updatedAt"] = int(time.time() * 1000)
            self.save_now()
            return chat

    def clear_completed_tasks(self, chat_id: str) -> dict[str, Any]:
        with self._lock:
            chat = self.get_chat(chat_id)
            if chat is None:
                raise KeyError("会话不存在")
            chat["tasks"] = [
                t for t in chat.get("tasks", []) if not (isinstance(t, dict) and t.get("status") == "done")
            ]
            chat["updatedAt"] = int(time.time() * 1000)
            self.save_now()
            return chat


__all__ = [
    "BUILTIN_AGENT_IDS",
    "NativeTeamsStore",
    "compute_state_body_digest",
    "create_default_agents",
    "create_initial_chats",
    "format_adapter_label",
]
