"""Pure-Python native AI adapters for Stayy Teams (OpenAI/Gemini IP-pinned SSE + Stayy local CLIs).

Security & compatibility guarantees:
- Reuses Stayy's `validate_llm_endpoint_url`, `_PinnedHttpConn`, `_PinnedHttpsConn` (no 3xx redirects, SSRF-proof).
- `resolve_runtime_api_key` NEVER leaks official env/Stayy keys to arbitrary custom third-party `baseUrl` hosts.
- Supports 8-round Workspace Function Calling tool loop with automatic non-tool fallback on unsupported providers.
- Reuses Stayy's native CLI runners (`dsh`, `workbuddy`, `copilot`, `codex`, `agy`) with `CREATE_NO_WINDOW`,
  `sanitized_stayy_subprocess_env()`, `kill_pid_tree_sync`, and strict read-only isolation.
"""

from __future__ import annotations

import asyncio
import codecs
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..agents.base import (
    CREATE_NO_WINDOW,
    AgentTurnCallbacks,
    is_path_safe_no_reparse,
    kill_pid_tree_sync,
)
from ..agents.cli_adapters import (
    discover_copilot_installation,
    discover_dsh_installation,
    discover_workbuddy_installation,
    run_cli_agent_turn,
)
from ..agents.openai_compat import (
    _PinnedHttpConn,
    _PinnedHttpsConn,
    _is_loopback_host,
    validate_llm_endpoint_url,
)
from ..config import resolve_agy_executable
from ..desktop_tools import find_codex_cli_executable
from ..tunnel_utils import sanitized_stayy_subprocess_env, scrub_secrets_from_text
from .teams_workspace import (
    build_gemini_workspace_tools,
    build_openai_workspace_tools,
    execute_workspace_tool,
)

MAX_TOOL_ROUNDS = 8
MAX_HTTP_ERROR_BYTES = 65536
MAX_NON_SSE_BYTES = 4 * 1024 * 1024

OFFICIAL_OPENAI_HOSTS: frozenset[str] = frozenset({"api.openai.com"})
OFFICIAL_DEEPSEEK_HOSTS: frozenset[str] = frozenset({"api.deepseek.com"})
OFFICIAL_GEMINI_HOSTS: frozenset[str] = frozenset({"generativelanguage.googleapis.com"})


def assert_valid_model_name(model: Any) -> str:
    clean = str(model or "").strip()
    if not clean:
        return ""
    if (
        len(clean) > 128
        or clean.startswith("-")
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in clean)
    ):
        raise ValueError("模型名称包含非法空格、控制字符或参数前缀")
    return clean


def is_loopback_base_url(raw_url: str | None) -> bool:
    s = str(raw_url or "").strip()
    if not s:
        return False
    try:
        host = urlparse(s).hostname or ""
        return _is_loopback_host(host)
    except Exception:
        return False


def validate_and_resolve_api_url(
    raw_url: str,
    allowed_local_ports: Sequence[int] = (11434, 1234),
) -> tuple[str, list[str], bool]:
    """Validate API endpoint URL against Stayy SSRF rules (single source of truth, including HTTPS TUN FakeIP)."""
    ok, detail, pinned_ips, is_lb = validate_llm_endpoint_url(
        raw_url,
        allow_local_ports=tuple(int(p) for p in allowed_local_ports if 1 <= int(p) <= 65535),
    )
    if not ok:
        raise ValueError(detail or "API 接口地址未通过安全校验")
    return raw_url.strip().rstrip("/"), pinned_ips, is_lb


def supports_enforced_read_only(agent: dict[str, Any] | None) -> bool:
    if not isinstance(agent, dict):
        return False
    adapter = str(agent.get("adapter") or "")
    if adapter in {
        "openai_api",
        "gemini_api",
        "codex_cli",
        "dsh_cli",
        "workbuddy_cli",
        "copilot_cli",
        "antigravity_sdk",
        "antigravity_gemini",
    }:
        return True
    return bool(agent.get("readOnlySafe"))


def _extract_host(raw_url: str | None) -> str:
    s = str(raw_url or "").strip()
    if not s:
        return ""
    try:
        return (urlparse(s).hostname or "").strip().lower()
    except Exception:
        return ""


def _urls_same_origin(a: str | None, b: str | None) -> bool:
    try:
        pa = urlparse(str(a or "").strip().rstrip("/"))
        pb = urlparse(str(b or "").strip().rstrip("/"))
        return (
            pa.scheme.lower() == pb.scheme.lower()
            and (pa.hostname or "").lower() == (pb.hostname or "").lower()
            and pa.port == pb.port
        )
    except Exception:
        return False


def resolve_runtime_api_key(
    agent: dict[str, Any] | None,
    *,
    config: Any | None = None,
    agent_registry: Any | None = None,
) -> str:
    """Resolve runtime API key strictly without leaking official/Stayy keys to custom third-party hosts."""
    if not isinstance(agent, dict):
        return ""
    own = str(agent.get("apiKey") or "").strip()
    if own:
        return own

    adapter = str(agent.get("adapter") or "")
    aid = str(agent.get("id") or "")
    base_url = str(agent.get("baseUrl") or "").strip()
    host = _extract_host(base_url)

    # Stayy shared API agents (only when baseUrl still matches Stayy's configured endpoint!)
    shared_src = str(agent.get("_stayySharedKeySource") or "")
    if shared_src == "doubao_api" and config is not None:
        cfg_base = str(getattr(config, "doubao_ark_base_url", "") or "").strip()
        if not base_url or _urls_same_origin(base_url, cfg_base):
            return str(getattr(config, "doubao_ark_api_key", "") or "").strip()
        return ""
    if shared_src == "deepseek_api" and config is not None:
        cfg_base = str(getattr(config, "deepseek_base_url", "") or "").strip()
        if not base_url or host in OFFICIAL_DEEPSEEK_HOSTS or _urls_same_origin(base_url, cfg_base):
            return str(getattr(config, "deepseek_api_key", "") or "").strip()
        return ""
    if shared_src.startswith("api:") and agent_registry is not None and hasattr(agent_registry, "get_spec"):
        spec = agent_registry.get_spec(shared_src)
        if spec is not None:
            meta = getattr(spec, "internal_meta", {}) or {}
            cfg_base = str(meta.get("base_url") or "").strip()
            if not base_url or _urls_same_origin(base_url, cfg_base):
                return str(meta.get("api_key") or "").strip()
        return ""

    if adapter == "gemini_api":
        if not host or host in OFFICIAL_GEMINI_HOSTS:
            return str(os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or "").strip()
        return ""

    if adapter == "openai_api":
        if host in OFFICIAL_DEEPSEEK_HOSTS or (not host and "deepseek" in aid.lower()):
            if config is not None and getattr(config, "deepseek_api_key", ""):
                return str(config.deepseek_api_key).strip()
            return str(os.getenv("DEEPSEEK_API_KEY") or "").strip()
        if not host or host in OFFICIAL_OPENAI_HOSTS:
            return str(os.getenv("OPENAI_API_KEY") or "").strip()
        # Custom third-party OpenAI-compatible host: NEVER leak official env keys!
        return ""

    if adapter in {"antigravity_sdk", "antigravity_gemini"}:
        if not host or host in OFFICIAL_GEMINI_HOSTS:
            return str(os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or "").strip()
        return ""

    return ""


def is_likely_configured(
    agent: dict[str, Any] | None,
    all_agents: Sequence[dict[str, Any]] = (),
    *,
    config: Any | None = None,
    agent_registry: Any | None = None,
) -> bool:
    if not isinstance(agent, dict) or not agent.get("enabled"):
        return False
    adapter = str(agent.get("adapter") or "")
    own_or_env = resolve_runtime_api_key(agent, config=config, agent_registry=agent_registry)

    if adapter == "openai_api":
        return bool(own_or_env or is_loopback_base_url(agent.get("baseUrl")))
    if adapter == "gemini_api":
        return bool(own_or_env)
    if adapter == "codex_cli":
        cli_p = str(agent.get("cliPath") or "").strip()
        return bool((cli_p and Path(cli_p).is_file()) or find_codex_cli_executable())
    if adapter == "dsh_cli":
        cli_p = str(agent.get("cliPath") or "").strip()
        return bool((cli_p and Path(cli_p).is_file()) or discover_dsh_installation())
    if adapter == "workbuddy_cli":
        cli_p = str(agent.get("cliPath") or "").strip()
        return bool((cli_p and Path(cli_p).is_file()) or discover_workbuddy_installation())
    if adapter == "copilot_cli":
        cli_p = str(agent.get("cliPath") or "").strip()
        return bool((cli_p and Path(cli_p).is_file()) or discover_copilot_installation())
    if adapter in {"antigravity_sdk", "antigravity_gemini"}:
        agy_raw = str(getattr(config, "agy_executable", "") or "agy") if config is not None else "agy"
        agy_resolved = resolve_agy_executable(agy_raw)
        has_agy = bool(shutil.which(agy_resolved) or Path(agy_resolved).is_file())
        has_shared = any(
            bool(resolve_runtime_api_key(a, config=config, agent_registry=agent_registry))
            for a in all_agents
        )
        return bool(has_agy or own_or_env or is_loopback_base_url(agent.get("baseUrl")) or has_shared)
    if adapter == "gemini_cli":
        return bool(shutil.which("gemini") or str(agent.get("cliPath") or "").strip())
    if adapter == "custom_cli":
        cli_p = str(agent.get("cliPath") or "").strip()
        return bool(cli_p and Path(cli_p).is_file())
    return True


async def _emit_cb(fn: Callable[..., Any] | None, *args: Any) -> None:
    if fn is None:
        return
    res = fn(*args)
    if asyncio.iscoroutine(res) or isinstance(res, Awaitable):
        await res


def _is_tools_unsupported_error(status: int, err_text: str) -> bool:
    if status not in (400, 404, 422):
        return False
    low = err_text.lower()
    return any(
        tok in low
        for tok in (
            "tools",
            "tool_choice",
            "function_call",
            "function calling",
            "does not support tools",
            "unsupported parameter",
        )
    )


def _is_reasoning_effort_unsupported_error(status: int, err_text: str) -> bool:
    if status not in (400, 422):
        return False
    low = err_text.lower()
    if "reasoning_effort" in low:
        return True
    return "reasoning" in low and any(tok in low for tok in ("unknown", "unrecognized", "unsupported", "invalid"))


def _open_pinned_connection(url: str, pinned_ips: list[str], *, timeout: float = 90.0) -> tuple[Any, str, str]:
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    path_q = parsed.path or "/"
    if parsed.query:
        path_q = f"{path_q}?{parsed.query}"
    if scheme == "https":
        conn = _PinnedHttpsConn(host, pinned_ips=pinned_ips, port=port, timeout=timeout)
    else:
        conn = _PinnedHttpConn(host, pinned_ips=pinned_ips, port=port, timeout=timeout)
    host_hdr = host if (scheme == "https" and port == 443) or (scheme == "http" and port == 80) else f"{host}:{port}"
    return conn, path_q, host_hdr


def _dispatch_cb_threadsafe(
    loop: asyncio.AbstractEventLoop,
    cb: Callable[[str], Any] | None,
    chunk: str,
) -> None:
    if cb is None or not chunk:
        return
    try:
        if asyncio.iscoroutinefunction(cb):
            loop.call_soon_threadsafe(lambda c=cb, ch=chunk: asyncio.create_task(_emit_cb(c, ch)))
        else:
            loop.call_soon_threadsafe(cb, chunk)
    except RuntimeError:
        pass


def _run_openai_single_http_call_sync(
    *,
    endpoint_url: str,
    pinned_ips: list[str],
    api_key: str,
    payload: dict[str, Any],
    cancel_event: asyncio.Event | None,
    loop: asyncio.AbstractEventLoop,
    on_delta: Callable[[str], Any] | None,
    on_thought: Callable[[str], Any] | None,
    active_conn_holder: list[Any] | None = None,
    conn_lock: threading.Lock | None = None,
) -> dict[str, Any]:
    """Execute one pinned HTTP(S) OpenAI-compatible streaming call synchronously inside a worker thread."""
    conn, req_path, host_hdr = _open_pinned_connection(endpoint_url, pinned_ips, timeout=120.0)
    if active_conn_holder is not None:
        if conn_lock is not None:
            with conn_lock:
                active_conn_holder.append(conn)
        else:
            active_conn_holder.append(conn)

    body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Host": host_hdr,
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "text/event-stream, application/json",
        "Content-Length": str(len(body_bytes)),
        "Connection": "close",
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    text_parts: list[str] = []
    thought_parts: list[str] = []
    tool_calls_acc: dict[int, dict[str, Any]] = {}

    def _schedule_cb(cb: Callable[[str], Any] | None, chunk: str) -> None:
        _dispatch_cb_threadsafe(loop, cb, chunk)

    try:
        if cancel_event is not None and cancel_event.is_set():
            return {"ok": False, "status": 0, "text": "", "thought": "", "tool_calls": [], "aborted": True}
        conn.request("POST", req_path, body=body_bytes, headers=headers)
        resp = conn.getresponse()
        status = int(resp.status)
        ctype = str(resp.getheader("Content-Type") or "").lower()

        if 300 <= status < 400:
            raise RuntimeError(f"安全策略禁止 API 自动重定向 (HTTP {status})")

        if status < 200 or status >= 300:
            raw_err = resp.read(MAX_HTTP_ERROR_BYTES).decode("utf-8", errors="replace")
            msg = raw_err.strip()
            try:
                parsed_err = json.loads(raw_err)
                if isinstance(parsed_err, dict):
                    e = parsed_err.get("error")
                    if isinstance(e, dict) and e.get("message"):
                        msg = str(e["message"])
                    elif isinstance(e, str):
                        msg = e
            except Exception:
                pass
            clean_msg = scrub_secrets_from_text(msg, [api_key] if api_key else [])
            return {"ok": False, "status": status, "error": clean_msg or f"HTTP {status}"}

        if "text/event-stream" not in ctype:
            raw_body = resp.read(MAX_NON_SSE_BYTES).decode("utf-8", errors="replace")
            obj = json.loads(raw_body)
            if isinstance(obj, dict) and obj.get("error"):
                e = obj["error"]
                em = e.get("message") if isinstance(e, dict) else str(e)
                return {
                    "ok": False,
                    "status": 400,
                    "error": scrub_secrets_from_text(str(em), [api_key] if api_key else []),
                }
            choices = obj.get("choices") if isinstance(obj, dict) else []
            msg_obj = (choices[0].get("message") or {}) if (isinstance(choices, list) and choices) else {}
            content_s = str(msg_obj.get("content") or "")
            thought_s = str(msg_obj.get("reasoning_content") or msg_obj.get("reasoning") or "")
            if thought_s:
                thought_parts.append(thought_s)
                _schedule_cb(on_thought, thought_s)
            if content_s:
                text_parts.append(content_s)
                _schedule_cb(on_delta, content_s)
            raw_tcs = msg_obj.get("tool_calls") if isinstance(msg_obj.get("tool_calls"), list) else []
            return {
                "ok": True,
                "status": status,
                "text": "".join(text_parts),
                "thought": "".join(thought_parts),
                "tool_calls": raw_tcs,
                "aborted": False,
            }

        # Streaming SSE parsing
        while True:
            if cancel_event is not None and cancel_event.is_set():
                return {
                    "ok": False,
                    "status": status,
                    "text": "".join(text_parts),
                    "thought": "".join(thought_parts),
                    "tool_calls": [],
                    "aborted": True,
                }
            raw_line = resp.readline(2 * 1024 * 1024)
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line or line.startswith(":") or not line.startswith("data:"):
                continue
            data_str = line[5:].strip()
            if data_str == "[DONE]":
                break
            try:
                ev = json.loads(data_str)
            except json.JSONDecodeError:
                continue
            if not isinstance(ev, dict):
                continue
            if ev.get("error"):
                e = ev["error"]
                em = e.get("message") if isinstance(e, dict) else str(e)
                return {
                    "ok": False,
                    "status": 400,
                    "error": scrub_secrets_from_text(str(em), [api_key] if api_key else []),
                }
            choices = ev.get("choices")
            if not isinstance(choices, list) or not choices:
                continue
            delta = choices[0].get("delta") if isinstance(choices[0], dict) else None
            if not isinstance(delta, dict):
                continue

            rc = delta.get("reasoning_content") or delta.get("reasoning")
            if isinstance(rc, str) and rc:
                thought_parts.append(rc)
                _schedule_cb(on_thought, rc)

            cnt = delta.get("content")
            if isinstance(cnt, str) and cnt:
                text_parts.append(cnt)
                _schedule_cb(on_delta, cnt)

            tcs = delta.get("tool_calls")
            if isinstance(tcs, list):
                for tc in tcs:
                    if not isinstance(tc, dict):
                        continue
                    idx = int(tc.get("index") or 0)
                    slot = tool_calls_acc.setdefault(
                        idx,
                        {"id": "", "type": "function", "function": {"name": "", "arguments": ""}},
                    )
                    if tc.get("id"):
                        slot["id"] = str(tc["id"])
                    fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                    if fn.get("name"):
                        slot["function"]["name"] += str(fn["name"])
                    if fn.get("arguments"):
                        slot["function"]["arguments"] += str(fn["arguments"])

        ordered_tcs = [tool_calls_acc[i] for i in sorted(tool_calls_acc.keys())]
        return {
            "ok": True,
            "status": status,
            "text": "".join(text_parts),
            "thought": "".join(thought_parts),
            "tool_calls": ordered_tcs,
            "aborted": False,
        }
    except OSError:
        if cancel_event is not None and cancel_event.is_set():
            return {
                "ok": False,
                "status": 0,
                "text": "".join(text_parts),
                "thought": "".join(thought_parts),
                "tool_calls": [],
                "aborted": True,
            }
        raise
    finally:
        if active_conn_holder is not None:
            if conn_lock is not None:
                with conn_lock:
                    if conn in active_conn_holder:
                        active_conn_holder.remove(conn)
            elif conn in active_conn_holder:
                active_conn_holder.remove(conn)
        try:
            conn.close()
        except Exception:
            pass


async def _invoke_openai_api(
    *,
    agent: dict[str, Any],
    messages: list[dict[str, Any]],
    workspace_dir: str,
    thinking_effort: str = "auto",
    read_only: bool,
    disable_tools: bool,
    allowed_local_ports: Sequence[int],
    config: Any | None,
    agent_registry: Any | None,
    cancel_event: asyncio.Event | None,
    callbacks: dict[str, Any],
) -> dict[str, Any]:
    api_key = resolve_runtime_api_key(agent, config=config, agent_registry=agent_registry)
    raw_base = str(agent.get("baseUrl") or "").strip() or "https://api.openai.com/v1"
    norm_base, pinned_ips, is_lb = await asyncio.to_thread(
        validate_and_resolve_api_url, raw_base, allowed_local_ports
    )
    if not api_key and not is_lb:
        raise RuntimeError(f"成员「{agent.get('name') or agent.get('id')}」未配置 API Key")

    model = assert_valid_model_name(agent.get("model")) or (
        "deepseek-chat" if "deepseek" in norm_base.lower() else "gpt-4o-mini"
    )
    endpoint = norm_base if norm_base.endswith("/chat/completions") else f"{norm_base}/chat/completions"

    conv_messages: list[dict[str, Any]] = []
    sys_prompt = str(agent.get("systemPrompt") or "").strip()
    if sys_prompt:
        conv_messages.append({"role": "system", "content": sys_prompt})
    for m in messages:
        role = str(m.get("role") or "user")
        if role not in {"system", "user", "assistant"}:
            role = "user"
        conv_messages.append({"role": role, "content": str(m.get("content") or "")})

    use_tools = bool((not disable_tools) and workspace_dir and os.path.isdir(workspace_dir))
    tools_spec = build_openai_workspace_tools(read_only=read_only) if use_tools else []
    eff_norm = str(thinking_effort or agent.get("thinkingEffort") or "auto").strip().lower()
    use_reasoning_effort = eff_norm in {"minimal", "low", "medium", "high", "xhigh"}
    touched_files: set[str] = set()
    all_text: list[str] = []
    all_thought: list[str] = []
    loop = asyncio.get_running_loop()

    for round_idx in range(MAX_TOOL_ROUNDS):
        if cancel_event is not None and cancel_event.is_set():
            return {
                "text": "".join(all_text),
                "thought": "".join(all_thought),
                "aborted": True,
                "touchedRelPaths": touched_files,
            }

        payload: dict[str, Any] = {
            "model": model,
            "messages": conv_messages,
            "stream": True,
        }
        if use_reasoning_effort:
            payload["reasoning_effort"] = eff_norm
        if use_tools and tools_spec:
            payload["tools"] = tools_spec
            payload["tool_choice"] = "auto"

        active_conn_holder: list[Any] = []
        conn_lock = threading.Lock()

        def _abort_active_conns() -> None:
            with conn_lock:
                conns = list(active_conn_holder)
            for c in conns:
                try:
                    c.abort()
                except Exception:
                    pass

        async def _watch_http_cancel() -> None:
            if cancel_event is None:
                return
            await cancel_event.wait()
            _abort_active_conns()

        cancel_watcher = asyncio.create_task(_watch_http_cancel()) if cancel_event is not None else None
        try:
            res = await asyncio.to_thread(
                _run_openai_single_http_call_sync,
                endpoint_url=endpoint,
                pinned_ips=pinned_ips,
                api_key=api_key,
                payload=payload,
                cancel_event=cancel_event,
                loop=loop,
                on_delta=callbacks.get("on_delta"),
                on_thought=callbacks.get("on_thought"),
                active_conn_holder=active_conn_holder,
                conn_lock=conn_lock,
            )
        except asyncio.CancelledError:
            _abort_active_conns()
            raise
        finally:
            if cancel_watcher is not None and not cancel_watcher.done():
                cancel_watcher.cancel()
            _abort_active_conns()

        if res.get("aborted"):
            return {
                "text": "".join(all_text) + str(res.get("text") or ""),
                "thought": "".join(all_thought) + str(res.get("thought") or ""),
                "aborted": True,
                "touchedRelPaths": touched_files,
            }
        if not res.get("ok"):
            err_msg = str(res.get("error") or "API 调用失败")
            err_status = int(res.get("status") or 0)
            if use_reasoning_effort and _is_reasoning_effort_unsupported_error(err_status, err_msg):
                use_reasoning_effort = False
                continue
            if use_tools and _is_tools_unsupported_error(err_status, err_msg):
                use_tools = False
                tools_spec = []
                continue
            raise RuntimeError(err_msg)

        if res.get("text"):
            all_text.append(str(res["text"]))
        if res.get("thought"):
            all_thought.append(str(res["thought"]))

        tcs = res.get("tool_calls") or []
        if not tcs or not use_tools or round_idx >= MAX_TOOL_ROUNDS - 1:
            break

        conv_messages.append(
            {
                "role": "assistant",
                "content": str(res.get("text") or ""),
                "tool_calls": tcs,
            }
        )
        for tc in tcs:
            fn_obj = tc.get("function") if isinstance(tc.get("function"), dict) else {}
            tname = str(fn_obj.get("name") or "").strip()
            raw_args = fn_obj.get("arguments") or "{}"
            try:
                parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
            except Exception:
                parsed_args = {}
            detail = str(
                parsed_args.get("file_path")
                or parsed_args.get("keyword")
                or parsed_args.get("sub_dir")
                or ""
            )[:120]
            await _emit_cb(callbacks.get("on_tool"), {"name": tname, "detail": detail, "time": int(time.time() * 1000)})
            try:
                out_text, touched = await asyncio.to_thread(
                    execute_workspace_tool,
                    workspace_dir,
                    tname,
                    parsed_args,
                    read_only=read_only,
                )
                if touched:
                    touched_files.add(touched)
            except Exception as exc:
                out_text = f"工具执行失败: {exc}"
            conv_messages.append(
                {
                    "role": "tool",
                    "tool_call_id": str(tc.get("id") or f"call_{round_idx}"),
                    "content": str(out_text)[:28000],
                }
            )

    return {
        "text": "".join(all_text).strip(),
        "thought": "".join(all_thought).strip(),
        "aborted": False,
        "touchedRelPaths": touched_files,
    }


def _run_gemini_single_http_call_sync(
    *,
    endpoint_url: str,
    pinned_ips: list[str],
    api_key: str,
    payload: dict[str, Any],
    cancel_event: asyncio.Event | None,
    loop: asyncio.AbstractEventLoop,
    on_delta: Callable[[str], Any] | None,
    on_thought: Callable[[str], Any] | None,
    active_conn_holder: list[Any] | None = None,
    conn_lock: threading.Lock | None = None,
) -> dict[str, Any]:
    conn, req_path, host_hdr = _open_pinned_connection(endpoint_url, pinned_ips, timeout=120.0)
    if active_conn_holder is not None:
        if conn_lock is not None:
            with conn_lock:
                active_conn_holder.append(conn)
        else:
            active_conn_holder.append(conn)

    body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Host": host_hdr,
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "text/event-stream, application/json",
        "x-goog-api-key": api_key,
        "Content-Length": str(len(body_bytes)),
        "Connection": "close",
    }

    text_parts: list[str] = []
    thought_parts: list[str] = []
    fn_calls: list[dict[str, Any]] = []

    def _schedule_cb(cb: Callable[[str], Any] | None, chunk: str) -> None:
        _dispatch_cb_threadsafe(loop, cb, chunk)

    def _consume_gemini_obj(obj: dict[str, Any]) -> None:
        cands = obj.get("candidates")
        if not isinstance(cands, list) or not cands:
            return
        content = cands[0].get("content") if isinstance(cands[0], dict) else None
        parts = content.get("parts") if isinstance(content, dict) else None
        if not isinstance(parts, list):
            return
        for part in parts:
            if not isinstance(part, dict):
                continue
            if "functionCall" in part and isinstance(part["functionCall"], dict):
                fn_calls.append(part["functionCall"])
            elif isinstance(part.get("text"), str) and part["text"]:
                if part.get("thought"):
                    thought_parts.append(part["text"])
                    _schedule_cb(on_thought, part["text"])
                else:
                    text_parts.append(part["text"])
                    _schedule_cb(on_delta, part["text"])

    try:
        if cancel_event is not None and cancel_event.is_set():
            return {"ok": False, "status": 0, "text": "", "thought": "", "function_calls": [], "aborted": True}
        conn.request("POST", req_path, body=body_bytes, headers=headers)
        resp = conn.getresponse()
        status = int(resp.status)
        ctype = str(resp.getheader("Content-Type") or "").lower()
        if 300 <= status < 400:
            raise RuntimeError(f"安全策略禁止 Gemini API 自动重定向 (HTTP {status})")
        if status < 200 or status >= 300:
            raw_err = resp.read(MAX_HTTP_ERROR_BYTES).decode("utf-8", errors="replace")
            msg = scrub_secrets_from_text(raw_err.strip(), [api_key] if api_key else [])
            return {"ok": False, "status": status, "error": msg or f"Gemini HTTP {status}"}

        if "text/event-stream" not in ctype:
            raw_body = resp.read(MAX_NON_SSE_BYTES).decode("utf-8", errors="replace")
            obj = json.loads(raw_body)
            if isinstance(obj, dict):
                _consume_gemini_obj(obj)
            elif isinstance(obj, list):
                for item in obj:
                    if isinstance(item, dict):
                        _consume_gemini_obj(item)
            return {
                "ok": True,
                "status": status,
                "text": "".join(text_parts),
                "thought": "".join(thought_parts),
                "function_calls": fn_calls,
                "aborted": False,
            }

        while True:
            if cancel_event is not None and cancel_event.is_set():
                return {
                    "ok": False,
                    "status": status,
                    "text": "".join(text_parts),
                    "thought": "".join(thought_parts),
                    "function_calls": [],
                    "aborted": True,
                }
            raw_line = resp.readline(2 * 1024 * 1024)
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line or not line.startswith("data:"):
                continue
            data_str = line[5:].strip()
            if not data_str or data_str == "[DONE]":
                continue
            try:
                ev = json.loads(data_str)
            except json.JSONDecodeError:
                continue
            if isinstance(ev, dict):
                _consume_gemini_obj(ev)

        return {
            "ok": True,
            "status": status,
            "text": "".join(text_parts),
            "thought": "".join(thought_parts),
            "function_calls": fn_calls,
            "aborted": False,
        }
    except OSError:
        if cancel_event is not None and cancel_event.is_set():
            return {
                "ok": False,
                "status": 0,
                "text": "".join(text_parts),
                "thought": "".join(thought_parts),
                "function_calls": [],
                "aborted": True,
            }
        raise
    finally:
        if active_conn_holder is not None:
            if conn_lock is not None:
                with conn_lock:
                    if conn in active_conn_holder:
                        active_conn_holder.remove(conn)
            elif conn in active_conn_holder:
                active_conn_holder.remove(conn)
        try:
            conn.close()
        except Exception:
            pass


async def _invoke_gemini_api(
    *,
    agent: dict[str, Any],
    messages: list[dict[str, Any]],
    workspace_dir: str,
    read_only: bool,
    disable_tools: bool,
    allowed_local_ports: Sequence[int],
    config: Any | None,
    agent_registry: Any | None,
    cancel_event: asyncio.Event | None,
    callbacks: dict[str, Any],
) -> dict[str, Any]:
    api_key = resolve_runtime_api_key(agent, config=config, agent_registry=agent_registry)
    if not api_key:
        raise RuntimeError(f"成员「{agent.get('name') or agent.get('id')}」未配置 Gemini API Key")
    raw_base = str(agent.get("baseUrl") or "").strip() or "https://generativelanguage.googleapis.com/v1beta"
    norm_base, pinned_ips, _ = await asyncio.to_thread(
        validate_and_resolve_api_url, raw_base, allowed_local_ports
    )
    model = assert_valid_model_name(agent.get("model")) or "gemini-2.5-pro"
    endpoint = f"{norm_base}/models/{model}:streamGenerateContent?alt=sse"

    # Gemini API 要求严格交替的 user/model 角色：合并连续同角色并确保首尾为 user
    contents: list[dict[str, Any]] = []
    for m in messages:
        role = "model" if m.get("role") == "assistant" else "user"
        txt = str(m.get("content") or "")
        if contents and contents[-1]["role"] == role:
            contents[-1]["parts"].append({"text": txt})
        else:
            contents.append({"role": role, "parts": [{"text": txt}]})
    if not contents:
        contents.append({"role": "user", "parts": [{"text": "请开始回复。"}]})
    elif contents[0]["role"] == "model":
        contents.insert(0, {"role": "user", "parts": [{"text": "以下是此前讨论记录，请继续。"}]})
    if contents[-1]["role"] == "model":
        contents.append({"role": "user", "parts": [{"text": "请结合以上上下文直接回复。"}]})

    use_tools = bool((not disable_tools) and workspace_dir and os.path.isdir(workspace_dir))
    tools_spec = build_gemini_workspace_tools(read_only=read_only) if use_tools else []
    touched_files: set[str] = set()
    all_text: list[str] = []
    all_thought: list[str] = []
    loop = asyncio.get_running_loop()

    for round_idx in range(MAX_TOOL_ROUNDS):
        if cancel_event is not None and cancel_event.is_set():
            return {
                "text": "".join(all_text),
                "thought": "".join(all_thought),
                "aborted": True,
                "touchedRelPaths": touched_files,
            }
        payload: dict[str, Any] = {"contents": contents}
        sys_prompt = str(agent.get("systemPrompt") or "").strip()
        if sys_prompt:
            payload["systemInstruction"] = {"parts": [{"text": sys_prompt}]}
        if use_tools and tools_spec:
            payload["tools"] = tools_spec

        active_conn_holder: list[Any] = []
        conn_lock = threading.Lock()

        def _abort_active_conns() -> None:
            with conn_lock:
                conns = list(active_conn_holder)
            for c in conns:
                try:
                    c.abort()
                except Exception:
                    pass

        async def _watch_http_cancel() -> None:
            if cancel_event is None:
                return
            await cancel_event.wait()
            _abort_active_conns()

        cancel_watcher = asyncio.create_task(_watch_http_cancel()) if cancel_event is not None else None
        try:
            res = await asyncio.to_thread(
                _run_gemini_single_http_call_sync,
                endpoint_url=endpoint,
                pinned_ips=pinned_ips,
                api_key=api_key,
                payload=payload,
                cancel_event=cancel_event,
                loop=loop,
                on_delta=callbacks.get("on_delta"),
                on_thought=callbacks.get("on_thought"),
                active_conn_holder=active_conn_holder,
                conn_lock=conn_lock,
            )
        except asyncio.CancelledError:
            _abort_active_conns()
            raise
        finally:
            if cancel_watcher is not None and not cancel_watcher.done():
                cancel_watcher.cancel()
            _abort_active_conns()
        if res.get("aborted"):
            return {
                "text": "".join(all_text) + str(res.get("text") or ""),
                "thought": "".join(all_thought) + str(res.get("thought") or ""),
                "aborted": True,
                "touchedRelPaths": touched_files,
            }
        if not res.get("ok"):
            err_msg = str(res.get("error") or "Gemini API 调用失败")
            if use_tools and _is_tools_unsupported_error(int(res.get("status") or 0), err_msg):
                use_tools = False
                tools_spec = []
                continue
            raise RuntimeError(err_msg)

        if res.get("text"):
            all_text.append(str(res["text"]))
        if res.get("thought"):
            all_thought.append(str(res["thought"]))

        fcs = res.get("function_calls") or []
        if not fcs or not use_tools or round_idx >= MAX_TOOL_ROUNDS - 1:
            break

        contents.append({"role": "model", "parts": [{"functionCall": fc} for fc in fcs]})
        resp_parts: list[dict[str, Any]] = []
        for fc in fcs:
            tname = str(fc.get("name") or "").strip()
            pargs = fc.get("args") if isinstance(fc.get("args"), dict) else {}
            detail = str(pargs.get("file_path") or pargs.get("keyword") or pargs.get("sub_dir") or "")[:120]
            await _emit_cb(callbacks.get("on_tool"), {"name": tname, "detail": detail, "time": int(time.time() * 1000)})
            try:
                out_text, touched = await asyncio.to_thread(
                    execute_workspace_tool,
                    workspace_dir,
                    tname,
                    pargs,
                    read_only=read_only,
                )
                if touched:
                    touched_files.add(touched)
            except Exception as exc:
                out_text = f"工具执行失败: {exc}"
            resp_parts.append(
                {
                    "functionResponse": {
                        "name": tname,
                        "response": {"result": str(out_text)[:28000]},
                    }
                }
            )
        contents.append({"role": "user", "parts": resp_parts})

    return {
        "text": "".join(all_text).strip(),
        "thought": "".join(all_thought).strip(),
        "aborted": False,
        "touchedRelPaths": touched_files,
    }


async def _run_simple_cli_subprocess(
    cmd: list[str],
    *,
    prompt: str,
    cwd: str,
    pass_stdin: bool,
    cancel_event: asyncio.Event | None,
    callbacks: dict[str, Any],
    timeout_sec: float = 180.0,
) -> dict[str, Any]:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.PIPE if pass_stdin else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=cwd or str(Path.home()),
        env=sanitized_stayy_subprocess_env(),
        creationflags=CREATE_NO_WINDOW if sys.platform == "win32" else 0,
    )
    out_parts: list[str] = []
    err_parts: list[str] = []

    async def _watch_cancel() -> None:
        if cancel_event is None:
            return
        await cancel_event.wait()
        if proc.returncode is None and proc.pid:
            await asyncio.to_thread(kill_pid_tree_sync, proc.pid)

    cancel_task = asyncio.create_task(_watch_cancel()) if cancel_event is not None else None
    try:
        if pass_stdin and proc.stdin is not None:
            proc.stdin.write(prompt.encode("utf-8"))
            await proc.stdin.drain()
            proc.stdin.close()

        async def _read_stdout() -> None:
            assert proc.stdout is not None
            dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
            while True:
                chunk = await proc.stdout.read(4096)
                if not chunk:
                    tail = dec.decode(b"", final=True)
                    if tail:
                        out_parts.append(tail)
                        await _emit_cb(callbacks.get("on_delta"), tail)
                    break
                txt = dec.decode(chunk, final=False)
                if txt:
                    out_parts.append(txt)
                    await _emit_cb(callbacks.get("on_delta"), txt)

        async def _read_stderr() -> None:
            assert proc.stderr is not None
            dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
            err_chars = 0
            while True:
                chunk = await proc.stderr.read(4096)
                if not chunk:
                    tail = dec.decode(b"", final=True)
                    if tail and err_chars < 4096:
                        err_parts.append(tail)
                    break
                txt = dec.decode(chunk, final=False)
                if txt and err_chars < 4096:
                    err_parts.append(txt)
                    err_chars += len(txt)

        await asyncio.wait_for(asyncio.gather(_read_stdout(), _read_stderr(), proc.wait()), timeout=timeout_sec)
    except asyncio.TimeoutError:
        if proc.pid:
            await asyncio.to_thread(kill_pid_tree_sync, proc.pid)
        raise RuntimeError(f"本地 CLI 执行超过 {int(timeout_sec)}s 已安全终止")
    finally:
        if cancel_task is not None and not cancel_task.done():
            cancel_task.cancel()
        if proc.returncode is None and proc.pid:
            await asyncio.to_thread(kill_pid_tree_sync, proc.pid)

    if cancel_event is not None and cancel_event.is_set():
        return {"text": "".join(out_parts), "thought": "", "aborted": True, "touchedRelPaths": set()}

    text_out = "".join(out_parts).strip()
    if proc.returncode not in (0, None) and not text_out:
        raise RuntimeError("".join(err_parts).strip() or f"CLI 退出码 {proc.returncode}")
    return {"text": text_out or "(已完成，无文本输出)", "thought": "", "aborted": False, "touchedRelPaths": set()}


async def invoke_agent_adapter(
    *,
    agent: dict[str, Any],
    all_agents: Sequence[dict[str, Any]] = (),
    messages: list[dict[str, Any]] | None = None,
    prompt: str = "",
    workspace_dir: str = "",
    thinking_effort: str = "auto",
    read_only: bool = True,
    disable_tools: bool = False,
    allowed_local_ports: Sequence[int] = (11434, 1234),
    config: Any | None = None,
    agent_registry: Any | None = None,
    cancel_event: asyncio.Event | None = None,
    callbacks: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Unified pure-Python invocation entrypoint for API & local CLI team agents."""
    cb = callbacks or {}
    adapter = str(agent.get("adapter") or "openai_api")
    if read_only and not supports_enforced_read_only(agent):
        raise PermissionError(
            f"安全策略拦截：成员「{agent.get('name') or agent.get('id')}」({adapter}) 不支持强制只读隔离"
        )

    eff_messages = list(messages or [])
    if not eff_messages and prompt:
        eff_messages = [{"role": "user", "content": prompt}]

    if adapter == "openai_api":
        return await _invoke_openai_api(
            agent=agent,
            messages=eff_messages,
            workspace_dir=workspace_dir,
            thinking_effort=thinking_effort,
            read_only=read_only,
            disable_tools=disable_tools,
            allowed_local_ports=allowed_local_ports,
            config=config,
            agent_registry=agent_registry,
            cancel_event=cancel_event,
            callbacks=cb,
        )

    if adapter == "gemini_api":
        return await _invoke_gemini_api(
            agent=agent,
            messages=eff_messages,
            workspace_dir=workspace_dir,
            read_only=read_only,
            disable_tools=disable_tools,
            allowed_local_ports=allowed_local_ports,
            config=config,
            agent_registry=agent_registry,
            cancel_event=cancel_event,
            callbacks=cb,
        )

    # Compose structured transcript for local CLI adapters so multi-turn context is preserved
    if len(eff_messages) > 1:
        role_labels = {"system": "系统", "user": "对话上下文", "assistant": "你之前的回复"}
        hist_blocks: list[str] = []
        for m in eff_messages[:-1]:
            mc = str(m.get("content") or "").strip()
            if not mc:
                continue
            rl = role_labels.get(str(m.get("role") or "user"), "对话上下文")
            hist_blocks.append(f"[{rl}]\n{mc}")
        latest_c = str(eff_messages[-1].get("content") or "").strip() or prompt.strip()
        if hist_blocks:
            cli_prompt = (
                "【对话上下文与历史记录】\n"
                + "\n\n".join(hist_blocks)
                + f"\n\n【当前任务/最新消息】\n{latest_c}"
            ).strip()
        else:
            cli_prompt = latest_c
    elif eff_messages:
        cli_prompt = str(eff_messages[0].get("content") or "").strip() or prompt.strip()
    else:
        cli_prompt = prompt.strip()
    sys_p = str(agent.get("systemPrompt") or "").strip()
    if sys_p and sys_p not in cli_prompt:
        cli_prompt = f"[角色设定]\n{sys_p}\n\n[任务]\n{cli_prompt}"

    # Native Stayy CLI adapters (`dsh`, `workbuddy`, `copilot`)
    if adapter in {"dsh_cli", "workbuddy_cli", "copilot_cli"}:
        store_map = {"dsh_cli": "dsh", "workbuddy_cli": "workbuddy", "copilot_cli": "copilot"}
        store_key = store_map[adapter]
        if store_key == "dsh":
            install_info = discover_dsh_installation()
        elif store_key == "workbuddy":
            install_info = discover_workbuddy_installation()
        else:
            install_info = discover_copilot_installation()
        if not install_info:
            raise RuntimeError(f"本机未检测到 {store_key} CLI 安装环境")

        async def _on_delta_wrap(chunk: str) -> None:
            await _emit_cb(cb.get("on_delta"), chunk)

        async def _on_thought_wrap(chunk: str) -> None:
            await _emit_cb(cb.get("on_thought"), chunk)

        async def _on_tool_wrap(name: str, detail: str) -> None:
            await _emit_cb(cb.get("on_tool"), {"name": name, "detail": detail, "time": int(time.time() * 1000)})

        turn_cb = AgentTurnCallbacks(
            on_delta=_on_delta_wrap,
            on_thought=_on_thought_wrap,
            on_tool=_on_tool_wrap,
        )
        res = await run_cli_agent_turn(
            store=store_key,
            install_info=install_info,
            prompt=cli_prompt,
            workspace=workspace_dir or str(Path.home()),
            model=assert_valid_model_name(agent.get("model")),
            allow_write=not read_only,
            cancel_event=cancel_event,
            callbacks=turn_cb,
        )
        if res.aborted:
            return {"text": res.text, "thought": res.thought, "aborted": True, "touchedRelPaths": set()}
        if not res.ok:
            raise RuntimeError(res.error or f"{store_key} 执行失败")
        return {"text": res.text, "thought": res.thought, "aborted": False, "touchedRelPaths": set()}

    if adapter == "codex_cli":
        cli_bin = str(agent.get("cliPath") or "").strip()
        if not cli_bin or not Path(cli_bin).is_file():
            found_codex = find_codex_cli_executable()
            cli_bin = str(found_codex) if found_codex else ""
        if not cli_bin or not is_path_safe_no_reparse(Path(cli_bin)):
            raise RuntimeError("未在本机检测到可用的 Codex CLI")
        model = assert_valid_model_name(agent.get("model"))
        cmd = [cli_bin, "exec", "--skip-git-repo-check"]
        if read_only:
            cmd.extend(["--sandbox", "read-only"])
        if model:
            cmd.extend(["-m", model])
        eff = str(thinking_effort or agent.get("thinkingEffort") or "auto").strip().lower()
        if eff in {"minimal", "low", "medium", "high", "xhigh", "max"}:
            cmd.extend(["-c", f'model_reasoning_effort="{eff}"'])
        cmd.append("-")
        return await _run_simple_cli_subprocess(
            cmd,
            prompt=cli_prompt,
            cwd=workspace_dir or str(Path.home()),
            pass_stdin=True,
            cancel_event=cancel_event,
            callbacks=cb,
        )

    if adapter in {"antigravity_sdk", "antigravity_gemini"}:
        agy_cfg = str(getattr(config, "agy_executable", "") or "agy") if config is not None else "agy"
        agy_resolved = resolve_agy_executable(agy_cfg)
        agy_bin = shutil.which(agy_resolved) or (agy_resolved if Path(agy_resolved).is_file() else "")
        if agy_bin and is_path_safe_no_reparse(Path(agy_bin)):
            cmd = [
                agy_bin,
                "--print",
                "--disable-slash-commands",
                "--mode",
                "plan" if read_only else "accept-edits",
            ]
            if read_only:
                cmd.append("--sandbox")
            agy_model = assert_valid_model_name(agent.get("model"))
            if agy_model:
                cmd.extend(["--model", agy_model])
            agy_eff = str(thinking_effort or agent.get("thinkingEffort") or "auto").strip().lower()
            if agy_eff in {"low", "medium", "high", "xhigh", "max"}:
                cmd.extend(["--effort", agy_eff])
            return await _run_simple_cli_subprocess(
                cmd,
                prompt=cli_prompt,
                cwd=workspace_dir or str(Path.home()),
                pass_stdin=True,
                cancel_event=cancel_event,
                callbacks=cb,
            )
        # Smooth fallback to configured Gemini/OpenAI API if agy CLI is unavailable
        if resolve_runtime_api_key(agent, config=config, agent_registry=agent_registry):
            return await _invoke_gemini_api(
                agent=agent,
                messages=eff_messages,
                workspace_dir=workspace_dir,
                read_only=read_only,
                disable_tools=disable_tools,
                allowed_local_ports=allowed_local_ports,
                config=config,
                agent_registry=agent_registry,
                cancel_event=cancel_event,
                callbacks=cb,
            )
        for fallback_ag in all_agents:
            if fallback_ag.get("id") != agent.get("id") and fallback_ag.get("adapter") == "openai_api":
                if resolve_runtime_api_key(fallback_ag, config=config, agent_registry=agent_registry):
                    merged = dict(fallback_ag)
                    merged["name"] = agent.get("name", merged.get("name"))
                    merged["systemPrompt"] = agent.get("systemPrompt", merged.get("systemPrompt"))
                    return await _invoke_openai_api(
                        agent=merged,
                        messages=eff_messages,
                        workspace_dir=workspace_dir,
                        read_only=read_only,
                        disable_tools=disable_tools,
                        allowed_local_ports=allowed_local_ports,
                        config=config,
                        agent_registry=agent_registry,
                        cancel_event=cancel_event,
                        callbacks=cb,
                    )
        raise RuntimeError("未检测到本机 agy CLI 或可用的云端模型密钥")

    raise RuntimeError(f"不支持的成员适配器类型: {adapter}")


__all__ = [
    "assert_valid_model_name",
    "invoke_agent_adapter",
    "is_likely_configured",
    "is_loopback_base_url",
    "resolve_runtime_api_key",
    "supports_enforced_read_only",
    "validate_and_resolve_api_url",
]
