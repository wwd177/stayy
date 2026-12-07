"""Endpoint-pinned OpenAI-compatible SSE client & ACL-protected session persistence (Doubao Ark / DeepSeek / Ollama)."""

from __future__ import annotations

import asyncio
import base64
import codecs
import http.client
import ipaddress
import json
import logging
import re
import socket
import ssl
import threading
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..auth import restrict_directory_to_current_user, restrict_file_to_current_user
from ..desktop_tools import ALLOWED_IMAGE_EXTS, is_safe_outbound_file, is_sensitive_path
from .base import AgentRunResult, AgentTurnCallbacks

logger = logging.getLogger(__name__)


_TUN_FAKEIP_NET = ipaddress.ip_network("198.18.0.0/15")


def _is_public_domain_candidate(host: str) -> bool:
    h = (host or "").strip().lower()
    if not h or "." not in h:
        return False
    if h in {"localhost", "metadata.google.internal"} or h.endswith((".local", ".internal", ".localhost")):
        return False
    try:
        ipaddress.ip_address(h)
        return False
    except ValueError:
        return True


def _is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower()
    if h in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def validate_llm_endpoint_url(
    raw_url: str,
    *,
    allow_local_ports: tuple[int, ...] = (11434, 1234),
) -> tuple[bool, str, list[str], bool]:
    """Resolve and validate an OpenAI-compatible base URL strictly against SSRF rules.

    - Non-loopback endpoints MUST use HTTPS and resolve solely to public non-private/non-link-local IPs.
    - Loopback endpoints (`127.0.0.1`, `localhost`, `::1`) are allowed ONLY when their explicit port
      is in `allow_local_ports` (e.g. Ollama `11434` / LM Studio `1234`), preventing probing Stayy
      admin/gateway ports.
    Returns `(ok, detail, pinned_ips, is_loopback)`.
    """
    s = (raw_url or "").strip().rstrip("/")
    if not s:
        return False, "未配置 API 接口地址", [], False
    try:
        parsed = urlparse(s)
    except Exception:
        return False, "API 接口地址格式无效", [], False

    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip()
    if not host:
        return False, "API 接口缺少主机名", [], False
    try:
        explicit_port = parsed.port
    except ValueError:
        return False, "API 接口端口号无效", [], False

    is_lb = _is_loopback_host(host)
    if is_lb:
        if scheme not in {"http", "https"}:
            return False, "本机模型端口仅支持 http/https", [], True
        port = explicit_port or (443 if scheme == "https" else 80)
        if port not in set(allow_local_ports):
            return False, f"本机端口 {port} 不在本地 LLM 白名单 {list(allow_local_ports)} 内", [], True
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            return False, f"本机端口解析失败：{exc}", [], True
        ips: list[str] = []
        for _, _, _, _, sockaddr in infos:
            ip_s = str(sockaddr[0]).split("%")[0]
            try:
                if ipaddress.ip_address(ip_s).is_loopback and ip_s not in ips:
                    ips.append(ip_s)
            except ValueError:
                pass
        if not ips:
            return False, "本机回环地址解析失败", [], True
        return True, "ok", ips, True

    if scheme != "https":
        return False, "公网 OpenAI 兼容端点必须使用 HTTPS 协议", [], False
    if parsed.username or parsed.password:
        return False, "API 接口地址禁止包含内嵌用户名或密码", [], False
    if host.lower() in {"metadata.google.internal"}:
        return False, "禁止指向元数据主机名", [], False

    allow_tun_fakeip = _is_public_domain_candidate(host)
    port = explicit_port or 443
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, f"API 主机解析失败：{exc}", [], False
    if not infos:
        return False, "API 主机无可用 IP", [], False

    pinned: list[str] = []
    for _, _, _, _, sockaddr in infos:
        ip_s = str(sockaddr[0]).split("%")[0]
        try:
            ip_obj = ipaddress.ip_address(ip_s)
        except ValueError:
            return False, "API 解析地址无效", [], False
        is_allowed_fakeip = (
            allow_tun_fakeip
            and isinstance(ip_obj, ipaddress.IPv4Address)
            and ip_obj in _TUN_FAKEIP_NET
        )
        if not is_allowed_fakeip and (
            not ip_obj.is_global
            or ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            return False, f"API 地址 {ip_s} 被 SSRF 安全策略拦截", [], False
        if ip_s not in pinned:
            pinned.append(ip_s)

    return True, "ok", pinned, False


class _PinnedHttpConn(http.client.HTTPConnection):
    def __init__(self, host: str, *, pinned_ips: list[str], port: int, timeout: float = 30.0) -> None:
        self._pinned_ips = pinned_ips
        self._abort_lock = threading.Lock()
        self._aborted = False
        self._connecting_sock: socket.socket | None = None
        super().__init__(host, port=port, timeout=timeout)

    def abort(self) -> None:
        with self._abort_lock:
            self._aborted = True
            socks = [self._connecting_sock, self.sock]
            self._connecting_sock = None
        for s in socks:
            if s is not None:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    s.close()
                except OSError:
                    pass
        try:
            self.close()
        except Exception:
            pass

    def connect(self) -> None:
        last_exc: Exception | None = None
        for ip_addr in self._pinned_ips:
            with self._abort_lock:
                if self._aborted:
                    raise OSError("Connection aborted")
            raw = None
            try:
                raw = socket.create_connection((ip_addr, self.port), self.timeout, self.source_address)
                with self._abort_lock:
                    if self._aborted:
                        try:
                            raw.close()
                        except OSError:
                            pass
                        raise OSError("Connection aborted")
                    self.sock = raw
                    self._connecting_sock = None
                return
            except Exception as exc:
                last_exc = exc
                if raw is not None:
                    try:
                        raw.close()
                    except OSError:
                        pass
                with self._abort_lock:
                    if self._aborted:
                        raise OSError("Connection aborted") from exc
        if last_exc is not None:
            raise last_exc
        raise OSError("No pinned loopback IPs available")


class _PinnedHttpsConn(http.client.HTTPSConnection):
    def __init__(self, host: str, *, pinned_ips: list[str], port: int, timeout: float = 30.0) -> None:
        self._pinned_ips = pinned_ips
        self._abort_lock = threading.Lock()
        self._aborted = False
        self._connecting_sock: socket.socket | None = None
        ctx = ssl.create_default_context()
        super().__init__(host, port=port, timeout=timeout, context=ctx)

    def abort(self) -> None:
        with self._abort_lock:
            self._aborted = True
            socks = [self._connecting_sock, self.sock]
            self._connecting_sock = None
        for s in socks:
            if s is not None:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    s.close()
                except OSError:
                    pass
        try:
            self.close()
        except Exception:
            pass

    def connect(self) -> None:
        last_exc: Exception | None = None
        for ip_addr in self._pinned_ips:
            with self._abort_lock:
                if self._aborted:
                    raise OSError("Connection aborted")
            raw = None
            try:
                raw = socket.create_connection((ip_addr, self.port), self.timeout, self.source_address)
                with self._abort_lock:
                    if self._aborted:
                        try:
                            raw.close()
                        except OSError:
                            pass
                        raise OSError("Connection aborted")
                    self._connecting_sock = raw
                wrapped = self._context.wrap_socket(raw, server_hostname=self.host)
                with self._abort_lock:
                    self._connecting_sock = None
                    if self._aborted:
                        try:
                            wrapped.close()
                        except OSError:
                            pass
                        raise OSError("Connection aborted")
                    self.sock = wrapped
                return
            except Exception as exc:
                last_exc = exc
                with self._abort_lock:
                    self._connecting_sock = None
                if raw is not None:
                    try:
                        raw.close()
                    except OSError:
                        pass
                with self._abort_lock:
                    if self._aborted:
                        raise OSError("Connection aborted") from exc
        if last_exc is not None:
            raise last_exc
        raise OSError("No pinned HTTPS IPs available")


def _safe_session_id(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "_", (raw or "").strip()).lstrip("_-").rstrip("_")
    if len(cleaned) < 6 or not cleaned[0].isalnum():
        prefix = cleaned if (cleaned and cleaned[0].isalnum()) else "api"
        cleaned = f"{prefix}-{uuid.uuid4().hex[:8]}"
    return cleaned[:80]


def api_sessions_dir(runtime_dir: Path, store: str) -> Path:
    safe_store = re.sub(r"[^A-Za-z0-9_.-]", "_", store or "api")
    d = runtime_dir / "api_sessions" / safe_store
    restrict_directory_to_current_user(d)
    return d


def load_api_session_history(runtime_dir: Path, store: str, session_id: str) -> list[dict[str, Any]]:
    safe_store = re.sub(r"[^A-Za-z0-9_.-]", "_", store or "api")
    fp = runtime_dir / "api_sessions" / safe_store / f"{_safe_session_id(session_id)}.json"
    if not fp.is_file():
        return []
    try:
        data = json.loads(fp.read_text(encoding="utf-8"))
        msgs = data.get("messages") if isinstance(data, dict) else []
        return list(msgs) if isinstance(msgs, list) else []
    except Exception:
        return []


def save_api_session_record(
    runtime_dir: Path,
    store: str,
    session_id: str,
    *,
    title: str,
    workspace: str,
    messages: list[dict[str, Any]],
) -> None:
    sid = _safe_session_id(session_id)
    fp = api_sessions_dir(runtime_dir, store) / f"{sid}.json"
    tmp = fp.with_name(f".{sid}.{uuid.uuid4().hex[:6]}.tmp")
    payload = {
        "session_id": sid,
        "store": store,
        "title": title,
        "workspace": workspace,
        "updated_ms": int(time.time() * 1000),
        "messages": messages[-80:],
    }
    tmp.write_text("", encoding="utf-8")
    restrict_file_to_current_user(tmp)
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(fp)
    restrict_file_to_current_user(fp)


MAX_SSE_LINE_BYTES = 2 * 1024 * 1024
MAX_HTTP_ERROR_BODY_BYTES = 65536
MAX_NON_SSE_RESPONSE_BYTES = 4 * 1024 * 1024


def _extract_non_sse_json_response(
    raw_json_str: str,
    *,
    api_key: str,
    loop: asyncio.AbstractEventLoop,
    out_q: asyncio.Queue[tuple[str, str]],
) -> bool:
    """Handle HTTP 200 JSON responses (error envelope or non-streaming completion)."""
    try:
        obj = json.loads(raw_json_str)
    except json.JSONDecodeError:
        return False
    if not isinstance(obj, dict):
        return False
    if obj.get("error"):
        err_obj = obj["error"]
        msg = (
            err_obj.get("message")
            if isinstance(err_obj, dict)
            else str(err_obj)
        ) or str(obj)
        if api_key:
            msg = str(msg).replace(api_key, "***")
        loop.call_soon_threadsafe(out_q.put_nowait, ("error", f"API 返回错误：{msg}"))
        return True
    choices = obj.get("choices")
    if isinstance(choices, list) and choices:
        first = choices[0] if isinstance(choices[0], dict) else {}
        msg_obj = first.get("message") if isinstance(first.get("message"), dict) else {}
        thought = str(msg_obj.get("reasoning_content") or msg_obj.get("reasoning") or "")
        content = str(msg_obj.get("content") or first.get("text") or "")
        if thought:
            loop.call_soon_threadsafe(out_q.put_nowait, ("thought", thought))
        if content:
            loop.call_soon_threadsafe(out_q.put_nowait, ("delta", content))
        loop.call_soon_threadsafe(out_q.put_nowait, ("done", ""))
        return True
    return False


_MAX_API_INLINE_TEXT_BYTES = 32 * 1024
_MAX_API_SINGLE_IMAGE_BYTES = 4 * 1024 * 1024
_MAX_API_TOTAL_IMAGE_BYTES = 10 * 1024 * 1024
_EXT_TO_MIME: dict[str, str] = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".bmp": "image/bmp",
}


def _build_openai_user_content(
    prompt: str,
    attachments: list[dict[str, Any]] | None = None,
) -> tuple[str | list[dict[str, Any]], str]:
    """Encode safe image/text attachments into OpenAI Vision/text payload without leaking host paths or saving base64 to disk."""
    base_text = (prompt or "").strip()
    if not attachments:
        return base_text, base_text

    text_notes: list[str] = []
    history_tags: list[str] = []
    image_parts: list[dict[str, Any]] = []
    total_img_bytes = 0

    for att in attachments:
        if not isinstance(att, dict):
            continue
        raw_p = att.get("path")
        disp_name = str(att.get("name") or (Path(str(raw_p)).name if raw_p else "") or "attachment").strip()
        if not raw_p:
            history_tags.append(f"[附件: {disp_name}]")
            text_notes.append(f"[附件 {disp_name}：本地文件不可用]")
            continue
        p = Path(str(raw_p))
        is_img = bool(att.get("is_image")) or (p.suffix.lower() in ALLOWED_IMAGE_EXTS)
        if not p.is_file() or is_sensitive_path(p) or not is_safe_outbound_file(p, image_only=is_img):
            history_tags.append(f"[附件: {disp_name}]")
            text_notes.append(f"[附件 {disp_name}：未通过安全校验，已跳过上传]")
            continue

        ext = p.suffix.lower()
        if ext in ALLOWED_IMAGE_EXTS:
            history_tags.append(f"[图片: {p.name}]")
            try:
                sz = p.stat().st_size
                if sz <= 0 or sz > _MAX_API_SINGLE_IMAGE_BYTES or (total_img_bytes + sz) > _MAX_API_TOTAL_IMAGE_BYTES:
                    text_notes.append(f"[图片 {p.name}：体积超过云端多模态传输上限，请压缩后再试]")
                    continue
                raw_bytes = p.read_bytes()
            except OSError:
                text_notes.append(f"[图片 {p.name}：读取失败]")
                continue
            total_img_bytes += len(raw_bytes)
            mime = _EXT_TO_MIME.get(ext, "image/png")
            b64 = base64.b64encode(raw_bytes).decode("ascii")
            image_parts.append({"type": "image_url", "image_url": {"url": f"data:{mime};base64,{b64}"}})
            continue

        history_tags.append(f"[附件: {p.name}]")
        try:
            with p.open("rb") as fh:
                chunk = fh.read(_MAX_API_INLINE_TEXT_BYTES + 1)
            total_sz = p.stat().st_size
        except OSError:
            text_notes.append(f"[附件 {p.name}：读取失败]")
            continue
        if b"\x00" in chunk[:2048]:
            text_notes.append(f"[附件 {p.name}：二进制文件，云端 API 无法直接读取内容]")
            continue
        try:
            # 增量解码器在截断边界处保留完整多字节 UTF-8 字符，避免切中汉字中间误报乱码
            decoded = codecs.getincrementaldecoder("utf-8")(errors="strict").decode(
                chunk[:_MAX_API_INLINE_TEXT_BYTES],
                final=(total_sz <= _MAX_API_INLINE_TEXT_BYTES),
            )
        except UnicodeDecodeError:
            decoded = chunk[:_MAX_API_INLINE_TEXT_BYTES].decode("utf-8", errors="replace")
            # Reject high-entropy non-UTF8 files where replacement ratio indicates binary data
            if decoded.count("\ufffd") > max(8, len(decoded) // 20):
                text_notes.append(f"[附件 {p.name}：非文本文件，云端 API 无法直接读取内容]")
                continue
        trunc_note = "（内容较长，已截断前 32KB）" if total_sz > _MAX_API_INLINE_TEXT_BYTES else ""
        text_notes.append(f"[附件 {p.name} 内容{trunc_note}]\n{decoded}")

    combined_text = "\n\n".join(part for part in [base_text, *text_notes] if part).strip()
    summary_text = "\n".join(part for part in [base_text, " ".join(history_tags)] if part).strip() or "(附件)"
    if image_parts:
        parts: list[dict[str, Any]] = []
        parts.append({"type": "text", "text": combined_text or "请查看附带图片并回答。"})
        parts.extend(image_parts)
        return parts, summary_text
    return combined_text, summary_text


async def run_openai_compat_turn(
    *,
    store: str,
    base_url: str,
    api_key: str,
    model: str,
    prompt: str,
    workspace: str,
    session_id: str = "",
    system_prompt: str = "",
    attachments: list[dict[str, Any]] | None = None,
    runtime_dir: Path | None = None,
    allow_local_ports: tuple[int, ...] = (11434, 1234),
    chunk_timeout_sec: float = 30.0,
    total_timeout_sec: float = 180.0,
    cancel_event: asyncio.Event | None = None,
    callbacks: AgentTurnCallbacks | None = None,
) -> AgentRunResult:
    """Stream an OpenAI-compatible SSE completion turn cleanly via endpoint-pinned HTTP(S) transport."""
    cb = callbacks or AgentTurnCallbacks()
    ok_url, reason, pinned_ips, is_lb = await asyncio.to_thread(
        validate_llm_endpoint_url, base_url, allow_local_ports=allow_local_ports
    )
    if not ok_url:
        return AgentRunResult(ok=False, error=reason)
    if not api_key and not is_lb:
        return AgentRunResult(ok=False, error="尚未配置该云端模型的 API Key，请在主机 `.env` 或 `agents.local.json` 中填写")

    sid = _safe_session_id(session_id)
    if sid != session_id and cb.on_session:
        await cb.on_session(sid)

    history: list[dict[str, Any]] = []
    if runtime_dir is not None and session_id:
        history = load_api_session_history(runtime_dir, store, sid)

    api_messages: list[dict[str, Any]] = []
    if system_prompt.strip():
        api_messages.append({"role": "system", "content": system_prompt.strip()})
    for m in history[-20:]:
        r = str(m.get("role") or "")
        t = str(m.get("text") or "")
        if r in {"user", "assistant"} and t:
            api_messages.append({"role": r, "content": t})
    user_api_content, user_history_summary = _build_openai_user_content(prompt, attachments)
    api_messages.append({"role": "user", "content": user_api_content})

    parsed = urlparse(base_url.rstrip("/"))
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        return AgentRunResult(ok=False, error="API 接口端口号无效")
    base_path = parsed.path.rstrip("/")
    req_path = f"{base_path}/chat/completions"

    req_body = json.dumps(
        {
            "model": model,
            "messages": api_messages,
            "stream": True,
        },
        ensure_ascii=False,
    ).encode("utf-8")

    headers = {
        "Host": parsed.netloc,
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "text/event-stream",
        "User-Agent": "Stayy-Agent/0.2",
        "Connection": "close",
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    loop = asyncio.get_running_loop()
    out_q: asyncio.Queue[tuple[str, str]] = asyncio.Queue()
    conn_lock = threading.Lock()
    active_conn: list[http.client.HTTPConnection | None] = [None]

    def _close_active_conn() -> None:
        with conn_lock:
            c = active_conn[0]
            active_conn[0] = None
        if c is not None:
            abort_fn = getattr(c, "abort", None)
            if callable(abort_fn):
                try:
                    abort_fn()
                    return
                except Exception:
                    pass
            try:
                sock = getattr(c, "sock", None)
                if sock is not None:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    sock.close()
            except Exception:
                pass
            try:
                c.close()
            except Exception:
                pass

    def _worker() -> None:
        conn: http.client.HTTPConnection | None = None
        deadline = time.monotonic() + total_timeout_sec
        try:
            conn = (
                _PinnedHttpsConn(host, pinned_ips=pinned_ips, port=port, timeout=chunk_timeout_sec)
                if scheme == "https"
                else _PinnedHttpConn(host, pinned_ips=pinned_ips, port=port, timeout=chunk_timeout_sec)
            )
            with conn_lock:
                if cancel_event is not None and cancel_event.is_set():
                    try:
                        conn.close()
                    except Exception:
                        pass
                    loop.call_soon_threadsafe(out_q.put_nowait, ("aborted", ""))
                    return
                active_conn[0] = conn
            conn.request("POST", req_path, body=req_body, headers=headers)
            resp = conn.getresponse()
            if 300 <= resp.status < 400:
                loop.call_soon_threadsafe(out_q.put_nowait, ("error", f"出于 SSRF 安全限制已禁止 {resp.status} 重定向"))
                return
            if resp.status < 200 or resp.status >= 300:
                err_snippet = resp.read(MAX_HTTP_ERROR_BODY_BYTES).decode("utf-8", errors="replace").strip()
                if len(err_snippet) > 512:
                    err_snippet = err_snippet[:512] + "…"
                if api_key:
                    err_snippet = err_snippet.replace(api_key, "***")
                loop.call_soon_threadsafe(
                    out_q.put_nowait,
                    ("error", f"API 请求失败 (HTTP {resp.status}): {err_snippet or resp.reason}"),
                )
                return

            ctype = (resp.getheader("Content-Type") or "").lower()
            if "application/json" in ctype and "text/event-stream" not in ctype:
                raw_bytes = resp.read(MAX_NON_SSE_RESPONSE_BYTES + 1)
                if len(raw_bytes) > MAX_NON_SSE_RESPONSE_BYTES:
                    limit_mb = MAX_NON_SSE_RESPONSE_BYTES // (1024 * 1024)
                    loop.call_soon_threadsafe(
                        out_q.put_nowait,
                        ("error", f"API 非流式响应超过 {limit_mb}MB 大小上限，已拒绝读取"),
                    )
                    return
                raw_json = raw_bytes.decode("utf-8", errors="replace").strip()
                if _extract_non_sse_json_response(raw_json, api_key=api_key, loop=loop, out_q=out_q):
                    return
                masked = raw_json.replace(api_key, "***") if api_key else raw_json
                loop.call_soon_threadsafe(
                    out_q.put_nowait,
                    ("error", f"API 返回无法解析的 JSON 响应：{masked[:300]}"),
                )
                return

            def _emit_sse_chunk(chunk: dict[str, Any]) -> str:
                nonlocal saw_finish_reason
                if chunk.get("error"):
                    err_obj = chunk["error"]
                    msg = (err_obj.get("message") if isinstance(err_obj, dict) else str(err_obj)) or str(chunk)
                    if api_key:
                        msg = str(msg).replace(api_key, "***")
                    loop.call_soon_threadsafe(out_q.put_nowait, ("error", f"API 流返回错误：{msg}"))
                    return "error"
                if chunk.get("type") == "message_stop":
                    saw_finish_reason = True
                candidates = chunk.get("candidates")
                if isinstance(candidates, list) and candidates and isinstance(candidates[0], dict):
                    if candidates[0].get("finishReason"):
                        saw_finish_reason = True
                choices = chunk.get("choices")
                if not isinstance(choices, list) or len(choices) == 0 or not isinstance(choices[0], dict):
                    return "emitted"
                first_choice = choices[0]
                if first_choice.get("finish_reason") not in (None, ""):
                    saw_finish_reason = True
                delta = first_choice.get("delta")
                if not isinstance(delta, dict):
                    msg_obj = first_choice.get("message")
                    delta = msg_obj if isinstance(msg_obj, dict) else {}
                if delta.get("reasoning_content"):
                    loop.call_soon_threadsafe(out_q.put_nowait, ("thought", str(delta["reasoning_content"])))
                if delta.get("content"):
                    loop.call_soon_threadsafe(out_q.put_nowait, ("delta", str(delta["content"])))
                return "emitted"

            def _flush_sse_data(buf: list[str]) -> str:
                if not buf:
                    return "continue"
                payload_s = "\n".join(buf).strip()
                buf.clear()
                if not payload_s:
                    return "continue"
                if payload_s == "[DONE]":
                    return "done"
                try:
                    chunk = json.loads(payload_s)
                except json.JSONDecodeError:
                    return "continue"
                if not isinstance(chunk, dict):
                    return "continue"
                return _emit_sse_chunk(chunk)

            data_buf: list[str] = []
            saw_sse_frame = False
            saw_done_marker = False
            saw_finish_reason = False
            raw_fallback = bytearray()
            raw_fallback_overflow = False

            while True:
                if cancel_event is not None and cancel_event.is_set():
                    loop.call_soon_threadsafe(out_q.put_nowait, ("aborted", ""))
                    return
                if time.monotonic() > deadline:
                    loop.call_soon_threadsafe(
                        out_q.put_nowait, ("error", f"API 流式响应超过 {int(total_timeout_sec)}s 总时限，已断开")
                    )
                    return
                raw_line = resp.readline(MAX_SSE_LINE_BYTES)
                if not raw_line:
                    break
                if len(raw_line) >= MAX_SSE_LINE_BYTES and not raw_line.endswith((b"\n", b"\r")):
                    loop.call_soon_threadsafe(
                        out_q.put_nowait,
                        ("error", f"API SSE 单行超过 {MAX_SSE_LINE_BYTES // 1024}KB 安全上限，已断开"),
                    )
                    return

                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                if not line:
                    res_state = _flush_sse_data(data_buf)
                    if res_state == "done":
                        saw_done_marker = True
                        break
                    if res_state == "error":
                        return
                    continue

                if line.startswith(":"):
                    saw_sse_frame = True
                    continue

                if line.startswith("data:"):
                    saw_sse_frame = True
                    part = line[5:]
                    item = part[1:] if part.startswith(" ") else part
                    if not data_buf:
                        stripped_item = item.strip()
                        if stripped_item == "[DONE]":
                            saw_done_marker = True
                            break
                        if stripped_item.startswith("{"):
                            try:
                                chunk = json.loads(stripped_item)
                            except json.JSONDecodeError:
                                chunk = None
                            if isinstance(chunk, dict):
                                if _emit_sse_chunk(chunk) == "error":
                                    return
                                continue
                        data_buf.append(item)
                    else:
                        data_buf.append(item)
                        joined = "\n".join(data_buf).strip()
                        if joined == "[DONE]":
                            data_buf.clear()
                            saw_done_marker = True
                            break
                        if joined.startswith("{") and joined.endswith("}"):
                            try:
                                chunk = json.loads(joined)
                            except json.JSONDecodeError:
                                chunk = None
                            if isinstance(chunk, dict):
                                data_buf.clear()
                                if _emit_sse_chunk(chunk) == "error":
                                    return
                    continue

                if line.startswith(("event:", "id:", "retry:")):
                    saw_sse_frame = True
                    continue

                if not saw_sse_frame:
                    rem = MAX_NON_SSE_RESPONSE_BYTES - len(raw_fallback)
                    if rem > 0:
                        take = min(len(raw_line), rem)
                        raw_fallback.extend(raw_line[:take])
                        if len(raw_line) > rem:
                            raw_fallback_overflow = True
                    else:
                        raw_fallback_overflow = True

            if data_buf:
                end_state = _flush_sse_data(data_buf)
                if end_state == "done":
                    saw_done_marker = True
                elif end_state == "error":
                    return

            if not saw_sse_frame and raw_fallback_overflow:
                limit_mb = MAX_NON_SSE_RESPONSE_BYTES // (1024 * 1024)
                loop.call_soon_threadsafe(
                    out_q.put_nowait,
                    ("error", f"API 非流式响应超过 {limit_mb}MB 大小上限，已拒绝读取"),
                )
                return

            if not saw_sse_frame and raw_fallback:
                fallback_txt = bytes(raw_fallback).decode("utf-8", errors="replace").strip()
                if fallback_txt:
                    if _extract_non_sse_json_response(fallback_txt, api_key=api_key, loop=loop, out_q=out_q):
                        return
                    masked = fallback_txt.replace(api_key, "***") if api_key else fallback_txt
                    loop.call_soon_threadsafe(
                        out_q.put_nowait,
                        ("error", f"API 返回非 SSE 响应：{masked[:300]}"),
                    )
                    return

            if saw_sse_frame and not (saw_done_marker or saw_finish_reason):
                loop.call_soon_threadsafe(
                    out_q.put_nowait,
                    ("error", "API 流式响应意外中断（未收到结束标记）"),
                )
                return

            if not saw_sse_frame and not raw_fallback:
                loop.call_soon_threadsafe(
                    out_q.put_nowait,
                    ("error", "API 响应为空且连接提前关闭"),
                )
                return

            loop.call_soon_threadsafe(out_q.put_nowait, ("done", ""))
        except Exception as exc:
            err_txt = str(exc)
            if api_key:
                err_txt = err_txt.replace(api_key, "***")
            loop.call_soon_threadsafe(out_q.put_nowait, ("error", f"API 连接异常：{err_txt}"))
        finally:
            with conn_lock:
                if active_conn[0] is conn:
                    active_conn[0] = None
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    worker_fut = asyncio.to_thread(_worker)
    worker_task = asyncio.create_task(worker_fut)

    collected_text: list[str] = []
    collected_thought: list[str] = []
    final_err = ""
    was_aborted = False
    saw_done = False

    async def _handle_event(kind: str, val: str) -> bool:
        nonlocal final_err, was_aborted, saw_done
        if kind == "delta":
            collected_text.append(val)
            if cb.on_delta:
                await cb.on_delta(val)
            return False
        if kind == "thought":
            collected_thought.append(val)
            if cb.on_thought:
                await cb.on_thought(val)
            return False
        if kind == "error":
            final_err = val
            return True
        if kind == "aborted":
            was_aborted = True
            return True
        if kind == "done":
            saw_done = True
            return True
        return False

    async def _drain_out_q_nowait() -> None:
        await asyncio.sleep(0)
        while True:
            try:
                q_kind, q_val = out_q.get_nowait()
            except asyncio.QueueEmpty:
                break
            if await _handle_event(q_kind, q_val):
                break

    try:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                was_aborted = True
                _close_active_conn()
                break
            try:
                kind, val = await asyncio.wait_for(out_q.get(), timeout=0.25)
            except asyncio.TimeoutError:
                if cancel_event is not None and cancel_event.is_set():
                    was_aborted = True
                    _close_active_conn()
                    break
                if worker_task.done():
                    await _drain_out_q_nowait()
                    break
                continue
            if await _handle_event(kind, val):
                break
    except asyncio.CancelledError:
        _close_active_conn()
        try:
            await asyncio.wait_for(asyncio.shield(worker_task), timeout=0.5)
        except Exception:
            pass
        raise

    if cancel_event is not None and cancel_event.is_set():
        was_aborted = True
        _close_active_conn()
    if was_aborted:
        try:
            await asyncio.wait_for(asyncio.shield(worker_task), timeout=0.6)
        except Exception:
            pass
    else:
        await asyncio.gather(worker_task, return_exceptions=True)
        if not final_err and not saw_done:
            await _drain_out_q_nowait()

    if was_aborted:
        return AgentRunResult(ok=False, session_id=sid, aborted=True, error="已中断当前请求")
    if final_err:
        return AgentRunResult(
            ok=False,
            session_id=sid,
            text="".join(collected_text).strip(),
            thought="".join(collected_thought).strip(),
            error=final_err,
        )
    if not saw_done:
        return AgentRunResult(
            ok=False,
            session_id=sid,
            text="".join(collected_text).strip(),
            thought="".join(collected_thought).strip(),
            error="API 流式响应提前中断（未收到完成信号）",
        )

    full_text = "".join(collected_text).strip() or "(无文本返回)"
    full_thought = "".join(collected_thought).strip()

    if runtime_dir is not None:
        now_ms = int(time.time() * 1000)
        new_hist = list(history)
        new_hist.append({"role": "user", "text": user_history_summary, "ts": now_ms})
        new_hist.append({"role": "assistant", "text": full_text, "thought": full_thought, "ts": now_ms})
        try:
            title = str(new_hist[0]["text"]).splitlines()[0][:40] if new_hist else model
            save_api_session_record(
                runtime_dir, store, sid, title=title, workspace=workspace, messages=new_hist
            )
        except Exception as exc:
            logger.debug("save_api_session_record failed: %s", exc)

    return AgentRunResult(ok=True, session_id=sid, text=full_text, thought=full_thought)
