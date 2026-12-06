import asyncio
import http.client
import http.server
import ipaddress
import json
import os
import secrets
import socket
import ssl
import sys
import tempfile
import threading
import traceback
import urllib.error
import urllib.parse
import urllib.request

MAX_RELAY_BODY_BYTES = 16 * 1024 * 1024

# Force UTF-8 stdio on Windows so Chinese characters never garble
if hasattr(sys.stdin, "reconfigure"):
    sys.stdin.reconfigure(encoding="utf-8")
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")


def emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Redirects are disabled for security", headers, fp)


def _parse_allowed_local_llm_ports(allowed_local_ports=None) -> set[int]:
    ports: set[int] = set()
    if allowed_local_ports is not None:
        if isinstance(allowed_local_ports, str):
            raw_items = [p.strip() for p in allowed_local_ports.split(",") if p.strip()]
        else:
            raw_items = list(allowed_local_ports)
        for item in raw_items:
            try:
                p = int(item)
                if 1 <= p <= 65535:
                    ports.add(p)
            except (TypeError, ValueError):
                continue
        return ports
    env_raw = (os.environ.get("STAYY_ALLOWED_LOCAL_LLM_PORTS") or "").strip()
    if env_raw:
        for item in env_raw.split(","):
            try:
                p = int(item.strip())
                if 1 <= p <= 65535:
                    ports.add(p)
            except (TypeError, ValueError):
                continue
        return ports
    return {11434, 1234}


def _is_forbidden_public_ip(raw_ip: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(str(raw_ip or "").split("%", 1)[0].strip("[]"))
    except ValueError:
        return True
    check_ip = (
        ip_obj.ipv4_mapped
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None
        else ip_obj
    )
    if (
        check_ip.is_private
        or check_ip.is_loopback
        or check_ip.is_link_local
        or check_ip.is_multicast
        or check_ip.is_reserved
        or check_ip.is_unspecified
        or not check_ip.is_global
    ):
        return True
    # Also reject NAT64 well-known prefix 64:ff9b::/96 wrapping non-global IPv4
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in ipaddress.IPv6Network("64:ff9b::/96"):
        embedded_v4 = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
        if not embedded_v4.is_global or embedded_v4.is_private or embedded_v4.is_loopback:
            return True
    return False


def _validate_and_resolve_relay_upstream(raw_url: str, allowed_local_ports=None) -> dict:
    cleaned = str(raw_url or "").strip()
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = (parsed.scheme or "").lower()
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Upstream API URL must not embed credentials")
    raw_host = (parsed.hostname or "").strip().lower()
    host = raw_host.strip("[]")
    if scheme not in ("https", "http") or not host:
        raise ValueError("Invalid upstream API URL")
    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid upstream port") from exc
    port = explicit_port or (443 if scheme == "https" else 80)

    is_loopback = host in ("127.0.0.1", "localhost", "::1")
    if is_loopback:
        allowed_ports = _parse_allowed_local_llm_ports(allowed_local_ports)
        if port not in allowed_ports:
            raise ValueError(f"Loopback upstream port {port} is not in allowed local LLM ports")
        pinned_ip = "::1" if host == "::1" else "127.0.0.1"
        return {
            "base_url": cleaned.rstrip("/"),
            "scheme": scheme,
            "host": host,
            "netloc": parsed.netloc,
            "port": port,
            "pinned_ip": pinned_ip,
            "is_loopback": True,
        }

    if scheme != "https":
        raise ValueError("Plain HTTP upstream is only allowed for allowlisted loopback local LLM")

    try:
        ip_lit = ipaddress.ip_address(host)
    except ValueError:
        ip_lit = None

    if ip_lit is not None:
        if _is_forbidden_public_ip(host):
            raise ValueError("Upstream API URL points to a forbidden private, loopback, or non-global IP")
        pinned_ip = ip_lit.compressed
    else:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        if not infos:
            raise ValueError("Upstream host DNS resolution failed")
        resolved_ips: list[tuple[int, str]] = []
        for info in infos:
            addr_str = str(info[4][0])
            if _is_forbidden_public_ip(addr_str):
                raise ValueError("Upstream API URL resolved to a forbidden private, loopback, or non-global IP")
            resolved_ips.append((int(info[0]), addr_str.split("%", 1)[0]))
        ipv4_match = next((ip for fam, ip in resolved_ips if fam == socket.AF_INET), None)
        pinned_ip = ipv4_match or resolved_ips[0][1]

    return {
        "base_url": cleaned.rstrip("/"),
        "scheme": scheme,
        "host": host,
        "netloc": parsed.netloc,
        "port": port,
        "pinned_ip": pinned_ip,
        "is_loopback": False,
    }


def _validate_relay_upstream(raw_url: str, allowed_local_ports=None) -> str:
    return str(_validate_and_resolve_relay_upstream(raw_url, allowed_local_ports=allowed_local_ports)["base_url"])


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port=None, *, pinned_ip: str, **kwargs):
        super().__init__(host, port=port, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self):
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        if self._tunnel_host:
            self._tunnel()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port=None, *, pinned_ip: str, server_hostname: str, context=None, **kwargs):
        if context is None:
            context = ssl.create_default_context()
        super().__init__(host, port=port, context=context, **kwargs)
        self._pinned_ip = pinned_ip
        self._server_hostname = server_hostname

    def connect(self):
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._server_hostname)
        except Exception:
            raw_sock.close()
            raise


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, pinned_ip: str):
        super().__init__()
        self._pinned_ip = pinned_ip

    def http_open(self, req):
        return self.do_open(
            lambda host, **kw: _PinnedHTTPConnection(host, pinned_ip=self._pinned_ip, **kw),
            req,
        )


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, pinned_ip: str, server_hostname: str, context=None):
        ctx = context or ssl.create_default_context()
        super().__init__(context=ctx)
        self._pinned_ip = pinned_ip
        self._server_hostname = server_hostname
        self._ssl_ctx = ctx

    def https_open(self, req):
        return self.do_open(
            lambda host, **kw: _PinnedHTTPSConnection(
                host,
                pinned_ip=self._pinned_ip,
                server_hostname=self._server_hostname,
                context=self._ssl_ctx,
                **kw,
            ),
            req,
        )


def start_auth_relay(
    upstream_base_url: str,
    api_key: str,
    *,
    allowed_local_ports=None,
) -> tuple[str, http.server.HTTPServer]:
    """Local 127.0.0.1 relay with random path token, DNS-pinned SSRF guard, disabled system proxy, and no-redirect opener."""
    resolved = _validate_and_resolve_relay_upstream(upstream_base_url, allowed_local_ports=allowed_local_ports)
    upstream_base = resolved["base_url"]
    orig_host = resolved["host"]
    pinned_ip = resolved["pinned_ip"]
    orig_netloc = resolved["netloc"]
    if not upstream_base.endswith("/v1") and (orig_host == "api.deepseek.com" or orig_host.endswith(".deepseek.com")):
        upstream_base = upstream_base + "/v1"
    relay_secret_prefix = f"/{secrets.token_hex(16)}"
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
        _PinnedHTTPHandler(pinned_ip=pinned_ip),
        _PinnedHTTPSHandler(pinned_ip=pinned_ip, server_hostname=orig_host),
    )

    class RelayHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _proxy(self, method: str):
            path = self.path
            if not path.startswith(relay_secret_prefix + "/"):
                self.send_response(403)
                self.end_headers()
                return
            rel_path = path[len(relay_secret_prefix) :]
            # LocalOpenAIConnectionStrategy sends /v1/chat/completions; avoid /v1/v1 duplication
            if upstream_base.endswith("/v1") and rel_path.startswith("/v1/"):
                target_url = upstream_base + rel_path[3:]
            else:
                target_url = upstream_base + rel_path

            transfer_enc = (self.headers.get("Transfer-Encoding") or "").lower()
            if "chunked" in transfer_enc:
                chunks = []
                total_read = 0
                while True:
                    line = self.rfile.readline(1024).strip()
                    if not line:
                        break
                    chunk_len = int(line.split(b";")[0], 16)
                    if chunk_len == 0:
                        self.rfile.readline(1024)
                        break
                    total_read += chunk_len
                    if total_read > MAX_RELAY_BODY_BYTES:
                        self.send_response(413)
                        self.end_headers()
                        return
                    chunks.append(self.rfile.read(chunk_len))
                    self.rfile.read(2)  # consume CRLF
                body = b"".join(chunks)
            else:
                try:
                    content_len = int(self.headers.get("Content-Length", "0") or "0")
                except ValueError:
                    self.send_response(400)
                    self.end_headers()
                    return
                if content_len < 0 or content_len > MAX_RELAY_BODY_BYTES:
                    self.send_response(413)
                    self.end_headers()
                    return
                body = self.rfile.read(content_len) if content_len > 0 else None

            headers = {
                "Host": orig_netloc,
                "Content-Type": self.headers.get("Content-Type", "application/json"),
                "Accept": self.headers.get("Accept", "*/*"),
                "Accept-Encoding": "identity",
                "User-Agent": "SuperTeams-AntigravityBridge/1.1",
            }
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"

            req = urllib.request.Request(target_url, data=body, headers=headers, method=method)
            headers_sent = False
            try:
                with opener.open(req, timeout=180) as resp:
                    self.send_response(resp.status)
                    for k, v in resp.headers.items():
                        if k.lower() not in ("transfer-encoding", "connection", "content-length"):
                            self.send_header(k, v)
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.close_connection = True
                    headers_sent = True
                    read_fn = getattr(resp, "read1", None)
                    while True:
                        chunk = read_fn(4096) if callable(read_fn) else resp.read(256)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                return
            except urllib.error.HTTPError as e:
                if not headers_sent:
                    err_body = e.read(65536)
                    self.send_response(e.code)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(err_body)
            except Exception as e:
                if not headers_sent:
                    try:
                        self.send_response(502)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({"error": {"message": str(e)}}).encode("utf-8"))
                    except Exception:
                        pass

        def do_POST(self):
            self._proxy("POST")

        def do_GET(self):
            self._proxy("GET")

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RelayHandler)
    server.daemon_threads = True
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return f"http://127.0.0.1:{port}{relay_secret_prefix}/v1", server


def build_capabilities_and_policies(allow_tools: bool, read_only: bool, workspace: str):
    from google.antigravity import BuiltinTools, CapabilitiesConfig, policy

    if not allow_tools:
        capabilities = CapabilitiesConfig(enabled_tools=[])
        policies_list = [policy.deny_all()]
    elif read_only:
        capabilities = CapabilitiesConfig(
            disabled_tools=[
                BuiltinTools.CREATE_FILE,
                BuiltinTools.EDIT_FILE,
                BuiltinTools.RUN_COMMAND,
                BuiltinTools.ASK_QUESTION,
            ]
        )
        policies_list = [
            policy.deny(BuiltinTools.CREATE_FILE),
            policy.deny(BuiltinTools.EDIT_FILE),
            policy.deny(BuiltinTools.RUN_COMMAND),
            *policy.workspace_only([workspace]),
            policy.allow_all(),
        ]
    else:
        capabilities = CapabilitiesConfig(disabled_tools=[BuiltinTools.ASK_QUESTION])
        policies_list = [*policy.workspace_only([workspace]), policy.allow_all()]
    return capabilities, policies_list


def build_gemini_model_target(model: str | None, api_key: str, effort: str):
    from google.antigravity import GeminiAPIEndpoint, GeminiModelOptions, ModelTarget, ThinkingLevel

    thinking_map = {
        "minimal": ThinkingLevel.MINIMAL,
        "low": ThinkingLevel.LOW,
        "medium": ThinkingLevel.MEDIUM,
        "high": ThinkingLevel.HIGH,
        "xhigh": ThinkingLevel.EXTRA_HIGH,
    }
    if effort in thinking_map:
        return ModelTarget(
            name=model or "gemini-2.5-pro",
            endpoint=GeminiAPIEndpoint(
                api_key=api_key,
                options=GeminiModelOptions(thinking_level=thinking_map[effort]),
            ),
        )
    return model


async def run_request(req: dict) -> None:
    from google.antigravity import (
        Agent,
        LocalAgentConfig,
        LocalOpenAIAgentConfig,
        types,
    )

    prompt = req.get("prompt", "")
    system_instructions = req.get("systemPrompt") or None
    raw_workspace = (req.get("workspaceDir") or "").strip()
    conversation_id = req.get("sessionId") or None
    base_url = (req.get("baseUrl") or "").strip()
    raw_req_api_key = (req.get("apiKey") or "").strip()
    allowed_local_ports = req.get("allowedLocalLlmPorts")
    model = (req.get("model") or "").strip() or None
    allow_tools = bool(req.get("allowTools", True))
    read_only = bool(req.get("readOnly", False))
    effort = (req.get("thinkingEffort") or "auto").strip().lower()

    if raw_workspace:
        if not os.path.isdir(raw_workspace):
            emit(
                {
                    "type": "error",
                    "message": f"当前会话绑定的工作区目录不存在或已失效 ({raw_workspace})，请重新选择有效工作区后再试。",
                }
            )
            return
        workspace = os.path.abspath(raw_workspace)
    elif not allow_tools:
        stateless_dir = os.path.join(tempfile.gettempdir(), "super-teams-stateless-sandbox")
        os.makedirs(stateless_dir, exist_ok=True)
        workspace = stateless_dir
    else:
        emit({"type": "error", "message": "未提供有效的工作区目录，已中止派发。"})
        return

    capabilities, policies_list = build_capabilities_and_policies(allow_tools, read_only, workspace)

    effort_guidance_map = {
        "minimal": "【思考强度：极速直答】请省略冗余铺垫和过度发散，直击核心结论并快速作答。",
        "low": "【思考强度：轻量思考】请做简明扼要的逻辑推演后快速给出清晰答案。",
        "medium": "【思考强度：标准思考】请兼顾分析深度与表达效率，条理清晰地作答。",
        "high": "【思考强度：深度推理】请在作答前充分推演边界条件、潜在漏洞与替代方案，给出严谨深入的结论。",
        "xhigh": "【思考强度：极限满血推理】请以最高严密程度进行多维交叉验证、反例审视与系统性推演，确保方案无懈可击。",
    }
    if effort in effort_guidance_map:
        system_instructions = (
            f"{system_instructions}\n\n{effort_guidance_map[effort]}"
            if system_instructions
            else effort_guidance_map[effort]
        )
    if read_only:
        ro_note = "【当前会话处于“仅讨论（只读）”模式】允许阅读和检索工作区代码，但严禁创建、修改任何文件或执行终端写操作。"
        system_instructions = f"{system_instructions}\n{ro_note}" if system_instructions else ro_note
    cont_mode = (
        types.SessionContinuationMode.CREATE_OR_RESUME
        if conversation_id
        else None
    )

    parsed_base_host = (urllib.parse.urlsplit(base_url).hostname or "").strip().lower().strip("[]") if base_url else ""
    is_openai_compat = bool(
        base_url
        and parsed_base_host != "generativelanguage.googleapis.com"
    )
    api_key = raw_req_api_key if is_openai_compat else (raw_req_api_key or (os.environ.get("GEMINI_API_KEY") or "").strip())

    relay_server = None
    try:
        if is_openai_compat:
            effective_model = model or (
                "deepseek-flash"
                if (parsed_base_host == "api.deepseek.com" or parsed_base_host.endswith(".deepseek.com"))
                else "gpt-4o"
            )

            # Always route through the DNS-pinned, proxy-free, port-allowlisted relay even when api_key is empty
            local_url, relay_server = start_auth_relay(
                base_url,
                api_key,
                allowed_local_ports=allowed_local_ports,
            )

            config = LocalOpenAIAgentConfig(
                model=effective_model,
                base_url=local_url,
                system_instructions=system_instructions,
                capabilities=capabilities,
                policies=policies_list,
                workspaces=[workspace],
                conversation_id=conversation_id,
                session_continuation_mode=cont_mode,
            )
        else:
            if not api_key:
                emit(
                    {
                        "type": "error",
                        "message": (
                            "Antigravity 本地 SDK 需要配置 Gemini API Key（或配置任意 OpenAI / DeepSeek 接口 Key）。"
                            "请点击右上角「配置 Agent」填写后重试。"
                        ),
                    }
                )
                return
            try:
                target_model = build_gemini_model_target(model, api_key, effort)
            except Exception:
                target_model = model

            config = LocalAgentConfig(
                api_key=api_key,
                model=target_model,
                system_instructions=system_instructions,
                capabilities=capabilities,
                policies=policies_list,
                workspaces=[workspace],
                conversation_id=conversation_id,
                session_continuation_mode=cont_mode,
            )

        async with Agent(config) as agent:
            if getattr(agent, "conversation_id", None):
                emit({"type": "session", "sessionId": agent.conversation_id})

            response = await agent.chat(prompt)
            emitted_text_in_step = False

            async for chunk in response.chunks:
                if isinstance(chunk, types.Thought):
                    if getattr(chunk, "text", None):
                        emit({"type": "thought", "delta": str(chunk.text)})
                elif isinstance(chunk, types.Text):
                    if getattr(chunk, "text", None):
                        emitted_text_in_step = True
                        emit({"type": "delta", "delta": str(chunk.text)})
                elif isinstance(chunk, types.ToolCall):
                    if emitted_text_in_step:
                        emit({"type": "demote_to_thought"})
                        emitted_text_in_step = False
                    name = getattr(chunk, "name", "tool")
                    args = getattr(chunk, "args", {})
                    emit({"type": "tool", "name": str(name), "args": args})

            if getattr(agent, "conversation_id", None):
                emit({"type": "session", "sessionId": agent.conversation_id})
            emit({"type": "done"})
    finally:
        if relay_server is not None:
            relay_server.shutdown()
            relay_server.server_close()


async def main() -> None:
    raw = sys.stdin.read()
    if not raw.strip():
        emit({"type": "error", "message": "Empty request payload"})
        return
    try:
        req = json.loads(raw)
        await run_request(req)
    except Exception as exc:
        emit(
            {
                "type": "error",
                "message": f"{type(exc).__name__}: {exc}",
                "trace": traceback.format_exc(),
            }
        )


if __name__ == "__main__":
    asyncio.run(main())
