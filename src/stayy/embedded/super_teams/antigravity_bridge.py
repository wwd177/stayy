import asyncio
import http.server
import ipaddress
import json
import os
import secrets
import socket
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


def _validate_relay_upstream(raw_url: str) -> str:
    parsed = urllib.parse.urlsplit(raw_url.strip())
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower()
    if scheme not in ("https", "http") or not host:
        raise ValueError("Invalid upstream API URL")
    if scheme == "http" and host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Plain HTTP upstream is only allowed for loopback local LLM")
    if host not in ("127.0.0.1", "localhost", "::1"):
        infos = socket.getaddrinfo(host, parsed.port or (443 if scheme == "https" else 80), type=socket.SOCK_STREAM)
        if not infos:
            raise ValueError("Upstream host DNS resolution failed")
        for info in infos:
            ip_obj = ipaddress.ip_address(info[4][0])
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
                raise ValueError("Upstream API URL resolved to a forbidden private or loopback IP")
    return raw_url.rstrip("/")


def start_auth_relay(upstream_base_url: str, api_key: str) -> tuple[str, http.server.HTTPServer]:
    """Local 127.0.0.1 relay with random path token, SSRF guard, and no-redirect opener."""
    upstream_base = _validate_relay_upstream(upstream_base_url)
    if not upstream_base.endswith("/v1") and "deepseek.com" in upstream_base:
        upstream_base = upstream_base + "/v1"
    relay_secret_prefix = f"/{secrets.token_hex(16)}"
    opener = urllib.request.build_opener(_NoRedirectHandler())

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
    api_key = (req.get("apiKey") or os.environ.get("GEMINI_API_KEY") or "").strip()
    base_url = (req.get("baseUrl") or "").strip()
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

    is_openai_compat = bool(
        base_url
        and "generativelanguage.googleapis.com" not in base_url
    )

    relay_server = None
    try:
        if is_openai_compat:
            effective_model = model or ("deepseek-flash" if "deepseek.com" in base_url else "gpt-4o")

            local_url = base_url
            if api_key:
                local_url, relay_server = start_auth_relay(base_url, api_key)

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
