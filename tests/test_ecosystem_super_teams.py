from __future__ import annotations

import asyncio
import http.server
import json
import os
import queue
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

import pytest
import websockets

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stayy.agy_session import SessionManager  # noqa: E402
from stayy.config import BridgeConfig  # noqa: E402
from stayy.ecosystem.super_teams import (  # noqa: E402
    SuperTeamsBridgeService,
    ensure_or_load_vault_master_key,
    project_chat_detail_offline,
    project_state_summary_offline,
    protect_bytes_dpapi,
    unprotect_bytes_dpapi,
)
from stayy.web_pwa import WebPwaServer  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_cfg(
    tmp_path: Path,
    *,
    workspace: Path,
    allow_agent_write: bool = False,
) -> BridgeConfig:
    return BridgeConfig(
        agy_executable=sys.executable,
        agy_workspace=workspace,
        web_access_token="st-test-gateway-token-9876543210",
        web_pwa_port=_free_port(),
        web_pwa_host="127.0.0.1",
        user_memory_file=tmp_path / "memory" / "MEMORY.md",
        allowed_origins=("https://127.0.0.1",),
        remote_desktop_enabled=True,
        remote_terminal_enabled=False,
        remote_task_runner_enabled=False,
        remote_git_write_enabled=False,
        stayy_allow_agent_write=allow_agent_write,
        beacon_enabled=False,
        stayy_frontend_v2=True,
    )


def _create_trusted_st_root(root: Path, *, sample_state: dict[str, Any] | None = None) -> Path:
    (root / "src" / "main").mkdir(parents=True, exist_ok=True)
    (root / "node_modules" / "electron" / "dist").mkdir(parents=True, exist_ok=True)
    (root / "data").mkdir(parents=True, exist_ok=True)

    (root / "package.json").write_text(
        json.dumps({"name": "super-teams", "version": "1.0.0", "main": "src/main/main.js"}),
        encoding="utf-8",
    )
    (root / "src" / "main" / "main.js").write_text("// trusted main.js stub\n", encoding="utf-8")
    (root / "src" / "main" / "local_bridge.js").write_text("// trusted local_bridge.js stub\n", encoding="utf-8")
    (root / "node_modules" / "electron" / "dist" / "electron.exe").write_bytes(b"MZ" + b"\x00" * 128)
    if sample_state is not None:
        raw = json.dumps(sample_state, ensure_ascii=False)
        (root / "data" / "agent-wechat-state.json").write_text(raw, encoding="utf-8")
        (root / "data" / "agent-wechat-state.json.bak").write_text(raw, encoding="utf-8")
    return root


def _build_rich_raw_state() -> dict[str, Any]:
    return {
        "userProfile": {"name": "测试主持人"},
        "settings": {
            "defaultWorkspace": r"C:\Users\SecretAdmin\SecretWorkspaceRoot\ProjAlpha",
        },
        "agents": [
            {
                "id": "a-ro",
                "name": "Codex 只读审校",
                "role": "代码审计专家",
                "avatarText": "审",
                "avatarBg": "#10a37f",
                "adapter": "codex",
                "enabled": True,
                "model": "gpt-5.4",
                "thinkingEffort": "high",
                "readOnlySafe": True,
                "apiKey": "sk-super-secret-do-not-expose",
                "credentialRef": "vault:secret-cred-ref",
                "hint": "internal-secret-hint-value",
            },
            {
                "id": "a-rw",
                "name": "全权执行助手",
                "role": "执行助手",
                "avatarText": "执",
                "avatarBg": "#3b82f6",
                "adapter": "openai-compat",
                "enabled": True,
                "model": "deepseek-chat",
                "thinkingEffort": "auto",
                "readOnlySafe": False,
                "apiKey": "sk-second-secret-key",
            },
        ],
        "chats": [
            {
                "id": "chat-grp-1",
                "type": "group",
                "name": "架构评审讨论群",
                "pinned": True,
                "readOnly": False,
                "unread": 2,
                "updatedAt": 1733300000000,
                "groupMode": "dual_core",
                "memberIds": ["a-ro", "a-rw"],
                "leadAgentId": "a-ro",
                "reviewerAgentId": "a-rw",
                "maxRounds": 2,
                "workspaceDir": r"D:\HiddenTopDir\SubOwner\TargetProjectBeta",
                "agentSessions": {"a-ro": "secret-session-uuid-999"},
                "pinboard": {
                    "version": 3,
                    "content": "初始共识 v3",
                    "updatedAt": 1733299000000,
                    "updatedBy": "桌面端",
                },
                "tasks": [
                    {
                        "id": "t-1",
                        "title": "核对安全门禁",
                        "status": "todo",
                        "assigneeId": "a-ro",
                        "sourceMsgId": "m-2",
                        "createdAt": 1733298000000,
                        "updatedAt": 1733298000000,
                    }
                ],
                "messages": [
                    {
                        "id": "m-1",
                        "role": "user",
                        "senderName": "测试主持人",
                        "content": "开始评审",
                        "timestamp": 1733297000000,
                        "attachments": [
                            {
                                "type": "image",
                                "mimeType": "image/png",
                                "name": "arch.png",
                                "size": 1024,
                                "dataUrl": "data:image/png;base64,SECRET_BASE64_PAYLOAD",
                                "filePath": r"C:\Users\SecretAdmin\Desktop\arch.png",
                            }
                        ],
                        "contextRefs": ["src/stayy/config.py"],
                    },
                    {
                        "id": "m-2",
                        "role": "assistant",
                        "senderName": "Codex 只读审校",
                        "agentId": "a-ro",
                        "avatarText": "审",
                        "avatarBg": "#10a37f",
                        "adapter": "codex",
                        "content": "我建议增加只读检查。",
                        "thought": "Reasoning...",
                        "tools": [{"name": "grep", "detail": "checked rules", "time": 100}],
                        "readOnlyUsed": True,
                        "durationMs": 820,
                        "timestamp": 1733297500000,
                        "_runId": "internal-run-id-secret",
                    },
                ],
            }
        ],
    }


class _MockSuperTeamsBridge:
    """Thread-safe in-process HTTP+chunked-SSE Bridge server for behavior testing."""

    def __init__(self, *, bridge_token: str, instance_id: str = "inst-001") -> None:
        self.bridge_token = bridge_token
        self.instance_id = instance_id
        self.rev = 10
        self.force_auth_401 = False
        self.active_run_token = "run-live-100"
        self.pinboard_version = 3
        self.pinboard_content = "服务端黑板 v3"
        self.tasks: list[dict[str, Any]] = [
            {"id": "t-1", "title": "核对安全门禁", "status": "todo", "assigneeId": "a-ro", "sourceMsgId": "m-2", "createdAt": 1, "updatedAt": 1}
        ]
        self.received_sends: list[dict[str, Any]] = []
        self.received_stops: list[dict[str, Any]] = []
        self.received_pinboard_puts: list[dict[str, Any]] = []
        self.seen_requests: list[tuple[str, str, dict[str, str]]] = []
        self._sse_queues: list[queue.Queue[str | None]] = []
        self._lock = threading.Lock()
        self.server: _ThreadingHttpServer | None = None
        self.port = 0
        self._thread: threading.Thread | None = None

    def push_sse(self, event_name: str, data_obj: dict[str, Any], *, raw_rev: int | None = None, instance_id: str | None = None) -> None:
        with self._lock:
            if raw_rev is not None:
                self.rev = raw_rev
            else:
                self.rev += 1
            payload = {
                **data_obj,
                "event": event_name,
                "instanceId": instance_id or self.instance_id,
                "rev": self.rev,
            }
            frame = f"event: {event_name}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
            for q in list(self._sse_queues):
                q.put(frame)

    def close_sse_clients(self) -> None:
        with self._lock:
            for q in list(self._sse_queues):
                q.put(None)

    def start(self) -> int:
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: Any) -> None:
                return

            def _send_json(self, status: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def _check_acl(self) -> bool:
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                parent.seen_requests.append((self.command, self.path, hdrs))
                if "origin" in hdrs:
                    self._send_json(403, {"ok": False, "error": "origin_not_allowed", "message": "Forbidden Origin"})
                    return False
                if hdrs.get("host", "").lower() not in (f"127.0.0.1:{parent.port}", f"localhost:{parent.port}"):
                    self._send_json(403, {"ok": False, "error": "invalid_host", "message": "Invalid Host"})
                    return False
                if parent.force_auth_401 or hdrs.get("authorization") != f"Bearer {parent.bridge_token}":
                    self._send_json(401, {"ok": False, "error": "unauthorized", "message": "Bridge unauthorized"})
                    return False
                return True

            def _read_json(self) -> dict[str, Any]:
                ln = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(ln) if ln > 0 else b"{}"
                return json.loads(raw.decode("utf-8"))

            def do_GET(self) -> None:
                if not self._check_acl():
                    return
                path_only = self.path.split("?", 1)[0]
                if path_only == "/api/v1/health":
                    self._send_json(200, {"ok": True, "pid": os.getpid(), "instanceId": parent.instance_id, "rev": parent.rev})
                    return
                if path_only == "/api/v1/state":
                    raw_state = _build_rich_raw_state()
                    summary = project_state_summary_offline(raw_state)
                    summary["chats"][0]["busy"] = True
                    summary["chats"][0]["activeRunToken"] = parent.active_run_token
                    summary["chats"][0]["pinboardVersion"] = parent.pinboard_version
                    self._send_json(200, {"ok": True, "instanceId": parent.instance_id, "rev": parent.rev, **summary})
                    return
                if path_only == "/api/v1/chats/chat-grp-1":
                    raw_state = _build_rich_raw_state()
                    detail = project_chat_detail_offline(raw_state["chats"][0], raw_state)
                    detail["busy"] = True
                    detail["activeRunToken"] = parent.active_run_token
                    detail["pinboard"] = {
                        "version": parent.pinboard_version,
                        "content": parent.pinboard_content,
                        "updatedAt": 1733299000000,
                        "updatedBy": "桌面端",
                    }
                    detail["tasks"] = list(parent.tasks)
                    self._send_json(200, {"ok": True, "instanceId": parent.instance_id, "rev": parent.rev, "chat": detail})
                    return
                if path_only == "/api/v1/events":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()

                    q: queue.Queue[str | None] = queue.Queue()
                    with parent._lock:
                        parent._sse_queues.append(q)

                    def _write_chunk(text: str) -> None:
                        data = text.encode("utf-8")
                        chunk_hdr = f"{len(data):x}\r\n".encode("ascii")
                        self.wfile.write(chunk_hdr + data + b"\r\n")
                        self.wfile.flush()

                    try:
                        ready = json.dumps({"event": "ready", "instanceId": parent.instance_id, "rev": parent.rev})
                        _write_chunk(f"event: ready\ndata: {ready}\n\n")
                        while True:
                            try:
                                item = q.get(timeout=0.5)
                            except queue.Empty:
                                _write_chunk(": keepalive\n\n")
                                continue
                            if item is None:
                                self.wfile.write(b"0\r\n\r\n")
                                self.wfile.flush()
                                break
                            _write_chunk(item)
                    except (OSError, BrokenPipeError):
                        pass
                    finally:
                        with parent._lock:
                            if q in parent._sse_queues:
                                parent._sse_queues.remove(q)
                    return
                self._send_json(404, {"ok": False, "error": "not_found"})

            def do_POST(self) -> None:
                if not self._check_acl():
                    return
                path_only = self.path.split("?", 1)[0]
                body = self._read_json()
                if path_only == "/api/v1/window/focus":
                    self._send_json(200, {"ok": True, "focused": True})
                    return
                if path_only == "/api/v1/chats/chat-grp-1/messages":
                    parent.received_sends.append(body)
                    self._send_json(
                        202,
                        {
                            "ok": True,
                            "accepted": True,
                            "interjected": False,
                            "runToken": parent.active_run_token,
                            "effectiveReadOnly": bool(body.get("forceReadOnlyOnce", True)),
                        },
                    )
                    return
                if path_only == "/api/v1/chats/chat-grp-1/stop":
                    parent.received_stops.append(body)
                    req_tok = str(body.get("runToken") or "")
                    if req_tok and req_tok != parent.active_run_token:
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "stopped": False,
                                "reason": "run_changed",
                                "currentRunToken": parent.active_run_token,
                                "message": "当前讨论轮次已切换",
                            },
                        )
                        return
                    self._send_json(200, {"ok": True, "stopped": True})
                    return
                if path_only == "/api/v1/chats/chat-grp-1/tasks":
                    tid = body.get("id") or f"t-{len(parent.tasks) + 1}"
                    existing = next((t for t in parent.tasks if t["id"] == tid), None)
                    if existing:
                        if "title" in body:
                            existing["title"] = body["title"]
                        if "status" in body:
                            existing["status"] = body["status"]
                    else:
                        parent.tasks.append({"id": tid, "title": body.get("title", ""), "status": body.get("status", "todo")})
                    self._send_json(200, {"ok": True, "tasks": list(parent.tasks)})
                    return
                if path_only == "/api/v1/chats/chat-grp-1/tasks/clear-done":
                    parent.tasks = [t for t in parent.tasks if t.get("status") != "done"]
                    self._send_json(200, {"ok": True, "tasks": list(parent.tasks)})
                    return
                self._send_json(404, {"ok": False, "error": "not_found"})

            def do_PUT(self) -> None:
                if not self._check_acl():
                    return
                path_only = self.path.split("?", 1)[0]
                body = self._read_json()
                if path_only == "/api/v1/chats/chat-grp-1/pinboard":
                    parent.received_pinboard_puts.append(body)
                    exp = body.get("expectedVersion")
                    if exp is not None and int(exp) != parent.pinboard_version:
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "error": "version_conflict",
                                "message": f"黑板已更新至 v{parent.pinboard_version}",
                                "pinboard": {
                                    "version": parent.pinboard_version,
                                    "content": parent.pinboard_content,
                                    "updatedAt": 1733299500000,
                                    "updatedBy": "电脑端其他人",
                                },
                            },
                        )
                        return
                    parent.pinboard_version += 1
                    parent.pinboard_content = str(body.get("content") or "")
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "pinboard": {
                                "version": parent.pinboard_version,
                                "content": parent.pinboard_content,
                                "updatedAt": 1733299600000,
                                "updatedBy": "Stayy 手机端",
                            },
                        },
                    )
                    return
                self._send_json(404, {"ok": False, "error": "not_found"})

            def do_DELETE(self) -> None:
                if not self._check_acl():
                    return
                path_only = self.path.split("?", 1)[0]
                if path_only.startswith("/api/v1/chats/chat-grp-1/tasks/"):
                    tid = path_only.rsplit("/", 1)[-1]
                    parent.tasks = [t for t in parent.tasks if t["id"] != tid]
                    self._send_json(200, {"ok": True, "tasks": list(parent.tasks)})
                    return
                self._send_json(404, {"ok": False, "error": "not_found"})

        class _ThreadingHttpServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self.server = _ThreadingHttpServer(("127.0.0.1", 0), _Handler)
        self.port = int(self.server.server_address[1])
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self.close_sse_clients()
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None


@pytest.mark.asyncio
async def test_super_teams_trust_listener_fail_closed_offline_redaction_and_bak_recovery(
    tmp_path: Path,
) -> None:
    raw_state = _build_rich_raw_state()
    st_root = _create_trusted_st_root(tmp_path / "st_root", sample_state=raw_state)

    bridge_token = "st-bridge-secret-token-xyz-001"
    mock_bridge = _MockSuperTeamsBridge(bridge_token=bridge_token)
    port = mock_bridge.start()
    try:
        (st_root / "data" / "bridge.runtime.json").write_text(
            json.dumps(
                {
                    "pid": os.getpid(),
                    "instanceId": mock_bridge.instance_id,
                    "port": port,
                    "token": bridge_token,
                    "protocolVersion": 1,
                }
            ),
            encoding="utf-8",
        )

        # 1. Listener verifier rejects rogue PID / unowned port -> MUST fail closed and NEVER send Bearer token
        rogue_svc = SuperTeamsBridgeService(
            configured_dir=str(st_root),
            allow_agent_write_fn=lambda: False,
            isolated_test=True,
            listener_verifier=lambda _p, _pid, _exe: False,
        )
        rogue_state = await rogue_svc.get_state()
        assert rogue_state["online"] is False
        assert rogue_state["mode"] == "offline_readonly"
        assert len(mock_bridge.seen_requests) == 0

        # 2. Live online state + Astra P1-2: 401 MUST fail closed with bridge_auth_failed, NEVER fall back to offline JSON
        live_svc = SuperTeamsBridgeService(
            configured_dir=str(st_root),
            allow_agent_write_fn=lambda: False,
            isolated_test=True,
            listener_verifier=lambda p, pid, _exe: p == port and pid == os.getpid(),
        )
        online_res = await live_svc.get_state()
        assert online_res["ok"] is True and online_res["online"] is True and online_res["mode"] == "online"
        assert online_res["stayy_write_allowed"] is False

        mock_bridge.force_auth_401 = True
        auth_fail_res = await live_svc.get_state()
        assert auth_fail_res["ok"] is False
        assert auth_fail_res["error_code"] == "bridge_auth_failed"
        assert auth_fail_res["mode"] == "auth_failed"
        auth_fail_detail = await live_svc.get_chat_detail("chat-grp-1")
        assert auth_fail_detail["ok"] is False and auth_fail_detail["error_code"] == "bridge_auth_failed"
        mock_bridge.force_auth_401 = False

        # 3. Hash tamper after discovery MUST block _launch_or_focus_sync
        (st_root / "data" / "bridge.runtime.json").unlink()
        (st_root / "src" / "main" / "local_bridge.js").write_text("// tampered bridge\n", encoding="utf-8")
        ok_w, err_w, _msg_w = live_svc._launch_or_focus_sync(background=True)
        assert ok_w is False and err_w == "hash_mismatch"

        # 4. Corrupt primary state JSON -> automatic fallback to .bak + zero secret leak
        (st_root / "data" / "agent-wechat-state.json").write_text("{corrupt-json", encoding="utf-8")
        offline_st = await live_svc.get_state()
        assert offline_st["ok"] is True and offline_st["mode"] == "offline_readonly"
        assert offline_st["chats"][0]["workspaceLabel"] == "TargetProjectBeta"
        offline_dt = await live_svc.get_chat_detail("chat-grp-1", limit=1, before="m-2")
        assert offline_dt["ok"] is True and offline_dt["chat"]["hasMore"] is False
        assert len(offline_dt["chat"]["messages"]) == 1 and offline_dt["chat"]["messages"][0]["id"] == "m-1"

        dumped = json.dumps({"st": offline_st, "dt": offline_dt}, ensure_ascii=False)
        for forbidden in (
            "sk-super-secret-do-not-expose",
            "sk-second-secret-key",
            "vault:secret-cred-ref",
            "internal-secret-hint-value",
            "SecretWorkspaceRoot",
            "HiddenTopDir",
            "secret-session-uuid-999",
            "SECRET_BASE64_PAYLOAD",
            "internal-run-id-secret",
            r"Desktop\arch.png",
        ):
            assert forbidden not in dumped, f"Leaked sensitive token/field in offline projection: {forbidden}"
    finally:
        mock_bridge.stop()

    # 5. Junction directory MUST be refused during trusted root discovery
    if sys.platform == "win32":
        junc_st = tmp_path / "junc_st_root"
        subprocess.run(["cmd", "/c", "mklink", "/J", str(junc_st), str(st_root)], check=True, capture_output=True)
        try:
            junc_svc = SuperTeamsBridgeService(configured_dir=str(junc_st), isolated_test=True)
            assert junc_svc.is_configured() is False
        finally:
            subprocess.run(["cmd", "/c", "rmdir", str(junc_st)], check=False, capture_output=True)

        # 6. pnpm-style in-repo node_modules/.pnpm junction MUST succeed while external evil junction MUST be refused
        pnpm_root = tmp_path / "pnpm_st_root"
        (pnpm_root / "src" / "main").mkdir(parents=True, exist_ok=True)
        (pnpm_root / "data").mkdir(parents=True, exist_ok=True)
        (pnpm_root / "package.json").write_text(
            json.dumps({"name": "super-teams", "version": "1.0.0", "main": "src/main/main.js"}),
            encoding="utf-8",
        )
        (pnpm_root / "src" / "main" / "main.js").write_text("// main\n", encoding="utf-8")
        (pnpm_root / "src" / "main" / "local_bridge.js").write_text("// bridge\n", encoding="utf-8")

        real_pnpm_dist = pnpm_root / "node_modules" / ".pnpm" / "electron@35.7.5" / "node_modules" / "electron" / "dist"
        real_pnpm_dist.mkdir(parents=True, exist_ok=True)
        real_pnpm_exe = real_pnpm_dist / "electron.exe"
        real_pnpm_exe.write_bytes(b"MZ" + b"\x90" * 128)
        nm_electron_link = pnpm_root / "node_modules" / "electron"
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(nm_electron_link), str(real_pnpm_dist.parent)],
            check=True,
            capture_output=True,
        )
        try:
            pnpm_svc = SuperTeamsBridgeService(configured_dir=str(pnpm_root), isolated_test=True)
            assert pnpm_svc._verified_snapshot is not None
            assert Path(pnpm_svc._verified_snapshot["electron_exe"]) == real_pnpm_exe.resolve()
            assert len(pnpm_svc._verified_snapshot["electron_sha256"]) == 64
        finally:
            subprocess.run(["cmd", "/c", "rmdir", str(nm_electron_link)], check=False, capture_output=True)

        # Malicious junction pointing outside node_modules MUST be refused
        evil_outside = tmp_path / "outside_evil_electron"
        (evil_outside / "dist").mkdir(parents=True, exist_ok=True)
        (evil_outside / "dist" / "electron.exe").write_bytes(b"MZ" + b"\x41" * 128)
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(nm_electron_link), str(evil_outside)],
            check=True,
            capture_output=True,
        )
        try:
            evil_svc = SuperTeamsBridgeService(configured_dir=str(pnpm_root), isolated_test=True)
            assert evil_svc._verified_snapshot is not None
            assert evil_svc._verified_snapshot["electron_exe"] == ""
            assert evil_svc._verified_snapshot["electron_sha256"] == ""
        finally:
            subprocess.run(["cmd", "/c", "rmdir", str(nm_electron_link)], check=False, capture_output=True)


@pytest.mark.asyncio
async def test_super_teams_ws_p0_readonly_chunked_sse_resync_pinboard_tasks_stop_and_revoke(
    tmp_path: Path,
) -> None:
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    raw_state = _build_rich_raw_state()
    st_root = _create_trusted_st_root(tmp_path / "st_root", sample_state=raw_state)

    bridge_token = "st-bridge-live-token-2026"
    mock_bridge = _MockSuperTeamsBridge(bridge_token=bridge_token, instance_id="inst-A")
    port = mock_bridge.start()
    try:
        (st_root / "data" / "bridge.runtime.json").write_text(
            json.dumps(
                {
                    "pid": os.getpid(),
                    "instanceId": mock_bridge.instance_id,
                    "port": port,
                    "token": bridge_token,
                    "protocolVersion": 1,
                }
            ),
            encoding="utf-8",
        )

        # Start with stayy_allow_agent_write=False (Astra P0-1)
        cfg = _make_cfg(tmp_path, workspace=ws_dir, allow_agent_write=False)
        env_file = tmp_path / ".env"
        env_file.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")
        st_svc = SuperTeamsBridgeService(
            configured_dir=str(st_root),
            allow_agent_write_fn=lambda: bool(cfg.stayy_allow_agent_write),
            isolated_test=True,
            listener_verifier=lambda p, pid, _exe: p == port and pid == os.getpid(),
        )
        sessions = SessionManager(cfg)
        srv = WebPwaServer(
            cfg,
            sessions,
            cfg.web_access_token,
            env_path=env_file,
            runtime_dir=tmp_path / "rt",
            ide_store_dir=tmp_path / "ide_empty",
            cli_store_dir=tmp_path / "cli_empty",
            codex_store_dir=tmp_path / "codex_empty",
            dsh_store_dir=tmp_path / "dsh_empty",
            workbuddy_store_dir=tmp_path / "wb_empty",
            copilot_store_dir=tmp_path / "cop_empty",
            super_teams_service=st_svc,
        )
        stop_ev = asyncio.Event()
        srv_task = asyncio.create_task(srv.run(stop_ev))
        try:
            while srv.admin_port == 0:
                await asyncio.sleep(0.03)

            ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws?token={cfg.web_access_token}"
            async with websockets.connect(ws_url, open_timeout=5) as ws1, websockets.connect(ws_url, open_timeout=5) as ws2:
                h1 = json.loads(await asyncio.wait_for(ws1.recv(), timeout=5))
                h2 = json.loads(await asyncio.wait_for(ws2.recv(), timeout=5))
                assert h1["type"] == "hello" and h2["type"] == "hello"

                # Only ws1 subscribes to Super Teams SSE
                await ws1.send(json.dumps({"type": "st_subscribe"}))
                await ws1.send(json.dumps({"type": "st_state"}))

                state_msg: dict[str, Any] = {}
                for _ in range(8):
                    m = json.loads(await asyncio.wait_for(ws1.recv(), timeout=5))
                    if m.get("type") == "st_state":
                        state_msg = m
                        break
                assert state_msg.get("ok") is True and state_msg.get("online") is True

                # Wait briefly for chunked SSE stream to connect
                for _ in range(40):
                    if mock_bridge._sse_queues:
                        break
                    await asyncio.sleep(0.05)
                assert mock_bridge._sse_queues, "Expected Stayy SSE subscriber to connect"

                # 1. Chunked SSE event reaches ws1 ONLY (not unsubscribed ws2)
                mock_bridge.push_sse(
                    "chat_message_updated",
                    {
                        "chatId": "chat-grp-1",
                        "messageId": "m-2",
                        "patch": {"content": "流式增量片段", "streaming": True},
                    },
                )
                ev1 = None
                for _ in range(6):
                    m = json.loads(await asyncio.wait_for(ws1.recv(), timeout=5))
                    if m.get("type") == "st_event" and m.get("event_name") == "chat_message_updated":
                        ev1 = m
                        break
                assert ev1 is not None and ev1["payload"]["patch"]["content"] == "流式增量片段"

                with pytest.raises(asyncio.TimeoutError):
                    await asyncio.wait_for(ws2.recv(), timeout=0.35)

                # 2. SSE rev jump triggers st_resync_required(rev_gap) and instanceId change triggers instance_changed
                cur_rev = mock_bridge.rev
                mock_bridge.push_sse("chat_status", {"chatId": "chat-grp-1", "busy": False}, raw_rev=cur_rev + 5)
                seen_rev_gap = False
                for _ in range(8):
                    m = json.loads(await asyncio.wait_for(ws1.recv(), timeout=5))
                    if m.get("type") == "st_resync_required" and m.get("reason") == "rev_gap":
                        seen_rev_gap = True
                        break
                assert seen_rev_gap is True

                # 3. Astra P0-1: even when client sends force_read_only_once=False, Stayy MUST coerce forceReadOnlyOnce=True
                await ws1.send(
                    json.dumps(
                        {
                            "type": "st_send",
                            "chat_id": "chat-grp-1",
                            "content": "请执行讨论",
                            "force_read_only_once": False,
                            "client_id": "cid-p0-001",
                        }
                    )
                )
                send_res: dict[str, Any] = {}
                for _ in range(8):
                    m = json.loads(await asyncio.wait_for(ws1.recv(), timeout=5))
                    if m.get("type") == "st_send_result":
                        send_res = m
                        break
                assert send_res.get("ok") is True
                assert send_res.get("effective_read_only_enforced") is True
                assert mock_bridge.received_sends[-1]["forceReadOnlyOnce"] is True

                # 4. Pinboard 409 version_conflict & successful CAS save
                await ws1.send(
                    json.dumps(
                        {
                            "type": "st_pinboard_save",
                            "chat_id": "chat-grp-1",
                            "content": "旧版本强行覆盖",
                            "expected_version": 1,
                        }
                    )
                )
                pb_409: dict[str, Any] = {}
                for _ in range(8):
                    m = json.loads(await asyncio.wait_for(ws1.recv(), timeout=5))
                    if m.get("type") == "st_pinboard_result":
                        pb_409 = m
                        break
                assert pb_409.get("ok") is False and pb_409.get("error_code") == "version_conflict"
                assert pb_409["pinboard"]["version"] == 3

                # 5. Tasks CRUD via WS
                await ws1.send(
                    json.dumps(
                        {
                            "type": "st_task_upsert",
                            "chat_id": "chat-grp-1",
                            "task": {"id": "t-1", "status": "done"},
                        }
                    )
                )
                t_up = None
                for _ in range(8):
                    m = json.loads(await asyncio.wait_for(ws1.recv(), timeout=5))
                    if m.get("type") == "st_tasks_result":
                        t_up = m
                        break
                assert t_up is not None and t_up["ok"] is True and t_up["tasks"][0]["status"] == "done"

                await ws1.send(json.dumps({"type": "st_task_clear_done", "chat_id": "chat-grp-1"}))
                t_clr = None
                for _ in range(8):
                    m = json.loads(await asyncio.wait_for(ws1.recv(), timeout=5))
                    if m.get("type") == "st_tasks_result":
                        t_clr = m
                        break
                assert t_clr is not None and t_clr["tasks"] == []

                # 6. Stop runToken 409 check
                await ws1.send(
                    json.dumps(
                        {
                            "type": "st_stop",
                            "chat_id": "chat-grp-1",
                            "run_token": "stale-token-000",
                        }
                    )
                )
                stop_res: dict[str, Any] = {}
                for _ in range(8):
                    m = json.loads(await asyncio.wait_for(ws1.recv(), timeout=5))
                    if m.get("type") == "st_stop_result":
                        stop_res = m
                        break
                assert stop_res.get("ok") is False and stop_res.get("reason") == "run_changed"
                assert stop_res.get("currentRunToken") == "run-live-100"

                # 7. Revoke token -> subsequent SSE event MUST NOT reach ws1, AND socket commands are blocked
                req = urllib.request.Request(
                    f"http://127.0.0.1:{srv.admin_port}/admin/revoke",
                    data=b"{}",
                    method="POST",
                    headers={"X-Admin-Token": srv.admin_secret},
                )
                await asyncio.to_thread(lambda: urllib.request.urlopen(req, timeout=3.0).read())
                mock_bridge.push_sse(
                    "chat_message_updated",
                    {"chatId": "chat-grp-1", "messageId": "m-2", "patch": {"content": "撤销后绝不应收到"}},
                )
                with pytest.raises((asyncio.TimeoutError, websockets.exceptions.ConnectionClosed)):
                    while True:
                        msg = json.loads(await asyncio.wait_for(ws1.recv(), timeout=0.6))
                        if "撤销后绝不应收到" in json.dumps(msg, ensure_ascii=False):
                            raise AssertionError("Revoked WS received SSE relay event!")

            audit_files = list(tmp_path.rglob("audit*.jsonl"))
            assert audit_files
            audit_text = "\n".join(p.read_text(encoding="utf-8") for p in audit_files)
            assert "st_send" in audit_text
            assert bridge_token not in audit_text
            assert cfg.web_access_token not in audit_text
            assert "请执行讨论" not in audit_text
        finally:
            stop_ev.set()
            await asyncio.wait_for(srv_task, timeout=5.0)
            await sessions.shutdown_all()
    finally:
        mock_bridge.stop()


def _is_pid_running_os(pid: int) -> bool:
    if pid <= 0:
        return False
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        h = kernel32.OpenProcess(0x1000, False, int(pid))
        if not h:
            return False
        try:
            code = wintypes.DWORD(0)
            if not kernel32.GetExitCodeProcess(h, ctypes.byref(code)):
                return False
            return int(code.value) == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(h)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


@pytest.mark.asyncio
async def test_super_teams_dpapi_fail_closed_and_embedded_daemon_lifecycle(tmp_path: Path) -> None:
    # 1. Win32 DPAPI roundtrip & Fail-Closed missing master key check
    dpapi_dir = tmp_path / "dpapi_vault"
    key1 = ensure_or_load_vault_master_key(dpapi_dir)
    assert len(key1) == 32
    if sys.platform == "win32":
        blob = (dpapi_dir / ".vault_master.dpapi").read_bytes()
        assert blob != key1
        assert unprotect_bytes_dpapi(protect_bytes_dpapi(b"stayy-dpapi-test")) == b"stayy-dpapi-test"
    assert ensure_or_load_vault_master_key(dpapi_dir) == key1

    # Missing .vault_master.dpapi when vault already contains stayy-dpapi-aes256gcm MUST fail closed
    (dpapi_dir / "credentials.vault.json").write_text(
        json.dumps({"version": 2, "entries": {"vault:agent:demo": {"scheme": "stayy-dpapi-aes256gcm", "payload": "xx"}}}),
        encoding="utf-8",
    )
    (dpapi_dir / ".vault_master.dpapi").unlink()
    with pytest.raises(RuntimeError, match="Fail-Closed"):
        ensure_or_load_vault_master_key(dpapi_dir)

    # 2. Boot real embedded headless node.exe daemon.js inside WebPwaServer and verify full WS management lifecycle
    ws_dir = tmp_path / "trusted_ws"
    ws_dir.mkdir()
    sample_file = ws_dir / "notes.txt"
    sample_file.write_text("before-turn\n", encoding="utf-8")

    emb_data = tmp_path / "emb_data"
    emb_data.mkdir()

    cfg = _make_cfg(tmp_path, workspace=ws_dir, allow_agent_write=False)
    env_file = tmp_path / ".env"
    env_file.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")

    st_svc = SuperTeamsBridgeService(
        project_dir=ROOT,
        embedded_data_dir=emb_data,
        embedded_mode=True,
        allow_agent_write_fn=lambda: bool(cfg.stayy_allow_agent_write),
        allowed_workspace_roots=[ws_dir],
        isolated_test=False,
    )
    assert st_svc.is_embedded_enabled() is True

    start_res = await st_svc.start_embedded_daemon()
    assert start_res.get("ok") is True, f"Failed to start embedded native engine: {start_res}"
    assert start_res.get("native") is True
    assert int(start_res["pid"]) == 0
    assert not (emb_data / "bridge.runtime.json").exists(), "Must NEVER emit bridge.runtime.json"

    sessions = SessionManager(cfg)
    srv = WebPwaServer(
        cfg,
        sessions,
        cfg.web_access_token,
        env_path=env_file,
        runtime_dir=tmp_path / "rt",
        ide_store_dir=tmp_path / "ide_empty",
        cli_store_dir=tmp_path / "cli_empty",
        codex_store_dir=tmp_path / "codex_empty",
        dsh_store_dir=tmp_path / "dsh_empty",
        workbuddy_store_dir=tmp_path / "wb_empty",
        copilot_store_dir=tmp_path / "cop_empty",
        super_teams_service=st_svc,
    )
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    secret_api_key = "sk-dpapi-e2e-never-leak-7788"
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)

        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws?token={cfg.web_access_token}"
        async with websockets.connect(ws_url, open_timeout=5) as ws:
            await asyncio.wait_for(ws.recv(), timeout=5)  # hello

            async def _req(payload: dict[str, Any], expect_type: str) -> dict[str, Any]:
                await ws.send(json.dumps(payload))
                for _ in range(12):
                    m = json.loads(await asyncio.wait_for(ws.recv(), timeout=6))
                    if m.get("type") == expect_type:
                        return m
                raise AssertionError(f"Did not receive {expect_type}")

            st_res = await _req({"type": "st_state"}, "st_state")
            assert st_res.get("ok") is True and st_res.get("online") is True
            assert st_res.get("embedded") is True

            ws_res = await _req({"type": "st_workspaces"}, "st_workspaces")
            assert ws_res.get("ok") is True and len(ws_res.get("workspaces", [])) == 1
            ws_id = ws_res["workspaces"][0]["id"]

            # Create group bound to whitelisted workspace -> update -> clear -> delete
            c_res = await _req(
                {
                    "type": "st_chat_create",
                    "name": "实机内嵌群",
                    "member_ids": ["antigravity", "gemini"],
                    "group_mode": "roundtable",
                    "max_rounds": 2,
                    "read_only": True,
                    "workspace_id": ws_id,
                },
                "st_chat_manage_result",
            )
            assert c_res.get("ok") is True
            created_cid = str(c_res["chat"]["id"])
            assert c_res["chat"]["workspaceId"] == ws_id

            u_res = await _req(
                {"type": "st_chat_update", "chat_id": created_cid, "patch": {"name": "实机内嵌群-改"}},
                "st_chat_manage_result",
            )
            assert u_res.get("ok") is True and u_res["chat"]["name"] == "实机内嵌群-改"

            # Reject dangerous cliPath field via WS agent upsert
            bad_ag = await _req(
                {"type": "st_agent_upsert", "agent": {"name": "BadCLI", "cliPath": "cmd.exe"}},
                "st_agent_manage_result",
            )
            assert bad_ag.get("ok") is False and bad_ag.get("error_code") == "forbidden_agent_fields"

            # Create valid openai_api agent & ensure DPAPI key stored without leak
            ok_ag = await _req(
                {
                    "type": "st_agent_upsert",
                    "agent": {
                        "name": "DPAPI 测试成员",
                        "adapter": "openai_api",
                        "model": "gpt-5",
                        "baseUrl": "https://api.openai.com/v1",
                        "apiKey": secret_api_key,
                    },
                },
                "st_agent_manage_result",
            )
            assert ok_ag.get("ok") is True
            new_aid = str(ok_ag["agent"]["id"])
            assert new_aid and ok_ag["agent"]["hasApiKey"] is True
            assert secret_api_key not in json.dumps(ok_ag, ensure_ascii=False)

            st_after_ag = await _req({"type": "st_state"}, "st_state")
            assert secret_api_key not in json.dumps(st_after_ag, ensure_ascii=False)

            # Delete custom API agent succeeds, deleting builtin is blocked
            del_builtin = await _req(
                {"type": "st_agent_delete", "agent_id": "antigravity"},
                "st_agent_manage_result",
            )
            assert del_builtin.get("ok") is False
            del_custom = await _req(
                {"type": "st_agent_delete", "agent_id": new_aid},
                "st_agent_manage_result",
            )
            assert del_custom.get("ok") is True

            # Prepare real snapshot JSON in emb_data/snapshots/ & test diff + double-gated revert
            import base64
            import hashlib

            before_bytes = b"before-turn\n"
            after_bytes = b"after-ai-turn\n"
            sample_file.write_bytes(after_bytes)
            snap_dir = emb_data / "snapshots"
            snap_dir.mkdir(parents=True, exist_ok=True)
            snap_id = "snap-e2e-py-1"
            (snap_dir / f"{snap_id}.json").write_text(
                json.dumps(
                    {
                        "id": snap_id,
                        "chatId": created_cid,
                        "workspaceDir": str(ws_dir),
                        "workspaceRealDir": str(ws_dir.resolve()),
                        "totalAdded": 1,
                        "totalRemoved": 1,
                        "reverted": False,
                        "partiallyReverted": False,
                        "preExistingDirs": [],
                        "files": [
                            {
                                "relPath": "notes.txt",
                                "status": "modified",
                                "added": 1,
                                "removed": 1,
                                "reversible": True,
                                "itemReverted": False,
                                "beforeSha1": hashlib.sha1(before_bytes).hexdigest(),
                                "afterSha1": hashlib.sha1(after_bytes).hexdigest(),
                                "beforeBase64": base64.b64encode(before_bytes).decode("ascii"),
                                "diffText": "--- a/notes.txt\n+++ b/notes.txt\n@@ -1 +1 @@\n-before-turn\n+after-ai-turn",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            diff_res = await _req(
                {"type": "st_snapshot_diff", "chat_id": created_cid, "snapshot_id": snap_id},
                "st_snapshot_diff_result",
            )
            assert diff_res.get("ok") is True
            assert diff_res["snapshot"]["files"][0]["relPath"] == "notes.txt"

            # Revert denied when stayy_allow_agent_write=False
            rev_denied = await _req(
                {"type": "st_snapshot_revert", "chat_id": created_cid, "snapshot_id": snap_id},
                "st_snapshot_revert_result",
            )
            assert rev_denied.get("ok") is False and rev_denied.get("error_code") == "write_disabled"
            assert sample_file.read_bytes() == after_bytes

            # Revert succeeds when stayy_allow_agent_write=True
            object.__setattr__(cfg, "stayy_allow_agent_write", True)
            rev_ok = await _req(
                {"type": "st_snapshot_revert", "chat_id": created_cid, "snapshot_id": snap_id},
                "st_snapshot_revert_result",
            )
            assert rev_ok.get("ok") is True
            assert sample_file.read_bytes() == before_bytes

            # Clear & delete chat
            clr_res = await _req({"type": "st_chat_clear", "chat_id": created_cid}, "st_chat_manage_result")
            assert clr_res.get("ok") is True
            del_c = await _req({"type": "st_chat_delete", "chat_id": created_cid}, "st_chat_manage_result")
            assert del_c.get("ok") is True
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=6.0)
        await sessions.shutdown_all()

    # Pure-Python in-process native engine teardown MUST leave clean stopped runtime
    await asyncio.sleep(0.05)
    assert st_svc._embedded_runtime is None
    assert st_svc._store is None

    audit_files = list(tmp_path.rglob("audit*.jsonl"))
    assert audit_files
    audit_text = "\n".join(p.read_text(encoding="utf-8") for p in audit_files)
    assert "st_agent_manage" in audit_text
    assert secret_api_key not in audit_text
    assert cfg.web_access_token not in audit_text
