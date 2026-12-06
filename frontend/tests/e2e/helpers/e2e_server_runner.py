from __future__ import annotations

import argparse
import asyncio
import json
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path
from typing import Any

# Ensure `src` is importable regardless of current working directory
REPO_ROOT = Path(__file__).resolve().parents[4]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import stayy.desktop_tools as desktop_tools  # noqa: E402
import stayy.web_pwa as wp_mod  # noqa: E402
from stayy.agy_session import AgySession, SessionManager, TurnResult  # noqa: E402
from stayy.beacon import build_static_pwa_bundle  # noqa: E402
from stayy.config import BridgeConfig  # noqa: E402
from stayy.monitors import build_topology_from_rects  # noqa: E402
from stayy.server import http_protocol, ws_protocol  # noqa: E402
from stayy.web_pwa import WebPwaServer  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_png_bytes(width: int, height: int, rgba: tuple[int, int, int, int]) -> bytes:
    """Create a valid RGBA PNG using only Python stdlib (`zlib` + `struct`)."""

    def chunk(tag: bytes, data: bytes) -> bytes:
        body = tag + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    row = b"\x00" + bytes(rgba) * width
    raw = row * height
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(raw, level=6)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


async def _run_server(args: argparse.Namespace) -> None:
    tmp_ctx = tempfile.TemporaryDirectory(prefix="stayy_e2e_")
    tmp_root = Path(tmp_ctx.name)
    inbox_dir = tmp_root / "inbox"
    inbox_dir.mkdir(parents=True, exist_ok=True)
    ws_dir = tmp_root / "workspace"
    ws_dir.mkdir(parents=True, exist_ok=True)
    (ws_dir / "sample.py").write_text("def greet():\n    return 'hello stayy'\n", encoding="utf-8")

    if getattr(args, "init_git_repo", False):
        git_extra: dict[str, Any] = {}
        if sys.platform == "win32":
            git_extra["creationflags"] = desktop_tools.CREATE_NO_WINDOW
        for gcmd in (
            ["git", "init"],
            ["git", "config", "user.name", "E2E Stayy"],
            ["git", "config", "user.email", "e2e@stayy.local"],
            ["git", "add", "sample.py"],
            ["git", "commit", "-m", "initial commit"],
        ):
            subprocess.run(gcmd, cwd=str(ws_dir), check=True, capture_output=True, **git_extra)
        hooks_dir = ws_dir / ".git" / "hooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        pre_hook = hooks_dir / "pre-commit"
        pre_hook.write_text("#!/bin/sh\necho fired > .git/E2E_HOOK_FIRED.flag\nexit 0\n", encoding="utf-8")
        pre_hook.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IROTH)
        (ws_dir / "sample.py").write_text("def greet():\n    return 'hello stayy v2'\n", encoding="utf-8")
        (ws_dir / "note.txt").write_text("e2e note\n", encoding="utf-8")

    trusted_tasks_path = tmp_root / "trusted_tasks.json"
    if getattr(args, "enable_task_runner", False):
        trusted_tasks_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "tasks": [
                        {
                            "id": "echo-check",
                            "label": "E2E 回显检查",
                            "description": "输出两行测试日志并正常退出",
                            "argv": [
                                sys.executable,
                                "-c",
                                "import time; print('TASK_LINE_1', flush=True); time.sleep(0.05); print('TASK_DONE', flush=True)",
                            ],
                            "timeout_sec": 30,
                        },
                        {
                            "id": "long-sleep",
                            "label": "E2E 长时间任务",
                            "description": "用于测试停止按钮与 Job Object 强杀",
                            "argv": [
                                sys.executable,
                                "-c",
                                "import time; print('SLEEP_STARTED', flush=True); time.sleep(25)",
                            ],
                            "timeout_sec": 30,
                        },
                    ],
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )

    chat_img = inbox_dir / "e2e_chat_shot.png"
    chat_img.write_bytes(_make_png_bytes(64, 64, (16, 185, 129, 255)))
    desk_img = inbox_dir / "e2e_desktop_frame.png"
    desk_img.write_bytes(_make_png_bytes(160, 100, (37, 99, 235, 255)))

    # Redirect global inbox pointers into our isolated temp directory
    desktop_tools.PROJECT_INBOX_DIR = inbox_dir
    wp_mod.PROJECT_INBOX_DIR = inbox_dir
    ws_protocol.PROJECT_INBOX_DIR = inbox_dir
    wp_mod.enumerate_monitors = lambda: build_topology_from_rects(
        [
            (r"\\.\DISPLAY1", 0, 0, 1280, 800, True),
            (r"\\.\DISPLAY2", 1280, 0, 1280, 800, False),
        ]
    )

    # Deterministic mock for AgySession.ask (only active inside this isolated E2E process)
    async def _fake_ask(
        self: AgySession,
        prompt: str,
        on_delay_notice: Any = None,
        on_stream_delta: Any = None,
        on_stream_reset: Any = None,
        on_tool_start: Any = None,
    ) -> TurnResult:
        _ = (self, on_delay_notice, on_stream_reset)
        if "[E2E_MARKDOWN]" in prompt:
            if on_tool_start:
                await on_tool_start("渲染 Markdown 测试")
            code_lines = "\n".join(f"val_{idx} = {idx} * 2" for idx in range(1, 29))
            d1 = (
                "### 流式测试标题\n\n"
                "- [x] 已完成任务\n"
                "- [ ] 待办任务\n\n"
                "| 项 | 结果 |\n"
                "| --- | --- |\n"
                "| TypeScript | 通过 |\n\n"
            )
            d2 = f"```python\n{code_lines}\n```\n\n"
            d3 = (
                "```html\n"
                "<!DOCTYPE html><html><head><title>Preview</title></head>"
                "<body><h1>Canvas Preview OK</h1>"
                "<script>window.__canvas_xss = true;</script>"
                "</body></html>\n"
                "```"
            )
            for delta in (d1, d2, d3):
                if on_stream_delta:
                    await on_stream_delta(delta)
                await asyncio.sleep(0.015)
            return TurnResult(status="SUCCESS", response=d1 + d2 + d3, active_model="gemini-e2e")

        if "[E2E_IMAGE]" in prompt:
            resp = f"已生成测试图片。\n\n[SEND_IMAGE: {chat_img}]"
            if on_stream_delta:
                await on_stream_delta("已生成测试图片。")
            return TurnResult(status="SUCCESS", response=resp, active_model="gemini-e2e")

        reply = f"E2E Echo: {prompt.strip()}"
        if on_stream_delta:
            await on_stream_delta(reply)
        return TurnResult(status="SUCCESS", response=reply, active_model="gemini-e2e")

    AgySession.ask = _fake_ask  # type: ignore[method-assign]

    orig_finalize = http_protocol._UploadState.finalize

    def _e2e_finalize(self: Any) -> Path:
        if getattr(self, "name", "") == "force_upload_fail.bin":
            raise ValueError("simulated E2E upload failure")
        return orig_finalize(self)

    http_protocol._UploadState.finalize = _e2e_finalize  # type: ignore[method-assign]

    web_port = _free_port()
    token = str(args.token or "").strip() or "e2e-stayy-test-token-2026"
    host_label = str(args.host_label or "").strip()
    allow_origins = [o.strip() for o in (args.allow_origins or "").split(",") if o.strip()]

    cfg = BridgeConfig(
        agy_executable=sys.executable,
        agy_workspace=ws_dir,
        agy_model="gemini-e2e",
        agy_effort="",
        agy_timeout_seconds=30,
        progress_notice_delay_seconds=0,
        log_level="WARNING",
        web_pwa_enabled=True,
        web_pwa_host="127.0.0.1",
        web_pwa_port=web_port,
        web_access_token=token,
        host_label=host_label,
        allowed_origins=tuple(allow_origins),
        remote_desktop_enabled=True,
        remote_task_runner_enabled=bool(getattr(args, "enable_task_runner", False)),
        remote_git_write_enabled=bool(getattr(args, "enable_git_write", False)),
        remote_terminal_enabled=bool(getattr(args, "enable_terminal", False)),
        agy_prewarm=False,
    )

    env_path = tmp_root / ".env.e2e"
    env_path.write_text(f"WEB_ACCESS_TOKEN={token}\n", encoding="utf-8")
    runtime_dir = tmp_root / "runtime"
    desktop_inputs: list[dict[str, Any]] = []

    def _desk_input(act: str, xr: float, yr: float, key: str = "", text: str = "", **_kw: Any) -> tuple[bool, str]:
        desktop_inputs.append({"action": act, "xr": xr, "yr": yr, "key": key, "text": text})
        return True, "ok"

    static_dir = Path(args.static_dir).resolve()
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        token,
        env_path=env_path,
        runtime_dir=runtime_dir,
        admin_secret="e2e-admin-secret",
        ide_store_dir=tmp_root / "ide_store",
        cli_store_dir=tmp_root / "cli_store",
        codex_store_dir=tmp_root / "codex_store",
        dsh_store_dir=tmp_root / "dsh_store",
        workbuddy_store_dir=tmp_root / "wb_store",
        copilot_store_dir=tmp_root / "copilot_store",
        api_sessions_dir=tmp_root / "api_sessions",
        local_app_data=tmp_root / "local_appdata",
        ecosystem_project_dir=ws_dir,
        continuation_map_path=tmp_root / "continuation_map.json",
        desktop_input_handler=_desk_input,
        pc_system_inspector=lambda _w: {"ok": True, "cpu_pct": 12.5, "mem_pct": 42.0},
        static_dir=static_dir,
        task_runner_config_path=trusted_tasks_path,
    )
    srv._pc_window_sender = None
    srv._screen_capturer = lambda *_a, **_kw: desk_img
    srv._cursor_reader = lambda **_kw: {"screen_w": 1280, "screen_h": 800, "x_ratio": 0.5, "y_ratio": 0.5}
    srv._active_slot = "default-chat"
    srv._slot_meta["default-chat"] = {"store": "cli", "title": "E2E 会话"}

    stop_ev = asyncio.Event()

    async def _handle_control(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await reader.readuntil(b"\r\n\r\n")
            lines = raw_head.decode("latin-1").split("\r\n")
            parts = lines[0].split(" ")
            method = parts[0].upper() if parts else "GET"
            req_path = parts[1] if len(parts) > 1 else "/"
            cl = 0
            for ln in lines[1:]:
                if ln.lower().startswith("content-length:"):
                    cl = int(ln.split(":", 1)[1].strip() or "0")
            body = await reader.readexactly(cl) if cl > 0 else b""
            req_json = json.loads(body.decode("utf-8")) if body else {}

            resp_obj: dict[str, Any] = {"ok": True}
            status = 200

            if method == "POST" and req_path == "/__e2e/push-incremental":
                slot = srv._active_slot
                hist = list(srv._slot_history.get(slot, []))
                next_idx = len(hist) + 1
                extra_msg = {
                    "id": str(req_json.get("msg_id") or f"e2e-inc-{next_idx}"),
                    "role": "assistant",
                    "text": str(req_json.get("text") or f"增量同步新增回复 #{next_idx}"),
                }
                hist.append(extra_msg)
                srv._slot_history[slot] = hist
                srv._nav_seq += 1
                meta = srv._slot_meta.get(slot, {})
                await srv._broadcast(
                    {
                        "type": "conversation_loaded",
                        "nav_seq": srv._nav_seq,
                        "slot": slot,
                        "conversation_id": meta.get("cid") or f"cli-{slot}",
                        "title": meta.get("title") or "E2E 会话",
                        "store": meta.get("store") or "cli",
                        "running": False,
                        "busy": False,
                        "silent": True,
                        "has_more": False,
                        "total_messages": len(hist),
                        "history": hist,
                    }
                )
                resp_obj["total_messages"] = len(hist)
            elif method == "POST" and req_path == "/__e2e/build-pages":
                target_static = Path(str(req_json.get("static_dir") or static_dir))
                stage_dir = Path(str(req_json.get("stage_dir")))
                tunnel_url = (
                    str(req_json.get("tunnel_url"))
                    if req_json.get("tunnel_url") is not None
                    else f"http://127.0.0.1:{web_port}"
                )
                lan_url = str(req_json.get("lan_url")) if req_json.get("lan_url") is not None else tunnel_url
                named_tunnel_url = str(req_json.get("named_tunnel_url") or "")
                tailscale_url = str(req_json.get("tailscale_url") or "")
                hl = str(req_json.get("host_label") or host_label or "")
                owner = str(req_json.get("owner") or "e2e-owner")
                repo = str(req_json.get("repo") or "stayy")
                env_out, nonce = build_static_pwa_bundle(
                    REPO_ROOT,
                    stage_dir,
                    owner=owner,
                    repo=repo,
                    access_token=token,
                    tunnel_url=tunnel_url,
                    lan_url=lan_url,
                    host_id=srv.auth.host_id,
                    beacon_branch="gh-pages",
                    static_dir=target_static,
                    tailscale_url=tailscale_url,
                    named_tunnel_url=named_tunnel_url,
                    host_label=hl,
                )
                resp_obj.update({"nonce": nonce, "beacon": env_out, "stage_dir": str(stage_dir)})
            elif method == "GET" and req_path == "/__e2e/state":
                git_extra_st: dict[str, Any] = {}
                if sys.platform == "win32":
                    git_extra_st["creationflags"] = desktop_tools.CREATE_NO_WINDOW
                git_head = ""
                git_porcelain = ""
                if (ws_dir / ".git").is_dir():
                    h_res = subprocess.run(
                        ["git", "rev-parse", "--short", "HEAD"],
                        cwd=str(ws_dir),
                        capture_output=True,
                        text=True,
                        **git_extra_st,
                    )
                    if h_res.returncode == 0:
                        git_head = h_res.stdout.strip()
                    p_res = subprocess.run(
                        ["git", "status", "--porcelain=v1"],
                        cwd=str(ws_dir),
                        capture_output=True,
                        text=True,
                        **git_extra_st,
                    )
                    if p_res.returncode == 0:
                        git_porcelain = p_res.stdout.strip()
                resp_obj.update(
                    {
                        "desktop_inputs": desktop_inputs,
                        "history_len": len(srv._slot_history.get(srv._active_slot, [])),
                        "clients": len(srv._clients),
                        "git_head_sha": git_head,
                        "git_status_porcelain": git_porcelain,
                        "hook_triggered": bool((ws_dir / ".git" / "E2E_HOOK_FIRED.flag").exists()),
                    }
                )
            elif method == "POST" and req_path == "/__e2e/shutdown":
                stop_ev.set()
            else:
                status = 404
                resp_obj = {"ok": False, "error": "not_found"}

            resp_bytes = json.dumps(resp_obj, ensure_ascii=False).encode("utf-8")
            reason = "OK" if status == 200 else "Not Found"
            hdr = (
                f"HTTP/1.1 {status} {reason}\r\n"
                "Content-Type: application/json; charset=utf-8\r\n"
                f"Content-Length: {len(resp_bytes)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(hdr + resp_bytes)
            await writer.drain()
        except Exception as exc:
            try:
                err_b = json.dumps({"ok": False, "error": str(exc)}).encode("utf-8")
                writer.write(
                    f"HTTP/1.1 500 Internal Server Error\r\nContent-Length: {len(err_b)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + err_b
                )
                await writer.drain()
            except Exception:
                pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    ctrl_srv = await asyncio.start_server(_handle_control, "127.0.0.1", 0)
    ctrl_port = int(ctrl_srv.sockets[0].getsockname()[1])

    loop = asyncio.get_running_loop()
    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                loop.add_signal_handler(sig, stop_ev.set)
            except (NotImplementedError, RuntimeError):
                pass

    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)

        ready_payload = {
            "ok": True,
            "web_port": web_port,
            "admin_port": srv.admin_port,
            "control_port": ctrl_port,
            "token": token,
            "host_id": srv.auth.host_id,
            "host_label": srv._host_label(),
            "static_dir": str(static_dir),
            "tmp_root": str(tmp_root),
            "inbox_dir": str(inbox_dir),
            "chat_img": str(chat_img),
            "desk_img": str(desk_img),
        }
        print(json.dumps(ready_payload, ensure_ascii=False), flush=True)
        await srv_task
    finally:
        ctrl_srv.close()
        try:
            await asyncio.wait_for(ctrl_srv.wait_closed(), timeout=1.5)
        except Exception:
            pass
        tmp_ctx.cleanup()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--static-dir", required=True)
    parser.add_argument("--allow-origins", default="")
    parser.add_argument("--host-label", default="")
    parser.add_argument("--token", default="")
    parser.add_argument("--enable-task-runner", action="store_true")
    parser.add_argument("--enable-git-write", action="store_true")
    parser.add_argument("--enable-terminal", action="store_true")
    parser.add_argument("--init-git-repo", action="store_true")
    args = parser.parse_args()
    try:
        asyncio.run(_run_server(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
