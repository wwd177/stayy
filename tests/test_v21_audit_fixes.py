"""Comprehensive regression suite covering Stayy V2.1 Bug Audit items #01-#34 (backend & platform)."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import socket
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import websockets

import stayy.desktop_tools as desktop_tools
import stayy.launcher as launcher_mod
from stayy.agents.openai_compat import run_openai_compat_turn
from stayy.agy_session import SessionManager, TurnResult
from stayy.beacon import STATIC_PWA_SW_JS
from stayy.config import BridgeConfig
from stayy.conversations import load_conversation_detail
from stayy.desktop_stream import DesktopLatencyTracker
from stayy.desktop_tools import (
    _normalize_workspace_target,
    create_and_send_antigravity_ide_new_chat,
    get_workspace_file_diff,
    inspect_workspace_git,
    open_new_antigravity_ide_chat_window,
)
from stayy.git_ops import git_commit_staged, git_stage_paths, git_unstage_paths
from stayy.notifier import MultiChannelNotifier, post_sanitized_channel_push
from stayy.platform_adapter import LinuxHeadlessAdapter
from stayy.server.http_protocol import _read_incremental_jsonl_lines, read_ide_live_turn_snapshot
from stayy.setup_wizard import ensure_env_configured, run_doctor
from stayy.task_runner import WhitelistedTaskRunner
from stayy.terminal import ControlledTerminalManager
from stayy.web_pwa import WebPwaServer


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_cfg(tmp_path: Path, workspace: Path | None = None, **overrides: Any) -> BridgeConfig:
    ws = workspace or (tmp_path / "ws")
    ws.mkdir(parents=True, exist_ok=True)
    base: dict[str, Any] = {
        "agy_executable": sys.executable,
        "agy_workspace": ws,
        "agy_model": "gemini-test",
        "agy_effort": "",
        "agy_timeout_seconds": 30,
        "progress_notice_delay_seconds": 0,
        "log_level": "WARNING",
        "web_pwa_enabled": True,
        "web_pwa_host": "127.0.0.1",
        "web_pwa_port": _free_port(),
        "web_access_token": "v21-audit-secret-token-987654",
        "remote_desktop_enabled": False,
        "remote_clipboard_enabled": False,
        "remote_task_runner_enabled": False,
        "remote_git_write_enabled": False,
        "remote_terminal_enabled": False,
        "agy_prewarm": False,
    }
    base.update(overrides)
    return BridgeConfig(**base)


def _git_run(cwd: Path, *args: str) -> str:
    extra: dict[str, Any] = {}
    if sys.platform == "win32":
        extra["creationflags"] = desktop_tools.CREATE_NO_WINDOW
    res = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True, **extra)
    return res.stdout


# ---------------------------------------------------------------------------
# #01: Workspace-bound IDE new-chat routing & legacy mock signature compat
# ---------------------------------------------------------------------------


def test_audit_01_workspace_new_chat_fail_closed_and_mock_compat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws_full, ws_name = _normalize_workspace_target(str(tmp_path / "repo-beta"))
    assert ws_name == "repo-beta"
    assert "repo-beta" in ws_full

    captured_env: dict[str, str] = {}

    def _fake_subproc_run(cmd, env=None, **_kwargs):
        if env:
            captured_env.update({k: v for k, v in env.items() if k.startswith("AGY_TARGET_WS")})
        return SimpleNamespace(
            returncode=1,
            stdout="ERR:电脑端未检测到工作区为「repo-beta」的 Antigravity 窗口，已中止新建\n",
            stderr="",
        )

    if sys.platform == "win32":
        monkeypatch.setattr(desktop_tools.subprocess, "run", _fake_subproc_run)
        ok, msg = open_new_antigravity_ide_chat_window(workspace=str(tmp_path / "repo-beta"))
        assert ok is False
        assert "repo-beta" in msg
        assert base64.b64decode(captured_env["AGY_TARGET_WS_NAME_B64"]).decode("utf-8") == "repo-beta"

    ok_new, cid_new, msg_new = create_and_send_antigravity_ide_new_chat(
        "hello", ide_store_dir=tmp_path / "no_ide", workspace=str(tmp_path / "repo-beta")
    )
    if sys.platform == "win32":
        assert ok_new is False and "repo-beta" in msg_new and cid_new == ""
    else:
        assert ok_new is False and cid_new == ""

    # WebPwaServer legacy 0-arg / 1-arg / workspace-aware opener & sender wrappers
    cfg = _make_cfg(tmp_path)
    calls: list[Any] = []
    srv0 = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        runtime_dir=tmp_path / "rt0",
        pc_window_new_opener=lambda: (calls.append("0arg") or True, "ok0"),
        pc_window_new_sender=lambda p: (calls.append(("1arg", p)) or True, "ok1", "cid1"),
    )
    assert srv0._invoke_pc_window_new_opener("E:\\Work\\B") == (True, "ok0")
    assert srv0._invoke_pc_window_new_sender("hi", "E:\\Work\\B") == (True, "ok1", "cid1")
    assert calls == ["0arg", ("1arg", "hi")]

    calls_ws: list[Any] = []
    srv1 = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        runtime_dir=tmp_path / "rt1",
        pc_window_new_opener=lambda workspace="": (calls_ws.append(("open", workspace)) or True, "okw"),
        pc_window_new_sender=lambda prompt, workspace="": (
            calls_ws.append(("send", prompt, workspace)) or True,
            "oksw",
            "cidw",
        ),
    )
    assert srv1._invoke_pc_window_new_opener("E:\\Work\\B") == (True, "okw")
    assert srv1._invoke_pc_window_new_sender("hi", "E:\\Work\\B") == (True, "oksw", "cidw")
    assert calls_ws == [("open", "E:\\Work\\B"), ("send", "hi", "E:\\Work\\B")]


# ---------------------------------------------------------------------------
# #02, #06, #10, #13, #17, #23, #24: Live WebPwaServer WS & HTTP invariants
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_audit_ws_http_contracts_02_06_10_13_17_23_24(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    api_dir = tmp_path / "api_sessions"
    api_dir.mkdir()
    # Seed a 250-message API session for paginated load_older_history (#13)
    long_cid = "api-long-conv"
    api_sub = api_dir / "deepseek_api"
    api_sub.mkdir(parents=True)
    hist_msgs = [
        {"role": "user" if idx % 2 == 0 else "assistant", "text": f"msg #{idx:03d}"}
        for idx in range(250)
    ]
    (api_sub / f"{long_cid}.json").write_text(
        json.dumps(
            {
                "session_id": long_cid,
                "store": "deepseek_api",
                "title": "Long Paginated History",
                "workspace": str(ws_dir),
                "messages": hist_msgs,
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    cfg = _make_cfg(
        tmp_path,
        workspace=ws_dir,
        remote_desktop_enabled=True,
        remote_terminal_enabled=True,
        deepseek_api_key="sk-test-fake",
    )
    cancel_calls: list[str] = []

    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        runtime_dir=tmp_path / "rt_main",
        api_sessions_dir=api_dir,
        ide_store_dir=tmp_path / "ide_empty",
        cli_store_dir=tmp_path / "cli_empty",
        codex_store_dir=tmp_path / "codex_empty",
        dsh_store_dir=tmp_path / "dsh_empty",
        workbuddy_store_dir=tmp_path / "wb_empty",
        copilot_store_dir=tmp_path / "cop_empty",
        pc_window_canceller=lambda cid: (cancel_calls.append(cid) or False),
    )
    import stayy.server.chat_runtime as chat_rt_mod

    original_inbox = chat_rt_mod.PROJECT_INBOX_DIR
    chat_rt_mod.PROJECT_INBOX_DIR = inbox
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)

        srv2 = WebPwaServer(cfg, SessionManager(cfg), cfg.web_access_token, runtime_dir=tmp_path / "rt_second")
        assert srv._server_boot_id and srv2._server_boot_id
        assert srv._server_boot_id != srv2._server_boot_id  # #06 unique server_boot_id per server instance

        base_http = f"http://127.0.0.1:{cfg.web_pwa_port}"
        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws?token={cfg.web_access_token}"

        async with websockets.connect(ws_url, open_timeout=5) as ws:
            hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
            assert hello["type"] == "hello"
            assert hello["server_boot_id"] == srv._server_boot_id

            # #13: select paginated conversation & load_older_history
            await ws.send(
                json.dumps(
                    {
                        "type": "select_conversation",
                        "conversation_id": long_cid,
                        "store": "deepseek_api",
                        "max_messages": 60,
                    }
                )
            )
            loaded = None
            for _ in range(10):
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if ev.get("type") == "conversation_loaded" and ev.get("conversation_id") == long_cid:
                    loaded = ev
                    break
            assert loaded is not None
            assert loaded["server_boot_id"] == srv._server_boot_id
            assert loaded["window_start"] == 190
            assert loaded["has_more"] is True
            assert len(loaded["history"]) == 60
            assert loaded["history"][0]["text"] == "msg #190"

            await ws.send(
                json.dumps(
                    {
                        "type": "load_older_history",
                        "conversation_id": long_cid,
                        "store": "deepseek_api",
                        "before_index": 190,
                        "max_messages": 60,
                    }
                )
            )
            older = None
            for _ in range(10):
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if ev.get("type") == "older_history_loaded":
                    older = ev
                    break
            assert older is not None
            assert older["window_start"] == 130
            assert len(older["history"]) == 60
            assert older["history"][0]["text"] == "msg #130"
            assert older["history"][-1]["text"] == "msg #189"

            # #02: failed PC IDE cancel sends err toast & does NOT mark reply_id cancelled
            srv._slot_inflight["slot-cancel-fail"] = {
                "msg_id": "reply-fail-02",
                "pc_ide_cid": "ide-cid-fail-02",
            }
            await ws.send(json.dumps({"type": "cancel", "slot": "slot-cancel-fail", "msg_id": "reply-fail-02"}))
            err_toast = None
            for _ in range(10):
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if ev.get("type") == "toast":
                    err_toast = ev
                    break
            assert err_toast is not None and err_toast["level"] == "err"
            assert cancel_calls == ["ide-cid-fail-02"]
            assert "reply-fail-02" not in srv._cancelled_reply_ids

            # #23: term_input on nonexistent term_id emits term_closed(reason="not_found")
            await ws.send(json.dumps({"type": "term_input", "term_id": "gone-term-99", "data": "pwd\n"}))
            term_closed_ev = None
            for _ in range(10):
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if ev.get("type") == "term_closed":
                    term_closed_ev = ev
                    break
            assert term_closed_ev == {"type": "term_closed", "term_id": "gone-term-99", "reason": "not_found"}

            # #10: /model engine scoping
            sess_ide = srv._session_for_slot("slot-ide")
            srv._active_slot = "slot-ide"
            srv._slot_meta["slot-ide"] = {"store": "ide", "cid": "ide-1"}
            await ws.send(json.dumps({"type": "chat", "slot": "slot-ide", "text": "/model claude-4"}))
            ide_reply = None
            for _ in range(10):
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if ev.get("type") == "stream_end" and ev.get("slot") == "slot-ide":
                    ide_reply = ev
                    break
            assert ide_reply is not None and "Antigravity 电脑端窗口" in ide_reply.get("item", {}).get("text", "")

            srv._active_slot = "slot-codex"
            srv._slot_meta["slot-codex"] = {"store": "codex", "cid": "cdx-1"}
            await ws.send(json.dumps({"type": "chat", "slot": "slot-codex", "text": "/model fast"}))
            bad_cdx = None
            for _ in range(10):
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if ev.get("type") == "stream_end" and ev.get("slot") == "slot-codex":
                    bad_cdx = ev
                    break
            assert bad_cdx is not None and "仅适用于独立远程后台 (agy)" in bad_cdx.get("item", {}).get("text", "")

            await ws.send(json.dumps({"type": "chat", "slot": "slot-codex", "text": "/model gpt-5.3-codex"}))
            ok_cdx = None
            for _ in range(10):
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if ev.get("type") == "meta_update" and ev.get("slot") == "slot-codex":
                    ok_cdx = ev
                    break
            assert ok_cdx is not None and ok_cdx["model"] == "Codex (gpt-5.3-codex)"
            assert srv._slot_meta["slot-codex"]["model_override"] == "gpt-5.3-codex"

            # #24: /screen mid-capture capability disable cancels in-flight task & drops stale screenshot
            shot_file = inbox / "inflight_shot.jpg"
            main_loop = asyncio.get_running_loop()

            def _mid_disable_capture(dest_dir: Path, *_a):
                out = dest_dir / "inflight_shot.jpg"
                out.write_bytes(b"fake-jpeg-bytes")
                fut = asyncio.run_coroutine_threadsafe(
                    srv.set_remote_capabilities(remote_desktop=False),
                    main_loop,
                )
                fut.result(timeout=3.0)
                return out

            srv._screen_capturer = _mid_disable_capture
            with pytest.raises(asyncio.CancelledError):
                await srv._handle_slash_command("slot-desk", sess_ide, "/screen", turn_epoch=1)

            # Also verify post-capture lock check unlinks screenshot even if gen incremented without cancelling task
            await srv.set_remote_capabilities(remote_desktop=True)

            def _mid_gen_bump_capture(dest_dir: Path, *_a):
                out = dest_dir / "inflight_shot.jpg"
                out.write_bytes(b"fake-jpeg-bytes")
                with srv._remote_desktop_guard_lock:
                    srv._remote_desktop_gen += 1
                    srv.remote_desktop_enabled = False
                return out

            srv._screen_capturer = _mid_gen_bump_capture
            assert await srv._handle_slash_command("slot-desk", sess_ide, "/screen", turn_epoch=1) is True
            assert not shot_file.exists()

        # #17: cookie login + same-origin check + /api/auth/logout revocation
        def _do_post(url: str, hdrs: dict[str, str]) -> tuple[int, str]:
            req = urllib.request.Request(url, data=b"", headers=hdrs, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return int(resp.status), str(resp.headers.get("Set-Cookie") or "")
            except urllib.error.HTTPError as err:
                return int(err.code), str(err.headers.get("Set-Cookie") or "")

        st_login, cookie_hdr = await asyncio.to_thread(
            _do_post,
            f"{base_http}/api/auth/login",
            {"Authorization": f"Bearer {cfg.web_access_token}", "Origin": base_http},
        )
        assert st_login == 200 and "stayy_session=" in cookie_hdr
        cookie_kv = cookie_hdr.split(";", 1)[0]

        # Cross-origin logout must fail closed (403)
        st_bad, _ = await asyncio.to_thread(
            _do_post,
            f"{base_http}/api/auth/logout",
            {"Cookie": cookie_kv, "Origin": "https://attacker.example"},
        )
        assert st_bad == 403

        # Same-origin logout revokes session cookie & clears it via Max-Age=0
        st_ok, clear_hdr = await asyncio.to_thread(
            _do_post,
            f"{base_http}/api/auth/logout",
            {"Cookie": cookie_kv, "Origin": base_http},
        )
        assert st_ok == 200 and "Max-Age=0" in clear_hdr

        async with websockets.connect(
            f"ws://127.0.0.1:{cfg.web_pwa_port}/ws",
            additional_headers={"Cookie": cookie_kv, "Origin": base_http},
            open_timeout=3,
        ) as ws_rev:
            with pytest.raises(websockets.exceptions.ConnectionClosed) as close_exc:
                await asyncio.wait_for(ws_rev.recv(), timeout=3)
            assert close_exc.value.code == 4001
    finally:
        chat_rt_mod.PROJECT_INBOX_DIR = original_inbox
        stop_ev.set()
        await srv_task


# ---------------------------------------------------------------------------
# #03: Codex CLI partial output + non-zero exit must report ERROR, never OK
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_audit_03_codex_partial_output_then_nonzero_exit_errors(tmp_path: Path) -> None:
    script = tmp_path / "mock_codex_partial_fail.py"
    script.write_text(
        "import json, sys\n"
        "_ = sys.stdin.read()\n"
        "print(json.dumps({'type':'thread.started','thread_id':'cdx-part-1'}), flush=True)\n"
        "print(json.dumps({'type':'item.completed','item':{'type':'agent_message','text':'Partial answer before failure'}}), flush=True)\n"
        "print(json.dumps({'type':'turn.failed','error':{'message':'upstream crash'}}), flush=True)\n"
        "sys.exit(2)\n",
        encoding="utf-8",
    )
    cmd = tmp_path / ("cdx_part.cmd" if sys.platform == "win32" else "cdx_part.sh")
    if sys.platform == "win32":
        cmd.write_text(f'@chcp 65001 >nul\r\n@"{sys.executable}" -X utf8 "{script}" %*\r\n', encoding="utf-8")
    else:
        cmd.write_text(f'#!/bin/sh\nexec "{sys.executable}" -X utf8 "{script}" "$@"\n', encoding="utf-8")
        cmd.chmod(0o755)

    cfg = _make_cfg(tmp_path)
    srv = WebPwaServer(cfg, SessionManager(cfg), cfg.web_access_token, runtime_dir=tmp_path / "rt", codex_cli_path=cmd)
    deltas: list[str] = []

    async def _on_delta(d: str) -> None:
        deltas.append(d)

    async def _noop(_s: str) -> None:
        return None

    res = await srv._try_run_codex_cli_turn(
        chat_slot="s1",
        codex_cid="",
        workspace=cfg.agy_workspace,
        prompt_text="trigger partial fail",
        reply_id="r1",
        on_delta=_on_delta,
        on_tool=_noop,
        on_status=_noop,
    )
    assert isinstance(res, TurnResult)
    assert res.status == "ERROR"
    assert "Partial answer before failure" in res.response


# ---------------------------------------------------------------------------
# #07 & #19: Git subdir commit fail-closed + >200 dirty files stage/unstage
# ---------------------------------------------------------------------------


def test_audit_07_19_git_subdir_isolation_and_unbounded_stage(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    sub = repo / "subpkg"
    other = repo / "other"
    sub.mkdir(parents=True)
    other.mkdir(parents=True)
    _git_run(repo, "init")
    _git_run(repo, "config", "user.name", "Audit Test")
    _git_run(repo, "config", "user.email", "audit@stayy.local")
    (other / "outside.txt").write_text("v1\n", encoding="utf-8")
    (sub / "inside.txt").write_text("v1\n", encoding="utf-8")
    _git_run(repo, "add", ".")
    _git_run(repo, "commit", "-m", "init")

    rt = tmp_path / "rt"
    # #07: staging outside file in parent repo must block git_commit_staged in subpkg
    (other / "outside.txt").write_text("v2\n", encoding="utf-8")
    (sub / "inside.txt").write_text("v2\n", encoding="utf-8")
    _git_run(repo, "add", "other/outside.txt")
    st_in = git_stage_paths(sub, ["inside.txt"], runtime_dir=rt)
    assert st_in["ok"] is True
    cm_res = git_commit_staged(sub, "sub change", runtime_dir=rt)
    assert cm_res["ok"] is False
    assert cm_res["error_code"] == "out_of_workspace_staged_file"

    # Unstage outside file and test >200 dirty files (#19)
    _git_run(repo, "reset", "HEAD", "--", "other/outside.txt", "subpkg/inside.txt")
    for idx in range(210):
        (sub / f"extra_{idx:03d}.txt").write_text(f"{idx}\n", encoding="utf-8")

    insp = inspect_workspace_git(sub)
    assert insp["truncated"] is True
    assert len(insp["changes"]) <= 200

    all_stage = git_stage_paths(sub, stage_all=True, runtime_dir=rt)
    assert all_stage["ok"] is True
    staged_lines = [ln for ln in _git_run(repo, "diff", "--cached", "--name-only").splitlines() if ln.strip()]
    assert len(staged_lines) >= 210

    all_unstage = git_unstage_paths(sub, unstage_all=True, runtime_dir=rt)
    assert all_unstage["ok"] is True
    staged_after = [ln for ln in _git_run(repo, "diff", "--cached", "--name-only").splitlines() if ln.strip()]
    assert staged_after == []


# ---------------------------------------------------------------------------
# #08 & #09: OpenAI-compat multimodal attachments + SSE premature EOF guard
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_audit_08_09_openai_compat_attachments_and_truncated_sse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen_bodies: list[dict[str, Any]] = []
    mode = {"complete": False}

    async def _handle_api(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raw_head = await reader.readuntil(b"\r\n\r\n")
        cl = 0
        for ln in raw_head.decode("latin-1").split("\r\n")[1:]:
            if ln.lower().startswith("content-length:"):
                cl = int(ln.split(":", 1)[1].strip() or "0")
        body = await reader.readexactly(cl) if cl > 0 else b"{}"
        seen_bodies.append(json.loads(body.decode("utf-8")))

        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n")
        writer.write(
            b'data: {"choices":[{"delta":{"content":"Halfway answer"}}]}\n\n'
        )
        if mode["complete"]:
            writer.write(
                b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n'
            )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    api_srv = await asyncio.start_server(_handle_api, "127.0.0.1", 0)
    api_port = int(api_srv.sockets[0].getsockname()[1])

    img_file = tmp_path / "shot.png"
    img_file.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
    txt_file = tmp_path / "notes.txt"
    txt_file.write_text("small utf8 note content", encoding="utf-8")
    rt_dir = tmp_path / "api_rt"
    rt_dir.mkdir(parents=True, exist_ok=True)

    try:
        attachments = [
            {"path": str(img_file), "name": "shot.png", "size": img_file.stat().st_size, "is_image": True},
            {"path": str(txt_file), "name": "notes.txt", "size": txt_file.stat().st_size, "is_image": False},
        ]
        # #09: truncated SSE stream (EOF without finish_reason / [DONE]) must fail & NOT save
        res_trunc = await run_openai_compat_turn(
            store="ollama",
            base_url=f"http://127.0.0.1:{api_port}/v1",
            api_key="",
            model="qwen2.5",
            prompt="Inspect these",
            workspace=str(tmp_path),
            session_id="s-oai",
            attachments=attachments,
            runtime_dir=rt_dir,
            allow_local_ports=(api_port,),
        )
        assert res_trunc.ok is False
        assert list(rt_dir.rglob("*.json")) == []

        # #08: payload embeds data URL + inlined text WITHOUT leaking host paths
        sent_user_msg = seen_bodies[0]["messages"][-1]["content"]
        assert isinstance(sent_user_msg, list)
        dumped_req = json.dumps(sent_user_msg, ensure_ascii=False)
        assert "data:image/png;base64," in dumped_req
        assert "small utf8 note content" in dumped_req
        assert str(img_file) not in dumped_req and str(txt_file) not in dumped_req

        # Complete stream saves WITHOUT base64 blobs
        mode["complete"] = True
        res_ok = await run_openai_compat_turn(
            store="ollama",
            base_url=f"http://127.0.0.1:{api_port}/v1",
            api_key="",
            model="qwen2.5",
            prompt="Inspect again",
            workspace=str(tmp_path),
            session_id="s-oai",
            attachments=attachments,
            runtime_dir=rt_dir,
            allow_local_ports=(api_port,),
        )
        assert res_ok.ok is True
        saved_files = list(rt_dir.rglob("*.json"))
        assert saved_files
        saved_txt = saved_files[0].read_text(encoding="utf-8")
        assert "data:image/png;base64," not in saved_txt
    finally:
        api_srv.close()
        await api_srv.wait_closed()


# ---------------------------------------------------------------------------
# #14, #20, #25, #27: Incremental JSONL, bounded diff, latency, notifier
# ---------------------------------------------------------------------------


def test_audit_14_incremental_jsonl_partial_line_and_truncate(tmp_path: Path) -> None:
    ide_dir = tmp_path / "ide_store"
    logs_dir = ide_dir / "brain" / "cid-14" / ".system_generated" / "logs"
    logs_dir.mkdir(parents=True)
    tfile = logs_dir / "transcript.jsonl"
    tfile.write_text(
        json.dumps({"type": "USER_INPUT", "content": "hello"}) + "\n",
        encoding="utf-8",
    )
    cursor: dict[str, Any] = {}
    snap1 = read_ide_live_turn_snapshot(ide_dir, "cid-14", baseline_lines=0, cursor_state=cursor)
    assert snap1["total_lines"] == 1
    assert snap1["saw_user_input"] is True

    # Append a half-written JSON line without newline -> must not crash or corrupt offset
    with tfile.open("ab") as fh:
        fh.write(b'{"type":"PLANNER_RESPONSE","content":"part')
    snap_half = read_ide_live_turn_snapshot(ide_dir, "cid-14", baseline_lines=0, cursor_state=cursor)
    assert snap_half["saw_user_input"] is True

    # Complete the line cleanly
    with tfile.open("ab") as fh:
        fh.write(b'ial ok"}\n')
    snap_done = read_ide_live_turn_snapshot(ide_dir, "cid-14", baseline_lines=0, cursor_state=cursor)
    assert snap_done["total_lines"] == 2
    assert snap_done["text"] == "partial ok"

    # Truncate & rewrite smaller -> cursor detects shrink and resets cleanly
    tfile.write_text(
        json.dumps({"type": "USER_INPUT", "content": "again"})
        + "\n"
        + json.dumps({"type": "PLANNER_RESPONSE", "content": "reset ok"})
        + "\n",
        encoding="utf-8",
    )
    snap_reset = read_ide_live_turn_snapshot(ide_dir, "cid-14", baseline_lines=0, cursor_state=cursor)
    assert snap_reset["total_lines"] == 2
    assert snap_reset["text"] == "reset ok"


def test_audit_20_25_27_diff_latency_and_notifier_business_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _git_run(tmp_path, "init")
    # #20: binary NUL untracked guard + bounded large diff
    (tmp_path / "bin.dat").write_bytes(b"\x89PNG\x00\x01\x02")
    res_bin = get_workspace_file_diff(tmp_path, "bin.dat")
    assert "二进制" in str(res_bin.get("diff", ""))

    (tmp_path / "big.txt").write_text("X" * 80000, encoding="utf-8")
    res_big = get_workspace_file_diff(tmp_path, "big.txt", max_chars=1500)
    assert res_big["ok"] is True
    assert "截断" in res_big["diff"]
    assert len(res_big["diff"]) <= 2200

    # #25: e2e does not double-count client_render_ms
    tracker = DesktopLatencyTracker()
    e2e = tracker.record_ack(sent_ms=1000.0, client_render_ms=45.0, now_ms=1125.0)
    assert e2e is not None and abs(e2e - 125.0) < 1e-6

    # #27: HTTP 200 business error codes fail closed & do NOT poison dedup cache
    monkeypatch.setattr(
        "stayy.notifier.socket.getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )

    def _make_fake_resp(body_bytes: bytes):
        class _R:
            status = 200

            def read(self, _n: int = -1) -> bytes:
                return body_bytes

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

        return _R()

    class _FailOpener:
        def __init__(self, body: bytes) -> None:
            self._body = body

        def open(self, _req, timeout: float = 6.0):
            return _make_fake_resp(self._body)

    for ch, url, body in (
        ("feishu", "https://open.feishu.cn/open-apis/bot/v2/hook/sec123", b'{"code": 19001, "msg": "bad"}'),
        ("wecom", "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=sec123", b'{"errcode": 93000, "errmsg": "bad"}'),
        ("telegram", "https://api.telegram.org/bot123:SEC/sendMessage", b'{"ok": false, "description": "bad"}'),
        ("bark", "https://api.day.app/SEC123456/", b'{"code": 400, "message": "bad"}'),
    ):
        ok_p, msg_p = post_sanitized_channel_push(
            ch, url, chat_id="99", opener_factory=lambda *_a, b=body: _FailOpener(b)
        )
        assert ok_p is False, f"{ch} should fail on business error body"
        assert "SEC" not in msg_p and "sec123" not in msg_p

    # MultiChannelNotifier retry: failed push must NOT insert key into dedup map
    send_attempts = {"count": 0}

    def _flaky_post(channel: str, *_a, **_kw):
        send_attempts["count"] += 1
        if send_attempts["count"] == 1:
            return (False, "feishu 19001")
        return (True, "ok")

    mcn = MultiChannelNotifier(
        feishu_webhook_url="https://open.feishu.cn/open-apis/bot/v2/hook/abc",
        cooldown_seconds=5.0,
        sender_fn=_flaky_post,
    )
    ok1, _ = mcn.notify_for_events(["ev-1"], now_mono=10.0)
    assert ok1 is False
    ok2, _ = mcn.notify_for_events(["ev-1"], now_mono=16.0)
    assert ok2 is True and send_attempts["count"] == 2


# ---------------------------------------------------------------------------
# #21 & #22: Concurrency reservation + mid-open terminal revocation cleanup
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_audit_21_22_concurrency_reservation_and_terminal_revoke_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_tasks = tmp_path / "tasks.json"
    cfg_tasks.write_text(
        json.dumps(
            {
                "version": 1,
                "tasks": [
                    {
                        "id": "sleepy",
                        "label": "Sleepy",
                        "argv": [sys.executable, "-c", "import time; time.sleep(5)"],
                        "timeout_sec": 15,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    runner = WhitelistedTaskRunner(project_dir=tmp_path, config_path=cfg_tasks, max_concurrent=1)
    ok_a, res_a = await runner.start_task(workspace=tmp_path, task_id="sleepy", owner_ws="wsA")
    assert ok_a is True
    try:
        ok_b, res_b = await runner.start_task(workspace=tmp_path, task_id="sleepy", owner_ws="wsA")
        assert ok_b is False
        assert runner._starting_count == 0
    finally:
        await runner.cancel_all(reason="test_done")

    # #22: mid-startup revocation or on_started error must terminate PTY & leave 0 leaked sessions
    import stayy.terminal as term_mod

    disposed: list[str] = []

    class _FakePty:
        pid = 999999
        job_attached = True

        def write_bytes(self, _d: bytes) -> None:
            return None

        def read_chunk_blocking(self, _n: int = 4096) -> bytes:
            return b""

        def wait_exit_code(self) -> int:
            return 0

        def resize(self, _c: int, _r: int) -> None:
            return None

        def close_read_end(self) -> None:
            disposed.append("close_read")

        def terminate_and_close(self) -> None:
            disposed.append("terminate")

    monkeypatch.setattr(term_mod, "_PtyBackend", lambda *_a: _FakePty())

    tmgr = ControlledTerminalManager(max_sessions=2)
    checks = {"n": 0}

    def _revoke_mid_open() -> bool:
        checks["n"] += 1
        return checks["n"] == 1

    ok_rev, info_rev = await tmgr.open_session(
        workspace=tmp_path,
        owner_ws="ws1",
        owner_sid="sid1",
        still_authorized=_revoke_mid_open,
    )
    assert ok_rev is False
    assert "terminate" in disposed and "close_read" in disposed
    assert len(tmgr._sessions) == 0 and tmgr._starting_count == 0

    disposed.clear()

    async def _boom_started(_info: dict[str, Any]) -> None:
        raise RuntimeError("ws dropped mid-start")

    with pytest.raises(RuntimeError, match="ws dropped mid-start"):
        await tmgr.open_session(
            workspace=tmp_path,
            owner_ws="ws2",
            owner_sid="sid2",
            still_authorized=lambda: True,
            on_started=_boom_started,
        )
    assert "terminate" in disposed
    assert tmgr.active_count_for("ws2", "sid2") == 0 and tmgr._starting_count == 0


# ---------------------------------------------------------------------------
# #28-#34: Launcher scoping, bundle entry, scripts, wizard, Linux /proc, tray
# ---------------------------------------------------------------------------


def test_audit_28_to_34_launcher_scripts_wizard_linux_ports_and_tray(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo_root = Path(__file__).resolve().parents[1]

    # #28: PS query AST valid & prefix-safe boundary checks
    ps_src = launcher_mod._build_external_server_query_ps(
        target_port=8766, project_dir=Path(r"F:\Projects\stayy")
    )
    assert "--run-server" in ps_src and "stayy.main" in ps_src and "stayy.launcher" in ps_src
    assert "pidPorts" in ps_src and "childPortsByParent" in ps_src
    if sys.platform == "win32":
        chk_p = tmp_path / "ext_q.ps1"
        chk_p.write_text(ps_src, encoding="utf-8")
        res = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-Command",
                f"$e = $null; $t = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('{chk_p}', [ref]$t, [ref]$e); "
                "if ($e -and $e.Count -gt 0) { exit 1 }",
            ],
            capture_output=True,
            timeout=15,
        )
        assert res.returncode == 0

    # #29: bundle entrypoint exists & --run-server bypasses GUI mutex
    entry_file = repo_root / "scripts" / "stayy_bundle_entry.py"
    assert entry_file.is_file()
    assert "from stayy.launcher import main" in entry_file.read_text(encoding="utf-8")

    dispatched_argv: list[Any] = []
    import stayy.main as stayy_main_mod

    monkeypatch.setattr(stayy_main_mod, "main", lambda argv=None: dispatched_argv.append(argv))
    monkeypatch.setattr(
        launcher_mod,
        "acquire_single_instance_mutex",
        lambda *_a: (_ for _ in ()).throw(AssertionError("GUI mutex must not be acquired for --run-server")),
    )
    monkeypatch.setattr(sys, "argv", ["Stayy.exe", "--run-server", "--port", "8799"])
    launcher_mod.main()
    assert dispatched_argv == [["--port", "8799"]]

    # #29 & #30: PS scripts enforce Invoke-Checked / $LASTEXITCODE
    build_ps = (repo_root / "scripts" / "build_windows_bundle.ps1").read_text(encoding="utf-8")
    inst_ps = (repo_root / "scripts" / "install_windows.ps1").read_text(encoding="utf-8")
    assert "stayy_bundle_entry.py" in build_ps and "--hidden-import" in build_ps and "stayy.main" in build_ps
    assert "$LASTEXITCODE" in build_ps and "$LASTEXITCODE" in inst_ps

    # #31 & #32: setup_wizard preserves custom prompt path & supports headless mode
    env_p = tmp_path / ".env"
    env_p.write_text("AGY_SYSTEM_PROMPT_FILE=prompts/custom_user.md\nSTAYY_HEADLESS=false\n", encoding="utf-8")
    ensure_env_configured(tmp_path, headless=True)
    env_txt = env_p.read_text(encoding="utf-8")
    assert "AGY_SYSTEM_PROMPT_FILE=prompts/custom_user.md" in env_txt
    assert "STAYY_HEADLESS=true" in env_txt
    doc = run_doctor(
        tmp_path,
        ide_store_dir=tmp_path / "no_ide",
        codex_store_dir=tmp_path / "no_cdx",
        headless=True,
    )
    backend_chk = next(c for c in doc["checks"] if c["name"] == "local_ai_backends")
    assert backend_chk["ok"] is True

    # #33: LinuxHeadlessAdapter parses /proc memory, load, and TCP listening ports; WebPwaServer wires it
    fake_proc = tmp_path / "proc"
    (fake_proc / "net").mkdir(parents=True)
    (fake_proc / "meminfo").write_text("MemTotal:        8000000 kB\nMemAvailable:    2000000 kB\n", encoding="utf-8")
    (fake_proc / "loadavg").write_text("1.50 1.20 1.00 1/120 4321\n", encoding="utf-8")
    # 0100007F:223E => 127.0.0.1:8766 in little-endian Linux hex
    (fake_proc / "net" / "tcp").write_text(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 0100007F:223E 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 123456 1 0 0 0\n",
        encoding="utf-8",
    )
    (fake_proc / "4321" / "fd").mkdir(parents=True)
    (fake_proc / "4321" / "comm").write_text("python3\n", encoding="utf-8")
    fake_fd = fake_proc / "4321" / "fd" / "3"
    fake_fd.write_text("", encoding="utf-8")
    monkeypatch.setattr(os, "readlink", lambda p: "socket:[123456]" if Path(p) == fake_fd else "")

    linux = LinuxHeadlessAdapter()
    metrics = linux.system_metrics(tmp_path, proc_root=fake_proc)
    assert metrics["ram_pct"] == 75.0
    assert metrics["disk_total_gb"] > 0.0
    assert metrics["charging"] is None
    assert {"port": 8766, "pid": 4321, "process": "python3", "addr": "127.0.0.1"} in metrics["ports"]

    headless_cfg = _make_cfg(tmp_path, headless=True)
    headless_srv = WebPwaServer(headless_cfg, SessionManager(headless_cfg), headless_cfg.web_access_token, runtime_dir=tmp_path / "rt_hl")
    assert isinstance(headless_srv._platform, LinuxHeadlessAdapter)

    # #18: static PWA SW keeps immutable versioned shell cache and never calls c.put in fetch handler
    assert "c.put(" not in STATIC_PWA_SW_JS

    # #34: LauncherApp tray lifecycle & minimize/restore behavior
    app = launcher_mod.LauncherApp.__new__(launcher_mod.LauncherApp)
    app.settings = SimpleNamespace(host_label="DevPC", web_pwa_port=8766, public_base_url="")
    app._tray = None
    app._closing = False
    app._port_conflict = False
    app._server_external = False
    app._tunnel_started_mono = 0.0
    app._tunnel_config_error = ""
    root_calls: list[str] = []

    class _FakeRoot:
        def withdraw(self):
            root_calls.append("withdraw")

        def iconify(self):
            root_calls.append("iconify")

        def deiconify(self):
            root_calls.append("deiconify")

        def state(self, *_a):
            return "normal"

        def lift(self):
            root_calls.append("lift")

        def focus_force(self):
            root_calls.append("focus_force")

    app.root = _FakeRoot()

    class _FakeTray:
        def __init__(self, **_kw):
            self._active = False
            self.running_states: list[bool] = []

        @staticmethod
        def is_supported() -> bool:
            return True

        def start(self) -> bool:
            self._active = True
            return True

        def set_service_running(self, r: bool) -> None:
            self.running_states.append(r)

    monkeypatch.setattr(launcher_mod, "WindowsTrayController", _FakeTray)
    app._init_tray()
    assert app._tray is not None
    app._minimize_to_tray()
    assert root_calls == ["withdraw"]
    app._restore_from_tray()
    assert "deiconify" in root_calls and "lift" in root_calls
    app._tray._active = False
    root_calls.clear()
    app._minimize_to_tray()
    assert root_calls == ["iconify"]
