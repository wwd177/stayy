from __future__ import annotations

import asyncio
import json
import socket
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import websockets

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import stayy.agents.cli_adapters as cli_adapters  # noqa: E402
import stayy.conversations as conversations  # noqa: E402
import stayy.launcher as launcher  # noqa: E402
from stayy.agy_session import SessionManager  # noqa: E402
from stayy.config import BridgeConfig  # noqa: E402
from stayy.desktop_tools import is_safe_outbound_file, is_sensitive_path  # noqa: E402
from stayy.ecosystem.ai_cleaner import AiCleanerService  # noqa: E402
from stayy.server.http_protocol import _ALLOWED_POST_COMPAT_PATHS  # noqa: E402
from stayy.web_pwa import WebPwaServer  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_cfg(tmp_path: Path, *, workspace: Path) -> BridgeConfig:
    port = _free_port()
    return BridgeConfig(
        agy_executable=sys.executable,
        agy_workspace=workspace,
        web_access_token="v24-deep-audit-token-1234567890",
        web_pwa_port=port,
        web_pwa_host="127.0.0.1",
        user_memory_file=tmp_path / "memory" / "MEMORY.md",
        allowed_origins=(f"http://127.0.0.1:{port}",),
        remote_desktop_enabled=True,
        remote_terminal_enabled=False,
        remote_task_runner_enabled=False,
        remote_git_write_enabled=False,
        stayy_allow_agent_write=False,
        beacon_enabled=False,
        stayy_frontend_v2=True,
    )


def test_b_p1_3_runtime_auth_artifacts_blocked_as_sensitive(tmp_path: Path) -> None:
    """B-P1-3: .runtime/auth_state.json, .auth_epoch_hwm, audit.jsonl, and .continuation_map.json must fail closed."""
    rt_dir = tmp_path / ".runtime"
    rt_dir.mkdir(parents=True)
    for rel in (
        ".runtime/auth_state.json",
        ".runtime/.auth_epoch_hwm",
        ".runtime/.auth_state.initialized",
        ".runtime/.auth_rotation_pending",
        ".runtime/audit.jsonl",
        ".continuation_map.json",
    ):
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text('{"secret":"nope"}', encoding="utf-8")
        assert is_sensitive_path(target) is True, f"expected sensitive: {rel}"
        assert is_safe_outbound_file(target) is False, f"expected blocked outbound: {rel}"


def test_b_p1_4_launcher_takeover_refuses_foreign_stayy_and_query_requires_proj_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """B-P1-4: takeover=True must verify gateway identity BEFORE stopping external processes, and PS query must scope by projDir."""
    script = launcher._build_external_server_query_ps(target_port=8766, project_dir=tmp_path)
    # `$projDir` gate must reject non-matching projects BEFORE any port match branch executes
    proj_gate_idx = script.find("if (-not $matchesProj) { return $false }")
    port_filter_idx = script.find("if ($pidPorts.ContainsKey($pId))")
    assert proj_gate_idx != -1 and port_filter_idx != -1
    assert proj_gate_idx < port_filter_idx

    stop_calls: list[bool] = []
    status_msgs: list[str] = []

    fake_ui = SimpleNamespace(
        _desired_running=False,
        _keep_awake_var=SimpleNamespace(get=lambda: False),
        _auto_restart_timestamps=[],
        settings=SimpleNamespace(web_pwa_port=8766, beacon_enabled=False),
        _ios_pages_url="",
        _beacon_state="disabled",
        _host_id="local-host-id",
        _port_conflict=False,
        _refresh_beacon_target_from_settings=lambda: None,
        _post_ui=lambda fn: None,
        _render_inline_qr=lambda: None,
        _refresh_conv_stats_bg=lambda: None,
        _local_probe_host=lambda: "127.0.0.1",
        _enqueue_log=lambda src, msg, level="info": status_msgs.append(str(msg)),
        _refresh_status_views=lambda: None,
        _stop_all_internal=lambda include_external=False: stop_calls.append(bool(include_external)),
    )
    monkeypatch.setattr(launcher, "load_settings", lambda: fake_ui.settings)
    monkeypatch.setattr(
        launcher,
        "probe_stayy_gateway_identity",
        lambda *_a, **_kw: "foreign_stayy",
    )

    launcher.LauncherApp._start_all_worker(fake_ui, takeover=True)
    assert fake_ui._port_conflict is True
    assert stop_calls == [], "takeover=True must NOT stop external processes when port belongs to foreign_stayy"
    assert any("拒绝接管" in m or "占用" in m for m in status_msgs)


def test_b_p2_9_auto_store_forwards_before_index(tmp_path: Path) -> None:
    """B-P2-9: load_conversation_detail(store='auto', before_index=...) must forward before_index to paginated stores."""
    api_dir = tmp_path / "api_sessions"
    sub = api_dir / "deepseek_api"
    sub.mkdir(parents=True)
    cid = "auto-page-conv"
    msgs = [{"role": "user" if i % 2 == 0 else "assistant", "text": f"line-{i:03d}"} for i in range(120)]
    (sub / f"{cid}.json").write_text(
        json.dumps({"session_id": cid, "store": "deepseek_api", "title": "Auto Page", "messages": msgs}),
        encoding="utf-8",
    )

    page = conversations.load_conversation_detail(
        cid,
        store="auto",
        max_messages=30,
        before_index=90,
        ide_dir=tmp_path / "ide_empty",
        cli_dir=tmp_path / "cli_empty",
        codex_dir=tmp_path / "codex_empty",
        dsh_dir=tmp_path / "dsh_empty",
        workbuddy_dir=tmp_path / "wb_empty",
        copilot_dir=tmp_path / "cop_empty",
        api_sessions_dir=api_dir,
    )
    assert page is not None
    assert page.window_start == 60
    assert page.has_more is True
    assert len(page.messages) == 30
    assert page.messages[0].text == "line-060"
    assert page.messages[-1].text == "line-089"


def test_b_p2_10_logout_in_allowed_post_compat_paths() -> None:
    """B-P2-10: /api/auth/logout must be listed in _ALLOWED_POST_COMPAT_PATHS."""
    assert "/api/auth/logout" in _ALLOWED_POST_COMPAT_PATHS


@pytest.mark.asyncio
async def test_b_p2_11_cli_adapter_cancel_kills_subprocess_cleanly(tmp_path: Path) -> None:
    """B-P2-11: Cancelling run_cli_agent_turn via asyncio.CancelledError must terminate the child process instead of leaking it."""
    sleeper = tmp_path / "slow_dsh.py"
    sleeper.write_text("import sys, time\n_ = sys.stdin.read()\ntime.sleep(30)\n", encoding="utf-8")

    orig_exec = asyncio.create_subprocess_exec
    spawned: list[asyncio.subprocess.Process] = []

    async def _wrapped_exec(*args: Any, **kwargs: Any):
        proc = await orig_exec(sys.executable, str(sleeper), **kwargs)
        spawned.append(proc)
        return proc

    asyncio.create_subprocess_exec = _wrapped_exec  # type: ignore[assignment]
    try:
        task = asyncio.create_task(
            cli_adapters.run_cli_agent_turn(
                store="dsh",
                install_info={"mode": "electron_node", "exe": sys.executable, "cli_js": str(sleeper)},
                prompt="hello",
                workspace=tmp_path,
                timeout_sec=25.0,
            )
        )
        for _ in range(40):
            if spawned:
                break
            await asyncio.sleep(0.05)
        assert len(spawned) == 1
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.2)
        assert spawned[0].returncode is not None, "child process must be terminated on CancelledError"
    finally:
        asyncio.create_subprocess_exec = orig_exec  # type: ignore[assignment]


@pytest.mark.asyncio
async def test_e_p1_1_ai_cleaner_disconnect_cancels_only_owner_ws_plan(tmp_path: Path) -> None:
    """E-P1-1: cancel_plans_for_ws(ws_a) cancels ws_a's active plan without touching ws_b's plan."""
    svc = AiCleanerService(project_dir=tmp_path, isolated_test=True)

    class _FakeJob:
        def __init__(self) -> None:
            self.terminated = False

        def terminate(self, *, pid_fallback: int = 0) -> None:
            self.terminated = True

    class _FakeProc:
        def __init__(self) -> None:
            self.pid = 0
            self.stdin = None
            self.returncode: int | None = None

        async def wait(self) -> int:
            self.returncode = -9
            return -9

    ws_a = object()
    ws_b = object()
    job_a = _FakeJob()
    proc_a = _FakeProc()
    svc._busy_kind = "plan"
    svc._pending_plan = {
        "plan_id": "plan-a",
        "owner_ws": ws_a,
        "state": "READY",
        "proc": proc_a,
        "job": job_a,
        "stderr_task": None,
        "expires_mono": time.monotonic() + 90.0,
    }
    # Cancelling ws_b must NOT touch ws_a's plan
    await svc.cancel_plans_for_ws(ws_b, reason="client_disconnected")
    assert svc._pending_plan is not None
    assert svc._busy_kind == "plan"
    assert job_a.terminated is False

    # Cancelling ws_a must terminate & clear ws_a's plan
    await svc.cancel_plans_for_ws(ws_a, reason="client_disconnected")
    assert svc._pending_plan is None
    assert svc._busy_kind == ""
    assert job_a.terminated is True


@pytest.mark.asyncio
async def test_ws_v24_contracts_hello_pagination_cancel_queue_logout_and_lock_safety(
    tmp_path: Path,
) -> None:
    """End-to-end WS/HTTP regression covering B-P1-1, B-P1-2, B-P2-6, B-P2-7, B-P2-8, and E-P1-4."""
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    api_dir = tmp_path / "api_sessions"
    sub = api_dir / "deepseek_api"
    sub.mkdir(parents=True)
    cid = "paginated-hello-conv"
    msgs = [{"role": "user" if i % 2 == 0 else "assistant", "text": f"hello-msg-{i:03d}"} for i in range(120)]
    (sub / f"{cid}.json").write_text(
        json.dumps({"session_id": cid, "store": "deepseek_api", "title": "Hello Page", "messages": msgs}),
        encoding="utf-8",
    )

    cfg = _make_cfg(tmp_path, workspace=ws_dir)
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        runtime_dir=tmp_path / "rt",
        api_sessions_dir=api_dir,
        ide_store_dir=tmp_path / "ide_empty",
        cli_store_dir=tmp_path / "cli_empty",
        codex_store_dir=tmp_path / "codex_empty",
        dsh_store_dir=tmp_path / "dsh_empty",
        workbuddy_store_dir=tmp_path / "wb_empty",
        copilot_store_dir=tmp_path / "cop_empty",
    )

    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)

        base_http = f"http://127.0.0.1:{cfg.web_pwa_port}"
        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws?token={cfg.web_access_token}"

        async with websockets.connect(ws_url, open_timeout=5) as ws:
            hello1 = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
            assert hello1["type"] == "hello"
            assert "has_more" in hello1 and "window_start" in hello1 and "total_messages" in hello1

            # Select paginated conversation -> reconnect must receive pagination metadata in hello (B-P2-8)
            await ws.send(
                json.dumps(
                    {
                        "type": "select_conversation",
                        "conversation_id": cid,
                        "store": "deepseek_api",
                        "max_messages": 50,
                    }
                )
            )
            loaded = None
            for _ in range(10):
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if ev.get("type") == "conversation_loaded":
                    loaded = ev
                    break
            assert loaded is not None and loaded["has_more"] is True and loaded["window_start"] == 70

            # B-P2-6: cancel clears queued followups for the cancelled slot
            slot_key = loaded["slot"]
            srv._slot_followup_queue[slot_key] = [{"raw_text": "stale followup", "owner_sid": "sid-1"}]
            await ws.send(json.dumps({"type": "cancel", "slot": slot_key, "msg_id": ""}))
            for _ in range(6):
                await asyncio.sleep(0.05)
                if slot_key not in srv._slot_followup_queue:
                    break
            assert slot_key not in srv._slot_followup_queue

            # B-P1-1: st_snapshot_revert with write disabled denies cleanly without deadlocking _revoke_exec_lock
            await ws.send(
                json.dumps({"type": "st_snapshot_revert", "chat_id": "g1", "snapshot_id": "snap1"})
            )
            deny_seen = False
            for _ in range(8):
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=3))
                if ev.get("type") in {"toast", "capability_disabled", "st_snapshot_revert_result"}:
                    deny_seen = True
                    break
            assert deny_seen is True

            # B-P2-7: slash command exception emits stream_end reply instead of silently hanging
            async def _boom_slash(*_a: Any, **_kw: Any) -> bool:
                raise RuntimeError("boom-slash-test")

            orig_slash = srv._handle_slash_command
            srv._handle_slash_command = _boom_slash  # type: ignore[method-assign]
            try:
                await ws.send(json.dumps({"type": "chat", "slot": slot_key, "text": "/status"}))
                err_end = None
                for _ in range(10):
                    ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                    if ev.get("type") == "stream_end":
                        err_end = ev
                        break
                assert err_end is not None and "boom-slash-test" in str(err_end.get("item", {}).get("text", ""))
            finally:
                srv._handle_slash_command = orig_slash  # type: ignore[method-assign]

        # Reconnect fresh WS -> hello must include persisted has_more / window_start / total_messages (B-P2-8)
        async with websockets.connect(ws_url, open_timeout=5) as ws2:
            hello2 = json.loads(await asyncio.wait_for(ws2.recv(), timeout=5))
            assert hello2["type"] == "hello"
            assert hello2["has_more"] is True
            assert hello2["window_start"] == 70
            # 120 original messages + 2 appended during `/status` user+error reply
            assert hello2["total_messages"] == 122

        # B-P1-2: Single-session logout revokes sid & purges only that sid's queued followups and inflight turn
        def _post(url: str, hdrs: dict[str, str]) -> tuple[int, str]:
            req = urllib.request.Request(url, data=b"", headers=hdrs, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    return int(r.status), str(r.headers.get("Set-Cookie") or "")
            except urllib.error.HTTPError as e:
                return int(e.code), str(e.headers.get("Set-Cookie") or "")

        st_l, cookie_hdr = await asyncio.to_thread(
            _post,
            f"{base_http}/api/auth/login",
            {"Authorization": f"Bearer {cfg.web_access_token}", "Origin": base_http},
        )
        assert st_l == 200 and "stayy_session=" in cookie_hdr
        cookie_kv = cookie_hdr.split(";", 1)[0]
        raw_cookie = cookie_kv.split("=", 1)[1]
        ok_sid, _ep, _exp, sid_val = srv.auth.verify_credential_detailed(
            raw_cookie, "127.0.0.1", allow_master=False, record_failure=False
        )
        assert ok_sid and sid_val

        cancel_ev = asyncio.Event()
        srv._active_agent_cancels["slot-logout-test"] = cancel_ev
        srv._slot_inflight["slot-logout-test"] = {"msg_id": "m-1", "owner_sid": sid_val}
        srv._slot_followup_queue["slot-logout-test"] = [
            {"raw_text": "drop me", "owner_sid": sid_val},
            {"raw_text": "keep other user", "owner_sid": "other-sid-999"},
        ]

        st_out, _ = await asyncio.to_thread(
            _post,
            f"{base_http}/api/auth/logout",
            {"Cookie": cookie_kv, "Origin": base_http},
        )
        assert st_out == 200
        assert cancel_ev.is_set(), "logout must cancel inflight agent turn owned by the logged-out session"
        rem = srv._slot_followup_queue.get("slot-logout-test", [])
        assert len(rem) == 1 and rem[0]["owner_sid"] == "other-sid-999"

        # E-P1-4: _stop_super_teams_sse(force=False) must NOT stop when a subscriber still exists
        fake_sub = object()
        srv._st_subscribers.add(fake_sub)  # type: ignore[arg-type]
        sentinel_task = asyncio.create_task(asyncio.sleep(30))
        srv._st_sse_task = sentinel_task
        await srv._stop_super_teams_sse(force=False)
        assert srv._st_sse_task is sentinel_task and not sentinel_task.cancelled()
        await srv._stop_super_teams_sse(force=True)
        assert srv._st_sse_task is None
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=10)
