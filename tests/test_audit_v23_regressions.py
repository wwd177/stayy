from __future__ import annotations

import asyncio
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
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
import stayy.agents.openai_compat as openai_compat  # noqa: E402
import stayy.beacon as beacon  # noqa: E402
import stayy.launcher as launcher  # noqa: E402
import stayy.tunnel_utils as tunnel_utils  # noqa: E402
from stayy.agy_session import SessionManager  # noqa: E402
from stayy.config import BridgeConfig  # noqa: E402
from stayy.server.http_protocol import _extend_deduplicated_turns  # noqa: E402
from stayy.web_pwa import WebPwaServer  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_cfg(tmp_path: Path, *, workspace: Path) -> BridgeConfig:
    return BridgeConfig(
        agy_executable=sys.executable,
        agy_workspace=workspace,
        web_access_token="audit-v23-regression-token-123456",
        web_pwa_port=_free_port(),
        web_pwa_host="127.0.0.1",
        user_memory_file=tmp_path / "memory" / "MEMORY.md",
        allowed_origins=("https://127.0.0.1",),
        remote_desktop_enabled=True,
        remote_terminal_enabled=False,
        remote_task_runner_enabled=False,
        remote_git_write_enabled=False,
        stayy_allow_agent_write=False,
        beacon_enabled=False,
        stayy_frontend_v2=True,
    )


def _git(args: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.setdefault("GIT_AUTHOR_NAME", "Stayy Test")
    env.setdefault("GIT_AUTHOR_EMAIL", "stayy-test@example.com")
    env.setdefault("GIT_COMMITTER_NAME", "Stayy Test")
    env.setdefault("GIT_COMMITTER_EMAIL", "stayy-test@example.com")
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )


@pytest.mark.asyncio
async def test_bug03_dsh_partial_output_then_nonzero_exit_returns_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#03: DSH outputting partial text then exiting non-zero or emitting final error must fail."""
    mock_dsh = tmp_path / "mock_dsh.py"
    mock_dsh.write_text(
        (
            "import json, sys\n"
            "_ = sys.stdin.read()\n"
            "mode = sys.argv[1] if len(sys.argv) > 1 else 'exit_fail'\n"
            "print(json.dumps({'type': 'text_delta', 'sessionId': 'dsh-1', 'delta': 'partial-answer'}), flush=True)\n"
            "if mode == 'final_err':\n"
            "    print(json.dumps({'type': 'final', 'sessionId': 'dsh-1', 'reason': {'kind': 'error', 'error': {'message': 'DSH fatal error'}}}), flush=True)\n"
            "    sys.exit(0)\n"
            "print('fatal stderr crash reason', file=sys.stderr, flush=True)\n"
            "sys.exit(1)\n"
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        cli_adapters,
        "build_dsh_command",
        lambda *_a, **_kw: ([sys.executable, str(mock_dsh), "exit_fail"], {}),
    )
    res_rc = await cli_adapters.run_cli_agent_turn(
        store="dsh",
        install_info={"exe": sys.executable},
        prompt="hello",
        workspace=tmp_path,
    )
    assert res_rc.ok is False
    assert "partial-answer" in res_rc.text
    assert "fatal stderr crash reason" in res_rc.error or "退出" in res_rc.error

    monkeypatch.setattr(
        cli_adapters,
        "build_dsh_command",
        lambda *_a, **_kw: ([sys.executable, str(mock_dsh), "final_err"], {}),
    )
    res_evt = await cli_adapters.run_cli_agent_turn(
        store="dsh",
        install_info={"exe": sys.executable},
        prompt="hello",
        workspace=tmp_path,
    )
    assert res_evt.ok is False
    assert "DSH fatal error" in res_evt.error


def test_bug04_beacon_refuses_foreign_gh_pages_without_clobbering_remote(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#04: Existing non-Stayy gh-pages branch + beacon 404 refuses force push and preserves remote OID."""
    bare_repo = tmp_path / "remote.git"
    seed_repo = tmp_path / "seed"
    proj_dir = tmp_path / "proj"
    static_dir = ROOT / "src" / "stayy" / "static_v2"
    proj_dir.mkdir(parents=True)
    shutil.copytree(ROOT / "assets", proj_dir / "assets")
    _git(["init", "--bare", str(bare_repo)])
    _git(["clone", str(bare_repo), str(seed_repo)])
    _git(["checkout", "--orphan", "gh-pages"], cwd=seed_repo)
    (seed_repo / "index.html").write_text("<html><body>Foreign Site</body></html>", encoding="utf-8")
    _git(["add", "index.html"], cwd=seed_repo)
    _git(["commit", "-m", "existing foreign site"], cwd=seed_repo)
    _git(["push", "origin", "gh-pages"], cwd=seed_repo)
    initial_oid = _git(["rev-parse", "gh-pages"], cwd=bare_repo).stdout.strip()

    monkeypatch.setattr(
        beacon,
        "resolve_explicit_beacon_target",
        lambda *a, **kw: (bare_repo.as_uri(), "testowner", "stayy", "https://testowner.github.io/stayy/"),
    )
    monkeypatch.setattr(
        beacon,
        "check_beacon_ownership",
        lambda *a, **kw: (False, "not_found", "404 Not Found"),
    )
    monkeypatch.setattr(
        beacon,
        "verify_published_beacon",
        lambda *a, **kw: (True, "verified", ""),
    )

    ok_blocked, state_blocked, detail_blocked = beacon.publish_ios_pwa_and_beacon(
        proj_dir,
        access_token="token-abc-12345678",
        tunnel_url="https://demo.trycloudflare.com",
        lan_url="",
        host_id="host-stayy-new",
        beacon_enabled=True,
        explicit_remote=bare_repo.as_uri(),
        beacon_branch="gh-pages",
        verify_live=True,
        runtime_dir=tmp_path / "rt",
        static_dir=static_dir,
    )
    assert ok_blocked is False
    assert state_blocked == "not_found"
    assert detail_blocked
    assert _git(["rev-parse", "gh-pages"], cwd=bare_repo).stdout.strip() == initial_oid

    # When beacon ownership IS verified as same host_id, --force-with-lease succeeds cleanly.
    monkeypatch.setattr(
        beacon,
        "check_beacon_ownership",
        lambda *a, **kw: (True, "owned", "owned"),
    )
    ok_owned, state_owned, _ = beacon.publish_ios_pwa_and_beacon(
        proj_dir,
        access_token="token-abc-12345678",
        tunnel_url="https://demo.trycloudflare.com",
        lan_url="",
        host_id="host-stayy-new",
        beacon_enabled=True,
        explicit_remote=bare_repo.as_uri(),
        beacon_branch="gh-pages",
        verify_live=True,
        runtime_dir=tmp_path / "rt",
        static_dir=static_dir,
    )
    assert ok_owned is True
    assert state_owned == "verified"
    assert _git(["rev-parse", "gh-pages"], cwd=bare_repo).stdout.strip() != initial_oid


def test_bug05_probe_gateway_identity_distinguishes_foreign_stayy_install() -> None:
    """#05: probe_stayy_gateway_identity returns foreign_stayy when /ping host_id mismatches."""
    payload: dict[str, Any] = {"ok": True, "service": "stayy", "host_id": "host-ALPHA"}

    class _PingHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _PingHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        assert launcher.probe_stayy_gateway_identity("0.0.0.0", port, expected_host_id="host-ALPHA") == "stayy"
        assert launcher.probe_stayy_gateway_identity("0.0.0.0", port, expected_host_id="host-BETA") == "foreign_stayy"
        payload = {"ok": True, "service": "unrelated-app", "host_id": "host-BETA"}
        assert launcher.probe_stayy_gateway_identity("127.0.0.1", port, expected_host_id="host-BETA") == "foreign"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)

    closed_port = _free_port()
    assert launcher.probe_stayy_gateway_identity("127.0.0.1", closed_port, timeout=0.3, expected_host_id="host-BETA") == "closed"


@pytest.mark.asyncio
async def test_bug07_and_bug10_capabilities_and_direct_sw_served(tmp_path: Path) -> None:
    """#07 & #10: hello advertises capability flags and GET /sw.js serves precaching direct-mode SW."""
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir(parents=True)
    cfg = _make_cfg(tmp_path, workspace=ws_dir)
    env_file = tmp_path / ".env"
    env_file.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")
    sessions = SessionManager(cfg)

    class _FakeSuperTeams:
        _embedded_mode = True

        def is_embedded_enabled(self) -> bool:
            return False

        def is_embedded_runtime(self) -> bool:
            return True

        def is_configured(self) -> bool:
            return True

        async def stop_embedded_daemon(self) -> None:
            return None

    class _FakeAiCleaner:
        _cached_snap = {"bundled": True}

        def _bundled_exe_path(self) -> Path:
            return tmp_path / "ai-cleaner.exe"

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
        super_teams_service=_FakeSuperTeams(),  # type: ignore[arg-type]
        ai_cleaner_service=_FakeAiCleaner(),  # type: ignore[arg-type]
    )
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)

        def _fetch_sw() -> tuple[int, str, str]:
            req = urllib.request.Request(f"http://127.0.0.1:{cfg.web_pwa_port}/sw.js")
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, str(resp.headers.get("Content-Type") or ""), resp.read().decode("utf-8")

        status, ctype, sw_text = await asyncio.to_thread(_fetch_sw)
        assert status == 200
        assert "javascript" in ctype.lower()
        assert "stayy-direct-shell-" in sw_text
        assert "cache.put" in sw_text
        assert "'/ping'" in sw_text or '"/ping"' in sw_text
        assert "/assets/" in sw_text

        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws?token={cfg.web_access_token}"
        async with websockets.connect(ws_url, open_timeout=5) as ws:
            hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
            assert hello["type"] == "hello"
            caps = hello["capabilities"]
            assert caps["history_pagination"] == {"enabled": True}
            assert caps["super_teams"] == {"enabled": True, "embedded": True}
            assert caps["ai_cleaner"] == {"enabled": True, "bundled": True}
    finally:
        stop_ev.set()
        await srv_task


@pytest.mark.asyncio
async def test_bug12_non_sse_openai_response_size_separation(tmp_path: Path) -> None:
    """#12: Non-SSE 200 JSON allows >64KB (e.g. 128KB) and fails explicitly above MAX_NON_SSE_RESPONSE_BYTES."""
    assert openai_compat.MAX_NON_SSE_RESPONSE_BYTES >= 4 * 1024 * 1024
    assert openai_compat.MAX_NON_SSE_RESPONSE_BYTES > openai_compat.MAX_HTTP_ERROR_BODY_BYTES

    mode = {"large": False}
    normal_text = "A" * 120_000  # ~120 KB (> 64KB error cap, < 4MB non-SSE cap)

    class _CompatHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            ln = int(self.headers.get("Content-Length") or 0)
            _ = self.rfile.read(ln)
            if mode["large"]:
                big_text = "B" * (openai_compat.MAX_NON_SSE_RESPONSE_BYTES + 4096)
                body = json.dumps({"choices": [{"message": {"content": big_text}}]}).encode("utf-8")
            else:
                body = json.dumps({"choices": [{"message": {"content": normal_text}}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CompatHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        res_ok = await openai_compat.run_openai_compat_turn(
            store="deepseek_api",
            base_url=f"http://127.0.0.1:{port}/v1",
            api_key="sk-test-local-1234",
            model="deepseek-chat",
            prompt="long reply please",
            workspace=str(tmp_path),
            runtime_dir=tmp_path / "rt",
            allow_local_ports=(port,),
        )
        assert res_ok.ok is True
        assert res_ok.text == normal_text

        mode["large"] = True
        res_over = await openai_compat.run_openai_compat_turn(
            store="deepseek_api",
            base_url=f"http://127.0.0.1:{port}/v1",
            api_key="sk-test-local-1234",
            model="deepseek-chat",
            prompt="oversize reply please",
            workspace=str(tmp_path),
            runtime_dir=tmp_path / "rt",
            allow_local_ports=(port,),
        )
        assert res_over.ok is False
        assert "上限" in res_over.error or "4" in res_over.error
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_bug14_extend_deduplicated_turns_keeps_distinct_repeated_wording() -> None:
    """#14: Continuation merge drops overlapping prefix mirror while keeping distinct repeated '继续' turns."""
    base_hist = [
        {"id": "u1", "role": "user", "text": "继续"},
        {"id": "a1", "role": "assistant", "text": "第一段完成"},
    ]
    extra_turns = [
        {"id": "u1", "role": "user", "text": "继续"},  # exact mirror of existing ID -> skip
        {"id": "u2", "role": "user", "text": "继续"},  # new ID, identical text -> MUST keep!
        {"id": "a2", "role": "assistant", "text": "第二段完成"},
    ]
    _extend_deduplicated_turns(base_hist, extra_turns)
    assert [t["id"] for t in base_hist] == ["u1", "a1", "u2", "a2"]

    # Also verify disk-vs-local ID mismatch AND trailing unkeyed continuation overlap:
    unkeyed_base = [
        {"role": "user", "text": "继续"},
        {"role": "assistant", "text": "第一轮"},
    ]
    unkeyed_extra = [
        {"role": "assistant", "text": "第一轮"},  # overlapping tail mirror -> skip
        {"role": "user", "text": "继续"},  # distinct new user follow-up -> MUST keep!
        {"role": "assistant", "text": "第二轮"},
    ]
    _extend_deduplicated_turns(unkeyed_base, unkeyed_extra)
    assert unkeyed_base == [
        {"role": "user", "text": "继续"},
        {"role": "assistant", "text": "第一轮"},
        {"role": "user", "text": "继续"},
        {"role": "assistant", "text": "第二轮"},
    ]

    # When Turn 1 was already persisted to disk with disk IDs and removed from local turns,
    # Turn 2 with identical wording and a fresh local ID must NEVER be suppressed.
    separate_base = [
        {"id": "disk-u1", "role": "user", "text": "继续"},
        {"id": "disk-a1", "role": "assistant", "text": "第一轮完成"},
    ]
    separate_extra = [
        {"id": "local-u2", "role": "user", "text": "继续"},
        {"id": "local-a2", "role": "assistant", "text": "第二轮完成"},
    ]
    _extend_deduplicated_turns(separate_base, separate_extra)
    assert [t["id"] for t in separate_base] == ["disk-u1", "disk-a1", "local-u2", "local-a2"]


def test_bug16_keep_awake_runs_single_dedicated_worker_thread() -> None:
    """#16: All SetThreadExecutionState calls happen on a single Stayy-KeepAwake daemon thread."""
    calls: list[tuple[int, int]] = []
    done = threading.Event()

    def _fake_apply(flags: int) -> int:
        calls.append((threading.get_ident(), flags))
        if len(calls) >= 2:
            done.set()
        return 1

    ctrl = launcher._KeepAwakeController(apply_fn=_fake_apply, force_enable=True)
    try:
        ctrl.set_prevent(True)
        ctrl.set_prevent(False)
        assert done.wait(timeout=3.0)
    finally:
        ctrl.shutdown()

    assert len(calls) >= 2
    thread_ids = {tid for tid, _ in calls}
    assert len(thread_ids) == 1
    assert threading.get_ident() not in thread_ids
    flags_seq = [fl for _, fl in calls]
    assert flags_seq[0] == (
        launcher._KeepAwakeController.ES_CONTINUOUS | launcher._KeepAwakeController.ES_SYSTEM_REQUIRED
    )
    assert flags_seq[-1] == launcher._KeepAwakeController.ES_CONTINUOUS


def test_bug17_tunnel_probe_host_and_cloudflared_non_default_bind(tmp_path: Path) -> None:
    """#17: Non-wildcard WEB_PWA_HOST propagates to cloudflared --url and NO_PROXY."""
    assert tunnel_utils.resolve_local_probe_host("0.0.0.0") == "127.0.0.1"
    assert tunnel_utils.resolve_local_probe_host("::") == "::1"
    assert tunnel_utils.resolve_local_probe_host("192.168.1.50") == "192.168.1.50"
    assert tunnel_utils.format_http_host("::1") == "[::1]"

    cf_exe = tmp_path / "cloudflared.exe"
    cf_exe.write_bytes(b"")
    cmd_v4, env_v4, _ = tunnel_utils.build_cloudflared_launch(
        cf_exe,
        8766,
        20241,
        local_host="192.168.1.50",
        base_env={"HTTP_PROXY": "http://127.0.0.1:7890"},
    )
    assert "http://192.168.1.50:8766" in cmd_v4
    assert "192.168.1.50" in env_v4["NO_PROXY"]
    assert "192.168.1.50" in env_v4["no_proxy"]

    cmd_v6, env_v6, _ = tunnel_utils.build_cloudflared_launch(
        cf_exe,
        8766,
        20241,
        local_host="::1",
        base_env={},
    )
    assert "http://[::1]:8766" in cmd_v6
    assert "::1" in env_v6["NO_PROXY"]


def test_bug18_persist_capability_toggle_handles_none_and_write_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#18: _persist_and_apply_capability_toggle handles atomic_update_env_vars returning None & catching write errors."""
    env_file = tmp_path / ".env"
    env_file.write_text("REMOTE_TERMINAL_ENABLED=false\n", encoding="utf-8")

    app = launcher.LauncherApp.__new__(launcher.LauncherApp)
    app.settings = SimpleNamespace(project_dir=tmp_path)
    app._admin_request = lambda *_a, **_kw: None  # type: ignore[method-assign]
    monkeypatch.setattr(launcher, "load_settings", lambda: SimpleNamespace(project_dir=tmp_path))

    ok, hot_applied, msg = app._persist_and_apply_capability_toggle(
        "REMOTE_TERMINAL_ENABLED",
        "remote_terminal_enabled",
        True,
        "远程终端",
    )
    assert ok is True
    assert hot_applied is False
    assert "已保存" in msg
    assert "REMOTE_TERMINAL_ENABLED=true" in env_file.read_text(encoding="utf-8")

    def _boom(*_a: Any, **_kw: Any) -> None:
        raise OSError("disk read-only")

    monkeypatch.setattr(launcher, "atomic_update_env_vars", _boom)
    ok_fail, hot_fail, msg_fail = app._persist_and_apply_capability_toggle(
        "REMOTE_TERMINAL_ENABLED",
        "remote_terminal_enabled",
        False,
        "远程终端",
    )
    assert ok_fail is False
    assert hot_fail is False
    assert "disk read-only" in msg_fail
