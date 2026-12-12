"""Stayy V3.1 full-stack bug audit & direct optimization regression tests.

Strictly isolated via `tmp_path` and `monkeypatch` — never touches production
`data/`, `.runtime/`, `.env`, or external user directories.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from stayy.agents.base import AgentSpec
from stayy.agents.desktop_apps import _running_process_names_win32
from stayy.agents.openai_compat import validate_llm_endpoint_url
from stayy.agents.registry import AgentRegistry
from stayy.agy_session import SessionManager
from stayy.config import BridgeConfig
from stayy.notifier import resolve_and_validate_webhook_url
from stayy.tunnel_utils import build_cloudflared_launch
from stayy.web_pwa import WebPwaServer


# ---------------------------------------------------------------------------
# 1. Network / SSRF TUN FakeIP 198.18.0.0/15 policy (unified across core + teams + webhook)
# ---------------------------------------------------------------------------


def test_tun_fakeip_allowed_only_for_https_domain_and_blocks_literals(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_getaddrinfo(host: str, port: int, type: int = 0) -> list[Any]:
        if host == "api.deepseek.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.0.42", port))]
        if host == "evil-lan.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.50", port))]
        if host.replace(".", "").isdigit():
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (host, port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)

    # Non-IP HTTPS domain resolving to RFC 2544 TUN FakeIP is allowed everywhere
    ok, _, pinned, is_lb = validate_llm_endpoint_url("https://api.deepseek.com/v1")
    assert ok is True
    assert pinned == ["198.18.0.42"]
    assert is_lb is False

    wh_ok, _, wh_pinned = resolve_and_validate_webhook_url("https://api.deepseek.com/hook")
    assert wh_ok is True
    assert wh_pinned == ["198.18.0.42"]

    # Direct 198.18.x.x IP literal, plaintext HTTP, and private LAN remain strictly blocked
    assert validate_llm_endpoint_url("https://198.18.0.42/v1")[0] is False
    assert validate_llm_endpoint_url("http://api.deepseek.com/v1")[0] is False
    assert validate_llm_endpoint_url("https://evil-lan.example.com/v1")[0] is False
    assert resolve_and_validate_webhook_url("https://198.18.0.42/hook")[0] is False
    assert resolve_and_validate_webhook_url("http://api.deepseek.com/hook")[0] is False


def test_agent_registry_and_concurrent_win32_proc_enum() -> None:
    reg = AgentRegistry.__new__(AgentRegistry)
    reg._lock = threading.RLock()
    custom_spec = AgentSpec(
        id="api:my_proxy",
        name="My Custom Proxy",
        vendor="Custom",
        kind="openai_api",
        store="api:my_proxy",
        installed=True,
        configured=True,
        read_only_enforced=True,
        capabilities={"write": False},
        description="Custom OpenAI-compatible gateway",
        internal_meta={
            "base_url": "https://proxy-a.example.com/v1",
            "model": "custom-model-1",
            "api_key": "sk-shared-secret-aaa",
        },
    )
    reg._specs = {"api:my_proxy": custom_spec}
    assert reg.get_spec("api:my_proxy") is custom_spec
    assert len(reg.list_specs()) == 1

    if sys.platform == "win32":
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(lambda _: _running_process_names_win32(), range(12)))
        assert all(isinstance(r, set) for r in results)


# ---------------------------------------------------------------------------
# 2. Graceful POST /admin/shutdown & global revoke-all
# ---------------------------------------------------------------------------


def _free_port_local() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.mark.asyncio
async def test_admin_shutdown_and_revoke_all(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("WEB_ACCESS_TOKEN=tok-admin-secret-v31\n", encoding="utf-8")
    rt_dir = tmp_path / ".runtime"
    ide_dir = tmp_path / "ide_store"
    cli_dir = tmp_path / "cli_store"
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    port = _free_port_local()
    cfg = BridgeConfig(
        agy_executable="agy",
        web_pwa_host="127.0.0.1",
        web_pwa_port=port,
        agy_workspace=ws_dir,
        agy_prewarm=False,
    )

    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        "tok-admin-secret-v31",
        env_path=env_file,
        runtime_dir=rt_dir,
        admin_secret="adm-secret-v31",
        ide_store_dir=ide_dir,
        cli_store_dir=cli_dir,
        ecosystem_project_dir=tmp_path,
    )
    srv.ide_watch_interval = 3600.0

    detail = await srv._revoke_all_tokens_detailed(actor_ip="127.0.0.1")
    assert detail["ok"] is True

    # Real HTTP POST /admin/shutdown triggers graceful server exit
    stop_ev = asyncio.Event()
    run_task = asyncio.create_task(srv.run(stop_event=stop_ev))
    try:
        for _ in range(80):
            if srv.admin_port > 0:
                break
            await asyncio.sleep(0.05)
        assert srv.admin_port > 0

        def _post_shutdown() -> tuple[int, dict[str, Any]]:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            req = urllib.request.Request(
                f"http://127.0.0.1:{srv.admin_port}/admin/shutdown",
                method="POST",
                data=b"{}",
                headers={"X-Admin-Token": "adm-secret-v31", "Content-Type": "application/json"},
            )
            with opener.open(req, timeout=4.0) as resp:
                return int(resp.status), json.loads(resp.read().decode("utf-8"))

        status_code, body = await asyncio.to_thread(_post_shutdown)
        assert status_code == 200
        assert body.get("ok") is True and body.get("stopping") is True
        await asyncio.wait_for(run_task, timeout=6.0)
        assert stop_ev.is_set() is True
    finally:
        if not run_task.done():
            stop_ev.set()
            await asyncio.gather(run_task, return_exceptions=True)


# ---------------------------------------------------------------------------
# 6. Mobile connection stability: IDE watch content dedup, O(1) media map,
#    cloudflared proxy-env stripping & active-client watchdog protection
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ide_watch_dedups_invisible_transcript_writes_and_broadcasts_real_updates(
    tmp_path: Path,
) -> None:
    ide_dir = tmp_path / "ide_store"
    cli_dir = tmp_path / "cli_store"
    cid = "watchdedup0001"
    log_dir = ide_dir / "brain" / cid / ".system_generated" / "logs"
    log_dir.mkdir(parents=True)
    tf = log_dir / "transcript.jsonl"
    tf.write_text(
        json.dumps({"step_index": 0, "type": "USER_INPUT", "source": "USER", "content": "你好"}, ensure_ascii=False)
        + "\n"
        + json.dumps(
            {"step_index": 1, "type": "PLANNER_RESPONSE", "source": "MODEL", "content": "首次回复"},
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    cfg = BridgeConfig(
        agy_executable="agy",
        web_pwa_host="127.0.0.1",
        web_pwa_port=_free_port_local(),
        agy_workspace=tmp_path,
        agy_prewarm=False,
    )
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        "tok-watch-v31",
        runtime_dir=tmp_path / ".runtime",
        ide_store_dir=ide_dir,
        cli_store_dir=cli_dir,
        ecosystem_project_dir=tmp_path,
    )
    broadcasts: list[dict[str, Any]] = []

    async def _cap_broadcast(payload: dict[str, Any]) -> None:
        broadcasts.append(payload)

    srv._broadcast = _cap_broadcast  # type: ignore[method-assign]
    fake_ws = object()
    srv._clients.add(fake_ws)  # type: ignore[arg-type]
    srv._active_slot = f"ide:{cid}"
    srv._slot_meta[srv._active_slot] = {"conversation_id": cid, "store": "ide", "title": "Watch Test"}

    # First poll: broadcasts initial visible state
    await srv._poll_ide_watch_once()
    assert len(broadcasts) == 1
    assert broadcasts[0]["type"] == "conversation_loaded"

    # Append an internal non-visible line -> file signature changes, visible history digest unchanged -> NO redundant broadcast!
    with tf.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"step_index": 2, "type": "INTERNAL_HEARTBEAT", "source": "SYSTEM", "content": ""}) + "\n")
    await srv._poll_ide_watch_once()
    assert len(broadcasts) == 1

    # Append a real model reply -> digest changes -> MUST broadcast immediately!
    with tf.open("a", encoding="utf-8") as fh:
        fh.write(
            json.dumps(
                {"step_index": 3, "type": "PLANNER_RESPONSE", "source": "MODEL", "content": "第二条真实回复"},
                ensure_ascii=False,
            )
            + "\n"
        )
    await srv._poll_ide_watch_once()
    assert len(broadcasts) == 2
    assert any("第二条真实回复" in str(m.get("text") or "") for m in broadcasts[1]["history"])


def test_register_media_o1_reverse_index_lru_and_eviction(tmp_path: Path) -> None:
    cfg = BridgeConfig(
        agy_executable="agy",
        web_pwa_host="127.0.0.1",
        web_pwa_port=_free_port_local(),
        agy_workspace=tmp_path,
        agy_prewarm=False,
    )
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        "tok-media-v31",
        runtime_dir=tmp_path / ".runtime",
        ide_store_dir=tmp_path / "ide",
        cli_store_dir=tmp_path / "cli",
        ecosystem_project_dir=tmp_path,
    )
    first_path = (tmp_path / "img_0.png").resolve()
    id0 = srv.register_media(first_path, already_resolved=True)
    # Same path returns identical media_id in O(1)
    assert srv.register_media(first_path, already_resolved=True) == id0

    # Fill past 400 cap to trigger LRU eviction of oldest path
    for idx in range(1, 405):
        p = (tmp_path / f"img_{idx}.png").resolve()
        srv.register_media(p, already_resolved=True)
    assert len(srv._media_registry) == 400
    assert id0 not in srv._media_registry
    assert first_path not in srv._media_path_to_id  # type: ignore[attr-defined]
    # Re-registering evicted path issues a fresh ID cleanly
    id0_new = srv.register_media(first_path, already_resolved=True)
    assert id0_new != id0
    assert srv._media_path_to_id[first_path] == id0_new  # type: ignore[attr-defined]


def test_cloudflared_strips_proxy_env_and_watchdog_protects_active_clients(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stayy.launcher as ln_mod

    # 6a. build_cloudflared_launch strips HTTP_PROXY/HTTPS_PROXY/ALL_PROXY while preserving NO_PROXY
    _cmd, cf_env, _hint = build_cloudflared_launch(
        tmp_path / "cloudflared.exe",
        8766,
        51234,
        base_env={
            "PATH": "C:\\Windows\\System32",
            "HTTP_PROXY": "http://127.0.0.1:7897",
            "HTTPS_PROXY": "http://127.0.0.1:7897",
            "ALL_PROXY": "socks5://127.0.0.1:7897",
            "http_proxy": "http://127.0.0.1:7897",
        },
    )
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        assert k not in cf_env
    assert "127.0.0.1" in cf_env["NO_PROXY"]

    # 6b. When tun_ready=True and /admin/health reports active WS clients > 0, e2e ping failure MUST NOT kill tunnel
    class _AliveProc:
        pid = 999999

        def poll(self) -> None:
            return None

    app = ln_mod.LauncherApp.__new__(ln_mod.LauncherApp)
    app.settings = ln_mod.LauncherSettings(
        active_model="m",
        workspace=str(tmp_path),
        web_pwa_enabled=True,
        web_pwa_port=8766,
        web_access_token="tok",
        tunnel_enabled=True,
        remote_desktop_enabled=False,
        remote_clipboard_enabled=False,
        beacon_enabled=False,
        beacon_git_remote="",
        beacon_branch="gh-pages",
        public_base_url="",
        project_dir=tmp_path,
    )
    app._closing = False
    app._busy = False
    app._desired_running = True
    app._server_external = False
    app._port_conflict = False
    app._tunnel_config_error = ""
    app._host_id = "host-test"
    app._active_pair_code = "pair123"
    app._active_pair_issued_mono = time.monotonic()
    app._auth_state_corrupted = False
    app._ecosystem_health = {}
    app._server_proc = _AliveProc()
    app._tunnel_proc = _AliveProc()
    app._tunnel_url = "https://healthy-demo.trycloudflare.com"
    app._pending_named_tunnel_url = ""
    app._tunnel_gen = 1
    app._tunnel_metrics_port = 51234
    app._tunnel_started_mono = time.monotonic() - 120.0
    app._tunnel_unready_since_mono = 0.0
    app._tunnel_ready_conns = 1
    app._tunnel_last_e2e_check_mono = 0.0
    app._tunnel_e2e_fail_count = 5
    app._tunnel_consecutive_restarts = 0
    app._tunnel_last_restart_mono = 0.0
    app._auto_restart_timestamps = []
    app._op_lock = threading.Lock()
    app._enqueue_log = lambda *_a, **_kw: None
    app._post_ui = lambda *_a, **_kw: None
    app._render_inline_qr = lambda: None
    app._admin_request = lambda *_a, **_kw: {"ok": True, "pair_code_valid": True, "clients": 1}

    killed_pids: list[int] = []
    e2e_called = {"n": 0}

    with monkeypatch.context() as mp:
        mp.setattr(ln_mod, "probe_stayy_gateway_identity", lambda *_a, **_kw: "stayy")
        mp.setattr(ln_mod, "probe_cloudflared_ready", lambda *_a, **_kw: (True, 2))
        mp.setattr(
            ln_mod,
            "probe_tunnel_e2e_ping",
            lambda *_a, **_kw: (e2e_called.__setitem__("n", e2e_called["n"] + 1) or False),
        )
        mp.setattr(ln_mod, "kill_pid_tree", lambda pid: killed_pids.append(pid))
        app._health_poll_once()

    assert e2e_called["n"] == 0
    assert app._tunnel_e2e_fail_count == 0
    assert killed_pids == []


@pytest.mark.asyncio
async def test_ws_negotiates_permessage_deflate_and_caps_hello_history_budget(tmp_path: Path) -> None:
    import websockets

    env_file = tmp_path / ".env"
    env_file.write_text("WEB_ACCESS_TOKEN=tok-deflate-v31\n", encoding="utf-8")
    port = _free_port_local()
    cfg = BridgeConfig(
        agy_executable="agy",
        web_pwa_host="127.0.0.1",
        web_pwa_port=port,
        agy_workspace=tmp_path,
        agy_prewarm=False,
    )
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        "tok-deflate-v31",
        env_path=env_file,
        runtime_dir=tmp_path / ".runtime",
        ide_store_dir=tmp_path / "ide",
        cli_store_dir=tmp_path / "cli",
        ecosystem_project_dir=tmp_path,
    )
    srv.ide_watch_interval = 3600.0
    slot_k = "ide:huge-chat-v31"
    srv._active_slot = slot_k
    srv._slot_meta[slot_k] = {
        "conversation_id": "huge-chat-v31",
        "title": "超大历史测试",
        "store": "ide",
        "has_more": False,
        "window_start": 10,
        "total_messages": 100,
    }
    # Seed 90 messages totaling ~180KB -> hello MUST trim to <= 60 msgs & <= 120KB while keeping in-memory list intact
    srv._slot_history[slot_k] = [
        {"id": f"m-{i}", "role": "assistant" if i % 2 else "user", "text": f"msg-{i}-" + ("x" * 2000)}
        for i in range(90)
    ]

    stop_ev = asyncio.Event()
    run_task = asyncio.create_task(srv.run(stop_event=stop_ev))
    try:
        for _ in range(80):
            if srv.admin_port > 0:
                break
            await asyncio.sleep(0.05)
        assert srv.admin_port > 0

        async with websockets.connect(f"ws://127.0.0.1:{port}/ws?token=tok-deflate-v31") as ws:
            ext_names = [type(e).__name__ for e in getattr(ws.protocol, "extensions", [])]
            assert any("PerMessageDeflate" in n for n in ext_names), f"Expected permessage-deflate, got {ext_names}"
            hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=5.0))
            assert hello["type"] == "hello"
            h_hist = hello["history"]
            assert 10 <= len(h_hist) <= 60
            assert sum(len(str(m.get("text") or "")) for m in h_hist) <= 120_000
            assert hello["has_more"] is True
            assert hello["window_start"] == 10 + (90 - len(h_hist))
            assert h_hist[-1]["id"] == "m-89"
            # In-memory _slot_history MUST NOT be mutated by hello tail slicing
            assert len(srv._slot_history[slot_k]) == 90
    finally:
        stop_ev.set()
        await asyncio.wait_for(run_task, timeout=6.0)
