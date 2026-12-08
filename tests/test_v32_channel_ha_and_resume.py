"""Stayy V3.2 connection channel high-availability, STGZ compression, and ring-buffer resume tests.

Strictly isolated via `tmp_path` and `monkeypatch` — never touches production `.env`, `.runtime/`, or live processes.
"""

from __future__ import annotations

import asyncio
import gzip
import json
import socket
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
import websockets

from stayy import beacon as beacon_mod
from stayy import launcher as ln_mod
from stayy.agy_session import SessionManager
from stayy.config import BridgeConfig
from stayy.server.ws_protocol import STGZ_MAGIC
from stayy.tunnel_utils import build_cloudflared_launch, query_cloudflared_quicktunnel_url
from stayy.web_pwa import WebPwaServer

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_server(tmp_path: Path, token: str = "tok-v32-secret-01") -> tuple[WebPwaServer, int]:
    env_file = tmp_path / ".env"
    env_file.write_text(f"WEB_ACCESS_TOKEN={token}\n", encoding="utf-8")
    port = _free_port()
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
        token,
        env_path=env_file,
        runtime_dir=tmp_path / ".runtime",
        ide_store_dir=tmp_path / "ide",
        cli_store_dir=tmp_path / "cli",
        ecosystem_project_dir=tmp_path,
    )
    srv.ide_watch_interval = 3600.0
    return srv, port


def _http_call(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 4.0,
) -> tuple[int, dict[str, str], bytes]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return int(resp.status), {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return int(exc.code), {k.lower(): v for k, v in exc.headers.items()}, exc.read()


def _decode_ws_frame(raw: str | bytes) -> tuple[dict[str, Any], bool]:
    if isinstance(raw, bytes):
        assert raw.startswith(STGZ_MAGIC)
        return json.loads(gzip.decompress(raw[4:]).decode("utf-8")), True
    return json.loads(raw), False


# ---------------------------------------------------------------------------
# 1. STGZ application-layer Gzip penetration + strict backward compatibility
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_stgz_gzip_penetration_and_plain_text_backward_compat(tmp_path: Path) -> None:
    token = "tok-stgz-v32-99"
    srv, port = _make_server(tmp_path, token)
    slot_k = "ide:stgz-demo"
    srv._active_slot = slot_k
    srv._slot_meta[slot_k] = {
        "conversation_id": "stgz-demo",
        "title": "压缩穿透测试",
        "store": "ide",
        "has_more": False,
        "window_start": 0,
        "total_messages": 12,
    }
    srv._slot_history[slot_k] = [
        {"id": f"m-{i}", "role": "assistant" if i % 2 else "user", "text": f"msg-{i}:" + ("stayy-payload-" * 120)}
        for i in range(12)
    ]

    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        await asyncio.sleep(0.25)

        # (a) Proxy-stripped permessage-deflate (compression=None) + ?gz=1 -> STGZ compressed binary hello (>4KB) & plain text pong (<4KB)
        async with websockets.connect(
            f"ws://127.0.0.1:{port}/ws?gz=1",
            compression=None,
            additional_headers={"Authorization": f"Bearer {token}"},
        ) as ws_gz:
            raw_hello = await asyncio.wait_for(ws_gz.recv(), timeout=4.0)
            assert isinstance(raw_hello, bytes)
            assert raw_hello.startswith(STGZ_MAGIC)
            hello_obj, was_gz = _decode_ws_frame(raw_hello)
            assert was_gz is True
            assert hello_obj["type"] == "hello"
            assert len(hello_obj["history"]) == 12
            plain_len = len(json.dumps(hello_obj, ensure_ascii=False).encode("utf-8"))
            assert len(raw_hello) < plain_len * 0.25  # High compression ratio

            await ws_gz.send(json.dumps({"type": "ping", "ts": 123456}))
            raw_pong = await asyncio.wait_for(ws_gz.recv(), timeout=4.0)
            assert isinstance(raw_pong, str)
            assert json.loads(raw_pong) == {"type": "pong", "ts": 123456}

        # (b) Direct LAN/loopback with native permessage-deflate + ?gz=1 -> skips redundant double compression (plain text JSON)
        async with websockets.connect(
            f"ws://127.0.0.1:{port}/ws?gz=1",
            compression="deflate",
            additional_headers={"Authorization": f"Bearer {token}"},
        ) as ws_native_deflate:
            raw_deflate_hello = await asyncio.wait_for(ws_native_deflate.recv(), timeout=4.0)
            assert isinstance(raw_deflate_hello, str)
            assert json.loads(raw_deflate_hello)["type"] == "hello"

        # (c) Legacy client WITHOUT gz=1 continues receiving 100% plain-text JSON (zero regression)
        async with websockets.connect(
            f"ws://127.0.0.1:{port}/ws",
            compression=None,
            additional_headers={"Authorization": f"Bearer {token}"},
        ) as ws_plain:
            raw_plain_hello = await asyncio.wait_for(ws_plain.recv(), timeout=4.0)
            assert isinstance(raw_plain_hello, str)
            plain_hello = json.loads(raw_plain_hello)
            assert plain_hello["type"] == "hello"
            assert "resumed" not in plain_hello
            assert "_seq" not in plain_hello
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=4.0)


# ---------------------------------------------------------------------------
# 2. Per-session bounded ring buffer delta resume & strict revocation isolation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ring_buffer_delta_resume_and_revocation_isolation(tmp_path: Path) -> None:
    token = "tok-resume-v32-88"
    srv, port = _make_server(tmp_path, token)
    slot_k = "ide:resume-demo"
    srv._active_slot = slot_k
    srv._slot_meta[slot_k] = {
        "conversation_id": "resume-demo",
        "title": "断线无损续传",
        "store": "ide",
        "has_more": False,
        "window_start": 0,
        "total_messages": 2,
    }
    srv._slot_history[slot_k] = [
        {"id": "u-1", "role": "user", "text": "hello"},
        {"id": "a-1", "role": "assistant", "text": "initial reply"},
    ]

    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        await asyncio.sleep(0.25)

        # Issue s2 session via pairing code to test per-session isolation & single-session revocation
        pair_code = srv.auth.issue_pairing_code(ttl_sec=60.0)
        assert pair_code
        pair_st, sess_tok, sess_sid, _ep, _exp = srv.auth.exchange_pairing_code_detailed(
            pair_code, "127.0.0.1", device_label="iPhone"
        )
        assert pair_st == "ok" and sess_tok and sess_sid

        boot_id = ""
        last_seq = 0
        async with websockets.connect(
            f"ws://127.0.0.1:{port}/ws?resume=1",
            additional_headers={"Authorization": f"Bearer {sess_tok}"},
        ) as ws1:
            hello1 = json.loads(await asyncio.wait_for(ws1.recv(), timeout=4.0))
            assert hello1["type"] == "hello"
            assert hello1["resumed"] is False
            assert len(hello1["history"]) == 2
            boot_id = hello1["server_boot_id"]

            await srv._broadcast({"type": "stream_start", "slot": slot_k, "msg_id": "m-live"})
            await srv._broadcast({"type": "stream_delta", "slot": slot_k, "msg_id": "m-live", "delta": "part-1 "})
            await srv._broadcast({"type": "stream_delta", "slot": slot_k, "msg_id": "m-live", "delta": "part-2 "})

            f1 = json.loads(await asyncio.wait_for(ws1.recv(), timeout=4.0))
            f2 = json.loads(await asyncio.wait_for(ws1.recv(), timeout=4.0))
            f3 = json.loads(await asyncio.wait_for(ws1.recv(), timeout=4.0))
            assert [f1["_seq"], f2["_seq"], f3["_seq"]] == [1, 2, 3]
            last_seq = f3["_seq"]

        # Client is now disconnected (elevator / Wi-Fi->5G switch) while server keeps streaming 3 frames
        await asyncio.sleep(0.05)
        await srv._broadcast({"type": "stream_delta", "slot": slot_k, "msg_id": "m-live", "delta": "part-3 "})
        await srv._broadcast({"type": "stream_delta", "slot": slot_k, "msg_id": "m-live", "delta": "part-4"})
        await srv._broadcast(
            {
                "type": "stream_end",
                "slot": slot_k,
                "item": {"id": "m-live", "role": "assistant", "text": "part-1 part-2 part-3 part-4"},
            }
        )

        # Reconnect carrying resume_boot + resume_seq + resume_slot -> MUST receive lightweight resumed hello + seq 4,5,6
        async with websockets.connect(
            f"ws://127.0.0.1:{port}/ws?resume=1&resume_boot={boot_id}&resume_seq={last_seq}&resume_slot={slot_k}",
            additional_headers={"Authorization": f"Bearer {sess_tok}"},
        ) as ws2:
            hello2 = json.loads(await asyncio.wait_for(ws2.recv(), timeout=4.0))
            assert hello2["type"] == "hello"
            assert hello2["resumed"] is True
            assert hello2["history"] == []
            assert hello2["resume_seq"] == 3
            assert hello2["latest_seq"] == 6

            r4 = json.loads(await asyncio.wait_for(ws2.recv(), timeout=4.0))
            r5 = json.loads(await asyncio.wait_for(ws2.recv(), timeout=4.0))
            r6 = json.loads(await asyncio.wait_for(ws2.recv(), timeout=4.0))
            assert [r4["_seq"], r5["_seq"], r6["_seq"]] == [4, 5, 6]
            assert r4["delta"] == "part-3 "
            assert r5["delta"] == "part-4"
            assert r6["type"] == "stream_end"

        # Mismatched boot_id gracefully falls back to full hello (resumed=False)
        async with websockets.connect(
            f"ws://127.0.0.1:{port}/ws?resume=1&resume_boot=stale-boot&resume_seq=3&resume_slot={slot_k}",
            additional_headers={"Authorization": f"Bearer {sess_tok}"},
        ) as ws3:
            hello3 = json.loads(await asyncio.wait_for(ws3.recv(), timeout=4.0))
            assert hello3["resumed"] is False
            assert len(hello3["history"]) == 2

        # Single-session revocation immediately purges that session's replay buffer
        assert any(skey == f"sid:{sess_sid}" for (_ep_k, skey) in srv._session_replay_buffers)
        rev_ok, _closed_cnt, _reason = await srv.revoke_single_session(sess_sid)
        assert rev_ok is True
        assert not any(skey == f"sid:{sess_sid}" for (_ep_k, skey) in srv._session_replay_buffers)

        # Full token rotation purges all prior-epoch replay buffers
        async with websockets.connect(
            f"ws://127.0.0.1:{port}/ws?resume=1",
            additional_headers={"Authorization": f"Bearer {token}"},
        ) as ws_master:
            _ = json.loads(await asyncio.wait_for(ws_master.recv(), timeout=4.0))
            assert len(srv._session_replay_buffers) >= 1
        ok_rot, _c_rot, new_ep = await srv.revoke_all_tokens()
        assert ok_rot is True
        assert not any(ep_k < new_ep for (ep_k, _sk) in srv._session_replay_buffers)
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=4.0)


# ---------------------------------------------------------------------------
# 3. /admin/endpoints registration, endpoints_update broadcast & strict CSWSH guard
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_admin_endpoints_live_broadcast_and_exact_cross_tunnel_origin_guard(tmp_path: Path) -> None:
    token = "tok-ep-v32-77"
    srv, port = _make_server(tmp_path, token)
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        await asyncio.sleep(0.25)
        assert srv.admin_port > 0
        admin_base = f"http://127.0.0.1:{srv.admin_port}"

        # Unauthorized call -> 403
        st_unauth, _, _ = await asyncio.to_thread(
            _http_call,
            f"{admin_base}/admin/endpoints",
            method="POST",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"tunnel_url": "https://pri-a.trycloudflare.com"}).encode("utf-8"),
        )
        assert st_unauth == 403

        # Private/non-HTTPS URL -> 400
        st_bad, _, _ = await asyncio.to_thread(
            _http_call,
            f"{admin_base}/admin/endpoints",
            method="POST",
            headers={"Content-Type": "application/json", "X-Admin-Token": srv.admin_secret},
            body=json.dumps({"tunnel_url": "http://192.168.1.5:8766"}).encode("utf-8"),
        )
        assert st_bad == 400

        async with websockets.connect(
            f"ws://127.0.0.1:{port}/ws",
            additional_headers={"Authorization": f"Bearer {token}"},
        ) as ws:
            hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=4.0))
            assert hello["endpoints"] == {}

            # Register primary + warm standby tunnels via loopback /admin/endpoints
            st_ok, _, body_ok = await asyncio.to_thread(
                _http_call,
                f"{admin_base}/admin/endpoints",
                method="POST",
                headers={"Content-Type": "application/json", "X-Admin-Token": srv.admin_secret},
                body=json.dumps(
                    {
                        "tunnel_url": "https://pri-a.trycloudflare.com",
                        "backup_tunnel_urls": ["https://stb-b.trycloudflare.com"],
                    }
                ).encode("utf-8"),
            )
            assert st_ok == 200
            res_ok = json.loads(body_ok.decode("utf-8"))
            assert res_ok["endpoints"] == {
                "tunnel_url": "https://pri-a.trycloudflare.com",
                "backup_tunnel_urls": ["https://stb-b.trycloudflare.com"],
            }

            # Online WS client immediately receives endpoints_update broadcast
            ep_msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=4.0))
            assert ep_msg["type"] == "endpoints_update"
            assert ep_msg["endpoints"]["tunnel_url"] == "https://pri-a.trycloudflare.com"
            assert ep_msg["endpoints"]["backup_tunnel_urls"] == ["https://stb-b.trycloudflare.com"]

        # Exact cross-tunnel Origin between registered pri-a and stb-b is allowed for /ping CORS and /ws
        assert srv._is_allowed_origin("https://pri-a.trycloudflare.com", "stb-b.trycloudflare.com") is True
        assert srv._is_allowed_origin("https://evil-attacker.trycloudflare.com", "stb-b.trycloudflare.com") is False

        st_ping, hdrs_ping, _ = await asyncio.to_thread(
            _http_call,
            f"http://127.0.0.1:{port}/ping",
            headers={
                "Host": "stb-b.trycloudflare.com",
                "Origin": "https://pri-a.trycloudflare.com",
            },
        )
        assert st_ping == 200
        assert hdrs_ping.get("access-control-allow-origin") == "https://pri-a.trycloudflare.com"

        async with websockets.connect(
            f"ws://127.0.0.1:{port}/ws",
            origin="https://pri-a.trycloudflare.com",
            additional_headers={"Authorization": f"Bearer {token}"},
        ) as ws_cross:
            h_cross = json.loads(await asyncio.wait_for(ws_cross.recv(), timeout=4.0))
            assert h_cross["type"] == "hello"

        # Unregistered third-party *.trycloudflare.com Origin MUST still be rejected with 4003 CSWSH guard!
        async with websockets.connect(
            f"ws://127.0.0.1:{port}/ws",
            origin="https://evil-attacker.trycloudflare.com",
            additional_headers={"Authorization": f"Bearer {token}"},
        ) as ws_evil:
            with pytest.raises(websockets.exceptions.ConnectionClosedError) as exc_info:
                await asyncio.wait_for(ws_evil.recv(), timeout=4.0)
            assert exc_info.value.rcvd is not None and exc_info.value.rcvd.code == 4003
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=4.0)


# ---------------------------------------------------------------------------
# 4. cloudflared flags, /quicktunnel probe, beacon backup_tunnel_urls & Launcher 0s failover
# ---------------------------------------------------------------------------


def test_cloudflared_flags_quicktunnel_probe_and_beacon_backup_urls(tmp_path: Path) -> None:
    cmd_q, _env_q, _ = build_cloudflared_launch(Path("cloudflared.exe"), 8766, 51001)
    assert "--grace-period" in cmd_q and "45s" in cmd_q
    assert "--retries" in cmd_q and "20" in cmd_q

    # Spin up tiny local HTTP server emulating cloudflared metrics /quicktunnel
    class _QuickHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/quicktunnel":
                payload = json.dumps({"hostname": "warm-standby-demo.trycloudflare.com"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *_args: Any) -> None:
            pass

    httpd = HTTPServer(("127.0.0.1", 0), _QuickHandler)
    m_port = int(httpd.server_address[1])
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        assert query_cloudflared_quicktunnel_url(m_port, timeout=1.5) == "https://warm-standby-demo.trycloudflare.com"
    finally:
        httpd.shutdown()
        httpd.server_close()

    # Beacon encrypt/decrypt roundtrip with backup_tunnel_urls (sanitizes invalid/duplicate URLs)
    tok = "beacon-multi-tunnel-tok"
    env_b, _ = beacon_mod.build_static_pwa_bundle(
        PROJECT_ROOT,
        tmp_path / "stage_ha",
        owner="alice",
        repo="stayy",
        access_token=tok,
        tunnel_url="https://pri-one.trycloudflare.com",
        backup_tunnel_urls=[
            "https://pri-one.trycloudflare.com",  # duplicate of primary -> stripped
            "http://192.168.1.9:8766",  # private/http -> stripped
            "https://stb-two.trycloudflare.com/",
        ],
        lan_url="http://192.168.1.10:8766",
        host_id="host-ha-01",
    )
    dec = beacon_mod.decrypt_beacon_payload(env_b, tok)
    assert dec["tunnel_url"] == "https://pri-one.trycloudflare.com"
    assert dec["backup_tunnel_urls"] == ["https://stb-two.trycloudflare.com"]


def test_launcher_preserves_domain_up_to_75s_and_promotes_warm_standby_in_zero_seconds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _StubProc:
        def __init__(self, pid: int, alive: bool = True) -> None:
            self.pid = pid
            self._alive = alive

        def poll(self) -> int | None:
            return None if self._alive else 1

    app = ln_mod.LauncherApp.__new__(ln_mod.LauncherApp)
    app.settings = ln_mod.LauncherSettings(
        active_model="m",
        workspace=str(tmp_path),
        web_pwa_enabled=True,
        web_pwa_port=8766,
        web_access_token="tok-ha",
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
    app._host_id = "host-ha"
    app._ios_pages_url = ""
    app._active_pair_code = "pair-ok"
    app._active_pair_issued_mono = time.monotonic()
    app._auth_state_corrupted = False
    app._ecosystem_health = {}
    app._server_proc = _StubProc(1001, True)
    app._tunnel_proc = _StubProc(2001, True)
    app._tunnel_url = "https://primary-keep.trycloudflare.com"
    app._pending_named_tunnel_url = ""
    app._tunnel_gen = 1
    app._tunnel_metrics_port = 51101
    app._tunnel_started_mono = time.monotonic() - 180.0
    app._tunnel_unready_since_mono = time.monotonic() - 45.0  # 45s unready (< 75s grace!)
    app._tunnel_ready_conns = 0
    app._tunnel_last_e2e_check_mono = 0.0
    app._tunnel_e2e_fail_count = 0
    app._tunnel_consecutive_restarts = 0
    app._tunnel_last_restart_mono = 0.0
    app._standby_tunnel_proc = _StubProc(3001, True)
    app._standby_tunnel_url = "https://standby-ready.trycloudflare.com"
    app._standby_tunnel_gen = 1
    app._standby_tunnel_metrics_port = 51102
    app._standby_tunnel_started_mono = time.monotonic() - 150.0
    app._standby_tunnel_unready_since_mono = 0.0
    app._standby_tunnel_ready_conns = 2
    app._standby_last_restart_mono = time.monotonic() - 150.0
    app._last_pushed_endpoints_sig = ("", ())
    app._auto_restart_timestamps = []
    app._op_lock = threading.Lock()
    app._enqueue_log = lambda *_a, **_kw: None
    app._post_ui = lambda *_a, **_kw: None
    app._render_inline_qr = lambda: None
    pushed_calls: list[dict[str, Any]] = []

    def _fake_admin(method: str, path: str, *, payload: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
        if path == "/admin/health":
            return {"ok": True, "pair_code_valid": True, "clients": 1, "endpoints": {}}
        if path == "/admin/endpoints" and isinstance(payload, dict):
            pushed_calls.append(payload)
            return {"ok": True}
        return {"ok": True}

    app._admin_request = _fake_admin  # type: ignore[method-assign]
    killed_pids: list[int] = []
    cold_restarts = {"n": 0}
    app._launch_tunnel = lambda: cold_restarts.__setitem__("n", cold_restarts["n"] + 1)  # type: ignore[method-assign]
    app._launch_standby_tunnel = lambda: None  # type: ignore[method-assign]

    with monkeypatch.context() as mp:
        mp.setattr(ln_mod, "probe_stayy_gateway_identity", lambda *_a, **_kw: "stayy")
        mp.setattr(
            ln_mod,
            "probe_cloudflared_ready",
            lambda mport, **_kw: (False, 0) if mport == 51101 else (True, 2),
        )
        mp.setattr(ln_mod, "kill_pid_tree", lambda pid: killed_pids.append(pid))

        # (a) At 45s unready (< 75s grace): primary MUST NOT be killed (preserves random hostname during proxy switch)
        app._health_poll_once()
        assert killed_pids == []
        assert app._tunnel_url == "https://primary-keep.trycloudflare.com"
        assert cold_restarts["n"] == 0

        # (b) When primary actually crashes (poll() != None), warm standby is promoted in 0s with zero cold restart
        app._tunnel_proc._alive = False
        app._health_poll_once()
        assert app._tunnel_url == "https://standby-ready.trycloudflare.com"
        assert app._tunnel_proc is not None and app._tunnel_proc.pid == 3001
        assert app._standby_tunnel_proc is None
        assert cold_restarts["n"] == 0
        # Give daemon push thread a brief tick to invoke /admin/endpoints
        time.sleep(0.1)
        assert any(c.get("tunnel_url") == "https://standby-ready.trycloudflare.com" for c in pushed_calls)
