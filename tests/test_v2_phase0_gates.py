from __future__ import annotations

import asyncio
import json
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import pytest
import websockets

import stayy.web_pwa as wp_mod
from stayy.agy_session import SessionManager
from stayy.config import BridgeConfig
from stayy.monitors import build_topology_from_rects
from stayy.web_pwa import WebPwaServer


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_cfg(tmp_path: Path, **overrides: Any) -> BridgeConfig:
    base: dict[str, Any] = {
        "agy_executable": sys.executable,
        "agy_workspace": tmp_path,
        "agy_model": "balanced-test",
        "agy_effort": "",
        "agy_timeout_seconds": 30,
        "progress_notice_delay_seconds": 0,
        "log_level": "DEBUG",
        "web_pwa_enabled": True,
        "web_pwa_host": "127.0.0.1",
        "web_pwa_port": _free_port(),
        "web_access_token": "phase0-gate-master-token-2026",
        "remote_desktop_enabled": True,
    }
    base.update(overrides)
    return BridgeConfig(**base)


def _admin_http_json(
    port: int, secret: str, method: str, path: str, body: dict[str, Any] | None = None
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"X-Admin-Token": secret}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=4.0) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return int(err.code), json.loads(err.read().decode("utf-8"))


@pytest.mark.asyncio
async def test_p0_queued_desktop_input_revoked_zero_exec_and_peer_survives(tmp_path: Path) -> None:
    """Astra P0 counterexample: queued desktop input for a revoked device executes 0 times while peer B survives."""
    cfg = _make_cfg(tmp_path)
    rt = tmp_path / ".rt_p0_queue"
    env_p = tmp_path / ".env.p0_queue"
    env_p.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")

    entered_first = threading.Event()
    release_first = threading.Event()
    executed: list[tuple[str, float, float]] = []

    def _desk_handler(
        act: str, xr: float, yr: float, _key: str = "", _text: str = "", **_kw: Any
    ) -> tuple[bool, str]:
        executed.append((act, xr, yr))
        if abs(xr - 0.12) < 0.02:
            entered_first.set()
            release_first.wait(timeout=4.0)
        return True, "ok"

    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        env_path=env_p,
        runtime_dir=rt,
        admin_secret="p0-admin-secret-q",
        ide_store_dir=tmp_path / "ide_q",
        cli_store_dir=tmp_path / "cli_q",
        desktop_input_handler=_desk_handler,
        pc_system_inspector=lambda _w: {"ok": True},
    )
    stop_ev = asyncio.Event()
    task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.05)

        s_a = srv.auth.issue_session_token(ttl_sec=3600, device_label="DevA", ip="10.1.0.1")
        s_b = srv.auth.issue_session_token(ttl_sec=3600, device_label="DevB", ip="10.1.0.2")
        sid_a = s_a.split(".")[3]

        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws"
        async with (
            websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={s_a}"}) as ws_a,
            websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={s_b}"}) as ws_b,
        ):
            assert json.loads(await asyncio.wait_for(ws_a.recv(), timeout=3.0))["type"] == "hello"
            assert json.loads(await asyncio.wait_for(ws_b.recv(), timeout=3.0))["type"] == "hello"

            # 1) DevA sends first input that blocks inside desk_input_lock
            await ws_a.send(json.dumps({"type": "desktop_input", "action": "click", "x_ratio": 0.12, "y_ratio": 0.25}))
            assert await asyncio.to_thread(entered_first.wait, 3.0) is True

            # 2) DevA queues second input behind the held lock
            await ws_a.send(json.dumps({"type": "desktop_input", "action": "click", "x_ratio": 0.88, "y_ratio": 0.75}))
            await asyncio.sleep(0.08)

            # 3) Revoke DevA while second input is queued, then release lock
            st_rev, rev_body = await asyncio.to_thread(
                _admin_http_json,
                srv.admin_port,
                srv.admin_secret,
                "POST",
                "/admin/devices/revoke",
                {"session_id": sid_a},
            )
            assert st_rev == 200 and rev_body["ok"] is True
            release_first.set()

            with pytest.raises(websockets.exceptions.ConnectionClosed) as exc_info:
                while True:
                    await asyncio.wait_for(ws_a.recv(), timeout=3.0)
            assert (exc_info.value.rcvd.code if exc_info.value.rcvd else None) == 4001

            await asyncio.sleep(0.12)
            assert all(abs(x - 0.88) > 0.05 for _, x, _ in executed), f"Revoked queued click executed: {executed}"

            # 4) Peer DevB continues to ping & execute desktop clicks cleanly
            await ws_b.send(json.dumps({"type": "ping", "ts": 9001}))
            got_pong = False
            for _ in range(10):
                msg = json.loads(await asyncio.wait_for(ws_b.recv(), timeout=3.0))
                if msg.get("type") == "pong" and msg.get("ts") == 9001:
                    got_pong = True
                    break
            assert got_pong is True

            await ws_b.send(json.dumps({"type": "desktop_input", "action": "click", "x_ratio": 0.42, "y_ratio": 0.42}))
            for _ in range(25):
                if any(abs(x - 0.42) < 0.02 for _, x, _ in executed):
                    break
                await asyncio.sleep(0.05)
            assert any(abs(x - 0.42) < 0.02 for _, x, _ in executed)
    finally:
        release_first.set()
        stop_ev.set()
        await asyncio.wait_for(task, timeout=5.0)


@pytest.mark.asyncio
async def test_p0_ws_origin_rejects_null_and_foreign_origins(tmp_path: Path) -> None:
    """Verify Canvas null-origin isolation never weakens WebSocket Origin validation."""
    cfg = _make_cfg(tmp_path, remote_desktop_enabled=False)
    rt = tmp_path / ".rt_p0_orig"
    env_p = tmp_path / ".env.p0_orig"
    env_p.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")

    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        env_path=env_p,
        runtime_dir=rt,
        admin_secret="p0-admin-secret-o",
        ide_store_dir=tmp_path / "ide_o",
        cli_store_dir=tmp_path / "cli_o",
        pc_system_inspector=lambda _w: {"ok": True},
    )
    stop_ev = asyncio.Event()
    task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.05)

        for bad_origin in ("null", "http://evil.example", "https://evil.example"):
            with pytest.raises(websockets.exceptions.ConnectionClosed) as exc_info:
                async with websockets.connect(
                    f"ws://127.0.0.1:{cfg.web_pwa_port}/ws",
                    origin=bad_origin,
                    additional_headers={"Authorization": f"Bearer {cfg.web_access_token}"},
                ) as ws_bad:
                    await asyncio.wait_for(ws_bad.recv(), timeout=3.0)
            assert (exc_info.value.rcvd.code if exc_info.value.rcvd else None) == 4003
    finally:
        stop_ev.set()
        await asyncio.wait_for(task, timeout=5.0)


@pytest.mark.asyncio
async def test_p0_revoked_device_live_screen_stops_and_peer_continues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify revoking device A immediately stops its live-screen frame stream & invalidates its tickets while peer B keeps receiving valid frames."""
    topo = build_topology_from_rects([(r"\\.\DISPLAY1", 0, 0, 1280, 720, True)])
    monkeypatch.setattr(wp_mod, "enumerate_monitors", lambda: topo)

    fake_jpg = tmp_path / "live_screen_dummy.jpg"
    jpg_bytes = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"
    fake_jpg.write_bytes(jpg_bytes)
    monkeypatch.setattr(wp_mod, "PROJECT_INBOX_DIR", tmp_path)

    cfg = _make_cfg(tmp_path)
    rt = tmp_path / ".rt_p0_live"
    env_p = tmp_path / ".env.p0_live"
    env_p.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")

    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        env_path=env_p,
        runtime_dir=rt,
        admin_secret="p0-admin-secret-l",
        ide_store_dir=tmp_path / "ide_l",
        cli_store_dir=tmp_path / "cli_l",
        desktop_input_handler=lambda *_a, **_kw: (True, "ok"),
        pc_system_inspector=lambda _w: {"ok": True},
    )
    srv._screen_capturer = lambda *_a, **_kw: fake_jpg
    srv._cursor_reader = lambda **_kw: {"screen_w": 1280, "screen_h": 720, "x_ratio": 0.5, "y_ratio": 0.5}

    stop_ev = asyncio.Event()
    task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.05)

        s_a = srv.auth.issue_session_token(ttl_sec=3600, device_label="LiveA", ip="10.2.0.1")
        s_b = srv.auth.issue_session_token(ttl_sec=3600, device_label="LiveB", ip="10.2.0.2")
        sid_a = s_a.split(".")[3]
        sid_b = s_b.split(".")[3]

        async def _recv_frame(ws_conn) -> dict[str, Any]:
            for _ in range(20):
                msg = json.loads(await asyncio.wait_for(ws_conn.recv(), timeout=4.0))
                if msg.get("type") == "desktop_frame":
                    return msg
            raise AssertionError("Did not receive desktop_frame")

        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws"
        async with (
            websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={s_a}"}) as ws_a,
            websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={s_b}"}) as ws_b,
        ):
            assert json.loads(await asyncio.wait_for(ws_a.recv(), timeout=3.0))["type"] == "hello"
            assert json.loads(await asyncio.wait_for(ws_b.recv(), timeout=3.0))["type"] == "hello"

            await ws_a.send(json.dumps({"type": "live_screen", "enable": True, "interval_ms": 200}))
            await ws_b.send(json.dumps({"type": "live_screen", "enable": True, "interval_ms": 200}))
            fa = await _recv_frame(ws_a)
            fb1 = await _recv_frame(ws_b)
            assert str(fa["media_ticket"]).startswith("m2.") and fa["media_ticket"].split(".")[4] == sid_a
            assert str(fb1["media_ticket"]).startswith("m2.") and fb1["media_ticket"].split(".")[4] == sid_b

            st_rev, rev_body = await asyncio.to_thread(
                _admin_http_json,
                srv.admin_port,
                srv.admin_secret,
                "POST",
                "/admin/devices/revoke",
                {"session_id": sid_a},
            )
            assert st_rev == 200 and rev_body["ok"] is True

            with pytest.raises(websockets.exceptions.ConnectionClosed) as exc_info:
                while True:
                    await asyncio.wait_for(ws_a.recv(), timeout=3.0)
            assert (exc_info.value.rcvd.code if exc_info.value.rcvd else None) == 4001

            def _fetch(mid: str, tkt: str) -> tuple[int, bytes]:
                u = f"http://127.0.0.1:{cfg.web_pwa_port}/dl/{mid}?ticket={urllib.parse.quote(tkt)}"
                try:
                    with urllib.request.urlopen(u, timeout=4.0) as r:
                        return int(r.status), r.read()
                except urllib.error.HTTPError as err:
                    return int(err.code), b""

            st_a, _ = await asyncio.to_thread(_fetch, fa["media_id"], fa["media_ticket"])
            assert st_a == 401

            # Peer B keeps receiving fresh live frames after A's revocation
            fb2 = await _recv_frame(ws_b)
            st_b, body_b = await asyncio.to_thread(_fetch, fb2["media_id"], fb2["media_ticket"])
            assert st_b == 200 and body_b == jpg_bytes
    finally:
        stop_ev.set()
        await asyncio.wait_for(task, timeout=5.0)


def test_p0_session_execution_guard_unit_invariants(tmp_path: Path) -> None:
    """Verify SessionExecutionGuard enforces epoch, expiry, single-session revocation, and desktop capability gen."""
    cfg = _make_cfg(tmp_path)
    rt = tmp_path / ".rt_p0_guard"
    env_p = tmp_path / ".env.p0_guard"
    env_p.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")

    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        env_path=env_p,
        runtime_dir=rt,
        admin_secret="p0-admin-secret-g",
        ide_store_dir=tmp_path / "ide_g",
        cli_store_dir=tmp_path / "cli_g",
        desktop_input_handler=lambda *_a, **_kw: (True, "ok"),
        pc_system_inspector=lambda _w: {"ok": True},
    )
    guard = srv.execution_guard

    s_a = srv.auth.issue_session_token(ttl_sec=3600, device_label="GuardA", ip="10.3.0.1")
    sid_a = s_a.split(".")[3]
    exp_a = int(s_a.split(".")[2])
    cur_ep = srv.auth.current_epoch()

    class _DummyWs:
        pass

    ws_a = _DummyWs()
    srv._clients.add(ws_a)  # type: ignore[arg-type]
    srv._client_epochs[ws_a] = cur_ep  # type: ignore[index]
    srv._client_expiries[ws_a] = exp_a  # type: ignore[index]
    srv._client_session_ids[ws_a] = sid_a  # type: ignore[index]

    gen0, desk_ok0 = guard.capture_desktop_generation()
    assert desk_ok0 is True
    assert guard.is_ws_authorized(ws_a) is True  # type: ignore[arg-type]
    assert guard.is_desktop_authorized(ws_a, expected_gen=gen0) is True  # type: ignore[arg-type]
    assert guard.is_capability_authorized(ws_a, "remote_desktop", expected_gen=gen0) is True  # type: ignore[arg-type]
    assert guard.is_capability_authorized(ws_a, "remote_clipboard") is False  # type: ignore[arg-type]
    assert guard.is_capability_authorized(ws_a, "unknown_future_cap") is False  # type: ignore[arg-type]

    # Generation bump invalidates prior captured gen
    srv._remote_desktop_gen += 1
    assert guard.is_desktop_authorized(ws_a, expected_gen=gen0) is False  # type: ignore[arg-type]

    # Live screen frame check requires matching sub_gen
    srv._screen_sub_gens[ws_a] = srv._remote_desktop_gen  # type: ignore[index]
    ok_sf, sf_sid, sf_exp = guard.authorize_screen_frame(ws_a)  # type: ignore[arg-type]
    assert ok_sf is True and sf_sid == sid_a and sf_exp == exp_a

    # Single-session revocation blocks WS auth & frame send immediately
    srv.auth.revoke_session(sid_a)
    assert guard.is_ws_authorized(ws_a) is False  # type: ignore[arg-type]
    assert guard.authorize_screen_frame(ws_a)[0] is False  # type: ignore[arg-type]

    # Expired session fails closed even if not revoked
    s_b = srv.auth.issue_session_token(ttl_sec=3600, device_label="GuardB", ip="10.3.0.2")
    ws_b = _DummyWs()
    srv._clients.add(ws_b)  # type: ignore[arg-type]
    srv._client_epochs[ws_b] = cur_ep  # type: ignore[index]
    srv._client_expiries[ws_b] = int(time.time()) - 5  # type: ignore[index]
    srv._client_session_ids[ws_b] = s_b.split(".")[3]  # type: ignore[index]
    assert guard.is_ws_authorized(ws_b) is False  # type: ignore[arg-type]

    # Stale epoch fails closed
    srv._client_expiries[ws_b] = int(time.time()) + 3600  # type: ignore[index]
    srv._client_epochs[ws_b] = cur_ep + 99  # type: ignore[index]
    assert guard.is_ws_authorized(ws_b) is False  # type: ignore[arg-type]
