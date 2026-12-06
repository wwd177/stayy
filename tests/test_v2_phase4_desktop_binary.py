"""Phase 4 behavioral tests: STF1 binary desktop stream, P50/P95 telemetry, adaptive profiles & revoke safety."""

from __future__ import annotations

import asyncio
import json
import socket
import struct
import sys
import time
import urllib.error
import urllib.request
from contextlib import suppress
from pathlib import Path
from typing import Any

import pytest
import websockets

from stayy.agy_session import SessionManager
from stayy.config import BridgeConfig
from stayy.desktop_stream import (
    BINARY_FRAME_MAGIC,
    AdaptiveStreamController,
    DesktopLatencyTracker,
    pack_binary_desktop_frame,
    unpack_binary_desktop_frame,
)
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
        "web_access_token": "phase4-secret-token-2026",
        "remote_desktop_enabled": True,
        "remote_clipboard_enabled": False,
        "remote_task_runner_enabled": False,
        "remote_git_write_enabled": False,
        "remote_terminal_enabled": False,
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
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return int(err.code), json.loads(err.read().decode("utf-8"))


def test_desktop_latency_tracker_adaptive_and_binary_frame_pack() -> None:
    tracker = DesktopLatencyTracker(max_samples=50)
    for i, ms in enumerate([10.0, 20.0, 30.0, 40.0, 100.0]):
        tracker.record_capture(ms, byte_len=1024 * (i + 1), now_mono=100.0 + i * 0.5)
    tracker.record_ack(sent_ms=1000.0, now_ms=1080.0)
    tracker.record_ack(sent_ms=2000.0, now_ms=2300.0)
    tracker.record_drop()

    summary = tracker.summary()
    assert summary["sample_count"] == 5
    assert summary["ack_count"] == 2
    assert summary["dropped_frames"] == 1
    assert summary["capture_p50_ms"] == 30.0
    assert summary["capture_p95_ms"] >= 80.0
    assert 180.0 <= summary["e2e_p50_ms"] <= 200.0
    assert summary["fps"] > 0.0
    assert summary["avg_kb"] == 3.0

    ctrl = AdaptiveStreamController(initial_tier="high")
    assert ctrl.current_tier() == "high"
    # Single slow frame does not jitter downgrade immediately
    assert ctrl.update(e2e_p95_ms=950.0, capture_ms=40.0)["tier"] == "high"
    # Second consecutive slow frame drops to balanced
    assert ctrl.update(e2e_p95_ms=950.0, capture_ms=40.0)["tier"] == "balanced"
    assert ctrl.update(e2e_p95_ms=1200.0, capture_ms=40.0)["tier"] == "balanced"
    assert ctrl.update(e2e_p95_ms=1200.0, capture_ms=40.0)["tier"] == "eco"
    # Four fast frames recover gradually eco -> balanced -> high
    for _ in range(4):
        ctrl.update(e2e_p95_ms=150.0, capture_ms=30.0)
    assert ctrl.current_tier() == "balanced"
    for _ in range(4):
        ctrl.update(e2e_p95_ms=150.0, capture_ms=30.0)
    assert ctrl.current_tier() == "high"

    jpeg_sample = b"\xff\xd8\xff\xe0MOCKJPEGDATA\xff\xd9"
    packed = pack_binary_desktop_frame({"type": "desktop_frame", "monitor_id": "屏幕1", "ts": 123}, jpeg_sample)
    assert packed.startswith(BINARY_FRAME_MAGIC)
    hdr, raw_img = unpack_binary_desktop_frame(packed)
    assert hdr["monitor_id"] == "屏幕1"
    assert raw_img == jpeg_sample

    with pytest.raises(ValueError):
        unpack_binary_desktop_frame(b"BAD!" + struct.pack(">I", 2) + b"{}")


@pytest.mark.asyncio
async def test_binary_live_screen_transport_ack_and_admin_telemetry(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws_phase4"
    ws_dir.mkdir()
    cfg = _make_cfg(ws_dir)
    rt = tmp_path / ".rt_phase4"
    env_p = tmp_path / ".env.phase4"
    env_p.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")

    admin_secret = "phase4-admin-secret"
    server = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        env_path=env_p,
        runtime_dir=rt,
        admin_secret=admin_secret,
        ide_store_dir=tmp_path / "ide_p4",
        cli_store_dir=tmp_path / "cli_p4",
        pc_system_inspector=lambda _w: {"ok": True},
    )

    shot_path = ws_dir / "shot.jpg"
    fake_jpeg = b"\xff\xd8\xff\xe0BINARYSHOT\xff\xd9"
    shot_path.write_bytes(fake_jpeg)
    server._screen_capturer = lambda *_args, **_kwargs: shot_path

    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(server.run(stop_ev))
    try:
        while server.admin_port == 0:
            await asyncio.sleep(0.03)

        tok = server.auth.issue_session_token(ttl_sec=3600, device_label="Phase4Phone", ip="10.4.0.1")
        sessions = server.auth.list_sessions({})
        assert len(sessions) == 1
        sid = str(sessions[0]["session_id"])

        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws"
        async with websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={tok}"}) as ws:
            hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
            assert hello["type"] == "hello"

            # Verify JSON fallback remains intact for single frame without binary opt-in
            await ws.send(json.dumps({"type": "desktop_frame", "monitor_id": "all"}))
            json_frame = None
            for _ in range(8):
                raw_msg = await asyncio.wait_for(ws.recv(), timeout=3.0)
                if isinstance(raw_msg, str):
                    cand = json.loads(raw_msg)
                    if cand.get("type") == "desktop_frame":
                        json_frame = cand
                        break
            assert json_frame is not None
            assert "media_id" in json_frame
            assert "telemetry" in json_frame

            # Request binary live_screen stream
            await ws.send(
                json.dumps(
                    {
                        "type": "live_screen",
                        "enable": True,
                        "interval_ms": 550,
                        "transport": "binary",
                    }
                )
            )
            bin_pkt = None
            for _ in range(10):
                msg = await asyncio.wait_for(ws.recv(), timeout=4.0)
                if isinstance(msg, (bytes, bytearray)):
                    bin_pkt = bytes(msg)
                    break
            assert bin_pkt is not None
            hdr, img_bytes = unpack_binary_desktop_frame(bin_pkt)
            assert hdr["type"] == "desktop_frame"
            assert hdr["binary"] is True
            assert img_bytes == fake_jpeg
            assert "phase4-secret-token-2026" not in json.dumps(hdr)

            # Ack frame back and inspect /admin/health telemetry
            await ws.send(
                json.dumps(
                    {
                        "type": "desktop_frame_ack",
                        "sent_ms": int(time.time() * 1000) - 25,
                        "render_ms": 4.2,
                    }
                )
            )
            await asyncio.sleep(0.15)
            h_code, health = await asyncio.to_thread(
                _admin_http_json, server.admin_port, admin_secret, "GET", "/admin/health"
            )
            assert h_code == 200
            tel = health.get("desktop_telemetry") or {}
            assert tel["sample_count"] >= 2
            assert tel["ack_count"] >= 1
            assert tel["adaptive_profile"]["tier"] in {"high", "balanced", "eco"}

            # Single-device revoke must close WS (4001) and clean screen subscriptions
            r_code, rev = await asyncio.to_thread(
                _admin_http_json,
                server.admin_port,
                admin_secret,
                "POST",
                "/admin/devices/revoke",
                {"session_id": sid},
            )
            assert r_code == 200
            assert rev.get("ok") is True

            close_code = None
            try:
                while True:
                    await asyncio.wait_for(ws.recv(), timeout=3.0)
            except websockets.ConnectionClosed as closed_exc:
                close_code = closed_exc.rcvd.code if closed_exc.rcvd is not None else closed_exc.code
            assert close_code == 4001

            deadline = time.monotonic() + 2.0
            while server._screen_subs and time.monotonic() < deadline:
                await asyncio.sleep(0.03)
            assert len(server._screen_subs) == 0
    finally:
        stop_ev.set()
        with suppress(asyncio.CancelledError):
            await asyncio.wait_for(srv_task, timeout=4.0)
