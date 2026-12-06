from __future__ import annotations

import asyncio
import json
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
from dotenv import dotenv_values

import stayy.beacon as beacon_mod
import stayy.setup_wizard as wizard_mod
import stayy.tunnel_utils as tun_mod
from stayy.agy_session import SessionManager
from stayy.config import BridgeConfig
from stayy.web_pwa import PROJECT_ROOT, WebPwaServer


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_tailscale_https_url_validation_matrix() -> None:
    """Validate Tailscale HTTPS URL normalization and strict domain/scheme rejection."""
    assert tun_mod.validate_tailscale_https_url("") == (True, "disabled", "")
    assert tun_mod.validate_tailscale_https_url("https://DevBox.TailNet123.ts.net/") == (
        True,
        "tailscale",
        "https://devbox.tailnet123.ts.net",
    )
    assert tun_mod.validate_tailscale_https_url("https://pc.tail1.ts.net:8443") == (
        True,
        "tailscale",
        "https://pc.tail1.ts.net:8443",
    )

    invalid_cases = [
        "   ",
        "http://pc.tail.ts.net",
        "https://ts.net",
        "https://pc.example.com",
        "https://100.64.0.1",
        "https://localhost",
        "https://user:pass@pc.tail.ts.net",
        "https://pc.tail.ts.net?token=leak",
        "https://pc.tail.ts.net#frag",
        "https://pc.tail.ts.net:",
        "https://pc.tail.ts.net:70000",
        "https://pc.tail.ts.net\nbad",
        "https://bad_label.tail.ts.net",
    ]
    for bad in invalid_cases:
        ok, mode, msg = tun_mod.validate_tailscale_https_url(bad)
        assert ok is False and mode == "error" and msg, f"Expected rejection for {bad!r}"


def test_tailscale_serve_command_status_and_connectivity_plan() -> None:
    """Test Tailscale Serve command generation, status detection, and priority ordering."""
    assert tun_mod.build_tailscale_serve_command(8766) == [
        "tailscale",
        "serve",
        "--bg",
        "--https=443",
        "http://127.0.0.1:8766",
    ]
    assert tun_mod.build_tailscale_serve_command(9000, https_port=8443) == [
        "tailscale",
        "serve",
        "--bg",
        "--https=8443",
        "http://127.0.0.1:9000",
    ]
    for bad_port in (0, 65536, True):
        with pytest.raises(ValueError):
            tun_mod.build_tailscale_serve_command(bad_port)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        tun_mod.build_tailscale_serve_command(8766, https_port=80)

    # Not installed
    st_missing = tun_mod.detect_tailscale_status(which=lambda _n: None, local_port=8766)
    assert st_missing["installed"] is False and st_missing["running"] is False

    # Installed & running with DNSName + serve status
    def _fake_runner(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1:3] == ["status", "--json"]:
            payload = {
                "BackendState": "Running",
                "Self": {"DNSName": "dev-pc.tail999.ts.net."},
                "CertDomains": ["dev-pc.tail999.ts.net"],
            }
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload), stderr="")
        if cmd[1:4] == ["serve", "status", "--json"]:
            serve_payload = {"Web": {"dev-pc.tail999.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8766"}}}}}
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(serve_payload), stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

    st_ok = tun_mod.detect_tailscale_status(
        which=lambda _n: "C:\\Program Files\\Tailscale\\tailscale.exe",
        runner=_fake_runner,
        local_port=8766,
    )
    assert st_ok["installed"] is True
    assert st_ok["running"] is True
    assert st_ok["dns_name"] == "dev-pc.tail999.ts.net"
    assert st_ok["https_url"] == "https://dev-pc.tail999.ts.net"
    assert st_ok["serve_configured"] is True

    plan = tun_mod.build_connectivity_plan(
        tunnel_token="cf-tok-1234",
        public_base_url="https://stayy.example.com",
        tailscale_https_url="https://dev-pc.tail999.ts.net",
        lan_url="http://192.168.1.20:8766",
    )
    assert plan["ok"] is True
    assert plan["preferred_channel"] == "tailscale"
    assert [c["kind"] for c in plan["channels"]] == ["tailscale", "named_tunnel", "lan"]


def test_setup_wizard_named_tunnel_tailscale_and_doctor_redaction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify atomic .env setup helpers, fail-closed validation, and zero secret leaks in run_doctor."""
    cf_secret = "super-secret-cf-tunnel-token-987654"
    ok_bad, msg_bad = wizard_mod.configure_named_tunnel(
        tmp_path,
        tunnel_token=cf_secret,
        public_base_url="http://localhost:8766",
    )
    assert ok_bad is False
    assert cf_secret not in msg_bad
    assert not (tmp_path / ".env").exists()

    ok_good, msg_good = wizard_mod.configure_named_tunnel(
        tmp_path,
        tunnel_token=cf_secret,
        public_base_url="https://hub.example.org/",
    )
    assert ok_good is True
    assert cf_secret not in msg_good
    env_vals = dotenv_values(tmp_path / ".env")
    assert env_vals["CLOUDFLARE_TUNNEL_ENABLED"] == "true"
    assert env_vals["CLOUDFLARE_TUNNEL_TOKEN"] == cf_secret
    assert env_vals["PUBLIC_BASE_URL"] == "https://hub.example.org"
    assert env_vals["TRUST_CF_PROXY_HEADERS"] == "true"

    # Tailscale configure: serve failure must NOT mutate .env
    def _failing_serve_runner(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1:3] == ["status", "--json"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"BackendState": "Running", "Self": {"DNSName": "box.tail1.ts.net."}}),
                stderr="",
            )
        if cmd[1] == "serve":
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="serve denied")
        return subprocess.CompletedProcess(cmd, 0, stdout="{}", stderr="")

    ok_ts_fail, _, _ = wizard_mod.configure_tailscale_https(
        tmp_path,
        local_port=8766,
        apply_serve=True,
        which=lambda _n: "tailscale",
        runner=_failing_serve_runner,
    )
    assert ok_ts_fail is False
    assert (dotenv_values(tmp_path / ".env").get("TAILSCALE_HTTPS_URL") or "") == ""

    # Succeed when serve succeeds
    recorded_cmds: list[list[str]] = []

    def _passing_serve_runner(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        recorded_cmds.append(cmd)
        if cmd[1:3] == ["status", "--json"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"BackendState": "Running", "Self": {"DNSName": "box.tail1.ts.net."}}),
                stderr="",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="{}", stderr="")

    ok_ts, msg_ts, _ = wizard_mod.configure_tailscale_https(
        tmp_path,
        local_port=8766,
        apply_serve=True,
        which=lambda _n: "tailscale",
        runner=_passing_serve_runner,
    )
    assert ok_ts is True and "https://box.tail1.ts.net" in msg_ts
    assert any("serve" in c and "--https=443" in c for c in recorded_cmds)
    assert dotenv_values(tmp_path / ".env")["TAILSCALE_HTTPS_URL"] == "https://box.tail1.ts.net"

    # run_doctor must validate optional tailscale without leaking any tokens
    monkeypatch.setattr(
        wizard_mod,
        "detect_tailscale_status",
        lambda **_kw: {"installed": False, "running": False, "serve_configured": False, "recommended_serve_cmd": []},
    )
    report = wizard_mod.run_doctor(tmp_path, ide_store_dir=tmp_path / "ide", codex_store_dir=tmp_path / "cdx")
    dumped = json.dumps(report, ensure_ascii=False)
    web_tok = str(dotenv_values(tmp_path / ".env")["WEB_ACCESS_TOKEN"] or "")
    assert cf_secret not in dumped
    assert web_tok and web_tok not in dumped
    ts_check = next(c for c in report["checks"] if c["name"] == "tailscale_https_optional")
    assert ts_check["ok"] is True and ts_check["tailscale_url"] == "https://box.tail1.ts.net"
    assert report["connectivity"]["preferred_channel"] == "tailscale"


@pytest.mark.asyncio
async def test_server_ping_hello_tailscale_origin_and_beacon_multicandidate(tmp_path: Path) -> None:
    """Verify zero-credential /ping metadata, strict CORS, Tailscale HTTPS origin/cookie, hello endpoints, and beacon."""
    port = _free_port()
    token = "phase1-server-test-token-2026"
    env_p = tmp_path / ".env"
    env_p.write_text(f"WEB_ACCESS_TOKEN={token}\n", encoding="utf-8")

    cfg = BridgeConfig(
        agy_executable=sys.executable,
        agy_workspace=tmp_path,
        agy_model="balanced",
        web_pwa_enabled=True,
        web_pwa_host="127.0.0.1",
        web_pwa_port=port,
        web_access_token=token,
        public_base_url="https://stayy.example.com",
        cloudflare_tunnel_token="cf-tok-valid-123",
        tailscale_https_url="https://devbox.tail77.ts.net",
        host_label="Dev-Workstation",
        allowed_origins=("https://alice.github.io",),
        remote_desktop_enabled=False,
        agy_prewarm=False,
    )
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        token,
        env_path=env_p,
        runtime_dir=tmp_path / "rt",
        ide_store_dir=tmp_path / "ide",
        cli_store_dir=tmp_path / "cli",
        codex_store_dir=tmp_path / "cdx",
        dsh_store_dir=tmp_path / "dsh",
        workbuddy_store_dir=tmp_path / "wb",
        copilot_store_dir=tmp_path / "cop",
        api_sessions_dir=tmp_path / "api",
        local_app_data=tmp_path / "app",
        ecosystem_project_dir=tmp_path,
        continuation_map_path=tmp_path / "cmap.json",
        pc_system_inspector=lambda _w: {"ok": True},
    )
    stop_ev = asyncio.Event()
    task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)

        # 1. Zero-credential GET /ping returns host_id, host_label, protocol_version=2, strict CORS
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def _sync_open(req: urllib.request.Request) -> tuple[int, dict[str, str], bytes]:
            with opener.open(req, timeout=4.0) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return int(resp.status), hdrs, resp.read()

        req_allowed = urllib.request.Request(
            f"http://127.0.0.1:{port}/ping",
            headers={"Origin": "https://alice.github.io"},
        )
        st_a, hdrs_a, body_a = await asyncio.to_thread(_sync_open, req_allowed)
        assert st_a == 200
        assert hdrs_a.get("access-control-allow-origin") == "https://alice.github.io"
        ping_data = json.loads(body_a.decode("utf-8"))
        assert ping_data["ok"] is True
        assert ping_data["service"] == "stayy"
        assert ping_data["host_id"] == srv.auth.host_id
        assert ping_data["host_label"] == "Dev-Workstation"
        assert ping_data["protocol_version"] == 2

        req_foreign = urllib.request.Request(
            f"http://127.0.0.1:{port}/ping",
            headers={"Origin": "https://evil.example"},
        )
        st_f, hdrs_f, _ = await asyncio.to_thread(_sync_open, req_foreign)
        assert st_f == 200
        assert "access-control-allow-origin" not in hdrs_f

        # 2. Tailscale *.ts.net Host + HTTPS Origin issues __Host-stayy_session Secure cookie
        req_login = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/auth/login",
            data=b"",
            method="POST",
            headers={
                "Host": "devbox.tail77.ts.net",
                "Origin": "https://devbox.tail77.ts.net",
                "Authorization": f"Bearer {token}",
            },
        )
        st_l, hdrs_l, _ = await asyncio.to_thread(_sync_open, req_login)
        assert st_l == 200
        set_cookie = hdrs_l.get("set-cookie") or ""
        assert "__Host-stayy_session=" in set_cookie
        assert "Secure" in set_cookie

        # 3. WebSocket hello exposes host_label & non-credential endpoints summary
        async with websockets.connect(
            f"ws://127.0.0.1:{port}/ws",
            origin="https://alice.github.io",
            additional_headers={"Authorization": f"Bearer {token}"},
        ) as ws:
            hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=4.0))
            assert hello["type"] == "hello"
            assert hello["host_id"] == srv.auth.host_id
            assert hello["host_label"] == "Dev-Workstation"
            assert hello["endpoints"] == {
                "tailscale_url": "https://devbox.tail77.ts.net",
                "named_tunnel_url": "https://stayy.example.com",
            }
            assert token not in json.dumps(hello)

        # 4. Beacon multi-candidate payload roundtrip + backward compatibility
        stage_multi = tmp_path / "stage_multi"
        env_multi, _ = beacon_mod.build_static_pwa_bundle(
            PROJECT_ROOT,
            stage_multi,
            owner="alice",
            repo="stayy",
            access_token=token,
            tunnel_url="https://quick.trycloudflare.com",
            lan_url=f"http://127.0.0.1:{port}",
            host_id=srv.auth.host_id,
            tailscale_url="https://devbox.tail77.ts.net",
            named_tunnel_url="https://stayy.example.com",
            host_label="Dev-Workstation",
        )
        dec_multi = beacon_mod.decrypt_beacon_payload(env_multi, token)
        assert dec_multi["tailscale_url"] == "https://devbox.tail77.ts.net"
        assert dec_multi["named_tunnel_url"] == "https://stayy.example.com"
        assert dec_multi["host_label"] == "Dev-Workstation"
        assert dec_multi["host_id"] == srv.auth.host_id

        # Backward compatible call without new kwargs
        stage_legacy = tmp_path / "stage_legacy"
        env_legacy, _ = beacon_mod.build_static_pwa_bundle(
            PROJECT_ROOT,
            stage_legacy,
            owner="alice",
            repo="stayy",
            access_token=token,
            tunnel_url="https://quick.trycloudflare.com",
            lan_url=f"http://127.0.0.1:{port}",
            host_id=srv.auth.host_id,
        )
        dec_legacy = beacon_mod.decrypt_beacon_payload(env_legacy, token)
        assert "tailscale_url" not in dec_legacy
        assert dec_legacy["tunnel_url"] == "https://quick.trycloudflare.com"
    finally:
        stop_ev.set()
        await asyncio.wait_for(task, timeout=5.0)
