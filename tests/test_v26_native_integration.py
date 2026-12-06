from __future__ import annotations

import asyncio
import http.client
import json
import socket
import sys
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
from stayy.ecosystem.ai_cleaner import AiCleanerService  # noqa: E402
from stayy.ecosystem.super_teams import EMBEDDED_REQUIRED_FILES, SuperTeamsBridgeService  # noqa: E402
from stayy.launcher import format_ecosystem_status_summary  # noqa: E402
from stayy.notifier import SAFE_NOTIFY_TEMPLATES  # noqa: E402
from stayy.setup_wizard import run_doctor  # noqa: E402
from stayy.web_pwa import WebPwaServer  # noqa: E402
from stayy.win_tray import build_tray_menu_items  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_cfg(tmp_path: Path, *, workspace: Path) -> BridgeConfig:
    port = _free_port()
    return BridgeConfig(
        agy_executable=sys.executable,
        agy_workspace=workspace,
        web_access_token="v26-native-integration-token-12345678",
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


def _http_admin_call(port: int, method: str, path: str, *, secret: str = "") -> tuple[int, dict[str, Any]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    headers: dict[str, str] = {}
    if secret:
        headers["X-Admin-Token"] = secret
    try:
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        return resp.status, json.loads(raw) if raw else {}
    finally:
        conn.close()


class _RecordingNotifier:
    enabled = True

    def __init__(self) -> None:
        self.calls: list[tuple[list[str], str]] = []

    def notify_for_events(self, event_keys: list[str], *, kind: str = "approval") -> tuple[bool, str]:
        self.calls.append((list(event_keys), str(kind)))
        return True, "ok"


def test_annotate_workspaces_for_stayy_prioritizes_active_without_leaking_paths(tmp_path: Path) -> None:
    """V2.6: Active Stayy workspace is matched by deterministic ID or label, prioritized first, with zero host paths."""
    ws_other = tmp_path / "other-project"
    ws_stayy = tmp_path / "stayy-active"
    ws_other.mkdir()
    ws_stayy.mkdir()

    other_id = SuperTeamsBridgeService.compute_workspace_id(ws_other)
    stayy_id = SuperTeamsBridgeService.compute_workspace_id(ws_stayy)

    annotated, active_lbl = SuperTeamsBridgeService.annotate_workspaces_for_stayy(
        [
            {"id": other_id, "label": "other-project"},
            {"id": stayy_id, "label": "stayy-active"},
        ],
        ws_stayy,
    )
    assert active_lbl == "stayy-active"
    assert [w["id"] for w in annotated] == [stayy_id, other_id]
    assert annotated[0]["is_stayy_active"] is True
    assert annotated[1]["is_stayy_active"] is False
    serialized = json.dumps(annotated, ensure_ascii=False)
    assert str(tmp_path) not in serialized

    # Label fallback when bridge IDs are custom/mocked
    fallback_annotated, fb_lbl = SuperTeamsBridgeService.annotate_workspaces_for_stayy(
        [
            {"id": "ws-alpha", "label": "alpha"},
            {"id": "ws-beta", "label": "stayy-active"},
        ],
        ws_stayy,
    )
    assert fb_lbl == "stayy-active"
    assert fallback_annotated[0]["id"] == "ws-beta"
    assert fallback_annotated[0]["is_stayy_active"] is True


def test_run_doctor_reports_embedded_modules_and_zero_secrets(tmp_path: Path) -> None:
    """V2.6: run_doctor inspects embedded Super Teams + bundled AI Cleaner integrity without emitting secrets."""
    proj = tmp_path / "stayy_proj"
    emb_dir = proj / "src" / "stayy" / "embedded" / "super_teams"
    emb_dir.mkdir(parents=True)
    for fname in EMBEDDED_REQUIRED_FILES:
        (emb_dir / fname).write_text("// stub\n", encoding="utf-8")

    aic_bin = proj / "bin" / "aicleaner" / "AICleaner.exe"
    aic_bin.parent.mkdir(parents=True)
    aic_bin.write_bytes(b"MZ" + b"\x00" * 128)

    secret_token = "v26-super-secret-doctor-token-987654321"
    (proj / ".env").write_text(
        f"WEB_PWA_ENABLED=true\nWEB_ACCESS_TOKEN={secret_token}\n",
        encoding="utf-8",
    )

    doc = run_doctor(project_dir=proj, headless=True)
    emb_chk = next((c for c in doc["checks"] if c.get("name") == "embedded_modules"), None)
    assert emb_chk is not None
    assert emb_chk["ok"] is True
    assert emb_chk["super_teams"]["embedded_files_ok"] is True
    assert emb_chk["super_teams"]["vault_safe"] is True
    assert emb_chk["ai_cleaner"]["bundled"] is True
    assert emb_chk["ai_cleaner"]["ready"] is True

    dumped = json.dumps(doc, ensure_ascii=False)
    assert secret_token not in dumped


def test_tray_menu_and_launcher_ecosystem_summary_formatting() -> None:
    """V2.6: Desktop tray & Launcher display concise unified embedded module status while preserving legacy API."""
    legacy_items = build_tray_menu_items(running=True, host_label="MyPC")
    assert len(legacy_items) == 4

    summary = format_ecosystem_status_summary(
        {
            "super_teams": {"configured": True, "embedded": True, "online": True, "busy_count": 0},
            "ai_cleaner": {"configured": True, "bundled": True, "scanning": False},
        }
    )
    assert summary == "内置：Super Teams 在线 · AI 清理就绪"

    busy_summary = format_ecosystem_status_summary(
        {
            "super_teams": {"configured": True, "embedded": True, "online": True, "busy_count": 2},
            "ai_cleaner": {"configured": True, "bundled": True, "scanning": True},
        }
    )
    assert busy_summary == "内置：Super Teams 协作中 · AI 清理体检中"

    rich_items = build_tray_menu_items(running=True, host_label="MyPC", ecosystem_summary=summary)
    assert len(rich_items) == 5
    assert rich_items[2]["kind"] == "status"
    assert rich_items[2]["label"] == summary


@pytest.mark.asyncio
async def test_admin_health_ecosystem_restart_and_ws_context_notifications(tmp_path: Path) -> None:
    """V2.6: Verify /admin/health ecosystem block, /admin/super-teams/restart auth & audit, st_workspaces tagging, and notifications."""
    ws_dir = tmp_path / "my-stayy-app"
    ws_dir.mkdir(parents=True)
    cfg = _make_cfg(tmp_path, workspace=ws_dir)
    sessions = SessionManager(cfg)
    notifier = _RecordingNotifier()

    st_svc = SuperTeamsBridgeService(
        configured_dir="",
        project_dir=tmp_path,
        embedded_mode=True,
        isolated_test=True,
    )
    aic_svc = AiCleanerService(
        configured_exe="",
        project_dir=tmp_path,
        isolated_test=True,
        command_override=[sys.executable, "-c", "print('{}')"],
    )

    restart_calls = 0

    async def _fake_restart() -> dict[str, Any]:
        nonlocal restart_calls
        restart_calls += 1
        st_svc._cached_online = True
        return {"ok": True, "embedded": True, "online": True, "message": "已重启", "health": st_svc.health_summary()}

    async def _fake_get_workspaces() -> dict[str, Any]:
        return {
            "ok": True,
            "workspaces": [
                {"id": "ws-other0000001", "label": "other-repo"},
                {"id": SuperTeamsBridgeService.compute_workspace_id(ws_dir), "label": "my-stayy-app"},
            ],
        }

    async def _fake_scan(zone: str | None, *, on_started=None) -> dict[str, Any]:
        if on_started:
            await on_started("scan-v26-1", zone)
        return {
            "ok": True,
            "scan": {
                "scan_id": "scan-v26-1",
                "scope": "zone" if zone else "full",
                "zone": zone,
                "status": "ok",
                "summary": {
                    "safeOnlineBytes": 1024,
                    "recycleCandidateBytes": 0,
                    "offlineCacheBytes": 0,
                    "diagnosticBytes": 2048,
                    "reclaimableBytesExclDiagnostic": 1024,
                },
                "zones": [],
            },
        }

    st_svc.restart_embedded_daemon = _fake_restart  # type: ignore[method-assign]
    st_svc.get_workspaces = _fake_get_workspaces  # type: ignore[method-assign]
    aic_svc.run_dry_run_scan = _fake_scan  # type: ignore[method-assign]

    srv = WebPwaServer(
        cfg,
        sessions,
        cfg.web_access_token,
        cli_store_dir=tmp_path / "cli_store",
        ide_store_dir=tmp_path / "ide_store",
        codex_store_dir=tmp_path / "codex_store",
        dsh_store_dir=tmp_path / "dsh_store",
        workbuddy_store_dir=tmp_path / "wb_store",
        copilot_store_dir=tmp_path / "cop_store",
        api_sessions_dir=tmp_path / "api_store",
        runtime_dir=tmp_path / "runtime",
        bark_notifier=notifier,
        super_teams_service=st_svc,
        ai_cleaner_service=aic_svc,
    )
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)

        # 1. /admin/health exposes sanitized ecosystem telemetry with zero secrets/paths
        st_code, health = await asyncio.to_thread(
            _http_admin_call, srv.admin_port, "GET", "/admin/health", secret=srv.admin_secret
        )
        assert st_code == 200
        assert "ecosystem" in health
        assert set(health["ecosystem"].keys()) == {"super_teams", "ai_cleaner"}
        assert health["ecosystem"]["ai_cleaner"]["configured"] is True
        assert str(tmp_path) not in json.dumps(health, ensure_ascii=False)

        # 2. /admin/super-teams/restart rejects missing/wrong secret with 403 and accepts valid secret
        unauth_code, _ = await asyncio.to_thread(
            _http_admin_call, srv.admin_port, "POST", "/admin/super-teams/restart", secret="wrong-secret"
        )
        assert unauth_code == 403
        assert restart_calls == 0

        ok_code, rst_payload = await asyncio.to_thread(
            _http_admin_call, srv.admin_port, "POST", "/admin/super-teams/restart", secret=srv.admin_secret
        )
        assert ok_code == 200
        assert rst_payload["ok"] is True
        assert restart_calls == 1
        audit_entries = srv.audit_logger.tail(20)
        assert any(e.get("event") == "admin_super_teams_restart" for e in audit_entries)

        # 3. WS st_workspaces annotates & prioritizes active Stayy workspace + full scan triggers sanitized notification
        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws?token={cfg.web_access_token}"
        async with websockets.connect(
            ws_url,
            origin=f"http://127.0.0.1:{cfg.web_pwa_port}",
            open_timeout=5.0,
        ) as ws:
            hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=5.0))
            assert hello["type"] == "hello"

            await ws.send(json.dumps({"type": "st_workspaces"}))
            ws_resp = None
            for _ in range(8):
                msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=5.0))
                if msg.get("type") == "st_workspaces":
                    ws_resp = msg
                    break
            assert ws_resp is not None
            assert ws_resp["ok"] is True
            assert ws_resp["stayy_active_workspace_label"] == "my-stayy-app"
            assert ws_resp["workspaces"][0]["label"] == "my-stayy-app"
            assert ws_resp["workspaces"][0]["is_stayy_active"] is True
            assert ws_resp["workspaces"][1]["is_stayy_active"] is False

            # Trigger full AI Cleaner dry-run scan -> should trigger ai_cleaner_done notification
            await ws.send(json.dumps({"type": "ai_cleaner_scan"}))
            got_scan_res = False
            for _ in range(8):
                msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=5.0))
                if msg.get("type") == "ai_cleaner_scan_result":
                    got_scan_res = True
                    break
            assert got_scan_res is True
            await asyncio.sleep(0.08)
            assert any(kind == "ai_cleaner_done" for _, kind in notifier.calls)

            # Register WS as ST subscriber and verify busy->idle transition triggers super_teams_done notification once
            srv._st_subscribers.add(next(iter(srv._clients)))
            await srv._dispatch_super_teams_relay(
                {"type": "st_event", "event_name": "chat_status", "payload": {"chatId": "grp-1", "busy": False, "runToken": "r0"}}
            )
            await asyncio.sleep(0.05)
            assert not any(kind == "super_teams_done" for _, kind in notifier.calls)

            await srv._dispatch_super_teams_relay(
                {"type": "st_event", "event_name": "chat_status", "payload": {"chatId": "grp-1", "busy": True, "runToken": "r1"}}
            )
            await srv._dispatch_super_teams_relay(
                {"type": "st_event", "event_name": "chat_status", "payload": {"chatId": "grp-1", "busy": False, "runToken": "r1"}}
            )
            await asyncio.sleep(0.08)
            assert any(kind == "super_teams_done" for _, kind in notifier.calls)

        # Confirm fixed sanitized templates exist for both new kinds
        assert "super_teams_done" in SAFE_NOTIFY_TEMPLATES
        assert "ai_cleaner_done" in SAFE_NOTIFY_TEMPLATES
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=10.0)
