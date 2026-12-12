from __future__ import annotations

import asyncio
import http.client
import json
import socket
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stayy.agy_session import SessionManager  # noqa: E402
from stayy.config import BridgeConfig  # noqa: E402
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


def test_run_doctor_reports_runtime_hygiene_and_zero_secrets(tmp_path: Path) -> None:
    """run_doctor verifies .runtime safety and never leaks configured secrets."""
    proj = tmp_path / "stayy_proj"
    proj.mkdir(parents=True)

    secret_token = "v26-super-secret-doctor-token-987654321"
    (proj / ".env").write_text(
        f"WEB_PWA_ENABLED=true\nWEB_ACCESS_TOKEN={secret_token}\n",
        encoding="utf-8",
    )

    doc = run_doctor(project_dir=proj, headless=True)
    rt_chk = next((c for c in doc["checks"] if c.get("name") == "runtime_hygiene"), None)
    assert rt_chk is not None
    assert rt_chk["ok"] is True
    assert rt_chk["path_safe"] is True

    dumped = json.dumps(doc, ensure_ascii=False)
    assert secret_token not in dumped


def test_tray_menu_items_structure() -> None:
    """Desktop tray exposes concise deterministic menu items."""
    items = build_tray_menu_items(running=True, host_label="MyPC")
    assert len(items) == 4
    assert items[0]["kind"] == "item"
    assert items[1]["kind"] == "status"
    assert "运行中" in items[1]["label"]


@pytest.mark.asyncio
async def test_admin_health_sanitized_and_safe_notify_templates(tmp_path: Path) -> None:
    """Verify /admin/health exposes sanitized telemetry with zero host paths and core notify templates exist."""
    ws_dir = tmp_path / "my-stayy-app"
    ws_dir.mkdir(parents=True)
    cfg = _make_cfg(tmp_path, workspace=ws_dir)
    sessions = SessionManager(cfg)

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
    )
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)

        st_code, health = await asyncio.to_thread(
            _http_admin_call, srv.admin_port, "GET", "/admin/health", secret=srv.admin_secret
        )
        assert st_code == 200
        assert health["ok"] is True
        assert health["service"] == "stayy"
        assert str(tmp_path) not in json.dumps(health, ensure_ascii=False)

        assert {"approval", "turn_done", "task_done"}.issubset(set(SAFE_NOTIFY_TEMPLATES.keys()))
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=10.0)
