"""Phase 5 & Phase 0B-2 behavioral tests: PlatformAdapter, Win32 tray, STAYY_FRONTEND_V2 toggle, headless CLI & scripts."""

from __future__ import annotations

import asyncio
import json
import socket
import subprocess
import sys
import urllib.request
from contextlib import suppress
from pathlib import Path

import pytest

from stayy.agy_session import SessionManager
from stayy.config import BridgeConfig
from stayy.main import _apply_cli_overrides, _check_preflight, _parse_args
from stayy.platform_adapter import (
    LinuxHeadlessAdapter,
    WindowsPlatformAdapter,
    get_platform_adapter,
)
from stayy.setup_wizard import run_doctor
from stayy.web_pwa import WebPwaServer
from stayy.win_tray import WindowsTrayController, build_tray_menu_items

REPO_ROOT = Path(__file__).resolve().parents[1]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_platform_adapter_windows_and_linux_headless(tmp_path: Path) -> None:
    linux = get_platform_adapter("linux", force_headless=False)
    assert isinstance(linux, LinuxHeadlessAdapter)
    assert linux.name == "linux_headless"
    assert linux.is_headless is True
    assert linux.supports_desktop_control is False
    assert linux.supports_clipboard is False

    metrics = linux.system_metrics(tmp_path, proc_root=tmp_path / "no_proc")
    assert metrics["ok"] is True
    assert metrics["platform"] == "linux_headless"
    assert metrics["headless"] is True
    assert metrics["disk_free_gb"] >= 0.0
    assert metrics["disk_total_gb"] >= 0.0
    assert metrics["charging"] is None
    assert isinstance(metrics["ports"], list)
    assert metrics["ports"] == []

    clip_get = linux.clipboard_get()
    assert clip_get["ok"] is False
    assert clip_get["error"] == "headless_disabled"
    clip_set_ok, clip_set_msg = linux.clipboard_set("hello")
    assert clip_set_ok is False
    assert "Headless" in clip_set_msg
    assert linux.set_prevent_sleep(True) is False

    # force_headless=True must override even Windows host
    forced = get_platform_adapter("win32", force_headless=True)
    assert isinstance(forced, LinuxHeadlessAdapter)

    win = get_platform_adapter("win32", force_headless=False)
    assert isinstance(win, WindowsPlatformAdapter)
    assert win.name == "windows"
    assert win.is_headless is False


def test_windows_tray_menu_builder_and_lifecycle(monkeypatch: pytest.MonkeyPatch) -> None:
    running_items = build_tray_menu_items(running=True, host_label="DevPC")
    assert any("DevPC" in item.get("label", "") for item in running_items)
    assert any("运行中" in item.get("label", "") for item in running_items)
    assert any(item["kind"] == "separator" for item in running_items)

    paused_items = build_tray_menu_items(running=False, host_label="DevPC")
    assert any("已暂停" in item.get("label", "") for item in paused_items)

    tray = WindowsTrayController(host_label="DevPC")
    tray.set_service_running(False)
    assert any("已暂停" in item.get("label", "") for item in tray.snapshot_menu())
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        u32 = ctypes.WinDLL("user32", use_last_error=True)
        u32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        u32.FindWindowW.restype = wintypes.HWND
        if u32.FindWindowW("Shell_TrayWnd", None):
            assert tray.start() is True
            tray.stop()
            tray.stop()
        else:
            # Sandboxed desktop without Explorer Shell_TrayWnd degrades safely to False
            assert tray.start() is False
            tray.stop()

        # Verify full message-pump thread + NIM_ADD/NIM_DELETE cleanup with fake shell32
        calls: list[int] = []
        orig_windll = ctypes.WinDLL

        class _FakeShell32:
            def __init__(self) -> None:
                self.Shell_NotifyIconW = _FakeNotifyFn()

        class _FakeNotifyFn:
            argtypes: list[object] = []
            restype: object = wintypes.BOOL

            def __call__(self, msg_op: int, _nid_ptr: object) -> int:
                calls.append(int(msg_op))
                return 1

        def _fake_windll(name: str, **kwargs: object) -> object:
            if name.lower() == "shell32":
                return _FakeShell32()
            return orig_windll(name, **kwargs)

        monkeypatch.setattr(ctypes, "WinDLL", _fake_windll)
        tray_mock = WindowsTrayController(host_label="DevPC")
        assert tray_mock.start() is True
        assert 0 in calls  # NIM_ADD
        tray_mock.stop()
        assert 2 in calls  # NIM_DELETE
    else:
        assert tray.start() is False
        tray.stop()


@pytest.mark.asyncio
async def test_frontend_v2_canary_toggle_and_missing_dist_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws_dir = tmp_path / "ws_ui"
    ws_dir.mkdir()
    v2_dir = tmp_path / "fake_v2_dist"
    (v2_dir / "assets").mkdir(parents=True)
    (v2_dir / "index.html").write_text(
        "<!doctype html><html><body>STAYY_V2_CANARY_MARKER</body></html>",
        encoding="utf-8",
    )
    (v2_dir / "assets" / "app-abc12345.js").write_text("console.log('V2_ASSET_OK');", encoding="utf-8")

    # 1) Default BridgeConfig has stayy_frontend_v2=False -> serves legacy src/stayy/static/index.html
    cfg_default = BridgeConfig(
        agy_executable=sys.executable,
        agy_workspace=ws_dir,
        web_pwa_enabled=True,
        web_pwa_host="127.0.0.1",
        web_pwa_port=_free_port(),
        web_access_token="phase5-ui-secret",
    )
    assert cfg_default.stayy_frontend_v2 is False
    monkeypatch.setattr("stayy.web_pwa.FRONTEND_V2_DIST_DIR", v2_dir)

    srv_legacy = WebPwaServer(
        cfg_default,
        SessionManager(cfg_default),
        cfg_default.web_access_token,
        env_path=tmp_path / ".env.leg",
        runtime_dir=tmp_path / ".rt_leg",
        admin_secret="adm-leg",
        ide_store_dir=tmp_path / "ide_leg",
        cli_store_dir=tmp_path / "cli_leg",
    )
    stop_leg = asyncio.Event()
    task_leg = asyncio.create_task(srv_legacy.run(stop_leg))
    try:
        while srv_legacy.admin_port == 0:
            await asyncio.sleep(0.03)
        html_leg = await asyncio.to_thread(
            lambda: urllib.request.urlopen(
                f"http://127.0.0.1:{cfg_default.web_pwa_port}/", timeout=3.0
            )
            .read()
            .decode("utf-8")
        )
        assert "STAYY_V2_CANARY_MARKER" not in html_leg
        assert "Stayy" in html_leg
    finally:
        stop_leg.set()
        with suppress(asyncio.CancelledError):
            await asyncio.wait_for(task_leg, timeout=4.0)

    # 2) STAYY_FRONTEND_V2=true with valid dist serves V2 index + assets
    cfg_v2 = BridgeConfig(
        agy_executable=sys.executable,
        agy_workspace=ws_dir,
        web_pwa_enabled=True,
        web_pwa_host="127.0.0.1",
        web_pwa_port=_free_port(),
        web_access_token="phase5-ui-secret",
        stayy_frontend_v2=True,
    )
    srv_v2 = WebPwaServer(
        cfg_v2,
        SessionManager(cfg_v2),
        cfg_v2.web_access_token,
        env_path=tmp_path / ".env.v2",
        runtime_dir=tmp_path / ".rt_v2",
        admin_secret="adm-v2",
        ide_store_dir=tmp_path / "ide_v2",
        cli_store_dir=tmp_path / "cli_v2",
    )
    stop_v2 = asyncio.Event()
    task_v2 = asyncio.create_task(srv_v2.run(stop_v2))
    try:
        while srv_v2.admin_port == 0:
            await asyncio.sleep(0.03)
        html_v2 = await asyncio.to_thread(
            lambda: urllib.request.urlopen(
                f"http://127.0.0.1:{cfg_v2.web_pwa_port}/", timeout=3.0
            )
            .read()
            .decode("utf-8")
        )
        assert "STAYY_V2_CANARY_MARKER" in html_v2
        js_v2 = await asyncio.to_thread(
            lambda: urllib.request.urlopen(
                f"http://127.0.0.1:{cfg_v2.web_pwa_port}/assets/app-abc12345.js", timeout=3.0
            )
            .read()
            .decode("utf-8")
        )
        assert "V2_ASSET_OK" in js_v2
    finally:
        stop_v2.set()
        with suppress(asyncio.CancelledError):
            await asyncio.wait_for(task_v2, timeout=4.0)

    # 3) STAYY_FRONTEND_V2=true with missing dist falls back gracefully to legacy without 500
    missing_dir = tmp_path / "nonexistent_dist"
    monkeypatch.setattr("stayy.web_pwa.FRONTEND_V2_DIST_DIR", missing_dir)
    assert srv_v2._resolve_static_dir().name == "static"


def test_main_cli_flags_headless_and_run_doctor_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    args_hl = _parse_args(["--headless", "--v2-ui", "--port", "9123"])
    base_cfg = BridgeConfig(
        agy_executable=sys.executable,
        agy_workspace=tmp_path,
        remote_desktop_enabled=True,
        remote_clipboard_enabled=True,
    )
    overridden = _apply_cli_overrides(base_cfg, args_hl)
    assert overridden.headless is True
    assert overridden.remote_desktop_enabled is False
    assert overridden.remote_clipboard_enabled is False
    assert overridden.stayy_frontend_v2 is True
    assert overridden.web_pwa_port == 9123

    args_leg = _parse_args(["--legacy-ui"])
    leg_cfg = _apply_cli_overrides(overridden, args_leg)
    assert leg_cfg.stayy_frontend_v2 is False

    # Headless preflight must allow startup even without local IDE binaries
    monkeypatch.setattr(
        "stayy.main.detect_local_backends",
        lambda _exe: {
            "antigravity_ide": {"available": False},
            "codex_desktop": {"available": False},
            "agy_cli": {"available": False},
        },
    )
    assert _check_preflight(overridden, headless=True) is True
    assert _check_preflight(base_cfg, headless=False) is False

    # run_doctor reports platform & frontend_ui_channel
    fake_proj = tmp_path / "proj_doc"
    fake_proj.mkdir()
    (fake_proj / ".env").write_text(
        f"AGY_WORKSPACE={fake_proj}\nWEB_ACCESS_TOKEN=doctor-secret-123\nSTAYY_FRONTEND_V2=true\n",
        encoding="utf-8",
    )
    (fake_proj / "src" / "stayy" / "static_v2").mkdir(parents=True)
    (fake_proj / "src" / "stayy" / "static_v2" / "index.html").write_text("<html></html>", encoding="utf-8")
    doc = run_doctor(
        fake_proj,
        ide_store_dir=tmp_path / "no_ide",
        codex_store_dir=tmp_path / "no_codex",
        ide_exe_override=tmp_path / "missing_ide.exe",
    )
    assert doc["platform"]["name"] in {"windows", "linux_headless"}
    assert doc["frontend_ui_channel"] == "v2"
    assert doc["v2_dist_ready"] is True
    assert "doctor-secret-123" not in json.dumps(doc)


def test_cross_platform_scripts_and_ios_checklist_valid() -> None:
    checklist = (REPO_ROOT / "docs" / "IOS_PWA_VERIFICATION_CHECKLIST.md").read_text(encoding="utf-8")
    assert "STAYY_FRONTEND_V2=false" in checklist
    assert "4001" in checklist
    assert "R-005" in checklist

    sh_path = REPO_ROOT / "scripts" / "install_linux_headless.sh"
    sh_raw = sh_path.read_bytes()
    assert b"\r\n" not in sh_raw, "Linux shell script must use LF line endings"
    sh_text = sh_raw.decode("utf-8")
    assert sh_text.startswith("#!/usr/bin/env bash")
    assert "--headless" in sh_text
    assert "systemd" in sh_text

    # Parse both PowerShell scripts using official PowerShell AST parser on Windows
    if sys.platform == "win32":
        for ps_name in ("install_windows.ps1", "build_windows_bundle.ps1"):
            ps_file = REPO_ROOT / "scripts" / ps_name
            assert ps_file.is_file()
            ps_cmd = (
                "$errs = $null; $t = $null; "
                f"[void][System.Management.Automation.Language.Parser]::ParseFile('{ps_file}', [ref]$t, [ref]$errs); "
                "if ($errs -and $errs.Count -gt 0) { $errs | ForEach-Object { Write-Error $_.Message }; exit 1 }"
            )
            res = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
            assert res.returncode == 0, f"{ps_name} PowerShell parse failed: {res.stderr}"


def test_launcher_beacon_static_dir_respects_frontend_v2_toggle(tmp_path) -> None:
    from stayy.launcher import LauncherApp, LauncherSettings

    def _make_settings(proj: Path, frontend_v2: bool) -> LauncherSettings:
        return LauncherSettings(
            active_model="gemini-3-pro",
            workspace=str(proj),
            web_pwa_enabled=True,
            web_pwa_port=8766,
            web_access_token="tok",
            tunnel_enabled=False,
            remote_desktop_enabled=False,
            remote_clipboard_enabled=False,
            beacon_enabled=True,
            beacon_git_remote="https://example.com/repo.git",
            beacon_branch="gh-pages",
            public_base_url="",
            project_dir=proj,
            stayy_frontend_v2=frontend_v2,
        )

    proj = tmp_path / "stayy_proj"
    v2_dir = proj / "src" / "stayy" / "static_v2"
    v2_dir.mkdir(parents=True)
    (v2_dir / "index.html").write_text("<html>v2</html>", encoding="utf-8")

    app = LauncherApp.__new__(LauncherApp)

    # 1. STAYY_FRONTEND_V2=false 时回退 None（使用默认 V1 目录）
    app.settings = _make_settings(proj, False)
    assert app._resolve_beacon_static_dir() is None

    # 2. STAYY_FRONTEND_V2=true 且 static_v2/index.html 就绪时返回 V2 目录
    app.settings = _make_settings(proj, True)
    assert app._resolve_beacon_static_dir() == v2_dir

    # 3. STAYY_FRONTEND_V2=true 但缺少 static_v2/index.html 时安全回退 None
    (v2_dir / "index.html").unlink()
    assert app._resolve_beacon_static_dir() is None

