from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
import urllib.request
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
from stayy.ecosystem.ai_cleaner import MAX_LOG_FILE_BYTES, AiCleanerService  # noqa: E402
from stayy.web_pwa import WebPwaServer  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_cfg(
    tmp_path: Path,
    *,
    workspace: Path,
    remote_desktop_enabled: bool = True,
) -> BridgeConfig:
    return BridgeConfig(
        agy_executable=sys.executable,
        agy_workspace=workspace,
        web_access_token="ai-cleaner-test-token-1234567890",
        web_pwa_port=_free_port(),
        web_pwa_host="127.0.0.1",
        user_memory_file=tmp_path / "memory" / "MEMORY.md",
        allowed_origins=("https://127.0.0.1",),
        remote_desktop_enabled=remote_desktop_enabled,
        remote_terminal_enabled=False,
        remote_task_runner_enabled=False,
        remote_git_write_enabled=False,
        stayy_allow_agent_write=False,
        beacon_enabled=False,
        stayy_frontend_v2=True,
    )


def _write_mock_cli_script(script_path: Path, mode_file: Path) -> None:
    code = r'''import json
import os
import sys
import time
from pathlib import Path

MODE_FILE = Path(sys.argv[1])
ARGS = sys.argv[2:]
MODE = MODE_FILE.read_text(encoding="utf-8").strip() if MODE_FILE.exists() else "ok"

ZONES_META = [
    {"slug": "antigravity", "id": "Antigravity", "displayName": "Antigravity", "isReadOnlyZone": False, "detected": True, "running": True, "runningProcessCount": 1, "runningProcesses": ["Antigravity"]},
    {"slug": "gpt-codex", "id": "GptCodex", "displayName": "GPT / Codex", "isReadOnlyZone": False, "detected": True, "running": False, "runningProcessCount": 0, "runningProcesses": []},
    {"slug": "deepseek-harness", "id": "DeepSeekHarness", "displayName": "DeepSeek Harness", "isReadOnlyZone": False, "detected": False, "running": False, "runningProcessCount": 0, "runningProcesses": []},
    {"slug": "claude-code", "id": "ClaudeCode", "displayName": "Claude Code", "isReadOnlyZone": False, "detected": True, "running": False, "runningProcessCount": 0, "runningProcesses": []},
    {"slug": "ai-toolchains", "id": "AiToolchains", "displayName": "AI 开发工具链", "isReadOnlyZone": False, "detected": True, "running": False, "runningProcessCount": 0, "runningProcesses": []},
    {"slug": "ai-ides", "id": "AiIdes", "displayName": "AI IDE", "isReadOnlyZone": False, "detected": True, "running": False, "runningProcessCount": 0, "runningProcesses": []},
    {"slug": "local-ai-ecosystem", "id": "LocalAiEcosystem", "displayName": "本地 AI 生态", "isReadOnlyZone": False, "detected": True, "running": False, "runningProcessCount": 0, "runningProcesses": []},
    {"slug": "system-drives", "id": "SystemDrives", "displayName": "系统深度扫描", "isReadOnlyZone": True, "detected": True, "running": False, "runningProcessCount": 0, "runningProcesses": []},
]

if "--list-zones" in ARGS:
    print(json.dumps({
        "schemaVersion": "1.0",
        "appVersion": "3.5.0",
        "generatedAt": "2026-12-04T12:00:00Z",
        "zones": ZONES_META,
    }, ensure_ascii=False))
    sys.exit(0)

if "--dry-run" in ARGS:
    zone = None
    if "--zone" in ARGS:
        idx = ARGS.index("--zone")
        if idx + 1 < len(ARGS):
            zone = ARGS[idx + 1]

    if MODE == "slow":
        if os.environ.get("MOCK_STARTED_FLAG"):
            Path(os.environ["MOCK_STARTED_FLAG"]).write_text(str(os.getpid()), encoding="utf-8")
        for _ in range(200):
            time.sleep(0.05)

    if zone == "claude-code":
        payload = {
            "schemaVersion": "1.0",
            "appVersion": "3.5.0",
            "generatedAt": "2026-12-04T12:05:00Z",
            "readOnly": True,
            "status": "ok",
            "recycleBin": {"available": True, "bytes": 4096, "items": 2, "formatted": "4.00 KB"},
            "summary": {
                "safeOnlineBytes": 100,
                "recycleCandidateBytes": 200,
                "offlineCacheBytes": 300,
                "diagnosticBytes": 5000,
            },
            "zones": [
                {
                    "slug": "claude-code",
                    "id": "ClaudeCode",
                    "displayName": "Claude Code",
                    "isReadOnlyZone": False,
                    "detected": True,
                    "status": "ok",
                    "safeOnlineBytes": 100,
                    "recycleCandidateBytes": 200,
                    "offlineCacheBytes": 300,
                    "diagnosticBytes": 5000,
                    "candidates": [
                        {
                            "title": "Claude Telemetry Cache",
                            "category": "Cache",
                            "path": r"D:\PrivateWorkspace\Users\secret\claude\cache_v1",
                            "tier": "SafeOnline",
                            "tierBadge": "绿灯",
                            "actionType": "Delete",
                            "canSelect": True,
                            "isReadOnlyDiagnostic": False,
                            "isCautionAlert": False,
                            "sizeBytes": 100,
                            "sizeFormatted": "100 B",
                        }
                    ],
                }
            ],
        }
        print(json.dumps(payload, ensure_ascii=False))
        sys.exit(0)

    if MODE == "partial" or zone == "system-drives":
        payload = {
            "schemaVersion": "1.0",
            "appVersion": "3.5.0",
            "generatedAt": "2026-12-04T12:06:00Z",
            "readOnly": True,
            "status": "partial",
            "recycleBin": {"available": True, "bytes": 8192, "items": 3, "formatted": "8.00 KB"},
            "summary": {
                "safeOnlineBytes": 10,
                "recycleCandidateBytes": 20,
                "offlineCacheBytes": 30,
                "diagnosticBytes": 999999,
            },
            "zones": [
                {
                    "slug": "system-drives",
                    "id": "SystemDrives",
                    "displayName": "系统深度扫描",
                    "isReadOnlyZone": True,
                    "detected": True,
                    "status": "partial",
                    "accessDeniedCount": 4,
                    "ioErrorCount": 0,
                    "diagnosticBytes": 999999,
                    "candidates": [
                        {
                            "title": "Windows.old Snapshot",
                            "category": "SystemRadar",
                            "path": r"C:\Windows.old\SecretOwner\System32",
                            "tier": "ReadOnlyRadar",
                            "tierBadge": "紫灯只读",
                            "actionType": "ReadOnly",
                            "canSelect": False,
                            "isReadOnlyDiagnostic": True,
                            "isCautionAlert": True,
                            "sizeBytes": 999999,
                            "sizeFormatted": "976 KB",
                            "officialCommand": "cleanmgr /d C",
                        }
                    ],
                }
            ],
        }
        print(json.dumps(payload, ensure_ascii=False))
        sys.exit(3)

    # Full scan response
    payload = {
        "schemaVersion": "1.0",
        "appVersion": "3.5.0",
        "generatedAt": "2026-12-04T12:04:00Z",
        "readOnly": True,
        "status": "ok",
        "recycleBin": {"available": True, "bytes": 4096, "items": 2, "formatted": "4.00 KB"},
        "summary": {
            "safeOnlineBytes": 1000,
            "recycleCandidateBytes": 2000,
            "offlineCacheBytes": 3000,
            "diagnosticBytes": 9999000,
        },
        "zones": [
            {
                "slug": "antigravity",
                "id": "Antigravity",
                "displayName": "Antigravity",
                "isReadOnlyZone": False,
                "detected": True,
                "status": "ok",
                "safeOnlineBytes": 1000,
                "recycleCandidateBytes": 2000,
                "offlineCacheBytes": 3000,
                "diagnosticBytes": 0,
                "candidates": [],
            },
            {
                "slug": "system-drives",
                "id": "SystemDrives",
                "displayName": "系统深度扫描",
                "isReadOnlyZone": True,
                "detected": True,
                "status": "ok",
                "safeOnlineBytes": 0,
                "recycleCandidateBytes": 0,
                "offlineCacheBytes": 0,
                "diagnosticBytes": 9999000,
                "candidates": [],
            },
        ],
    }
    print(json.dumps(payload, ensure_ascii=False))
    sys.exit(0)

sys.exit(2)
'''
    script_path.write_text(code, encoding="utf-8")


@pytest.mark.asyncio
async def test_ai_cleaner_binary_trust_tamper_reparse_and_elevated_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Bare filename without directory MUST be rejected (prevents PATH hijacking)
    svc_bare = AiCleanerService(configured_exe="AICleaner.exe", isolated_test=True)
    assert svc_bare.discover_trusted_binary() is None
    res_bare = await svc_bare.list_zones()
    assert res_bare["ok"] is False and res_bare["error_code"] == "binary_unavailable"

    # 2. Non-PE file (missing MZ signature) MUST be rejected
    fake_non_pe = tmp_path / "AICleaner.exe"
    fake_non_pe.write_bytes(b"NOT_A_PE_BINARY" * 16)
    svc_non_pe = AiCleanerService(configured_exe=str(fake_non_pe), isolated_test=True)
    assert svc_non_pe.discover_trusted_binary() is None

    # 3. Valid MZ file -> hash snapshot succeeds; post-discovery tampering MUST block execution
    valid_pe = tmp_path / "good" / "AICleaner.exe"
    valid_pe.parent.mkdir()
    valid_pe.write_bytes(b"MZ" + b"\x90" * 256)
    svc_pe = AiCleanerService(configured_exe=str(valid_pe), isolated_test=True)
    snap = svc_pe.discover_trusted_binary()
    assert snap is not None and snap["exe_sha256"]

    # Mutate file contents AFTER snapshot discovery
    valid_pe.write_bytes(b"MZ" + b"\x41" * 256)
    tampered_scan = await svc_pe.run_dry_run_scan()
    assert tampered_scan["ok"] is False and tampered_scan["error_code"] == "binary_unavailable"
    assert "校验和" in tampered_scan["message"] or "校验" in tampered_scan["message"]

    # 4. Junction / reparse point check on Windows
    if sys.platform == "win32":
        real_dir = tmp_path / "real_bin_dir"
        real_dir.mkdir()
        (real_dir / "AICleaner.exe").write_bytes(b"MZ" + b"\x90" * 256)
        junc_dir = tmp_path / "junc_bin_dir"
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junc_dir), str(real_dir)],
            check=True,
            capture_output=True,
        )
        try:
            svc_junc = AiCleanerService(configured_exe=str(junc_dir / "AICleaner.exe"), isolated_test=True)
            assert svc_junc.discover_trusted_binary() is None
        finally:
            subprocess.run(["cmd", "/c", "rmdir", str(junc_dir)], check=False, capture_output=True)

    # 5. Elevated process guard refuses GUI launch
    valid_pe.write_bytes(b"MZ" + b"\x90" * 256)
    svc_elev = AiCleanerService(configured_exe=str(valid_pe), isolated_test=True)
    monkeypatch.setattr("stayy.ecosystem.ai_cleaner.is_process_elevated", lambda: True)
    ok_l, focused_l, msg_l = svc_elev.launch_desktop_gui()
    assert ok_l is False and focused_l is False and "管理员" in msg_l


@pytest.mark.asyncio
async def test_ai_cleaner_cli_zones_isolation_diagnostic_lock_and_redacted_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mode_file = tmp_path / "mode.txt"
    mode_file.write_text("ok", encoding="utf-8")
    mock_cli = tmp_path / "mock_ai_cleaner.py"
    _write_mock_cli_script(mock_cli, mode_file)

    la = tmp_path / "local_app_data"
    aic_dir = la / "AICleaner"
    logs_dir = aic_dir / "logs"
    logs_dir.mkdir(parents=True)

    (aic_dir / "settings.json").write_text(
        json.dumps(
            {
                "CumulativeFreedBytes": 72447080824,
                "CumulativeRecycledBytes": 4096,
                "AllowPaths": [r"C:\Users\SecretAdmin\MySecretAllowlist"],
                "ApiToken": "sk-must-not-leak-in-overview",
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    (logs_dir / "clean-20261204-120000.json").write_text(
        json.dumps(
            {
                "Timestamp": "2026-12-04T12:00:00Z",
                "DisplayTime": "2026-12-04 12:00",
                "Zone": "claude-code",
                "ZoneLabel": "Claude Code",
                "SelectedCount": 3,
                "TotalFreedBytes": 1048576,
                "TotalRecycledBytes": 0,
                "FreedText": "1.00 MB",
                "SummaryLine": r"Cleaned C:\Users\SecretAdmin\foo",
                "Outcomes": [
                    {
                        "Title": "Cache Item",
                        "Path": r"C:\Users\SecretAdmin\sensitive\path",
                        "Message": "deleted",
                        "Action": "Delete",
                        "Succeeded": True,
                        "Blocked": False,
                        "SkippedLocked": False,
                        "SkippedJunctions": False,
                        "CleanedFiles": 5,
                        "FreedBytes": 1048576,
                    },
                    {
                        "Title": "Locked Item",
                        "Path": r"C:\Users\SecretAdmin\locked",
                        "Message": "in use",
                        "Action": "Delete",
                        "Succeeded": False,
                        "Blocked": False,
                        "SkippedLocked": True,
                        "SkippedJunctions": False,
                        "CleanedFiles": 0,
                        "FreedBytes": 0,
                    },
                ],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    # Oversized log file (>512KB) MUST be skipped safely
    (logs_dir / "clean-20261204-oversized.json").write_bytes(b"{" + b" " * (MAX_LOG_FILE_BYTES + 1024) + b"}")

    svc = AiCleanerService(
        local_app_data=la,
        isolated_test=True,
        command_override=[sys.executable, str(mock_cli), str(mode_file)],
    )

    zones_res = await svc.list_zones()
    assert zones_res["ok"] is True
    assert zones_res["appVersion"] == "3.5.0"
    assert len(zones_res["zones"]) == 8

    # Invalid zone MUST be rejected without invoking CLI
    bad_zone = await svc.run_dry_run_scan("not-a-valid-zone")
    assert bad_zone["ok"] is False and bad_zone["error_code"] == "invalid_zone"

    # Full scan: diagnosticBytes (9,999,000) MUST NOT be folded into reclaimableBytesExclDiagnostic (1000+2000+3000=6000)
    full_res = await svc.run_dry_run_scan(None)
    assert full_res["ok"] is True
    full_scan = full_res["scan"]
    assert full_scan["scope"] == "full"
    assert full_scan["summary"]["diagnosticBytes"] == 9999000
    assert full_scan["summary"]["reclaimableBytesExclDiagnostic"] == 6000

    # Single-zone scan MUST update zoneScans['claude-code'] WITHOUT overwriting lastFullScan
    zone_res = await svc.run_dry_run_scan("claude-code")
    assert zone_res["ok"] is True
    zone_scan = zone_res["scan"]
    assert zone_scan["summary"]["reclaimableBytesExclDiagnostic"] == 600
    cand_path_label = zone_scan["zones"][0]["candidates"][0]["pathLabel"]
    assert cand_path_label == r"D:\...\claude\cache_v1"
    assert "PrivateWorkspace" not in cand_path_label

    # Exit code 3 partial support
    partial_res = await svc.run_dry_run_scan("system-drives")
    assert partial_res["ok"] is True
    assert partial_res["scan"]["exitCode"] == 3
    assert partial_res["scan"]["status"] == "partial"

    ov = await svc.get_overview(refresh_zones=False)
    assert ov["lastFullScan"]["summary"]["reclaimableBytesExclDiagnostic"] == 6000
    assert ov["zoneScans"]["claude-code"]["summary"]["reclaimableBytesExclDiagnostic"] == 600
    assert ov["cumulativeFreedBytes"] == 72447080824
    assert ov["cumulativeRecycledBytes"] == 4096
    assert len(ov["history"]) == 1
    assert ov["history"][0]["okCount"] == 1
    assert ov["history"][0]["skippedCount"] == 1
    serialized_ov = json.dumps(ov, ensure_ascii=False)
    assert "SecretAdmin" not in serialized_ov
    assert "MySecretAllowlist" not in serialized_ov
    assert "sk-must-not-leak" not in serialized_ov

    # Single-flight lock + process-tree cancellation waits until child exits before releasing lock
    started_flag = tmp_path / "slow_started.txt"
    monkeypatch.setenv("MOCK_STARTED_FLAG", str(started_flag))
    mode_file.write_text("slow", encoding="utf-8")

    started_events: list[tuple[str, str | None]] = []

    async def _on_started(scan_id: str, z: str | None) -> None:
        started_events.append((scan_id, z))

    slow_task = asyncio.create_task(svc.run_dry_run_scan(None, on_started=_on_started))
    for _ in range(80):
        if started_flag.exists():
            break
        await asyncio.sleep(0.05)
    assert started_flag.exists() and len(started_events) == 1
    active_scan_id = started_events[0][0]

    # Second concurrent scan rejected with scan_in_progress
    dup_res = await svc.run_dry_run_scan("claude-code")
    assert dup_res["ok"] is False and dup_res["error_code"] == "scan_in_progress"
    assert dup_res["scan_id"] == active_scan_id

    # Mismatched scan_id rejected
    bad_cancel = await svc.cancel_scan("wrong-scan-id")
    assert bad_cancel["ok"] is False and bad_cancel["error_code"] == "scan_id_mismatch"

    # Real cancel kills active process tree and releases lock for subsequent scan
    ok_cancel = await svc.cancel_scan(active_scan_id)
    assert ok_cancel["ok"] is True
    slow_res = await asyncio.wait_for(slow_task, timeout=5.0)
    assert slow_res["ok"] is False and slow_res["error_code"] == "cancelled"
    assert not svc._scan_lock.locked()

    mode_file.write_text("ok", encoding="utf-8")
    after_cancel = await svc.run_dry_run_scan("claude-code")
    assert after_cancel["ok"] is True


@pytest.mark.asyncio
async def test_ai_cleaner_ws_protocol_e2e_launch_guard_and_revocation(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    mode_file = tmp_path / "mode.txt"
    mode_file.write_text("ok", encoding="utf-8")
    mock_cli = tmp_path / "mock_ai_cleaner.py"
    _write_mock_cli_script(mock_cli, mode_file)
    la = tmp_path / "local_app_data"
    (la / "AICleaner").mkdir(parents=True)

    svc = AiCleanerService(
        local_app_data=la,
        isolated_test=True,
        command_override=[sys.executable, str(mock_cli), str(mode_file)],
    )
    cfg = _make_cfg(tmp_path, workspace=ws_dir, remote_desktop_enabled=False)
    env_file = tmp_path / ".env"
    env_file.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")
    sessions = SessionManager(cfg)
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
        ai_cleaner_service=svc,
    )
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)

        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws?token={cfg.web_access_token}"
        async with websockets.connect(ws_url, open_timeout=5) as ws:
            hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
            assert hello["type"] == "hello"

            await ws.send(json.dumps({"type": "ai_cleaner_overview"}))
            ov_msg: dict[str, Any] = {}
            for _ in range(6):
                msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if msg.get("type") == "ai_cleaner_overview":
                    ov_msg = msg
                    break
            assert ov_msg.get("ok") is True and len(ov_msg.get("zones", [])) == 8

            await ws.send(json.dumps({"type": "ai_cleaner_scan", "zone": "claude-code"}))
            seen_started = False
            scan_done: dict[str, Any] = {}
            for _ in range(10):
                msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if msg.get("type") == "ai_cleaner_scan_started":
                    seen_started = True
                    assert msg.get("zone") == "claude-code"
                elif msg.get("type") == "ai_cleaner_scan_result":
                    scan_done = msg
                    break
            assert seen_started is True
            assert scan_done.get("ok") is True
            assert scan_done["scan"]["summary"]["reclaimableBytesExclDiagnostic"] == 600

            # Trigger slow scan over WS and verify ai_cleaner_scan_cancel terminates it cleanly
            mode_file.write_text("slow", encoding="utf-8")
            await ws.send(json.dumps({"type": "ai_cleaner_scan"}))
            slow_scan_id = ""
            for _ in range(10):
                msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if msg.get("type") == "ai_cleaner_scan_started":
                    slow_scan_id = str(msg.get("scan_id") or "")
                    break
            assert slow_scan_id
            await ws.send(json.dumps({"type": "ai_cleaner_scan_cancel", "scan_id": slow_scan_id}))
            cancel_done: dict[str, Any] = {}
            for _ in range(10):
                msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if msg.get("type") == "ai_cleaner_scan_result":
                    cancel_done = msg
                    break
            assert cancel_done.get("ok") is False
            assert cancel_done.get("error_code") == "cancelled"
            mode_file.write_text("ok", encoding="utf-8")

            # Launch desktop GUI gated by remote_desktop_enabled=False
            await ws.send(json.dumps({"type": "ai_cleaner_launch"}))
            launch_denied: dict[str, Any] = {}
            for _ in range(6):
                msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if msg.get("type") == "desktop_app_launched":
                    launch_denied = msg
                    break
            assert launch_denied.get("ok") is False
            assert launch_denied.get("app_id") == "ai_cleaner"

            # Enable remote desktop permission on live server -> launch allowed (simulated in override mode)
            srv.remote_desktop_enabled = True
            await ws.send(json.dumps({"type": "ai_cleaner_launch"}))
            launch_ok: dict[str, Any] = {}
            for _ in range(6):
                msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if msg.get("type") == "desktop_app_launched":
                    launch_ok = msg
                    break
            assert launch_ok.get("ok") is True and launch_ok.get("app_id") == "ai_cleaner"

            # Revoke token via admin endpoint -> stale WS MUST be rejected
            req = urllib.request.Request(
                f"http://127.0.0.1:{srv.admin_port}/admin/revoke",
                data=b"{}",
                method="POST",
                headers={"X-Admin-Token": srv.admin_secret},
            )
            await asyncio.to_thread(lambda: urllib.request.urlopen(req, timeout=3.0).read())
            with pytest.raises(websockets.exceptions.ConnectionClosed):
                await ws.send(json.dumps({"type": "ai_cleaner_overview"}))
                for _ in range(4):
                    await asyncio.wait_for(ws.recv(), timeout=2.0)

        audit_files = list(tmp_path.rglob("audit*.jsonl"))
        assert audit_files, "Expected audit log entries"
        audit_text = "\n".join(p.read_text(encoding="utf-8") for p in audit_files)
        assert "ai_cleaner_scan" in audit_text
        assert "ai_cleaner_launch" in audit_text
        assert cfg.web_access_token not in audit_text
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=5.0)
        await sessions.shutdown_all()


def _write_mock_automation_cli(script_path: Path, mode_file: Path, counter_file: Path) -> None:
    code = r'''import json
import sys
from pathlib import Path

MODE_FILE = Path(sys.argv[1])
COUNTER_FILE = Path(sys.argv[2])
ARGS = sys.argv[3:]
MODE = MODE_FILE.read_text(encoding="utf-8").strip() if MODE_FILE.exists() else "ok"

def _inc_deletes(n: int) -> None:
    cur = int(COUNTER_FILE.read_text(encoding="utf-8").strip() or "0") if COUNTER_FILE.exists() else 0
    COUNTER_FILE.write_text(str(cur + n), encoding="utf-8")

if "--list-zones" in ARGS:
    print(json.dumps({
        "schemaVersion": "1.0",
        "appVersion": "3.5.0",
        "generatedAt": "2026-12-04T12:00:00Z",
        "zones": [
            {"slug": "gpt-codex", "id": "GptCodex", "displayName": "GPT / Codex", "isReadOnlyZone": False, "detected": True, "running": False, "runningProcessCount": 0, "runningProcesses": []},
        ],
    }, ensure_ascii=False))
    sys.exit(0)

if "--automation-apply" in ARGS:
    first_line = sys.stdin.readline().strip()
    if not first_line:
        sys.exit(2)
    req = json.loads(first_line)
    plan_mode = req.get("mode", "DailySafe")

    if MODE == "partial" and plan_mode == "DailySafe":
        sys.stderr.write("CLI runtime error: Incomplete GptCodex scan (Partial). No cleanup was started.\n")
        sys.stderr.flush()
        sys.exit(1)

    rows = [
        {"id": 1, "title": "Expired Codex Log", "path": r"C:\Users\SecretAdmin\AppData\Local\Codex\log.tmp", "sizeBytes": 2048, "fileCount": 3, "action": "SweepExpiredFiles"},
        {"id": 2, "title": "Safe Cache Chunk", "path": r"C:\Users\SecretAdmin\AppData\Local\Temp\ai_cache.bin", "sizeBytes": 4096, "fileCount": 1, "action": "Delete"},
        {"id": 99, "title": "Large Package Cache", "path": r"C:\Users\SecretAdmin\AppData\Local\Huge\model.bin", "sizeBytes": 900000000, "fileCount": 1, "action": "Recycle"},
    ]
    if MODE == "empty":
        rows = []

    print(json.dumps({"mode": plan_mode, "rows": rows}, ensure_ascii=False), flush=True)

    sel_line = sys.stdin.readline()
    if not sel_line or not sel_line.strip():
        sys.exit(0)
    selected_ids = json.loads(sel_line.strip())
    if 99 in selected_ids:
        sys.stderr.write("InvalidOperationException: RequiresLargeCleanupConfirmation: Large direct cleanup requires the second confirmation in the GUI.\n")
        sys.stderr.flush()
        sys.exit(1)

    deleted = len(selected_ids)
    _inc_deletes(deleted)
    outcomes = [{"Title": f"Item {i}", "Succeeded": True, "FreedBytes": 2048} for i in selected_ids]
    print(json.dumps({
        "SelectedCount": len(selected_ids),
        "TotalFreedBytes": deleted * 2048,
        "TotalRecycledBytes": 0,
        "Outcomes": outcomes,
    }, ensure_ascii=False), flush=True)
    sys.exit(0)

sys.exit(2)
'''
    script_path.write_text(code, encoding="utf-8")


@pytest.mark.asyncio
async def test_ai_cleaner_bundled_discovery_and_frozen_plan_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Bundled bin/aicleaner/AICleaner.exe discovery takes precedence and marks bundled=True
    proj_dir = tmp_path / "stayy_proj"
    bundled_exe = proj_dir / "bin" / "aicleaner" / "AICleaner.exe"
    bundled_exe.parent.mkdir(parents=True)
    bundled_exe.write_bytes(b"MZ" + b"\x77" * 256)
    fallback_exe = tmp_path / "local_app_data" / "Programs" / "AICleaner" / "AICleaner.exe"
    fallback_exe.parent.mkdir(parents=True)
    fallback_exe.write_bytes(b"MZ" + b"\x88" * 256)

    svc_bundled = AiCleanerService(
        project_dir=proj_dir,
        local_app_data=tmp_path / "local_app_data",
        isolated_test=False,
    )
    snap_b = svc_bundled.discover_trusted_binary()
    assert snap_b is not None
    assert Path(snap_b["exe_path"]) == bundled_exe.resolve()
    assert snap_b["bundled"] is True
    ov_b = await svc_bundled.get_overview(refresh_zones=False)
    assert ov_b["installed"] is True and ov_b["bundled"] is True

    # 2. Automation plan security & state-machine checks with mock counting deleter
    mode_file = tmp_path / "auto_mode.txt"
    mode_file.write_text("partial", encoding="utf-8")
    counter_file = tmp_path / "delete_count.txt"
    counter_file.write_text("0", encoding="utf-8")
    mock_cli = tmp_path / "mock_auto_cli.py"
    _write_mock_automation_cli(mock_cli, mode_file, counter_file)

    la = tmp_path / "la"
    (la / "AICleaner").mkdir(parents=True)
    svc = AiCleanerService(
        local_app_data=la,
        isolated_test=True,
        command_override=[sys.executable, str(mock_cli), str(mode_file), str(counter_file)],
    )

    # Forbidden mode rejected
    bad_mode = await svc.create_daily_safe_plan("sid-1", 1, mode="FullWipe")
    assert bad_mode["ok"] is False and bad_mode["error_code"] == "forbidden_mode"

    # Elevated denied
    monkeypatch.setattr("stayy.ecosystem.ai_cleaner.is_process_elevated", lambda: True)
    elev = await svc.create_daily_safe_plan("sid-1", 1, mode="DailySafe")
    assert elev["ok"] is False and elev["error_code"] == "elevated_denied"
    monkeypatch.setattr("stayy.ecosystem.ai_cleaner.is_process_elevated", lambda: False)

    # Partial scan blocked -> structured fallback_mode="ScheduledTemp" + 0 deletions
    p_blocked = await svc.create_daily_safe_plan("sid-1", 1, mode="DailySafe")
    assert p_blocked["ok"] is False and p_blocked["error_code"] == "partial_scan_blocked"
    assert p_blocked["fallback_mode"] == "ScheduledTemp"
    assert int(counter_file.read_text(encoding="utf-8")) == 0

    # ScheduledTemp succeeds even when DailySafe is partial; test bad selections, cancel, TTL expiry & large confirm
    plan_st = await svc.create_daily_safe_plan("sid-1", 1, mode="ScheduledTemp", timeout_sec=60.0)
    assert plan_st["ok"] is True and plan_st["empty"] is False
    pid_st = plan_st["plan_id"]
    assert all("SecretAdmin" not in r["pathLabel"] for r in plan_st["rows"])

    for bad_sel in [[], [True], [1, 1], [777]]:
        rej = await svc.apply_daily_safe_plan(
            pid_st, bad_sel, owner_sid="sid-1", owner_epoch=1, authorize_fn=lambda: True
        )
        assert rej["ok"] is False and rej["error_code"] == "invalid_selection"
        assert int(counter_file.read_text(encoding="utf-8")) == 0

    # Wrong owner / epoch rejected without deleting
    rej_owner = await svc.apply_daily_safe_plan(
        pid_st, [1], owner_sid="sid-other", owner_epoch=1, authorize_fn=lambda: True
    )
    assert rej_owner["ok"] is False and rej_owner["error_code"] == "plan_owner_mismatch"

    # Pre-commit cancel tears down frozen process with ZERO deletions and frees slot
    c_res = await svc.cancel_daily_safe_plan(pid_st, owner_sid="sid-1")
    assert c_res["ok"] is True
    assert int(counter_file.read_text(encoding="utf-8")) == 0

    # Expired TTL rejects apply with zero deletions (test immediate expired timestamp via monkeypatch/timeout_sec)
    mode_file.write_text("ok", encoding="utf-8")
    plan_exp = await svc.create_daily_safe_plan("sid-1", 1, mode="DailySafe", timeout_sec=20.0)
    assert plan_exp["ok"] is True
    async with svc._state_lock:
        assert svc._pending_plan is not None
        svc._pending_plan["expires_mono"] = 0.0
    exp_apply = await svc.apply_daily_safe_plan(
        plan_exp["plan_id"], [1], owner_sid="sid-1", owner_epoch=1, authorize_fn=lambda: True
    )
    assert exp_apply["ok"] is False and exp_apply["error_code"] == "plan_expired"
    assert int(counter_file.read_text(encoding="utf-8")) == 0

    # RequiresLargeCleanupConfirmation -> largeConfirmRequired=True & 0 deletions
    plan_big = await svc.create_daily_safe_plan("sid-1", 1, mode="DailySafe")
    assert plan_big["ok"] is True
    big_apply = await svc.apply_daily_safe_plan(
        plan_big["plan_id"], [99], owner_sid="sid-1", owner_epoch=1, authorize_fn=lambda: True
    )
    assert big_apply["ok"] is False and big_apply.get("largeConfirmRequired") is True
    assert int(counter_file.read_text(encoding="utf-8")) == 0


@pytest.mark.asyncio
async def test_ai_cleaner_ws_frozen_plan_revocation_and_disconnect_zero_deletions(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    mode_file = tmp_path / "auto_mode.txt"
    mode_file.write_text("ok", encoding="utf-8")
    counter_file = tmp_path / "delete_count.txt"
    counter_file.write_text("0", encoding="utf-8")
    mock_cli = tmp_path / "mock_auto_cli.py"
    _write_mock_automation_cli(mock_cli, mode_file, counter_file)
    la = tmp_path / "local_app_data"
    (la / "AICleaner").mkdir(parents=True)

    svc = AiCleanerService(
        local_app_data=la,
        isolated_test=True,
        command_override=[sys.executable, str(mock_cli), str(mode_file), str(counter_file)],
    )
    cfg = _make_cfg(tmp_path, workspace=ws_dir, remote_desktop_enabled=False)
    env_file = tmp_path / ".env"
    env_file.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")
    sessions = SessionManager(cfg)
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
        ai_cleaner_service=svc,
    )
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)

        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws?token={cfg.web_access_token}"

        # 1. Create plan on WS1 and disconnect BEFORE apply -> disconnect hook aborts frozen process with ZERO deletions
        async with websockets.connect(ws_url, open_timeout=5) as ws1:
            await asyncio.wait_for(ws1.recv(), timeout=5)  # hello
            await ws1.send(json.dumps({"type": "ai_cleaner_daily_plan", "mode": "DailySafe"}))
            plan1: dict[str, Any] = {}
            for _ in range(8):
                m = json.loads(await asyncio.wait_for(ws1.recv(), timeout=5))
                if m.get("type") == "ai_cleaner_daily_plan_result":
                    plan1 = m
                    break
            assert plan1.get("ok") is True and plan1.get("plan_id")
        await asyncio.sleep(0.2)
        assert svc._pending_plan is None
        assert int(counter_file.read_text(encoding="utf-8")) == 0

        # 2. Valid create -> apply [1, 2] over WS2 succeeds & increments counter cleanly
        async with websockets.connect(ws_url, open_timeout=5) as ws2:
            await asyncio.wait_for(ws2.recv(), timeout=5)
            await ws2.send(json.dumps({"type": "ai_cleaner_daily_plan", "mode": "DailySafe"}))
            plan2: dict[str, Any] = {}
            for _ in range(8):
                m = json.loads(await asyncio.wait_for(ws2.recv(), timeout=5))
                if m.get("type") == "ai_cleaner_daily_plan_result":
                    plan2 = m
                    break
            assert plan2.get("ok") is True and plan2.get("plan_id")
            await ws2.send(
                json.dumps(
                    {"type": "ai_cleaner_daily_apply", "plan_id": plan2["plan_id"], "selected_ids": [1, 2]}
                )
            )
            apply_res: dict[str, Any] = {}
            for _ in range(10):
                m = json.loads(await asyncio.wait_for(ws2.recv(), timeout=5))
                if m.get("type") == "ai_cleaner_daily_apply_result":
                    apply_res = m
                    break
            assert apply_res.get("ok") is True and apply_res.get("okCount") == 2
            assert int(counter_file.read_text(encoding="utf-8")) == 2

        # 3. Create plan on WS3 -> reset counter -> /admin/revoke BEFORE apply -> ZERO deletions & cannot replay
        counter_file.write_text("0", encoding="utf-8")
        async with websockets.connect(ws_url, open_timeout=5) as ws3:
            await asyncio.wait_for(ws3.recv(), timeout=5)
            await ws3.send(json.dumps({"type": "ai_cleaner_daily_plan", "mode": "DailySafe"}))
            plan3: dict[str, Any] = {}
            for _ in range(8):
                m = json.loads(await asyncio.wait_for(ws3.recv(), timeout=5))
                if m.get("type") == "ai_cleaner_daily_plan_result":
                    plan3 = m
                    break
            assert plan3.get("ok") is True and plan3.get("plan_id")
            stale_plan_id = str(plan3["plan_id"])
            assert int(counter_file.read_text(encoding="utf-8")) == 0

            req = urllib.request.Request(
                f"http://127.0.0.1:{srv.admin_port}/admin/revoke",
                data=b"{}",
                method="POST",
                headers={"X-Admin-Token": srv.admin_secret},
            )
            await asyncio.to_thread(lambda: urllib.request.urlopen(req, timeout=3.0).read())
            await asyncio.sleep(0.2)
            assert int(counter_file.read_text(encoding="utf-8")) == 0

            retry = await svc.apply_daily_safe_plan(
                stale_plan_id, [1], owner_sid="any", owner_epoch=999, authorize_fn=lambda: True
            )
            assert retry["ok"] is False and int(counter_file.read_text(encoding="utf-8")) == 0
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=5.0)
        await sessions.shutdown_all()
