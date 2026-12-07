from __future__ import annotations

from dataclasses import replace as dc_replace
import asyncio
import json
import os
import socket
import sys
import time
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
from stayy.ecosystem import cleaner_executor  # noqa: E402
from stayy.ecosystem.ai_cleaner import (  # noqa: E402
    MAX_LOG_FILE_BYTES,
    AiCleanerService,
    _redact_candidate_path,
    _redact_text_paths,
)
from stayy.ecosystem.cleaner_catalog import CleanerSandboxRoots  # noqa: E402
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


def _touch_old_file(path: Path, content: bytes, *, age_days: int = 10) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    old_ts = time.time() - age_days * 86400
    os.utime(path, (old_ts, old_ts))
    return path


def _build_cleaner_sandbox(tmp_path: Path) -> tuple[CleanerSandboxRoots, dict[str, Path]]:
    home = tmp_path / "sb_home"
    roaming = tmp_path / "sb_roaming"
    local_app = tmp_path / "sb_local"
    downloads = tmp_path / "sb_downloads"
    inbox_dir = tmp_path / "stayy_inbox"
    codex_cache = tmp_path / "sb_codex_cache"
    for d in (home, roaming, local_app, downloads, inbox_dir, codex_cache):
        d.mkdir(parents=True, exist_ok=True)

    # 1. SafeOnline files (>3 days old) in Antigravity updater pending (RecycleExpiredChildren) & GPT/Codex
    ag_old_tmp = _touch_old_file(local_app / "antigravity-updater" / "pending" / "old_update.exe", b"A" * 400, age_days=10)
    codex_old_tmp = _touch_old_file(codex_cache / "temp" / "old_cache.tmp", b"B" * 600, age_days=10)
    codex_old_tmp2 = _touch_old_file(codex_cache / "temp" / "old_cache2.tmp", b"C" * 800, age_days=10)

    # 2. Recent file (<72h floor) -> MUST be skipped by age floor
    codex_recent = codex_cache / "temp" / "fresh_active.tmp"
    codex_recent.write_bytes(b"R" * 300)

    # 3. Semantic guard protected files (.env / .key) -> MUST NEVER enter cleanable list
    secret_env = _touch_old_file(codex_cache / "temp" / ".env", b"OPENAI_API_KEY=sk-secret-must-keep\n", age_days=20)
    secret_tok = _touch_old_file(codex_cache / "temp" / "secret_api.key", b"token=sk-proj-1234567890abcdef1234567890\n", age_days=20)

    # 4. Red-zone hard protected core conversations -> read-only only
    red_conv = _touch_old_file(home / ".gemini" / "antigravity" / "conversations" / "conv1.pb", b"X" * 2048, age_days=30)

    # 5. Stayy active inbox file -> MUST be immune when protected_paths_fn includes inbox_dir
    inbox_media = _touch_old_file(inbox_dir / "active_shot.png", b"PNG" * 100, age_days=15)

    # 6. Claude Code zone directory + cache
    claude_dir = home / ".claude"
    claude_dir.mkdir(parents=True, exist_ok=True)
    claude_debug = _touch_old_file(claude_dir / "debug" / "old_trace.log", b"D" * 512, age_days=10)

    roots = CleanerSandboxRoots(
        user_home=home,
        roaming=roaming,
        local_app=local_app,
        downloads=downloads,
        stayy_inbox_dir=inbox_dir,
        custom_codex_cache_root=codex_cache,
        check_system_drives=False,
    )
    files = {
        "ag_old_tmp": ag_old_tmp,
        "codex_old_tmp": codex_old_tmp,
        "codex_old_tmp2": codex_old_tmp2,
        "codex_recent": codex_recent,
        "secret_env": secret_env,
        "secret_tok": secret_tok,
        "red_conv": red_conv,
        "inbox_media": inbox_media,
        "claude_debug": claude_debug,
        "inbox_dir": inbox_dir,
        "local_app": local_app,
    }
    return roots, files


def _install_fake_recycle_bin(monkeypatch: pytest.MonkeyPatch, recycle_dir: Path) -> list[Path]:
    recycle_dir.mkdir(parents=True, exist_ok=True)
    recycled: list[Path] = []

    def _fake_recycle(path: Path, *, recycle_override: Any = None, **_kwargs: Any) -> tuple[bool, str]:
        if recycle_override is not None:
            return recycle_override(path)
        if not path.exists():
            return False, "missing"
        dest = recycle_dir / f"{len(recycled)}_{path.name}"
        path.replace(dest)
        recycled.append(path)
        return True, "ok"

    monkeypatch.setattr(cleaner_executor, "safe_move_to_recycle_bin", _fake_recycle)
    return recycled


@pytest.mark.asyncio
async def test_ai_cleaner_native_engine_readiness_redaction_and_recycle_guards(
    tmp_path: Path,
) -> None:
    """Native pure-Python Space Cleaner requires zero external EXE, redacts host paths, and guards recycle inputs."""
    roots, _ = _build_cleaner_sandbox(tmp_path)
    svc = AiCleanerService(
        runtime_dir=tmp_path / "rt",
        sandbox_roots=roots,
        isolated_test=True,
    )
    snap = svc.discover_trusted_binary()
    assert snap is not None and snap.get("native") is True and snap.get("bundled") is True

    # Redaction strips usernames and sensitive drive roots
    red = _redact_candidate_path(r"C:\Users\SecretAdmin\AppData\Local\AICleaner\cache.tmp")
    assert "SecretAdmin" not in red
    txt_red = _redact_text_paths(r"failed reading C:\Users\SecretAdmin\Desktop\secrets.txt")
    assert "SecretAdmin" not in txt_red

    # Real recycle helper rejects UNC & extended-prefix paths cleanly without touching host
    ok_unc, msg_unc = cleaner_executor.safe_move_to_recycle_bin(Path(r"\\evil-server\share\file.tmp"))
    assert ok_unc is False and "UNC" in msg_unc
    ok_ext, _ = cleaner_executor.safe_move_to_recycle_bin(Path(r"\\?\C:\nonexistent_safe_test.tmp"))
    assert ok_ext is False


@pytest.mark.asyncio
async def test_ai_cleaner_native_zones_isolation_diagnostic_lock_and_redacted_history(
    tmp_path: Path,
) -> None:
    """8-zone listing, full vs zone scan isolation, diagnostic exclusion, and redacted legacy history merge."""
    roots, files = _build_cleaner_sandbox(tmp_path)
    la = files["local_app"]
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
                "SelectedCount": 2,
                "TotalFreedBytes": 1048576,
                "TotalRecycledBytes": 0,
                "FreedText": "1.00 MB",
                "SummaryLine": r"Cleaned C:\Users\SecretAdmin\foo",
                "Outcomes": [
                    {
                        "Title": "Cache Item",
                        "Path": r"C:\Users\SecretAdmin\sensitive\path",
                        "Succeeded": True,
                        "CleanedFiles": 5,
                        "FreedBytes": 1048576,
                    }
                ],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    # Oversized log (>512 KiB) MUST be safely skipped
    (logs_dir / "clean-20261205-oversized.json").write_bytes(b"{" + b" " * (MAX_LOG_FILE_BYTES + 1024) + b"}")

    svc = AiCleanerService(
        local_app_data=la,
        runtime_dir=tmp_path / "rt",
        sandbox_roots=roots,
        isolated_test=True,
        protected_paths_fn=lambda: {files["inbox_dir"]},
    )

    zones_res = await svc.list_zones()
    assert zones_res["ok"] is True
    assert len(zones_res["zones"]) == 8
    assert zones_res["appVersion"].startswith("3.")

    # Full scan
    full_res = await svc.run_dry_run_scan(None)
    assert full_res["ok"] is True
    full_summary = full_res["scan"]["summary"]
    assert full_summary["reclaimableBytesExclDiagnostic"] == (
        full_summary["safeOnlineBytes"]
        + full_summary["recycleCandidateBytes"]
        + full_summary["offlineCacheBytes"]
    )
    assert full_summary["safeOnlineBytes"] >= 1400  # codex old_cache + old_cache2

    # Zone scan must remain strictly isolated from full scan snapshot
    zone_res = await svc.run_dry_run_scan("claude-code")
    assert zone_res["ok"] is True
    assert zone_res["scan"]["scope"] == "zone"
    assert zone_res["scan"]["zone"] == "claude-code"

    ov = await svc.get_overview(refresh_zones=False)
    assert ov["ok"] is True and ov["installed"] is True and ov["native"] is True
    assert ov["cumulativeFreedBytes"] == 72447080824
    assert ov["lastFullScan"]["scope"] == "full"
    assert "claude-code" in ov["zoneScans"]
    dumped = json.dumps(ov, ensure_ascii=False)
    assert "SecretAdmin" not in dumped
    assert "MySecretAllowlist" not in dumped
    assert "sk-must-not-leak-in-overview" not in dumped

    # Invalid zone slug rejected
    bad_zone = await svc.run_dry_run_scan("not-a-valid-zone")
    assert bad_zone["ok"] is False and bad_zone["error_code"] == "invalid_zone"


@pytest.mark.asyncio
async def test_ai_cleaner_native_two_phase_frozen_plan_toctou_and_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two-phase frozen plan protects red-zone/secrets/inbox, blocks TOCTOU tamper, and moves valid files to recycle."""
    roots, files = _build_cleaner_sandbox(tmp_path)
    recycled = _install_fake_recycle_bin(monkeypatch, tmp_path / "fake_recycle")

    svc = AiCleanerService(
        runtime_dir=tmp_path / "rt",
        sandbox_roots=roots,
        isolated_test=True,
        protected_paths_fn=lambda: {files["inbox_dir"]},
    )

    plan_res = await svc.create_daily_safe_plan("sid-owner", 1, mode="DailySafe")
    assert plan_res["ok"] is True and plan_res["empty"] is False
    plan_id = str(plan_res["plan_id"])
    rows = plan_res["rows"]
    assert len(rows) >= 1

    # Wrong owner or wrong epoch MUST be rejected without recycling anything
    wrong_owner = await svc.apply_daily_safe_plan(
        plan_id, [rows[0]["id"]], owner_sid="sid-other", owner_epoch=1, authorize_fn=lambda: True
    )
    assert wrong_owner["ok"] is False and wrong_owner["error_code"] == "plan_owner_mismatch"
    assert len(recycled) == 0

    # Mutate one of the frozen files BEFORE apply -> TOCTOU fingerprint mismatch MUST preserve the mutated file!
    files["codex_old_tmp"].write_bytes(b"MODIFIED_BY_USER_AFTER_FREEZE" * 30)

    all_ids = [r["id"] for r in rows]
    apply_res = await svc.apply_daily_safe_plan(
        plan_id, all_ids, owner_sid="sid-owner", owner_epoch=1, authorize_fn=lambda: True
    )
    assert apply_res["ok"] is True
    assert apply_res["totalFreedBytes"] >= 800
    # Mutated file MUST survive untouched; untouched old_cache2 MUST be removed safely
    assert files["codex_old_tmp"].is_file()
    assert not files["codex_old_tmp2"].exists()
    # Recent file, semantic secret files, red-zone conversation, and Stayy inbox media MUST ALL survive!
    assert files["codex_recent"].is_file()
    assert files["secret_env"].is_file()
    assert files["secret_tok"].is_file()
    assert files["red_conv"].is_file()
    assert files["inbox_media"].is_file()

    # Audit log written under runtime_dir/cleaner_audit.jsonl without leaking host paths
    audit_path = tmp_path / "rt" / "cleaner_audit.jsonl"
    assert audit_path.is_file()
    audit_txt = audit_path.read_text(encoding="utf-8")
    assert str(tmp_path) not in audit_txt

    # Verify yellow-tier RecycleExpiredChildren routes through safe_move_to_recycle_bin
    ag_scan = await svc.run_dry_run_scan("antigravity")
    assert ag_scan["ok"] is True
    ag_cands = ag_scan["scan"]["zones"][0]["candidates"]
    recycle_cand = next((c for c in ag_cands if c.get("actionType") == "RecycleExpiredChildren" and c.get("canSelect")), None)
    assert recycle_cand is not None
    r_plan = await svc.create_daily_safe_plan(
        "sid-owner", 1, mode="CustomSelection", candidate_ids=[recycle_cand["candidateId"]], zone="antigravity"
    )
    assert r_plan["ok"] is True and not r_plan.get("empty")
    r_apply = await svc.apply_daily_safe_plan(
        r_plan["plan_id"], [r["id"] for r in r_plan["rows"]], owner_sid="sid-owner", owner_epoch=1, authorize_fn=lambda: True
    )
    assert r_apply["ok"] is True
    assert files["ag_old_tmp"] in recycled
    assert not files["ag_old_tmp"].exists()


@pytest.mark.asyncio
async def test_ai_cleaner_ws_protocol_e2e_custom_selection_and_large_confirm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End-to-end WS test: scan -> CustomSelection candidate_ids -> large threshold confirm_large=True -> recycle."""
    roots, files = _build_cleaner_sandbox(tmp_path)
    # Lower large-cleanup threshold to 500 bytes for deterministic test verification
    roots = dc_replace(roots, large_bytes_threshold=500)
    recycled = _install_fake_recycle_bin(monkeypatch, tmp_path / "fake_recycle_ws")

    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    cfg = _make_cfg(tmp_path, workspace=ws_dir)
    env_file = tmp_path / ".env"
    env_file.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")

    svc = AiCleanerService(
        runtime_dir=tmp_path / "rt",
        sandbox_roots=roots,
        isolated_test=True,
        protected_paths_fn=lambda: {files["inbox_dir"]},
    )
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
            assert hello["capabilities"]["ai_cleaner"] == {"enabled": True, "bundled": True}

            async def _req(payload: dict[str, Any], expect_type: str) -> dict[str, Any]:
                await ws.send(json.dumps(payload))
                for _ in range(15):
                    m = json.loads(await asyncio.wait_for(ws.recv(), timeout=6))
                    if m.get("type") == expect_type:
                        return m
                raise AssertionError(f"Expected {expect_type}")

            scan_res = await _req({"type": "ai_cleaner_scan", "zone": "gpt-codex"}, "ai_cleaner_scan_result")
            assert scan_res["ok"] is True
            cands = scan_res["scan"]["zones"][0]["candidates"]
            pickable = [c for c in cands if c.get("canSelect") and c.get("candidateId")]
            assert len(pickable) >= 1
            chosen_cid = pickable[0]["candidateId"]

            # Create CustomSelection frozen plan using candidate_ids
            plan_res = await _req(
                {
                    "type": "ai_cleaner_daily_plan",
                    "mode": "CustomSelection",
                    "candidate_ids": [chosen_cid],
                    "zone": "gpt-codex",
                },
                "ai_cleaner_daily_plan_result",
            )
            assert plan_res["ok"] is True and not plan_res.get("empty")
            plan_id = str(plan_res["plan_id"])
            row_ids = [r["id"] for r in plan_res["rows"]]

            # First apply WITHOUT confirm_large hits large threshold & preserves frozen plan
            first_apply = await _req(
                {"type": "ai_cleaner_daily_apply", "plan_id": plan_id, "selected_ids": row_ids},
                "ai_cleaner_daily_apply_result",
            )
            assert first_apply["ok"] is False
            assert first_apply.get("largeConfirmRequired") is True
            assert len(recycled) == 0

            # Second apply WITH confirm_large=True succeeds and cleans selected files
            second_apply = await _req(
                {
                    "type": "ai_cleaner_daily_apply",
                    "plan_id": plan_id,
                    "selected_ids": row_ids,
                    "confirm_large": True,
                },
                "ai_cleaner_daily_apply_result",
            )
            assert second_apply["ok"] is True
            assert second_apply["totalFreedBytes"] >= 1400
            assert not files["codex_old_tmp"].exists()
            assert not files["codex_old_tmp2"].exists()
            assert files["codex_recent"].is_file()
            assert files["secret_env"].is_file()
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=6.0)
        await sessions.shutdown_all()


@pytest.mark.asyncio
async def test_ai_cleaner_ws_disconnect_and_revocation_zero_deletions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Disconnecting or revoking a WS session immediately cancels active frozen plans with zero file deletions."""
    roots, files = _build_cleaner_sandbox(tmp_path)
    recycled = _install_fake_recycle_bin(monkeypatch, tmp_path / "fake_recycle_rev")

    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    cfg = _make_cfg(tmp_path, workspace=ws_dir)
    env_file = tmp_path / ".env"
    env_file.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")

    svc = AiCleanerService(
        runtime_dir=tmp_path / "rt",
        sandbox_roots=roots,
        isolated_test=True,
        protected_paths_fn=lambda: {files["inbox_dir"]},
    )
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
            await asyncio.wait_for(ws.recv(), timeout=5)  # hello
            await ws.send(json.dumps({"type": "ai_cleaner_daily_plan", "mode": "DailySafe"}))
            plan_msg = None
            for _ in range(10):
                m = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if m.get("type") == "ai_cleaner_daily_plan_result":
                    plan_msg = m
                    break
            assert plan_msg is not None and plan_msg["ok"] is True and plan_msg.get("plan_id")
            assert svc._pending_plan is not None
        # After WS closes, server teardown cancels pending plan
        await asyncio.sleep(0.15)
        assert svc._pending_plan is None
        assert len(recycled) == 0
        assert files["codex_old_tmp"].is_file()
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=6.0)
        await sessions.shutdown_all()
