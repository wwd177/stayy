from __future__ import annotations

import asyncio
import queue
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest

from stayy.agents.cli_adapters import build_dsh_command, build_workbuddy_command
from stayy.agents.openai_compat import validate_llm_endpoint_url
from stayy.config import _parse_local_llm_ports
from stayy.conversations import SAFE_CONV_ID_RE, _parse_any_ts_to_ms, is_safe_conv_id_segment
from stayy.desktop_tools import _build_readonly_git_argv, _parse_diff_git_header_paths, get_workspace_file_diff
from stayy.ecosystem.ai_cleaner import _drain_stream_capped, _read_capped_line, _redact_text_paths as _redact_aic_paths
from stayy.ecosystem.super_teams import _redact_text_paths as _redact_st_paths
from stayy.git_ops import git_stage_paths, validate_git_rel_path
from stayy.launcher import LauncherApp
from stayy.monitors import enumerate_monitors
from stayy.notifier import BarkNotifier, MultiChannelNotifier, resolve_and_validate_webhook_url
from stayy.platform_adapter import _decode_proc_hex_addr
from stayy.tunnel_utils import (
    STAYY_SECRET_ENV_KEYS_TO_STRIP,
    _is_disallowed_public_host,
    _serve_target_matches_port,
    sanitized_stayy_subprocess_env,
)


def test_core_p0_01_conv_id_rejects_leading_dash_and_traversal() -> None:
    assert SAFE_CONV_ID_RE.match("--dangerously-bypass-approvals-and-sandbox") is None
    assert is_safe_conv_id_segment("--sandbox=danger-full-access") is False
    assert is_safe_conv_id_segment("../../etc/passwd") is False
    assert is_safe_conv_id_segment("conv_ok_12345") is True
    with pytest.raises(ValueError):
        build_dsh_command(Path("dsh"), session_id="--evil-flag")
    with pytest.raises(ValueError):
        build_workbuddy_command(Path("wb"), session_id="-flag")


def test_core_p1_11_and_ops_p2_01_ssrf_cgnat_and_bad_port() -> None:
    ok_port, err_port, _, _ = validate_llm_endpoint_url("https://api.deepseek.com:abc/v1")
    assert ok_port is False
    assert err_port

    ok_cgnat, _, _, _ = validate_llm_endpoint_url("https://100.64.0.1/v1")
    assert ok_cgnat is False

    assert _is_disallowed_public_host("100.64.0.1") is True
    assert _is_disallowed_public_host("100.100.100.200") is True

    ok_n_port, err_n_port, _ = resolve_and_validate_webhook_url("https://api.day.app:notaport/key")
    assert ok_n_port is False
    assert err_n_port

    ok_n_meta, _, _ = resolve_and_validate_webhook_url("https://100.100.100.200/latest", allow_private_host=True)
    assert ok_n_meta is False


def test_ops_p0_01_and_p1_06_launcher_health_poll_offline_and_log_secrets(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("WEB_ACCESS_TOKEN=tok-v29-secret\nTELEGRAM_BOT_TOKEN=tg-v29-secret\n", encoding="utf-8")

    app = object.__new__(LauncherApp)
    app.settings = SimpleNamespace(
        project_dir=tmp_path,
        web_pwa_port=59999,
        web_pwa_host="127.0.0.1",
        cloudflare_tunnel_token="",
        web_access_token="tok-v29-secret",
        public_base_url="",
    )
    app._host_id = "test-host"
    app._active_pair_code = ""
    app._active_pair_issued_mono = 0.0
    app._auth_state_corrupted = False
    app._ecosystem_health = {"stale": True}
    app._server_proc = None
    app._tunnel_proc = None
    app._tunnel_metrics_port = 0
    app._tunnel_ready_conns = 0
    app._tunnel_unready_since_mono = 0.0
    app._tunnel_url = ""
    app._tunnel_config_error = ""
    app._post_ui = lambda *a, **kw: None
    app._enqueue_log = lambda *a, **kw: None

    # OPS-P1-06: _collect_log_secrets must not throw NameError on ENV_FILE and must scrub .env secrets
    secrets = app._collect_log_secrets()
    assert "tg-v29-secret" in secrets
    assert "tok-v29-secret" in secrets

    # OPS-P0-01: offline poll must not raise UnboundLocalError on `chk`
    app._closing = False
    app._busy = False
    app._desired_running = False
    app._server_external = False
    app._port_conflict = False
    app._tunnel_started_mono = 0.0
    app._tunnel_last_e2e_check_mono = 0.0
    app._tunnel_e2e_fail_count = 0
    app._pending_named_tunnel_url = ""
    app._health_poll_once_probe_override = None
    app._server_should_run = False
    app._tunnel_should_run = False
    app._last_server_heal_mono = 0.0
    app._last_tunnel_heal_mono = 0.0
    app._stop_event = threading.Event()
    app._refresh_status_ui = lambda *a, **kw: None
    app._tray_controller = None
    app._beacon_state = {}
    app._health_poll_once()
    assert app._ecosystem_health == {}


def test_ops_p0_02_p1_05_p1_07_p1_10_git_env_diff_and_filters(tmp_path: Path) -> None:
    # Unified secret env stripping covers all Stayy tokens & notification URLs
    dirty = {k: f"secret-{k}" for k in STAYY_SECRET_ENV_KEYS_TO_STRIP}
    dirty["PATH"] = "/usr/bin"
    cleaned = sanitized_stayy_subprocess_env(dirty)
    for k in STAYY_SECRET_ENV_KEYS_TO_STRIP:
        assert k not in cleaned
    assert cleaned["PATH"] == "/usr/bin"

    # Readonly git argv disables dangerous hooks/diff/prefix settings
    argv = _build_readonly_git_argv("diff", "HEAD")
    joined = " ".join(argv)
    assert "core.fsmonitor=false" in joined
    assert "diff.external=" in joined
    assert "core.pager=cat" in joined
    assert "credential.helper=" in joined
    assert "diff.noprefix=false" in joined
    assert "diff.mnemonicPrefix=false" in joined
    assert _parse_diff_git_header_paths("diff --git weird_no_prefix weird_no_prefix") is None

    # Windows trailing-dot & NTFS ADS blocked in git_ops
    assert validate_git_rel_path(tmp_path, ".git./config")[0] is False
    assert validate_git_rel_path(tmp_path, "id_rsa.")[0] is False
    assert validate_git_rel_path(tmp_path, "secret.pem::$DATA")[0] is False

    # Repo with local filter.*.clean must fail-closed in git_stage_paths
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "filter.evil.clean", "echo pwned"], cwd=repo, check=True, capture_output=True)
    (repo / "ok.txt").write_text("hello\n", encoding="utf-8")
    rt_dir = tmp_path / "rt"
    rt_dir.mkdir()
    res = git_stage_paths(repo, ["ok.txt"], runtime_dir=rt_dir)
    assert res["ok"] is False
    assert res.get("error_code") == "unsafe_git_filter"

    # Readonly diff honors fail-closed sensitive protection even when repo sets diff.noprefix=true
    subprocess.run(["git", "config", "diff.noprefix", "true"], cwd=repo, check=True, capture_output=True)
    (repo / "normal.txt").write_text("line1\n", encoding="utf-8")
    diff_res = get_workspace_file_diff(repo, "normal.txt")
    assert diff_res["ok"] is True


def test_ops_p1_01_monitors_thread_safe_concurrent_enumeration() -> None:
    if sys.platform != "win32":
        pytest.skip("Win32 monitor enumeration only")
    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [pool.submit(enumerate_monitors) for _ in range(40)]
        results = [f.result(timeout=15) for f in futs]
    assert all(len(r.monitors) >= 1 and not r.synthetic for r in results)


def test_ops_p2_02_notifier_failure_preserves_original_kind() -> None:
    bn = BarkNotifier(
        "https://example.invalid/key",
        allow_private_host=False,
        sender_fn=lambda *_a, **_kw: (False, "net_err"),
    )
    ok, _ = bn.notify_for_events(["ev-turn-1"], kind="turn_done")
    assert ok is False
    assert bn._pending_coalesced is True
    assert bn._pending_kind == "turn_done"

    mn = MultiChannelNotifier()
    assert mn.enabled is False


def test_eco_p1_07_08_12_stream_readers_over_64kb_and_path_redaction() -> None:
    async def _run() -> None:
        big_line = (b'{"items":"' + b"x" * 90000 + b'"}\nrest_bytes')
        reader = asyncio.StreamReader()
        reader.feed_data(big_line)
        reader.feed_eof()
        line, overflow = await _read_capped_line(reader, 256 * 1024)
        assert overflow is False
        assert len(line) > 90000
        rest = await reader.read()
        assert rest == b"rest_bytes"

        err_reader = asyncio.StreamReader()
        err_reader.feed_data(b"A" * 300000)
        err_reader.feed_eof()
        err_head, err_ov = await _drain_stream_capped(err_reader, 1024)
        assert err_ov is True
        assert len(err_head) == 1024

    asyncio.run(_run())
    sample = r"Access denied at C:\Users\alice\Documents\secret.txt and F:\SecretRoot\Confidential\Sub\key.pem"
    red_a = _redact_aic_paths(sample)
    red_s = _redact_st_paths(sample)
    assert "alice" not in red_a and "alice" not in red_s
    assert "SecretRoot" not in red_a and "SecretRoot" not in red_s
    assert "Confidential" not in red_a and "Confidential" not in red_s


def test_core_p2_and_ops_p2_parsers() -> None:
    assert _parse_any_ts_to_ms("2026-12-06T12:00:00Z") > 0
    assert _parse_local_llm_ports("none") == ()
    assert _parse_local_llm_ports("off") == ()
    assert _decode_proc_hex_addr("00000000000000000000000001000000") == "::1"
    assert _serve_target_matches_port("http://127.0.0.1:8766", 876) is False
    assert _serve_target_matches_port("http://127.0.0.1:8766", 8766) is True
