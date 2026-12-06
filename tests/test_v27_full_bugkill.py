from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stayy import desktop_tools  # noqa: E402
from stayy.audit import AuditLogger  # noqa: E402
from stayy.config import BridgeConfig  # noqa: E402
from stayy.ecosystem import super_teams as st_mod  # noqa: E402
from stayy.ecosystem.ai_cleaner import _redact_candidate_path  # noqa: E402
from stayy.ecosystem.super_teams import SuperTeamsBridgeService  # noqa: E402
from stayy.launcher import LauncherApp  # noqa: E402
from stayy.notifier import MultiChannelNotifier, _scrub_url_secrets  # noqa: E402
from stayy.server.chat_runtime import ChatRuntimeMixin  # noqa: E402
from stayy.server.http_routes import HttpRoutesMixin  # noqa: E402


def test_focus_desktop_window_uses_tls_guard_without_name_error() -> None:
    """BE-P0-1: focus_desktop_window must not crash with NameError and must enforce active TLS guard."""
    prev_guard = getattr(desktop_tools._ACTIVE_INPUT_GUARD_TLS, "guard", None)
    desktop_tools._ACTIVE_INPUT_GUARD_TLS.guard = lambda: False
    try:
        ok, msg = desktop_tools.focus_desktop_window(12345)
        assert ok is False
        assert "权限已撤销" in msg or "不支持" in msg
    finally:
        desktop_tools._ACTIVE_INPUT_GUARD_TLS.guard = prev_guard


def test_is_sensitive_path_blocks_git_directory_and_preview_supports_empty_and_utf8(tmp_path: Path) -> None:
    """BE-P1-1 & BE-P1-11: Block .git internals; allow 0-byte files and bounded UTF-8 slicing."""
    assert desktop_tools.is_sensitive_path(Path(".git/config")) is True
    assert desktop_tools.is_sensitive_path(Path("sub/.git/HEAD")) is True
    assert desktop_tools.is_sensitive_path(Path("src/app.py")) is False

    empty_file = tmp_path / "empty.txt"
    empty_file.write_bytes(b"")
    empty_res = desktop_tools.read_workspace_file_preview(tmp_path, "empty.txt")
    assert empty_res["ok"] is True
    assert empty_res["content"] == ""
    assert empty_res["total_lines"] == 0

    utf8_file = tmp_path / "zh_big.txt"
    lines = [f"第{i}行：你好世界 Stayy 边界校验" for i in range(1, 301)]
    utf8_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    slice_res = desktop_tools.read_workspace_file_preview(tmp_path, "zh_big.txt", start_line=120, line_count=20)
    assert slice_res["ok"] is True
    assert slice_res["total_lines"] == 300
    assert slice_res["start_line"] == 120
    assert "第120行：你好世界" in slice_res["content"]
    assert "第139行：你好世界" in slice_res["content"]
    assert "\ufffd" not in slice_res["content"]


def test_notifier_scrubs_wecom_query_secret_and_retries_after_5s_on_failure() -> None:
    """BE-P1-8 & BE-P2-6: Scrub query param secret in WeCom URL and fix inverted retry backoff."""
    secret_key = "wecom-super-secret-998877"
    wecom_url = f"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key={secret_key}&debug=1"
    scrubbed = _scrub_url_secrets(f"HTTP 500 for {wecom_url} (key={secret_key})", wecom_url)
    assert secret_key not in scrubbed

    calls: list[float] = []

    def _failing_sender(*_args: Any, **_kwargs: Any) -> tuple[bool, str]:
        calls.append(1.0)
        return False, "network_timeout"

    hub = MultiChannelNotifier(
        wecom_webhook_url=wecom_url,
        cooldown_seconds=60.0,
        sender_fn=_failing_sender,
    )
    ok1, _ = hub.notify_for_events(["ev-1"], now_mono=100.0)
    assert ok1 is False
    assert len(calls) == 1

    # Within 5s backoff -> still coalesced in cooldown
    ok2, msg2 = hub.notify_for_events(["ev-1"], now_mono=103.0)
    assert ok2 is False
    assert msg2 == "coalesced_in_cooldown"
    assert len(calls) == 1

    # After >= 5s (long before 60s full cooldown) -> MUST retry!
    ok3, _ = hub.notify_for_events(["ev-1"], now_mono=106.0)
    assert ok3 is False
    assert len(calls) == 2


def test_is_https_request_respects_lan_http_even_when_public_https_configured(tmp_path: Path) -> None:
    """BE-P1-6: Configuring PUBLIC_BASE_URL=https://... must not break plain LAN HTTP cookie login."""

    class _DummyServer(HttpRoutesMixin):
        def __init__(self, cfg: BridgeConfig) -> None:
            self.config = cfg

    cfg = BridgeConfig(
        agy_executable=sys.executable,
        agy_workspace=tmp_path,
        web_access_token="v27-https-test-token-12345678",
        web_pwa_port=8766,
        web_pwa_host="0.0.0.0",
        public_base_url="https://stayy.example.com",
        trust_cf_proxy_headers=True,
        user_memory_file=tmp_path / "MEMORY.md",
    )
    srv = _DummyServer(cfg)

    # Plain LAN access -> MUST be False so cookie doesn't require Secure flag on HTTP LAN
    assert srv._is_https_request({"Host": "192.168.1.50:8766"}) is False
    assert srv._is_https_request({"Host": "127.0.0.1:8766"}) is False

    # Matching configured public HTTPS host -> True
    assert srv._is_https_request({"Host": "stayy.example.com"}) is True
    # Trusted proxy X-Forwarded-Proto: https -> True
    assert srv._is_https_request({"Host": "127.0.0.1:8766", "X-Forwarded-Proto": "https"}) is True


def test_ai_cleaner_redact_candidate_path_boundary_and_username() -> None:
    """EM-P0-6: Strict path boundary comparison and Windows username redaction."""
    home = Path.home()
    sibling_path = f"{str(home).rstrip(chr(92) + '/')}2\\secret-folder\\cache"
    red_sibling = _redact_candidate_path(sibling_path)
    assert not red_sibling.startswith("~\\")
    assert f"{home.name}2" not in red_sibling
    assert "<user>" in red_sibling

    win_user_path = r"C:\Users\AlicePrivate\AppData\Local\Temp\demo"
    red_win = _redact_candidate_path(win_user_path)
    assert "AlicePrivate" not in red_win
    assert "<user>" in red_win

    inside_home = str(home / "Desktop" / "cache")
    assert _redact_candidate_path(inside_home).startswith("~\\")


def test_super_teams_annotate_workspaces_does_not_mislabel_same_name_deterministic_ids(tmp_path: Path) -> None:
    """EM-P1-5: Deterministic ws-<12hex> IDs must not false-match another directory sharing basename."""
    dir_a = tmp_path / "group_a" / "stayy"
    dir_b = tmp_path / "group_b" / "stayy"
    dir_a.mkdir(parents=True)
    dir_b.mkdir(parents=True)

    id_a = SuperTeamsBridgeService.compute_workspace_id(dir_a)
    annotated, active_lbl = SuperTeamsBridgeService.annotate_workspaces_for_stayy(
        [{"id": id_a, "label": "stayy"}],
        dir_b,
    )
    assert active_lbl == "stayy"
    assert annotated[0]["id"] == id_a
    assert annotated[0]["is_stayy_active"] is False


def test_super_teams_start_stop_race_cancelled_by_stop_seq(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """EM-P0-3: Concurrent stop() during start_embedded_daemon() invalidates stale startup via _stop_seq."""

    async def _run() -> None:
        svc = SuperTeamsBridgeService(
            project_dir=ROOT,
            embedded_data_dir=tmp_path / "st_data",
            embedded_mode=True,
            allowed_workspace_roots=[tmp_path],
            isolated_test=True,
        )

        def _bump_stop_during_vault(_data_dir: Path) -> bytes:
            svc._stop_seq += 1
            return b"\x01" * 32

        monkeypatch.setattr(st_mod, "ensure_or_load_vault_master_key", _bump_stop_during_vault)
        res = await svc.start_embedded_daemon()
        assert res["ok"] is False
        assert res["error_code"] == "cancelled_by_stop"
        assert svc._embedded_runtime is None

    asyncio.run(_run())


def test_cli_model_command_blocks_option_flag_injection() -> None:
    """BE-P1-7: /model flag injection must be rejected even on cli engine before reaching session."""

    class _FakeSession:
        def __init__(self) -> None:
            self.model = "default"
            self.workspace = Path(".")
            self.linked_store = "cli"
            self.linked_ide_id = ""
            self.set_calls: list[str] = []

        def set_model(self, m: str) -> str:
            self.set_calls.append(m)
            return m

    class _DummyChat(ChatRuntimeMixin):
        def __init__(self) -> None:
            self._slot_meta: dict[str, dict[str, Any]] = {"cli:s1": {"store": "cli"}}
            self._slot_history: dict[str, list[dict[str, Any]]] = {"cli:s1": []}
            self._active_slot = "cli:s1"
            self.replies: list[str] = []

        def _display_model_for_store(self, _store: str, model: str, override: str = "") -> str:
            return override or model

        async def _send_sys_reply(
            self, _slot_key: str, text: str, _model: str = "", _images: list[dict] | None = None
        ) -> None:
            self.replies.append(text)

    async def _run() -> None:
        dummy = _DummyChat()
        sess = _FakeSession()
        handled = await dummy._handle_slash_command("cli:s1", sess, "/model -oProxyCommand=calc")  # type: ignore[arg-type]
        assert handled is True
        assert sess.set_calls == []
        assert any("格式无效" in r for r in dummy.replies)

    asyncio.run(_run())


def test_audit_logger_retains_new_detail_keys_and_masks_disallowed(tmp_path: Path) -> None:
    """BE-P2-5: ALLOWED_DETAIL_KEYS accepts hwnd/ok/error_code/q_len/commit_sha while blocking arbitrary secrets."""
    log_path = tmp_path / "audit_dir" / "audit.jsonl"
    al = AuditLogger(log_path)
    al.record(
        "desktop_focus_window",
        actor_ip="127.0.0.1",
        device_label="iPhone",
        details={
            "hwnd": 4242,
            "ok": True,
            "error_code": "",
            "q_len": 12,
            "commit_sha": "abc12345",
            "secret_leak": "should-never-appear",
        },
    )
    rows = al.tail(10)
    assert len(rows) == 1
    det = rows[0]["details"]
    assert det["hwnd"] == 4242
    assert det["ok"] is True
    assert det["q_len"] == 12
    assert det["commit_sha"] == "abc12345"
    assert "secret_leak" not in det


def test_launcher_ui_pump_survives_callback_error_and_conflict_path_has_no_stale_method() -> None:
    """BE-P0-2: Launcher UI pump survives callback exception and conflict branch has no _refresh_status_views."""
    import inspect
    import queue

    src = inspect.getsource(LauncherApp)
    assert "_refresh_status_views" not in src

    scheduled: list[int] = []
    logged: list[tuple[str, str, str]] = []
    ran_second = False

    def _bad_cb() -> None:
        raise RuntimeError("boom-in-ui-cb")

    def _good_cb() -> None:
        nonlocal ran_second
        ran_second = True

    fake_app = SimpleNamespace(
        _closing=False,
        _ui_queue=queue.Queue(),
        _log_queue=queue.Queue(),
        root=SimpleNamespace(after=lambda ms, _fn: scheduled.append(ms)),
        _enqueue_log=lambda src_lbl, msg, level="info": logged.append((src_lbl, msg, level)),
        _drain_ui_and_logs=lambda: None,
    )
    fake_app._ui_queue.put(_bad_cb)
    fake_app._ui_queue.put(_good_cb)

    LauncherApp._drain_ui_and_logs(fake_app)  # type: ignore[arg-type]
    assert ran_second is True
    assert scheduled == [80]
    assert any("boom-in-ui-cb" in msg for _, msg, _ in logged)
