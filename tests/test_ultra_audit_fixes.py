"""Behavioral regression tests for GPT-6.2 Astra Ultra audit fixes (ST-001 ~ ST-030)."""

from __future__ import annotations

import asyncio
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from stayy.agents.cli_adapters import run_cli_agent_turn
from stayy.beacon import _is_junction_compat
from stayy.git_ops import git_discard_paths, git_stage_paths, validate_git_rel_path
from stayy.maintenance import run_safe_cache_cleanup
from stayy.server.http_routes import _ACTIVE_DOCUMENT_EXTS, _SAFE_INLINE_IMAGE_MIMES, HttpRoutesMixin


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "audit@test.local"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Audit"], cwd=repo, check=True, capture_output=True)


def test_st002_git_ops_rejects_directory_and_uses_literal_pathspecs(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    runtime_dir = tmp_path / "rt"
    _init_git_repo(repo)
    sub = repo / "sub"
    sub.mkdir()
    f1 = sub / "a.txt"
    f2 = sub / "b.txt"
    f1.write_text("v1", encoding="utf-8")
    f2.write_text("v1", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    f1.write_text("v2-dirty", encoding="utf-8")
    f2.write_text("v2-dirty", encoding="utf-8")

    # Directory path must be rejected by single-file validator and discard/stage
    ok, _, err = validate_git_rel_path(repo, "sub")
    assert not ok and "目录" in err
    res_dir = git_discard_paths(repo, ["sub"], runtime_dir=runtime_dir)
    assert not res_dir["ok"]
    assert f1.read_text(encoding="utf-8") == "v2-dirty"
    assert f2.read_text(encoding="utf-8") == "v2-dirty"

    # Wildcard filename must be treated literally (not expanding to a.txt/b.txt)
    star_res = git_discard_paths(repo, ["sub/[ab].txt"], runtime_dir=runtime_dir)
    assert not star_res["ok"]
    assert f1.read_text(encoding="utf-8") == "v2-dirty"
    assert f2.read_text(encoding="utf-8") == "v2-dirty"

    # Single tracked file discard succeeds without affecting sibling
    res_ok = git_discard_paths(repo, ["sub/a.txt"], runtime_dir=runtime_dir)
    assert res_ok["ok"]
    assert f1.read_text(encoding="utf-8") == "v1"
    assert f2.read_text(encoding="utf-8") == "v2-dirty"


def test_st006_git_discard_aborts_on_ls_files_failure_without_unlink(tmp_path: Path) -> None:
    repo = tmp_path / "repo_fail"
    runtime_dir = tmp_path / "rt"
    _init_git_repo(repo)
    tracked = repo / "important.txt"
    tracked.write_text("keep-me", encoding="utf-8")
    subprocess.run(["git", "add", "important.txt"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    tracked.write_text("modified-keep", encoding="utf-8")

    fake_fail = subprocess.CompletedProcess(args=["git"], returncode=128, stdout="", stderr="fatal: index corrupt")
    with patch("stayy.git_ops._run_git", return_value=fake_fail):
        res = git_discard_paths(repo, ["important.txt"], runtime_dir=runtime_dir)
    assert not res["ok"]
    assert res["error_code"] == "git_error"
    assert tracked.exists()
    assert tracked.read_text(encoding="utf-8") == "modified-keep"


def test_st003_maintenance_skips_symlink_or_junction_inbox(tmp_path: Path) -> None:
    external_dir = tmp_path / "external_user_data"
    external_dir.mkdir()
    secret = external_dir / "precious.txt"
    secret.write_text("do-not-delete", encoding="utf-8")
    old_ts = 1000.0
    os.utime(secret, (old_ts, old_ts))

    fake_inbox = tmp_path / "inbox_link"
    created_link = False
    try:
        os.symlink(external_dir, fake_inbox, target_is_directory=True)
        created_link = True
    except OSError:
        # Windows without developer-mode symlink privilege: create NTFS directory junction
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(fake_inbox), str(external_dir)],
            capture_output=True,
            text=True,
        )
        created_link = proc.returncode == 0
    assert created_link, "Failed to create test symlink or junction"

    report = run_safe_cache_cleanup([(fake_inbox, 0.0, 0)], force_all_expired_zero=True)
    assert report.deleted_files == 0
    assert secret.exists()


@pytest.mark.asyncio
async def test_st004_svg_attachment_never_served_inline(tmp_path: Path) -> None:
    svg_file = tmp_path / "payload.svg"
    svg_file.write_text('<svg xmlns="http://www.w3.org/2000/svg"></svg>', encoding="utf-8")
    png_file = tmp_path / "ok.png"
    png_file.write_bytes(b"\x89PNG\r\n\x1a\n")

    assert "image/svg+xml" not in _SAFE_INLINE_IMAGE_MIMES
    assert ".svg" in _ACTIVE_DOCUMENT_EXTS

    class _DummyServer(HttpRoutesMixin):
        def __init__(self) -> None:
            self.auth = SimpleNamespace(
                current_epoch=lambda: 1,
                verify_media_ticket=lambda _t: "m1",
                verify_media_ticket_status=lambda _t, _mid: "valid",
                verify_credential_detailed=lambda _c, _ip, record_failure=False: (True, "token"),
                is_media_ip_locked=lambda _ip: False,
                record_media_auth_failure=lambda _ip: None,
            )
            self._media_registry = {"m_svg": svg_file, "m_png": png_file}
            self._media_epochs = {"m_svg": 1, "m_png": 1}
            self._live_frame_registry = {}
            self._live_frame_epochs = {}
            self.config = SimpleNamespace(
                host_label="test",
                stayy_frontend_v2=False,
                trust_cf_proxy_headers=False,
            )

        def _http_response(self, status, reason, body, content_type, extra_headers=None):
            return SimpleNamespace(status=status, body=body, content_type=content_type, headers=extra_headers or {})

        def _cors_headers(self, _headers):
            return {}

        def _extract_request_auth(self, _headers, _query):
            return True, "token", ""

    srv = _DummyServer()
    fake_conn = SimpleNamespace(remote_address=("127.0.0.1", 55555))
    with patch("stayy.server.http_routes.is_safe_outbound_file", return_value=True):
        req_svg = SimpleNamespace(path="/dl/m_svg?ticket=ok", headers={})
        resp_svg = await srv._process_request(fake_conn, req_svg)  # type: ignore[arg-type]
        assert resp_svg.status == 200
        assert resp_svg.headers["Content-Disposition"].startswith("attachment;")
        assert resp_svg.content_type == "application/octet-stream"
        assert "sandbox" in resp_svg.headers.get("Content-Security-Policy", "")

        req_png = SimpleNamespace(path="/dl/m_png?ticket=ok", headers={})
        resp_png = await srv._process_request(fake_conn, req_png)  # type: ignore[arg-type]
        assert resp_png.status == 200
        assert resp_png.headers["Content-Disposition"].startswith("inline;")
        assert resp_png.content_type == "image/png"


@pytest.mark.asyncio
async def test_st008_chat_runtime_does_not_hold_sync_lock_during_busy_await() -> None:
    import threading
    from stayy.server.chat_runtime import ChatRuntimeMixin

    class _FakeRuntime(ChatRuntimeMixin):
        def __init__(self) -> None:
            self._revoke_exec_lock = threading.Lock()
            self.auth = SimpleNamespace(is_epoch_active=lambda _e: True)
            self._inflight_comp_keys = set()
            self._active_agent_cancels = {}
            self.agent_registry = SimpleNamespace(
                get_agent=lambda _s: SimpleNamespace(kind="native_cli", configured=True, name="FakeCLI", description="")
            )

    rt = _FakeRuntime()
    from stayy.agents import make_composite_slot_key

    comp = make_composite_slot_key("codex", "/tmp/ws", "conv-1")
    rt._inflight_comp_keys.add(comp)

    lock_was_free = False

    async def _on_fail(_msg: str) -> None:
        nonlocal lock_was_free
        acquired = rt._revoke_exec_lock.acquire(blocking=False)
        if acquired:
            lock_was_free = True
            rt._revoke_exec_lock.release()

    async def _noop(*_a, **_kw) -> None:
        return None

    res = await rt._try_run_ecosystem_agent_turn(
        chat_slot="s1",
        store="codex",
        workspace=Path("/tmp/ws"),
        conv_id="conv-1",
        prompt_text="hi",
        conn_epoch=1,
        on_delta=_noop,
        on_reset=_noop,
        on_tool=_noop,
        on_status=_noop,
        on_delivery_failed=_on_fail,
    )
    assert res is not None and res.status == "ERROR"
    assert lock_was_free, "Sync lock must NOT be held while awaiting on_delivery_failed!"


def test_st030_junction_compat_without_path_is_junction(tmp_path: Path) -> None:
    d = tmp_path / "plain_dir"
    d.mkdir()
    assert _is_junction_compat(d) is False
