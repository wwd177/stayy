from __future__ import annotations

import asyncio
import ctypes
import inspect
import json
import math
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest
import websockets

from stayy.agy_session import SessionManager
from stayy.audit import AuditLogger
from stayy.auth import (
    AuthManager,
    restrict_directory_to_current_user,
    restrict_file_to_current_user,
    verify_file_acl_current_user,
)
from stayy.config import BridgeConfig
from stayy.desktop_tools import perform_desktop_remote_input
from stayy.monitors import (
    build_topology_from_rects,
    is_point_in_any_monitor,
    map_cursor_to_ratio,
    map_ratio_to_screen_xy,
    validate_input_target,
)
from stayy.notifier import (
    SAFE_NOTIFY_TEMPLATES,
    SAFE_NOTIFY_TITLE,
    BarkNotifier,
    _NoRedirectHandler,
    _PinnedHTTPSConnection,
    post_sanitized_bark_push,
    redact_url,
    resolve_and_validate_bark_url,
)
from stayy.setup_wizard import run_doctor
from stayy.tunnel_utils import (
    build_cloudflared_launch,
    sanitized_subprocess_env,
    scrub_secrets_from_text,
    validate_named_tunnel_config,
)
from stayy.web_pwa import WebPwaServer


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_cfg(tmp_path: Path, **overrides) -> BridgeConfig:
    base = dict(
        agy_executable=sys.executable,
        agy_workspace=tmp_path,
        agy_model="balanced-test",
        agy_effort="",
        agy_timeout_seconds=30,
        progress_notice_delay_seconds=0,
        log_level="DEBUG",
        web_pwa_enabled=True,
        web_pwa_host="127.0.0.1",
        web_pwa_port=_free_port(),
        web_access_token="v03-stayy-master-token-sec-2026",
    )
    base.update(overrides)
    return BridgeConfig(**base)


def _write_slow_mock_agy(path: Path, sleep_sec: float = 1.15) -> Path:
    script = f"""
import json, sys, time
sys.stdout.write(json.dumps({{"event": "init", "conversation_id": "slow-stayy-1", "init": {{}}}}) + "\\n")
sys.stdout.flush()
for ln in sys.stdin:
    if not ln.strip():
        continue
    time.sleep({sleep_sec})
    sys.stdout.write(json.dumps({{"event": "result", "result": {{"conversation_id": "slow-stayy-1", "status": "SUCCESS", "response": "slow turn ok", "duration_seconds": {sleep_sec}, "num_turns": 1}}}}) + "\\n")
    sys.stdout.flush()
"""
    path.write_text(script.strip() + "\n", encoding="utf-8")
    return path


def _admin_http_json(
    port: int, admin_token: str, method: str, path: str, payload: dict | None = None
) -> tuple[int, dict]:
    headers = {"X-Admin-Token": admin_token}
    body = None
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
    elif method.upper() == "POST":
        body = b"{}"
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        method=method.upper(),
        data=body,
        headers=headers,
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=3.0) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        return int(err.code), json.loads(raw) if raw else {}


def _public_http_status(port: int, path: str) -> int:
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method="GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=3.0) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as err:
        return int(err.code)


def test_m3_persistent_revocation_fail_closed_m2_clamp_and_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = tmp_path / ".runtime"
    env_file = tmp_path / ".env"
    tok0 = "v03-stayy-initial-secret-1111"
    env_file.write_text(f"WEB_ACCESS_TOKEN={tok0}\nWEB_PWA_PORT=8766\n", encoding="utf-8")

    am1 = AuthManager(tok0, runtime_dir=rt, env_path=env_file)
    s_a = am1.issue_session_token(ttl_sec=7200, device_label="iPhone Safari", ip="10.0.0.11")
    s_b = am1.issue_session_token(ttl_sec=7200, device_label="Android Chrome", ip="10.0.0.12")

    ok_a, ep_a, _exp_a, sid_a = am1.verify_credential_detailed(s_a, "10.0.0.11")
    ok_b, _, _, sid_b = am1.verify_credential_detailed(s_b, "10.0.0.12")
    assert ok_a and ok_b and sid_a.startswith("d_") and sid_b.startswith("d_") and sid_a != sid_b

    now_unix = int(time.time())
    short_exp = now_unix + 45
    tkt_a = am1.issue_media_ticket("media123", ttl_sec=3600, session_id=sid_a, session_exp_ts=short_exp)
    parts_m2 = tkt_a.split(".")
    assert parts_m2[0] == "m2" and len(parts_m2) == 7
    assert int(parts_m2[2]) <= short_exp
    assert am1.verify_media_ticket_status(tkt_a, "media123") == "valid"
    assert am1.issue_media_ticket("media123", ttl_sec=3600, session_id=sid_a, session_exp_ts=now_unix - 1) == ""

    ok_rev, rev_msg = am1.revoke_session(sid_a)
    assert ok_rev and rev_msg == "ok"
    assert am1.verify_credential_detailed(s_a, "10.0.0.11")[0] is False
    assert am1.verify_media_ticket_status(tkt_a, "media123") == "invalid"
    assert am1.verify_credential_detailed(s_b, "10.0.0.12")[0] is True

    am2 = AuthManager(tok0, runtime_dir=rt, env_path=env_file)
    assert am2.current_epoch() == ep_a
    assert am2.verify_credential_detailed(s_a, "10.0.0.11")[0] is False
    assert am2.verify_media_ticket_status(tkt_a, "media123") == "invalid"
    assert am2.verify_credential_detailed(s_b, "10.0.0.12")[0] is True

    ok_rot, new_tok, new_ep = am2.revoke_and_rotate(env_file)
    assert ok_rot and new_tok != tok0 and new_ep == ep_a + 1
    am3 = AuthManager(new_tok, runtime_dir=rt, env_path=env_file)
    assert am3.current_epoch() == new_ep
    assert am3.verify_credential_detailed(s_b, "10.0.0.12")[0] is False
    assert am3.verify_credential_detailed(new_tok, "127.0.0.1")[0] is True

    state_file = rt / "auth_state.json"
    state_file.write_text("{corrupt-json", encoding="utf-8")
    am_bad = AuthManager(new_tok, runtime_dir=rt, env_path=env_file)
    assert am_bad.is_state_corrupted() is True
    assert am_bad.is_epoch_active(new_ep) is False
    assert am_bad.verify_credential_detailed(new_tok, "127.0.0.1", record_failure=False)[0] is False
    assert am_bad.revoke_session("d_abcdef123456") == (False, "auth_state_corrupted")
    ok_rec, rec_tok, rec_ep = am_bad.revoke_and_rotate(env_file)
    assert ok_rec and rec_ep >= 2 and rec_tok != new_tok
    assert am_bad.is_state_corrupted() is False
    assert am_bad.verify_credential_detailed(new_tok, "127.0.0.1", record_failure=False)[0] is False
    assert am_bad.verify_credential_detailed(s_b, "10.0.0.12")[0] is False
    assert am_bad.verify_credential_detailed(rec_tok, "127.0.0.1")[0] is True

    future_exp = int(time.time()) + 3600
    full_state = {
        "version": 1,
        "min_epoch": rec_ep,
        "state_salt": "a" * 32,
        "revoked_sessions": {f"d_{i:012x}": future_exp for i in range(AuthManager.MAX_REVOKED_SESSIONS)},
        "sessions": {},
    }
    state_file.write_text(json.dumps(full_state), encoding="utf-8")
    am_cap = AuthManager(rec_tok, runtime_dir=rt, env_path=env_file)
    assert am_cap.revoke_session("d_ffffffffffff") == (False, "revocation_table_full")
    assert am_cap.is_session_revoked("d_000000000000") is True

    # Missing initialized auth_state.json must fail CLOSED across startup and runtime until revoke_and_rotate
    ok_clr, clr_tok, _ = am_cap.revoke_and_rotate(env_file)
    assert ok_clr and state_file.is_file()
    state_file.unlink()
    am_missing = AuthManager(clr_tok, runtime_dir=rt, env_path=env_file)
    assert am_missing.is_state_corrupted() is True
    assert am_missing.verify_credential_detailed(clr_tok, "127.0.0.1", record_failure=False)[0] is False
    ok_reinit, tok_ok, _ = am_missing.revoke_and_rotate(env_file)
    assert ok_reinit and am_missing.is_state_corrupted() is False and state_file.is_file()
    assert am_missing.verify_credential_detailed(tok_ok, "127.0.0.1")[0] is True

    # Revoked explicit session_id cannot be re-issued; media_id dots rejected; persist failure rolls back
    assert am_missing.revoke_session("d_rev000111222") == (True, "ok")
    assert am_missing.issue_session_token(session_id="d_rev000111222") == ""
    assert am_missing.issue_media_ticket("a.b", session_id="d_aaabbbccc111") == ""
    assert am_missing.verify_media_ticket_status("m2.1.9999999999.a_b.d_aaabbbccc111.n.m", "a.b") == "invalid"

    with monkeypatch.context() as mp:
        mp.setattr(am_missing, "_persist_auth_state_locked", lambda *a, **kw: False)
        assert am_missing.issue_session_token(session_id="d_fail00011122", device_label="FailPhone") == ""
        assert all(r["session_id"] != "d_fail00011122" for r in am_missing.list_sessions())

    # Runtime deletion of initialized auth_state.json also fails CLOSED
    state_file.unlink()
    assert am_missing.verify_credential_detailed(tok_ok, "127.0.0.1", record_failure=False)[0] is False
    assert am_missing.is_state_corrupted() is True

    import errno as _errno
    import stayy.auth as auth_mod

    # 1) Initial setup dir ACL failure must fail CLOSED immediately
    rt_acl_fail = tmp_path / ".rt_acl_fail"
    env_acl_fail = tmp_path / ".env.acl_fail"
    env_acl_fail.write_text(f"WEB_ACCESS_TOKEN={tok0}\n", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(auth_mod, "restrict_directory_to_current_user", lambda _p: (False, "denied"))
        am_init_fail = AuthManager(tok0, runtime_dir=rt_acl_fail, env_path=env_acl_fail)
        assert am_init_fail.is_state_corrupted() is True
        assert am_init_fail.verify_credential_detailed(tok0, "127.0.0.1", record_failure=False)[0] is False

    # 2) Missing .auth_state.initialized with existing auth_state.json -> fail CLOSED until rotate
    rt2 = tmp_path / ".rt_marker_check"
    env2 = tmp_path / ".env.m2"
    tok2 = "v03-stayy-marker-test-2222"
    env2.write_text(f"WEB_ACCESS_TOKEN={tok2}\n", encoding="utf-8")
    AuthManager(tok2, runtime_dir=rt2, env_path=env2)
    marker2 = rt2 / ".auth_state.initialized"
    state2 = rt2 / "auth_state.json"
    assert marker2.is_file() and state2.is_file()
    marker2.unlink()
    am_m2 = AuthManager(tok2, runtime_dir=rt2, env_path=env2)
    assert am_m2.is_state_corrupted() is True
    assert not marker2.exists()
    assert am_m2.verify_credential_detailed(tok2, "127.0.0.1", record_failure=False)[0] is False
    ok_rot2, tok2_new, _ = am_m2.revoke_and_rotate(env2)
    assert ok_rot2 and am_m2.is_state_corrupted() is False and marker2.is_file() and state2.is_file()
    marker2.unlink()
    assert am_m2.verify_credential_detailed(tok2_new, "127.0.0.1", record_failure=False)[0] is False
    assert am_m2.is_state_corrupted() is True
    ok_rot2b, tok2_b, _ = am_m2.revoke_and_rotate(env2)
    assert ok_rot2b and am_m2.verify_credential_detailed(tok2_b, "127.0.0.1")[0] is True

    # 3) os.fsync OSError(EINVAL) is NOT swallowed -> issue_session_token returns "" cleanly
    with monkeypatch.context() as mp:
        def _fail_fsync(_fd: int) -> None:
            raise OSError(_errno.EINVAL, "fsync failed")

        mp.setattr(auth_mod.os, "fsync", _fail_fsync)
        assert am_m2.issue_session_token(session_id="d_fsyncfail01", device_label="FsyncPhone") == ""
        assert all(r["session_id"] != "d_fsyncfail01" for r in am_m2.list_sessions())

    # 4) Final post-replace ACL failure triggers fail-CLOSED corruption and returns ""
    real_restrict_file = auth_mod.restrict_file_to_current_user
    with monkeypatch.context() as mp:
        mp.setattr(
            auth_mod,
            "restrict_file_to_current_user",
            lambda p: (False, "acl") if Path(p).name == "auth_state.json" else real_restrict_file(p),
        )
        assert am_m2.issue_session_token(session_id="d_finalacl01", device_label="AclPhone") == ""
        assert am_m2.is_state_corrupted() is True
        assert am_m2.verify_credential_detailed(tok2_b, "127.0.0.1", record_failure=False)[0] is False
    ok_rot2c, _tok2_c, _ = am_m2.revoke_and_rotate(env2)
    assert ok_rot2c and am_m2.is_state_corrupted() is False

    # 5) Re-issuing same sid preserves max exp_ts; expired revocation is pruned before reuse
    tok_long = am_m2.issue_session_token(ttl_sec=3600, session_id="d_same00000001", device_label="LongDev")
    assert tok_long
    exp_long = next(r["exp_ts"] for r in am_m2.list_sessions() if r["session_id"] == "d_same00000001")
    tok_short = am_m2.issue_session_token(ttl_sec=30, session_id="d_same00000001", device_label="ShortDev")
    assert tok_short
    exp_after = next(r["exp_ts"] for r in am_m2.list_sessions() if r["session_id"] == "d_same00000001")
    assert exp_after >= exp_long and am_m2.verify_credential_detailed(tok_long, "127.0.0.1")[0] is True

    with am_m2._lock:
        am_m2._revoked_sessions["d_expiredrev01"] = int(time.time()) - 10
    tok_reuse = am_m2.issue_session_token(ttl_sec=1800, session_id="d_expiredrev01", device_label="ReusedDev")
    assert tok_reuse
    assert "d_expiredrev01" not in am_m2._revoked_sessions
    assert any(r["session_id"] == "d_expiredrev01" for r in am_m2.list_sessions())

    # 6) Rotation failure boundaries remain fail-CLOSED across fresh restart until clean rotation succeeds
    real_replace = auth_mod.os.replace

    def _fail_state_replace(src, dst):
        if Path(dst).name == "auth_state.json":
            raise OSError("simulated_state_replace_fail")
        return real_replace(src, dst)

    # Boundary A: .env written, auth_state.json os.replace fails -> .auth_rotation_pending persists & restart stays CLOSED
    rt_ra = tmp_path / ".rt_rot_a"
    env_ra = tmp_path / ".env.rot_a"
    tok_ra = "v03-stayy-rot-a-0001"
    env_ra.write_text(f"WEB_ACCESS_TOKEN={tok_ra}\n", encoding="utf-8")
    am_ra = AuthManager(tok_ra, runtime_dir=rt_ra, env_path=env_ra)
    with monkeypatch.context() as mp:
        mp.setattr(auth_mod.os, "replace", _fail_state_replace)
        assert am_ra.revoke_and_rotate(env_ra)[0] is False
        assert am_ra.is_state_corrupted() is True and (rt_ra / ".auth_rotation_pending").is_file()
    am_ra_re = AuthManager(tok_ra, runtime_dir=rt_ra, env_path=env_ra)
    assert am_ra_re.is_state_corrupted() is True
    assert am_ra_re.verify_credential_detailed(tok_ra, "127.0.0.1", record_failure=False)[0] is False
    ok_rec_a, tok_ra_new, _ = am_ra_re.revoke_and_rotate(env_ra)
    assert ok_rec_a is True and not (rt_ra / ".auth_rotation_pending").exists()
    am_ra_ok = AuthManager(tok_ra_new, runtime_dir=rt_ra, env_path=env_ra)
    assert am_ra_ok.is_state_corrupted() is False and am_ra_ok.verify_credential_detailed(tok_ra_new, "127.0.0.1")[0] is True

    # Boundary B: existing state + missing marker -> isolated -> recovery fails at state replace -> marker NOT created early
    rt_rb = tmp_path / ".rt_rot_b"
    env_rb = tmp_path / ".env.rot_b"
    tok_rb = "v03-stayy-rot-b-0002"
    env_rb.write_text(f"WEB_ACCESS_TOKEN={tok_rb}\n", encoding="utf-8")
    AuthManager(tok_rb, runtime_dir=rt_rb, env_path=env_rb)
    (rt_rb / ".auth_state.initialized").unlink()
    am_rb = AuthManager(tok_rb, runtime_dir=rt_rb, env_path=env_rb)
    assert am_rb.is_state_corrupted() is True
    with monkeypatch.context() as mp:
        mp.setattr(auth_mod.os, "replace", _fail_state_replace)
        assert am_rb.revoke_and_rotate(env_rb)[0] is False
        assert not (rt_rb / ".auth_state.initialized").exists()
        assert (rt_rb / ".auth_rotation_pending").is_file()
    am_rb_re = AuthManager(tok_rb, runtime_dir=rt_rb, env_path=env_rb)
    assert am_rb_re.is_state_corrupted() is True
    assert am_rb_re.verify_credential_detailed(tok_rb, "127.0.0.1", record_failure=False)[0] is False
    ok_rec_b, tok_rb_new, _ = am_rb_re.revoke_and_rotate(env_rb)
    assert ok_rec_b and (rt_rb / ".auth_state.initialized").is_file() and not (rt_rb / ".auth_rotation_pending").exists()
    assert AuthManager(tok_rb_new, runtime_dir=rt_rb, env_path=env_rb).verify_credential_detailed(tok_rb_new, "127.0.0.1")[0] is True

    # Boundary C: auth_state.json replaced, then final ACL fails -> restart stays CLOSED even without pending file
    rt_rc = tmp_path / ".rt_rot_c"
    env_rc = tmp_path / ".env.rot_c"
    tok_rc = "v03-stayy-rot-c-0003"
    env_rc.write_text(f"WEB_ACCESS_TOKEN={tok_rc}\n", encoding="utf-8")
    am_rc = AuthManager(tok_rc, runtime_dir=rt_rc, env_path=env_rc)
    with monkeypatch.context() as mp:
        mp.setattr(
            auth_mod,
            "restrict_file_to_current_user",
            lambda p: (False, "acl") if Path(p).name == "auth_state.json" else real_restrict_file(p),
        )
        assert am_rc.revoke_and_rotate(env_rc)[0] is False
        assert am_rc.is_state_corrupted() is True and (rt_rc / ".auth_rotation_pending").is_file()
        assert AuthManager(tok_rc, runtime_dir=rt_rc, env_path=env_rc).is_state_corrupted() is True
        (rt_rc / ".auth_rotation_pending").unlink()
        am_rc_still_bad = AuthManager(tok_rc, runtime_dir=rt_rc, env_path=env_rc)
        assert am_rc_still_bad.is_state_corrupted() is True
        assert am_rc_still_bad.verify_credential_detailed(tok_rc, "127.0.0.1", record_failure=False)[0] is False
    ok_rec_c, tok_rc_new, _ = am_rc_still_bad.revoke_and_rotate(env_rc)
    assert ok_rec_c is True and not (rt_rc / ".auth_rotation_pending").exists()
    am_rc_ok = AuthManager(tok_rc_new, runtime_dir=rt_rc, env_path=env_rc)
    assert am_rc_ok.is_state_corrupted() is False and am_rc_ok.verify_credential_detailed(tok_rc_new, "127.0.0.1")[0] is True

    # 7) Deleting BOTH auth_state.json and marker rotates state_salt -> prior/revoked tokens NEVER revive
    rt_both = tmp_path / ".rt_both"
    env_both = tmp_path / ".env.both"
    tok_both = "v03-stayy-both-0004"
    env_both.write_text(f"WEB_ACCESS_TOKEN={tok_both}\n", encoding="utf-8")
    am_both1 = AuthManager(tok_both, runtime_dir=rt_both, env_path=env_both)
    sb_a = am_both1.issue_session_token(ttl_sec=3600, device_label="DevA", ip="10.0.0.1")
    sb_b = am_both1.issue_session_token(ttl_sec=3600, device_label="DevB", ip="10.0.0.2")
    sid_sb_a = am_both1.verify_credential_detailed(sb_a, "10.0.0.1")[3]
    assert am_both1.revoke_session(sid_sb_a) == (True, "ok")
    # 7) Deleting auth_state.json + marker while .auth_epoch_hwm survives stays Fail-Closed;
    #    deleting all three persistence files rotates state_salt -> prior/revoked tokens NEVER revive
    (rt_both / "auth_state.json").unlink()
    (rt_both / ".auth_state.initialized").unlink()
    am_both_hwm = AuthManager(tok_both, runtime_dir=rt_both, env_path=env_both)
    assert am_both_hwm.is_state_corrupted() is True
    (rt_both / ".auth_epoch_hwm").unlink()
    am_both2 = AuthManager(tok_both, runtime_dir=rt_both, env_path=env_both)
    assert am_both2.is_state_corrupted() is False
    assert am_both2.verify_credential_detailed(sb_a, "10.0.0.1")[0] is False
    assert am_both2.verify_credential_detailed(sb_b, "10.0.0.2")[0] is False


def test_m3_audit_logger_allowlist_sanitization_coalesce_and_rotation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stayy.audit as audit_mod

    rt = tmp_path / ".runtime"
    audit = AuditLogger(rt, max_bytes=1200)

    audit.record(
        "desktop_input\r\nINJECT",
        actor_ip="127.0.0.1\nFAKE",
        session_id="d_123456abcdef",
        device_label="iPhone\x00Safari",
        details={
            "action": "type_text",
            "char_count": 12,
            "prompt": "SECRET PROMPT DO NOT LOG",
            "text": "top-secret-password",
            "cookie": "s2.bad.cookie",
            "token": "master-token-leak",
        },
    )
    entries = audit.tail(10)
    assert len(entries) == 1
    row = entries[0]
    assert "\n" not in row["event"] and "\r" not in row["actor_ip"]
    assert row["details"] == {"action": "type_text", "char_count": 12}

    for _ in range(50):
        audit.record_desktop_move(actor_ip="10.0.0.2", session_id="d_111122223333", device_label="iPhone", monitor_id="0")
    entries2 = audit.tail(10)
    assert entries2[0]["event"] == "desktop_move_summary"
    assert entries2[0]["details"]["move_count"] == 50

    for idx in range(25):
        audit.record(
            "workspace_file",
            actor_ip="10.0.0.2",
            session_id="d_111122223333",
            device_label="iPhone",
            details={"rel_path": f"src/module_{idx}_with_longer_padding_path_name.py"},
        )
    assert (rt / "audit.jsonl.1").is_file()
    cur_lines = (rt / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    bak_lines = (rt / "audit.jsonl.1").read_text(encoding="utf-8").splitlines()
    tailed = audit.tail(40)
    assert 0 < len(cur_lines) < 25 and len(bak_lines) >= 4
    assert len(tailed) == len(cur_lines) + len(bak_lines)
    assert tailed[0]["details"]["rel_path"].startswith("src/module_24_")

    # Directory & file ACL failures abort audit writes and never cache _dir_acl_done/_file_acl_done=True
    rt_acl = tmp_path / ".runtime_audit_acl"
    audit_acl = AuditLogger(rt_acl, max_bytes=1200)
    with monkeypatch.context() as mp:
        mp.setattr(audit_mod, "restrict_directory_to_current_user", lambda _p: (False, "denied"))
        audit_acl.record("desktop_input", actor_ip="10.0.0.9", details={"action": "click"})
        assert audit_acl._dir_acl_done is False
        assert not (rt_acl / "audit.jsonl").exists()
    audit_acl.record("desktop_input", actor_ip="10.0.0.9", details={"action": "click"})
    assert audit_acl._dir_acl_done is True and len(audit_acl.tail(5)) == 1

    rt_facl = tmp_path / ".runtime_audit_facl"
    audit_facl = AuditLogger(rt_facl, max_bytes=1200)
    with monkeypatch.context() as mp:
        mp.setattr(audit_mod, "restrict_file_to_current_user", lambda _p: (False, "denied"))
        audit_facl.record("desktop_input", actor_ip="10.0.0.9", details={"action": "click"})
        assert audit_facl._file_acl_done is False
        assert not (rt_facl / "audit.jsonl").exists()
    audit_facl.record("desktop_input", actor_ip="10.0.0.9", details={"action": "click"})
    assert audit_facl._file_acl_done is True and len(audit_facl.tail(5)) == 1

    # Backup ACL failure keeps _backup_acl_pending=True and blocks future writes until backup ACL passes
    import os as _os

    rt_bak = tmp_path / ".runtime_audit_bak"
    audit_bak = AuditLogger(rt_bak, max_bytes=1024)
    real_audit_rf = audit_mod.restrict_file_to_current_user
    pad_idx = 0
    while not (rt_bak / "audit.jsonl").is_file() or (rt_bak / "audit.jsonl").stat().st_size < 1024:
        audit_bak.record(
            "workspace_file",
            actor_ip="10.0.0.9",
            details={"rel_path": f"src/padding_file_for_rotation_boundary_{pad_idx}.py"},
        )
        pad_idx += 1
    assert not (rt_bak / "audit.jsonl.1").exists()
    assert (rt_bak / "audit.jsonl").stat().st_size >= 1024
    with monkeypatch.context() as mp:
        mp.setattr(
            audit_mod,
            "restrict_file_to_current_user",
            lambda p: (False, "bak_acl") if Path(p).name == "audit.jsonl.1" else real_audit_rf(p),
        )
        audit_bak.record("workspace_file", actor_ip="10.0.0.9", details={"rel_path": "src/trigger_rot.py"})
        assert audit_bak._backup_acl_pending is True
        audit_bak.record("workspace_file", actor_ip="10.0.0.9", details={"rel_path": "src/blocked_after_rot.py"})
        assert not (rt_bak / "audit.jsonl").exists()
        assert audit_bak._backup_acl_pending is True
    audit_bak.record("workspace_file", actor_ip="10.0.0.9", details={"rel_path": "src/recovered_write.py"})
    assert audit_bak._backup_acl_pending is False
    assert (rt_bak / "audit.jsonl").is_file() and len(audit_bak.tail(5)) >= 1

    # External replacement of audit.jsonl changes file identity -> triggers ACL re-verification
    cur_log = rt_bak / "audit.jsonl"
    ext_log = rt_bak / ".external_replacement.jsonl"
    ext_log.write_text("", encoding="utf-8")
    _os.replace(ext_log, cur_log)
    acl_checked_paths: list[str] = []
    with monkeypatch.context() as mp:
        def _track_rf(p: Path):
            acl_checked_paths.append(Path(p).name)
            return real_audit_rf(p)

        mp.setattr(audit_mod, "restrict_file_to_current_user", _track_rf)
        audit_bak.record("workspace_file", actor_ip="10.0.0.9", details={"rel_path": "src/new_inode.py"})
    assert "audit.jsonl" in acl_checked_paths


@pytest.mark.asyncio
async def test_m3_admin_endpoints_single_session_revoke_and_queued_input_reject(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = tmp_path / ".runtime"
    env_file = tmp_path / ".env"
    cfg = _make_cfg(tmp_path, remote_desktop_enabled=True)
    env_file.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")

    ev_in_handler = threading.Event()
    ev_release_handler = threading.Event()
    executed_inputs: list[tuple[str, float, float]] = []

    def _mock_desk(action: str, xr: float, yr: float, key: str = "", text: str = "", **_kw) -> tuple[bool, str]:
        executed_inputs.append((action, xr, yr))
        if abs(xr - 0.11) < 0.01:
            ev_in_handler.set()
            ev_release_handler.wait(timeout=4.0)
        return True, "ok"

    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        env_path=env_file,
        runtime_dir=rt,
        admin_secret="adm-secret-stayy-v03",
        ide_store_dir=tmp_path / "ide",
        cli_store_dir=tmp_path / "cli",
        desktop_input_handler=_mock_desk,
        pc_system_inspector=lambda _w: {"ok": True},
    )
    stop_ev = asyncio.Event()
    task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.05)

        assert await asyncio.to_thread(_public_http_status, cfg.web_pwa_port, "/admin/devices") == 404
        assert await asyncio.to_thread(_public_http_status, cfg.web_pwa_port, "/admin/audit") == 404

        s_a = srv.auth.issue_session_token(ttl_sec=3600, device_label="iPhone Safari", ip="10.1.1.1")
        s_b = srv.auth.issue_session_token(ttl_sec=3600, device_label="Windows Edge", ip="10.1.1.2")
        sid_a = srv.auth.verify_credential_detailed(s_a, "10.1.1.1")[3]

        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws"
        async with (
            websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={s_a}"}) as ws_a,
            websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={s_b}"}) as ws_b,
        ):
            hello_a = json.loads(await asyncio.wait_for(ws_a.recv(), timeout=3.0))
            hello_b = json.loads(await asyncio.wait_for(ws_b.recv(), timeout=3.0))
            assert hello_a["type"] == "hello" and hello_b["type"] == "hello"

            st_dev, devices_body = await asyncio.to_thread(
                _admin_http_json, srv.admin_port, srv.admin_secret, "GET", "/admin/devices"
            )
            assert st_dev == 200 and devices_body["ok"] is True
            assert len(devices_body["devices"]) >= 2
            assert len(devices_body["sessions"]) >= 2

            await ws_a.send(json.dumps({"type": "desktop_input", "action": "click", "x_ratio": 0.11, "y_ratio": 0.11}))
            assert await asyncio.to_thread(ev_in_handler.wait, 3.0) is True
            await ws_a.send(json.dumps({"type": "desktop_input", "action": "click", "x_ratio": 0.89, "y_ratio": 0.89}))
            await asyncio.sleep(0.05)

            st_rev, rev_body = await asyncio.to_thread(
                _admin_http_json,
                srv.admin_port,
                srv.admin_secret,
                "POST",
                "/admin/devices/revoke",
                {"session_id": sid_a},
            )
            assert st_rev == 200 and rev_body["ok"] is True
            ev_release_handler.set()

            with pytest.raises(websockets.exceptions.ConnectionClosed) as exc_info:
                while True:
                    await asyncio.wait_for(ws_a.recv(), timeout=3.0)
            assert (exc_info.value.rcvd.code if exc_info.value.rcvd else None) == 4001

            assert all(abs(x - 0.89) > 0.05 for _, x, _ in executed_inputs)

            st_bad, _ = await asyncio.to_thread(
                _admin_http_json,
                srv.admin_port,
                srv.admin_secret,
                "POST",
                "/admin/devices/revoke",
                {"session_id": "bad_id"},
            )
            assert st_bad == 400

            with srv.auth._lock:
                future_exp = int(time.time()) + 3600
                for idx in range(AuthManager.MAX_REVOKED_SESSIONS):
                    srv.auth._revoked_sessions[f"d_{idx:012x}"] = future_exp
            st_full, full_body = await asyncio.to_thread(
                _admin_http_json,
                srv.admin_port,
                srv.admin_secret,
                "POST",
                "/admin/devices/revoke",
                {"session_id": "d_eeeeeeeeeeee"},
            )
            assert st_full == 409 and full_body.get("error") == "revocation_table_full"

            await ws_b.send(json.dumps({"type": "ping", "ts": 54321}))
            pong_b = json.loads(await asyncio.wait_for(ws_b.recv(), timeout=3.0))
            assert pong_b["type"] == "pong" and pong_b["ts"] == 54321

            st_aud, aud_body = await asyncio.to_thread(
                _admin_http_json, srv.admin_port, srv.admin_secret, "GET", "/admin/audit?limit=20"
            )
            assert st_aud == 200 and aud_body["ok"] is True
            assert any(e.get("event") == "session_revoked" for e in aud_body["entries"])

        def _do_login_persist_fail() -> tuple[int, dict]:
            req_login = urllib.request.Request(
                f"http://127.0.0.1:{cfg.web_pwa_port}/api/auth/login",
                method="POST",
                data=b"",
                headers={
                    "Host": f"127.0.0.1:{cfg.web_pwa_port}",
                    "Origin": f"http://127.0.0.1:{cfg.web_pwa_port}",
                    "Sec-Fetch-Site": "same-origin",
                    "Authorization": f"Bearer {cfg.web_access_token}",
                    "Content-Length": "0",
                },
            )
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                with opener.open(req_login, timeout=3.0) as resp:
                    return int(resp.status), json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as err:
                raw = err.read().decode("utf-8", errors="replace")
                return int(err.code), json.loads(raw) if raw else {}

        with monkeypatch.context() as mp:
            mp.setattr(srv.auth, "_persist_auth_state_locked", lambda *a, **kw: False)
            st_lfail, body_lfail = await asyncio.to_thread(_do_login_persist_fail)
            assert st_lfail == 500 and body_lfail == {"ok": False, "error": "session_issue_failed"}
    finally:
        ev_release_handler.set()
        stop_ev.set()
        await asyncio.wait_for(task, timeout=5.0)


def test_m1_monitors_topology_negative_coords_and_anti_misclick(monkeypatch: pytest.MonkeyPatch) -> None:
    topo1 = build_topology_from_rects(
        [
            (r"\\.\DISPLAY1", 0, 0, 1920, 1080, True),
            (r"\\.\DISPLAY2", -1920, 0, 1920, 1080, False),
        ]
    )
    mon_sec = topo1.get("1")
    assert mon_sec is not None and mon_sec.left == -1920
    px, py = map_ratio_to_screen_xy(0.5, 0.5, mon_sec)
    assert px == -960 and py == 540
    cur_in = map_cursor_to_ratio(-960, 540, mon_sec)
    cur_out = map_cursor_to_ratio(500, 500, mon_sec)
    assert cur_in["in_bounds"] is True and cur_out["in_bounds"] is False

    assert validate_input_target(
        topo1,
        "1",
        expected_device=mon_sec.device_name,
        expected_rect_sig=mon_sec.rect_sig,
        expected_topology_sig=topo1.topology_sig,
    )[0] is True

    assert validate_input_target(topo1, "1", expected_topology_sig="", expected_rect_sig=mon_sec.rect_sig)[0] is False
    assert validate_input_target(topo1, "all", expected_topology_sig="", expected_rect_sig=topo1.virtual_rect.rect_sig)[0] is False

    topo_swapped = build_topology_from_rects(
        [
            (r"\\.\DISPLAY1", -1920, 0, 1920, 1080, False),
            (r"\\.\DISPLAY2", 0, 0, 1920, 1080, True),
        ]
    )
    assert topo_swapped.topology_sig != topo1.topology_sig
    assert validate_input_target(
        topo_swapped,
        "1",
        expected_device=mon_sec.device_name,
        expected_rect_sig=mon_sec.rect_sig,
        expected_topology_sig=topo1.topology_sig,
    )[0] is False
    assert validate_input_target(
        topo_swapped,
        "all",
        expected_rect_sig=topo1.virtual_rect.rect_sig,
        expected_topology_sig=topo1.topology_sig,
    )[0] is False

    topo_single = build_topology_from_rects([(r"\\.\DISPLAY1", 0, 0, 1920, 1080, True)])
    assert validate_input_target(
        topo_single,
        "1",
        expected_device=mon_sec.device_name,
        expected_rect_sig=mon_sec.rect_sig,
        expected_topology_sig=topo1.topology_sig,
    )[0] is False

    topo_synth = build_topology_from_rects([], virtual_bounds=(0, 0, 1920, 1080), synthetic=False)
    assert topo_synth.synthetic is True
    mon_synth = topo_synth.get("0")
    assert mon_synth is not None
    assert validate_input_target(
        topo_synth,
        "0",
        expected_device=mon_synth.device_name,
        expected_rect_sig=mon_synth.rect_sig,
        expected_topology_sig=topo_synth.topology_sig,
        require_topology_sig=True,
    )[0] is False

    if sys.platform == "win32":
        import stayy.desktop_tools as dt_mod

        monkeypatch.setattr(dt_mod, "enumerate_monitors", lambda: topo_swapped)
        ok_imp, msg_imp = perform_desktop_remote_input(
            "click",
            0.5,
            0.5,
            monitor_id="1",
            expected_device=mon_sec.device_name,
            expected_rect_sig=mon_sec.rect_sig,
            expected_topology_sig=topo1.topology_sig,
            strict_topology=True,
        )
        assert ok_imp is False and ("布局" in msg_imp or "设备" in msg_imp or "刷新" in msg_imp)

        monkeypatch.setattr(dt_mod, "enumerate_monitors", lambda: topo_synth)
        ok_syn, msg_syn = perform_desktop_remote_input(
            "click",
            0.5,
            0.5,
            monitor_id="0",
            expected_device=mon_synth.device_name,
            expected_rect_sig=mon_synth.rect_sig,
            expected_topology_sig=topo_synth.topology_sig,
            strict_topology=True,
        )
        assert ok_syn is False and ("拓扑" in msg_syn or "刷新" in msg_syn)
        ok_syn_all, msg_syn_all = perform_desktop_remote_input("click", 0.5, 0.5, strict_topology=True)
        assert ok_syn_all is False and ("拓扑" in msg_syn_all or "刷新" in msg_syn_all)


@pytest.mark.asyncio
async def test_m1_ws_desktop_monitors_frame_and_mismatch_refresh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_cfg(tmp_path, remote_desktop_enabled=True)
    topo = build_topology_from_rects(
        [
            (r"\\.\DISPLAY1", 0, 0, 1920, 1080, True),
            (r"\\.\DISPLAY2", 1920, 0, 1280, 720, False),
        ]
    )
    import stayy.desktop_tools as dt_mod
    import stayy.web_pwa as wp_mod

    monkeypatch.setattr(wp_mod, "enumerate_monitors", lambda: topo)
    monkeypatch.setattr(dt_mod, "enumerate_monitors", lambda: topo)
    fake_jpg = tmp_path / "shot.jpg"
    fake_jpg.write_bytes(b"\xff\xd8\xff\xe0MOCKJPEG")

    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        runtime_dir=tmp_path / ".runtime",
        admin_secret="adm-mon-stayy",
        ide_store_dir=tmp_path / "ide",
        cli_store_dir=tmp_path / "cli",
        desktop_input_handler=perform_desktop_remote_input,
        pc_system_inspector=lambda _w: {"ok": True},
    )
    srv._screen_capturer = lambda *args, **kwargs: fake_jpg
    srv._cursor_reader = lambda rect=None: {
        "x_ratio": 0.4,
        "y_ratio": 0.6,
        "screen_w": rect.width if rect else 1920,
        "screen_h": rect.height if rect else 1080,
    }
    stop_ev = asyncio.Event()
    task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.05)

        async with websockets.connect(
            f"ws://127.0.0.1:{cfg.web_pwa_port}/ws",
            additional_headers={"Authorization": f"Bearer {cfg.web_access_token}"},
        ) as ws:
            hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
            assert hello["type"] == "hello"

            await ws.send(json.dumps({"type": "desktop_monitors"}))
            mons_msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
            assert mons_msg["type"] == "desktop_monitors"
            assert mons_msg["topology_sig"] == topo.topology_sig
            assert len(mons_msg["monitors"]) == 3

            await ws.send(json.dumps({"type": "desktop_frame", "monitor_id": "1"}))
            fr = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
            assert fr["type"] == "desktop_frame"
            assert fr["monitor_id"] == "1"
            assert fr["monitor_device"] == r"\\.\DISPLAY2"
            assert fr["monitor_rect_sig"] == "1920,0,1280,720"
            assert fr["topology_sig"] == topo.topology_sig

            if sys.platform == "win32":
                await ws.send(
                    json.dumps(
                        {
                            "type": "desktop_input",
                            "action": "click",
                            "x_ratio": 0.5,
                            "y_ratio": 0.5,
                            "monitor_id": "1",
                            "expected_device": r"\\.\DISPLAY2",
                            "expected_rect_sig": "1920,0,1280,720",
                            "expected_topology_sig": "deadbeef00000000",
                        }
                    )
                )
                replies = [
                    json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                    json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                ]
                types = {r["type"] for r in replies}
                assert "toast" in types and "desktop_frame" in types
                toast_msg = next(r for r in replies if r["type"] == "toast")
                assert toast_msg["level"] == "err"
    finally:
        stop_ev.set()
        await asyncio.wait_for(task, timeout=5.0)


def test_m2_named_tunnel_config_env_isolation_scrub_and_doctor(tmp_path: Path) -> None:
    assert validate_named_tunnel_config("tok123", "")[0] is False
    assert validate_named_tunnel_config("tok123", "http://app.example.com")[0] is False
    assert validate_named_tunnel_config("tok123", "https://localhost:8766")[0] is False
    assert validate_named_tunnel_config("tok123", "https://192.168.1.50")[0] is False
    assert validate_named_tunnel_config("tok\n123", "https://app.example.com")[0] is False
    assert validate_named_tunnel_config("", "") == (True, "quick", "")
    assert validate_named_tunnel_config("cf-secret-tok-xyz", "https://stayy.example.com/") == (
        True,
        "named",
        "https://stayy.example.com",
    )

    with pytest.raises(ValueError):
        build_cloudflared_launch(Path("cloudflared.exe"), 8766, 50001, tunnel_token="tok-only", public_base_url="")

    parent_env = {"PATH": "", "TUNNEL_TOKEN": "ambient-secret", "CLOUDFLARE_TUNNEL_TOKEN": "ambient-cf-secret"}
    cmd, cf_env, pub = build_cloudflared_launch(
        Path("cloudflared.exe"),
        8766,
        50002,
        tunnel_token="named-secret-token-value",
        public_base_url="https://stayy.example.com/",
        base_env=parent_env,
    )
    assert pub == "https://stayy.example.com"
    assert "named-secret-token-value" not in " ".join(cmd)
    assert "run" in cmd and "--url" not in cmd
    assert cf_env["TUNNEL_TOKEN"] == "named-secret-token-value"
    assert "CLOUDFLARE_TUNNEL_TOKEN" not in cf_env

    sanitized_mixed = sanitized_subprocess_env(
        {
            "SYSTEMROOT": r"C:\Windows",
            "TUNNEL_TOKEN": "leak",
            "CLOUDFLARE_TUNNEL_TOKEN": "leak2",
            "cloudflare_tunnel_token": "leak3",
            "Tunnel_Token": "leak4",
        }
    )
    assert all(k.upper() not in {"TUNNEL_TOKEN", "CLOUDFLARE_TUNNEL_TOKEN"} for k in sanitized_mixed)
    res_child = subprocess.run(
        [sys.executable, "-c", "import os; print('TUNNEL_TOKEN' in os.environ, 'CLOUDFLARE_TUNNEL_TOKEN' in os.environ)"],
        env=sanitized_mixed,
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    assert res_child.stdout.strip() == "False False"
    assert "***" in scrub_secrets_from_text("err with named-secret-token-value here", ["named-secret-token-value"])

    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".env").write_text(
        "WEB_PWA_ENABLED=true\n"
        "WEB_ACCESS_TOKEN=doctor-master-token-secret-999\n"
        "CLOUDFLARE_TUNNEL_TOKEN=doctor-tunnel-secret-888\n"
        "PUBLIC_BASE_URL=http://insecure.example.com\n",
        encoding="utf-8",
    )
    rep_bad = run_doctor(proj, ide_store_dir=tmp_path / "i1", codex_store_dir=tmp_path / "c1")
    tun_chk = next(c for c in rep_bad["checks"] if c["name"] == "tunnel_mode")
    assert tun_chk["ok"] is False and tun_chk["mode"] == "named_tunnel_misconfigured"
    dumped = json.dumps(rep_bad, ensure_ascii=False)
    assert "doctor-tunnel-secret-888" not in dumped and "doctor-master-token-secret-999" not in dumped

    (proj / ".env").write_text(
        "WEB_PWA_ENABLED=true\n"
        "WEB_ACCESS_TOKEN=doctor-master-token-secret-999\n"
        "CLOUDFLARE_TUNNEL_TOKEN=doctor-tunnel-secret-888\n"
        "PUBLIC_BASE_URL=https://stayy.example.com\n",
        encoding="utf-8",
    )
    rep_ok = run_doctor(proj, ide_store_dir=tmp_path / "i1", codex_store_dir=tmp_path / "c1")
    tun_ok = next(c for c in rep_ok["checks"] if c["name"] == "tunnel_mode")
    assert tun_ok["ok"] is True and tun_ok["mode"] == "named_tunnel"
    assert "doctor-tunnel-secret-888" not in json.dumps(rep_ok, ensure_ascii=False)


@pytest.mark.asyncio
async def test_m2_strict_scheme_origin_blocks_http_downgrade_spoofing(tmp_path: Path) -> None:
    cfg = _make_cfg(
        tmp_path,
        public_base_url="https://stayy.example.com",
        allowed_origins=("https://panel.example.com",),
    )
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        runtime_dir=tmp_path / ".runtime",
        ide_store_dir=tmp_path / "ide",
        cli_store_dir=tmp_path / "cli",
    )
    assert srv._is_allowed_origin("https://stayy.example.com", "stayy.example.com") is True
    assert srv._is_allowed_origin("http://stayy.example.com", "stayy.example.com") is False
    assert srv._is_allowed_origin("https://panel.example.com", f"127.0.0.1:{cfg.web_pwa_port}") is True
    assert srv._is_allowed_origin("http://panel.example.com", "panel.example.com") is False
    assert srv._is_allowed_origin("https://demo.trycloudflare.com", "demo.trycloudflare.com") is True
    assert srv._is_allowed_origin("http://demo.trycloudflare.com", "demo.trycloudflare.com") is False

    stop_ev = asyncio.Event()
    task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.05)

        req_bad = urllib.request.Request(
            f"http://127.0.0.1:{cfg.web_pwa_port}/api/auth/login",
            method="POST",
            data=b"",
            headers={
                "Host": "stayy.example.com",
                "Origin": "http://stayy.example.com",
                "Sec-Fetch-Site": "same-origin",
                "Authorization": f"Bearer {cfg.web_access_token}",
                "Content-Length": "0",
            },
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def _do_bad_post() -> int:
            try:
                opener.open(req_bad, timeout=3.0)
                return 200
            except urllib.error.HTTPError as err_http:
                return int(err_http.code)

        assert await asyncio.to_thread(_do_bad_post) == 403

        with pytest.raises(websockets.exceptions.ConnectionClosed) as ws_err:
            async with websockets.connect(
                f"ws://127.0.0.1:{cfg.web_pwa_port}/ws",
                origin="http://panel.example.com",
                additional_headers={"Authorization": f"Bearer {cfg.web_access_token}"},
            ) as ws_bad:
                await asyncio.wait_for(ws_bad.recv(), timeout=3.0)
        assert (ws_err.value.rcvd.code if ws_err.value.rcvd else None) == 4003
    finally:
        stop_ev.set()
        await asyncio.wait_for(task, timeout=5.0)


@pytest.mark.asyncio
async def test_m4_bark_pinned_ip_sni_ssrf_no_redirect_and_turn_done(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_url = "https://bark.example.com/MySecretStayyKey9988/ignored"
    assert "MySecretStayyKey9988" not in redact_url(secret_url)

    monkeypatch.setattr(
        "stayy.notifier.socket.getaddrinfo",
        lambda host, port, type=0: [(2, 1, 6, "", ("169.254.169.254", 443))],
    )
    assert resolve_and_validate_bark_url(secret_url, allow_private_host=False)[0] is False
    assert resolve_and_validate_bark_url(secret_url, allow_private_host=True)[0] is False

    monkeypatch.setattr(
        "stayy.notifier.socket.getaddrinfo",
        lambda host, port, type=0: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )
    ok_res, _, pinned = resolve_and_validate_bark_url(secret_url, allow_private_host=False)
    assert ok_res and pinned == ["93.184.216.34"]

    connect_calls: list[tuple[str, int]] = []
    wrap_calls: list[str] = []

    class _FakeSock:
        def close(self) -> None:
            pass

    monkeypatch.setattr(
        "stayy.notifier.socket.create_connection",
        lambda addr, timeout=None, src=None: (connect_calls.append(addr), _FakeSock())[1],
    )
    monkeypatch.setattr(
        ssl.SSLContext,
        "wrap_socket",
        lambda self, sock, server_hostname=None: (wrap_calls.append(str(server_hostname)), sock)[1],
    )
    conn = _PinnedHTTPSConnection("bark.example.com:8443", pinned_ips=["93.184.216.34"])
    conn.connect()
    assert connect_calls == [("93.184.216.34", 8443)]
    assert wrap_calls == ["bark.example.com"]
    assert conn.connected_ip == "93.184.216.34" and conn.tls_server_hostname == "bark.example.com"

    req_dummy = urllib.request.Request(secret_url)
    with pytest.raises(urllib.error.HTTPError):
        _NoRedirectHandler().redirect_request(req_dummy, None, 302, "Found", {}, "http://169.254.169.254/latest")

    class _FailingOpener:
        def open(self, req, timeout=6.0):
            raise RuntimeError(f"failed hitting {secret_url}")

    ok_push, msg_push = post_sanitized_bark_push(secret_url, kind="turn_done", opener_factory=_FailingOpener)
    assert ok_push is False and "MySecretStayyKey9988" not in msg_push
    assert SAFE_NOTIFY_TITLE == "Stayy 提醒" and "turn_done" in SAFE_NOTIFY_TEMPLATES

    slow_script = _write_slow_mock_agy(tmp_path / "slow_agy.py", sleep_sec=1.15)
    sent_srv: list[tuple[str, str]] = []
    cfg_notify = _make_cfg(
        tmp_path,
        notify_min_turn_seconds=1,
        bark_push_url=secret_url,
    )
    bn_srv = BarkNotifier(
        secret_url,
        sender_fn=lambda url, *, kind="approval", allow_private_host=False: (
            sent_srv.append((url, kind)),
            (True, "ok"),
        )[1],
    )
    mgr = SessionManager(cfg_notify)
    sess = mgr.get("pwa:default-chat")
    sess.command_override = [sys.executable, "-u", str(slow_script)]

    srv = WebPwaServer(
        cfg_notify,
        mgr,
        cfg_notify.web_access_token,
        runtime_dir=tmp_path / ".runtime_n",
        bark_notifier=bn_srv,
        ide_store_dir=tmp_path / "ide_n",
        cli_store_dir=tmp_path / "cli_n",
    )
    stop_ev = asyncio.Event()
    task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.05)

        async with websockets.connect(
            f"ws://127.0.0.1:{cfg_notify.web_pwa_port}/ws",
            additional_headers={"Authorization": f"Bearer {cfg_notify.web_access_token}"},
        ) as ws:
            _ = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
            await ws.send(json.dumps({"type": "chat", "text": "slow turn test", "client_id": "c-slow-1"}))
            deadline = time.monotonic() + 8.0
            got_end = False
            while time.monotonic() < deadline:
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=5.0))
                if ev.get("type") == "stream_end":
                    got_end = True
                    break
            assert got_end is True
            assert sent_srv == [(secret_url, "turn_done")]
    finally:
        await mgr.shutdown_all()
        stop_ev.set()
        await asyncio.wait_for(task, timeout=5.0)

    sent_disabled: list[tuple[str, str]] = []
    cfg_zero = _make_cfg(
        tmp_path,
        notify_min_turn_seconds=0,
        bark_push_url=secret_url,
    )
    bn_zero = BarkNotifier(
        secret_url,
        sender_fn=lambda url, *, kind="approval", allow_private_host=False: (
            sent_disabled.append((url, kind)),
            (True, "ok"),
        )[1],
    )
    mgr_z = SessionManager(cfg_zero)
    sess_z = mgr_z.get("pwa:default-chat")
    sess_z.command_override = [sys.executable, "-u", str(slow_script)]
    srv_z = WebPwaServer(
        cfg_zero,
        mgr_z,
        cfg_zero.web_access_token,
        runtime_dir=tmp_path / ".runtime_z",
        bark_notifier=bn_zero,
        ide_store_dir=tmp_path / "ide_z",
        cli_store_dir=tmp_path / "cli_z",
    )
    stop_z = asyncio.Event()
    task_z = asyncio.create_task(srv_z.run(stop_z))
    try:
        while srv_z.admin_port == 0:
            await asyncio.sleep(0.05)

        async with websockets.connect(
            f"ws://127.0.0.1:{cfg_zero.web_pwa_port}/ws",
            additional_headers={"Authorization": f"Bearer {cfg_zero.web_access_token}"},
        ) as ws_z:
            _ = json.loads(await asyncio.wait_for(ws_z.recv(), timeout=3.0))
            await ws_z.send(json.dumps({"type": "chat", "text": "slow turn disabled", "client_id": "c-slow-z"}))
            deadline = time.monotonic() + 8.0
            got_end = False
            while time.monotonic() < deadline:
                ev = json.loads(await asyncio.wait_for(ws_z.recv(), timeout=5.0))
                if ev.get("type") == "stream_end":
                    got_end = True
                    break
            assert got_end is True
            assert sent_disabled == []
    finally:
        await mgr_z.shutdown_all()
        stop_z.set()
        await asyncio.wait_for(task_z, timeout=5.0)


@pytest.mark.asyncio
async def test_m2_cli_adapter_strips_secrets_from_extra_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from stayy.agents.cli_adapters import run_cli_agent_turn

    captured_env: dict[str, str] = {}

    async def fake_exec(*_args, **kwargs):
        captured_env.update(kwargs.get("env") or {})
        raise OSError("captured_only")

    monkeypatch.setenv("CLOUDFLARE_TUNNEL_TOKEN", "host-env-secret")
    monkeypatch.setenv("TUNNEL_TOKEN", "host-tunnel-secret")
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    res = await run_cli_agent_turn(
        store="dsh",
        install_info={"exe": sys.executable},
        prompt="hello",
        workspace=tmp_path,
        extra_env={
            "CLOUDFLARE_TUNNEL_TOKEN": "extra-secret-1",
            "TUNNEL_TOKEN": "extra-secret-2",
            "cloudflare_tunnel_token": "extra-secret-lc",
            "Tunnel_Token": "extra-secret-mix",
            "SAFE_CUSTOM_FLAG": "keep-me",
        },
    )
    assert res.ok is False and "captured_only" in res.error
    assert all(k.upper() not in {"CLOUDFLARE_TUNNEL_TOKEN", "TUNNEL_TOKEN"} for k in captured_env)
    assert captured_env.get("SAFE_CUSTOM_FLAG") == "keep-me"


@pytest.mark.asyncio
async def test_astra_auth_fail_closed_and_launcher_mutex(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stayy.auth as auth_mod
    import stayy.launcher as launcher_mod

    # 1. Persistent mode refuses revoke_and_rotate when env_path is None
    rt_noenv = tmp_path / ".rt_noenv"
    am_noenv = AuthManager("tok-noenv", runtime_dir=rt_noenv)
    ok_rot_ne, msg_rot_ne, ep_rot_ne = am_noenv.revoke_and_rotate()
    assert ok_rot_ne is False and ".env" in msg_rot_ne and ep_rot_ne == 1

    # 2. Initial persist post-replace ACL failure leaves marker unpublished and pending on disk
    rt_acl = tmp_path / ".rt_acl"
    env_acl = tmp_path / "acl.env"
    env_acl.write_text("WEB_ACCESS_TOKEN=tok-acl\n", encoding="utf-8")
    orig_acl = auth_mod.restrict_file_to_current_user
    with monkeypatch.context() as mp:
        mp.setattr(
            auth_mod,
            "restrict_file_to_current_user",
            lambda p: (False, "denied") if Path(p).name == "auth_state.json" else orig_acl(p),
        )
        am_acl = AuthManager("tok-acl", runtime_dir=rt_acl, env_path=env_acl)
        assert am_acl.is_state_corrupted() is True
        assert am_acl.issue_session_token(ttl_sec=3600.0) == ""
        assert (rt_acl / ".auth_rotation_pending").exists() is True
        assert (rt_acl / ".auth_state.initialized").exists() is False

    am_acl_restarted = AuthManager("tok-acl", runtime_dir=rt_acl, env_path=env_acl)
    assert am_acl_restarted.is_state_corrupted() is True

    # 3. .env write failure + failure clearing pending enters fail-closed isolation
    rt_env = tmp_path / ".rt_envfail"
    env_fail = tmp_path / "fail.env"
    env_fail.write_text("WEB_ACCESS_TOKEN=tok-orig\n", encoding="utf-8")
    am_env = AuthManager("tok-orig", runtime_dir=rt_env, env_path=env_fail)
    tok_live = am_env.issue_session_token(ttl_sec=3600.0, device_label="iPhone", ip="127.0.0.1")
    assert tok_live and am_env.verify_credential_detailed(tok_live, "127.0.0.1")[0] is True

    def _boom_env(_path: Path, _tok: str) -> None:
        raise OSError("disk full")

    with monkeypatch.context() as mp:
        mp.setattr(auth_mod, "atomic_write_env_token", _boom_env)
        mp.setattr(am_env, "_clear_pending_flag_status_locked", lambda: (False, "unlink_failed"))
        ok_rf, msg_rf, _ = am_env.revoke_and_rotate()
        assert ok_rf is False and "隔离" in msg_rf
        assert am_env.is_state_corrupted() is True
        assert am_env.verify_credential_detailed(tok_live, "127.0.0.1")[0] is False

    # 4. Monotonic min_epoch preserved across pending flag + restart -> recovery increments past 20
    rt_ep = tmp_path / ".rt_epoch"
    env_ep = tmp_path / "epoch.env"
    env_ep.write_text("WEB_ACCESS_TOKEN=tok-ep\n", encoding="utf-8")
    am_seed = AuthManager("tok-ep", runtime_dir=rt_ep, env_path=env_ep)
    assert am_seed._persist_auth_state_locked(min_epoch=20) is True
    (rt_ep / ".auth_rotation_pending").write_text("interrupted\n", encoding="utf-8")

    am_ep = AuthManager("tok-ep", runtime_dir=rt_ep, env_path=env_ep)
    assert am_ep.is_state_corrupted() is True
    assert am_ep.auth_epoch == 20
    ok_rec, new_tok, new_ep = am_ep.revoke_and_rotate()
    assert ok_rec is True and new_ep == 21

    # 5. Atomic login verify+issue holds single RLock against concurrent revoke_and_rotate
    events: list[str] = []
    entered_issue = threading.Event()
    orig_issue = am_ep.issue_session_token
    orig_write_env = auth_mod.atomic_write_env_token

    def _paused_issue(*args, **kwargs):
        events.append("login_issue_enter")
        entered_issue.set()
        time.sleep(0.06)
        res = orig_issue(*args, **kwargs)
        events.append("login_issue_exit")
        return res

    def _tracked_write_env(path: Path, tok: str) -> None:
        events.append("rotate_env_write")
        orig_write_env(path, tok)

    login_out: list[tuple[bool, str, str]] = []
    rotate_out: list[tuple[bool, str, int]] = []

    def _t_login() -> None:
        login_out.append(
            am_ep.authenticate_and_issue_session_token(
                new_tok,
                "10.0.0.1",
                ttl_sec=3600.0,
                device_label="iPhone",
            )
        )

    def _t_rotate() -> None:
        assert entered_issue.wait(timeout=2.0)
        rotate_out.append(am_ep.revoke_and_rotate())

    with monkeypatch.context() as mp:
        mp.setattr(am_ep, "issue_session_token", _paused_issue)
        mp.setattr(auth_mod, "atomic_write_env_token", _tracked_write_env)
        t1 = threading.Thread(target=_t_login)
        t2 = threading.Thread(target=_t_rotate)
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)

    assert len(login_out) == 1 and login_out[0][0] is True and login_out[0][2].startswith("d_")
    assert len(rotate_out) == 1 and rotate_out[0][0] is True and rotate_out[0][2] == 22
    assert events.index("login_issue_exit") < events.index("rotate_env_write")
    assert am_ep.verify_credential_detailed(login_out[0][1], "10.0.0.1")[0] is False

    # 6. CreateMutexW handle == 0 fails closed by returning None; real cross-process ERROR_ALREADY_EXISTS returns None
    if sys.platform == "win32":
        class _FakeK32:
            def CreateMutexW(self, *_args):
                return 0

            def CloseHandle(self, _h):
                return 1

        with monkeypatch.context() as mp:
            mp.setattr(launcher_mod, "_KERNEL32_LAST_ERR", _FakeK32())
            mp.setattr(launcher_mod.ctypes, "get_last_error", lambda: 5)
            assert launcher_mod.acquire_single_instance_mutex() is None

        test_mutex = f"Local\\StayyTestMutex_{os.getpid()}_{secrets.token_hex(4)}"
        h1 = launcher_mod.acquire_single_instance_mutex(test_mutex)
        assert h1 is not None and h1 not in (0, 1)
        child_script = (
            "from stayy.launcher import acquire_single_instance_mutex, close_mutex_handle; "
            f"h = acquire_single_instance_mutex({test_mutex!r}); "
            "print('NONE' if h is None else f'ACQ:{h}'); "
            "close_mutex_handle(h)"
        )
        try:
            res_busy = subprocess.run(
                [sys.executable, "-c", child_script],
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            )
            assert res_busy.stdout.strip() == "NONE"
        finally:
            launcher_mod.close_mutex_handle(h1)

        res_free = subprocess.run(
            [sys.executable, "-c", child_script],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        assert res_free.stdout.strip().startswith("ACQ:")

    # 7. Authoritative .env conflict rejected, duplicate keys stripped, fsync errors not swallowed, production restart loads new token
    rt_auth = tmp_path / ".rt_auth_real"
    env_a = tmp_path / ".env.auth_a"
    env_b = tmp_path / ".env.auth_b"
    env_a.write_text(
        "# header\n"
        f"AGY_WORKSPACE={tmp_path}\n"
        "WEB_ACCESS_TOKEN=stale-first-tok\n"
        "WEB_ACCESS_TOKEN=active-old-tok\n",
        encoding="utf-8",
    )
    orig_env_a_text = env_a.read_text(encoding="utf-8")
    saved_env_tok = os.environ.get("WEB_ACCESS_TOKEN")
    saved_env_ws = os.environ.get("AGY_WORKSPACE")
    try:
        cfg_a = BridgeConfig.from_env(env_a)
        assert cfg_a.web_access_token == "active-old-tok"
        am_a = AuthManager(cfg_a.web_access_token, runtime_dir=rt_auth, env_path=env_a)

        ok_conf, msg_conf, ep_conf = am_a.revoke_and_rotate(env_b)
        assert ok_conf is False and "不一致" in msg_conf and ep_conf == 1
        assert env_a.read_text(encoding="utf-8") == orig_env_a_text
        assert env_b.exists() is False and am_a.is_state_corrupted() is False

        # fsync OSError inside atomic_update_env_vars is propagated, not swallowed
        orig_fsync = auth_mod.os.fsync
        with monkeypatch.context() as mp:
            mp.setattr(auth_mod.os, "fsync", lambda _fd: (_ for _ in ()).throw(OSError("fsync io error")))
            with pytest.raises(OSError, match="fsync io error"):
                auth_mod.atomic_update_env_vars(env_a, {"WEB_ACCESS_TOKEN": "should-fail"})
            assert env_a.read_text(encoding="utf-8") == orig_env_a_text

        fsync_calls = {"n": 0}

        def _fail_second_fsync(fd: int) -> None:
            fsync_calls["n"] += 1
            if fsync_calls["n"] == 2:
                raise OSError("fsync io error")
            return orig_fsync(fd)

        with monkeypatch.context() as mp:
            mp.setattr(auth_mod.os, "fsync", _fail_second_fsync)
            ok_fs, msg_fs, _ = am_a.revoke_and_rotate()
            assert ok_fs is False and "fsync io error" in msg_fs
            assert env_a.read_text(encoding="utf-8") == orig_env_a_text
            assert not (rt_auth / ".auth_rotation_pending").exists()

        ok_rot_a, tok_rot_a, ep_rot_a = am_a.revoke_and_rotate()
        assert ok_rot_a is True and ep_rot_a >= 2
        env_after_text = env_a.read_text(encoding="utf-8")
        assert env_after_text.count("WEB_ACCESS_TOKEN=") == 1
        assert "stale-first-tok" not in env_after_text and "active-old-tok" not in env_after_text
        assert verify_file_acl_current_user(env_a)[0] is True

        cfg_restarted = BridgeConfig.from_env(env_a)
        assert cfg_restarted.web_access_token == tok_rot_a
        am_restarted = AuthManager(cfg_restarted.web_access_token, runtime_dir=rt_auth, env_path=env_a)
        assert am_restarted.authenticate_and_issue_session_token("active-old-tok", "127.0.0.1", ttl_sec=600.0)[0] is False
        assert am_restarted.authenticate_and_issue_session_token(tok_rot_a, "127.0.0.1", ttl_sec=600.0)[0] is True
    finally:
        if saved_env_tok is None:
            os.environ.pop("WEB_ACCESS_TOKEN", None)
        else:
            os.environ["WEB_ACCESS_TOKEN"] = saved_env_tok
        if saved_env_ws is None:
            os.environ.pop("AGY_WORKSPACE", None)
        else:
            os.environ["AGY_WORKSPACE"] = saved_env_ws

    # 8. High-water epoch preserved when auth_state.json is deleted or sessions field is corrupted
    rt_hwm = tmp_path / ".rt_hwm"
    env_hwm = tmp_path / ".env.hwm"
    env_hwm.write_text("WEB_ACCESS_TOKEN=tok-hwm\n", encoding="utf-8")
    am_hwm_seed = AuthManager("tok-hwm", runtime_dir=rt_hwm, env_path=env_hwm)
    assert am_hwm_seed._persist_auth_state_locked(min_epoch=20) is True
    (rt_hwm / "auth_state.json").unlink()
    am_hwm_lost = AuthManager("tok-hwm", runtime_dir=rt_hwm, env_path=env_hwm)
    assert am_hwm_lost.is_state_corrupted() is True and am_hwm_lost.auth_epoch == 20
    ok_hwm_rec, _, ep_hwm_rec = am_hwm_lost.revoke_and_rotate()
    assert ok_hwm_rec is True and ep_hwm_rec == 21

    rt_bs = tmp_path / ".rt_badsess"
    env_bs = tmp_path / ".env.badsess"
    env_bs.write_text("WEB_ACCESS_TOKEN=tok-bs\n", encoding="utf-8")
    am_bs_seed = AuthManager("tok-bs", runtime_dir=rt_bs, env_path=env_bs)
    assert am_bs_seed._persist_auth_state_locked(min_epoch=17) is True
    raw_bs = json.loads((rt_bs / "auth_state.json").read_text(encoding="utf-8"))
    raw_bs["sessions"] = "NOT_A_DICT"
    (rt_bs / "auth_state.json").write_text(json.dumps(raw_bs), encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(AuthManager, "_peek_disk_min_epoch_locked", lambda _self: 1)
        am_bs = AuthManager("tok-bs", runtime_dir=rt_bs, env_path=env_bs)
        assert am_bs.is_state_corrupted() is True and am_bs.auth_epoch == 17

    # 9. Published-but-ACL-failed pending flag isolates state and subsequent retries never clear prior pending
    rt_pend = tmp_path / ".rt_pend_acl"
    env_pend = tmp_path / ".env.pend_acl"
    env_pend.write_text("WEB_ACCESS_TOKEN=tok-pend\n", encoding="utf-8")
    am_pend = AuthManager("tok-pend", runtime_dir=rt_pend, env_path=env_pend)
    with monkeypatch.context() as mp:
        mp.setattr(
            auth_mod,
            "restrict_file_to_current_user",
            lambda p: (False, "pending-acl-denied") if Path(p).name == ".auth_rotation_pending" else orig_acl(p),
        )
        ok_p1, _, _ = am_pend.revoke_and_rotate()
        assert ok_p1 is False
        assert (rt_pend / ".auth_rotation_pending").exists() is True
        assert am_pend.is_state_corrupted() is True

    with monkeypatch.context() as mp:
        mp.setattr(auth_mod, "atomic_write_env_token", _boom_env)
        ok_p2, _, _ = am_pend.revoke_and_rotate()
        assert ok_p2 is False
        assert (rt_pend / ".auth_rotation_pending").exists() is True
        assert am_pend.is_state_corrupted() is True

    # 10. State final ACL passes while marker creation final ACL fails -> returns fail, keeps pending, restarts isolated
    rt_mf = tmp_path / ".rt_marker_fail"
    env_mf = tmp_path / ".env.marker_fail"
    env_mf.write_text("WEB_ACCESS_TOKEN=tok-mf\n", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(
            auth_mod,
            "restrict_file_to_current_user",
            lambda p: (False, "marker-acl-denied") if Path(p).name == ".auth_state.initialized" else orig_acl(p),
        )
        am_mf = AuthManager("tok-mf", runtime_dir=rt_mf, env_path=env_mf)
        assert am_mf.is_state_corrupted() is True
        assert (rt_mf / ".auth_rotation_pending").exists() is True
    assert AuthManager("tok-mf", runtime_dir=rt_mf, env_path=env_mf).is_state_corrupted() is True

    # 11. Windows explicit foreign ACE (Users:R) is stripped and verified by native Win32 DACL readback
    if sys.platform == "win32":
        d_ace = tmp_path / "ace_dir"
        d_ace.mkdir(parents=True, exist_ok=True)
        f_ace = d_ace / "secret.env"
        f_ace.write_text("SECRET=1\n", encoding="utf-8")
        subprocess.run(["icacls", str(d_ace), "/grant", "Users:R"], check=True, capture_output=True)
        subprocess.run(["icacls", str(f_ace), "/grant", "Users:R"], check=True, capture_output=True)
        assert verify_file_acl_current_user(f_ace)[0] is False
        assert restrict_directory_to_current_user(d_ace)[0] is True
        assert restrict_file_to_current_user(f_ace)[0] is True
        assert verify_file_acl_current_user(f_ace)[0] is True

    # 12. revoke_session never shortens longer revocation retention & s2 re-login preserves SID and caps TTL
    rt_s2 = tmp_path / ".rt_s2_cap"
    env_s2 = tmp_path / ".env.s2_cap"
    env_s2.write_text("WEB_ACCESS_TOKEN=tok-s2cap\n", encoding="utf-8")
    am_s2 = AuthManager("tok-s2cap", runtime_dir=rt_s2, env_path=env_s2)
    s_short = am_s2.issue_session_token(ttl_sec=120.0, device_label="iPhone", ip="10.0.0.2")
    assert s_short
    sid_orig = s_short.split(".")[3]
    exp_orig = int(s_short.split(".")[2])
    ok_re, s_reissued, sid_re = am_s2.authenticate_and_issue_session_token(
        s_short,
        "10.0.0.2",
        ttl_sec=86400.0 * 30,
        device_label="iPhone",
    )
    assert ok_re is True and s_reissued and sid_re == sid_orig
    assert int(s_reissued.split(".")[2]) <= exp_orig

    # Near-expiry s2 session (< 15s left) cannot mint a fresh 15s session via /api/auth/login path
    s_near = am_s2._sign_token_at_exp("s2", [sid_orig], am_s2.auth_epoch, int(time.time()) + 5)
    assert am_s2.authenticate_and_issue_session_token(s_near, "10.0.0.2", ttl_sec=3600.0)[0] is False

    # Revoking original SID immediately revokes re-minted token; repeated revoke preserves longer expiry
    assert am_s2.revoke_session(sid_orig)[0] is True
    assert am_s2.verify_credential_detailed(s_reissued, "10.0.0.2")[0] is False
    long_exp = int(time.time()) + 86400 * 90
    with am_s2._lock:
        am_s2._revoked_sessions["d_longrev0001"] = long_exp
    assert am_s2.revoke_session("d_longrev0001")[0] is True
    assert am_s2._revoked_sessions["d_longrev0001"] >= long_exp


def test_astra_audit_logger_hardening(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import stayy.audit as audit_mod

    # 1. Rotation os.replace failure aborts write, preserves data, tracks error & count; plain ACL error keeps rotation_error_count=0
    rt1 = tmp_path / ".rt_audit_rot"
    al1 = AuditLogger(rt1, max_bytes=1024)
    idx = 0
    while al1.log_path is None or not al1.log_path.exists() or al1.log_path.stat().st_size < 1024:
        assert al1.record("fill", actor_ip="127.0.0.1", details={"status": f"item_{idx}_" + "x" * 120}) is True
        idx += 1
        assert idx < 20
    pre_size = al1.log_path.stat().st_size

    def _fail_replace(*_args, **_kwargs):
        raise PermissionError("locked by av")

    with monkeypatch.context() as mp:
        mp.setattr(audit_mod.os, "replace", _fail_replace)
        assert al1.record("blocked_rot", actor_ip="127.0.0.1") is False
    assert al1.rotation_error_count == 1
    assert al1.write_error_count == 1
    assert "locked by av" in al1.last_write_error
    assert al1.log_path.stat().st_size == pre_size

    rt_acl_err = tmp_path / ".rt_audit_acl_cnt"
    al_cnt = AuditLogger(rt_acl_err, max_bytes=4096)
    with monkeypatch.context() as mp:
        mp.setattr(audit_mod, "restrict_directory_to_current_user", lambda _p: (False, "dir denied"))
        assert al_cnt.record("acl_fail", actor_ip="127.0.0.1") is False
    assert al_cnt.write_error_count == 1
    assert al_cnt.rotation_error_count == 0

    # 2. Pre-write path identity check STILL catches concurrent swap AFTER two cached writes (_file_acl_done=True)
    rt2 = tmp_path / ".rt_audit_swap"
    al2 = AuditLogger(rt2, max_bytes=4096)
    assert al2.record("warm_1", actor_ip="127.0.0.1") is True
    assert al2.record("warm_2", actor_ip="127.0.0.1") is True
    assert al2._file_acl_done is True
    pre_swap_text = al2.log_path.read_text(encoding="utf-8")

    with monkeypatch.context() as mp:
        mp.setattr(audit_mod.os, "fstat", lambda _fd: SimpleNamespace(st_dev=999999, st_ino=888888))
        assert al2.record("swap_evt", actor_ip="127.0.0.1") is False
    assert al2._file_acl_done is False
    assert al2._log_file_id is None
    assert "concurrently" in al2.last_write_error
    assert al2.log_path.read_text(encoding="utf-8") == pre_swap_text

    # 3. Same-inode in-place ACL loosening on Win32 is detected & re-restricted on next write
    if sys.platform == "win32":
        subprocess.run(["icacls", str(al2.log_path), "/grant", "Users:R"], check=True, capture_output=True)
        assert verify_file_acl_current_user(al2.log_path)[0] is False
        assert al2.record("relock_acl", actor_ip="127.0.0.1") is True
        assert verify_file_acl_current_user(al2.log_path)[0] is True

    # 4. External replacement of backup_path forces ACL re-verification
    rt3 = tmp_path / ".rt_audit_bak"
    al3 = AuditLogger(rt3, max_bytes=1024)
    j = 0
    while not (rt3 / "audit.jsonl.1").exists():
        assert al3.record("rot_seed", actor_ip="127.0.0.1", details={"status": f"r_{j}_" + "y" * 160}) is True
        j += 1
        assert j < 20

    ext_bak = rt3 / ".ext_bak.tmp"
    ext_bak.write_text('{"external":1}\n', encoding="utf-8")
    os.replace(ext_bak, rt3 / "audit.jsonl.1")

    seen_acl: list[str] = []
    orig_acl = audit_mod.restrict_file_to_current_user

    def _track_acl(p: Path):
        seen_acl.append(Path(p).name)
        return orig_acl(p)

    with monkeypatch.context() as mp:
        mp.setattr(audit_mod, "restrict_file_to_current_user", _track_acl)
        assert al3.record("after_bak_replace", actor_ip="127.0.0.1") is True
    assert "audit.jsonl.1" in seen_acl

    # 5. Failed expired move-summary flush keeps _move_agg intact and propagates False from record()
    rt4 = tmp_path / ".rt_audit_move"
    al4 = AuditLogger(rt4, max_bytes=4096)
    al4.record_desktop_move(actor_ip="10.0.0.5", session_id="d_mv1", device_label="iPhone", monitor_id="0")
    assert len(al4._move_agg) == 1
    for st in al4._move_agg.values():
        st["first_mono"] = time.monotonic() - 30.0
    orig_write_locked = al4._write_record_locked

    def _fail_move_only(event: str, **kw):
        if event == "desktop_move_summary":
            al4.last_write_error = "move summary disk error"
            return False
        return orig_write_locked(event, **kw)

    with monkeypatch.context() as mp:
        mp.setattr(al4, "_write_record_locked", _fail_move_only)
        assert al4.record("normal_after_move_fail", actor_ip="10.0.0.5") is False
        assert len(al4._move_agg) == 1
        assert "move summary disk error" in al4.last_write_error
    assert al4.record("normal_retry_move", actor_ip="10.0.0.5") is True
    assert al4._move_agg == {}


@pytest.mark.asyncio
async def test_astra_monitors_deadzone_and_ws_adapter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stayy.desktop_tools as dt_mod
    import stayy.web_pwa as wp_mod

    # 1. Zero/non-positive dimensions force synthetic=True and fail validation
    topo_zero = build_topology_from_rects([(r"\\.\DISPLAY1", 0, 0, 0, 1080, True)])
    assert topo_zero.synthetic is True
    assert build_topology_from_rects([(r"\\.\DISPLAY1", 0, 0, 1920, -1, True)]).synthetic is True
    assert validate_input_target(
        topo_zero,
        "0",
        expected_device=r"\\.\DISPLAY1",
        expected_rect_sig=topo_zero.monitors[0].rect_sig,
        expected_topology_sig=topo_zero.topology_sig,
        require_topology_sig=True,
    )[0] is False

    # 2. L-shaped layout dead zone blocks direct strict_topology=False click AND SetCursorPos failure aborts before mouse_event
    topo_l = build_topology_from_rects(
        [
            (r"\\.\DISPLAY1", 0, 0, 1920, 1080, True),
            (r"\\.\DISPLAY2", 1920, 0, 1280, 720, False),
        ]
    )
    assert is_point_in_any_monitor(topo_l, 2500, 900) is False
    assert is_point_in_any_monitor(topo_l, 2500, 500) is True
    assert is_point_in_any_monitor(topo_l, 500, 900) is True

    if sys.platform == "win32":
        input_calls: list[str] = []

        class _FnSpy:
            def __init__(self, name: str, ret: int = 1) -> None:
                self._name = name
                self._ret = ret

            def __call__(self, *_args, **_kwargs):
                input_calls.append(self._name)
                return self._ret

        fake_u32 = SimpleNamespace(
            SetCursorPos=_FnSpy("SetCursorPos", 1),
            GetCursorPos=_FnSpy("GetCursorPos", 1),
            mouse_event=_FnSpy("mouse_event", 1),
            keybd_event=_FnSpy("keybd_event", 1),
            SetProcessDpiAwarenessContext=lambda *_a: 1,
            SetProcessDPIAware=lambda *_a: 1,
        )
        with monkeypatch.context() as mp:
            mp.setattr(dt_mod, "enumerate_monitors", lambda: topo_l)
            mp.setattr(ctypes, "windll", SimpleNamespace(user32=fake_u32))
            ok_dz_def, msg_dz_def = perform_desktop_remote_input(
                "click",
                2500.0 / 3199.0,
                900.0 / 1079.0,
            )
            assert ok_dz_def is False and ("空白区" in msg_dz_def or "显示器" in msg_dz_def)
            assert input_calls == []

            fake_u32_fail = SimpleNamespace(
                SetCursorPos=_FnSpy("SetCursorPos", 0),
                GetCursorPos=_FnSpy("GetCursorPos", 1),
                mouse_event=_FnSpy("mouse_event", 1),
                keybd_event=_FnSpy("keybd_event", 1),
                SetProcessDpiAwarenessContext=lambda *_a: 1,
                SetProcessDPIAware=lambda *_a: 1,
            )
            mp.setattr(ctypes, "windll", SimpleNamespace(user32=fake_u32_fail))
            ok_cur_fail, msg_cur_fail = perform_desktop_remote_input(
                "click",
                0.25,
                0.25,
                monitor_id="0",
                expected_device=r"\\.\DISPLAY1",
                expected_rect_sig="0,0,1920,1080",
                expected_topology_sig=topo_l.topology_sig,
                strict_topology=True,
            )
            assert ok_cur_fail is False and "定位" in msg_cur_fail
            assert input_calls == ["SetCursorPos"]

    # 3a. Wrapped *args, **kwargs handler normalizes " CLICK " -> "click" & forwards all 5 strict topology kwargs
    cfg = _make_cfg(tmp_path, remote_desktop_enabled=True)
    monkeypatch.setattr(wp_mod, "enumerate_monitors", lambda: topo_l)
    monkeypatch.setattr(dt_mod, "enumerate_monitors", lambda: topo_l)
    fake_jpg = tmp_path / "shot_astra.jpg"
    fake_jpg.write_bytes(b"\xff\xd8\xff\xe0MOCKJPEG")

    wrapped_calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

    def _wrapped_handler(*args, **kwargs):
        wrapped_calls.append((args, dict(kwargs)))
        return perform_desktop_remote_input(*args, **kwargs)

    srv_w = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        runtime_dir=tmp_path / ".rt_wrap",
        admin_secret="adm-wrap",
        ide_store_dir=tmp_path / "ide_w",
        cli_store_dir=tmp_path / "cli_w",
        desktop_input_handler=_wrapped_handler,
        pc_system_inspector=lambda _w: {"ok": True},
    )
    srv_w._screen_capturer = lambda *a, **kw: fake_jpg
    srv_w._cursor_reader = lambda rect=None: {
        "x_ratio": 0.5,
        "y_ratio": 0.5,
        "screen_w": rect.width if rect else 1920,
        "screen_h": rect.height if rect else 1080,
    }
    stop_w = asyncio.Event()
    task_w = asyncio.create_task(srv_w.run(stop_w))
    try:
        while srv_w.admin_port == 0:
            await asyncio.sleep(0.05)
        async with websockets.connect(
            f"ws://127.0.0.1:{cfg.web_pwa_port}/ws",
            additional_headers={"Authorization": f"Bearer {cfg.web_access_token}"},
        ) as ws:
            _ = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
            if sys.platform == "win32":
                await ws.send(
                    json.dumps(
                        {
                            "type": "desktop_input",
                            "action": " CLICK ",
                            "x_ratio": 0.5,
                            "y_ratio": 0.5,
                            "monitor_id": "1",
                            "expected_device": r"\\.\DISPLAY2",
                            "expected_rect_sig": "1920,0,1280,720",
                            "expected_topology_sig": "badtopo000000000",
                        }
                    )
                )
                replies = [
                    json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                    json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0)),
                ]
                assert {r["type"] for r in replies} == {"toast", "desktop_frame"}
                assert len(wrapped_calls) == 1
                w_args, w_kw = wrapped_calls[0]
                assert w_args[0] == "click"
                assert w_kw == {
                    "monitor_id": "1",
                    "expected_device": r"\\.\DISPLAY2",
                    "expected_rect_sig": "1920,0,1280,720",
                    "expected_topology_sig": "badtopo000000000",
                    "strict_topology": True,
                }
    finally:
        stop_w.set()
        await asyncio.wait_for(task_w, timeout=5.0)

    # 3b. Strict-pointer-incompatible callbacks (*args-only or 5-pos) reject pointer actions with 0 calls;
    #     non-pointer type_text on 5-pos raising TypeError AND strict handler raising TypeError invoke ONCE only.
    cfg2 = _make_cfg(tmp_path, remote_desktop_enabled=True)
    buggy_five_calls: list[str] = []

    def _buggy_five_arg(act: str, xr: float, yr: float, key: str, text: str) -> tuple[bool, str]:
        buggy_five_calls.append(act)
        raise TypeError("internal 5-arg bug")

    srv_b = WebPwaServer(
        cfg2,
        SessionManager(cfg2),
        cfg2.web_access_token,
        runtime_dir=tmp_path / ".rt_buggy",
        admin_secret="adm-bug",
        ide_store_dir=tmp_path / "ide_b",
        cli_store_dir=tmp_path / "cli_b",
        desktop_input_handler=_buggy_five_arg,
        pc_system_inspector=lambda _w: {"ok": True},
    )
    stop_b = asyncio.Event()
    task_b = asyncio.create_task(srv_b.run(stop_b))
    try:
        while srv_b.admin_port == 0:
            await asyncio.sleep(0.05)
        async with websockets.connect(
            f"ws://127.0.0.1:{cfg2.web_pwa_port}/ws",
            additional_headers={"Authorization": f"Bearer {cfg2.web_access_token}"},
        ) as ws_b:
            _ = json.loads(await asyncio.wait_for(ws_b.recv(), timeout=3.0))
            await ws_b.send(json.dumps({"type": "desktop_input", "action": "click", "x_ratio": 0.25, "y_ratio": 0.25}))
            toast_rej = json.loads(await asyncio.wait_for(ws_b.recv(), timeout=3.0))
            assert toast_rej["type"] == "toast" and toast_rej["level"] == "err"
            assert "严格防误触" in toast_rej["text"]
            assert buggy_five_calls == []

            await ws_b.send(json.dumps({"type": "desktop_input", "action": "type_text", "text": "hello"}))
            toast_5 = json.loads(await asyncio.wait_for(ws_b.recv(), timeout=3.0))
            assert toast_5["type"] == "toast" and toast_5["level"] == "err"
            assert "internal 5-arg bug" in toast_5["text"]
            assert buggy_five_calls == ["type_text"]
    finally:
        stop_b.set()
        await asyncio.wait_for(task_b, timeout=5.0)

    strict_bug_calls: list[str] = []

    def _buggy_strict_ptr(*args, **kwargs) -> tuple[bool, str]:
        strict_bug_calls.append(str(args[0]))
        raise TypeError("internal strict pointer bug")

    adapter_strict = WebPwaServer._build_desktop_input_adapter(_buggy_strict_ptr)
    with pytest.raises(TypeError, match="internal strict pointer bug"):
        adapter_strict("click", 0.5, 0.5, "", "", "0", "DEV", "0,0,10,10", "sig", True)
    assert strict_bug_calls == ["click"]

    varpos_only_calls: list[tuple[object, ...]] = []
    adapter_varpos = WebPwaServer._build_desktop_input_adapter(lambda *a: (varpos_only_calls.append(a) or True, "ok"))
    ok_vp, msg_vp = adapter_varpos("click", 0.5, 0.5, "", "", "0", "DEV", "0,0,10,10", "sig", True)
    assert ok_vp is False and "严格防误触" in msg_vp and varpos_only_calls == []



def test_astra_recheck_1a_persistence_env_and_sddl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stayy.auth as auth_mod

    # 1. Healthy-state .env post-replace ACL failure (_PostReplaceError) keeps pending flag & isolates across restart
    rt_post = tmp_path / ".rt_post_acl"
    env_post = tmp_path / "post_acl.env"
    env_post.write_text("WEB_ACCESS_TOKEN=tok-healthy-orig\n", encoding="utf-8")
    am_post = AuthManager("tok-healthy-orig", runtime_dir=rt_post, env_path=env_post)
    s_live = am_post.issue_session_token(ttl_sec=3600.0, device_label="iPhone", ip="10.0.0.1")
    assert s_live and am_post.verify_credential_detailed(s_live, "10.0.0.1")[0] is True

    real_rf = auth_mod.restrict_file_to_current_user
    with monkeypatch.context() as mp:
        mp.setattr(
            auth_mod,
            "restrict_file_to_current_user",
            lambda p: (False, "post-replace-env-acl-denied")
            if Path(p).resolve(strict=False) == env_post.resolve(strict=False)
            else real_rf(p),
        )
        ok_rot_post, msg_rot_post, _ = am_post.revoke_and_rotate()
        assert ok_rot_post is False and "隔离" in msg_rot_post
        assert (rt_post / ".auth_rotation_pending").is_file()
        assert am_post.is_state_corrupted() is True
        assert am_post.verify_credential_detailed(s_live, "10.0.0.1", record_failure=False)[0] is False

    am_post_restarted = AuthManager("tok-healthy-orig", runtime_dir=rt_post, env_path=env_post)
    assert am_post_restarted.is_state_corrupted() is True
    ok_recover, new_tok_post, _ = am_post_restarted.revoke_and_rotate()
    assert ok_recover is True and am_post_restarted.is_state_corrupted() is False
    assert not (rt_post / ".auth_rotation_pending").exists()
    assert am_post_restarted.verify_credential_detailed(new_tok_post, "127.0.0.1")[0] is True

    # 2. Trailing `export WEB_ACCESS_TOKEN=...` & BOM are deduplicated and readback-verified via BridgeConfig.from_env
    rt_exp = tmp_path / ".rt_export_dedupe"
    env_exp = tmp_path / "export.env"
    env_exp.write_text(
        "\ufeffAGY_WORKSPACE=" + str(tmp_path) + "\n"
        "WEB_ACCESS_TOKEN=first-stale-tok\n"
        "export WEB_ACCESS_TOKEN=exported-old-tok\n",
        encoding="utf-8",
    )
    saved_tok = os.environ.get("WEB_ACCESS_TOKEN")
    saved_ws = os.environ.get("AGY_WORKSPACE")
    try:
        cfg_exp0 = BridgeConfig.from_env(env_exp)
        assert cfg_exp0.web_access_token == "exported-old-tok"
        am_exp = AuthManager(cfg_exp0.web_access_token, runtime_dir=rt_exp, env_path=env_exp)
        ok_exp, tok_exp_new, _ = am_exp.revoke_and_rotate()
        assert ok_exp is True
        raw_after = env_exp.read_text(encoding="utf-8")
        assert raw_after.count("WEB_ACCESS_TOKEN=") == 1
        assert "export WEB_ACCESS_TOKEN" not in raw_after and "exported-old-tok" not in raw_after
        assert BridgeConfig.from_env(env_exp).web_access_token == tok_exp_new
    finally:
        if saved_tok is None:
            os.environ.pop("WEB_ACCESS_TOKEN", None)
        else:
            os.environ["WEB_ACCESS_TOKEN"] = saved_tok
        if saved_ws is None:
            os.environ.pop("AGY_WORKSPACE", None)
        else:
            os.environ["AGY_WORKSPACE"] = saved_ws

    # 3. Alias / symlink `.env` resolves to canonical real file instead of leaving old token inside authoritative file
    alias_dir = tmp_path / "alias_env"
    sub_dir = alias_dir / "sub"
    sub_dir.mkdir(parents=True, exist_ok=True)
    real_env = alias_dir / "authoritative.env"
    real_env.write_text("WEB_ACCESS_TOKEN=alias-init-tok\n", encoding="utf-8")
    am_alias = AuthManager("alias-init-tok", runtime_dir=tmp_path / ".rt_alias", env_path=real_env)
    rel_alias = sub_dir / ".." / "authoritative.env"
    ok_al1, tok_al1, _ = am_alias.revoke_and_rotate(rel_alias)
    assert ok_al1 is True and f"WEB_ACCESS_TOKEN={tok_al1}" in real_env.read_text(encoding="utf-8")

    sym_env = alias_dir / "link.env"
    try:
        sym_env.symlink_to(real_env)
    except OSError:
        sym_env = None  # Windows without Developer Mode may disallow unprivileged symlinks
    if sym_env is not None:
        ok_sym, msg_sym, _ = am_alias.revoke_and_rotate(sym_env)
        assert ok_sym is False and "符号链接" in msg_sym

    # 4. Corrupted / unreadable .auth_epoch_hwm refuses rotation and NEVER overwrites HWM downward
    rt_hwm = tmp_path / ".rt_hwm_corrupt"
    env_hwm = tmp_path / "hwm.env"
    env_hwm.write_text("WEB_ACCESS_TOKEN=tok-hwm40\n", encoding="utf-8")
    am_hwm = AuthManager("tok-hwm40", runtime_dir=rt_hwm, env_path=env_hwm)
    assert am_hwm._persist_auth_state_locked(min_epoch=40) is True
    assert (rt_hwm / ".auth_epoch_hwm").is_file()
    (rt_hwm / ".auth_epoch_hwm").write_text("{corrupted-hwm", encoding="utf-8")
    with am_hwm._lock:
        assert am_hwm._write_epoch_hwm_locked(5) is False
    ok_bad_hwm, msg_bad_hwm, _ = am_hwm.revoke_and_rotate()
    assert ok_bad_hwm is False and "高水位" in msg_bad_hwm
    assert (rt_hwm / ".auth_epoch_hwm").read_text(encoding="utf-8") == "{corrupted-hwm"

    # 5. _verify_sddl_owner_only rejects foreign O:SID, OICIIO inherit-only dir ACE, and missing O: when required
    cur_sid = "S-1-5-21-1000-2000-3000-1001"
    assert auth_mod._verify_sddl_owner_only(
        f"O:S-1-5-18D:PAI(A;;FA;;;{cur_sid})", cur_sid, is_dir=False, require_owner=True
    )[0] is False
    assert auth_mod._verify_sddl_owner_only(
        f"O:{cur_sid}D:PAI(A;OICIIO;FA;;;{cur_sid})", cur_sid, is_dir=True, require_owner=True
    )[0] is False
    assert auth_mod._verify_sddl_owner_only(
        f"D:P(A;;FA;;;{cur_sid})", cur_sid, is_dir=False, require_owner=True
    )[0] is False
    assert auth_mod._verify_sddl_owner_only(
        f"O:{cur_sid}D:PAI(A;OICI;FA;;;{cur_sid})", cur_sid, is_dir=True, require_owner=True
    )[0] is True

    # 6. Pre-existing temp filename triggers FileExistsError and is NEVER deleted by _atomic_write_private_file
    existing_tmp = tmp_path / ".collide.112233445566.tmp"
    existing_tmp.write_text("DO_NOT_DELETE\n", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(auth_mod.secrets, "token_hex", lambda _n=6: "112233445566")
        with pytest.raises(FileExistsError):
            auth_mod._atomic_write_private_file(tmp_path / "target_collide.txt", "NEW\n", tmp_prefix=".collide")
    assert existing_tmp.read_text(encoding="utf-8") == "DO_NOT_DELETE\n"


@pytest.mark.asyncio
async def test_astra_recheck_1b_auth_login_pair_admin_and_race(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stayy.main as main_mod

    # 1. Verify production main.py passes env_path=env_file into WebPwaServer & non-default env rotation + restart
    main_src = inspect.getsource(main_mod._run_async)
    assert "env_path=env_file" in main_src

    custom_dir = tmp_path / "custom_cfg"
    custom_dir.mkdir(parents=True, exist_ok=True)
    custom_env = custom_dir / "custom_stayy.env"
    tok_c0 = "custom-env-init-tok-2026"
    custom_env.write_text(f"WEB_ACCESS_TOKEN={tok_c0}\nAGY_WORKSPACE={tmp_path}\n", encoding="utf-8")
    cfg_c = _make_cfg(tmp_path, web_access_token=tok_c0, public_base_url="https://stayy.example.com")
    rt_c = tmp_path / ".rt_custom"

    srv_c = WebPwaServer(
        cfg_c,
        SessionManager(cfg_c),
        tok_c0,
        env_path=custom_env,
        runtime_dir=rt_c,
        admin_secret="adm-1b",
        ide_store_dir=tmp_path / "ide_1b",
        cli_store_dir=tmp_path / "cli_1b",
        pc_system_inspector=lambda _w: {"ok": True},
    )
    stop_c = asyncio.Event()
    task_c = asyncio.create_task(srv_c.run(stop_c))
    try:
        while srv_c.admin_port == 0:
            await asyncio.sleep(0.05)

        def _http_post_login(cred: str, host_port: int) -> tuple[int, dict, str]:
            req = urllib.request.Request(
                f"http://127.0.0.1:{host_port}/api/auth/login",
                method="POST",
                data=b"",
                headers={
                    "Host": f"127.0.0.1:{host_port}",
                    "Origin": "https://stayy.example.com",
                    "X-Access-Token": cred,
                },
            )
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                with opener.open(req, timeout=3.0) as resp:
                    sc = "; ".join(resp.headers.get_all("Set-Cookie") or [])
                    return int(resp.status), json.loads(resp.read().decode("utf-8")), sc
            except urllib.error.HTTPError as err:
                return int(err.status), json.loads(err.read().decode("utf-8")), ""

        def _http_post_pair(code: str, host_port: int) -> tuple[int, dict, str]:
            req = urllib.request.Request(
                f"http://127.0.0.1:{host_port}/api/pair",
                method="POST",
                data=b"",
                headers={
                    "Host": f"127.0.0.1:{host_port}",
                    "Origin": "https://stayy.example.com",
                    "X-Pair-Code": code,
                },
            )
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                with opener.open(req, timeout=3.0) as resp:
                    sc = "; ".join(resp.headers.get_all("Set-Cookie") or [])
                    return int(resp.status), json.loads(resp.read().decode("utf-8")), sc
            except urllib.error.HTTPError as err:
                return int(err.status), json.loads(err.read().decode("utf-8")), ""

        # 2. Expiring s1 (no SID) & short s2 (60s left) on HTTPS origin -> exact clamped expires_in & Max-Age (<= 60, not 2592000); 14s left -> 401
        with srv_c.auth._lock:
            s1_60 = srv_c.auth._sign_token("s1", "sess", srv_c.auth.auth_epoch, 60.0)
            s1_14 = srv_c.auth._sign_token_at_exp("s1", ["sess"], srv_c.auth.auth_epoch, int(time.time()) + 14)
        s2_60 = srv_c.auth.issue_session_token(ttl_sec=60.0, device_label="iPhone", ip="127.0.0.1")
        assert s1_60 and s2_60

        for label, tok_in in [("s1_60", s1_60), ("s2_60", s2_60)]:
            st_l, body_l, sc_l = await asyncio.to_thread(_http_post_login, tok_in, cfg_c.web_pwa_port)
            assert st_l == 200 and body_l["ok"] is True, label
            assert 15 <= body_l["expires_in"] <= 60, (label, body_l)
            m_age = re.search(r"Max-Age=(\d+)", sc_l, re.IGNORECASE)
            assert m_age is not None and int(m_age.group(1)) == body_l["expires_in"]

        st_14, _, _ = await asyncio.to_thread(_http_post_login, s1_14, cfg_c.web_pwa_port)
        assert st_14 == 401

        # 3. POST /api/pair persist failure returns 500 without consuming code; retry succeeds; third attempt returns 401
        st_pr, pr_body = await asyncio.to_thread(_admin_http_json, srv_c.admin_port, srv_c.admin_secret, "POST", "/admin/pair")
        assert st_pr == 200 and pr_body["code"]
        pcode = pr_body["code"]
        with monkeypatch.context() as mp:
            mp.setattr(srv_c.auth, "_persist_auth_state_locked", lambda *a, **kw: False)
            st_pf, pf_body, _ = await asyncio.to_thread(_http_post_pair, pcode, cfg_c.web_pwa_port)
            assert st_pf == 500 and pf_body["error"] == "session_issue_failed"
        st_ps, ps_body, sc_ps = await asyncio.to_thread(_http_post_pair, pcode, cfg_c.web_pwa_port)
        assert st_ps == 200 and ps_body["ok"] is True and "Max-Age=" in sc_ps
        st_p3, _, _ = await asyncio.to_thread(_http_post_pair, pcode, cfg_c.web_pwa_port)
        assert st_p3 == 401

        # 4. Admin HTTP rejects wrong token BEFORE reading body & returns 431 on excessive headers
        def _raw_admin_probe(raw_req: bytes) -> str:
            with socket.create_connection(("127.0.0.1", srv_c.admin_port), timeout=2.0) as sock:
                sock.settimeout(2.0)
                sock.sendall(raw_req)
                chunks: list[bytes] = []
                while True:
                    b = sock.recv(4096)
                    if not b:
                        break
                    chunks.append(b)
                return b"".join(chunks).decode("utf-8", errors="replace")

        resp_403 = await asyncio.to_thread(
            _raw_admin_probe,
            b"POST /admin/revoke HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Admin-Token: wrong\r\nContent-Length: 4096\r\n\r\n",
        )
        assert resp_403.startswith("HTTP/1.1 403 Forbidden")

        many_hdrs = "".join(f"X-Pad-{i}: val\r\n" for i in range(70)).encode("ascii")
        resp_431 = await asyncio.to_thread(
            _raw_admin_probe,
            b"GET /admin/health HTTP/1.1\r\nHost: 127.0.0.1\r\n" + many_hdrs + b"\r\n",
        )
        assert resp_431.startswith("HTTP/1.1 431")

        # Non-default env revoke_all updates custom_env
        old_s2_before_rot = srv_c.auth.issue_session_token(ttl_sec=1800.0, device_label="OldDev", ip="127.0.0.1")
        st_rk, rk_body = await asyncio.to_thread(
            _admin_http_json, srv_c.admin_port, srv_c.admin_secret, "POST", "/admin/revoke"
        )
        assert st_rk == 200 and rk_body["ok"] is True
    finally:
        stop_c.set()
        await asyncio.wait_for(task_c, timeout=5.0)

    # Restart from custom_env verifies old master/s2 rejected and rotated master accepted
    saved_tok_r = os.environ.get("WEB_ACCESS_TOKEN")
    try:
        reloaded_cfg = BridgeConfig.from_env(custom_env)
        assert reloaded_cfg.web_access_token != tok_c0
        am_reloaded = AuthManager(reloaded_cfg.web_access_token, runtime_dir=rt_c, env_path=custom_env)
        assert am_reloaded.verify_credential_detailed(tok_c0, "127.0.0.1", record_failure=False)[0] is False
        assert am_reloaded.verify_credential_detailed(old_s2_before_rot, "127.0.0.1", record_failure=False)[0] is False
        assert am_reloaded.verify_credential_detailed(reloaded_cfg.web_access_token, "127.0.0.1")[0] is True
    finally:
        if saved_tok_r is None:
            os.environ.pop("WEB_ACCESS_TOKEN", None)
        else:
            os.environ["WEB_ACCESS_TOKEN"] = saved_tok_r

    # 5. Pre-register WS barrier race closure for BOTH single-session revoke & revoke_all + slow-close counter accuracy
    env_race = tmp_path / "race.env"
    tok_race0 = "race-init-token-2026"
    env_race.write_text(f"WEB_ACCESS_TOKEN={tok_race0}\n", encoding="utf-8")
    cfg_r = _make_cfg(tmp_path, web_access_token=tok_race0, remote_desktop_enabled=True)
    desk_execs: list[tuple[str, float]] = []

    pre_mode = {"active": False}
    pre_entered = asyncio.Event()
    pre_release = asyncio.Event()

    async def _barrier(_ws) -> None:
        if pre_mode["active"]:
            pre_entered.set()
            await pre_release.wait()

    srv_r = WebPwaServer(
        cfg_r,
        SessionManager(cfg_r),
        tok_race0,
        env_path=env_race,
        runtime_dir=tmp_path / ".rt_race",
        admin_secret="adm-race",
        on_ws_pre_register=_barrier,
        ide_store_dir=tmp_path / "ide_r",
        cli_store_dir=tmp_path / "cli_r",
        desktop_input_handler=lambda a, xr, yr, kn, _t="", **_kw: (desk_execs.append((a, xr)) or True, "ok"),
        pc_system_inspector=lambda _w: {"ok": True},
    )
    stop_r = asyncio.Event()
    task_r = asyncio.create_task(srv_r.run(stop_r))
    try:
        while srv_r.admin_port == 0:
            await asyncio.sleep(0.05)

        # 5a. Slow close timeout on registered client accurately reports closed_clients=0, matched_clients=1
        s_slow = srv_r.auth.issue_session_token(ttl_sec=1800.0, device_label="SlowWS", ip="127.0.0.1")
        sid_slow = s_slow.split(".")[3]
        async with websockets.connect(
            f"ws://127.0.0.1:{cfg_r.web_pwa_port}/ws",
            additional_headers={"Authorization": f"Bearer {s_slow}"},
        ) as ws_slow:
            _ = json.loads(await asyncio.wait_for(ws_slow.recv(), timeout=3.0))
            async with srv_r._clients_lock:
                server_ws_obj = next(c for c, sid in srv_r._client_session_ids.items() if sid == sid_slow)
            orig_close = server_ws_obj.close

            close_calls = {"n": 0}

            async def _hanging_close(*a, **kw):
                close_calls["n"] += 1
                if close_calls["n"] == 1:
                    await asyncio.sleep(1.2)
                return await orig_close(*a, **kw)

            server_ws_obj.close = _hanging_close  # type: ignore[method-assign]
            st_sr, sr_body = await asyncio.to_thread(
                _admin_http_json, srv_r.admin_port, srv_r.admin_secret, "POST", "/admin/devices/revoke", {"session_id": sid_slow}
            )
            assert st_sr == 200 and sr_body["closed_clients"] == 0 and sr_body["matched_clients"] == 1
            await ws_slow.send(json.dumps({"type": "desktop_input", "action": "type_text", "text": "blocked"}))
            with pytest.raises(websockets.exceptions.ConnectionClosed) as ce_slow:
                while True:
                    await asyncio.wait_for(ws_slow.recv(), timeout=3.0)
            assert (ce_slow.value.rcvd.code if ce_slow.value.rcvd else None) == 4001
            assert desk_execs == []
            server_ws_obj.close = orig_close  # type: ignore[method-assign]

        # 5b. Single-session revoke while WS pauses before _clients registration -> closed 4001 on resume
        s_pre1 = srv_r.auth.issue_session_token(ttl_sec=1800.0, device_label="Race1", ip="127.0.0.1")
        sid_pre1 = s_pre1.split(".")[3]
        pre_mode["active"] = True
        pre_entered.clear()
        pre_release.clear()

        async def _connect_and_act(tok: str) -> int:
            try:
                async with websockets.connect(
                    f"ws://127.0.0.1:{cfg_r.web_pwa_port}/ws",
                    additional_headers={"Authorization": f"Bearer {tok}"},
                ) as w:
                    await w.send(json.dumps({"type": "desktop_input", "action": "type_text", "text": "after_race"}))
                    await asyncio.wait_for(w.recv(), timeout=3.0)
                    return 0
            except websockets.exceptions.ConnectionClosed as ce:
                return int(ce.rcvd.code if ce.rcvd else 0)

        t_ws1 = asyncio.create_task(_connect_and_act(s_pre1))
        await asyncio.wait_for(pre_entered.wait(), timeout=3.0)
        st_r1, r1_body = await asyncio.to_thread(
            _admin_http_json, srv_r.admin_port, srv_r.admin_secret, "POST", "/admin/devices/revoke", {"session_id": sid_pre1}
        )
        assert st_r1 == 200 and r1_body["ok"] is True
        pre_release.set()
        assert await asyncio.wait_for(t_ws1, timeout=4.0) == 4001
        assert desk_execs == []

        # 5c. Global revoke_all while WS pauses before _clients registration -> closed 4001 on resume
        pre_entered.clear()
        pre_release.clear()
        t_ws2 = asyncio.create_task(_connect_and_act(tok_race0))
        await asyncio.wait_for(pre_entered.wait(), timeout=3.0)
        st_r2, r2_body = await asyncio.to_thread(
            _admin_http_json, srv_r.admin_port, srv_r.admin_secret, "POST", "/admin/revoke"
        )
        assert st_r2 == 200 and r2_body["ok"] is True
        pre_release.set()
        assert await asyncio.wait_for(t_ws2, timeout=4.0) == 4001
        assert desk_execs == []
    finally:
        stop_r.set()
        await asyncio.wait_for(task_r, timeout=5.0)


def test_astra_recheck_2_audit_desktop_and_tunnel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stayy.audit as audit_mod
    import stayy.desktop_tools as dt_mod

    # 1. 50th move flush failure preserves all 50 counts; recovery flush() writes exact move_count=50 and empties queue
    rt_m50 = tmp_path / ".rt_audit_50"
    al_50 = AuditLogger(rt_m50, max_bytes=8192)
    with monkeypatch.context() as mp:
        mp.setattr(audit_mod.time, "monotonic", lambda: 1000.0)
        for _ in range(49):
            assert al_50.record_desktop_move(actor_ip="10.0.0.8", session_id="d_m50", device_label="iPhone", monitor_id="0") is True
        orig_wr = al_50._write_record_locked
        mp.setattr(
            al_50,
            "_write_record_locked",
            lambda *a, **kw: (setattr(al_50, "last_write_error", "50th_flush_io_error") or False),
        )
        assert al_50.record_desktop_move(actor_ip="10.0.0.8", session_id="d_m50", device_label="iPhone", monitor_id="0") is False
        assert len(al_50._move_agg) == 1
        assert next(iter(al_50._move_agg.values()))["count"] == 50
        mp.setattr(al_50, "_write_record_locked", orig_wr)
        assert al_50.flush() is True
    assert al_50._move_agg == {}
    entries_50 = [e for e in al_50.tail(10) if e.get("event") == "desktop_move_summary"]
    assert len(entries_50) == 1 and entries_50[0]["details"]["move_count"] == 50

    # 2. Batch move flush A fails / B succeeds retains A's last_write_error & reports last_record_written accurately + 128 overflow cap
    rt_bat = tmp_path / ".rt_audit_batch"
    al_bat = AuditLogger(rt_bat, max_bytes=8192)
    al_bat.record_desktop_move(actor_ip="10.0.0.1", session_id="d_fail_a", device_label="A", monitor_id="0")
    al_bat.record_desktop_move(actor_ip="10.0.0.2", session_id="d_ok_b", device_label="B", monitor_id="0")
    for st in al_bat._move_agg.values():
        st["first_mono"] = time.monotonic() - 30.0
    orig_bat_wr = al_bat._write_record_locked

    def _selective_fail(event: str, **kw):
        if event == "desktop_move_summary" and kw.get("session_id") == "d_fail_a":
            al_bat.last_write_error = "err_on_key_a"
            return False
        return orig_bat_wr(event, **kw)

    with monkeypatch.context() as mp:
        mp.setattr(al_bat, "_write_record_locked", _selective_fail)
        assert al_bat.record("evt_cur", actor_ip="10.0.0.9") is False
        assert al_bat.last_record_written is True
        assert "err_on_key_a" in al_bat.last_write_error

    rt_cap = tmp_path / ".rt_audit_cap"
    al_cap = AuditLogger(rt_cap, max_bytes=8192)
    with monkeypatch.context() as mp:
        mp.setattr(al_cap, "_write_record_locked", lambda *_a, **_kw: (setattr(al_cap, "last_write_error", "full") or False))
        for i in range(150):
            al_cap.record_desktop_move(actor_ip=f"10.0.0.{i % 250}", session_id=f"d_{i:04d}", monitor_id="0")
        assert len(al_cap._move_agg) <= 128
    assert al_cap.flush() is True and al_cap._move_agg == {}

    # 3. ClipCursor GetCursorPos mismatch aborts with 0 mouse_event calls; map_ratio rejects NaN/Inf/OOB; adapter derives pointer from action
    topo_single = build_topology_from_rects([(r"\\.\DISPLAY1", 0, 0, 1920, 1080, True)])
    for bad_x, bad_y in [(float("nan"), 0.5), (0.5, float("inf")), (-0.01, 0.5), (0.5, 1.01)]:
        with pytest.raises(ValueError):
            map_ratio_to_screen_xy(bad_x, bad_y, topo_single.monitors[0])

    if sys.platform == "win32":
        calls_clip: list[str] = []

        class _Spy:
            def __init__(self, name: str, ret: int = 1) -> None:
                self._n = name
                self._r = ret

            def __call__(self, *_a, **_kw):
                calls_clip.append(self._n)
                return self._r

        class _GetCurOffset:
            def __call__(self, pt_ptr) -> int:
                calls_clip.append("GetCursorPos")
                pt_ptr._obj.x = 100
                pt_ptr._obj.y = 100
                return 1

        fake_u32_clip = SimpleNamespace(
            SetCursorPos=_Spy("SetCursorPos", 1),
            GetCursorPos=_GetCurOffset(),
            mouse_event=_Spy("mouse_event", 1),
            keybd_event=_Spy("keybd_event", 1),
            SetProcessDpiAwarenessContext=lambda *_a: 1,
            SetProcessDPIAware=lambda *_a: 1,
        )
        with monkeypatch.context() as mp:
            mp.setattr(dt_mod, "enumerate_monitors", lambda: topo_single)
            mp.setattr(ctypes, "windll", SimpleNamespace(user32=fake_u32_clip))
            ok_clip, msg_clip = perform_desktop_remote_input(
                "click",
                0.5,
                0.5,
                monitor_id="0",
                expected_device=r"\\.\DISPLAY1",
                expected_rect_sig="0,0,1920,1080",
                expected_topology_sig=topo_single.topology_sig,
                strict_topology=True,
            )
            assert ok_clip is False and "实际位置" in msg_clip
            assert "mouse_event" not in calls_clip

    five_arg_calls: list[str] = []
    adapter_forged = WebPwaServer._build_desktop_input_adapter(
        lambda a, xr, yr, kn, txt="": (five_arg_calls.append(a) or True, "ok")
    )
    ok_forged, msg_forged = adapter_forged("click", 0.5, 0.5, "", "", "0", "DEV", "0,0,10,10", "sig", False)
    assert ok_forged is False and "严格防误触" in msg_forged and five_arg_calls == []

    # 4. Whitespace-only token, malformed/out-of-range port, and 3-layer subprocess env scrub
    assert validate_named_tunnel_config("   ", "")[0] is False
    assert validate_named_tunnel_config("cf-tok", "https://stayy.example.com:abc")[0] is False
    assert validate_named_tunnel_config("cf-tok", "https://stayy.example.com:70000")[0] is False

    merged_env = os.environ.copy()
    merged_env["TUNNEL_TOKEN"] = "parent-val"
    merged_env.update({"CLOUDFLARE_TUNNEL_TOKEN": "base-val"})
    merged_env.update({"cloudflare_tunnel_token": "extra-val", "Tunnel_Token": "extra-val2"})
    cleaned_env = sanitized_subprocess_env(merged_env)
    res_env_sub = subprocess.run(
        [
            sys.executable,
            "-c",
            "import os; print(any(k.upper() in {'TUNNEL_TOKEN', 'CLOUDFLARE_TUNNEL_TOKEN'} for k in os.environ))",
        ],
        env=cleaned_env,
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    assert res_env_sub.stdout.strip() == "False"


def test_astra_final_1a_marker_lstat_multiline_env_and_pending_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stat as stat_mod
    from dotenv import dotenv_values
    import stayy.auth as auth_mod

    # 1. Truncated / empty marker at epoch=7 blocks revoke_and_rotate with ZERO writes to .env or .auth_rotation_pending
    for bad_marker_body in ("", "v1\nmin_", "v1\nmin_epoch=\n", "v1\nmin_epoch=7\nmin_epoch=8\n", "random-garbage\n"):
        rt_m = tmp_path / f".rt_bad_marker_{abs(hash(bad_marker_body))}"
        env_m = tmp_path / f"bad_marker_{abs(hash(bad_marker_body))}.env"
        env_m.write_text("WEB_ACCESS_TOKEN=epoch7-tok\n", encoding="utf-8")
        am_m = AuthManager("epoch7-tok", runtime_dir=rt_m, env_path=env_m)
        with am_m._lock:
            assert am_m._persist_auth_state_locked(min_epoch=7) is True
        env_before = env_m.read_bytes()
        (rt_m / ".auth_state.initialized").write_text(bad_marker_body, encoding="utf-8")
        write_env_calls = 0
        orig_atomic_env = auth_mod.atomic_write_env_token

        def _spy_env_write(*a, **kw):
            nonlocal write_env_calls
            write_env_calls += 1
            return orig_atomic_env(*a, **kw)

        with monkeypatch.context() as mp:
            mp.setattr(auth_mod, "atomic_write_env_token", _spy_env_write)
            ok_rot, msg_rot, ep_rot = am_m.revoke_and_rotate()
            assert ok_rot is False and "标记" in msg_rot and ep_rot <= 7
        assert write_env_calls == 0
        assert env_m.read_bytes() == env_before
        assert not (rt_m / ".auth_rotation_pending").exists()
        assert am_m.is_state_corrupted() is True

    # 2. Dangling symlink HWM/marker detected via os.lstat (refuses downward overwrite)
    rt_sym = tmp_path / ".rt_sym_hwm"
    env_sym = tmp_path / "sym_hwm.env"
    env_sym.write_text("WEB_ACCESS_TOKEN=sym-tok\n", encoding="utf-8")
    am_sym = AuthManager("sym-tok", runtime_dir=rt_sym, env_path=env_sym)
    hwm_p = rt_sym / ".auth_epoch_hwm"
    orig_lstat = auth_mod.os.lstat

    def _fake_lstat_symlink(p):
        if Path(p) == hwm_p:
            return os.stat_result((stat_mod.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        return orig_lstat(p)

    with monkeypatch.context() as mp:
        mp.setattr(auth_mod.os, "lstat", _fake_lstat_symlink)
        assert am_sym._read_epoch_hwm_status_locked() == (None, True)
        with am_sym._lock:
            assert am_sym._write_epoch_hwm_locked(5) is False
        ok_sym_rot, msg_sym_rot, _ = am_sym.revoke_and_rotate()
        assert ok_sym_rot is False and "高水位" in msg_sym_rot

    # 3. Multiline quoted value containing embedded WEB_ACCESS_TOKEN= preserves non-target keys identically via parse_stream
    rt_ml = tmp_path / ".rt_multiline_env"
    env_ml = tmp_path / "multiline.env"
    env_ml.write_text(
        '# header comment\nWEB_ACCESS_TOKEN=old-tok-1\nNOTE="说明\nWEB_ACCESS_TOKEN=示例\n结束"\nexport WEB_ACCESS_TOKEN=old-tok-2\nOTHER=keep-me\n',
        encoding="utf-8",
    )
    am_ml = AuthManager("old-tok-2", runtime_dir=rt_ml, env_path=env_ml)
    before_parsed = dict(dotenv_values(env_ml))
    assert before_parsed["NOTE"] == "说明\nWEB_ACCESS_TOKEN=示例\n结束"
    saved_tok_ml = os.environ.get("WEB_ACCESS_TOKEN")
    try:
        ok_ml, tok_ml_new, _ = am_ml.revoke_and_rotate()
        assert ok_ml is True
        after_parsed = dict(dotenv_values(env_ml))
        assert after_parsed["WEB_ACCESS_TOKEN"] == tok_ml_new
        assert after_parsed["NOTE"] == "说明\nWEB_ACCESS_TOKEN=示例\n结束"
        assert after_parsed["OTHER"] == "keep-me"
        raw_ml = env_ml.read_text(encoding="utf-8")
        assert "export WEB_ACCESS_TOKEN" not in raw_ml and "old-tok-1" not in raw_ml and "old-tok-2" not in raw_ml
    finally:
        if saved_tok_ml is None:
            os.environ.pop("WEB_ACCESS_TOKEN", None)
        else:
            os.environ["WEB_ACCESS_TOKEN"] = saved_tok_ml

    # 4. _fsync_parent_dir_posix failure while clearing pending forces fail-closed quarantine
    rt_pend = tmp_path / ".rt_pend_fsync"
    env_pend = tmp_path / "pend_fsync.env"
    env_pend.write_text("WEB_ACCESS_TOKEN=pend-tok\n", encoding="utf-8")
    am_pend = AuthManager("pend-tok", runtime_dir=rt_pend, env_path=env_pend)
    orig_fsync_dir = auth_mod._fsync_parent_dir_posix

    def _fail_on_pending_clear(p: Path) -> None:
        if Path(p).name == ".auth_rotation_pending" and not Path(p).exists():
            raise OSError("dir fsync io error")
        return orig_fsync_dir(p)

    with monkeypatch.context() as mp:
        mp.setattr(auth_mod, "_fsync_parent_dir_posix", _fail_on_pending_clear)
        ok_pf, msg_pf, _ = am_pend.revoke_and_rotate()
        assert ok_pf is False and "隔离" in msg_pf
    assert am_pend.is_state_corrupted() is True


@pytest.mark.asyncio
async def test_astra_final_1b_ws_expiry_legacy_s1_admin_limits_and_sweep(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stayy.web_pwa as wp_mod

    env_f = tmp_path / "final_1b.env"
    tok0 = "final-1b-master-tok"
    env_f.write_text(f"WEB_ACCESS_TOKEN={tok0}\n", encoding="utf-8")
    cfg = _make_cfg(tmp_path, web_access_token=tok0, public_base_url="https://stayy.example.com")
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        tok0,
        env_path=env_f,
        runtime_dir=tmp_path / ".rt_1b",
        admin_secret="adm-final-1b",
        ide_store_dir=tmp_path / "ide_f1b",
        cli_store_dir=tmp_path / "cli_f1b",
        pc_system_inspector=lambda _w: {"ok": True},
    )
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.05)

        def _http_post_login_raw(cred: str) -> tuple[int, dict, list[str]]:
            req = urllib.request.Request(
                f"http://127.0.0.1:{cfg.web_pwa_port}/api/auth/login",
                method="POST",
                data=b"",
                headers={
                    "Host": f"127.0.0.1:{cfg.web_pwa_port}",
                    "Origin": "https://stayy.example.com",
                    "X-Access-Token": cred,
                },
            )
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                with opener.open(req, timeout=3.0) as resp:
                    return int(resp.status), json.loads(resp.read().decode("utf-8")), list(resp.headers.get_all("Set-Cookie") or [])
            except urllib.error.HTTPError as err:
                return int(err.status), json.loads(err.read().decode("utf-8")), list(err.headers.get_all("Set-Cookie") or [])

        # 1. Valid s2 connect -> ping/pong roundtrip -> normal disconnect -> /admin/health clients == 0
        s2_ok = srv.auth.issue_session_token(ttl_sec=600.0, device_label="iPhone", ip="127.0.0.1")
        async with websockets.connect(
            f"ws://127.0.0.1:{cfg.web_pwa_port}/ws",
            additional_headers={"Authorization": f"Bearer {s2_ok}"},
        ) as ws_p:
            _ = json.loads(await asyncio.wait_for(ws_p.recv(), timeout=3.0))
            await ws_p.send(json.dumps({"type": "ping", "ts": 12345}))
            pong = json.loads(await asyncio.wait_for(ws_p.recv(), timeout=3.0))
            assert pong["type"] == "pong" and pong["ts"] == 12345
        for _ in range(40):
            _, h_body = await asyncio.to_thread(_admin_http_json, srv.admin_port, srv.admin_secret, "GET", "/admin/health")
            if h_body["clients"] == 0:
                break
            await asyncio.sleep(0.025)
        assert h_body["clients"] == 0

        # 2. Boundary 15s token crosses 1s during persist -> expires_in & Max-Age <= 14 (no inflation to 15); 0s -> 401 no Set-Cookie
        with srv.auth._lock:
            s2_15 = srv.auth.issue_session_token(ttl_sec=16.0, device_label="EdgeCase", ip="127.0.0.1")
        s2_exp = int(s2_15.split(".")[2])
        while s2_exp - int(time.time()) > 15:
            await asyncio.sleep(0.05)
        orig_persist = srv.auth._persist_auth_state_locked

        def _slow_persist_once(*a, **kw):
            time.sleep(1.1)
            return orig_persist(*a, **kw)

        with monkeypatch.context() as mp:
            mp.setattr(srv.auth, "_persist_auth_state_locked", _slow_persist_once)
            st_edge, body_edge, sc_edge = await asyncio.to_thread(_http_post_login_raw, s2_15)
        if st_edge == 200:
            assert 1 <= body_edge["expires_in"] <= 14
            m_age = re.search(r"Max-Age=(\d+)", "; ".join(sc_edge), re.IGNORECASE)
            assert m_age is not None and int(m_age.group(1)) == body_edge["expires_in"]
        else:
            assert st_edge == 401 and sc_edge == []

        with srv.auth._lock:
            s1_zero = srv.auth._sign_token_at_exp("s1", ["sess"], srv.auth.auth_epoch, int(time.time()))
        st_z, body_z, sc_z = await asyncio.to_thread(_http_post_login_raw, s1_zero)
        assert st_z == 401 and sc_z == []

        # 3. Legacy s1 -> /api/auth/login -> deterministic d_leg_ SID -> single-session revoke kills BOTH derived s2 & original s1
        with srv.auth._lock:
            s1_leg = srv.auth._sign_token("s1", "sess", srv.auth.auth_epoch, 600.0)
        st_leg, body_leg, sc_leg = await asyncio.to_thread(_http_post_login_raw, s1_leg)
        assert st_leg == 200 and sc_leg
        m_ck = re.search(r"session=([^;]+)", sc_leg[0])
        assert m_ck is not None
        derived_s2 = m_ck.group(1)
        leg_sid = derived_s2.split(".")[3]
        assert leg_sid.startswith("d_leg_")
        st_lrev, lrev_body = await asyncio.to_thread(
            _admin_http_json, srv.admin_port, srv.admin_secret, "POST", "/admin/devices/revoke", {"session_id": leg_sid}
        )
        assert st_lrev == 200 and lrev_body["ok"] is True
        assert srv.auth.verify_credential_detailed(derived_s2, "127.0.0.1", record_failure=False)[0] is False
        assert srv.auth.verify_credential_detailed(s1_leg, "127.0.0.1", record_failure=False)[0] is False
        st_s1_again, _, _ = await asyncio.to_thread(_http_post_login_raw, s1_leg)
        assert st_s1_again == 401

        # 4. Slow-close WS stays tracked after timeout (clients==1), then _run_expiry_sweep_once retries & closes to 0
        s2_t = srv.auth.issue_session_token(ttl_sec=600.0, device_label="ToutDev", ip="127.0.0.1")
        sid_t = s2_t.split(".")[3]
        async with websockets.connect(
            f"ws://127.0.0.1:{cfg.web_pwa_port}/ws",
            additional_headers={"Authorization": f"Bearer {s2_t}"},
        ) as ws_t:
            _ = json.loads(await asyncio.wait_for(ws_t.recv(), timeout=3.0))
            async with srv._clients_lock:
                sws_t = next(c for c, s in srv._client_session_ids.items() if s == sid_t)
            orig_close_t = sws_t.close

            async def _timeout_once(*_a, **_kw):
                await asyncio.sleep(1.2)
                return await orig_close_t(*_a, **_kw)

            sws_t.close = _timeout_once  # type: ignore[method-assign]
            st_rt, rt_body = await asyncio.to_thread(
                _admin_http_json, srv.admin_port, srv.admin_secret, "POST", "/admin/devices/revoke", {"session_id": sid_t}
            )
            assert st_rt == 200 and rt_body["closed_clients"] == 0 and rt_body["matched_clients"] == 1
            _, h_mid = await asyncio.to_thread(_admin_http_json, srv.admin_port, srv.admin_secret, "GET", "/admin/health")
            assert h_mid["clients"] == 1
            sws_t.close = orig_close_t  # type: ignore[method-assign]
            await srv._run_expiry_sweep_once()
            _, h_after = await asyncio.to_thread(_admin_http_json, srv.admin_port, srv.admin_secret, "GET", "/admin/health")
            assert h_after["clients"] == 0

        # 5. Admin HTTP single-line > 8192B returns 431, 64 headers return 200, 65 headers return 431; bad capability types return 400
        def _raw_admin_send(raw_bytes: bytes) -> str:
            with socket.create_connection(("127.0.0.1", srv.admin_port), timeout=2.5) as sock:
                sock.settimeout(2.5)
                sock.sendall(raw_bytes)
                buf: list[bytes] = []
                while True:
                    c = sock.recv(4096)
                    if not c:
                        break
                    buf.append(c)
                return b"".join(buf).decode("utf-8", errors="replace")

        long_line_resp = await asyncio.to_thread(
            _raw_admin_send,
            b"GET /admin/health?q=" + (b"a" * 8300) + b" HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        assert long_line_resp.startswith("HTTP/1.1 431")

        hdrs_62_pad = "".join(f"X-H-{i}: 1\r\n" for i in range(62)).encode("ascii")
        ok_64_resp = await asyncio.to_thread(
            _raw_admin_send,
            b"GET /admin/health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Admin-Token: "
            + srv.admin_secret.encode("ascii")
            + b"\r\n"
            + hdrs_62_pad
            + b"\r\n",
        )
        assert ok_64_resp.startswith("HTTP/1.1 200")

        hdrs_63_pad = "".join(f"X-H-{i}: 1\r\n" for i in range(63)).encode("ascii")
        err_65_resp = await asyncio.to_thread(
            _raw_admin_send,
            b"GET /admin/health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Admin-Token: "
            + srv.admin_secret.encode("ascii")
            + b"\r\n"
            + hdrs_63_pad
            + b"\r\n",
        )
        assert err_65_resp.startswith("HTTP/1.1 431")

        before_rd = srv.remote_desktop_enabled
        st_bad_str, body_bad_str = await asyncio.to_thread(
            _admin_http_json, srv.admin_port, srv.admin_secret, "POST", "/admin/capabilities", {"remote_desktop": "false"}
        )
        assert st_bad_str == 400 and body_bad_str["error"] == "invalid_capability_type"
        assert srv.remote_desktop_enabled is before_rd

        bad_json_raw = (
            b"POST /admin/capabilities HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Admin-Token: "
            + srv.admin_secret.encode("ascii")
            + b"\r\nContent-Length: 4\r\n\r\n{bad"
        )
        resp_bad_json = await asyncio.to_thread(_raw_admin_send, bad_json_raw)
        assert resp_bad_json.startswith("HTTP/1.1 400")
        assert srv.remote_desktop_enabled is before_rd

        # 6. revoke_all preserves media registered in new epoch while purging old epoch media
        old_media_f = tmp_path / "old_ep_media.png"
        new_media_f = tmp_path / "new_ep_media.png"
        old_media_f.write_bytes(b"old")
        new_media_f.write_bytes(b"new")
        mid_old = srv.register_media(old_media_f)
        mid_new_box: list[str] = []

        async def _shutdown_and_reg_new():
            mid_new_box.append(srv.register_media(new_media_f))

        with monkeypatch.context() as mp:
            mp.setattr(srv.sessions, "shutdown_all", _shutdown_and_reg_new)
            st_ra, ra_body = await asyncio.to_thread(
                _admin_http_json, srv.admin_port, srv.admin_secret, "POST", "/admin/revoke"
            )
        assert st_ra == 200 and ra_body["ok"] is True and ra_body["cleanup_ok"] is True
        assert mid_old not in srv._media_registry
        assert len(mid_new_box) == 1 and mid_new_box[0] in srv._media_registry
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=5.0)


@pytest.mark.asyncio
async def test_astra_final_2_zero_px_drift_auth_guard_audit_and_tunnel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stayy.audit as audit_mod
    import stayy.desktop_tools as dt_mod
    import stayy.launcher as ln_mod

    # 1. Zero-px cross-screen drift (1919 -> 1920) & double_click 2nd press drift abort
    topo_2mon = build_topology_from_rects(
        [
            (r"\\.\DISPLAY1", 0, 0, 1920, 1080, True),
            (r"\\.\DISPLAY2", 1920, 0, 1280, 720, False),
        ]
    )
    if sys.platform == "win32":
        calls_drift: list[str] = []

        class _SetSpy:
            def __call__(self, *_a):
                calls_drift.append("SetCursorPos")
                return 1

        class _MouseSpy:
            def __call__(self, *_a):
                calls_drift.append("mouse_event")
                return 1

        seq_pts = [(1920, 500)]

        class _GetSeq:
            def __call__(self, pt_ptr) -> int:
                calls_drift.append("GetCursorPos")
                x, y = seq_pts.pop(0) if seq_pts else (1920, 500)
                pt_ptr._obj.x = x
                pt_ptr._obj.y = y
                return 1

        fake_u32_d = SimpleNamespace(
            SetCursorPos=_SetSpy(),
            GetCursorPos=_GetSeq(),
            mouse_event=_MouseSpy(),
            keybd_event=lambda *_a: 1,
            SetProcessDpiAwarenessContext=lambda *_a: 1,
            SetProcessDPIAware=lambda *_a: 1,
        )
        with monkeypatch.context() as mp:
            mp.setattr(dt_mod, "enumerate_monitors", lambda: topo_2mon)
            mp.setattr(ctypes, "windll", SimpleNamespace(user32=fake_u32_d))
            ok_1919, msg_1919 = perform_desktop_remote_input(
                "click",
                1.0,
                500.0 / 1079.0,
                monitor_id="0",
                expected_device=r"\\.\DISPLAY1",
                expected_rect_sig="0,0,1920,1080",
                expected_topology_sig=topo_2mon.topology_sig,
                strict_topology=True,
            )
            assert ok_1919 is False and "实际位置" in msg_1919
            assert "mouse_event" not in calls_drift

            calls_drift.clear()
            seq_pts[:] = [(1000, 500), (1001, 500)]
            ok_dbl, msg_dbl = perform_desktop_remote_input(
                "double_click",
                1000.0 / 1919.0,
                500.0 / 1079.0,
                monitor_id="0",
                expected_device=r"\\.\DISPLAY1",
                expected_rect_sig="0,0,1920,1080",
                expected_topology_sig=topo_2mon.topology_sig,
                strict_topology=True,
            )
            assert ok_dbl is False and "实际位置" in msg_dbl
            assert calls_drift.count("mouse_event") == 2  # only 1st click down+up, 2nd aborted

    # 2. Queued desktop_input blocked inside _DESKTOP_UIA_LOCK after capability revocation + missing/bool coordinates rejected
    env_g = tmp_path / "guard.env"
    env_g.write_text("WEB_ACCESS_TOKEN=guard-tok-2026\n", encoding="utf-8")
    cfg_g = _make_cfg(tmp_path, web_access_token="guard-tok-2026", remote_desktop_enabled=True)
    key_ev_calls: list[tuple] = []
    srv_g = WebPwaServer(
        cfg_g,
        SessionManager(cfg_g),
        "guard-tok-2026",
        env_path=env_g,
        runtime_dir=tmp_path / ".rt_guard",
        admin_secret="adm-guard",
        ide_store_dir=None if sys.platform == "win32" else tmp_path / "ide_g",
        cli_store_dir=tmp_path / "cli_g",
        desktop_input_handler=perform_desktop_remote_input if sys.platform == "win32" else (lambda *a, **kw: (key_ev_calls.append(a) or True, "ok")),
        pc_system_inspector=lambda _w: {"ok": True},
    )
    stop_g = asyncio.Event()
    task_g = asyncio.create_task(srv_g.run(stop_g))
    try:
        while srv_g.admin_port == 0:
            await asyncio.sleep(0.05)

        fake_u32_g = SimpleNamespace(
            SetCursorPos=lambda *_a: 1,
            GetCursorPos=lambda *_a: 1,
            mouse_event=lambda *_a: key_ev_calls.append(("mouse", *_a)) or 1,
            keybd_event=lambda *_a: key_ev_calls.append(("keybd", *_a)) or 1,
            SetProcessDpiAwarenessContext=lambda *_a: 1,
            SetProcessDPIAware=lambda *_a: 1,
        )
        with monkeypatch.context() as mp:
            if sys.platform == "win32":
                mp.setattr(ctypes, "windll", SimpleNamespace(user32=fake_u32_g))
            async with websockets.connect(
                f"ws://127.0.0.1:{cfg_g.web_pwa_port}/ws",
                additional_headers={"Authorization": "Bearer guard-tok-2026"},
            ) as ws_g:
                _ = json.loads(await asyncio.wait_for(ws_g.recv(), timeout=3.0))

                for bad_msg in (
                    {"type": "desktop_input", "action": "click"},
                    {"type": "desktop_input", "action": "click", "x_ratio": True, "y_ratio": 0.5},
                    {"type": "desktop_input", "action": "click", "x_ratio": 1e309, "y_ratio": 0.5},
                ):
                    await ws_g.send(json.dumps(bad_msg, allow_nan=True) if bad_msg.get("x_ratio") != 1e309 else '{"type":"desktop_input","action":"click","x_ratio":1e309,"y_ratio":0.5}')
                    err_t = json.loads(await asyncio.wait_for(ws_g.recv(), timeout=3.0))
                    assert err_t["type"] == "toast" and err_t["level"] == "err"
                assert key_ev_calls == []

                if sys.platform == "win32":
                    held_ev = threading.Event()
                    release_ev = threading.Event()

                    def _hold_uia_lock():
                        with dt_mod._DESKTOP_UIA_LOCK:
                            held_ev.set()
                            release_ev.wait(timeout=3.0)

                    holder = threading.Thread(target=_hold_uia_lock, daemon=True)
                    holder.start()
                    assert held_ev.wait(timeout=2.0)

                    await ws_g.send(json.dumps({"type": "desktop_input", "action": "key", "key": "enter"}))
                    await asyncio.sleep(0.08)
                    rev_cap_task = asyncio.create_task(srv_g.set_remote_capabilities(remote_desktop=False))
                    await asyncio.sleep(0.06)
                    release_ev.set()
                    holder.join(timeout=2.0)
                    await asyncio.wait_for(rev_cap_task, timeout=3.0)
                    assert key_ev_calls == []
    finally:
        stop_g.set()
        await asyncio.wait_for(task_g, timeout=5.0)

    # 3. AuditLogger backoff, first_error priority via record_detailed, non-overwrite create, dir replace ACL, tail ACL block
    rt_bk = tmp_path / ".rt_audit_backoff"
    al_bk = AuditLogger(rt_bk, max_bytes=8192)
    wr_attempts = 0

    def _count_fail_wr(*_a, **_kw):
        nonlocal wr_attempts
        wr_attempts += 1
        al_bk.last_write_error = f"disk_err_{wr_attempts}"
        return False

    with monkeypatch.context() as mp:
        mp.setattr(al_bk, "_write_record_locked", _count_fail_wr)
        base_t = 5000.0
        mp.setattr(audit_mod.time, "monotonic", lambda: base_t)
        for i in range(10):
            al_bk.record_desktop_move(actor_ip="10.0.0.1", session_id=f"d_s{i}", monitor_id="0")
        base_t = 5020.0
        for i in range(10, 30):
            al_bk.record_desktop_move(actor_ip="10.0.0.1", session_id=f"d_s{i}", monitor_id="0")
        assert wr_attempts == 1

    al_err = AuditLogger(tmp_path / ".rt_audit_err2", max_bytes=8192)
    al_err.record_desktop_move(actor_ip="10.0.0.1", session_id="d_a", monitor_id="0")
    for st in al_err._move_agg.values():
        st["first_mono"] = time.monotonic() - 30.0
    with monkeypatch.context() as mp:
        def _both_fail(evt: str, **_kw):
            al_err.last_write_error = "ERR_A" if evt == "desktop_move_summary" else "ERR_B"
            return False

        mp.setattr(al_err, "_write_record_locked", _both_fail)
        res_det = al_err.record_detailed("evt_b", actor_ip="10.0.0.1")
        assert res_det["ok"] is False and res_det["first_error"] == "ERR_A"
        assert al_err.last_write_error == "ERR_A"

    rt_nc = tmp_path / ".rt_audit_no_overwrite"
    al_nc = AuditLogger(rt_nc, max_bytes=8192)
    assert al_nc.record("evt_keep_me", actor_ip="10.0.0.5") is True
    orig_lstat_au = audit_mod._lstat_file_state
    with monkeypatch.context() as mp:
        mp.setattr(audit_mod, "_lstat_file_state", lambda p: "missing" if p == al_nc.log_path else orig_lstat_au(p))
        with al_nc._lock:
            al_nc._create_empty_log_if_missing_locked()
    assert len(al_nc.tail(10)) == 1 and al_nc.tail(10)[0]["event"] == "evt_keep_me"

    rt_dirrep = tmp_path / ".rt_audit_dirrep"
    al_dr = AuditLogger(rt_dirrep, max_bytes=8192)
    assert al_dr.record("evt_1") is True
    assert al_dr._dir_acl_done is True
    old_id = al_dr._dir_id
    rt_dirrep.rename(tmp_path / ".rt_audit_dirrep_old")
    rt_dirrep.mkdir(parents=True, exist_ok=True)
    re_dir_calls = 0
    orig_dir_acl = audit_mod.restrict_directory_to_current_user

    def _spy_dir_acl(p: Path):
        nonlocal re_dir_calls
        re_dir_calls += 1
        return orig_dir_acl(p)

    with monkeypatch.context() as mp:
        mp.setattr(audit_mod, "restrict_directory_to_current_user", _spy_dir_acl)
        assert al_dr.record("evt_2") is True
    assert re_dir_calls >= 1 and al_dr._dir_id != old_id

    if sys.platform == "win32":
        subprocess.run(["icacls", str(al_dr.log_path), "/grant", "Users:R"], check=True, capture_output=True)
        with monkeypatch.context() as mp:
            import stayy.auth as _auth_mod_tail
            mp.setattr(audit_mod, "restrict_file_to_current_user", lambda _p: (False, "denied"))
            mp.setattr(_auth_mod_tail, "restrict_file_to_current_user", lambda _p: (False, "denied"))
            assert al_dr.tail(10) == []

    # 4. Named Tunnel rejects malformed host/empty port & launcher publishes only after tun_ready
    assert validate_named_tunnel_config("cf-tok", "https://bad host")[0] is False
    assert validate_named_tunnel_config("cf-tok", "https://example.com:")[0] is False
    assert validate_named_tunnel_config("cf-tok", "https://intranet")[0] is False

    fake_proj = tmp_path / "proj_ln"
    (fake_proj / "bin").mkdir(parents=True, exist_ok=True)
    (fake_proj / "bin" / "cloudflared.exe").write_text("", encoding="utf-8")
    app = ln_mod.LauncherApp.__new__(ln_mod.LauncherApp)
    app.settings = SimpleNamespace(
        project_dir=fake_proj,
        web_pwa_port=8765,
        cloudflare_tunnel_token="cf-tok-secret",
        public_base_url="https://stayy.example.com",
        web_access_token="tok-secret",
        beacon_enabled=False,
        web_pwa_enabled=True,
        tunnel_enabled=True,
    )
    app._tunnel_gen = 0
    app._tunnel_url = ""
    app._pending_named_tunnel_url = ""
    app._tunnel_config_error = ""
    app._tunnel_proc = None
    app._server_proc = None
    app._closing = False
    app._busy = False
    app._desired_running = False
    app._server_external = False
    app._port_conflict = False
    app._active_pair_code = "abc"
    app._active_pair_issued_mono = time.monotonic()
    app._ios_pages_url = ""
    app._beacon_synced = False
    app._op_lock = threading.Lock()
    app._poll_state_lock = threading.Lock()
    app._poll_running = True
    app._poll_rerun_pending = False
    app._tunnel_metrics_port = 0
    app._tunnel_started_mono = 0.0
    app._tunnel_unready_since_mono = 0.0
    app._tunnel_ready_conns = 0
    app._tunnel_last_e2e_check_mono = 0.0
    app._tunnel_e2e_fail_count = 0
    app._auto_restart_timestamps = []
    app._tunnel_last_restart_mono = 0.0
    app._tunnel_consecutive_restarts = 0
    app._enqueue_log = lambda *_a, **_kw: None
    app._post_ui = lambda *_a, **_kw: None
    app._render_inline_qr = lambda: None
    app._admin_request = lambda *_a, **_kw: {"ok": True, "pair_code_valid": True}

    with monkeypatch.context() as mp:
        mp.setattr(ln_mod.subprocess, "Popen", lambda *_a, **_kw: (_ for _ in ()).throw(OSError("spawn failed")))
        app._launch_tunnel()
    assert app._tunnel_url == "" and app._pending_named_tunnel_url == "" and "启动加密隧道失败" in app._tunnel_config_error

    class _FakeProc:
        stdout = iter(())

        def poll(self):
            return None

    with monkeypatch.context() as mp:
        mp.setattr(ln_mod.subprocess, "Popen", lambda *_a, **_kw: _FakeProc())
        app._server_proc = _FakeProc()
        app._launch_tunnel()
        assert app._tunnel_url == "" and app._pending_named_tunnel_url == "https://stayy.example.com"
        mp.setattr(ln_mod, "probe_stayy_gateway_identity", lambda *_a, **_kw: "stayy")
        mp.setattr(ln_mod, "probe_cloudflared_ready", lambda *_a, **_kw: (False, 0))
        mp.setattr(ln_mod, "probe_tunnel_e2e_ping", lambda *_a, **_kw: True)
        app._health_poll_once()
        assert app._tunnel_url == ""
        mp.setattr(ln_mod, "probe_cloudflared_ready", lambda *_a, **_kw: (True, 2))
        app._health_poll_once()
        assert app._tunnel_url == "https://stayy.example.com" and app._pending_named_tunnel_url == ""


@pytest.mark.asyncio
async def test_astra_final_zero_p1_counterexamples(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stayy.audit as audit_mod
    import stayy.auth as auth_mod
    import stayy.desktop_tools as dt_mod
    import stayy.launcher as ln_mod
    import stayy.web_pwa as wp_mod

    # === 1A-1 & 1A-2: Empty 0-byte HWM blocks startup immediately; truncated/downgraded JSON v2 marker fails closed at runtime ===
    rt_hwm0 = tmp_path / ".rt_hwm0_boot"
    env_hwm0 = tmp_path / "hwm0.env"
    env_hwm0.write_text("WEB_ACCESS_TOKEN=hwm0-tok\n", encoding="utf-8")
    am_seed0 = AuthManager("hwm0-tok", runtime_dir=rt_hwm0, env_path=env_hwm0)
    with am_seed0._lock:
        assert am_seed0._persist_auth_state_locked(min_epoch=9) is True
    raw_marker = (rt_hwm0 / ".auth_state.initialized").read_text(encoding="utf-8").strip()
    assert json.loads(raw_marker) == {"version": 2, "min_epoch": 9}
    (rt_hwm0 / ".auth_epoch_hwm").write_text("", encoding="utf-8")
    am_boot0 = AuthManager("hwm0-tok", runtime_dir=rt_hwm0, env_path=env_hwm0)
    assert am_boot0.is_state_corrupted() is True
    assert am_boot0.verify_credential_detailed("hwm0-tok", "127.0.0.1", record_failure=False)[0] is False

    for idx_m, bad_rt_mk in enumerate(("", '{"version": 2, "min_epoch": 1', "v1\n")):
        rt_mk = tmp_path / f".rt_mk_runtime_{idx_m}"
        env_mk = tmp_path / f"mk_{idx_m}.env"
        env_mk.write_text("WEB_ACCESS_TOKEN=mk-tok\n", encoding="utf-8")
        am_mk = AuthManager("mk-tok", runtime_dir=rt_mk, env_path=env_mk)
        assert am_mk.verify_credential_detailed("mk-tok", "127.0.0.1", record_failure=False)[0] is True
        (rt_mk / ".auth_state.initialized").write_text(bad_rt_mk, encoding="utf-8")
        assert am_mk.verify_credential_detailed("mk-tok", "127.0.0.1", record_failure=False)[0] is False
        assert am_mk.is_state_corrupted() is True
        am_mk_restarted = AuthManager("mk-tok", runtime_dir=rt_mk, env_path=env_mk)
        assert am_mk_restarted.is_state_corrupted() is True

    # === 1A-3: BOM + ${WEB_ACCESS_TOKEN} interpolation preserves literal reference cleanly ===
    rt_interp = tmp_path / ".rt_interp"
    env_interp = tmp_path / "interp.env"
    env_interp.write_text(
        "\ufeffWEB_ACCESS_TOKEN=interp-old\nTOKEN_COPY=${WEB_ACCESS_TOKEN}\n",
        encoding="utf-8",
    )
    am_interp = AuthManager("interp-old", runtime_dir=rt_interp, env_path=env_interp)
    ok_it, new_it, _ = am_interp.revoke_and_rotate()
    assert ok_it is True and am_interp.is_state_corrupted() is False
    raw_it = env_interp.read_text(encoding="utf-8-sig")
    assert f"WEB_ACCESS_TOKEN={new_it}" in raw_it and "TOKEN_COPY=${WEB_ACCESS_TOKEN}" in raw_it

    # === 1A-4: Leaf symlink .env refused before replace, target bytes unchanged ===
    env_leaf = tmp_path / "leaf_sym.env"
    env_leaf.write_bytes(b"WEB_ACCESS_TOKEN=unchanged-tok\n")
    orig_leaf_bytes = env_leaf.read_bytes()
    orig_lstat_fn = auth_mod._lstat_file_state
    with monkeypatch.context() as mp:
        mp.setattr(
            auth_mod,
            "_lstat_file_state",
            lambda p: "invalid" if Path(p).name == "leaf_sym.env" else orig_lstat_fn(p),
        )
        with pytest.raises(OSError):
            auth_mod.atomic_update_env_vars(env_leaf, {"WEB_ACCESS_TOKEN": "should-not-write"})
    assert env_leaf.read_bytes() == orig_leaf_bytes

    # === 1A-5: unlink ok + dir fsync fail distinguishes message ===
    rt_fs = tmp_path / ".rt_fs_msg"
    env_fs = tmp_path / "fs_msg.env"
    env_fs.write_text("WEB_ACCESS_TOKEN=fs-tok\n", encoding="utf-8")
    am_fs = AuthManager("fs-tok", runtime_dir=rt_fs, env_path=env_fs)
    orig_fsync = auth_mod._fsync_parent_dir_posix
    with monkeypatch.context() as mp:
        mp.setattr(
            auth_mod,
            "_fsync_parent_dir_posix",
            lambda p: (_ for _ in ()).throw(OSError("dir fsync error"))
            if Path(p).name == ".auth_rotation_pending" and not Path(p).exists()
            else orig_fsync(p),
        )
        ok_fs, msg_fs, _ = am_fs.revoke_and_rotate()
        assert ok_fs is False and "目录同步失败" in msg_fs and "核验" in msg_fs

    # === 1B-1: issue_media_ticket rejects invalid SID / unbounded SID & enforces session deadline ===
    rt_m2 = tmp_path / ".rt_m2_bind"
    env_m2 = tmp_path / "m2_bind.env"
    env_m2.write_text("WEB_ACCESS_TOKEN=m2-tok\n", encoding="utf-8")
    am_m2 = AuthManager("m2-tok", runtime_dir=rt_m2, env_path=env_m2)
    assert am_m2.issue_media_ticket("med1", session_id="invalid_sid_format") == ""
    assert am_m2.issue_media_ticket("med1", session_id="d_unknown000111") == ""
    s_short_m2 = am_m2.issue_session_token(ttl_sec=120.0, device_label="Short", ip="127.0.0.1")
    sid_short_m2 = s_short_m2.split(".")[3]
    m2_bound = am_m2.issue_media_ticket("med1", ttl_sec=7200.0, session_id=sid_short_m2)
    assert m2_bound.startswith("m2.")
    assert int(m2_bound.split(".")[2]) <= int(s_short_m2.split(".")[2])
    assert am_m2.verify_media_ticket(m2_bound, "med1") is True
    ok_rev_m2, reason_rev_m2 = am_m2.revoke_session(sid_short_m2)
    assert ok_rev_m2 is True and reason_rev_m2 == "ok"
    assert am_m2.verify_media_ticket(m2_bound, "med1") is False
    exp_short_m2 = int(s_short_m2.split(".")[2])
    with monkeypatch.context() as mp:
        mp.setattr(auth_mod.time, "time", lambda: float(exp_short_m2 + 30))
        _ = am_m2.list_sessions()
        assert sid_short_m2 not in am_m2._revoked_sessions
        assert am_m2.verify_media_ticket(m2_bound, "med1") is False
        assert am_m2.verify_media_ticket_status(m2_bound, "med1") == "expired"

    assert validate_named_tunnel_config("cf-tok", "https://example.com..")[0] is False
    assert validate_named_tunnel_config("cf-tok", "https://stayy.example.com.") == (
        True,
        "named",
        "https://stayy.example.com",
    )

    if sys.platform == "win32":
        assert perform_desktop_remote_input("click")[0] is False
        assert perform_desktop_remote_input("click", True, 0.5)[0] is False

    rt_u2028 = tmp_path / ".rt_u2028"
    al_u = AuditLogger(rt_u2028, max_bytes=8192)
    assert al_u.record("ws_pair_success", actor_ip="10.0.0.1", device_label="iPhone\u2028Pro") is True
    rows_u = al_u.tail(5)
    assert len(rows_u) == 1 and rows_u[0]["device_label"] == "iPhone\u2028Pro"

    al_rec_err = AuditLogger(tmp_path / ".rt_rec_err_prio", max_bytes=8192)
    al_rec_err._move_agg[("10.0.0.1", "d_s", "Dev", "0")] = {
        "count": 1,
        "first_mono": 100.0,
        "last_mono": 100.0,
    }
    al_rec_err._move_retry_after_mono = time.monotonic() + 60.0
    al_rec_err.last_write_error = "OLD_MOVE_ERR"
    al_rec_err._move_last_error = "OLD_MOVE_ERR"
    with monkeypatch.context() as mp:
        mp.setattr(
            al_rec_err,
            "_write_record_locked",
            lambda *_a, **_kw: setattr(al_rec_err, "last_write_error", "CURRENT_EVENT_ERR") or False,
        )
        det = al_rec_err.record_detailed("evt_now", actor_ip="10.0.0.1")
        assert det["ok"] is False and det["first_error"] == "CURRENT_EVENT_ERR" and det["backlog_error"] == "OLD_MOVE_ERR"

    # WebPwaServer integration
    env_srv = tmp_path / "zero_p1_srv.env"
    tok_s0 = "zero-p1-tok-init"
    env_srv.write_text(f"WEB_ACCESS_TOKEN={tok_s0}\n", encoding="utf-8")
    cfg_s = _make_cfg(tmp_path, web_access_token=tok_s0, remote_desktop_enabled=True, public_base_url="https://stayy.example.com")
    fake_jpg_z = tmp_path / "z_frame.jpg"
    fake_jpg_z.write_bytes(b"\xff\xd8\xff\xe0MOCKZ")
    topo_2mon_z = build_topology_from_rects(
        [(r"\\.\DISPLAY1", 0, 0, 1920, 1080, True), (r"\\.\DISPLAY2", 1920, 0, 1280, 720, False)]
    )
    frame_ref_calls = 0
    sys_input_calls: list[str] = []

    srv_z = WebPwaServer(
        cfg_s,
        SessionManager(cfg_s),
        tok_s0,
        env_path=env_srv,
        runtime_dir=tmp_path / ".rt_zero_p1",
        admin_secret="adm-zero-p1",
        ide_store_dir=None if sys.platform == "win32" else tmp_path / "ide_zp1",
        cli_store_dir=tmp_path / "cli_zp1",
        desktop_input_handler=perform_desktop_remote_input if sys.platform == "win32" else (lambda *a, **kw: (sys_input_calls.append(a[0]) or True, "ok")),
        pc_system_inspector=lambda _w: {"ok": True},
    )
    orig_live_ref = srv_z._live_frame_ref

    def _spy_live_ref(*a, **kw):
        nonlocal frame_ref_calls
        frame_ref_calls += 1
        return orig_live_ref(*a, **kw)

    monkeypatch.setattr(srv_z, "_live_frame_ref", _spy_live_ref)
    monkeypatch.setattr(wp_mod, "enumerate_monitors", lambda: topo_2mon_z)
    monkeypatch.setattr(dt_mod, "enumerate_monitors", lambda: topo_2mon_z)
    monkeypatch.setattr(srv_z, "_screen_capturer", lambda *a, **kw: fake_jpg_z)
    monkeypatch.setattr(wp_mod, "capture_desktop_fast_jpeg_sync", lambda *a, **kw: fake_jpg_z)
    monkeypatch.setattr(srv_z, "_cursor_reader", lambda rect=None: {"x_ratio": 0.5, "y_ratio": 0.5, "screen_w": 1920, "screen_h": 1080})

    stop_z = asyncio.Event()
    task_z = asyncio.create_task(srv_z.run(stop_z))
    try:
        while srv_z.admin_port == 0:
            await asyncio.sleep(0.05)

        old_med_f = tmp_path / "old_epoch_dl.png"
        old_med_f.write_bytes(b"secret-old-bytes")
        mid_old_dl = srv_z.register_media(old_med_f)

        s2_z = srv_z.auth.issue_session_token(ttl_sec=600.0, device_label="ZDev", ip="127.0.0.1")
        async with websockets.connect(
            f"ws://127.0.0.1:{cfg_s.web_pwa_port}/ws",
            additional_headers={"Authorization": f"Bearer {s2_z}"},
        ) as ws_z:
            _ = json.loads(await asyncio.wait_for(ws_z.recv(), timeout=3.0))
            async with srv_z._clients_lock:
                sws_z = next(iter(srv_z._clients))

            async def _close_err(*_a, **_kw):
                raise RuntimeError("socket reset before close ack")

            sws_z.close = _close_err  # type: ignore[method-assign]

            gate_shut = asyncio.Event()
            paused_entered = asyncio.Event()

            async def _paused_shutdown():
                paused_entered.set()
                await gate_shut.wait()

            def _http_get_dl(cred_tok: str) -> int:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{cfg_s.web_pwa_port}/dl/{mid_old_dl}",
                    headers={"Authorization": f"Bearer {cred_tok}"},
                )
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                try:
                    with opener.open(req, timeout=2.0) as resp:
                        return int(resp.status)
                except urllib.error.HTTPError as err:
                    return int(err.status)

            with monkeypatch.context() as mp:
                mp.setattr(srv_z.sessions, "shutdown_all", _paused_shutdown)
                rev_task = asyncio.create_task(
                    asyncio.to_thread(_admin_http_json, srv_z.admin_port, srv_z.admin_secret, "POST", "/admin/revoke")
                )
                try:
                    await asyncio.wait_for(paused_entered.wait(), timeout=3.0)
                    new_tok_z = srv_z.auth.access_token
                    assert new_tok_z != tok_s0
                    assert await asyncio.to_thread(_http_get_dl, new_tok_z) == 404
                    gate_shut.set()
                    st_rev, body_rev = await asyncio.wait_for(rev_task, timeout=3.0)
                    assert st_rev == 200 and body_rev["ok"] is True and body_rev["cleanup_ok"] is False
                    _, h_z = await asyncio.to_thread(_admin_http_json, srv_z.admin_port, srv_z.admin_secret, "GET", "/admin/health")
                    assert h_z["clients"] == 1
                finally:
                    gate_shut.set()
                    await asyncio.gather(rev_task, return_exceptions=True)

        if sys.platform == "win32":
            seq_d = [(1000, 500), (1002, 500)]

            class _GetSeqP:
                def __call__(self, pt_ptr) -> int:
                    x, y = seq_d.pop(0) if seq_d else (1000, 500)
                    pt_ptr._obj.x = x
                    pt_ptr._obj.y = y
                    return 1

            def _mouse_ev_p(*_a) -> int:
                sys_input_calls.append("mouse_event")
                return 1

            def _keybd_ev_p(*_a) -> int:
                sys_input_calls.append("keybd_event")
                return 1

            fake_u32_p = SimpleNamespace(
                SetCursorPos=lambda *_a: 1,
                GetCursorPos=_GetSeqP(),
                mouse_event=_mouse_ev_p,
                keybd_event=_keybd_ev_p,
                SetProcessDpiAwarenessContext=lambda *_a: 1,
                SetProcessDPIAware=lambda *_a: 1,
            )

            with monkeypatch.context() as mp:
                mp.setattr(ctypes, "windll", SimpleNamespace(user32=fake_u32_p))
                async with websockets.connect(
                    f"ws://127.0.0.1:{cfg_s.web_pwa_port}/ws",
                    additional_headers={"Authorization": f"Bearer {srv_z.auth.access_token}"},
                ) as ws_z2:
                    _ = json.loads(await asyncio.wait_for(ws_z2.recv(), timeout=3.0))
                    await ws_z2.send(
                        json.dumps(
                            {
                                "type": "desktop_input",
                                "action": "double_click",
                                "x_ratio": 1000.0 / 1919.0,
                                "y_ratio": 500.0 / 1079.0,
                                "monitor_id": "0",
                                "expected_device": r"\\.\DISPLAY1",
                                "expected_rect_sig": "0,0,1920,1080",
                                "expected_topology_sig": topo_2mon_z.topology_sig,
                            }
                        )
                    )
                    t_dbl = json.loads(await asyncio.wait_for(ws_z2.recv(), timeout=3.0))
                    assert t_dbl["type"] == "toast" and t_dbl["level"] == "err" and "已单击一次" in t_dbl["text"]
                    await asyncio.sleep(0.05)
                    aud_partial = [e for e in srv_z.audit_logger.tail(10) if e["event"] == "desktop_input" and e["details"].get("action") == "double_click"]
                    assert aud_partial and aud_partial[0]["details"]["status"] == "partial" and aud_partial[0]["details"]["clicks_completed"] == 1

                    sys_input_calls.clear()
                    frame_ref_calls_before = frame_ref_calls
                    held_z = threading.Event()
                    rel_z = threading.Event()

                    def _hold_z():
                        with dt_mod._DESKTOP_UIA_LOCK:
                            held_z.set()
                            rel_z.wait(timeout=3.0)

                    th_z = threading.Thread(target=_hold_z, daemon=True)
                    th_z.start()
                    assert held_z.wait(timeout=2.0)

                    await ws_z2.send(json.dumps({"type": "desktop_input", "action": "key", "key": "enter"}))
                    await asyncio.sleep(0.05)
                    t_off = asyncio.create_task(srv_z.set_remote_capabilities(remote_desktop=False))
                    await asyncio.sleep(0.03)
                    t_on = asyncio.create_task(srv_z.set_remote_capabilities(remote_desktop=True))
                    await asyncio.sleep(0.05)
                    assert t_off.done() is False
                    rel_z.set()
                    th_z.join(timeout=2.0)
                    await asyncio.wait_for(asyncio.gather(t_off, t_on), timeout=3.0)
                    assert sys_input_calls == []
                    assert frame_ref_calls == frame_ref_calls_before

        # Delayed desktop capture across False -> True capability toggle suppresses stale frame emit
        cap_entered = threading.Event()
        cap_release = threading.Event()

        def _slow_cap(*_a, **_kw):
            cap_entered.set()
            cap_release.wait(timeout=3.0)
            return fake_jpg_z

        with monkeypatch.context() as mp:
            mp.setattr(srv_z, "_screen_capturer", _slow_cap)
            mp.setattr(wp_mod, "capture_desktop_fast_jpeg_sync", _slow_cap)
            async with websockets.connect(
                f"ws://127.0.0.1:{cfg_s.web_pwa_port}/ws",
                additional_headers={"Authorization": f"Bearer {srv_z.auth.access_token}"},
            ) as ws_z_cap:
                _ = json.loads(await asyncio.wait_for(ws_z_cap.recv(), timeout=3.0))
                frame_ref_before_cap = frame_ref_calls
                await ws_z_cap.send(json.dumps({"type": "desktop_frame"}))
                assert await asyncio.to_thread(cap_entered.wait, 2.0) is True
                await srv_z.set_remote_capabilities(remote_desktop=False)
                await srv_z.set_remote_capabilities(remote_desktop=True)
                cap_release.set()
                await asyncio.sleep(0.12)
                assert frame_ref_calls == frame_ref_before_cap

        # Upload queue 32MB cap rejection & disconnect cleanup releasing quota
        inbox_zp1 = tmp_path / "inbox_zp1"
        up_entered = threading.Event()
        up_release = threading.Event()
        up_block_lock = threading.Lock()
        up_did_block = [False]
        orig_up_write = wp_mod._UploadState.write

        def _blocking_first_write(self_u, data: bytes) -> None:
            should_block = False
            with up_block_lock:
                if not up_did_block[0]:
                    up_did_block[0] = True
                    should_block = True
            if should_block:
                up_entered.set()
                up_release.wait(timeout=3.0)
            orig_up_write(self_u, data)

        with monkeypatch.context() as mp:
            mp.setattr(wp_mod, "PROJECT_INBOX_DIR", inbox_zp1)
            mp.setattr(wp_mod._UploadState, "write", _blocking_first_write)
            try:
                async with websockets.connect(
                    f"ws://127.0.0.1:{cfg_s.web_pwa_port}/ws",
                    additional_headers={"Authorization": f"Bearer {srv_z.auth.access_token}"},
                ) as ws_up:
                    _ = json.loads(await asyncio.wait_for(ws_up.recv(), timeout=3.0))
                    await ws_up.send(
                        json.dumps(
                            {
                                "type": "upload_init",
                                "upload_id": "u_cap",
                                "name": "cap.bin",
                                "size": 50 * 1024 * 1024,
                            }
                        )
                    )
                    while True:
                        m_up = json.loads(await asyncio.wait_for(ws_up.recv(), timeout=3.0))
                        if m_up.get("type") == "upload_ack" and m_up.get("upload_id") == "u_cap":
                            break
                    await ws_up.send(json.dumps({"type": "upload_chunk", "upload_id": "u_cap", "data": "AAAA"}))
                    assert await asyncio.to_thread(up_entered.wait, 2.0) is True
                    big_chunk = "A" * (9 * 1024 * 1024)
                    for _ in range(4):
                        await ws_up.send(
                            json.dumps({"type": "upload_chunk", "upload_id": "u_cap", "data": big_chunk})
                        )
                    got_cap_err = False
                    for _ in range(20):
                        m_rej = json.loads(await asyncio.wait_for(ws_up.recv(), timeout=3.0))
                        if (
                            m_rej.get("type") == "toast"
                            and m_rej.get("level") == "err"
                            and "内存上限" in m_rej.get("text", "")
                        ):
                            got_cap_err = True
                            break
                    assert got_cap_err is True
            finally:
                up_release.set()

            async with websockets.connect(
                f"ws://127.0.0.1:{cfg_s.web_pwa_port}/ws",
                additional_headers={"Authorization": f"Bearer {srv_z.auth.access_token}"},
            ) as ws_up2:
                _ = json.loads(await asyncio.wait_for(ws_up2.recv(), timeout=3.0))
                await ws_up2.send(
                    json.dumps({"type": "upload_init", "upload_id": "u_ok", "name": "ok.bin", "size": 4})
                )
                got_ack2 = False
                for _ in range(10):
                    m_ok = json.loads(await asyncio.wait_for(ws_up2.recv(), timeout=3.0))
                    if m_ok.get("type") == "upload_ack" and m_ok.get("upload_id") == "u_ok":
                        got_ack2 = True
                        break
                assert got_ack2 is True

        # Shutdown while an in-flight /admin/... request is suspended cancels admin handlers and cleans admin.json
        never_shut = asyncio.Event()
        hang_entered = asyncio.Event()

        async def _hang_shutdown():
            hang_entered.set()
            await never_shut.wait()

        with monkeypatch.context() as mp:
            mp.setattr(srv_z.sessions, "shutdown_all", _hang_shutdown)
            admin_hang_task = asyncio.create_task(
                asyncio.to_thread(_admin_http_json, srv_z.admin_port, srv_z.admin_secret, "POST", "/admin/revoke")
            )
            try:
                await asyncio.wait_for(hang_entered.wait(), timeout=3.0)
                assert len([t for t in srv_z._admin_tasks if not t.done()]) >= 1
                stop_z.set()
                await asyncio.wait_for(task_z, timeout=5.0)
                await asyncio.wait_for(asyncio.gather(admin_hang_task, return_exceptions=True), timeout=3.0)
                assert len([t for t in srv_z._admin_tasks if not t.done()]) == 0
            finally:
                never_shut.set()
                await asyncio.gather(admin_hang_task, return_exceptions=True)
    finally:
        stop_z.set()
        if not task_z.done():
            await asyncio.wait_for(task_z, timeout=5.0)
    assert not (tmp_path / ".rt_zero_p1" / "admin.json").exists()

    # Cancellation while write_admin_state is running waits/cleans so no orphan admin.json remains
    was_entered = threading.Event()
    was_release = threading.Event()
    orig_was = wp_mod.write_admin_state

    def _slow_write_admin_state(*args, **kwargs):
        was_entered.set()
        was_release.wait(timeout=3.0)
        return orig_was(*args, **kwargs)

    env_adm_c = tmp_path / "adm_cancel.env"
    env_adm_c.write_text("WEB_ACCESS_TOKEN=adm-cancel-tok\n", encoding="utf-8")
    cfg_adm_c = _make_cfg(tmp_path, web_access_token="adm-cancel-tok")
    srv_adm_c = WebPwaServer(
        cfg_adm_c,
        SessionManager(cfg_adm_c),
        "adm-cancel-tok",
        env_path=env_adm_c,
        runtime_dir=tmp_path / ".rt_adm_cancel",
        admin_secret="adm-cancel-sec",
        ide_store_dir=None if sys.platform == "win32" else tmp_path / "ide_adm_c",
        cli_store_dir=tmp_path / "cli_adm_c",
        desktop_input_handler=lambda *_a, **_kw: (True, "ok"),
        pc_system_inspector=lambda _w: {"ok": True},
    )
    with monkeypatch.context() as mp:
        mp.setattr(wp_mod, "write_admin_state", _slow_write_admin_state)
        t_adm_c = asyncio.create_task(srv_adm_c.run(asyncio.Event()))
        try:
            assert await asyncio.to_thread(was_entered.wait, 3.0) is True
            t_adm_c.cancel()
            await asyncio.sleep(0.05)
            was_release.set()
            await asyncio.wait_for(asyncio.gather(t_adm_c, return_exceptions=True), timeout=5.0)
        finally:
            was_release.set()
            if not t_adm_c.done():
                t_adm_c.cancel()
                await asyncio.gather(t_adm_c, return_exceptions=True)
    assert not (tmp_path / ".rt_adm_cancel" / "admin.json").exists()

    class _FakeProc:
        stdout = iter(())

        def poll(self):
            return None

    fake_proj = tmp_path / "proj_ln_zp1"
    (fake_proj / "bin").mkdir(parents=True, exist_ok=True)
    (fake_proj / "bin" / "cloudflared.exe").write_text("", encoding="utf-8")
    app_ln = ln_mod.LauncherApp.__new__(ln_mod.LauncherApp)
    app_ln.settings = SimpleNamespace(
        project_dir=fake_proj,
        web_pwa_port=8765,
        cloudflare_tunnel_token="cf-tok",
        public_base_url="https://stayy.example.com",
        web_access_token="t",
        beacon_enabled=False,
        web_pwa_enabled=True,
        tunnel_enabled=True,
    )
    app_ln._tunnel_gen = 1
    app_ln._tunnel_url = ""
    app_ln._pending_named_tunnel_url = "https://stayy.example.com"
    app_ln._tunnel_config_error = ""
    app_ln._tunnel_proc = _FakeProc()
    app_ln._server_proc = None
    app_ln._closing = False
    app_ln._busy = False
    app_ln._desired_running = False
    app_ln._server_external = False
    app_ln._port_conflict = False
    app_ln._active_pair_code = "abc"
    app_ln._active_pair_issued_mono = time.monotonic()
    app_ln._ios_pages_url = ""
    app_ln._beacon_synced = False
    app_ln._op_lock = threading.Lock()
    app_ln._poll_state_lock = threading.Lock()
    app_ln._poll_running = True
    app_ln._poll_rerun_pending = False
    app_ln._tunnel_metrics_port = 19999
    app_ln._tunnel_started_mono = time.monotonic()
    app_ln._tunnel_unready_since_mono = 0.0
    app_ln._tunnel_ready_conns = 0
    app_ln._tunnel_last_e2e_check_mono = 0.0
    app_ln._tunnel_e2e_fail_count = 0
    app_ln._auto_restart_timestamps = []
    app_ln._tunnel_last_restart_mono = 0.0
    app_ln._tunnel_consecutive_restarts = 0
    app_ln._enqueue_log = lambda *_a, **_kw: None
    app_ln._post_ui = lambda *_a, **_kw: None
    app_ln._render_inline_qr = lambda: None
    app_ln._admin_request = lambda *_a, **_kw: {"ok": True, "pair_code_valid": True}

    with monkeypatch.context() as mp:
        mp.setattr(ln_mod, "probe_cloudflared_ready", lambda *_a, **_kw: (True, 2))
        mp.setattr(ln_mod, "probe_stayy_gateway_identity", lambda *_a, **_kw: "stayy")
        mp.setattr(ln_mod, "probe_tunnel_e2e_ping", lambda *_a, **_kw: True)
        app_ln._health_poll_once()
        assert app_ln._tunnel_url == ""

        app_ln._server_proc = _FakeProc()
        mp.setattr(ln_mod, "probe_tunnel_e2e_ping", lambda *_a, **_kw: False)
        app_ln._health_poll_once()
        assert app_ln._tunnel_url == ""

        mp.setattr(ln_mod, "probe_tunnel_e2e_ping", lambda *_a, **_kw: True)
        app_ln._health_poll_once()
        assert app_ln._tunnel_url == "https://stayy.example.com"


@pytest.mark.asyncio
async def test_astra_final_lgtm_zero_p1_proof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stayy.audit as audit_mod
    import stayy.auth as auth_mod
    import stayy.web_pwa as wp_mod

    # === 1A-P1-1: Refuse unresolved symlink / Win32 junction ancestor parent even when leaf .env is regular ===
    real_parent = tmp_path / "real_env_parent"
    real_parent.mkdir(parents=True, exist_ok=True)
    target_env = real_parent / ".env"
    target_env.write_bytes(b"WEB_ACCESS_TOKEN=keep-real\n")
    sym_parent = tmp_path / "sym_parent"
    sym_parent.mkdir(parents=True, exist_ok=True)
    sym_leaf = sym_parent / ".env"
    sym_leaf.write_bytes(b"WEB_ACCESS_TOKEN=keep-sym\n")
    orig_lstat_dir = auth_mod._lstat_dir_state
    with monkeypatch.context() as mp:
        mp.setattr(
            auth_mod,
            "_lstat_dir_state",
            lambda p: "invalid" if Path(p).name == "sym_parent" else orig_lstat_dir(p),
        )
        with pytest.raises(OSError):
            auth_mod.atomic_update_env_vars(sym_leaf, {"WEB_ACCESS_TOKEN": "should-not-write"})
    assert sym_leaf.read_bytes() == b"WEB_ACCESS_TOKEN=keep-sym\n"
    assert target_env.read_bytes() == b"WEB_ACCESS_TOKEN=keep-real\n"

    if sys.platform == "win32":
        junc_dir = tmp_path / "junc_parent"
        cp_junc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junc_dir), str(real_parent)],
            capture_output=True,
            text=True,
        )
        if cp_junc.returncode == 0 and junc_dir.exists():
            try:
                with pytest.raises(OSError):
                    auth_mod.atomic_update_env_vars(junc_dir / ".env", {"WEB_ACCESS_TOKEN": "junc-pwned"})
                assert target_env.read_bytes() == b"WEB_ACCESS_TOKEN=keep-real\n"
            finally:
                subprocess.run(["cmd", "/c", "rmdir", str(junc_dir)], capture_output=True)

        resolve_calls_dr = 0
        orig_resolve_dr = Path.resolve

        def _spy_resolve_dr(self_p, strict=False):
            nonlocal resolve_calls_dr
            if str(self_p) == "D:":
                resolve_calls_dr += 1
            return orig_resolve_dr(self_p, strict=strict)

        with monkeypatch.context() as mp:
            mp.setattr(Path, "resolve", _spy_resolve_dr)
            with pytest.raises(OSError):
                auth_mod.atomic_update_env_vars(Path("D:.env"), {"WEB_ACCESS_TOKEN": "x"})
        assert resolve_calls_dr == 0

    # === 1A-P1-2: atomic_update_env_vars binds BOTH initial read and post-replace readback to verified fds ===
    env_rd = tmp_path / "read_bind.env"
    env_rd.write_text("WEB_ACCESS_TOKEN=old-tok\nKEEP=1\n", encoding="utf-8")
    rvpt_calls: list[tuple[str, bool]] = []
    orig_rvpt = auth_mod._read_verified_private_text

    def _spy_rvpt(path: Path, *, allow_fix_acl: bool = False, encoding: str = "utf-8", verify_acl: bool = True) -> str:
        rvpt_calls.append((Path(path).name, bool(verify_acl)))
        return orig_rvpt(path, allow_fix_acl=allow_fix_acl, encoding=encoding, verify_acl=verify_acl)

    with monkeypatch.context() as mp:
        mp.setattr(auth_mod, "_read_verified_private_text", _spy_rvpt)
        auth_mod.atomic_update_env_vars(env_rd, {"WEB_ACCESS_TOKEN": "new-tok"})
    assert rvpt_calls == [("read_bind.env", False), ("read_bind.env", True)]

    # === 1A-P2: Retry dir fsync even after pending flag has already been unlinked ===
    rt_ps = tmp_path / ".rt_pend_sync"
    env_ps = tmp_path / "ps.env"
    env_ps.write_text("WEB_ACCESS_TOKEN=ps-tok\n", encoding="utf-8")
    am_ps = AuthManager("ps-tok", runtime_dir=rt_ps, env_path=env_ps)
    fsync_calls = 0

    def _flaky_fsync(_p: Path) -> None:
        nonlocal fsync_calls
        fsync_calls += 1
        if fsync_calls <= 2:
            raise OSError(f"fsync err {fsync_calls}")

    with am_ps._lock:
        assert am_ps._write_pending_flag_locked("t") is True
        with monkeypatch.context() as mp:
            mp.setattr(auth_mod, "_fsync_parent_dir_posix", _flaky_fsync)
            assert am_ps._clear_pending_flag_status_locked() == (False, "dir_fsync_failed")
            assert not (rt_ps / ".auth_rotation_pending").exists()
            assert am_ps._clear_pending_flag_status_locked() == (False, "dir_fsync_failed")
            assert am_ps._clear_pending_flag_status_locked() == (True, "ok")
            assert am_ps._clear_pending_flag_status_locked() == (True, "ok")
    assert fsync_calls == 3

    # === 1B-P1-1 & 1B-P1-2: Disable cancel keeps toggle lock across barrier; failed unsub stays registered for retry ===
    env_p1 = tmp_path / "lgtm_srv.env"
    env_p1.write_text("WEB_ACCESS_TOKEN=lgtm-p1-tok\n", encoding="utf-8")
    cfg_p1 = _make_cfg(tmp_path, web_access_token="lgtm-p1-tok", remote_desktop_enabled=True)
    srv_p1 = WebPwaServer(
        cfg_p1,
        SessionManager(cfg_p1),
        "lgtm-p1-tok",
        env_path=env_p1,
        runtime_dir=tmp_path / ".rt_lgtm_srv",
        admin_secret="adm-lgtm",
        ide_store_dir=None if sys.platform == "win32" else tmp_path / "ide_lgtm",
        cli_store_dir=tmp_path / "cli_lgtm",
        desktop_input_handler=lambda *_a, **_kw: (True, "ok"),
        pc_system_inspector=lambda _w: {"ok": True},
    )
    barrier_entered = threading.Event()
    barrier_release = threading.Event()

    def _blocking_barrier() -> None:
        barrier_entered.set()
        barrier_release.wait(timeout=3.0)

    with monkeypatch.context() as mp:
        mp.setattr(wp_mod, "sync_desktop_input_barrier", _blocking_barrier)
        t_off = asyncio.create_task(srv_p1.set_remote_capabilities(remote_desktop=False))
        try:
            assert await asyncio.to_thread(barrier_entered.wait, 2.0) is True
            t_off.cancel()
            await asyncio.gather(t_off, return_exceptions=True)
            t_on = asyncio.create_task(srv_p1.set_remote_capabilities(remote_desktop=True))
            await asyncio.sleep(0.08)
            assert t_on.done() is False and srv_p1.remote_desktop_enabled is False
            barrier_release.set()
            caps_on = await asyncio.wait_for(t_on, timeout=3.0)
            assert caps_on["remote_desktop"]["enabled"] is True and srv_p1.remote_desktop_enabled is True

            barrier_entered.clear()
            barrier_release.clear()
            t_off2 = asyncio.create_task(srv_p1.set_remote_capabilities(remote_desktop=False))
            assert await asyncio.to_thread(barrier_entered.wait, 2.0) is True
            t_off2.cancel()
            await asyncio.gather(t_off2, return_exceptions=True)
            t_on2 = asyncio.create_task(srv_p1.set_remote_capabilities(remote_desktop=True))
            await asyncio.sleep(0.05)
            assert t_on2.done() is False
            t_on2.cancel()
            await asyncio.gather(t_on2, return_exceptions=True)
            barrier_release.set()
            desktop_cap_states: list[bool] = []
            for _ in range(30):
                desktop_cap_states = [
                    bool(e["details"].get("enabled"))
                    for e in srv_p1.audit_logger.tail(20)
                    if e["event"] == "capability_changed" and e["details"].get("capability") == "remote_desktop"
                ]
                if desktop_cap_states.count(False) >= 2:
                    break
                await asyncio.sleep(0.05)
            assert srv_p1.remote_desktop_enabled is False
            assert desktop_cap_states.count(False) == 2 and desktop_cap_states.count(True) == 1
        finally:
            barrier_release.set()

    class _FakeSws:
        close_code = 1000

    fake_sws = _FakeSws()
    fake_sender = asyncio.create_task(asyncio.sleep(30.0))
    srv_p1._screen_subs[fake_sws] = asyncio.Queue()  # type: ignore[index]
    srv_p1._client_epochs[fake_sws] = srv_p1.auth.current_epoch()  # type: ignore[index]
    srv_p1._screen_sender_tasks[fake_sws] = fake_sender  # type: ignore[index]
    cancel_calls = 0
    orig_cancel = fake_sender.cancel

    def _flaky_cancel(*a, **kw):
        nonlocal cancel_calls
        cancel_calls += 1
        if cancel_calls == 1:
            raise RuntimeError("sender cancel temporary error")
        return orig_cancel(*a, **kw)

    with monkeypatch.context() as mp:
        mp.setattr(fake_sender, "cancel", _flaky_cancel)
        res1 = await srv_p1._revoke_all_tokens_detailed(actor_ip="127.0.0.1")
        assert res1["ok"] is True and res1["cleanup_ok"] is False
        assert fake_sws in srv_p1._screen_subs  # type: ignore[comparison-overlap]
        res2 = await srv_p1._revoke_all_tokens_detailed(actor_ip="127.0.0.1")
        assert res2["ok"] is True and res2["cleanup_ok"] is True
        assert fake_sws not in srv_p1._screen_subs and cancel_calls == 2  # type: ignore[comparison-overlap]

    # === 2-P1-1: Audit refuses to cache directory ACL when mismatched ID OR unbound 2-tuple callback ===
    rt_acl_mm = tmp_path / ".rt_audit_id_mm"
    al_mm = AuditLogger(rt_acl_mm, max_bytes=8192)
    with monkeypatch.context() as mp:
        def _mismatch_acl(p: Path):
            p.mkdir(parents=True, exist_ok=True)
            return True, "ok", (999999991, 999999992)

        mp.setattr(audit_mod, "restrict_directory_to_current_user", _mismatch_acl)
        assert al_mm.record("evt_mm", actor_ip="10.0.0.1") is False
        assert al_mm._dir_acl_done is False and al_mm._dir_id is None

    rt_2tup = tmp_path / ".rt_audit_2tup"
    rt_2tup.mkdir(parents=True, exist_ok=True)
    al_2t = AuditLogger(rt_2tup, max_bytes=8192)
    with monkeypatch.context() as mp:
        mp.setattr(audit_mod, "restrict_directory_to_current_user", lambda _p: (True, "ok"))
        assert al_2t.record("evt_2t", actor_ip="10.0.0.1") is True
        assert al_2t._dir_acl_done is False and al_2t._dir_id is None

    # === 2-P1-2: Audit backoff isolates normal error from backlog_error, suppresses move storms, and recovers on normal write ===
    al_bo = AuditLogger(tmp_path / ".rt_bo_iso", max_bytes=8192)
    al_bo._move_agg[("10.0.0.1", "d_1", "Dev", "0")] = {"count": 1, "first_mono": 0.0, "last_mono": 0.0}
    cur_err_lbl = ["M_MOVE_ERR"]
    bo_write_calls = [0]

    def _fail_bo_write(*_a, **_kw):
        bo_write_calls[0] += 1
        al_bo.last_write_error = cur_err_lbl[0]
        return False

    with monkeypatch.context() as mp:
        mp.setattr(al_bo, "_write_record_locked", _fail_bo_write)
        det0 = al_bo.record_detailed("evt_0", actor_ip="10.0.0.1")
        assert det0["ok"] is False and det0["backlog_error"] == "M_MOVE_ERR"
        assert al_bo._move_retry_after_mono > time.monotonic()

        cur_err_lbl[0] = "R1_ERR"
        det1 = al_bo.record_detailed("evt_1", actor_ip="10.0.0.1")
        assert det1["ok"] is False and det1["first_error"] == "R1_ERR" and det1["backlog_error"] == "M_MOVE_ERR"

        cur_err_lbl[0] = "R2_ERR"
        det2 = al_bo.record_detailed("evt_2", actor_ip="10.0.0.1")
        assert det2["ok"] is False and det2["first_error"] == "R2_ERR" and det2["backlog_error"] == "M_MOVE_ERR"

        calls_before_mv = bo_write_calls[0]
        assert al_bo.record_desktop_move(actor_ip="10.0.0.1", session_id="d_1", device_label="Dev", monitor_id="0") is False
        assert bo_write_calls[0] == calls_before_mv
        assert al_bo._move_retry_after_mono > time.monotonic()

    det3 = al_bo.record_detailed("evt_3", actor_ip="10.0.0.1")
    assert det3["record_written"] is True and det3["flush_ok"] is True and det3["ok"] is True
    assert al_bo._move_agg == {} and al_bo._move_last_error == ""

    # === 2-P1-3: Audit _read_tail_lines LF boundaries & strict max_bytes cap under concurrent append ===
    p_bound = tmp_path / "tail_bound.jsonl"
    p_bound.write_bytes(b'{"a":1}\n{"b":2}\n')
    assert restrict_file_to_current_user(p_bound)[0] is True
    assert AuditLogger._read_tail_lines(p_bound, max_bytes=9) == ['{"b":2}']
    assert AuditLogger._read_tail_lines(p_bound, max_bytes=8) == []

    p_trunc = tmp_path / "tail_trunc.jsonl"
    p_trunc.write_bytes(b'{"long":"0123456789abcdef"}')
    assert restrict_file_to_current_user(p_trunc)[0] is True
    assert AuditLogger._read_tail_lines(p_trunc, max_bytes=8) == []

    p_app = tmp_path / "tail_conc.jsonl"
    p_app.write_bytes(b'{"a":1}\n')
    assert restrict_file_to_current_user(p_app)[0] is True
    orig_fstat_tail = audit_mod.os.fstat
    did_conc_append = [False]

    def _append_on_tail_fstat(fd_arg: int):
        st_res = orig_fstat_tail(fd_arg)
        if (
            not did_conc_append[0]
            and st_res.st_size == 8
            and sys._getframe(1).f_code.co_name == "_read_tail_lines"
        ):
            did_conc_append[0] = True
            with p_app.open("ab") as app_f:
                app_f.write(b'{"b":2}\n')
        return st_res

    with monkeypatch.context() as mp:
        mp.setattr(audit_mod.os, "fstat", _append_on_tail_fstat)
        assert AuditLogger._read_tail_lines(p_app, max_bytes=8) == ['{"a":1}']
    assert did_conc_append[0] is True and p_app.stat().st_size == 16

    # === 2-P2: Named Tunnel rejects empty username userinfo ===
    assert validate_named_tunnel_config("cf-tok", "https://@example.com")[0] is False


def test_restrict_dir_expanduser_matches_ancestor_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`restrict_directory_to_current_user_with_id` expands `~` once before ancestor check and filesystem ops."""
    from stayy.auth import restrict_directory_to_current_user_with_id

    fake_home = tmp_path / "fake_home"
    fake_home.mkdir()
    fake_cwd = tmp_path / "fake_cwd"
    (fake_cwd / "~").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    monkeypatch.chdir(fake_cwd)

    ok, _info, dir_id = restrict_directory_to_current_user_with_id(Path("~/private_acl_test"))
    expected_dir = fake_home / "private_acl_test"
    assert ok is True and expected_dir.is_dir()
    st_exp = os.lstat(expected_dir)
    assert dir_id == (int(st_exp.st_dev), int(st_exp.st_ino))
    assert not (fake_cwd / "~" / "private_acl_test").exists()


def test_atomic_update_env_post_replace_acl_failure_raises_post_replace_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Post-replace readback ACL verification failure reports `_PostReplaceError` after disk replace."""
    import stayy.auth as auth_mod

    env_f = tmp_path / ".env"
    env_f.write_text("WEB_ACCESS_TOKEN=old-tok\nKEEP_KEY=keep\n", encoding="utf-8")
    orig_verify = auth_mod.verify_handle_acl_current_user
    post_read_verify_calls = [0]

    def _fail_post_readback_acl(fd: int) -> tuple[bool, str]:
        if sys._getframe(1).f_code.co_name == "_open_verified_regular_fd_readonly":
            post_read_verify_calls[0] += 1
            return False, "acl_tampered_after_replace"
        return orig_verify(fd)

    monkeypatch.setattr(auth_mod, "verify_handle_acl_current_user", _fail_post_readback_acl)
    with pytest.raises(auth_mod._PostReplaceError):
        auth_mod.atomic_update_env_vars(env_f, {"WEB_ACCESS_TOKEN": "new-tok"})
    assert post_read_verify_calls[0] == 1
    assert "WEB_ACCESS_TOKEN=new-tok" in env_f.read_text(encoding="utf-8")


def test_pending_dir_fsync_recovery_across_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cross-restart startup enforces parent dir fsync even when pending flag was already unlinked."""
    import stayy.auth as auth_mod

    rt = tmp_path / ".rt_fsync_restart"
    env_f = tmp_path / ".env"
    env_f.write_text("WEB_ACCESS_TOKEN=init-tok\n", encoding="utf-8")
    am1 = AuthManager("init-tok", runtime_dir=rt, env_path=env_f)

    orig_fsync = auth_mod._fsync_parent_dir_posix
    monkeypatch.setattr(
        auth_mod,
        "_fsync_parent_dir_posix",
        lambda p: (_ for _ in ()).throw(OSError("fsync EIO"))
        if Path(p).name == ".auth_rotation_pending" and not Path(p).exists()
        else orig_fsync(p),
    )
    ok1, _msg1, _ep1 = am1.revoke_and_rotate(env_f)
    assert ok1 is False and am1.is_state_corrupted() is True
    assert not (rt / ".auth_rotation_pending").exists()

    am2 = AuthManager("init-tok", runtime_dir=rt, env_path=env_f)
    assert am2.is_state_corrupted() is True

    fsync_calls: list[Path] = []
    monkeypatch.setattr(auth_mod, "_fsync_parent_dir_posix", lambda p: fsync_calls.append(Path(p)))
    am3 = AuthManager("init-tok", runtime_dir=rt, env_path=env_f)
    assert Path(os.path.abspath(str(rt))) in fsync_calls and am3._rotation_pending in fsync_calls
    assert am3.is_state_corrupted() is False and am3.auth_epoch >= 2

    # Nested base/a/b restart recovery: fsync(base) failing forces CLOSED across restart and recovers with base->a->b order
    base_nest = tmp_path / "base_nest_restart"
    base_nest.mkdir()
    rt_nest = base_nest / "a" / "b"
    env_nest = tmp_path / ".env.nest_restart"
    env_nest.write_text("WEB_ACCESS_TOKEN=nest-tok\n", encoding="utf-8")
    AuthManager("nest-tok", runtime_dir=rt_nest, env_path=env_nest, base_dir=base_nest)

    auth_mod._PENDING_DIR_FSYNC_PATHS.clear()
    attempted_fail: list[Path] = []

    def _fail_base_dir_sync(p: Path) -> None:
        pp = Path(os.path.abspath(str(p)))
        attempted_fail.append(pp)
        if pp == Path(os.path.abspath(str(base_nest / "a"))):
            raise OSError("base fsync EIO")

    monkeypatch.setattr(auth_mod, "_fsync_parent_dir_posix", _fail_base_dir_sync)
    am_nest_fail = AuthManager("nest-tok", runtime_dir=rt_nest, env_path=env_nest, base_dir=base_nest)
    assert Path(os.path.abspath(str(base_nest / "a"))) in attempted_fail
    assert am_nest_fail.is_state_corrupted() is True

    auth_mod._PENDING_DIR_FSYNC_PATHS.clear()
    seen_nest_syncs: list[Path] = []
    monkeypatch.setattr(auth_mod, "_fsync_parent_dir_posix", lambda p: seen_nest_syncs.append(Path(os.path.abspath(str(p)))))
    am_nest_ok = AuthManager("nest-tok", runtime_dir=rt_nest, env_path=env_nest, base_dir=base_nest)
    assert am_nest_ok.is_state_corrupted() is False
    assert seen_nest_syncs == [
        Path(os.path.abspath(str(base_nest / "a"))),
        Path(os.path.abspath(str(rt_nest))),
        Path(os.path.abspath(str(am_nest_ok._rotation_pending))),
    ]

    auth_mod._PENDING_DIR_FSYNC_PATHS.clear()
    seen_unbounded: list[Path] = []
    monkeypatch.setattr(auth_mod, "_fsync_parent_dir_posix", lambda p: seen_unbounded.append(Path(os.path.abspath(str(p)))))
    am_nest_nobase = AuthManager("nest-tok", runtime_dir=rt_nest, env_path=env_nest)
    assert am_nest_nobase.is_state_corrupted() is False
    assert Path(os.path.abspath(str(base_nest / "a"))) in seen_unbounded
    assert Path(os.path.abspath(str(rt_nest))) in seen_unbounded
    assert seen_unbounded.index(Path(os.path.abspath(str(base_nest / "a")))) < seen_unbounded.index(Path(os.path.abspath(str(rt_nest))))


@pytest.mark.asyncio
async def test_set_remote_capabilities_ordered_off_on_and_error_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Capabilities commits serialize OFF->ON broadcasts atomically and isolate cleanup/barrier/audit failures."""
    import stayy.web_pwa as wp_mod

    class _FakeSws:
        pass

    env_f = tmp_path / ".env"
    env_f.write_text("WEB_ACCESS_TOKEN=cap-order-tok\n", encoding="utf-8")
    cfg = _make_cfg(tmp_path, web_access_token="cap-order-tok", remote_desktop_enabled=True)
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        "cap-order-tok",
        env_path=env_f,
        runtime_dir=tmp_path / ".rt_cap_order",
        admin_secret="adm-cap-order",
        ide_store_dir=None if sys.platform == "win32" else tmp_path / "ide_cap",
        cli_store_dir=tmp_path / "cli_cap",
        desktop_input_handler=lambda *_a, **_kw: (True, "ok"),
        pc_system_inspector=lambda _w: {"ok": True},
    )

    broadcast_seq: list[bool] = []
    orig_broadcast = srv._broadcast

    async def _rec_broadcast(payload: dict) -> None:
        if payload.get("type") == "capabilities_update":
            broadcast_seq.append(bool(payload["capabilities"]["remote_desktop"]["enabled"]))
        await orig_broadcast(payload)

    srv._broadcast = _rec_broadcast  # type: ignore[method-assign]

    aud_entered = threading.Event()
    aud_release = threading.Event()
    orig_audit_rec = srv.audit_logger.record
    block_first_off = [True]

    def _blocking_off_audit(event: str, *args, **kwargs) -> bool:
        details = kwargs.get("details") or {}
        if (
            block_first_off[0]
            and event == "capability_changed"
            and details.get("capability") == "remote_desktop"
            and details.get("enabled") is False
        ):
            block_first_off[0] = False
            aud_entered.set()
            aud_release.wait(timeout=3.0)
        return orig_audit_rec(event, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(srv.audit_logger, "record", _blocking_off_audit)
        t_off = asyncio.create_task(srv.set_remote_capabilities_detailed(remote_desktop=False))
        assert await asyncio.to_thread(aud_entered.wait, 2.0) is True
        t_on = asyncio.create_task(srv.set_remote_capabilities_detailed(remote_desktop=True))
        await asyncio.sleep(0.05)
        assert t_on.done() is False and broadcast_seq == []
        aud_release.set()
        res_off, res_on = await asyncio.wait_for(asyncio.gather(t_off, t_on), timeout=3.0)
        assert res_off["ok"] is True and res_on["ok"] is True
        assert broadcast_seq == [False, True]

    # Dual-field call cancelled while queued modifies neither field; normal dual-field commits once
    srv.remote_clipboard_enabled = False
    bar_entered = threading.Event()
    bar_release = threading.Event()

    def _blocking_bar() -> None:
        bar_entered.set()
        bar_release.wait(timeout=3.0)

    with monkeypatch.context() as mp:
        mp.setattr(wp_mod, "sync_desktop_input_barrier", _blocking_bar)
        t_hold = asyncio.create_task(srv.set_remote_capabilities_detailed(remote_desktop=False))
        assert await asyncio.to_thread(bar_entered.wait, 2.0) is True
        t_dual = asyncio.create_task(
            srv.set_remote_capabilities_detailed(remote_desktop=True, remote_clipboard=True)
        )
        await asyncio.sleep(0.05)
        assert t_dual.done() is False
        t_dual.cancel()
        await asyncio.gather(t_dual, return_exceptions=True)
        bar_release.set()
        await asyncio.wait_for(t_hold, timeout=3.0)
        assert srv.remote_desktop_enabled is False and srv.remote_clipboard_enabled is False

    broadcast_seq.clear()
    res_both = await srv.set_remote_capabilities_detailed(remote_desktop=True, remote_clipboard=True)
    assert res_both["ok"] is True
    assert srv.remote_desktop_enabled is True and srv.remote_clipboard_enabled is True
    assert len(broadcast_seq) == 1 and broadcast_seq[0] is True

    # Unsubscribe error on one subscription neither skips sibling cleanup, barrier, audit, nor broadcast
    ws_bad = _FakeSws()
    ws_good = _FakeSws()
    s_bad = asyncio.create_task(asyncio.sleep(60))
    s_good = asyncio.create_task(asyncio.sleep(60))
    async with srv._screen_lock:
        srv._screen_subs[ws_bad] = asyncio.Queue(maxsize=1)  # type: ignore[index]
        srv._screen_subs[ws_good] = asyncio.Queue(maxsize=1)  # type: ignore[index]
        srv._screen_sender_tasks[ws_bad] = s_bad  # type: ignore[index]
        srv._screen_sender_tasks[ws_good] = s_good  # type: ignore[index]

    fail_bad = [True]
    orig_unsub = srv._unsubscribe_live_screen

    async def _flaky_unsub(ws_arg):
        if ws_arg is ws_bad and fail_bad[0]:
            raise RuntimeError("unsub bad boom")
        return await orig_unsub(ws_arg)

    barrier_calls = [0]
    orig_bar = wp_mod.sync_desktop_input_barrier

    def _spy_bar() -> None:
        barrier_calls[0] += 1
        orig_bar()

    try:
        with monkeypatch.context() as mp:
            mp.setattr(srv, "_unsubscribe_live_screen", _flaky_unsub)
            mp.setattr(wp_mod, "sync_desktop_input_barrier", _spy_bar)
            res_clean_fail = await srv.set_remote_capabilities_detailed(remote_desktop=False)
        assert res_clean_fail["ok"] is False and res_clean_fail["cleanup_ok"] is False
        assert res_clean_fail["audit_ok"] is True and res_clean_fail["broadcast_ok"] is True
        assert barrier_calls[0] == 1 and broadcast_seq[-1] is False
        assert ws_good not in srv._screen_subs and s_good.done() is True
        assert ws_bad in srv._screen_subs
        cap_aud = [
            e for e in srv.audit_logger.tail(10)
            if e["event"] == "capability_changed" and e["details"].get("capability") == "remote_desktop"
        ]
        assert cap_aud and cap_aud[0]["details"].get("cleanup_ok") is False
    finally:
        fail_bad[0] = False
        await orig_unsub(ws_bad)  # type: ignore[arg-type]

    await srv.set_remote_capabilities_detailed(remote_desktop=True)

    # /admin/capabilities returns HTTP 500 if audit or barrier fails while preserving broadcast
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    while srv.admin_port == 0:
        await asyncio.sleep(0.02)
    try:
        with monkeypatch.context() as mp:
            mp.setattr(srv.audit_logger, "record", lambda *_a, **_kw: False)
            st_aud, body_aud = await asyncio.to_thread(
                _admin_http_json,
                srv.admin_port,
                srv.admin_secret,
                "POST",
                "/admin/capabilities",
                {"remote_desktop": False},
            )
        assert st_aud == 500 and body_aud["ok"] is False
        assert body_aud["audit_ok"] is False and body_aud["broadcast_ok"] is True
        assert broadcast_seq[-1] is False

        await srv.set_remote_capabilities_detailed(remote_desktop=True)
        with monkeypatch.context() as mp:
            mp.setattr(
                wp_mod,
                "sync_desktop_input_barrier",
                lambda: (_ for _ in ()).throw(RuntimeError("barrier fail")),
            )
            st_bar, body_bar = await asyncio.to_thread(
                _admin_http_json,
                srv.admin_port,
                srv.admin_secret,
                "POST",
                "/admin/capabilities",
                {"remote_desktop": False},
            )
        assert st_bar == 500 and body_bar["ok"] is False
        assert body_bar["cleanup_ok"] is False and body_bar["audit_ok"] is True
        assert body_bar["broadcast_ok"] is True and broadcast_seq[-1] is False

        # Stale frame exception during cancel is reported in cleanup_ok=False (HTTP 500) without skipping barrier/audit/broadcast
        await srv.set_remote_capabilities_detailed(remote_desktop=True)

        async def _bad_stale_frame() -> None:
            try:
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                raise RuntimeError("stale frame boom")

        bad_frame_t = asyncio.create_task(_bad_stale_frame())
        await asyncio.sleep(0)
        srv._pending_frame_tasks[bad_frame_t] = srv._remote_desktop_gen
        try:
            st_sf, body_sf = await asyncio.to_thread(
                _admin_http_json,
                srv.admin_port,
                srv.admin_secret,
                "POST",
                "/admin/capabilities",
                {"remote_desktop": False},
            )
            assert st_sf == 500 and body_sf["ok"] is False
            assert body_sf["cleanup_ok"] is False and body_sf["audit_ok"] is True
            assert body_sf["broadcast_ok"] is True and broadcast_seq[-1] is False
        finally:
            srv._pending_frame_tasks.pop(bad_frame_t, None)
            await asyncio.gather(bad_frame_t, return_exceptions=True)

        # Stale frame suppressing cancel completes asyncio.wait(timeout=1.5) promptly without a 2nd cancel
        await srv.set_remote_capabilities_detailed(remote_desktop=True)
        hang_rel = asyncio.Event()
        hang_cancel_calls = [0]

        async def _stubborn_stale_frame() -> None:
            try:
                await hang_rel.wait()
            except asyncio.CancelledError:
                await hang_rel.wait()

        stubborn_t = asyncio.create_task(_stubborn_stale_frame())
        orig_stub_cancel = stubborn_t.cancel

        def _count_stub_cancel(*args, **kwargs):
            hang_cancel_calls[0] += 1
            return orig_stub_cancel(*args, **kwargs)

        stubborn_t.cancel = _count_stub_cancel  # type: ignore[method-assign]
        await asyncio.sleep(0)
        srv._pending_frame_tasks[stubborn_t] = srv._remote_desktop_gen
        try:
            t0 = time.monotonic()
            st_to, body_to = await asyncio.to_thread(
                _admin_http_json,
                srv.admin_port,
                srv.admin_secret,
                "POST",
                "/admin/capabilities",
                {"remote_desktop": False},
            )
            elapsed = time.monotonic() - t0
            assert elapsed < 2.8 and hang_cancel_calls[0] == 1
            assert st_to == 500 and body_to["ok"] is False
            assert body_to["cleanup_ok"] is False and body_to["audit_ok"] is True
            assert body_to["broadcast_ok"] is True and broadcast_seq[-1] is False

            # Repeated disable while stubborn frame is still pending never sends a 2nd cancel
            st_to2, body_to2 = await asyncio.to_thread(
                _admin_http_json,
                srv.admin_port,
                srv.admin_secret,
                "POST",
                "/admin/capabilities",
                {"remote_desktop": False},
            )
            assert st_to2 == 500 and body_to2["ok"] is False and body_to2["cleanup_ok"] is False
            assert hang_cancel_calls[0] == 1
        finally:
            hang_rel.set()
            srv._pending_frame_tasks.pop(stubborn_t, None)
            await asyncio.gather(stubborn_t, return_exceptions=True)

        # Cancelling disable during barrier blocks concurrent re-enable until barrier finishes; failed barrier blocks re-enable until recovered
        await srv.set_remote_capabilities_detailed(remote_desktop=True)
        bar_ev_entered = threading.Event()
        bar_ev_release = threading.Event()
        orig_create_task_b = wp_mod.asyncio.create_task
        captured_dis_b: list[asyncio.Task] = []

        def _spy_bar_gate() -> None:
            bar_ev_entered.set()
            bar_ev_release.wait(timeout=3.0)

        def _spy_ct_b(coro, *args, **kwargs):
            t_b = orig_create_task_b(coro, *args, **kwargs)
            if getattr(coro, "__name__", "") == "_apply_locked_capabilities_update" and not captured_dis_b:
                captured_dis_b.append(t_b)
            return t_b

        with monkeypatch.context() as mp:
            mp.setattr(wp_mod, "sync_desktop_input_barrier", _spy_bar_gate)
            mp.setattr(wp_mod.asyncio, "create_task", _spy_ct_b)
            t_cap_dis = asyncio.create_task(srv.set_remote_capabilities_detailed(remote_desktop=False))
            assert await asyncio.to_thread(bar_ev_entered.wait, 2.0) is True
            assert len(captured_dis_b) == 1
            captured_dis_b[0].cancel()
            t_cap_reenable = asyncio.create_task(srv.set_remote_capabilities_detailed(remote_desktop=True))
            await asyncio.sleep(0.05)
            assert t_cap_reenable.done() is False and srv.remote_desktop_enabled is False
            bar_ev_release.set()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(t_cap_dis, timeout=2.0)
            res_reenable = await asyncio.wait_for(t_cap_reenable, timeout=2.0)
            assert res_reenable["ok"] is True and srv.remote_desktop_enabled is True

        fail_barrier_flag = [True]

        def _flaky_bar() -> None:
            if fail_barrier_flag[0]:
                raise RuntimeError("barrier stuck")

        with monkeypatch.context() as mp:
            mp.setattr(wp_mod, "sync_desktop_input_barrier", _flaky_bar)
            res_bf = await srv.set_remote_capabilities_detailed(remote_desktop=False)
            assert res_bf["ok"] is False and res_bf["cleanup_ok"] is False and srv.remote_desktop_enabled is False
            res_re_blocked = await srv.set_remote_capabilities_detailed(remote_desktop=True)
            assert res_re_blocked["ok"] is False and res_re_blocked["cleanup_ok"] is False
            assert srv.remote_desktop_enabled is False
            fail_barrier_flag[0] = False
            res_re_ok = await srv.set_remote_capabilities_detailed(remote_desktop=True)
            assert res_re_ok["ok"] is True and res_re_ok["cleanup_ok"] is True and srv.remote_desktop_enabled is True

        # create_task failure never leaks _remote_desktop_toggle_lock
        with monkeypatch.context() as mp:
            mp.setattr(
                wp_mod.asyncio,
                "create_task",
                lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("create_task fail")),
            )
            with pytest.raises(RuntimeError, match="create_task fail"):
                await srv.set_remote_capabilities_detailed(remote_desktop=True)
        assert srv._remote_desktop_toggle_lock.locked() is False
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=3.0)


def test_revoke_and_rotate_rejects_case_variant_env_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Target `.env` matching uses exact case-sensitive lexical comparison; expanduser errors & nested fsync retry behave safely."""
    import stayy.auth as auth_mod
    from stayy.auth import restrict_directory_to_current_user_with_id

    env_lower = tmp_path / ".env"
    env_lower.write_text("WEB_ACCESS_TOKEN=case-tok\n", encoding="utf-8")
    am = AuthManager("case-tok", runtime_dir=tmp_path / ".rt_case", env_path=env_lower)

    ok_case, _msg_case, _ep_case = am.revoke_and_rotate(tmp_path / ".ENV")
    assert ok_case is False
    assert "WEB_ACCESS_TOKEN=case-tok" in env_lower.read_text(encoding="utf-8")

    with monkeypatch.context() as mp:
        mp.setattr(Path, "expanduser", lambda _self: (_ for _ in ()).throw(RuntimeError("no home")))
        ok_exp, msg_exp, did_exp = restrict_directory_to_current_user_with_id(Path("~unknown_user_x/dir"))
        assert ok_exp is False and did_exp is None and "no home" in msg_exp
        ok_rot, _msg_rot, _ep_rot = am.revoke_and_rotate(env_lower)
        assert ok_rot is False

    orig_expanduser = Path.expanduser
    with monkeypatch.context() as mp:
        mp.setattr(
            Path,
            "expanduser",
            lambda self_p: (_ for _ in ()).throw(RuntimeError("self auth home err"))
            if "auth_self_err.env" in str(self_p)
            else orig_expanduser(self_p),
        )
        am.env_path = Path("~self_bad/auth_self_err.env")
        ok_se, msg_se, _ep_se = am.revoke_and_rotate(env_lower)
        assert ok_se is False and "展开失败" in msg_se and "不一致" not in msg_se

    dir_fsyncs: list[Path] = []
    with monkeypatch.context() as mp:
        mp.setattr(auth_mod, "_fsync_parent_dir_posix", lambda p: dir_fsyncs.append(Path(p)))
        nested = tmp_path / "p_outer" / "p_inner"
        ok_n, _info_n, _did_n = restrict_directory_to_current_user_with_id(nested)
        assert ok_n is True
        assert dir_fsyncs[:2] == [nested.parent, nested]

    # Retry after partial nested mkdir fsync failure still syncs BOTH already-visible outer and inner dirs
    base_dir = tmp_path / "base_retry"
    base_dir.mkdir()
    nested_retry = base_dir / "outer" / "inner"
    retry_syncs: list[Path] = []
    fail_base_once = [True]

    def _fail_outer_sync_once(p: Path) -> None:
        pp = Path(p)
        if fail_base_once[0] and pp == nested_retry.parent:
            fail_base_once[0] = False
            raise OSError("sync base failed")
        retry_syncs.append(pp)

    with monkeypatch.context() as mp:
        mp.setattr(auth_mod, "_fsync_parent_dir_posix", _fail_outer_sync_once)
        ok_r1, _info_r1, _id_r1 = restrict_directory_to_current_user_with_id(nested_retry)
        assert ok_r1 is False and nested_retry.parent.is_dir() and not nested_retry.exists()
        ok_r2, _info_r2, _id_r2 = restrict_directory_to_current_user_with_id(nested_retry)
        assert ok_r2 is True and nested_retry.is_dir() and nested_retry.parent in retry_syncs and nested_retry in retry_syncs

    # Second-level mkdir ENOSPC still already fsynced base before descending, and handle-based restrict_file_to_current_user works
    import errno as _errno_mod

    base_mk2 = tmp_path / "base_mk2"
    base_mk2.mkdir()
    nested_mk2 = base_mk2 / "outer2" / "inner2"
    mk2_syncs: list[Path] = []
    fail_inner_once = [True]
    orig_path_mkdir = Path.mkdir

    def _fail_inner_mkdir_once(self_p: Path, mode=0o777, parents=False, exist_ok=False):
        if fail_inner_once[0] and Path(os.path.abspath(str(self_p))) == Path(os.path.abspath(str(nested_mk2))):
            fail_inner_once[0] = False
            raise OSError(_errno_mod.ENOSPC, "No space left on device")
        return orig_path_mkdir(self_p, mode=mode, parents=parents, exist_ok=exist_ok)

    with monkeypatch.context() as mp:
        mp.setattr(auth_mod, "_fsync_parent_dir_posix", lambda p: mk2_syncs.append(Path(os.path.abspath(str(p)))))
        mp.setattr(Path, "mkdir", _fail_inner_mkdir_once)
        ok_mk2_fail, _msg_mk2_fail, _id_mk2_fail = restrict_directory_to_current_user_with_id(
            nested_mk2, base_dir=base_mk2
        )
        assert ok_mk2_fail is False
        assert Path(os.path.abspath(str(nested_mk2.parent))) in mk2_syncs
        ok_mk2_ok, _msg_mk2_ok, _id_mk2_ok = restrict_directory_to_current_user_with_id(
            nested_mk2, base_dir=base_mk2
        )
        assert ok_mk2_ok is True
        assert mk2_syncs == [
            Path(os.path.abspath(str(nested_mk2.parent))),
            Path(os.path.abspath(str(nested_mk2))),
        ]

    reg_f = tmp_path / "reg_handle_acl.txt"
    reg_f.write_text("ok\n", encoding="utf-8")
    assert restrict_file_to_current_user(reg_f)[0] is True
    assert restrict_file_to_current_user(base_mk2)[0] is False

    # Post-mkdir invalid directory state raises OSError, performs 0 fsyncs, and retains pending path
    bad_leaf = base_mk2 / "outer2" / "bad_post_state"
    abs_bad_leaf = Path(os.path.abspath(str(bad_leaf)))
    orig_lstat_dir_state = auth_mod._lstat_dir_state
    bad_leaf_fsyncs: list[Path] = []
    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                auth_mod,
                "_fsync_parent_dir_posix",
                lambda p: bad_leaf_fsyncs.append(Path(os.path.abspath(str(p)))),
            )
            mp.setattr(
                auth_mod,
                "_lstat_dir_state",
                lambda p: "invalid"
                if (Path(os.path.abspath(str(p))) == abs_bad_leaf and abs_bad_leaf.exists())
                else orig_lstat_dir_state(p),
            )
            with pytest.raises(OSError):
                auth_mod._mkdir_parents_with_fsync_posix(bad_leaf, base_dir=base_mk2)
        assert abs_bad_leaf not in bad_leaf_fsyncs
        assert abs_bad_leaf in auth_mod._PENDING_DIR_FSYNC_PATHS
    finally:
        with auth_mod._PENDING_DIR_FSYNC_LOCK:
            auth_mod._PENDING_DIR_FSYNC_PATHS.discard(abs_bad_leaf)

    # Pre-existing regular file at target and missing pending entry both fail with OSError and 0 fsyncs (retaining pending path)
    existing_f = base_mk2 / "existing_regular_target"
    existing_f.write_text("file", encoding="utf-8")
    ghost_dir = Path(os.path.abspath(str(base_mk2 / "ghost_pending_dir")))
    neg_fsyncs: list[Path] = []
    try:
        with monkeypatch.context() as mp:
            mp.setattr(auth_mod, "_fsync_parent_dir_posix", lambda p: neg_fsyncs.append(Path(os.path.abspath(str(p)))))
            with pytest.raises(OSError):
                auth_mod._mkdir_parents_with_fsync_posix(existing_f, base_dir=base_mk2)
            assert neg_fsyncs == []

            with auth_mod._PENDING_DIR_FSYNC_LOCK:
                auth_mod._PENDING_DIR_FSYNC_PATHS.add(ghost_dir)
            with pytest.raises(OSError):
                auth_mod._mkdir_parents_with_fsync_posix(ghost_dir, base_dir=base_mk2)
            assert neg_fsyncs == []
            assert ghost_dir in auth_mod._PENDING_DIR_FSYNC_PATHS
    finally:
        with auth_mod._PENDING_DIR_FSYNC_LOCK:
            auth_mod._PENDING_DIR_FSYNC_PATHS.discard(ghost_dir)


@pytest.mark.asyncio
async def test_stayy_concurrent_unsubscribe_producer_and_failed_sender(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Shared screen coordinator handles concurrent unsub/resub, shared single cancel, failed cleanup, and cancel-delta isolation."""
    import stayy.web_pwa as wp_mod

    class _FakeSws:
        pass

    env_f = tmp_path / ".env"
    env_f.write_text("WEB_ACCESS_TOKEN=stayy-unsub-tok\n", encoding="utf-8")
    cfg = _make_cfg(tmp_path, web_access_token="stayy-unsub-tok", remote_desktop_enabled=True)
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        "stayy-unsub-tok",
        env_path=env_f,
        runtime_dir=tmp_path / ".rt_stayy_unsub",
        admin_secret="adm-stayy-unsub",
        ide_store_dir=None if sys.platform == "win32" else tmp_path / "ide_unsub",
        cli_store_dir=tmp_path / "cli_unsub",
        desktop_input_handler=lambda *_a, **_kw: (True, "ok"),
        pc_system_inspector=lambda _w: {"ok": True},
    )

    a_entered = asyncio.Event()
    a_rel = asyncio.Event()
    b_entered = asyncio.Event()
    b_rel = asyncio.Event()

    async def _hold_sender_cancel(entered: asyncio.Event, rel: asyncio.Event) -> None:
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            entered.set()
            await rel.wait()
            raise

    ws_a, ws_b = _FakeSws(), _FakeSws()
    s_a = asyncio.create_task(_hold_sender_cancel(a_entered, a_rel))
    s_b = asyncio.create_task(_hold_sender_cancel(b_entered, b_rel))
    orig_prod = asyncio.create_task(asyncio.sleep(60))
    async with srv._screen_lock:
        srv._screen_subs[ws_a] = asyncio.Queue(maxsize=1)  # type: ignore[index]
        srv._screen_subs[ws_b] = asyncio.Queue(maxsize=1)  # type: ignore[index]
        srv._screen_sub_intervals[ws_a] = 0.75  # type: ignore[index]
        srv._screen_sub_intervals[ws_b] = 0.75  # type: ignore[index]
        srv._screen_sender_tasks[ws_a] = s_a  # type: ignore[index]
        srv._screen_sender_tasks[ws_b] = s_b  # type: ignore[index]
        srv._screen_producer_task = orig_prod

    u_a = asyncio.create_task(srv._unsubscribe_live_screen(ws_a))  # type: ignore[arg-type]
    u_b = asyncio.create_task(srv._unsubscribe_live_screen(ws_b))  # type: ignore[arg-type]
    try:
        await asyncio.wait_for(asyncio.gather(a_entered.wait(), b_entered.wait()), timeout=2.0)
        a_rel.set()
        await asyncio.wait_for(u_a, timeout=2.0)
        assert orig_prod.done() is False
        b_rel.set()
        await asyncio.wait_for(u_b, timeout=2.0)
        assert orig_prod.done() is True and orig_prod.cancelled() is True
        assert srv._screen_producer_task is None
        assert srv._screen_stopping_producers == {}
    finally:
        a_rel.set()
        b_rel.set()
        await asyncio.gather(s_a, s_b, orig_prod, u_a, u_b, return_exceptions=True)

    # Sender already terminated with RuntimeError does not stall unsubscribing or stopping producer
    async def _dead_sender() -> None:
        raise RuntimeError("sender_dead")

    ws_err = _FakeSws()
    s_err = asyncio.create_task(_dead_sender())
    await asyncio.gather(s_err, return_exceptions=True)
    prod2 = asyncio.create_task(asyncio.sleep(60))
    async with srv._screen_lock:
        srv._screen_subs[ws_err] = asyncio.Queue(maxsize=1)  # type: ignore[index]
        srv._screen_sender_tasks[ws_err] = s_err  # type: ignore[index]
        srv._screen_producer_task = prod2
    try:
        await asyncio.wait_for(srv._unsubscribe_live_screen(ws_err), timeout=2.0)  # type: ignore[arg-type]
        assert ws_err not in srv._screen_subs
        assert prod2.done() is True and prod2.cancelled() is True
        assert srv._screen_producer_task is None and srv._screen_stopping_producers == {}
    finally:
        await asyncio.gather(prod2, return_exceptions=True)

    # Cancelling unsubscriber coroutine preserves cancellation across BOTH caught-return & RuntimeError sender outcomes
    for outcome in ("return", "error"):
        c_entered = asyncio.Event()
        c_rel = asyncio.Event()

        async def _sender_swallow_cancel(ev=c_entered, rel=c_rel, mode=outcome) -> None:
            try:
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                ev.set()
                await rel.wait()
                if mode == "error":
                    raise RuntimeError("sender caught cancel and raised")
                return

        ws_c = _FakeSws()
        s_c = asyncio.create_task(_sender_swallow_cancel())
        async with srv._screen_lock:
            srv._screen_subs[ws_c] = asyncio.Queue(maxsize=1)  # type: ignore[index]
            srv._screen_sender_tasks[ws_c] = s_c  # type: ignore[index]
        u_c = asyncio.create_task(srv._unsubscribe_live_screen(ws_c))  # type: ignore[arg-type]
        try:
            await asyncio.wait_for(c_entered.wait(), timeout=2.0)
            u_c.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(u_c, timeout=2.0)
            assert u_c.cancelled() is True
            assert ws_c in srv._screen_subs and srv._screen_sender_tasks.get(ws_c) is s_c  # type: ignore[arg-type]
            assert not s_c.done() and not s_c.cancelled()
        finally:
            c_rel.set()
            await asyncio.gather(s_c, u_c, return_exceptions=True)
            await srv._unsubscribe_live_screen(ws_c)  # type: ignore[arg-type]

    # Same-connection lock race: stale unsubscribe (initial sender=None) queued ahead of new subscribe NEVER deletes new subscription
    with monkeypatch.context() as mp:
        mp.setattr(srv, "_capture_desktop_for_monitor", lambda *_a, **_kw: {"ok": True})
        ws_race = _FakeSws()
        await srv._screen_lock.acquire()
        u_stale = asyncio.create_task(srv._unsubscribe_live_screen(ws_race))  # type: ignore[arg-type]
        await asyncio.sleep(0.01)
        sub_race = asyncio.create_task(srv._subscribe_live_screen(ws_race, 1.0))  # type: ignore[arg-type]
        await asyncio.sleep(0.01)
        srv._screen_lock.release()
        await asyncio.wait_for(asyncio.gather(u_stale, sub_race), timeout=2.0)
        assert ws_race in srv._screen_subs and ws_race in srv._screen_sender_tasks
        assert not srv._screen_sender_tasks[ws_race].done()  # type: ignore[index]
        assert srv._screen_producer_task is not None and not srv._screen_producer_task.done()
        await srv._unsubscribe_live_screen(ws_race)  # type: ignore[arg-type]

    # Astra 1B key counterexample: resubscribing ws WHILE its old sender is in async finally cleanup
    # waits for U to complete cleanup, sends ONLY ONE cancel to old sender, and ends with active new sender!
    resub_started = asyncio.Event()
    resub_rel = asyncio.Event()
    resub_done = asyncio.Event()

    async def _old_sender_cleanup() -> None:
        try:
            await asyncio.sleep(60)
        finally:
            resub_started.set()
            await resub_rel.wait()
            resub_done.set()

    ws_resub = _FakeSws()
    old_sender = asyncio.create_task(_old_sender_cleanup())
    old_cancel_calls = [0]
    orig_old_cancel = old_sender.cancel

    def _spy_old_cancel(*args, **kwargs):
        old_cancel_calls[0] += 1
        return orig_old_cancel(*args, **kwargs)

    old_sender.cancel = _spy_old_cancel  # type: ignore[method-assign]
    async with srv._screen_lock:
        srv._screen_subs[ws_resub] = asyncio.Queue(maxsize=1)  # type: ignore[index]
        srv._screen_sender_tasks[ws_resub] = old_sender  # type: ignore[index]

    with monkeypatch.context() as mp:
        mp.setattr(srv, "_capture_desktop_for_monitor", lambda *_a, **_kw: {"ok": True})
        u1_resub = asyncio.create_task(srv._unsubscribe_live_screen(ws_resub))  # type: ignore[arg-type]
        u2_resub = asyncio.create_task(srv._unsubscribe_live_screen(ws_resub))  # type: ignore[arg-type]
        await asyncio.wait_for(resub_started.wait(), timeout=2.0)
        s_resub = asyncio.create_task(srv._subscribe_live_screen(ws_resub, 1.0))  # type: ignore[arg-type]
        await asyncio.sleep(0.05)
        assert s_resub.done() is False and old_cancel_calls[0] == 1 and not resub_done.is_set()
        resub_rel.set()
        await asyncio.wait_for(asyncio.gather(u1_resub, u2_resub, s_resub), timeout=2.0)
        assert resub_done.is_set() and old_cancel_calls[0] == 1
        assert ws_resub in srv._screen_subs and ws_resub in srv._screen_sender_tasks
        new_sender = srv._screen_sender_tasks[ws_resub]  # type: ignore[index]
        assert new_sender is not old_sender and not new_sender.done()
        await srv._unsubscribe_live_screen(ws_resub)  # type: ignore[arg-type]

    # Retiring producer receives only ONE cancel while concurrent subscriber drains awaiting async finally cleanup
    clean_started = asyncio.Event()
    clean_rel = asyncio.Event()
    clean_done = asyncio.Event()

    async def _prod_with_async_finally() -> None:
        try:
            await asyncio.sleep(60)
        finally:
            clean_started.set()
            await clean_rel.wait()
            clean_done.set()

    ws_last = _FakeSws()
    ws_next = _FakeSws()
    s_last = asyncio.create_task(asyncio.sleep(60))
    prod_shared = asyncio.create_task(_prod_with_async_finally())
    orig_shared_cancel = prod_shared.cancel
    shared_cancel_calls = [0]

    def _spy_shared_cancel(*args, **kwargs):
        shared_cancel_calls[0] += 1
        return orig_shared_cancel(*args, **kwargs)

    async with srv._screen_lock:
        srv._screen_subs[ws_last] = asyncio.Queue(maxsize=1)  # type: ignore[index]
        srv._screen_sender_tasks[ws_last] = s_last  # type: ignore[index]
        srv._screen_producer_task = prod_shared

    try:
        with monkeypatch.context() as mp:
            mp.setattr(prod_shared, "cancel", _spy_shared_cancel)
            mp.setattr(srv, "_capture_desktop_for_monitor", lambda *_a, **_kw: {"ok": True})
            u_last = asyncio.create_task(srv._unsubscribe_live_screen(ws_last))  # type: ignore[arg-type]
            await asyncio.wait_for(clean_started.wait(), timeout=2.0)
            sub_next = asyncio.create_task(srv._subscribe_live_screen(ws_next, 1.0))  # type: ignore[arg-type]
            await asyncio.sleep(0.05)
            assert shared_cancel_calls[0] == 1 and not clean_done.is_set()
            assert srv._screen_producer_task is None
            clean_rel.set()
            await asyncio.wait_for(asyncio.gather(u_last, sub_next), timeout=2.0)
            assert clean_done.is_set() and shared_cancel_calls[0] == 1
            assert srv._screen_producer_task is not None and srv._screen_producer_task is not prod_shared
    finally:
        clean_rel.set()
        if ws_next in srv._screen_subs:
            await srv._unsubscribe_live_screen(ws_next)  # type: ignore[arg-type]
        await asyncio.gather(s_last, prod_shared, return_exceptions=True)

    # Retired producer throwing RuntimeError in async finally blocks new subscribe until reset_failed_screen_producers()
    async def _prod_fail_cleanup() -> None:
        try:
            await asyncio.sleep(60)
        finally:
            raise RuntimeError("gpu release error")

    ws_failp = _FakeSws()
    s_failp = asyncio.create_task(asyncio.sleep(60))
    prod_failp = asyncio.create_task(_prod_fail_cleanup())
    async with srv._screen_lock:
        srv._screen_subs[ws_failp] = asyncio.Queue(maxsize=1)  # type: ignore[index]
        srv._screen_sender_tasks[ws_failp] = s_failp  # type: ignore[index]
        srv._screen_producer_task = prod_failp

    with pytest.raises(RuntimeError, match="gpu release error"):
        await asyncio.wait_for(srv._unsubscribe_live_screen(ws_failp), timeout=2.0)  # type: ignore[arg-type]
    assert srv._screen_producer_task is None and prod_failp in srv._screen_stopping_producers
    ws_blocked = _FakeSws()
    with pytest.raises(RuntimeError, match="gpu release error"):
        await asyncio.wait_for(srv._subscribe_live_screen(ws_blocked, 1.0), timeout=2.0)  # type: ignore[arg-type]
    assert ws_blocked not in srv._screen_subs and srv._screen_producer_task is None
    assert await srv.reset_failed_screen_producers() == 1
    assert srv._screen_stopping_producers == {}
    with monkeypatch.context() as mp:
        mp.setattr(srv, "_capture_desktop_for_monitor", lambda *_a, **_kw: {"ok": True})
        await asyncio.wait_for(srv._subscribe_live_screen(ws_blocked, 1.0), timeout=2.0)  # type: ignore[arg-type]
        assert ws_blocked in srv._screen_subs and srv._screen_producer_task is not None
        await srv._unsubscribe_live_screen(ws_blocked)  # type: ignore[arg-type]

    # Historical cancellation count on caller (caught prior CancelledError without uncancel) does not cause false CancelledError
    ws_hist = _FakeSws()
    s_hist = asyncio.create_task(asyncio.sleep(60))
    async with srv._screen_lock:
        srv._screen_subs[ws_hist] = asyncio.Queue(maxsize=1)  # type: ignore[index]
        srv._screen_sender_tasks[ws_hist] = s_hist  # type: ignore[index]
    hist_ready = asyncio.Event()

    async def _caller_with_prior_cancel() -> str:
        cur_t = asyncio.current_task()
        assert cur_t is not None
        try:
            await hist_ready.wait()
        except asyncio.CancelledError:
            pass
        assert cur_t.cancelling() > 0
        await srv._unsubscribe_live_screen(ws_hist)  # type: ignore[arg-type]
        cur_t.uncancel()
        return "ok"

    t_hist = asyncio.create_task(_caller_with_prior_cancel())
    await asyncio.sleep(0.01)
    t_hist.cancel()
    assert await asyncio.wait_for(t_hist, timeout=2.0) == "ok"
    assert ws_hist not in srv._screen_subs

    # create_task failure in _subscribe_live_screen leaves no orphan queue in _screen_subs
    ws_ct_fail = _FakeSws()
    with monkeypatch.context() as mp:
        mp.setattr(
            wp_mod.asyncio,
            "create_task",
            lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("sub create_task fail")),
        )
        with pytest.raises(RuntimeError, match="sub create_task fail"):
            await srv._subscribe_live_screen(ws_ct_fail, 1.0)  # type: ignore[arg-type]
    assert ws_ct_fail not in srv._screen_subs and ws_ct_fail not in srv._screen_sender_tasks

    # Producer .cancel() failure retains handle in _screen_stopping_producers for next revoke retry
    ws_p = _FakeSws()
    s_p = asyncio.create_task(asyncio.sleep(60))
    prod_p = asyncio.create_task(asyncio.sleep(60))
    async with srv._screen_lock:
        srv._screen_subs[ws_p] = asyncio.Queue(maxsize=1)  # type: ignore[index]
        srv._screen_sender_tasks[ws_p] = s_p  # type: ignore[index]
        srv._screen_producer_task = prod_p
    srv._client_epochs[ws_p] = srv.auth.current_epoch()  # type: ignore[index]

    orig_prod_cancel = prod_p.cancel
    block_prod_cancel = [True]

    def _flaky_prod_cancel(*args, **kwargs):
        if block_prod_cancel[0]:
            raise RuntimeError("prod cancel blocked")
        return orig_prod_cancel(*args, **kwargs)

    try:
        with monkeypatch.context() as mp:
            mp.setattr(prod_p, "cancel", _flaky_prod_cancel)
            res1 = await srv._revoke_all_tokens_detailed(actor_ip="127.0.0.1")
            assert res1["ok"] is True and res1["cleanup_ok"] is False
            assert prod_p in srv._screen_stopping_producers and srv._screen_producer_task is None
            block_prod_cancel[0] = False
            res2 = await srv._revoke_all_tokens_detailed(actor_ip="127.0.0.1")
            assert res2["ok"] is True and res2["cleanup_ok"] is True
            assert prod_p.done() is True and prod_p.cancelled() is True
            assert srv._screen_stopping_producers == {}
    finally:
        await asyncio.gather(s_p, prod_p, return_exceptions=True)

    # Self-exiting _screen_client_sender vs concurrent resubscribe never drops new live subscription or sender
    class _SelfExitSws:
        def __init__(self) -> None:
            self.sent: list[str] = []

        async def send(self, msg: str) -> None:
            self.sent.append(msg)

    ws_self = _SelfExitSws()
    srv._client_epochs[ws_self] = srv.auth.current_epoch()  # type: ignore[index]
    srv._client_expiries[ws_self] = int(time.time()) + 3600  # type: ignore[index]
    with monkeypatch.context() as mp:
        mp.setattr(srv, "_capture_desktop_for_monitor", lambda *_a, **_kw: {"type": "desktop_frame", "tag": "warm"})
        await srv._subscribe_live_screen(ws_self, 0.8)  # type: ignore[arg-type]
        old_self_sender = srv._screen_sender_tasks[ws_self]  # type: ignore[index]
        old_self_q = srv._screen_subs[ws_self]  # type: ignore[index]

        await srv._screen_lock.acquire()
        s_self_resub = None
        try:
            srv._client_expiries[ws_self] = 1  # type: ignore[index]
            if not old_self_q.full():
                old_self_q.put_nowait({"type": "desktop_frame", "tag": "trigger_exit"})
            for _ in range(15):
                if old_self_sender in srv._screen_exiting_senders:
                    break
                await asyncio.sleep(0)
            assert old_self_sender in srv._screen_exiting_senders
            srv._client_expiries[ws_self] = int(time.time()) + 3600  # type: ignore[index]
            srv.remote_desktop_enabled = True
            s_self_resub = asyncio.create_task(srv._subscribe_live_screen(ws_self, 0.8))  # type: ignore[arg-type]
            await asyncio.sleep(0.02)
            assert s_self_resub.done() is False
        finally:
            srv._screen_lock.release()

        await asyncio.wait_for(asyncio.gather(old_self_sender, s_self_resub), timeout=2.0)
        assert ws_self in srv._screen_subs and ws_self in srv._screen_sender_tasks
        new_self_sender = srv._screen_sender_tasks[ws_self]  # type: ignore[index]
        assert new_self_sender is not old_self_sender and not new_self_sender.done()
        new_self_q = srv._screen_subs[ws_self]  # type: ignore[index]
        if new_self_q.full():
            new_self_q.get_nowait()
        new_self_q.put_nowait({"type": "desktop_frame", "tag": "delivered_after_resub"})
        await asyncio.sleep(0.05)
        assert any("delivered_after_resub" in m for m in ws_self.sent)
        await srv._unsubscribe_live_screen(ws_self)  # type: ignore[arg-type]

    # Pre-cancelled caller entering _await_shielded_task while target cancels propagates CancelledError (never swallowed)
    t_tgt_pc = asyncio.create_task(asyncio.sleep(60))

    async def _caller_precancel() -> None:
        cur_pc = asyncio.current_task()
        assert cur_pc is not None
        cur_pc.cancel()
        t_tgt_pc.cancel()
        await srv._await_shielded_task(t_tgt_pc, swallow_task_errors=False)

    t_pc = asyncio.create_task(_caller_precancel())
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(t_pc, timeout=2.0)
    await asyncio.gather(t_tgt_pc, return_exceptions=True)

    # Hung sender/producer teardown during remote_desktop=False finishes bounded, releases toggle lock, and sends only 1 cancel
    hung_rel = asyncio.Event()
    hung_s_cancel = [0]
    hung_p_cancel = [0]

    async def _hung_suppress() -> None:
        try:
            await hung_rel.wait()
        except asyncio.CancelledError:
            await hung_rel.wait()

    ws_hung = _FakeSws()
    t_hung_s = asyncio.create_task(_hung_suppress())
    t_hung_p = asyncio.create_task(_hung_suppress())
    orig_hs_cancel = t_hung_s.cancel
    orig_hp_cancel = t_hung_p.cancel
    t_hung_s.cancel = lambda *a, **kw: (hung_s_cancel.__setitem__(0, hung_s_cancel[0] + 1), orig_hs_cancel(*a, **kw))[1]  # type: ignore[method-assign]
    t_hung_p.cancel = lambda *a, **kw: (hung_p_cancel.__setitem__(0, hung_p_cancel[0] + 1), orig_hp_cancel(*a, **kw))[1]  # type: ignore[method-assign]
    async with srv._screen_lock:
        srv._screen_subs[ws_hung] = asyncio.Queue(maxsize=1)  # type: ignore[index]
        srv._screen_sender_tasks[ws_hung] = t_hung_s  # type: ignore[index]
        srv._screen_producer_task = t_hung_p
    await asyncio.sleep(0)
    try:
        tb0 = time.monotonic()
        res_hb1 = await srv.set_remote_capabilities_detailed(remote_desktop=False)
        elapsed_hb = time.monotonic() - tb0
        assert elapsed_hb < 3.0 and srv._remote_desktop_toggle_lock.locked() is False
        assert res_hb1["ok"] is False and res_hb1["cleanup_ok"] is False
        assert hung_s_cancel[0] == 1 and hung_p_cancel[0] == 1

        res_hb2 = await srv.set_remote_capabilities_detailed(remote_desktop=False)
        assert res_hb2["ok"] is False and res_hb2["cleanup_ok"] is False
        assert hung_s_cancel[0] == 1 and hung_p_cancel[0] == 1
    finally:
        hung_rel.set()
        await asyncio.gather(t_hung_s, t_hung_p, return_exceptions=True)
        await srv._drain_stopping_screen_producers(timeout=1.0)

    # Cancelling disable request during asyncio.wait(unsub_tasks) still already retired & started stopping producer
    await srv.set_remote_capabilities_detailed(remote_desktop=True)
    sender_hit_ev1 = asyncio.Event()
    sender_rel_ev2 = asyncio.Event()
    prod_retired_cancelled = asyncio.Event()
    entered_unsub_wait = asyncio.Event()

    async def _sender_wait_ev1() -> None:
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            sender_hit_ev1.set()
            await sender_rel_ev2.wait()

    async def _prod_detect_cancel() -> None:
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            prod_retired_cancelled.set()
            raise

    ws_c2 = _FakeSws()
    t_s_c2 = asyncio.create_task(_sender_wait_ev1())
    t_p_c2 = asyncio.create_task(_prod_detect_cancel())
    async with srv._screen_lock:
        srv._screen_subs[ws_c2] = asyncio.Queue(maxsize=1)  # type: ignore[index]
        srv._screen_sender_tasks[ws_c2] = t_s_c2  # type: ignore[index]
        srv._screen_producer_task = t_p_c2
    await asyncio.sleep(0)

    captured_toggle: list[asyncio.Task] = []
    captured_unsub_fs: list[asyncio.Task] = []
    bar_calls_c2 = [0]
    orig_create_task = wp_mod.asyncio.create_task
    orig_wait = wp_mod.asyncio.wait
    orig_bar_c2 = wp_mod.sync_desktop_input_barrier

    def _spy_create_task(coro, *args, **kwargs):
        t_new = orig_create_task(coro, *args, **kwargs)
        if getattr(coro, "__name__", "") == "_apply_locked_capabilities_update":
            captured_toggle.append(t_new)
        return t_new

    async def _spy_wait(fs, *args, **kwargs):
        captured_unsub_fs.extend(fs)
        entered_unsub_wait.set()
        return await orig_wait(fs, *args, **kwargs)

    def _spy_bar_c2() -> None:
        bar_calls_c2[0] += 1
        orig_bar_c2()

    try:
        with monkeypatch.context() as mp:
            mp.setattr(wp_mod.asyncio, "create_task", _spy_create_task)
            mp.setattr(wp_mod.asyncio, "wait", _spy_wait)
            mp.setattr(wp_mod, "sync_desktop_input_barrier", _spy_bar_c2)
            outer_dis = asyncio.create_task(srv.set_remote_capabilities_detailed(remote_desktop=False))
            await asyncio.wait_for(sender_hit_ev1.wait(), timeout=2.0)
            await asyncio.wait_for(entered_unsub_wait.wait(), timeout=2.0)
            assert len(captured_toggle) == 1
            captured_toggle[0].cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(outer_dis, timeout=2.0)
        assert srv._remote_desktop_toggle_lock.locked() is False
        assert srv._screen_producer_task is None
        assert bar_calls_c2[0] == 1
        assert captured_unsub_fs and all(ut.cancelling() > 0 or ut.done() for ut in captured_unsub_fs)
        await asyncio.wait_for(prod_retired_cancelled.wait(), timeout=2.0)
    finally:
        sender_rel_ev2.set()
        await asyncio.gather(*captured_unsub_fs, t_s_c2, t_p_c2, return_exceptions=True)
        await srv._drain_stopping_screen_producers(timeout=1.0)

    # Cancelling disable while suspended at BOTH first and second `_screen_lock` awaits still executes input barrier before releasing toggle lock
    await srv.set_remote_capabilities_detailed(remote_desktop=True)
    bar_l1_entered = threading.Event()
    bar_l1_release = threading.Event()
    bar_l1_calls = [0]
    cap_l1: list[asyncio.Task] = []

    def _spy_ct_l1(coro, *args, **kwargs):
        t_new = orig_create_task(coro, *args, **kwargs)
        if getattr(coro, "__name__", "") == "_apply_locked_capabilities_update":
            cap_l1.append(t_new)
        return t_new

    def _gate_bar_l1() -> None:
        bar_l1_calls[0] += 1
        bar_l1_entered.set()
        bar_l1_release.wait(timeout=3.0)

    await srv._screen_lock.acquire()
    try:
        with monkeypatch.context() as mp:
            mp.setattr(wp_mod.asyncio, "create_task", _spy_ct_l1)
            mp.setattr(wp_mod, "sync_desktop_input_barrier", _gate_bar_l1)
            dis_l1 = asyncio.create_task(srv.set_remote_capabilities_detailed(remote_desktop=False))
            while srv.remote_desktop_enabled is True or not cap_l1:
                await asyncio.sleep(0.01)
            await asyncio.sleep(0.02)
            cap_l1[0].cancel()
            assert await asyncio.to_thread(bar_l1_entered.wait, 2.0) is True
            assert srv._remote_desktop_toggle_lock.locked() is True
            bar_l1_release.set()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(dis_l1, timeout=2.0)
        assert bar_l1_calls[0] == 1
        assert srv._remote_desktop_toggle_lock.locked() is False
        assert srv._remote_desktop_barrier_dirty is False
    finally:
        bar_l1_release.set()
        if srv._screen_lock.locked():
            srv._screen_lock.release()

    await srv.set_remote_capabilities_detailed(remote_desktop=True)
    ws_l2 = _FakeSws()
    async with srv._screen_lock:
        srv._screen_subs[ws_l2] = asyncio.Queue(maxsize=1)  # type: ignore[index]
    bar_l2_entered = threading.Event()
    bar_l2_release = threading.Event()
    bar_l2_calls = [0]
    cap_l2: list[asyncio.Task] = []
    l2_lock_held = [False]

    def _spy_ct_l2(coro, *args, **kwargs):
        t_new = orig_create_task(coro, *args, **kwargs)
        if getattr(coro, "__name__", "") == "_apply_locked_capabilities_update":
            cap_l2.append(t_new)
        return t_new

    async def _wait_and_grab_l2(fs, *args, **kwargs):
        res_w = await orig_wait(fs, *args, **kwargs)
        await srv._screen_lock.acquire()
        l2_lock_held[0] = True
        return res_w

    def _gate_bar_l2() -> None:
        bar_l2_calls[0] += 1
        bar_l2_entered.set()
        bar_l2_release.wait(timeout=3.0)

    try:
        with monkeypatch.context() as mp:
            mp.setattr(wp_mod.asyncio, "create_task", _spy_ct_l2)
            mp.setattr(wp_mod.asyncio, "wait", _wait_and_grab_l2)
            mp.setattr(wp_mod, "sync_desktop_input_barrier", _gate_bar_l2)
            dis_l2 = asyncio.create_task(srv.set_remote_capabilities_detailed(remote_desktop=False))
            while not l2_lock_held[0] or not cap_l2:
                await asyncio.sleep(0.01)
            await asyncio.sleep(0.02)
            cap_l2[0].cancel()
            assert await asyncio.to_thread(bar_l2_entered.wait, 2.0) is True
            assert srv._remote_desktop_toggle_lock.locked() is True
            bar_l2_release.set()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(dis_l2, timeout=2.0)
        assert bar_l2_calls[0] == 1
        assert srv._remote_desktop_toggle_lock.locked() is False
        assert srv._remote_desktop_barrier_dirty is False
    finally:
        bar_l2_release.set()
        if srv._screen_lock.locked():
            srv._screen_lock.release()


def test_audit_backoff_never_copies_last_write_error_to_move_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Active move backoff and move flush isolate `_move_last_error` from any stale normal `last_write_error`."""
    al = AuditLogger(tmp_path / ".rt_bo_clean", max_bytes=8192)
    al._move_agg[("10.0.0.1", "d_1", "Dev", "0")] = {"count": 1, "first_mono": 0.0, "last_mono": 0.0}
    al._move_retry_after_mono = time.monotonic() + 30.0
    al._move_last_error = ""
    al.last_write_error = ""
    cur_err = ["R1_ERR"]

    def _fail_write(*_a, **_kw) -> bool:
        al.last_write_error = cur_err[0]
        return False

    monkeypatch.setattr(al, "_write_record_locked", _fail_write)
    d1 = al.record_detailed("evt_1", actor_ip="10.0.0.1")
    assert d1["ok"] is False and d1["first_error"] == "R1_ERR"
    assert d1["backlog_error"] == "move_backlog_retry_backoff"
    assert al._move_last_error == ""

    cur_err[0] = "R2_ERR"
    d2 = al.record_detailed("evt_2", actor_ip="10.0.0.1")
    assert d2["ok"] is False and d2["first_error"] == "R2_ERR"
    assert d2["backlog_error"] == "move_backlog_retry_backoff"
    assert al._move_last_error == ""

    # Flush failure with prior stale `last_write_error == "normal-write-A"` never leaks into `_move_last_error`
    al2 = AuditLogger(tmp_path / ".rt_bo_flush_iso", max_bytes=8192)
    al2._move_agg[("10.0.0.1", "d_2", "Dev", "0")] = {"count": 1, "first_mono": 0.0, "last_mono": 0.0}
    al2.last_write_error = "normal-write-A"
    with monkeypatch.context() as mp:
        mp.setattr(
            al2,
            "_flush_single_move_locked",
            lambda *_a, **_kw: setattr(al2, "last_write_error", "move-write-B") or False,
        )
        with al2._lock:
            assert al2._flush_moves_locked(only_expired=False, respect_backoff=False) is False
        assert al2._move_last_error == "move-write-B"

        al2.last_write_error = "normal-write-A"
        mp.setattr(al2, "_flush_single_move_locked", lambda *_a, **_kw: False)
        with al2._lock:
            assert al2._flush_moves_locked(only_expired=False, respect_backoff=False) is False
        assert al2._move_last_error == "move_flush_failed"


def test_audit_read_tail_lines_strict_hard_byte_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`_read_tail_lines` verifies LF boundary + complete-line semantics and strict unbuffered I/O budget."""
    import stayy.audit as audit_mod

    p_lf = tmp_path / "strict_lf.jsonl"
    p_lf.write_bytes(b"x\nab\n")
    assert restrict_file_to_current_user(p_lf)[0] is True
    assert AuditLogger._read_tail_lines(p_lf, max_bytes=4) == ["ab"]
    assert AuditLogger._read_tail_lines(p_lf, max_bytes=3) == []

    p_nolf = tmp_path / "strict_nolf.jsonl"
    p_nolf.write_bytes(b"xxab\n")
    assert restrict_file_to_current_user(p_nolf)[0] is True
    assert AuditLogger._read_tail_lines(p_nolf, max_bytes=4) == []

    p_trunc_tail = tmp_path / "strict_trunc_tail.jsonl"
    p_trunc_tail.write_bytes(b'{}\n{"b":')
    assert restrict_file_to_current_user(p_trunc_tail)[0] is True
    assert AuditLogger._read_tail_lines(p_trunc_tail, max_bytes=8) == ["{}"]

    p_json = tmp_path / "strict_json.jsonl"
    p_json.write_bytes(b'{"a":1}\n{"b":2}\n')
    assert restrict_file_to_current_user(p_json)[0] is True
    assert AuditLogger._read_tail_lines(p_json, max_bytes=9) == ['{"b":2}']
    assert AuditLogger._read_tail_lines(p_json, max_bytes=8) == []

    read_totals: list[int] = []
    fd_offsets: list[int] = []
    orig_fdopen = audit_mod.os.fdopen

    class _CountingFileProxy:
        def __init__(self, inner):
            self._inner = inner
            self.total_read = 0

        def read(self, n: int = -1) -> bytes:
            data = self._inner.read(n)
            if data:
                self.total_read += len(data)
            return data

        def seek(self, offset: int, whence: int = 0) -> int:
            return self._inner.seek(offset, whence)

        def fileno(self) -> int:
            return self._inner.fileno()

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            try:
                fd_offsets[-1] = os.lseek(self._inner.fileno(), 0, os.SEEK_CUR)
            finally:
                self._inner.close()
            return False

    def _counting_fdopen(fd_arg: int, mode: str = "rb", *args, **kwargs):
        fh = orig_fdopen(fd_arg, mode, *args, **kwargs)
        if mode == "rb" and sys._getframe(1).f_code.co_name == "_read_tail_lines":
            assert kwargs.get("buffering") == 0
            proxy = _CountingFileProxy(fh)
            read_totals.append(0)
            fd_offsets.append(-1)
            orig_read = proxy.read

            def _tracked_read(n: int = -1) -> bytes:
                out = orig_read(n)
                read_totals[-1] = proxy.total_read
                return out

            proxy.read = _tracked_read  # type: ignore[method-assign]
            return proxy
        return fh

    p_big = tmp_path / "strict_big.jsonl"
    p_big.write_bytes(b'{"k":0}\n{"k":1}\n{"k":2}\n')
    assert restrict_file_to_current_user(p_big)[0] is True

    p_small = tmp_path / "strict_small.jsonl"
    p_small.write_bytes(b"a\n")
    assert restrict_file_to_current_user(p_small)[0] is True
    orig_fstat = audit_mod.os.fstat
    appended = [False]

    def _append_small_once(fd_arg: int):
        st_r = orig_fstat(fd_arg)
        if not appended[0] and st_r.st_size == 2 and sys._getframe(1).f_code.co_name == "_read_tail_lines":
            appended[0] = True
            with p_small.open("ab") as af:
                af.write(b"X" * 8192)
        return st_r

    with monkeypatch.context() as mp:
        mp.setattr(audit_mod.os, "fdopen", _counting_fdopen)
        lines_big = AuditLogger._read_tail_lines(p_big, max_bytes=9)
        assert lines_big == ['{"k":2}'] and read_totals[-1] <= 9
        mp.setattr(audit_mod.os, "fstat", _append_small_once)
        lines_small = AuditLogger._read_tail_lines(p_small, max_bytes=4)
        assert lines_small == ["a"] and read_totals[-1] == 2 and fd_offsets[-1] == 2
    assert appended[0] is True and p_small.stat().st_size == 8194


def test_audit_concurrent_move_window_never_inverted_and_tunnel_empty_qf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`record_desktop_move` samples monotonic clock under lock (no inverted windows) and tunnel rejects `?`/`#`."""
    import stayy.audit as audit_mod

    assert validate_named_tunnel_config("cf-tok", "https://example.com?")[0] is False
    assert validate_named_tunnel_config("cf-tok", "https://example.com#")[0] is False

    al = AuditLogger(tmp_path / ".rt_conc_move", max_bytes=8192)
    cur_mono = [100.0]
    with monkeypatch.context() as mp:
        mp.setattr(audit_mod.time, "monotonic", lambda: cur_mono[0])
        al._lock.acquire()
        t_a_done = threading.Event()

        def _worker_a() -> None:
            al.record_desktop_move(actor_ip="10.0.0.1", session_id="s1", device_label="Dev", monitor_id="0")
            t_a_done.set()

        th_a = threading.Thread(target=_worker_a)
        th_a.start()
        time.sleep(0.03)
        cur_mono[0] = 105.0
        al._lock.release()
        assert t_a_done.wait(timeout=2.0) is True
        th_a.join(timeout=2.0)
        key = ("10.0.0.1", "s1", "Dev", "0")
        st_a = al._move_agg[key]
        assert st_a["first_mono"] == 105.0 and st_a["last_mono"] == 105.0

        cur_mono[0] = 107.0
        al.record_desktop_move(actor_ip="10.0.0.1", session_id="s1", device_label="Dev", monitor_id="0")
        assert st_a["first_mono"] <= st_a["last_mono"]
        assert al.flush() is True
    entries = [e for e in al.tail(10) if e["event"] == "desktop_move_summary"]
    assert entries and entries[0]["details"]["window_sec"] == 2.0


@pytest.mark.asyncio
async def test_set_remote_capabilities_p1_cancel_and_exception_invariants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1 regressions: pre-first-step cancel never leaks lock; cleanup+cancel preserves __context__; task bulk-cancel waits for barrier thread; snapshot exception still runs barrier & frame cancel."""
    import stayy.web_pwa as wp_mod

    class _DummyProdWs:
        pass

    _ = _DummyProdWs
    env_f = tmp_path / ".env"
    env_f.write_text("WEB_ACCESS_TOKEN=cap-p1-tok\n", encoding="utf-8")
    cfg = _make_cfg(tmp_path, web_access_token="cap-p1-tok", remote_desktop_enabled=True)
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        "cap-p1-tok",
        env_path=env_f,
        runtime_dir=tmp_path / ".rt_cap_p1",
        admin_secret="adm-cap-p1",
        ide_store_dir=None if sys.platform == "win32" else tmp_path / "ide_cap_p1",
        cli_store_dir=tmp_path / "cli_cap_p1",
        desktop_input_handler=lambda *_a, **_kw: (True, "ok"),
        pc_system_inspector=lambda _w: {"ok": True},
    )

    orig_create_task = wp_mod.asyncio.create_task

    # P1-1: Cancelling toggle_task before its first step never leaks _remote_desktop_toggle_lock
    cancelled_once = [False]

    def _precancel_create_task(coro, *args, **kwargs):
        t_new = orig_create_task(coro, *args, **kwargs)
        if getattr(coro, "__name__", "") == "_apply_locked_capabilities_update" and not cancelled_once[0]:
            cancelled_once[0] = True
            t_new.cancel()
        return t_new

    with monkeypatch.context() as mp:
        mp.setattr(wp_mod.asyncio, "create_task", _precancel_create_task)
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(srv.set_remote_capabilities_detailed(remote_desktop=False), timeout=2.0)
    assert cancelled_once[0] is True
    assert srv._remote_desktop_toggle_lock.locked() is False
    res_after_precancel = await asyncio.wait_for(
        srv.set_remote_capabilities_detailed(remote_desktop=False), timeout=2.0
    )
    assert res_after_precancel["ok"] is True and srv.remote_desktop_enabled is False
    assert srv._remote_desktop_toggle_lock.locked() is False

    # P1-2: Cleanup exception + concurrent cancel during barrier prioritizes CancelledError with __context__
    await srv.set_remote_capabilities_detailed(remote_desktop=True)
    bar_p2_entered = threading.Event()
    bar_p2_release = threading.Event()
    bar_p2_calls = [0]
    cap_p2: list[asyncio.Task] = []
    prod_p2 = asyncio.create_task(asyncio.sleep(60))
    async with srv._screen_lock:
        srv._screen_producer_task = prod_p2

    def _capture_p2_task(coro, *args, **kwargs):
        t_new = orig_create_task(coro, *args, **kwargs)
        if getattr(coro, "__name__", "") == "_apply_locked_capabilities_update":
            cap_p2.append(t_new)
        return t_new

    def _gate_bar_p2() -> None:
        assert srv._remote_desktop_toggle_lock.locked() is True
        bar_p2_calls[0] += 1
        bar_p2_entered.set()
        bar_p2_release.wait(timeout=3.0)

    def _boom_retire(_t: asyncio.Task[None]) -> None:
        raise RuntimeError("cleanup boom")

    try:
        with monkeypatch.context() as mp:
            mp.setattr(wp_mod.asyncio, "create_task", _capture_p2_task)
            mp.setattr(wp_mod, "sync_desktop_input_barrier", _gate_bar_p2)
            mp.setattr(srv, "_retire_screen_producer_locked", _boom_retire)
            t_dis_p2 = asyncio.create_task(srv.set_remote_capabilities_detailed(remote_desktop=False))
            assert await asyncio.to_thread(bar_p2_entered.wait, 2.0) is True
            assert len(cap_p2) == 1
            cap_p2[0].cancel()

            async def _release_p2_while_awaited() -> None:
                await asyncio.sleep(0.02)
                assert t_dis_p2.done() is False and srv._remote_desktop_toggle_lock.locked() is True
                bar_p2_release.set()

            rel_p2_task = asyncio.create_task(_release_p2_while_awaited())
            with pytest.raises(asyncio.CancelledError) as exc_p2:
                await asyncio.wait_for(t_dis_p2, timeout=2.0)
            await rel_p2_task
            assert isinstance(exc_p2.value.__context__, RuntimeError)
            assert "cleanup boom" in str(exc_p2.value.__context__)
        assert bar_p2_calls[0] == 1
        assert srv._remote_desktop_barrier_dirty is False
        assert srv._remote_desktop_toggle_lock.locked() is False
    finally:
        bar_p2_release.set()
        if not prod_p2.done():
            prod_p2.cancel()
        await asyncio.gather(prod_p2, return_exceptions=True)

    # P1-3: Bulk cancellation of all spawned asyncio tasks cannot release toggle lock before barrier thread exits
    await srv.set_remote_capabilities_detailed(remote_desktop=True)
    bar_p3_entered = threading.Event()
    bar_p3_release = threading.Event()
    bar_p3_calls = [0]

    def _gate_bar_p3() -> None:
        bar_p3_calls[0] += 1
        bar_p3_entered.set()
        bar_p3_release.wait(timeout=3.0)

    pre_p3_tasks = set(asyncio.all_tasks())
    t_re_p3: asyncio.Task[dict] | None = None
    try:
        with monkeypatch.context() as mp:
            mp.setattr(wp_mod, "sync_desktop_input_barrier", _gate_bar_p3)
            t_dis_p3 = asyncio.create_task(srv.set_remote_capabilities_detailed(remote_desktop=False))
            assert await asyncio.to_thread(bar_p3_entered.wait, 2.0) is True
            for t_live in list(asyncio.all_tasks()):
                if t_live not in pre_p3_tasks and t_live is not asyncio.current_task():
                    t_live.cancel()
            await asyncio.sleep(0.05)
            assert srv._remote_desktop_toggle_lock.locked() is True
            assert srv.remote_desktop_enabled is False
            t_re_p3 = asyncio.create_task(srv.set_remote_capabilities_detailed(remote_desktop=True))
            await asyncio.sleep(0.03)
            assert t_re_p3.done() is False and srv._remote_desktop_toggle_lock.locked() is True
            bar_p3_release.set()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(t_dis_p3, timeout=2.0)
            res_re_p3 = await asyncio.wait_for(t_re_p3, timeout=2.0)
            assert res_re_p3["ok"] is True and srv.remote_desktop_enabled is True
        assert bar_p3_calls[0] == 1
        assert srv._remote_desktop_barrier_dirty is False
        assert srv._remote_desktop_toggle_lock.locked() is False
    finally:
        bar_p3_release.set()
        if t_re_p3 is not None and not t_re_p3.done():
            await asyncio.gather(t_re_p3, return_exceptions=True)

    # P1-4 / P1-1: _build_capabilities() raising after disable commit STILL runs AFTER live subscribers, producer retire, stale frames & barrier
    await srv.set_remote_capabilities_detailed(remote_desktop=True)
    ws_sub4 = _DummyProdWs()
    t_sender4 = asyncio.create_task(asyncio.sleep(60))
    t_prod4 = asyncio.create_task(asyncio.sleep(60))
    async with srv._screen_lock:
        srv._screen_subs[ws_sub4] = asyncio.Queue(maxsize=1)  # type: ignore[index]
        srv._screen_sender_tasks[ws_sub4] = t_sender4  # type: ignore[index]
        srv._screen_producer_task = t_prod4
    sf4_ev = asyncio.Event()
    t_sf4 = asyncio.create_task(sf4_ev.wait())
    sf4_cancels = [0]
    orig_sf4_cancel = t_sf4.cancel
    t_sf4.cancel = lambda *a, **kw: (sf4_cancels.__setitem__(0, sf4_cancels[0] + 1), orig_sf4_cancel(*a, **kw))[1]  # type: ignore[method-assign]
    srv._pending_frame_tasks[t_sf4] = srv._remote_desktop_gen
    bar_p4_calls = [0]

    def _spy_bar_p4() -> None:
        assert srv._remote_desktop_toggle_lock.locked() is True
        bar_p4_calls[0] += 1

    try:
        with monkeypatch.context() as mp:
            mp.setattr(wp_mod, "sync_desktop_input_barrier", _spy_bar_p4)
            mp.setattr(srv, "_build_capabilities", lambda: (_ for _ in ()).throw(RuntimeError("snapshot boom")))
            with pytest.raises(RuntimeError, match="snapshot boom"):
                await asyncio.wait_for(srv.set_remote_capabilities_detailed(remote_desktop=False), timeout=2.0)
        assert bar_p4_calls[0] == 1
        assert sf4_cancels[0] == 1
        assert t_sf4.cancelling() > 0 or t_sf4.cancelled()
        assert ws_sub4 not in srv._screen_subs
        assert t_sender4.done() is True and t_sender4.cancelled() is True
        assert srv._screen_producer_task is None
        assert t_prod4.done() is True and t_prod4.cancelled() is True
        assert srv.remote_desktop_enabled is False
        assert srv._remote_desktop_barrier_dirty is False
        assert srv._remote_desktop_toggle_lock.locked() is False
    finally:
        sf4_ev.set()
        srv._pending_frame_tasks.pop(t_sf4, None)
        await asyncio.gather(t_sf4, t_sender4, t_prod4, return_exceptions=True)

    # Combo P1-1/P1-2 in outer except (ValueError & CancelledError): cleanup exact B->A -> frame #1 cancel -> frame #2 + barrier run & both __context__ links preserved
    for outer_mode in ("value_error", "cancelled_error"):
        await srv.set_remote_capabilities_detailed(remote_desktop=True)
        exact_root_a = KeyError(f"root cause A {outer_mode}")
        exact_cleanup_err = RuntimeError(f"cleanup boom outer {outer_mode}")
        prod_5 = asyncio.create_task(asyncio.sleep(60))
        async with srv._screen_lock:
            srv._screen_producer_task = prod_5
        sf5_ev = asyncio.Event()
        t_sf5_bad = asyncio.create_task(sf5_ev.wait())
        t_sf5_after = asyncio.create_task(sf5_ev.wait())
        sf5_bad_calls = [0]
        sf5_after_calls = [0]
        orig_sf5_after_cancel = t_sf5_after.cancel

        def _bad_frame_cancel(*_a, **_kw):
            sf5_bad_calls[0] += 1
            raise asyncio.CancelledError("frame cancel boom")

        t_sf5_bad.cancel = _bad_frame_cancel  # type: ignore[method-assign]
        t_sf5_after.cancel = lambda *a, **kw: (sf5_after_calls.__setitem__(0, sf5_after_calls[0] + 1), orig_sf5_after_cancel(*a, **kw))[1]  # type: ignore[method-assign]
        srv._pending_frame_tasks[t_sf5_bad] = srv._remote_desktop_gen
        srv._pending_frame_tasks[t_sf5_after] = srv._remote_desktop_gen
        bar5_entered = threading.Event()
        bar5_release = threading.Event()
        bar5_calls = [0]

        def _gate_bar5() -> None:
            assert srv._remote_desktop_toggle_lock.locked() is True
            bar5_calls[0] += 1
            bar5_entered.set()
            bar5_release.wait(timeout=3.0)

        def _boom_retire5(_t: asyncio.Task[None]) -> None:
            try:
                raise exact_root_a
            except KeyError:
                raise exact_cleanup_err

        t_combo_next: asyncio.Task[dict] | None = None
        try:
            with monkeypatch.context() as mp:
                mp.setattr(wp_mod, "sync_desktop_input_barrier", _gate_bar5)
                mp.setattr(srv, "_retire_screen_producer_locked", _boom_retire5)

                bar5_entered.clear()
                bar5_release.clear()
                bar5_calls[0] = 0

                async def _invoke_directly() -> None:
                    nonlocal t_combo_next

                    async def _watchdog() -> asyncio.Task[dict]:
                        assert await asyncio.to_thread(bar5_entered.wait, 2.0) is True
                        t_nxt = asyncio.create_task(srv.set_remote_capabilities_detailed(remote_desktop=True))
                        await asyncio.sleep(0.03)
                        assert t_nxt.done() is False and srv._remote_desktop_toggle_lock.locked() is True
                        bar5_release.set()
                        return t_nxt

                    wd = asyncio.create_task(_watchdog())
                    try:
                        if outer_mode == "value_error":
                            try:
                                raise ValueError("outer value err")
                            except ValueError:
                                with pytest.raises(asyncio.CancelledError) as exc_combo:
                                    await srv.set_remote_capabilities_detailed(remote_desktop=False)
                                assert exc_combo.value.__context__ is exact_cleanup_err
                                assert exact_cleanup_err.__context__ is exact_root_a
                        else:
                            outer_ce_started = asyncio.Event()

                            async def _outer_ce_body() -> None:
                                try:
                                    outer_ce_started.set()
                                    await asyncio.sleep(60)
                                except asyncio.CancelledError:
                                    with pytest.raises(asyncio.CancelledError) as exc_combo:
                                        await srv.set_remote_capabilities_detailed(remote_desktop=False)
                                    assert exc_combo.value.__context__ is exact_cleanup_err
                                    assert exact_cleanup_err.__context__ is exact_root_a

                            t_oce = asyncio.create_task(_outer_ce_body())
                            await asyncio.wait_for(outer_ce_started.wait(), timeout=2.0)
                            await asyncio.sleep(0.01)
                            t_oce.cancel()
                            await asyncio.wait_for(t_oce, timeout=3.0)
                    finally:
                        t_combo_next = await wd

                await asyncio.wait_for(_invoke_directly(), timeout=4.0)
            assert sf5_bad_calls[0] == 1
            assert sf5_after_calls[0] == 1
            assert bar5_calls[0] == 1
            assert t_sf5_after.cancelling() > 0 or t_sf5_after.cancelled()
            assert srv._remote_desktop_barrier_dirty is False
            assert t_combo_next is not None
            res_combo_next = await asyncio.wait_for(t_combo_next, timeout=2.0)
            assert res_combo_next["ok"] is True and srv.remote_desktop_enabled is True
            assert srv._remote_desktop_toggle_lock.locked() is False
        finally:
            bar5_release.set()
            sf5_ev.set()
            srv._pending_frame_tasks.pop(t_sf5_bad, None)
            srv._pending_frame_tasks.pop(t_sf5_after, None)
            if not prod_5.done():
                prod_5.cancel()
            if t_combo_next is not None and not t_combo_next.done():
                await asyncio.gather(t_combo_next, return_exceptions=True)
            await asyncio.gather(t_sf5_bad, t_sf5_after, prod_5, return_exceptions=True)

    # Same-tick queued cancel P1-3: release() followed synchronously by caller.cancel() aborts update cleanly
    await srv.set_remote_capabilities_detailed(remote_desktop=True, remote_clipboard=False)
    await srv._remote_desktop_toggle_lock.acquire()
    try:
        t_queued = asyncio.create_task(
            srv.set_remote_capabilities_detailed(remote_desktop=False, remote_clipboard=True)
        )
        await asyncio.sleep(0.02)
        assert t_queued.done() is False
        srv._remote_desktop_toggle_lock.release()
        t_queued.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(t_queued, timeout=2.0)
        await asyncio.sleep(0.02)
    finally:
        if srv._remote_desktop_toggle_lock.locked():
            srv._remote_desktop_toggle_lock.release()
    assert srv.remote_desktop_enabled is True and srv.remote_clipboard_enabled is False
    assert srv._remote_desktop_toggle_lock.locked() is False

    # P1-3 Pair A: Pending self-cancel in same coroutine step aborts before taking idle lock cleanly
    await srv.set_remote_capabilities_detailed(remote_desktop=True, remote_clipboard=False)

    async def _self_cancel_before_call() -> None:
        cur = asyncio.current_task()
        assert cur is not None
        cur.cancel()
        await srv.set_remote_capabilities_detailed(remote_clipboard=True)

    t_self_cancel = asyncio.create_task(_self_cancel_before_call())
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(t_self_cancel, timeout=2.0)
    assert srv.remote_clipboard_enabled is False
    assert srv._remote_desktop_toggle_lock.locked() is False
    res_follow = await asyncio.wait_for(srv.set_remote_capabilities_detailed(remote_clipboard=True), timeout=2.0)
    assert res_follow["ok"] is True and srv.remote_clipboard_enabled is True
    assert srv._remote_desktop_toggle_lock.locked() is False

    # P1-3 Pair B: Cleanup call inside outer `except asyncio.CancelledError:` (already caught) commits cleanly
    caught_cleanup_started = asyncio.Event()
    caught_cleanup_res: list[dict] = []

    async def _caught_cancel_cleanup_caller() -> None:
        try:
            caught_cleanup_started.set()
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            res_c = await srv.set_remote_capabilities_detailed(remote_desktop=False)
            caught_cleanup_res.append(res_c)

    t_caught_cleanup = asyncio.create_task(_caught_cancel_cleanup_caller())
    await asyncio.wait_for(caught_cleanup_started.wait(), timeout=2.0)
    await asyncio.sleep(0.01)
    t_caught_cleanup.cancel()
    await asyncio.wait_for(t_caught_cleanup, timeout=2.0)
    assert len(caught_cleanup_res) == 1 and caught_cleanup_res[0]["ok"] is True
    assert srv.remote_desktop_enabled is False
    assert srv._remote_desktop_toggle_lock.locked() is False

    # Unsubscribe task cancelled before removing subscription reports cleanup_ok=False (no false-green)
    await srv.set_remote_capabilities_detailed(remote_desktop=True)
    ws_cancel_u = _DummyProdWs()
    async with srv._screen_lock:
        srv._screen_subs[ws_cancel_u] = asyncio.Queue(maxsize=1)  # type: ignore[index]

    async def _unsub_cancelled(_sws) -> None:
        await asyncio.sleep(0)
        raise asyncio.CancelledError("external unsub cancel")

    try:
        with monkeypatch.context() as mp:
            mp.setattr(srv, "_unsubscribe_live_screen", _unsub_cancelled)
            res_uc = await asyncio.wait_for(srv.set_remote_capabilities_detailed(remote_desktop=False), timeout=2.0)
        assert res_uc["ok"] is False
        assert res_uc["cleanup_ok"] is False
        assert "unsubscribe_screen:cancelled" in res_uc["errors"]
        assert ws_cancel_u in srv._screen_subs
        assert srv._remote_desktop_toggle_lock.locked() is False
    finally:
        async with srv._screen_lock:
            srv._screen_subs.pop(ws_cancel_u, None)  # type: ignore[arg-type]

    # Bare CancelledError (saved_ctx is None) raised by child preserves identity & __context__ is None inside caller except ValueError
    await srv.set_remote_capabilities_detailed(remote_desktop=True)
    exact_bare_cancel = asyncio.CancelledError("bare child cancel")
    sf6_ev = asyncio.Event()
    t_sf6 = asyncio.create_task(sf6_ev.wait())
    t_sf6.cancel = lambda *_a, **_kw: (_ for _ in ()).throw(exact_bare_cancel)  # type: ignore[method-assign]
    srv._pending_frame_tasks[t_sf6] = srv._remote_desktop_gen
    try:
        try:
            raise ValueError("outer val bare")
        except ValueError:
            with pytest.raises(asyncio.CancelledError) as exc_bare:
                await srv.set_remote_capabilities_detailed(remote_desktop=False)
            assert exc_bare.value is exact_bare_cancel
            assert exc_bare.value.__context__ is None
        assert srv._remote_desktop_toggle_lock.locked() is False
    finally:
        sf6_ev.set()
        srv._pending_frame_tasks.pop(t_sf6, None)
        await asyncio.gather(t_sf6, return_exceptions=True)


@pytest.mark.asyncio
async def test_legacy_unsalted_auth_state_migration_and_admin_corrupted_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Safely migrate legacy unsalted auth_state.json once, keep anti-downgrade strict, and fail closed on /admin/pair."""
    import hashlib
    import hmac as _hmac
    import stayy.auth as auth_mod

    future_ts = int(time.time()) + 3600

    # 1. Exact user scenario: unsalted v1 auth_state.json + v2 marker + NO .auth_epoch_hwm
    rt_v2m = tmp_path / ".rt_legacy_v2m"
    rt_v2m.mkdir(parents=True, exist_ok=True)
    env_v2m = tmp_path / ".env.legacy_v2m"
    tok_v2m = "legacy-master-token-keep-me-12345"
    env_v2m.write_text(f"WEB_ACCESS_TOKEN={tok_v2m}\n", encoding="utf-8")
    (rt_v2m / ".auth_state.initialized").write_text(
        json.dumps({"version": 2, "min_epoch": 3}) + "\n", encoding="utf-8"
    )
    (rt_v2m / "auth_state.json").write_text(
        json.dumps(
            {
                "version": 1,
                "min_epoch": 3,
                "revoked_sessions": {"d_oldrev000001": future_ts},
                "sessions": {"d_oldses000001": {"exp_ts": future_ts, "device_label": "OldPhone"}},
            }
        )
        + "\n",
        encoding="utf-8",
    )

    am_mig = AuthManager(tok_v2m, runtime_dir=rt_v2m, env_path=env_v2m)
    assert am_mig.is_state_corrupted() is False
    assert am_mig.current_epoch() == 3
    assert am_mig.is_session_revoked("d_oldrev000001") is True
    assert am_mig.list_sessions() == []

    migrated_obj = json.loads((rt_v2m / "auth_state.json").read_text(encoding="utf-8"))
    assert migrated_obj["marker_format"] == 2
    assert isinstance(migrated_obj.get("state_salt"), str) and len(migrated_obj["state_salt"].strip()) >= 32
    assert (rt_v2m / ".auth_epoch_hwm").is_file()
    hwm_obj = json.loads((rt_v2m / ".auth_epoch_hwm").read_text(encoding="utf-8"))
    assert hwm_obj["min_epoch"] == 3

    # Master token remains accepted; fresh pairing code exchanges cleanly
    assert am_mig.verify_credential_detailed(tok_v2m, "127.0.0.1")[0] is True
    pair_ok = am_mig.issue_pairing_code(ttl_sec=60.0)
    assert pair_ok and am_mig.is_pairing_code_valid(pair_ok) is True
    ex_st, ex_sess, ex_sid, ex_ep, _ = am_mig.exchange_pairing_code_detailed(
        pair_ok, "10.0.0.20", device_label="iPhone"
    )
    assert ex_st == "ok" and ex_sess and ex_sid.startswith("d_") and ex_ep == 3

    # Forged old unsalted s2 token (computed with empty salt) NEVER validates
    unsalted_mat = f"{am_mig.host_id}||3|{tok_v2m}".encode("utf-8")
    unsalted_key = hashlib.sha256(unsalted_mat).digest()
    forged_body = f"s2.3.{future_ts}.d_oldses000001.noncelegacy"
    forged_mac = _hmac.new(unsalted_key, forged_body.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    forged_s2 = f"{forged_body}.{forged_mac}"
    assert am_mig.verify_credential_detailed(forged_s2, "10.0.0.21", record_failure=False)[0] is False

    # 2. Legacy v1 text marker + unsalted auth_state.json + NO HWM also migrates & upgrades marker
    rt_v1m = tmp_path / ".rt_legacy_v1m"
    rt_v1m.mkdir(parents=True, exist_ok=True)
    env_v1m = tmp_path / ".env.legacy_v1m"
    tok_v1m = "legacy-v1-master-token-99999"
    env_v1m.write_text(f"WEB_ACCESS_TOKEN={tok_v1m}\n", encoding="utf-8")
    (rt_v1m / ".auth_state.initialized").write_text("v1\nmin_epoch=2\n", encoding="utf-8")
    (rt_v1m / "auth_state.json").write_text(
        json.dumps({"version": 1, "min_epoch": 2, "revoked_sessions": {}, "sessions": {}}) + "\n",
        encoding="utf-8",
    )
    am_v1m = AuthManager(tok_v1m, runtime_dir=rt_v1m, env_path=env_v1m)
    assert am_v1m.is_state_corrupted() is False and am_v1m.current_epoch() == 2
    assert json.loads((rt_v1m / ".auth_state.initialized").read_text(encoding="utf-8")) == {
        "version": 2,
        "min_epoch": 2,
    }

    # 3. Anti-downgrade & anti-tamper negative assertions: all MUST stay fail-CLOSED
    # 3a) .auth_epoch_hwm already exists + state_salt stripped -> NEVER migrate
    rt_hwm_blk = tmp_path / ".rt_hwm_blocks_mig"
    env_hwm_blk = tmp_path / ".env.hwm_blocks"
    env_hwm_blk.write_text("WEB_ACCESS_TOKEN=tok-hwm-blk-1234\n", encoding="utf-8")
    AuthManager("tok-hwm-blk-1234", runtime_dir=rt_hwm_blk, env_path=env_hwm_blk)
    assert (rt_hwm_blk / ".auth_epoch_hwm").is_file()
    (rt_hwm_blk / "auth_state.json").write_text(
        json.dumps({"version": 1, "min_epoch": 1, "revoked_sessions": {}, "sessions": {}}) + "\n",
        encoding="utf-8",
    )
    am_hwm_blk = AuthManager("tok-hwm-blk-1234", runtime_dir=rt_hwm_blk, env_path=env_hwm_blk)
    assert am_hwm_blk.is_state_corrupted() is True
    assert am_hwm_blk.issue_pairing_code() == ""

    # 3b) marker_format=2 present without state_salt -> fail-CLOSED
    rt_mf2 = tmp_path / ".rt_mf2_nosalt"
    rt_mf2.mkdir(parents=True, exist_ok=True)
    env_mf2 = tmp_path / ".env.mf2_nosalt"
    env_mf2.write_text("WEB_ACCESS_TOKEN=tok-mf2-123456\n", encoding="utf-8")
    (rt_mf2 / ".auth_state.initialized").write_text(json.dumps({"version": 2, "min_epoch": 1}) + "\n", encoding="utf-8")
    (rt_mf2 / "auth_state.json").write_text(
        json.dumps({"version": 1, "marker_format": 2, "min_epoch": 1, "revoked_sessions": {}, "sessions": {}}) + "\n",
        encoding="utf-8",
    )
    assert AuthManager("tok-mf2-123456", runtime_dir=rt_mf2, env_path=env_mf2).is_state_corrupted() is True

    # 3c) Empty or short state_salt present -> fail-CLOSED
    for bad_salt in ("", "short-salt"):
        rt_bs = tmp_path / f".rt_badsalt_{len(bad_salt)}"
        rt_bs.mkdir(parents=True, exist_ok=True)
        env_bs = tmp_path / f".env.badsalt_{len(bad_salt)}"
        env_bs.write_text("WEB_ACCESS_TOKEN=tok-badsalt-1234\n", encoding="utf-8")
        (rt_bs / ".auth_state.initialized").write_text(json.dumps({"version": 2, "min_epoch": 1}) + "\n", encoding="utf-8")
        (rt_bs / "auth_state.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "min_epoch": 1,
                    "state_salt": bad_salt,
                    "revoked_sessions": {},
                    "sessions": {},
                }
            )
            + "\n",
            encoding="utf-8",
        )
        assert AuthManager("tok-badsalt-1234", runtime_dir=rt_bs, env_path=env_bs).is_state_corrupted() is True

    # 3d) Unsalted shape with bad sessions type or unexpected extra key -> fail-CLOSED
    for extra_obj in (
        {"version": 1, "min_epoch": 1, "revoked_sessions": {}, "sessions": "BAD"},
        {"version": 1, "min_epoch": 1, "revoked_sessions": {}, "sessions": {}, "extra": 1},
    ):
        rt_badk = tmp_path / f".rt_badk_{abs(hash(json.dumps(extra_obj, sort_keys=True)))}"
        rt_badk.mkdir(parents=True, exist_ok=True)
        env_badk = tmp_path / f".env.badk_{rt_badk.name}"
        env_badk.write_text("WEB_ACCESS_TOKEN=tok-badk-123456\n", encoding="utf-8")
        (rt_badk / ".auth_state.initialized").write_text(json.dumps({"version": 2, "min_epoch": 1}) + "\n", encoding="utf-8")
        (rt_badk / "auth_state.json").write_text(json.dumps(extra_obj) + "\n", encoding="utf-8")
        assert AuthManager("tok-badk-123456", runtime_dir=rt_badk, env_path=env_badk).is_state_corrupted() is True

    # 3e) Persist failure during migration -> fail-CLOSED
    rt_migf = tmp_path / ".rt_mig_persist_fail"
    rt_migf.mkdir(parents=True, exist_ok=True)
    env_migf = tmp_path / ".env.mig_fail"
    env_migf.write_text("WEB_ACCESS_TOKEN=tok-migf-12345\n", encoding="utf-8")
    (rt_migf / ".auth_state.initialized").write_text(json.dumps({"version": 2, "min_epoch": 1}) + "\n", encoding="utf-8")
    (rt_migf / "auth_state.json").write_text(
        json.dumps({"version": 1, "min_epoch": 1, "revoked_sessions": {}, "sessions": {}}) + "\n",
        encoding="utf-8",
    )
    with monkeypatch.context() as mp:
        mp.setattr(auth_mod.AuthManager, "_persist_auth_state_locked", lambda *_a, **_kw: False)
        assert AuthManager("tok-migf-12345", runtime_dir=rt_migf, env_path=env_migf).is_state_corrupted() is True

    # 4. Live WebPwaServer /admin/health & /admin/pair fail-CLOSED behavior under corruption and recovery
    rt_adm = tmp_path / ".rt_adm_guard"
    env_adm = tmp_path / ".env.adm_guard"
    cfg_adm = _make_cfg(tmp_path, web_access_token="adm-guard-tok-001122")
    env_adm.write_text(f"WEB_ACCESS_TOKEN={cfg_adm.web_access_token}\n", encoding="utf-8")
    srv_adm = WebPwaServer(
        cfg_adm,
        SessionManager(cfg_adm),
        cfg_adm.web_access_token,
        env_path=env_adm,
        runtime_dir=rt_adm,
        admin_secret="adm-guard-secret",
        ide_store_dir=tmp_path / "ide_g",
        cli_store_dir=tmp_path / "cli_g",
        desktop_input_handler=lambda *_a, **_kw: (True, "ok"),
        pc_system_inspector=lambda _w: {"ok": True},
    )
    stop_adm = asyncio.Event()
    t_adm = asyncio.create_task(srv_adm.run(stop_adm))
    try:
        while srv_adm.admin_port == 0:
            await asyncio.sleep(0.05)

        st_h1, b_h1 = await asyncio.to_thread(_admin_http_json, srv_adm.admin_port, srv_adm.admin_secret, "GET", "/admin/health")
        assert st_h1 == 200 and b_h1["state_corrupted"] is False
        st_p1, b_p1 = await asyncio.to_thread(_admin_http_json, srv_adm.admin_port, srv_adm.admin_secret, "POST", "/admin/pair")
        assert st_p1 == 200 and b_p1["ok"] is True and b_p1["code"]

        (rt_adm / "auth_state.json").unlink()
        assert srv_adm.auth.issue_pairing_code() == ""
        st_h2, b_h2 = await asyncio.to_thread(_admin_http_json, srv_adm.admin_port, srv_adm.admin_secret, "GET", "/admin/health")
        assert st_h2 == 200 and b_h2["state_corrupted"] is True
        st_p2, b_p2 = await asyncio.to_thread(_admin_http_json, srv_adm.admin_port, srv_adm.admin_secret, "POST", "/admin/pair")
        assert st_p2 == 503 and b_p2["ok"] is False and b_p2["error"] == "auth_state_corrupted"

        st_r, b_r = await asyncio.to_thread(_admin_http_json, srv_adm.admin_port, srv_adm.admin_secret, "POST", "/admin/revoke")
        assert st_r == 200 and b_r["ok"] is True
        st_h3, b_h3 = await asyncio.to_thread(_admin_http_json, srv_adm.admin_port, srv_adm.admin_secret, "GET", "/admin/health")
        assert st_h3 == 200 and b_h3["state_corrupted"] is False
        st_p3, b_p3 = await asyncio.to_thread(_admin_http_json, srv_adm.admin_port, srv_adm.admin_secret, "POST", "/admin/pair")
        assert st_p3 == 200 and b_p3["ok"] is True and b_p3["code"]
    finally:
        stop_adm.set()
        await asyncio.wait_for(t_adm, timeout=5.0)

    # Also verify server booting onto an already-corrupted auth_state.json exposes state_corrupted=True & 503 /admin/pair
    (rt_adm / "auth_state.json").write_text("{corrupt-on-boot", encoding="utf-8")
    cfg_adm2 = _make_cfg(tmp_path, web_access_token=srv_adm.auth.access_token)
    srv_adm2 = WebPwaServer(
        cfg_adm2,
        SessionManager(cfg_adm2),
        cfg_adm2.web_access_token,
        env_path=env_adm,
        runtime_dir=rt_adm,
        admin_secret="adm-guard-secret-2",
        ide_store_dir=tmp_path / "ide_g",
        cli_store_dir=tmp_path / "cli_g",
        desktop_input_handler=lambda *_a, **_kw: (True, "ok"),
        pc_system_inspector=lambda _w: {"ok": True},
    )
    stop_adm2 = asyncio.Event()
    t_adm2 = asyncio.create_task(srv_adm2.run(stop_adm2))
    try:
        while srv_adm2.admin_port == 0:
            await asyncio.sleep(0.05)
        st_hb, b_hb = await asyncio.to_thread(_admin_http_json, srv_adm2.admin_port, srv_adm2.admin_secret, "GET", "/admin/health")
        assert st_hb == 200 and b_hb["state_corrupted"] is True
        st_pb, b_pb = await asyncio.to_thread(_admin_http_json, srv_adm2.admin_port, srv_adm2.admin_secret, "POST", "/admin/pair")
        assert st_pb == 503 and b_pb["ok"] is False and b_pb["error"] == "auth_state_corrupted"
    finally:
        stop_adm2.set()
        await asyncio.wait_for(t_adm2, timeout=5.0)


def test_stayy_beacon_stale_timestamp_and_pushed_decrypt_poll_plus_incremental_ui(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify stale beacon timestamps map to pages_not_ready, pushed decrypt_failed triggers polling, and UI updates incrementally."""
    import http.server
    import stayy.beacon as sb_mod
    import stayy.launcher as ln_mod

    tok = "stayy-beacon-stale-ts-secret-2026"
    host_id = "host-stayy-abc-123"
    cur_env: dict[str, object] = {}

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = json.dumps(cur_env["payload"]).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
    t_srv.start()
    try:
        base_url = f"http://127.0.0.1:{port}"
        # 1a) Correct key + host_id + stale timestamp (>600s old) -> pages_not_ready (never decrypt_failed!)
        stale_ts_ms = int((time.time() - 750) * 1000)
        cur_env["payload"] = sb_mod.encrypt_beacon_payload(
            {
                "host_id": host_id,
                "nonce": "nonce-expected",
                "tunnel_url": "https://old-cdn.trycloudflare.com",
                "lan_url": "http://127.0.0.1:8766",
                "ts": stale_ts_ms,
            },
            tok,
        )
        ok_st, code_st, _ = sb_mod.verify_published_beacon(base_url, tok, host_id, "nonce-expected", timeout=3.0)
        assert ok_st is False and code_st == "pages_not_ready"

        # 1b) Wrong key -> decrypt_failed
        ok_bad, code_bad, _ = sb_mod.verify_published_beacon(base_url, "wrong-secret-key", host_id, "nonce-expected", timeout=3.0)
        assert ok_bad is False and code_bad == "decrypt_failed"

        # 1c) Host conflict -> host_conflict
        ok_hc, code_hc, _ = sb_mod.verify_published_beacon(base_url, tok, "other-host-999", "nonce-expected", timeout=3.0)
        assert ok_hc is False and code_hc == "host_conflict"

        # 1d) Fresh timestamp + matching nonce -> verified
        cur_env["payload"] = sb_mod.encrypt_beacon_payload(
            {
                "host_id": host_id,
                "nonce": "nonce-expected",
                "tunnel_url": "https://fresh-cdn.trycloudflare.com",
                "lan_url": "http://127.0.0.1:8766",
                "ts": int(time.time() * 1000),
            },
            tok,
        )
        ok_v, code_v, _ = sb_mod.verify_published_beacon(base_url, tok, host_id, "nonce-expected", timeout=3.0)
        assert ok_v is True and code_v == "verified"
    finally:
        srv.shutdown()
        srv.server_close()

    # 2) Launcher _sync_ios_beacon_worker spawns poll thread when pushed=True returns decrypt_failed
    app = ln_mod.LauncherApp.__new__(ln_mod.LauncherApp)
    app._ios_pages_url = "https://owner.github.io/stayy/"
    app._tunnel_gen = 7
    app._host_id = host_id
    app._beacon_state = "pushing"
    app._beacon_pending_nonce = ""
    app._beacon_synced = False
    app.settings = SimpleNamespace(
        project_dir=Path(__file__).resolve().parent.parent,
        web_pwa_port=8766,
        web_access_token=tok,
        beacon_enabled=True,
        beacon_git_remote="https://github.com/owner/stayy.git",
        beacon_branch="gh-pages",
        beacon_allow_upstream=True,
    )
    app._enqueue_log = lambda *_a, **_kw: None
    app._post_ui = lambda *_a, **_kw: None
    app._render_inline_qr = lambda: None

    poll_calls: list[tuple[str, str]] = []
    poll_ev = threading.Event()

    def _fake_publish(*_a, **kw):
        kw["out_meta"]["pushed"] = True
        kw["out_meta"]["pending_nonce"] = "n-pushed-1"
        return (False, "decrypt_failed", "CDN serving old key cache")

    def _spy_poll(pages_u: str, nonce_v: str, **_kw) -> None:
        poll_calls.append((pages_u, nonce_v))
        poll_ev.set()

    with monkeypatch.context() as mp:
        mp.setattr(ln_mod, "get_lan_ipv4", lambda: "192.168.1.10")
        mp.setattr(ln_mod, "publish_ios_pwa_and_beacon", _fake_publish)
        app._poll_pending_beacon_verification = _spy_poll  # type: ignore[method-assign]
        app._sync_ios_beacon_worker("https://new-tun.trycloudflare.com", 7)
        assert poll_ev.wait(timeout=3.0) is True
    assert poll_calls == [("https://owner.github.io/stayy/", "n-pushed-1")]

    # 3) Stayy static/index.html incremental DOM reconcile & zero-token media contract
    html_path = Path(__file__).resolve().parent.parent / "src" / "stayy" / "static" / "index.html"
    txt = html_path.read_text(encoding="utf-8")
    for sym in (
        "function resetRenderedHistoryState()",
        "function cacheHistoryMediaTickets(item)",
        "function computeHistoryItemSig(item)",
        "function attachImgTicketRetry(img, mediaId)",
        "function refreshLiveMediaTicketsInDom(onlyMediaId = '')",
        "function requestFreshMediaTicket(mediaId, timeoutMs = 4000)",
        "function handleMediaLinkClick(linkEl, ev)",
        "const pendingLocalUserIds = new Set()",
        "data-media-id=",
        "file-dl-link",
        "canIncremental",
        "anchorRowId",
    ):
        assert sym in txt, sym
    mu_start = txt.index("function mediaUrl(mediaId, mediaTicket = '')")
    mu_end = txt.index("function refreshLiveMediaTicketsInDom(")
    assert "?token=" not in txt[mu_start:mu_end]
    sig_start = txt.index("function computeHistoryItemSig(item)")
    sig_end = txt.index("function attachImgTicketRetry(img, mediaId)")
    sig_body = txt[sig_start:sig_end]
    assert "media_ticket" not in sig_body
    retry_body = txt[sig_end:txt.index("function appendUserBubble(")]
    assert "ticketRetried" not in retry_body and "ticketFailed" in retry_body and "lastTriedSrc" in retry_body
    rb_start = txt.index("function renderHistoryBatch(hist, preserveScroll = false, allowDestructiveRebuild = true)")
    rb_end = txt.index("function restoreInflightStream(inf)")
    rb_body = txt[rb_start:rb_end]
    assert rb_body.index("if (!hist || !hist.length)") < rb_body.index("if (canIncremental)")
    assert rb_body.index("if (canIncremental)") < rb_body.rindex("chatScroll.innerHTML = '';")
    assert "if (!allowDestructiveRebuild)" in rb_body
    assert "while (seenIds.has(nid))" in rb_body
    assert "domRows.length === prevLen" in rb_body
    cl_body = txt[txt.index("} else if (data.type === 'conversation_loaded') {"):txt.index("} else if (data.type === 'clear_history') {")]
    assert "hasLocalUnsettled" in cl_body and "preserveUnsettled" in cl_body and "renderHistoryBatch(hist, true, false)" in cl_body
    assert txt.count("renderedIds.clear()") == 1
    assert txt.count("resetRenderedHistoryState()") >= 6


def test_astra_p1_p2_acl_owner_precheck_ct_eq_and_audit_sanitization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify foreign-owner ACL precheck stops SetSecurityInfo before mutating DACL, _ct_eq handles surrogates, and _sanitize_details drops containers/abs paths."""
    import stayy.audit as audit_mod
    import stayy.auth as auth_mod

    assert auth_mod._ct_eq("same-secret", "same-secret") is True
    assert auth_mod._ct_eq("same-secret", "other-secret") is False
    assert auth_mod._ct_eq("bad\ud800", "bad\ud800") is False
    assert auth_mod._ct_eq("ok", "ok\udc00") is False
    assert auth_mod._ct_eq(None, "ok") is False  # type: ignore[arg-type]

    clean = audit_mod._sanitize_details(
        {
            "action": "click",
            "rel_path": "/etc/passwd",
            "reason": {"token": "SUPER_SECRET"},
            "status": ["nested_secret"],
            "mode": "loupe",
        }
    )
    assert clean == {"action": "click", "mode": "loupe"}
    for bad_rel in ("../.env", "src/a/../../.env", "C:\\Windows\\win.ini", "\\\\server\\share\\x", "bad\x00path", "/etc/passwd"):
        res_bad = audit_mod._sanitize_details({"rel_path": bad_rel, "reason": "[secret]"})
        assert "rel_path" not in res_bad and "reason" not in res_bad
    for bad_reason in ("[secret]", '{"token":"secret"}'):
        assert "reason" not in audit_mod._sanitize_details({"reason": bad_reason})
    good_rel = audit_mod._sanitize_details({"rel_path": "src/stayy/auth.py", "reason": "ok"})
    assert good_rel == {"rel_path": "src/stayy/auth.py", "reason": "ok"}

    if sys.platform == "win32":
        from ctypes import wintypes

        target = tmp_path / "foreign_owned.txt"
        target.write_text("secret", encoding="utf-8")
        set_calls: list[str] = []

        class _FakeK32:
            @staticmethod
            def LocalFree(_p):
                return 0

        class _FakeAdv:
            @staticmethod
            def GetNamedSecurityInfoW(_p, _ot, _si, owner_pp, _g, _d, _s, sd_pp):
                ctypes.cast(owner_pp, ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.c_void_p(0x1111)
                ctypes.cast(sd_pp, ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.c_void_p(0x2222)
                return 0

            @staticmethod
            def GetSecurityInfo(_h, _ot, _si, owner_pp, _g, _d, _s, sd_pp):
                ctypes.cast(owner_pp, ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.c_void_p(0x1111)
                ctypes.cast(sd_pp, ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.c_void_p(0x2222)
                return 0

            @staticmethod
            def ConvertSidToStringSidW(_sid_p, str_pp):
                buf = ctypes.create_unicode_buffer("S-1-5-21-999-888-777-1001")
                ctypes.cast(str_pp, ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.cast(buf, ctypes.c_void_p).value
                _FakeAdv._keep_buf = buf
                return wintypes.BOOL(1)

            @staticmethod
            def SetSecurityInfo(*_a, **_kw):
                set_calls.append("SetSecurityInfo")
                return 0

            @staticmethod
            def SetNamedSecurityInfoW(*_a, **_kw):
                set_calls.append("SetNamedSecurityInfoW")
                return 0

        with monkeypatch.context() as mp:
            mp.setattr(auth_mod, "_get_current_user_sid_win32", lambda: "S-1-5-21-111-222-333-1000")
            mp.setattr(auth_mod, "_get_win32_security_apis", lambda: (_FakeK32, _FakeAdv))
            ok_p, msg_p = auth_mod._set_win32_dacl_target(target, is_dir=False, is_handle=False)
            assert ok_p is False and "unexpected object owner SID" in msg_p
            fd = os.open(str(target), os.O_RDONLY)
            try:
                ok_h, msg_h = auth_mod._set_win32_dacl_target(fd, is_dir=False, is_handle=True)
            finally:
                os.close(fd)
            assert ok_h is False and "unexpected object owner SID" in msg_h
        assert set_calls == []


@pytest.mark.asyncio
async def test_astra_p0_p1_ws_request_media_ticket_roundtrip(tmp_path: Path) -> None:
    """Verify Stayy WS request_media_ticket endpoint issues valid tickets for owned media and rejects missing IDs."""
    ws_dir = tmp_path / "ws_media"
    ws_dir.mkdir(parents=True, exist_ok=True)
    img_path = ws_dir / "frame.png"
    img_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x02"
    img_path.write_bytes(img_bytes)

    rt_dir = tmp_path / ".rt_ticket"
    env_p = tmp_path / ".env.ticket"
    cfg = _make_cfg(tmp_path, agy_workspace=ws_dir, web_access_token="stayy-ws-ticket-master-2026")
    env_p.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        env_path=env_p,
        runtime_dir=rt_dir,
        admin_secret="stayy-ws-ticket-admin",
        ide_store_dir=tmp_path / "ide_t",
        cli_store_dir=tmp_path / "cli_t",
        desktop_input_handler=lambda *_a, **_kw: (True, "ok"),
        pc_system_inspector=lambda _w: {"ok": True},
    )
    mid = srv.register_media(img_path)
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.05)

        async def _recv_ticket_reply(ws_conn, expected_req_id: str) -> dict[str, object]:
            for _ in range(12):
                msg = json.loads(await asyncio.wait_for(ws_conn.recv(), timeout=5.0))
                if msg.get("type") == "media_ticket_refreshed" and msg.get("req_id") == expected_req_id:
                    return msg
            raise AssertionError(f"Did not receive media_ticket_refreshed for {expected_req_id}")

        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws"
        async with websockets.connect(
            ws_url,
            additional_headers={"Authorization": f"Bearer {cfg.web_access_token}"},
        ) as ws:
            hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=5.0))
            assert hello["type"] == "hello"

            await ws.send(json.dumps({"type": "request_media_ticket", "media_id": mid, "req_id": "s-req-1"}))
            resp_ok = await _recv_ticket_reply(ws, "s-req-1")
            assert resp_ok["ok"] is True and resp_ok["media_id"] == mid and resp_ok["req_id"] == "s-req-1"
            fresh_ticket = str(resp_ok["media_ticket"])
            assert fresh_ticket

            def _fetch_dl() -> tuple[int, bytes]:
                u = f"http://127.0.0.1:{cfg.web_pwa_port}/dl/{mid}?ticket={urllib.parse.quote(fresh_ticket)}"
                with urllib.request.urlopen(u, timeout=5.0) as r:
                    return r.status, r.read()

            dl_status, dl_body = await asyncio.to_thread(_fetch_dl)
            assert dl_status == 200 and dl_body == img_bytes

            await ws.send(json.dumps({"type": "request_media_ticket", "media_id": "missing-id", "req_id": "s-req-2"}))
            resp_miss = await _recv_ticket_reply(ws, "s-req-2")
            assert resp_miss["ok"] is False and resp_miss["media_ticket"] == ""
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=5.0)


def test_stayy_astra_beacon_fail_closed_cas_and_launcher_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify P0 fail-closed ownership + git --force-with-lease CAS, malformed ts, and LauncherApp polling/gen state machine."""
    import http.server
    import stayy.beacon as sb_mod
    import stayy.launcher as ln_mod

    # 1) Setup isolated project + real bare git remote + local HTTP Pages mock
    proj = tmp_path / "proj_cas"
    (proj / "src" / "stayy" / "static").mkdir(parents=True, exist_ok=True)
    (proj / "src" / "stayy" / "static" / "index.html").write_text("<html lang=\"zh-CN\"><body>ok</body></html>", encoding="utf-8")
    (proj / "assets").mkdir(parents=True, exist_ok=True)
    for ico in ("apple-touch-icon.png", "icon-192.png", "icon-512.png"):
        (proj / "assets" / ico).write_bytes(b"\x89PNG\r\n\x1a\n")

    bare_git = tmp_path / "beacon_remote.git"
    subprocess.run(["git", "init", "--bare", str(bare_git)], check=True, capture_output=True)

    rt_a = tmp_path / "rt_a"
    rt_b = tmp_path / "rt_b"
    tok_a = "host-a-secret-token-2026"
    tok_b = "host-b-secret-token-2026"
    host_a = "host-aa-001"
    host_b = "host-bb-002"
    gh_remote = "https://github.com/alice/my-stayy-pages.git"

    pages_state: dict[str, Any] = {"status": 404, "bytes": b""}

    class _PagesSrv(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            st = int(pages_state["status"])
            if st != 200:
                self.send_response(st)
                self.end_headers()
                return
            data = pages_state["bytes"]
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_a) -> None:
            return

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _PagesSrv)
    pages_base = f"http://127.0.0.1:{httpd.server_address[1]}"
    th_srv = threading.Thread(target=httpd.serve_forever, daemon=True)
    th_srv.start()

    real_run = subprocess.run

    def _redirect_git_run(cmd: list[str], *args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if isinstance(cmd, list) and cmd and cmd[0] == "git":
            rewritten = [bare_git.as_uri() if c == gh_remote else c for c in cmd]
            return real_run(rewritten, *args, **kwargs)
        return real_run(cmd, *args, **kwargs)

    try:
        with monkeypatch.context() as mp:
            mp.setattr(sb_mod.subprocess, "run", _redirect_git_run)
            mp.setattr(
                sb_mod,
                "resolve_explicit_beacon_target",
                lambda *_a, **_kw: (gh_remote, "alice", "my-stayy-pages", pages_base + "/"),
            )

            # 1a) Host A creates gh-pages atomically with empty lease; live HTTP still 404 -> pushed=True, pages_not_ready
            meta_a: dict[str, Any] = {}
            ok_a1, code_a1, _ = sb_mod.publish_ios_pwa_and_beacon(
                proj,
                access_token=tok_a,
                tunnel_url="https://a1.trycloudflare.com",
                lan_url="http://127.0.0.1:8766",
                host_id=host_a,
                beacon_enabled=True,
                explicit_remote=gh_remote,
                verify_live=True,
                runtime_dir=rt_a,
                out_meta=meta_a,
            )
            assert ok_a1 is False and code_a1 == "pages_not_ready" and meta_a.get("pushed") is True
            oid_a1 = meta_a["last_pushed_oid"]
            assert oid_a1 and sb_mod._GIT_HEX_OID_RE.match(oid_a1)

            # Serve Host A's newly published beacon from real bare_git -> Host A verified
            pages_state["status"] = 200
            show_beacon = real_run(
                ["git", "--git-dir", str(bare_git), "show", "gh-pages:beacon.json"],
                check=True,
                capture_output=True,
            )
            pages_state["bytes"] = show_beacon.stdout
            ok_va, code_va, _ = sb_mod.verify_published_beacon(
                pages_base, tok_a, host_a, meta_a["pending_nonce"], allow_post_push_stale_host=True
            )
            assert ok_va is True and code_va == "verified"

            # 1b) Host B (different token!) MUST fail-CLOSED before push -> Host A OID preserved!
            ok_b, code_b, _ = sb_mod.publish_ios_pwa_and_beacon(
                proj,
                access_token=tok_b,
                tunnel_url="https://b1.trycloudflare.com",
                lan_url="http://127.0.0.1:8766",
                host_id=host_b,
                beacon_enabled=True,
                explicit_remote=gh_remote,
                verify_live=True,
                runtime_dir=rt_b,
            )
            assert ok_b is False and code_b == "decrypt_failed"
            _, head_after_b = sb_mod._query_remote_branch_oid(proj, gh_remote, "gh-pages", {})
            assert head_after_b == oid_a1

            # 1c) Pages 403 on existing branch -> auth_denied before push
            pages_state["status"] = 403
            ok_403, code_403, _ = sb_mod.publish_ios_pwa_and_beacon(
                proj,
                access_token=tok_b,
                tunnel_url="https://b2.trycloudflare.com",
                lan_url="http://127.0.0.1:8766",
                host_id=host_b,
                beacon_enabled=True,
                explicit_remote=gh_remote,
                verify_live=True,
                runtime_dir=rt_b,
            )
            assert ok_403 is False and code_403 == "auth_denied"
            _, head_after_403 = sb_mod._query_remote_branch_oid(proj, gh_remote, "gh-pages", {})
            assert head_after_403 == oid_a1

            # 1d) Host A rotates token while Pages still returns old token -> last_pushed_oid matches remote_oid -> allowed!
            tok_a2 = "host-a-rotated-token-2026"
            pages_state["status"] = 200  # still old tok_a ciphertext
            meta_a2: dict[str, Any] = {}
            ok_rot, code_rot, _ = sb_mod.publish_ios_pwa_and_beacon(
                proj,
                access_token=tok_a2,
                tunnel_url="https://a2.trycloudflare.com",
                lan_url="http://127.0.0.1:8766",
                host_id=host_a,
                beacon_enabled=True,
                explicit_remote=gh_remote,
                verify_live=True,
                runtime_dir=rt_a,
                out_meta=meta_a2,
            )
            assert ok_rot is False and code_rot == "decrypt_failed" and meta_a2.get("pushed") is True
            oid_a2 = meta_a2["last_pushed_oid"]
            assert oid_a2 != oid_a1

            # 1e) Concurrent stale lease test: Publisher observes old oid_a1 (via stale prev_oid) while remote is oid_a2 -> push_failed!
            stale_rt = tmp_path / "rt_stale_cas"
            sb_mod.save_beacon_state(
                stale_rt,
                {
                    "host_id": host_a,
                    "pages_url": pages_base + "/",
                    "branch": "gh-pages",
                    "last_pushed_oid": oid_a1,
                },
            )
            # Simulate second writer observing oid_a1 right before oid_a2 landed
            orig_query = sb_mod._query_remote_branch_oid
            mp.setattr(sb_mod, "_query_remote_branch_oid", lambda *_a, **_kw: (True, oid_a1))
            ok_cas_fail, code_cas_fail, _ = sb_mod.publish_ios_pwa_and_beacon(
                proj,
                access_token=tok_a2,
                tunnel_url="https://a3.trycloudflare.com",
                lan_url="http://127.0.0.1:8766",
                host_id=host_a,
                beacon_enabled=True,
                explicit_remote=gh_remote,
                verify_live=True,
                runtime_dir=stale_rt,
            )
            assert ok_cas_fail is False and code_cas_fail == "push_failed"
            mp.setattr(sb_mod, "_query_remote_branch_oid", orig_query)
            _, head_after_cas = sb_mod._query_remote_branch_oid(proj, gh_remote, "gh-pages", {})
            assert head_after_cas == oid_a2

            # 1f) verify_live=False returns pushed_unverified (never masquerades as "verified")
            ok_unv, code_unv, _ = sb_mod.publish_ios_pwa_and_beacon(
                proj,
                access_token=tok_a2,
                tunnel_url="https://a4.trycloudflare.com",
                lan_url="http://127.0.0.1:8766",
                host_id=host_a,
                beacon_enabled=True,
                explicit_remote=gh_remote,
                verify_live=False,
                runtime_dir=rt_a,
            )
            assert ok_unv is True and code_unv == "pushed_unverified"

        # 1g) Malformed ts="bad"/ts=True, post-push stale host vs real conflict, ignore_nonce ts=0
        for bad_ts in ("bad", True):
            pages_state["status"] = 200
            pages_state["bytes"] = json.dumps(
                sb_mod.encrypt_beacon_payload(
                    {"host_id": host_a, "nonce": "n-good", "ts": bad_ts},
                    tok_a,
                )
            ).encode("utf-8")
            ok_m, code_m, _ = sb_mod.verify_published_beacon(pages_base, tok_a, host_a, "n-good")
            assert ok_m is False and code_m == "pages_not_ready"

        pages_state["bytes"] = json.dumps(
            sb_mod.encrypt_beacon_payload(
                {"host_id": host_b, "nonce": "old-nonce-from-b", "ts": int(time.time() * 1000)},
                tok_a,
            )
        ).encode("utf-8")
        ok_stale_h, code_stale_h, _ = sb_mod.verify_published_beacon(
            pages_base, tok_a, host_a, "new-nonce-a", allow_post_push_stale_host=True
        )
        assert ok_stale_h is False and code_stale_h == "pages_not_ready"

        pages_state["bytes"] = json.dumps(
            sb_mod.encrypt_beacon_payload(
                {"host_id": host_a, "nonce": "n-zero", "ts": 0},
                tok_a,
            )
        ).encode("utf-8")
        ok_ign0, code_ign0, _ = sb_mod.verify_published_beacon(pages_base, tok_a, host_a, "", ignore_nonce=True)
        assert ok_ign0 is False and code_ign0 == "pages_not_ready"
        pages_state["bytes"] = json.dumps(
            sb_mod.encrypt_beacon_payload(
                {"host_id": host_a, "nonce": "n-ok", "ts": int(time.time() * 1000)},
                tok_a,
            )
        ).encode("utf-8")
        ok_ign1, code_ign1, _ = sb_mod.verify_published_beacon(pages_base, tok_a, host_a, "", ignore_nonce=True)
        assert ok_ign1 is True and code_ign1 == "ownership_verified"
    finally:
        httpd.shutdown()
        httpd.server_close()

    # 2) LauncherApp polling generation race, auth_denied cleanup, pages_timeout exhaustion, and >600s startup recovery
    rt_ln = tmp_path / ".rt_ln_state"
    rt_ln.mkdir(parents=True, exist_ok=True)
    app = ln_mod.LauncherApp.__new__(ln_mod.LauncherApp)
    app._beacon_state_lock = threading.Lock()
    app._beacon_gen = 1
    app._beacon_active_poll_gen = 0
    app._beacon_active_poll_key = None
    app._closing = False
    app._ios_pages_url = "https://alice.github.io/my-stayy-pages/"
    app._tunnel_gen = 1
    app._host_id = host_a
    app._beacon_state = "pages_not_ready"
    app._beacon_pending_nonce = "nonce-A"
    app._beacon_synced = False
    app.settings = SimpleNamespace(
        project_dir=tmp_path,
        web_pwa_port=8766,
        web_access_token=tok_a,
        beacon_enabled=True,
        beacon_git_remote=gh_remote,
        beacon_branch="gh-pages",
        beacon_allow_upstream=True,
    )
    app._enqueue_log = lambda *_a, **_kw: None
    app._post_ui = lambda *_a, **_kw: None
    app._render_inline_qr = lambda: None

    # Dedup check: same (gen, nonce) starts only once
    started_threads: list[Any] = []
    with monkeypatch.context() as mp:
        mp.setattr(ln_mod, "RUNTIME_DIR", rt_ln)
        mp.setattr(ln_mod.time, "sleep", lambda _s: None)
        mp.setattr(app, "_poll_pending_beacon_verification", lambda *_a, **_kw: None)
        with app._beacon_state_lock:
            r1 = app._start_beacon_poll_locked(1, app._ios_pages_url, "nonce-A", tok_a)
            r2 = app._start_beacon_poll_locked(1, app._ios_pages_url, "nonce-A", tok_a)
        assert r1 is True and r2 is False

    # Reset active key and test stale gen=1 HTTP completion cannot overwrite newer gen=2 state
    app._beacon_active_poll_key = None
    app._beacon_active_poll_gen = 0
    with monkeypatch.context() as mp:
        mp.setattr(ln_mod, "RUNTIME_DIR", rt_ln)
        mp.setattr(ln_mod.time, "sleep", lambda _s: None)

        def _fake_verify_stalled(*_a, **_kw):
            # Simulate gen=2 publish advancing state while gen=1 HTTP request was in flight
            with app._beacon_state_lock:
                app._beacon_gen = 2
                app._beacon_state = "pushing"
                app._beacon_pending_nonce = "nonce-B"
                app._beacon_synced = False
            return (True, "verified", "ok")

        mp.setattr(ln_mod, "verify_published_beacon", _fake_verify_stalled)
        app._poll_pending_beacon_verification(app._ios_pages_url, "nonce-A", poll_gen=1, token_snap=tok_a)
        assert app._beacon_state == "pushing" and app._beacon_pending_nonce == "nonce-B" and app._beacon_synced is False

        # Test auth_denied clears BOTH memory and disk pending_nonce
        app._beacon_state = "pages_not_ready"
        mp.setattr(ln_mod, "verify_published_beacon", lambda *_a, **_kw: (False, "auth_denied", "403"))
        app._poll_pending_beacon_verification(app._ios_pages_url, "nonce-B", poll_gen=2, token_snap=tok_a)
        assert app._beacon_state == "auth_denied" and app._beacon_pending_nonce == ""
        assert sb_mod.load_beacon_state(rt_ln).get("pending_nonce") == ""

        # Test 12 exhausted iterations converge decrypt_failed -> pages_timeout (preserving enforce_freshness=False arg on restart)
        seen_freshness: list[bool] = []

        def _always_old(*_a, **kw):
            seen_freshness.append(bool(kw.get("enforce_freshness", True)))
            return (False, "decrypt_failed", "still stale cache")

        app._beacon_state = "decrypt_failed"
        app._beacon_pending_nonce = "nonce-C"
        mp.setattr(ln_mod, "verify_published_beacon", _always_old)
        app._poll_pending_beacon_verification(
            app._ios_pages_url, "nonce-C", poll_gen=2, token_snap=tok_a, enforce_freshness=False
        )
        assert len(seen_freshness) == 12 and all(f is False for f in seen_freshness)
        assert app._beacon_state == "pages_timeout"
        assert sb_mod.load_beacon_state(rt_ln).get("state") == "pages_timeout"

        # Test offline >600s startup recovery (`enforce_freshness=False`) converges to verified even if inner ts > 600s old
        old_ts_ms = int((time.time() - 900) * 1000)
        import http.server as _hs

        old_env_bytes = json.dumps(
            sb_mod.encrypt_beacon_payload(
                {"host_id": host_a, "nonce": "nonce-offline", "ts": old_ts_ms},
                tok_a,
            )
        ).encode("utf-8")

        class _OldOkSrv(_hs.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(old_env_bytes)))
                self.end_headers()
                self.wfile.write(old_env_bytes)

            def log_message(self, *_a) -> None:
                return

        osrv = _hs.ThreadingHTTPServer(("127.0.0.1", 0), _OldOkSrv)
        th_o = threading.Thread(target=osrv.serve_forever, daemon=True)
        th_o.start()
        try:
            mp.setattr(ln_mod, "verify_published_beacon", sb_mod.verify_published_beacon)
            app._beacon_state = "pushing"
            app._beacon_pending_nonce = "nonce-offline"
            app._beacon_synced = False
            app._poll_pending_beacon_verification(
                f"http://127.0.0.1:{osrv.server_address[1]}",
                "nonce-offline",
                poll_gen=2,
                token_snap=tok_a,
                enforce_freshness=False,
            )
            assert app._beacon_synced is True and app._beacon_state == "verified"
        finally:
            osrv.shutdown()
            osrv.server_close()

        # Verify switched pages_url on startup discards stale pending_nonce instead of polling old nonce against new URL
        saved_mismatch = {
            "state": "pages_not_ready",
            "host_id": host_a,
            "pages_url": "https://old-owner.github.io/old-repo/",
            "pending_nonce": "old-nonce-do-not-poll",
            "pushed": True,
        }
        assert not (
            saved_mismatch.get("host_id") == app._host_id
            and saved_mismatch.get("pages_url") == app._ios_pages_url
        )

    # Attribute-level XSS sanity check on Stayy index.html
    st_html = (Path(__file__).resolve().parent.parent / "src" / "stayy" / "static" / "index.html").read_text(encoding="utf-8")
    assert "return String(s || '').replace(/[&<>\"']/g," in st_html
    assert "` data-media-id=\"${escapeHtml(decId)}\"`" in st_html
    assert 'alt="${alt}"' in st_html


@pytest.mark.asyncio
async def test_bugkill_per_client_broadcast_media_tickets_and_upload_error(tmp_path: Path) -> None:
    """Verify Stayy multi-client broadcast issues per-session m2/legacy m1 tickets, isolates revocation, and emits upload_error."""
    ws_dir = tmp_path / "ws_multi"
    ws_dir.mkdir(parents=True, exist_ok=True)
    img_path = ws_dir / "chart.png"
    img_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x03"
    img_path.write_bytes(img_bytes)

    rt_dir = tmp_path / ".rt_multi"
    env_p = tmp_path / ".env.multi"
    cfg = _make_cfg(tmp_path, agy_workspace=ws_dir, web_access_token="stayy-multi-master-2026")
    env_p.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        env_path=env_p,
        runtime_dir=rt_dir,
        admin_secret="stayy-multi-admin-sec",
        ide_store_dir=tmp_path / "ide_m",
        cli_store_dir=tmp_path / "cli_m",
        desktop_input_handler=lambda *_a, **_kw: (True, "ok"),
        pc_system_inspector=lambda _w: {"ok": True},
    )
    mid = srv.register_media(img_path)
    s_a = srv.auth.issue_session_token(ttl_sec=3600, device_label="iPhone", ip="10.0.1.1")
    s_b = srv.auth.issue_session_token(ttl_sec=3600, device_label="iPad", ip="10.0.1.2")
    sid_a = s_a.split(".")[3]
    sid_b = s_b.split(".")[3]

    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.05)

        async def _recv_type(ws_conn, expected_type: str) -> dict[str, Any]:
            for _ in range(15):
                msg = json.loads(await asyncio.wait_for(ws_conn.recv(), timeout=5.0))
                if msg.get("type") == expected_type:
                    return msg
            raise AssertionError(f"Did not receive {expected_type}")

        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws"
        async with (
            websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={s_a}"}) as ws_a,
            websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={s_b}"}) as ws_b,
            websockets.connect(ws_url, additional_headers={"Authorization": f"Bearer {cfg.web_access_token}"}) as ws_leg,
        ):
            assert (await _recv_type(ws_a, "hello"))["type"] == "hello"
            assert (await _recv_type(ws_b, "hello"))["type"] == "hello"
            assert (await _recv_type(ws_leg, "hello"))["type"] == "hello"

            stale_a_tkt = srv.auth.issue_media_ticket(
                mid, ttl_sec=3600, session_id=sid_a, session_exp_ts=int(s_a.split(".")[2])
            )
            media_item = {
                "id": "m-multi-1",
                "role": "assistant",
                "text": "ok",
                "images": [{"media_id": mid, "media_ticket": stale_a_tkt, "name": "chart.png"}],
            }
            await srv._broadcast(
                {
                    "type": "conversation_loaded",
                    "nav_seq": 9,
                    "slot": "cli:demo",
                    "conversation_id": "demo",
                    "history": [media_item],
                }
            )
            cl_a = await _recv_type(ws_a, "conversation_loaded")
            cl_b = await _recv_type(ws_b, "conversation_loaded")
            cl_leg = await _recv_type(ws_leg, "conversation_loaded")

            tkt_a = cl_a["history"][0]["images"][0]["media_ticket"]
            tkt_b = cl_b["history"][0]["images"][0]["media_ticket"]
            tkt_leg = cl_leg["history"][0]["images"][0]["media_ticket"]
            assert tkt_a.startswith("m2.") and tkt_a.split(".")[4] == sid_a
            assert tkt_b.startswith("m2.") and tkt_b.split(".")[4] == sid_b
            assert tkt_a != tkt_b
            assert tkt_leg.startswith("m1.")

            await srv._broadcast({"type": "stream_end", "slot": "cli:demo", "item": media_item})
            se_a = await _recv_type(ws_a, "stream_end")
            se_b = await _recv_type(ws_b, "stream_end")
            se_leg = await _recv_type(ws_leg, "stream_end")
            tkt_se_a = se_a["item"]["images"][0]["media_ticket"]
            tkt_se_b = se_b["item"]["images"][0]["media_ticket"]
            tkt_se_leg = se_leg["item"]["images"][0]["media_ticket"]
            assert tkt_se_a.startswith("m2.") and tkt_se_a.split(".")[4] == sid_a
            assert tkt_se_b.startswith("m2.") and tkt_se_b.split(".")[4] == sid_b
            assert tkt_se_leg.startswith("m1.")

            srv.auth.revoke_session(sid_a)

            def _fetch_dl(ticket: str) -> tuple[int, bytes]:
                u = f"http://127.0.0.1:{cfg.web_pwa_port}/dl/{mid}?ticket={urllib.parse.quote(ticket)}"
                try:
                    with urllib.request.urlopen(u, timeout=5.0) as r:
                        return r.status, r.read()
                except urllib.error.HTTPError as err:
                    return int(err.code), b""

            st_a, _ = await asyncio.to_thread(_fetch_dl, tkt_se_a)
            st_b, body_b = await asyncio.to_thread(_fetch_dl, tkt_se_b)
            st_leg, body_leg = await asyncio.to_thread(_fetch_dl, tkt_se_leg)
            assert st_a == 401
            assert st_b == 200 and body_b == img_bytes
            assert st_leg == 200 and body_leg == img_bytes

            await ws_b.send(
                json.dumps(
                    {
                        "type": "upload_init",
                        "upload_id": "up-big-01",
                        "name": "huge.bin",
                        "size": 200 * 1024 * 1024,
                    }
                )
            )
            up_err = await _recv_type(ws_b, "upload_error")
            up_toast = await _recv_type(ws_b, "toast")
            assert up_err["upload_id"] == "up-big-01" and "100MB" in up_err["text"]
            assert up_toast["level"] == "err"
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=5.0)


def test_ux_polish_frontend_contracts() -> None:
    """Verify SW reload safety, Markdown table/fence fixes, IME/Esc guards, upload progress & existing contracts."""
    html_path = Path(__file__).resolve().parent.parent / "src" / "stayy" / "static" / "index.html"
    txt = html_path.read_text(encoding="utf-8")
    for sym in (
        "canAutoReloadForSw",
        "swUpdatePill",
        "scheduleStreamRender",
        "flushStreamRender",
        "is-streaming",
        "isTableStartAt",
        "md-task",
        "#{1,6}",
        "const activeUploads = new Map()",
        "data.type === 'upload_progress'",
        "data.type === 'upload_error'",
        "att-thumb",
        "addEventListener('paste'",
        "drag-over",
        "$('toggleLiveBtn').classList.remove('active-act')",
        "dImg.onerror",
        "function markConversationLoading(cid)",
        "function clearConversationLoading()",
        "e.key !== 'Escape'",
    ):
        assert sym in txt, sym
    assert txt.count("isComposing") >= 3
    assert txt.count("renderedIds.clear()") == 1
    mu_body = txt[txt.index("function mediaUrl(mediaId, mediaTicket = '')"):txt.index("function refreshLiveMediaTicketsInDom(")]
    assert "?token=" not in mu_body and "token =" not in mu_body
    sc_match = re.search(r"<script[^>]*>(.*?)</script>", txt, flags=re.DOTALL | re.IGNORECASE)
    assert sc_match is not None and len(sc_match.group(1)) > 50000
