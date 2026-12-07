"""Stayy V3.1 full-stack bug audit & direct optimization regression tests.

Strictly isolated via `tmp_path` and `monkeypatch` — never touches production
`data/`, `.runtime/`, `.env`, or external user directories.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from stayy.agents.base import AgentSpec
from stayy.agents.desktop_apps import _running_process_names_win32
from stayy.agents.openai_compat import validate_llm_endpoint_url
from stayy.agents.registry import AgentRegistry
from stayy.agy_session import SessionManager
from stayy.config import BridgeConfig
from stayy.ecosystem import cleaner_executor, cleaner_scanner
from stayy.ecosystem.ai_cleaner import _redact_text_paths
from stayy.ecosystem.cleaner_catalog import CleanerSandboxRoots, resolve_cleaner_roots
from stayy.ecosystem.cleaner_executor import (
    _inspect_recycle_directory,
    build_frozen_plan_rows,
    execute_frozen_rows,
    freeze_sweep_targets,
)
from stayy.ecosystem.super_teams import SuperTeamsNativeService
from stayy.ecosystem.teams_adapters import (
    invoke_agent_adapter,
    validate_and_resolve_api_url,
)
from stayy.ecosystem.teams_crypto import CredentialVault, ensure_or_load_vault_master_key
from stayy.ecosystem.teams_orchestrator import NativeTeamsOrchestrator
from stayy.ecosystem.teams_store import NativeTeamsStore
from stayy.notifier import resolve_and_validate_webhook_url
from stayy.tunnel_utils import build_cloudflared_launch
from stayy.web_pwa import WebPwaServer


# ---------------------------------------------------------------------------
# 1. Network / SSRF TUN FakeIP 198.18.0.0/15 policy (unified across core + teams + webhook)
# ---------------------------------------------------------------------------


def test_tun_fakeip_allowed_only_for_https_domain_and_blocks_literals(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_getaddrinfo(host: str, port: int, type: int = 0) -> list[Any]:
        if host == "api.deepseek.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.0.42", port))]
        if host == "evil-lan.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.50", port))]
        if host.replace(".", "").isdigit():
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (host, port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)

    # Non-IP HTTPS domain resolving to RFC 2544 TUN FakeIP is allowed everywhere
    ok, _, pinned, is_lb = validate_llm_endpoint_url("https://api.deepseek.com/v1")
    assert ok is True
    assert pinned == ["198.18.0.42"]
    assert is_lb is False

    norm_u, t_pinned, t_lb = validate_and_resolve_api_url("https://api.deepseek.com/v1")
    assert norm_u == "https://api.deepseek.com/v1"
    assert t_pinned == ["198.18.0.42"]
    assert t_lb is False

    wh_ok, _, wh_pinned = resolve_and_validate_webhook_url("https://api.deepseek.com/hook")
    assert wh_ok is True
    assert wh_pinned == ["198.18.0.42"]

    # Direct 198.18.x.x IP literal, plaintext HTTP, and private LAN remain strictly blocked
    assert validate_llm_endpoint_url("https://198.18.0.42/v1")[0] is False
    assert validate_llm_endpoint_url("http://api.deepseek.com/v1")[0] is False
    assert validate_llm_endpoint_url("https://evil-lan.example.com/v1")[0] is False
    assert resolve_and_validate_webhook_url("https://198.18.0.42/hook")[0] is False
    assert resolve_and_validate_webhook_url("http://api.deepseek.com/hook")[0] is False


# ---------------------------------------------------------------------------
# 2. AgentRegistry custom API sharing + Teams cross-origin key revocation & .bak scrubbing
# ---------------------------------------------------------------------------


def test_registry_custom_api_shared_to_teams_and_url_change_revokes_key_and_scrubs_bak(
    tmp_path: Path,
) -> None:
    reg = AgentRegistry.__new__(AgentRegistry)
    reg._lock = threading.RLock()
    custom_spec = AgentSpec(
        id="api:my_proxy",
        name="My Custom Proxy",
        vendor="Custom",
        kind="openai_api",
        store="api:my_proxy",
        installed=True,
        configured=True,
        read_only_enforced=True,
        capabilities={"write": False},
        description="Custom OpenAI-compatible gateway",
        internal_meta={
            "base_url": "https://proxy-a.example.com/v1",
            "model": "custom-model-1",
            "api_key": "sk-shared-secret-aaa",
        },
    )
    reg._specs = {"api:my_proxy": custom_spec}
    assert reg.get_spec("api:my_proxy") is custom_spec
    assert len(reg.list_specs()) == 1

    data_dir = tmp_path / "teams_data"
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir(parents=True)
    master_key = ensure_or_load_vault_master_key(data_dir)
    store = NativeTeamsStore(
        data_dir,
        master_key_bytes=master_key,
        allowed_workspace_roots=[str(ws_dir)],
        agent_registry=reg,
    )

    # Custom API from registry is automatically synced with a matching DM chat
    shared_ag = store.get_agent("stayy-api-my_proxy")
    assert shared_ag is not None
    assert shared_ag["sharedFromStayy"] is True
    assert store.get_chat("dm-stayy-api-my_proxy") is not None

    # Create a custom API agent with hosted secret, rotate it (verifying .bak scrub), then change baseUrl origin
    created = store.upsert_agent(
        {
            "id": "custom-ext",
            "name": "External Model",
            "adapter": "openai_api",
            "baseUrl": "https://api-one.example.com/v1",
            "model": "m1",
            "apiKey": "sk-original-secret-111",
        }
    )
    cred_ref = created["credentialRef"]
    assert store.vault.get_secret(cred_ref) == "sk-original-secret-111"

    # Overwriting existing secret must scrub old ciphertext from .bak so old secret cannot linger on disk
    old_payload = store.vault.entries[cred_ref]["payload"]
    store.vault.set_secret(cred_ref, "sk-rotated-secret-222")
    assert store.vault.get_secret(cred_ref) == "sk-rotated-secret-222"
    new_payload = store.vault.entries[cred_ref]["payload"]
    bak_file = data_dir / "credentials.vault.json.bak"
    if bak_file.exists():
        bak_text = bak_file.read_text(encoding="utf-8")
        assert old_payload not in bak_text
        assert new_payload in bak_text

    # Changing API baseUrl origin without providing a new apiKey MUST revoke old credentialRef
    updated = store.upsert_agent(
        {
            "id": "custom-ext",
            "baseUrl": "https://attacker-two.example.com/v1",
        }
    )
    assert updated.get("credentialRef", "") == ""
    assert updated.get("apiKey", "") == ""
    assert store.vault.get_secret(cred_ref) == ""


# ---------------------------------------------------------------------------
# 3. Teams orchestrator: role alternation, extra_round_only, active stage, local CLI context & agy args
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_teams_orchestrator_context_roles_extra_round_and_active_pipeline(tmp_path: Path) -> None:
    data_dir = tmp_path / "teams"
    ws_dir = tmp_path / "proj"
    ws_dir.mkdir()
    master_key = ensure_or_load_vault_master_key(data_dir)
    store = NativeTeamsStore(data_dir, master_key_bytes=master_key, allowed_workspace_roots=[str(ws_dir)])
    store.upsert_agent(
        {"id": "ag-lead", "name": "Alpha", "adapter": "openai_api", "enabled": True, "readOnlySafe": True}
    )
    store.upsert_agent(
        {"id": "ag-rev", "name": "Beta", "adapter": "openai_api", "enabled": True, "readOnlySafe": True}
    )
    grp = store.create_group(
        name="核验群",
        member_ids=["ag-lead", "ag-rev"],
        group_mode="dual_core",
        max_rounds=1,
        read_only=True,
        workspace_dir=str(ws_dir),
    )
    chat_id = grp["id"]
    # Seed prior messages: user, Alpha, Beta, and an error message (must be filtered out)
    store.add_message(chat_id, {"id": "m-u", "role": "user", "senderName": "我", "content": "问题一", "timestamp": 1})
    store.add_message(
        chat_id,
        {"id": "m-a", "role": "assistant", "agentId": "ag-lead", "senderName": "Alpha", "content": "[Alpha]: 方案A", "timestamp": 2},
    )
    store.add_message(
        chat_id,
        {"id": "m-b", "role": "assistant", "agentId": "ag-rev", "senderName": "Beta", "content": "建议B", "timestamp": 3},
    )
    store.add_message(
        chat_id,
        {"id": "m-err", "role": "assistant", "agentId": "ag-rev", "senderName": "Beta", "content": "报错噪音", "isError": True, "timestamp": 4},
    )

    recorded_calls: list[dict[str, Any]] = []
    pipeline_events: list[dict[str, Any]] = []

    async def _fake_adapter(**kwargs: Any) -> dict[str, Any]:
        recorded_calls.append(
            {
                "agent_id": kwargs["agent"]["id"],
                "messages": list(kwargs["messages"]),
            }
        )
        if kwargs["agent"]["id"] == "ag-rev":
            return {"text": "VERDICT: LGTM\n通过", "thought": "", "aborted": False, "touchedRelPaths": set()}
        return {"text": "Alpha 确认回复", "thought": "", "aborted": False, "touchedRelPaths": set()}

    def _on_ev(ch: str, pl: dict[str, Any]) -> None:
        if ch == "chat:pipeline":
            pipeline_events.append(pl)

    orch = NativeTeamsOrchestrator(store, emit_event=_on_ev, adapter_invoker=_fake_adapter)

    # Check context role alternation for Alpha: Alpha's own msg -> assistant (prefix stripped), Beta's -> user, error filtered
    chat_obj = store.get_chat(chat_id)
    assert chat_obj is not None
    ctx_for_alpha = orch._build_conversation_context(chat_obj, current_agent=store.get_agent("ag-lead"))
    assert all("报错噪音" not in m["content"] for m in ctx_for_alpha)
    alpha_self_msgs = [m for m in ctx_for_alpha if m["role"] == "assistant"]
    assert len(alpha_self_msgs) == 1
    assert alpha_self_msgs[0]["content"] == "方案A"
    assert any(m["role"] == "user" and "[队友 Beta]: 建议B" in m["content"] for m in ctx_for_alpha)
    assert ctx_for_alpha[-1]["role"] == "user"

    # Run extra_round_only and verify both members participate & pipeline emits "active" (never "running")
    await orch.send_user_message(chat_id=chat_id, content="", extra_round_only=True, force_read_only_once=True)
    for _ in range(50):
        if not orch.is_busy(chat_id):
            break
        await asyncio.sleep(0.02)
    assert [c["agent_id"] for c in recorded_calls] == ["ag-lead", "ag-rev"]
    all_statuses = [st["status"] for ev in pipeline_events for st in ev.get("stages", [])]
    assert "active" in all_statuses
    assert "running" not in all_statuses


@pytest.mark.asyncio
async def test_local_cli_receives_full_transcript_and_agy_uses_real_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_agy = tmp_path / "agy.exe"
    fake_agy.write_bytes(b"MZ")
    captured: dict[str, Any] = {}

    async def _fake_subproc(cmd: list[str], **kwargs: Any) -> dict[str, Any]:
        captured["cmd"] = list(cmd)
        captured["prompt"] = kwargs.get("prompt", "")
        return {"text": "ok", "thought": "", "aborted": False, "touchedRelPaths": set()}

    monkeypatch.setattr("stayy.ecosystem.teams_adapters.resolve_agy_executable", lambda _x: str(fake_agy))
    monkeypatch.setattr("stayy.ecosystem.teams_adapters._run_simple_cli_subprocess", _fake_subproc)

    res = await invoke_agent_adapter(
        agent={"id": "antigravity", "name": "Antigravity", "adapter": "antigravity_sdk", "model": "gemini-2.5-pro"},
        messages=[
            {"role": "user", "content": "历史第一句：上下文保留测试"},
            {"role": "assistant", "content": "历史回复一句"},
            {"role": "user", "content": "当前最新追问"},
        ],
        prompt="当前最新追问",
        workspace_dir=str(tmp_path),
        thinking_effort="high",
        read_only=True,
    )
    assert res["text"] == "ok"
    cmd = captured["cmd"]
    assert "--print" in cmd
    assert "--disable-slash-commands" in cmd
    assert "--mode" in cmd and cmd[cmd.index("--mode") + 1] == "plan"
    assert "--sandbox" in cmd
    assert "--model" in cmd and cmd[cmd.index("--model") + 1] == "gemini-2.5-pro"
    assert "--effort" in cmd and cmd[cmd.index("--effort") + 1] == "high"
    assert "chat" not in cmd and "--no-interactive" not in cmd and "-" not in cmd
    # Full multi-turn transcript preserved instead of only last prompt
    assert "历史第一句：上下文保留测试" in captured["prompt"]
    assert "当前最新追问" in captured["prompt"]


@pytest.mark.asyncio
async def test_super_teams_dynamic_workspace_trust_streaming_delete_guard_and_abort_all(tmp_path: Path) -> None:
    ws_a = tmp_path / "ws_a"
    ws_b = tmp_path / "ws_b"
    ws_evil = tmp_path / "ws_evil"
    for d in (ws_a, ws_b, ws_evil):
        d.mkdir()

    active_holder = [str(ws_a)]
    gate = asyncio.Event()

    async def _slow_adapter(**kwargs: Any) -> dict[str, Any]:
        cancel_ev = kwargs.get("cancel_event")
        if cancel_ev is not None:
            await cancel_ev.wait()
            return {"text": "partial", "thought": "", "aborted": True, "touchedRelPaths": set()}
        await gate.wait()
        return {"text": "done", "thought": "", "aborted": False, "touchedRelPaths": set()}

    svc = SuperTeamsNativeService(
        project_dir=tmp_path,
        embedded_data_dir=tmp_path / "st_data",
        embedded_mode=True,
        allow_agent_write_fn=lambda: False,
        active_workspace_fn=lambda: active_holder[0],
        adapter_invoker=_slow_adapter,
    )
    started = await svc.start_embedded_daemon()
    assert started["ok"] is True
    assert "last_error" in svc.health_summary()

    # Switch active workspace from ws_a -> ws_b; historical ws_a stays trusted, ws_evil stays untrusted
    active_holder[0] = str(ws_b)
    ws_map, _ = svc._build_trusted_workspaces()
    assert svc._is_chat_workspace_trusted({"workspaceDir": str(ws_a)}, ws_map) is True
    assert svc._is_chat_workspace_trusted({"workspaceDir": str(ws_b)}, ws_map) is True
    assert svc._is_chat_workspace_trusted({"workspaceDir": str(ws_evil)}, ws_map) is False

    # Start an in-flight turn -> streaming message cannot be deleted -> abort_all_active_runs stops it cleanly
    assert svc._store is not None
    grp = svc._store.create_group(
        name="在途测试群",
        member_ids=["antigravity"],
        group_mode="roundtable",
        read_only=True,
        workspace_dir=str(ws_a),
    )
    cid = grp["id"]
    await svc.send_message(cid, "触发慢响应", force_read_only_once=True)
    streaming_mid = ""
    for _ in range(40):
        ch = svc._store.get_chat(cid) or {}
        for m in ch.get("messages") or []:
            if m.get("streaming") is True:
                streaming_mid = str(m["id"])
                break
        if streaming_mid:
            break
        await asyncio.sleep(0.02)
    assert streaming_mid
    del_res = await svc.delete_message(cid, streaming_mid)
    assert del_res["ok"] is False
    assert del_res["error_code"] == "message_streaming"

    aborted_cnt = await svc.abort_all_active_runs()
    assert aborted_cnt >= 1
    assert svc._orchestrator is not None and not svc._orchestrator.is_busy(cid)
    await svc.stop_embedded_daemon()


# ---------------------------------------------------------------------------
# 4. Native Space Cleaner: concurrent Win32 enum, MAX_PLAN_ENTRIES batching, .git immunity,
#    real directory byte accounting & double-backslash/space path redaction
# ---------------------------------------------------------------------------


def test_space_cleaner_v31_optimizations_and_safety_fixes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 4a. Concurrent Win32 process enumeration never raises ctypes ArgumentError
    if sys.platform == "win32":
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(lambda _: _running_process_names_win32(), range(12)))
            counts = list(pool.map(lambda _: cleaner_scanner.snapshot_running_processes_counts(), range(12)))
        assert all(isinstance(r, set) for r in results)
        assert all(isinstance(c, dict) for c in counts)

    # 4b. Redaction handles double-backslash escaped OSError paths & spaces in username
    fake_home = Path(r"C:\Users\Alice Smith")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    raw_err = r"PermissionError: [WinError 5] 'C:\\Users\\Alice Smith\\AppData\\Local\\Temp\\a.tmp'"
    redacted = _redact_text_paths(raw_err)
    assert "Alice Smith" not in redacted
    assert r"C:\\Users" not in redacted

    # 4c. _scan_gpt_codex skips workspace subdirectories containing `.git`
    ws_root = tmp_path / "codex_ws"
    git_repo = ws_root / "my_real_repo"
    (git_repo / ".git").mkdir(parents=True)
    (git_repo / "app.py").write_bytes(b"x" * 2048)
    plain_tmp = ws_root / "scratch_cache"
    plain_tmp.mkdir(parents=True)
    (plain_tmp / "blob.bin").write_bytes(b"y" * 2048)
    old_ts = time.time() - 86400 * 30
    os.utime(git_repo, (old_ts, old_ts))
    os.utime(plain_tmp, (old_ts, old_ts))
    os.utime(git_repo / "app.py", (old_ts, old_ts))
    os.utime(plain_tmp / "blob.bin", (old_ts, old_ts))

    roots = resolve_cleaner_roots(
        sandbox=CleanerSandboxRoots(
            user_home=tmp_path,
            roaming=tmp_path / "roaming",
            local_app=tmp_path / "local",
            downloads=tmp_path / "downloads",
            system_drive=tmp_path,
            windows_dir=tmp_path / "win",
            program_data=tmp_path / "progdata",
            extra_workspace_roots=(ws_root,),
            workspace_min_size_mb=0,
            running_processes_fn=lambda: {},
            check_system_drives=False,
        )
    )
    scanner = cleaner_scanner.NativeCleanerScanner(roots)
    cands, _counters = scanner._scan_gpt_codex(False, None)
    all_titles = " ".join(str(c.get("title") or "") + " " + str(c.get("path") or "") for c in cands)
    assert "my_real_repo" not in all_titles

    # 4d. MAX_PLAN_ENTRIES graceful batching (does not abort whole sweep to 0)
    monkeypatch.setattr(cleaner_executor, "MAX_PLAN_ENTRIES", 3)
    sweep_dir = tmp_path / "big_cache"
    sweep_dir.mkdir()
    for i in range(6):
        f = sweep_dir / f"f{i}.tmp"
        f.write_bytes(b"a" * 100)
        os.utime(f, (old_ts, old_ts))
    targets, acc_denied, io_errs = freeze_sweep_targets(
        sweep_dir,
        min_age_days=1,
        roots=roots,
        hard_protected=frozenset(),
        recycle=False,
    )
    assert len(targets) == 3
    assert acc_denied == 0 and io_errs == 0

    # 4e. RecycleBatchDirectories accounts real recursive directory bytes (not 0 B)
    batch_root = tmp_path / "batch_dirs"
    sub_dir = batch_root / "old_session_dir"
    (sub_dir / "nested").mkdir(parents=True)
    (sub_dir / "nested" / "payload.bin").write_bytes(b"z" * 4096)
    os.utime(sub_dir / "nested" / "payload.bin", (old_ts, old_ts))
    os.utime(sub_dir / "nested", (old_ts, old_ts))
    os.utime(sub_dir, (old_ts, old_ts))

    ok_dir, real_bytes, file_cnt = _inspect_recycle_directory(
        sub_dir,
        hard_protected=frozenset(),
        cutoff_ts=time.time() - 3600,
    )
    assert ok_dir is True
    assert real_bytes == 4096
    assert file_cnt == 1

    def _fake_recycle(_path: Path, **_kwargs: Any) -> tuple[bool, str]:
        return True, ""

    roots_with_recycle = resolve_cleaner_roots(
        sandbox=CleanerSandboxRoots(
            user_home=tmp_path,
            roaming=tmp_path / "roaming",
            local_app=tmp_path / "local",
            downloads=tmp_path / "downloads",
            system_drive=tmp_path,
            windows_dir=tmp_path / "win",
            program_data=tmp_path / "progdata",
            running_processes_fn=lambda: {},
            recycle_fn=_fake_recycle,
            check_system_drives=False,
        )
    )
    rows, err_code = build_frozen_plan_rows(
        "CustomSelection",
        roots=roots_with_recycle,
        custom_candidates=[
            {
                "id": "cand-batch-1",
                "canSelect": True,
                "actionType": "RecycleBatchDirectories",
                "title": "Old Codex Dir",
                "path": str(batch_root),
                "_extraPaths": [str(sub_dir)],
                "_minAgeDays": 1,
            }
        ],
    )
    assert err_code == ""
    assert len(rows) == 1
    assert rows[0].size_bytes == 4096
    exec_res = execute_frozen_rows(
        rows,
        roots=roots_with_recycle,
        abort_check_fn=lambda: "",
        running_procs_fn=lambda: {},
    )
    assert exec_res["okCount"] == 1
    assert exec_res["totalRecycledBytes"] == 4096


# ---------------------------------------------------------------------------
# 5. Graceful POST /admin/shutdown & revoke-all aborts in-flight Super Teams runs
# ---------------------------------------------------------------------------


def _free_port_local() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.mark.asyncio
async def test_admin_shutdown_and_revoke_all_abort_teams(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("WEB_ACCESS_TOKEN=tok-admin-secret-v31\n", encoding="utf-8")
    rt_dir = tmp_path / ".runtime"
    ide_dir = tmp_path / "ide_store"
    cli_dir = tmp_path / "cli_store"
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    port = _free_port_local()
    cfg = BridgeConfig(
        agy_executable="agy",
        web_pwa_host="127.0.0.1",
        web_pwa_port=port,
        agy_workspace=ws_dir,
        agy_prewarm=False,
    )
    aborted_called = {"count": 0}

    class _FakeTeams:
        _embedded_mode = True

        def is_embedded_enabled(self) -> bool:
            return False

        def is_configured(self) -> bool:
            return True

        def health_summary(self) -> dict[str, Any]:
            return {"configured": True, "online": True, "embedded": True, "busy_count": 0, "last_error": ""}

        async def abort_all_active_runs(self) -> int:
            aborted_called["count"] += 1
            return 2

        async def stop_embedded_daemon(self) -> None:
            return None

    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        "tok-admin-secret-v31",
        env_path=env_file,
        runtime_dir=rt_dir,
        admin_secret="adm-secret-v31",
        ide_store_dir=ide_dir,
        cli_store_dir=cli_dir,
        ecosystem_project_dir=tmp_path,
        super_teams_service=_FakeTeams(),  # type: ignore[arg-type]
    )
    srv.ide_watch_interval = 3600.0

    # Global revoke aborts all active Super Teams runs
    detail = await srv._revoke_all_tokens_detailed(actor_ip="127.0.0.1")
    assert detail["ok"] is True
    assert aborted_called["count"] == 1

    # Real HTTP POST /admin/shutdown triggers graceful server exit
    stop_ev = asyncio.Event()
    run_task = asyncio.create_task(srv.run(stop_event=stop_ev))
    try:
        for _ in range(80):
            if srv.admin_port > 0:
                break
            await asyncio.sleep(0.05)
        assert srv.admin_port > 0

        def _post_shutdown() -> tuple[int, dict[str, Any]]:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            req = urllib.request.Request(
                f"http://127.0.0.1:{srv.admin_port}/admin/shutdown",
                method="POST",
                data=b"{}",
                headers={"X-Admin-Token": "adm-secret-v31", "Content-Type": "application/json"},
            )
            with opener.open(req, timeout=4.0) as resp:
                return int(resp.status), json.loads(resp.read().decode("utf-8"))

        status_code, body = await asyncio.to_thread(_post_shutdown)
        assert status_code == 200
        assert body.get("ok") is True and body.get("stopping") is True
        await asyncio.wait_for(run_task, timeout=6.0)
        assert stop_ev.is_set() is True
    finally:
        if not run_task.done():
            stop_ev.set()
            await asyncio.gather(run_task, return_exceptions=True)


# ---------------------------------------------------------------------------
# 6. Mobile connection stability: IDE watch content dedup, O(1) media map,
#    cloudflared proxy-env stripping & active-client watchdog protection
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ide_watch_dedups_invisible_transcript_writes_and_broadcasts_real_updates(
    tmp_path: Path,
) -> None:
    ide_dir = tmp_path / "ide_store"
    cli_dir = tmp_path / "cli_store"
    cid = "watchdedup0001"
    log_dir = ide_dir / "brain" / cid / ".system_generated" / "logs"
    log_dir.mkdir(parents=True)
    tf = log_dir / "transcript.jsonl"
    tf.write_text(
        json.dumps({"step_index": 0, "type": "USER_INPUT", "source": "USER", "content": "你好"}, ensure_ascii=False)
        + "\n"
        + json.dumps(
            {"step_index": 1, "type": "PLANNER_RESPONSE", "source": "MODEL", "content": "首次回复"},
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    cfg = BridgeConfig(
        agy_executable="agy",
        web_pwa_host="127.0.0.1",
        web_pwa_port=_free_port_local(),
        agy_workspace=tmp_path,
        agy_prewarm=False,
    )
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        "tok-watch-v31",
        runtime_dir=tmp_path / ".runtime",
        ide_store_dir=ide_dir,
        cli_store_dir=cli_dir,
        ecosystem_project_dir=tmp_path,
    )
    broadcasts: list[dict[str, Any]] = []

    async def _cap_broadcast(payload: dict[str, Any]) -> None:
        broadcasts.append(payload)

    srv._broadcast = _cap_broadcast  # type: ignore[method-assign]
    fake_ws = object()
    srv._clients.add(fake_ws)  # type: ignore[arg-type]
    srv._active_slot = f"ide:{cid}"
    srv._slot_meta[srv._active_slot] = {"conversation_id": cid, "store": "ide", "title": "Watch Test"}

    # First poll: broadcasts initial visible state
    await srv._poll_ide_watch_once()
    assert len(broadcasts) == 1
    assert broadcasts[0]["type"] == "conversation_loaded"

    # Append an internal non-visible line -> file signature changes, visible history digest unchanged -> NO redundant broadcast!
    with tf.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"step_index": 2, "type": "INTERNAL_HEARTBEAT", "source": "SYSTEM", "content": ""}) + "\n")
    await srv._poll_ide_watch_once()
    assert len(broadcasts) == 1

    # Append a real model reply -> digest changes -> MUST broadcast immediately!
    with tf.open("a", encoding="utf-8") as fh:
        fh.write(
            json.dumps(
                {"step_index": 3, "type": "PLANNER_RESPONSE", "source": "MODEL", "content": "第二条真实回复"},
                ensure_ascii=False,
            )
            + "\n"
        )
    await srv._poll_ide_watch_once()
    assert len(broadcasts) == 2
    assert any("第二条真实回复" in str(m.get("text") or "") for m in broadcasts[1]["history"])


def test_register_media_o1_reverse_index_lru_and_eviction(tmp_path: Path) -> None:
    cfg = BridgeConfig(
        agy_executable="agy",
        web_pwa_host="127.0.0.1",
        web_pwa_port=_free_port_local(),
        agy_workspace=tmp_path,
        agy_prewarm=False,
    )
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        "tok-media-v31",
        runtime_dir=tmp_path / ".runtime",
        ide_store_dir=tmp_path / "ide",
        cli_store_dir=tmp_path / "cli",
        ecosystem_project_dir=tmp_path,
    )
    first_path = (tmp_path / "img_0.png").resolve()
    id0 = srv.register_media(first_path, already_resolved=True)
    # Same path returns identical media_id in O(1)
    assert srv.register_media(first_path, already_resolved=True) == id0

    # Fill past 400 cap to trigger LRU eviction of oldest path
    for idx in range(1, 405):
        p = (tmp_path / f"img_{idx}.png").resolve()
        srv.register_media(p, already_resolved=True)
    assert len(srv._media_registry) == 400
    assert id0 not in srv._media_registry
    assert first_path not in srv._media_path_to_id  # type: ignore[attr-defined]
    # Re-registering evicted path issues a fresh ID cleanly
    id0_new = srv.register_media(first_path, already_resolved=True)
    assert id0_new != id0
    assert srv._media_path_to_id[first_path] == id0_new  # type: ignore[attr-defined]


def test_cloudflared_strips_proxy_env_and_watchdog_protects_active_clients(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stayy.launcher as ln_mod

    # 6a. build_cloudflared_launch strips HTTP_PROXY/HTTPS_PROXY/ALL_PROXY while preserving NO_PROXY
    _cmd, cf_env, _hint = build_cloudflared_launch(
        tmp_path / "cloudflared.exe",
        8766,
        51234,
        base_env={
            "PATH": "C:\\Windows\\System32",
            "HTTP_PROXY": "http://127.0.0.1:7897",
            "HTTPS_PROXY": "http://127.0.0.1:7897",
            "ALL_PROXY": "socks5://127.0.0.1:7897",
            "http_proxy": "http://127.0.0.1:7897",
        },
    )
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        assert k not in cf_env
    assert "127.0.0.1" in cf_env["NO_PROXY"]

    # 6b. When tun_ready=True and /admin/health reports active WS clients > 0, e2e ping failure MUST NOT kill tunnel
    class _AliveProc:
        pid = 999999

        def poll(self) -> None:
            return None

    app = ln_mod.LauncherApp.__new__(ln_mod.LauncherApp)
    app.settings = ln_mod.LauncherSettings(
        active_model="m",
        workspace=str(tmp_path),
        web_pwa_enabled=True,
        web_pwa_port=8766,
        web_access_token="tok",
        tunnel_enabled=True,
        remote_desktop_enabled=False,
        remote_clipboard_enabled=False,
        beacon_enabled=False,
        beacon_git_remote="",
        beacon_branch="gh-pages",
        public_base_url="",
        project_dir=tmp_path,
    )
    app._closing = False
    app._busy = False
    app._desired_running = True
    app._server_external = False
    app._port_conflict = False
    app._tunnel_config_error = ""
    app._host_id = "host-test"
    app._active_pair_code = "pair123"
    app._active_pair_issued_mono = time.monotonic()
    app._auth_state_corrupted = False
    app._ecosystem_health = {}
    app._server_proc = _AliveProc()
    app._tunnel_proc = _AliveProc()
    app._tunnel_url = "https://healthy-demo.trycloudflare.com"
    app._pending_named_tunnel_url = ""
    app._tunnel_gen = 1
    app._tunnel_metrics_port = 51234
    app._tunnel_started_mono = time.monotonic() - 120.0
    app._tunnel_unready_since_mono = 0.0
    app._tunnel_ready_conns = 1
    app._tunnel_last_e2e_check_mono = 0.0
    app._tunnel_e2e_fail_count = 5
    app._tunnel_consecutive_restarts = 0
    app._tunnel_last_restart_mono = 0.0
    app._auto_restart_timestamps = []
    app._op_lock = threading.Lock()
    app._enqueue_log = lambda *_a, **_kw: None
    app._post_ui = lambda *_a, **_kw: None
    app._render_inline_qr = lambda: None
    app._admin_request = lambda *_a, **_kw: {"ok": True, "pair_code_valid": True, "clients": 1}

    killed_pids: list[int] = []
    e2e_called = {"n": 0}

    with monkeypatch.context() as mp:
        mp.setattr(ln_mod, "probe_stayy_gateway_identity", lambda *_a, **_kw: "stayy")
        mp.setattr(ln_mod, "probe_cloudflared_ready", lambda *_a, **_kw: (True, 2))
        mp.setattr(
            ln_mod,
            "probe_tunnel_e2e_ping",
            lambda *_a, **_kw: (e2e_called.__setitem__("n", e2e_called["n"] + 1) or False),
        )
        mp.setattr(ln_mod, "kill_pid_tree", lambda pid: killed_pids.append(pid))
        app._health_poll_once()

    assert e2e_called["n"] == 0
    assert app._tunnel_e2e_fail_count == 0
    assert killed_pids == []


@pytest.mark.asyncio
async def test_ws_negotiates_permessage_deflate_and_caps_hello_history_budget(tmp_path: Path) -> None:
    import websockets

    env_file = tmp_path / ".env"
    env_file.write_text("WEB_ACCESS_TOKEN=tok-deflate-v31\n", encoding="utf-8")
    port = _free_port_local()
    cfg = BridgeConfig(
        agy_executable="agy",
        web_pwa_host="127.0.0.1",
        web_pwa_port=port,
        agy_workspace=tmp_path,
        agy_prewarm=False,
    )
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        "tok-deflate-v31",
        env_path=env_file,
        runtime_dir=tmp_path / ".runtime",
        ide_store_dir=tmp_path / "ide",
        cli_store_dir=tmp_path / "cli",
        ecosystem_project_dir=tmp_path,
    )
    srv.ide_watch_interval = 3600.0
    slot_k = "ide:huge-chat-v31"
    srv._active_slot = slot_k
    srv._slot_meta[slot_k] = {
        "conversation_id": "huge-chat-v31",
        "title": "超大历史测试",
        "store": "ide",
        "has_more": False,
        "window_start": 10,
        "total_messages": 100,
    }
    # Seed 90 messages totaling ~180KB -> hello MUST trim to <= 60 msgs & <= 120KB while keeping in-memory list intact
    srv._slot_history[slot_k] = [
        {"id": f"m-{i}", "role": "assistant" if i % 2 else "user", "text": f"msg-{i}-" + ("x" * 2000)}
        for i in range(90)
    ]

    stop_ev = asyncio.Event()
    run_task = asyncio.create_task(srv.run(stop_event=stop_ev))
    try:
        for _ in range(80):
            if srv.admin_port > 0:
                break
            await asyncio.sleep(0.05)
        assert srv.admin_port > 0

        async with websockets.connect(f"ws://127.0.0.1:{port}/ws?token=tok-deflate-v31") as ws:
            ext_names = [type(e).__name__ for e in getattr(ws.protocol, "extensions", [])]
            assert any("PerMessageDeflate" in n for n in ext_names), f"Expected permessage-deflate, got {ext_names}"
            hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=5.0))
            assert hello["type"] == "hello"
            h_hist = hello["history"]
            assert 10 <= len(h_hist) <= 60
            assert sum(len(str(m.get("text") or "")) for m in h_hist) <= 120_000
            assert hello["has_more"] is True
            assert hello["window_start"] == 10 + (90 - len(h_hist))
            assert h_hist[-1]["id"] == "m-89"
            # In-memory _slot_history MUST NOT be mutated by hello tail slicing
            assert len(srv._slot_history[slot_k]) == 90
    finally:
        stop_ev.set()
        await asyncio.wait_for(run_task, timeout=6.0)
