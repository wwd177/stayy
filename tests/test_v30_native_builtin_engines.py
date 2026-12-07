"""Stayy V3.0 comprehensive verification suite for 100% pure-Python built-in engines.

Covers:
1. AES-256-GCM (Win32 CNG bcrypt.dll <-> OpenSSL libcrypto parity) & DPAPI CredentialVault Fail-Closed + .bak scrub.
2. NativeTeamsStore `_integritySha1` tamper fallback, orphan streaming healing, Stayy `.env`/`AgentRegistry`
   auto-sharing, and strict third-party host key-leak prevention.
3. Workspace sandbox 5 tools (BOM/CRLF preservation, symlink/sensitive blocking) + Snapshot LCS diff & conflict revert.
4. NativeTeamsOrchestrator strict `parse_redteam_verdict`, `parse_mentions`, `dual_core` NEEDS_FIX->LGTM loop,
   and `blind_debate` isolated parallel answers -> cross-exam -> lead synthesis.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stayy.agents.registry import AgentRegistry  # noqa: E402
from stayy.config import BridgeConfig  # noqa: E402
from stayy.ecosystem.super_teams import SuperTeamsNativeService  # noqa: E402
from stayy.ecosystem.teams_adapters import (  # noqa: E402
    resolve_runtime_api_key,
    validate_and_resolve_api_url,
)
from stayy.ecosystem.teams_crypto import (  # noqa: E402
    CredentialVault,
    _openssl_aes_gcm,
    aes256_gcm_decrypt,
    aes256_gcm_encrypt,
    ensure_or_load_vault_master_key,
)
from stayy.ecosystem.teams_orchestrator import (  # noqa: E402
    NativeTeamsOrchestrator,
    parse_mentions,
    parse_redteam_verdict,
)
from stayy.ecosystem.teams_snapshot import (  # noqa: E402
    finalize_turn_snapshot,
    revert_turn_snapshot,
    scan_workspace_state,
)
from stayy.ecosystem.teams_store import NativeTeamsStore  # noqa: E402
from stayy.ecosystem.teams_workspace import (  # noqa: E402
    execute_workspace_tool,
    is_blocked_sensitive_rel_path,
    resolve_safe_workspace_path,
)


def _make_stayy_cfg(tmp_path: Path) -> BridgeConfig:
    return BridgeConfig(
        agy_executable=sys.executable,
        agy_workspace=tmp_path,
        web_access_token="v30-native-test-token-1234567890",
        web_pwa_port=8766,
        web_pwa_host="127.0.0.1",
        user_memory_file=tmp_path / "memory" / "MEMORY.md",
        deepseek_api_key="sk-stayy-shared-deepseek-secret",
        deepseek_base_url="https://api.deepseek.com/v1",
        deepseek_model="deepseek-chat",
        doubao_ark_api_key="ark-stayy-shared-doubao-secret",
        doubao_ark_base_url="https://ark.cn-beijing.volces.com/api/v3",
        doubao_ark_model="doubao-seed-1-6",
        ollama_base_url="http://127.0.0.1:11434/v1",
        ollama_model="qwen2.5-coder:7b",
        stayy_allow_agent_write=True,
        beacon_enabled=False,
    )


def test_v30_crypto_cng_openssl_parity_vault_scrub_and_fail_closed(tmp_path: Path) -> None:
    key = b"\x22" * 32
    aad = b"stayy-st-vault-v2|agent-demo"
    iv, ct, tag = aes256_gcm_encrypt(key, b"sk-roundtrip-v30", aad=aad)
    assert aes256_gcm_decrypt(key, iv, ct, tag, aad=aad) == b"sk-roundtrip-v30"
    pt_ssl, _ = _openssl_aes_gcm(encrypt=False, key=key, iv=iv, data=ct, aad=aad, tag=tag)
    assert pt_ssl == b"sk-roundtrip-v30"

    # Tampered AAD or tag MUST fail decryption
    with pytest.raises(ValueError):
        aes256_gcm_decrypt(key, iv, ct, tag, aad=b"wrong-aad")

    # Vault set -> persist -> delete scrubs .bak so revoked ciphertext does not linger
    vdir = tmp_path / "vault_dir"
    mk = ensure_or_load_vault_master_key(vdir)
    vault = CredentialVault(vdir, master_key_bytes=mk)
    vault.set_secret("agent-alpha", "sk-secret-alpha-999")
    vault.set_secret("agent-beta", "sk-secret-beta-888")
    assert vault.get_secret("agent-alpha") == "sk-secret-alpha-999"

    vault.delete_secret("agent-alpha")
    assert vault.get_secret("agent-alpha") == ""
    bak_txt = (vdir / "credentials.vault.json.bak").read_text(encoding="utf-8")
    assert "agent-alpha" not in bak_txt

    # Corrupt auth tag MUST fail closed when reopening CredentialVault
    raw_v = json.loads((vdir / "credentials.vault.json").read_text(encoding="utf-8"))
    raw_v["entries"]["agent-beta"]["tag"] = "AAAAAAAAAAAAAAAAAAAAAA=="
    (vdir / "credentials.vault.json").write_text(json.dumps(raw_v), encoding="utf-8")
    with pytest.raises(RuntimeError, match="认证标签校验失败|Fail-Closed"):
        CredentialVault(vdir, master_key_bytes=mk)


def test_v30_store_sha1_recovery_orphan_heal_and_stayy_registry_sharing(tmp_path: Path) -> None:
    cfg = _make_stayy_cfg(tmp_path)
    reg = AgentRegistry(cfg, project_dir=tmp_path, runtime_dir=tmp_path / "rt")
    data_dir = tmp_path / "teams_data"
    mk = ensure_or_load_vault_master_key(data_dir)

    store = NativeTeamsStore(
        data_dir,
        master_key_bytes=mk,
        allowed_workspace_roots=[str(tmp_path)],
        config=cfg,
        agent_registry=reg,
    )
    # Auto-shared Stayy .env agents appear cleanly without writing secrets to disk
    ds_ag = store.get_agent("deepseek-api")
    db_ag = store.get_agent("stayy-doubao-ark")
    ol_ag = store.get_agent("stayy-ollama")
    assert ds_ag is not None and ds_ag["enabled"] is True
    assert db_ag is not None and db_ag.get("sharedFromStayy") is True
    assert ol_ag is not None and ol_ag.get("sharedFromStayy") is True

    # Runtime key resolution shares Stayy keys ONLY for matching official/configured origins
    assert resolve_runtime_api_key(ds_ag, config=cfg, agent_registry=reg) == "sk-stayy-shared-deepseek-secret"
    assert resolve_runtime_api_key(db_ag, config=cfg, agent_registry=reg) == "ark-stayy-shared-doubao-secret"
    # Third-party custom baseUrl MUST NEVER receive official/Stayy env keys!
    spoof_ds = {**ds_ag, "apiKey": "", "baseUrl": "https://evil-proxy.example.com/v1"}
    spoof_db = {**db_ag, "apiKey": "", "baseUrl": "https://evil-proxy.example.com/v1"}
    assert resolve_runtime_api_key(spoof_ds, config=cfg, agent_registry=reg) == ""
    assert resolve_runtime_api_key(spoof_db, config=cfg, agent_registry=reg) == ""

    # State JSON & .bak MUST NEVER contain plaintext secrets
    disk_json = (data_dir / "agent-wechat-state.json").read_text(encoding="utf-8")
    assert "sk-stayy-shared-deepseek-secret" not in disk_json
    assert "ark-stayy-shared-doubao-secret" not in disk_json

    # Add an orphan streaming message, save twice (populates .bak), then corrupt main state -> recovers from .bak & heals streaming!
    store.add_message(
        "group-all",
        {
            "id": "msg-orphan-1",
            "role": "assistant",
            "senderName": "Antigravity",
            "content": "partial...",
            "streaming": True,
            "timestamp": 1700000000000,
        },
    )
    store.save_now()  # ensures .bak has valid previous seq
    # Corrupt primary state file's JSON body (invalid _integritySha1)
    bad_obj = json.loads((data_dir / "agent-wechat-state.json").read_text(encoding="utf-8"))
    bad_obj["userProfile"]["name"] = "TAMPERED"
    (data_dir / "agent-wechat-state.json").write_text(json.dumps(bad_obj), encoding="utf-8")

    recovered = NativeTeamsStore(data_dir, master_key_bytes=mk, config=cfg, agent_registry=reg)
    assert recovered.get_state()["userProfile"]["name"] == "我"
    grp = recovered.get_chat("group-all")
    assert grp is not None
    healed = next((m for m in grp["messages"] if m.get("id") == "msg-orphan-1"), None)
    assert healed is not None
    assert healed["streaming"] is False and healed["interrupted"] is True


def test_v30_workspace_tools_bom_crlf_and_snapshot_conflict_revert(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    data_dir = tmp_path / "snap_data"
    data_dir.mkdir()

    # Sensitive path denylist checks
    assert is_blocked_sensitive_rel_path(".env") is True
    assert is_blocked_sensitive_rel_path(".env.production") is True
    assert is_blocked_sensitive_rel_path(".env.example") is False
    assert is_blocked_sensitive_rel_path("src/foo.txt::$DATA") is True
    assert is_blocked_sensitive_rel_path(".git/config") is True
    with pytest.raises(ValueError, match="越界"):
        resolve_safe_workspace_path(ws, "../outside.txt")

    # Create UTF-8 BOM + CRLF file and edit via tool while preserving BOM & CRLF
    target = ws / "app.py"
    orig_bytes = b"\xef\xbb\xbfline1 = 'old'\r\nline2 = 'keep'\r\n"
    target.write_bytes(orig_bytes)

    baseline = scan_workspace_state(ws)
    out_read, _ = execute_workspace_tool(str(ws), "read_workspace_file", {"file_path": "app.py"}, read_only=True)
    assert "line1 = 'old'" in out_read

    with pytest.raises(PermissionError):
        execute_workspace_tool(
            str(ws),
            "edit_workspace_file",
            {"file_path": "app.py", "old_text": "old", "new_text": "new"},
            read_only=True,
        )

    out_edit, touched = execute_workspace_tool(
        str(ws),
        "edit_workspace_file",
        {"file_path": "app.py", "old_text": "line1 = 'old'", "new_text": "line1 = 'new'"},
        read_only=False,
    )
    assert touched == "app.py" and "替换 1 处" in out_edit
    edited_bytes = target.read_bytes()
    assert edited_bytes.startswith(b"\xef\xbb\xbf") and b"\r\n" in edited_bytes

    fc = finalize_turn_snapshot(
        workspace_dir=str(ws),
        data_dir=data_dir,
        baseline=baseline,
        chat_id="chat-1",
        message_id="msg-1",
        agent_name="Antigravity",
        claimed_rel_paths={"app.py"},
    )
    assert fc is not None and fc["totalAdded"] == 1 and fc["totalRemoved"] == 1
    sid = fc["snapshotId"]

    # Manual human edit AFTER AI turn -> revert MUST detect conflict and leave human edit untouched!
    human_bytes = b"\xef\xbb\xbfline1 = 'human_edit'\r\nline2 = 'keep'\r\n"
    target.write_bytes(human_bytes)
    conflict_res = revert_turn_snapshot(
        data_dir=data_dir,
        snapshot_id=sid,
        expected_workspace_dir=str(ws),
        expected_chat_id="chat-1",
        expected_message_id="msg-1",
        force=False,
    )
    assert conflict_res["ok"] is False and conflict_res["conflict"] is True
    assert conflict_res["conflictFiles"] == ["app.py"]
    assert target.read_bytes() == human_bytes

    # Restoring AI post-turn content allows clean revert back to original BOM+CRLF bytes
    target.write_bytes(edited_bytes)
    ok_res = revert_turn_snapshot(
        data_dir=data_dir,
        snapshot_id=sid,
        expected_workspace_dir=str(ws),
        expected_chat_id="chat-1",
        expected_message_id="msg-1",
        force=False,
    )
    assert ok_res["ok"] is True and ok_res["fullyReverted"] is True
    assert target.read_bytes() == orig_bytes


@pytest.mark.asyncio
async def test_v30_orchestrator_verdict_mentions_dual_core_and_blind_debate(tmp_path: Path) -> None:
    # Strict verdict anti-bypass checks
    assert parse_redteam_verdict("VERDICT: LGTM\n- OK")["verdict"] == "LGTM"
    assert parse_redteam_verdict("**VERDICT: NEEDS_FIX**\nP0 issue")["verdict"] == "NEEDS_FIX"
    assert parse_redteam_verdict("> VERDICT: LGTM")["verdict"] == "INVALID"
    assert parse_redteam_verdict("- VERDICT: LGTM")["verdict"] == "INVALID"
    assert parse_redteam_verdict("VERDICT: LGTM\nVERDICT: LGTM")["verdict"] == "INVALID"

    # Strict mention boundary checks
    agents_sample = [
        {"id": "dsh", "name": "DeepSeek Harness"},
        {"id": "gpt", "name": "ChatGPT"},
    ]
    m1 = parse_mentions("email dev@all.com and @Allocate", agents_sample)
    assert m1["all"] is False and m1["mentionedAgents"] == []
    m2 = parse_mentions("请 @DeepSeek Harness 与 @ChatGPT 评审", agents_sample)
    assert [a["id"] for a in m2["mentionedAgents"]] == ["dsh", "gpt"]

    # End-to-end orchestration with deterministic mock adapter invoker
    calls: list[tuple[str, str, bool]] = []
    reviewer_round = {"n": 0}

    async def _mock_adapter(
        *,
        agent: dict[str, Any],
        messages: list[dict[str, Any]],
        read_only: bool,
        callbacks: dict[str, Any] | None = None,
        **_kwargs: Any,
    ) -> dict[str, Any]:
        aid = str(agent["id"])
        last_prompt = str(messages[-1]["content"]) if messages else ""
        calls.append((aid, last_prompt[:80], bool(read_only)))
        if aid == "gemini":
            reviewer_round["n"] += 1
            if reviewer_round["n"] == 1:
                txt = "VERDICT: NEEDS_FIX\nP1: 请补充空输入保护。"
            else:
                txt = "VERDICT: LGTM\n整改完成，验证通过。"
        else:
            txt = f"[{aid}] 方案输出完成"
        if callbacks and callbacks.get("on_delta"):
            callbacks["on_delta"](txt)
        return {"text": txt, "thought": "", "aborted": False, "touchedRelPaths": set()}

    svc = SuperTeamsNativeService(
        project_dir=tmp_path,
        embedded_data_dir=tmp_path / "teams_data",
        embedded_mode=True,
        allow_agent_write_fn=lambda: False,
        allowed_workspace_roots=[tmp_path],
        adapter_invoker=_mock_adapter,
    )
    await svc.start_embedded_daemon()
    try:
        # 1. Dual-Core mode: Lead R1 -> Reviewer NEEDS_FIX (readOnly=True) -> Lead R2 -> Reviewer LGTM
        created = await svc.create_chat(
            {
                "name": "双核测试群",
                "memberIds": ["antigravity", "gemini"],
                "groupMode": "dual_core",
                "maxRounds": 2,
                "readOnly": True,
            }
        )
        assert created["ok"] is True
        cid = created["chat"]["id"]

        send_res = await svc.send_message(cid, "请设计限流器方案")
        assert send_res["ok"] is True and send_res["accepted"] is True

        # Wait for orchestration completion
        assert svc._orchestrator is not None
        for _ in range(100):
            if not svc._orchestrator.is_busy(cid):
                break
            await asyncio.sleep(0.02)

        detail = await svc.get_chat_detail(cid)
        asst_msgs = [m for m in detail["chat"]["messages"] if m["role"] == "assistant"]
        assert len(asst_msgs) == 4  # Lead R1, Rev R1 (NEEDS_FIX), Lead R2, Rev R2 (LGTM)
        assert [m["agentId"] for m in asst_msgs] == ["antigravity", "gemini", "antigravity", "gemini"]
        assert "NEEDS_FIX" in asst_msgs[1]["content"]
        assert "LGTM" in asst_msgs[3]["content"]

        # 2. Blind Debate mode: parallel blind answers + lead synthesis
        calls.clear()
        bd_chat = await svc.create_chat(
            {
                "name": "盲评测试群",
                "memberIds": ["antigravity", "gemini"],
                "groupMode": "blind_debate",
                "maxRounds": 1,
                "readOnly": True,
            }
        )
        bd_id = bd_chat["chat"]["id"]
        await svc.send_message(bd_id, "对比方案 A 与方案 B")
        for _ in range(100):
            if not svc._orchestrator.is_busy(bd_id):
                break
            await asyncio.sleep(0.02)

        bd_detail = await svc.get_chat_detail(bd_id)
        bd_asst = [m for m in bd_detail["chat"]["messages"] if m["role"] == "assistant"]
        assert len(bd_asst) == 3  # 2 blind answers + 1 lead synthesis
        assert bd_asst[-1]["agentId"] == "antigravity"

        # 3. SSRF strict boundary: direct RFC 2544 IP literal & plaintext HTTP MUST stay rejected
        with pytest.raises(ValueError):
            validate_and_resolve_api_url("https://198.18.1.73/v1")
        with pytest.raises(ValueError):
            validate_and_resolve_api_url("http://api.openai.com/v1")
    finally:
        await svc.stop_embedded_daemon()
