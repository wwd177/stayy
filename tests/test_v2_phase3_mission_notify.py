from __future__ import annotations

import asyncio
import json
import socket
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
import websockets

from stayy.agy_session import SessionManager
from stayy.config import BridgeConfig
from stayy.notifier import (
    FEISHU_ALLOWED_HOSTS,
    SAFE_NOTIFY_BODY,
    SAFE_NOTIFY_TEMPLATES,
    SAFE_NOTIFY_TITLE,
    TELEGRAM_ALLOWED_HOSTS,
    WECOM_ALLOWED_HOSTS,
    MultiChannelNotifier,
    post_sanitized_channel_push,
    resolve_and_validate_webhook_url,
)
from stayy.web_pwa import WebPwaServer


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_multichannel_ssrf_allowlist_and_sanitized_payload_invariants(monkeypatch: pytest.MonkeyPatch) -> None:
    """Enforce domain allowlist, public-IP resolution, zero secret leak, and fixed sanitized templates."""
    # Reject private / loopback / metadata IPs
    monkeypatch.setattr(
        "stayy.notifier.socket.getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))],
    )
    ok_meta, msg_meta, _ = resolve_and_validate_webhook_url("https://ntfy.sh/my-secret-topic")
    assert ok_meta is False and "安全策略拦截" in msg_meta and "my-secret-topic" not in msg_meta

    # Reject non-official Telegram / Feishu / WeCom hosts even if public IP
    monkeypatch.setattr(
        "stayy.notifier.socket.getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    ok_tg_bad, msg_tg_bad, _ = resolve_and_validate_webhook_url(
        "https://evil-telegram.example.com/bot123456:ABCDEF/sendMessage",
        allowed_hosts=TELEGRAM_ALLOWED_HOSTS,
        label="Telegram API",
    )
    assert ok_tg_bad is False and "白名单" in msg_tg_bad and "ABCDEF" not in msg_tg_bad

    ok_fs_bad, _, _ = resolve_and_validate_webhook_url(
        "https://evil.feishu.attacker/open-apis/bot/v2/hook/secret123",
        allowed_hosts=FEISHU_ALLOWED_HOSTS,
        label="Feishu",
    )
    assert ok_fs_bad is False

    ok_wc_bad, _, _ = resolve_and_validate_webhook_url(
        "https://evil.weixin.attacker/cgi-bin/webhook/send?key=k123",
        allowed_hosts=WECOM_ALLOWED_HOSTS,
        label="WeCom",
    )
    assert ok_wc_bad is False

    # Verify official domains pass and emit strictly sanitized payload with pinned IP / no-redirect opener
    captured_reqs: list[tuple[str, bytes, dict[str, str]]] = []

    class _FakeResp:
        status = 200
        def __enter__(self):
            return self
        def __exit__(self, *_a):
            return False

    class _FakeOpener:
        def open(self, req: urllib.request.Request, timeout: float = 6.0):
            captured_reqs.append((req.full_url, req.data or b"", dict(req.header_items())))
            return _FakeResp()

    ok_tg, tg_msg = post_sanitized_channel_push(
        "telegram",
        "https://api.telegram.org/bot9999:SUPER_SECRET_BOT_KEY/sendMessage",
        chat_id="1234567",
        kind="task_done",
        opener_factory=lambda: _FakeOpener(),
    )
    assert ok_tg is True and "SUPER_SECRET_BOT_KEY" not in tg_msg

    ok_fs, fs_msg = post_sanitized_channel_push(
        "feishu",
        "https://open.feishu.cn/open-apis/bot/v2/hook/hook-secret-uuid",
        kind="turn_done",
        opener_factory=lambda: _FakeOpener(),
    )
    assert ok_fs is True and "hook-secret-uuid" not in fs_msg

    ok_wc, wc_msg = post_sanitized_channel_push(
        "wecom",
        "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=wecom-secret-key",
        kind="approval",
        opener_factory=lambda: _FakeOpener(),
    )
    assert ok_wc is True and "wecom-secret-key" not in wc_msg

    assert len(captured_reqs) == 3
    tg_body = json.loads(captured_reqs[0][1].decode("utf-8"))
    assert tg_body == {
        "chat_id": "1234567",
        "text": f"{SAFE_NOTIFY_TITLE}：{SAFE_NOTIFY_TEMPLATES['task_done']}",
        "disable_web_page_preview": True,
    }
    fs_body = json.loads(captured_reqs[1][1].decode("utf-8"))
    assert fs_body["content"]["text"] == f"{SAFE_NOTIFY_TITLE}：{SAFE_NOTIFY_TEMPLATES['turn_done']}"
    wc_body = json.loads(captured_reqs[2][1].decode("utf-8"))
    assert wc_body["text"]["content"] == f"{SAFE_NOTIFY_TITLE}：{SAFE_NOTIFY_BODY}"

    # Verify MultiChannelNotifier exposes only channel names and coalesces bursts
    sent_calls: list[tuple[str, str]] = []
    mc = MultiChannelNotifier(
        bark_url="https://api.day.app/bark-secret",
        ntfy_url="https://ntfy.sh/ntfy-secret",
        telegram_bot_token="bot-tok",
        telegram_chat_id="chat-1",
        feishu_webhook_url="https://open.feishu.cn/open-apis/bot/v2/hook/fs-sec",
        wecom_webhook_url="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=wc-sec",
        cooldown_seconds=30.0,
        sender_fn=lambda ch, url, **kw: (sent_calls.append((ch, str(kw.get("kind")))), (True, f"ok:{ch}"))[1],
    )
    assert mc.enabled is True
    assert mc.configured_channels() == ["bark", "ntfy", "telegram", "feishu", "wecom"]
    ok_d1, _ = mc.notify_for_events(["ev1"], kind="turn_done", now_mono=10.0)
    assert ok_d1 is True and len(sent_calls) == 5
    ok_d2, d2_msg = mc.notify_for_events(["ev2"], kind="turn_done", now_mono=12.0)
    assert ok_d2 is False and d2_msg == "coalesced_in_cooldown" and len(sent_calls) == 5


@pytest.mark.asyncio
async def test_mission_control_snapshot_aggregates_without_secret_leakage_or_auto_approve(tmp_path: Path) -> None:
    """Mission Control aggregates chats, tasks, readonly Branch-B approvals, unread inbox, and sanitized channels."""
    ws_dir = tmp_path / "ws_mc"
    ws_dir.mkdir()
    tasks_cfg = tmp_path / "mc_tasks.json"
    tasks_cfg.write_text(
        json.dumps(
            {
                "version": 1,
                "tasks": [
                    {
                        "id": "mc-sleep",
                        "label": "MC 后台测试任务",
                        "argv": [sys.executable, "-c", "import time; print('MC_TASK', flush=True); time.sleep(10)"],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    secret_bark = "https://api.day.app/SECRET_BARK_KEY_NEVER_LEAK"
    secret_fs = "https://open.feishu.cn/open-apis/bot/v2/hook/SECRET_FS_KEY"
    cfg = BridgeConfig(
        agy_executable=sys.executable,
        agy_workspace=ws_dir,
        web_pwa_enabled=True,
        web_pwa_host="127.0.0.1",
        web_pwa_port=_free_port(),
        web_access_token="phase3-mc-token-2026",
        remote_task_runner_enabled=True,
        bark_push_url=secret_bark,
        feishu_webhook_url=secret_fs,
    )
    rt = tmp_path / ".rt_mc"
    env_p = tmp_path / ".env.mc"
    env_p.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")

    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        env_path=env_p,
        runtime_dir=rt,
        admin_secret="mc-admin-secret",
        ide_store_dir=tmp_path / "ide_mc",
        cli_store_dir=tmp_path / "cli_mc",
        pc_system_inspector=lambda _w: {"ok": True},
        ide_actions_inspector=lambda _cid: [
            {
                "event_key": "100:cid-1:Accept:1",
                "conversation_id": "cid-1",
                "label": "Allow Edit",
                "context_summary": "Run pytest",
                "verified": True,
            }
        ],
        task_runner_config_path=tasks_cfg,
    )
    srv._slot_inflight["cli:cid-live"] = {"msg_id": "m1", "status": "正在生成...", "model": "gemini-4"}
    srv._slot_meta["cli:cid-live"] = {"conversation_id": "cid-live", "store": "cli", "title": "实时对话"}
    srv._unread_slots["cli:cid-unread"] = {
        "slot": "cli:cid-unread",
        "conversation_id": "cid-unread",
        "store": "cli",
        "title": "已完成的后台任务",
        "preview": "修复已完成",
        "ts": 123456,
    }

    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)
        tok = srv.auth.issue_session_token(ttl_sec=3600, device_label="MCPhone", ip="10.6.0.1")
        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws"
        async with websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={tok}"}) as ws:
            assert json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))["type"] == "hello"

            await ws.send(json.dumps({"type": "task_run", "task_id": "mc-sleep"}))
            while True:
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=4.0))
                if ev.get("type") == "task_started":
                    break

            await ws.send(json.dumps({"type": "mission_control_inspect"}))
            mc_state: dict[str, Any] = {}
            while True:
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=4.0))
                if ev.get("type") == "mission_control_state":
                    mc_state = ev
                    break

            raw_dump = json.dumps(mc_state, ensure_ascii=False)
            assert "SECRET_BARK_KEY" not in raw_dump
            assert "SECRET_FS_KEY" not in raw_dump
            assert set(mc_state["notify_channels"]) == {"bark", "feishu"}
            assert len(mc_state["running_chats"]) == 1
            assert len(mc_state["running_tasks"]) == 1
            assert len(mc_state["pending_approvals"]) == 1
            assert mc_state["pending_approvals"][0]["mode"] == "manual_screen_only"
            assert mc_state["pending_approvals"][0]["auto_invoke"] is False
            assert len(mc_state["unread_items"]) == 1

            # Dismiss unread item & confirm inbox shrinks
            await ws.send(json.dumps({"type": "mission_control_dismiss_unread", "slot": "cli:cid-unread"}))
            while True:
                ev2 = json.loads(await asyncio.wait_for(ws.recv(), timeout=4.0))
                if ev2.get("type") == "mission_control_state":
                    assert ev2["unread_items"] == []
                    break
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=4.0)
