"""Stayy V3.3 new-page responsiveness, replay-barrier seq sync, and list caching tests.

Strictly isolated via `tmp_path` and `monkeypatch` — never touches production `.env`, `.runtime/`, or live processes.
"""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from pathlib import Path
from typing import Any

import pytest
import websockets

import stayy.server.conversations_ws as conv_ws_mod
from stayy.agy_session import SessionManager
from stayy.config import BridgeConfig
from stayy.web_pwa import WebPwaServer


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_server(
    tmp_path: Path,
    token: str = "tok-v33-secret-01",
    *,
    pc_window_new_opener: Any = None,
    pc_window_new_sender: Any = None,
    ide_store_dir: Path | None = None,
) -> tuple[WebPwaServer, int]:
    env_file = tmp_path / ".env"
    env_file.write_text(f"WEB_ACCESS_TOKEN={token}\n", encoding="utf-8")
    port = _free_port()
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
        token,
        env_path=env_file,
        runtime_dir=tmp_path / ".runtime",
        ide_store_dir=ide_store_dir or (tmp_path / "ide"),
        cli_store_dir=tmp_path / "cli",
        codex_store_dir=tmp_path / "codex",
        ecosystem_project_dir=tmp_path,
        pc_window_new_opener=pc_window_new_opener,
        pc_window_new_sender=pc_window_new_sender,
    )
    srv.ide_watch_interval = 3600.0
    return srv, port


@pytest.mark.asyncio
async def test_new_conversation_instant_clear_history_before_slow_pc_window_opener(tmp_path: Path) -> None:
    """Verify `new_conversation` emits `clear_history` + `meta_update` immediately without blocking on slow UIA opener."""
    opener_done = threading.Event()
    opener_result = {"ok": True, "note": "已在电脑端打开新对话窗口"}

    def _slow_opener(_ws: str = "") -> tuple[bool, str]:
        time.sleep(0.85)
        opener_done.set()
        return (bool(opener_result["ok"]), str(opener_result["note"]))

    token = "tok-v33-instant-01"
    srv, port = _make_server(
        tmp_path,
        token,
        pc_window_new_opener=_slow_opener,
        pc_window_new_sender=None,
    )
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        await asyncio.sleep(0.2)
        async with websockets.connect(
            f"ws://127.0.0.1:{port}/ws?resume=1",
            additional_headers={"Authorization": f"Bearer {token}"},
        ) as ws:
            _ = json.loads(await asyncio.wait_for(ws.recv(), timeout=4.0))  # hello

            t0 = time.monotonic()
            await ws.send(
                json.dumps(
                    {
                        "type": "new_conversation",
                        "workspace": "",
                        "target": "ide",
                        "req_id": "req-fast-1",
                        "open_pc_window": True,
                    }
                )
            )
            clear_ev: dict[str, Any] | None = None
            meta_ev: dict[str, Any] | None = None
            while clear_ev is None or meta_ev is None:
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0))
                if ev["type"] == "clear_history":
                    clear_ev = ev
                elif ev["type"] == "meta_update":
                    meta_ev = ev
            elapsed = time.monotonic() - t0

            assert elapsed < 0.35, f"new_conversation stalled for {elapsed:.3f}s waiting on UIA"
            assert not opener_done.is_set(), "clear_history must be delivered BEFORE slow UIA opener completes"
            assert clear_ev["req_id"] == "req-fast-1"
            assert clear_ev["slot"].startswith("new:")
            assert meta_ev["active_store"] == "ide"

            # After slow opener finishes, client receives trailing confirmation toast
            toast_ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
            assert opener_done.is_set()
            assert toast_ev["type"] == "toast"
            assert "已在电脑端打开新对话窗口" in toast_ev["text"]

            # Case 2: Slow opener fails with no pc_window_new_sender -> instant switch followed by graceful fallback meta_update + toast
            opener_done.clear()
            opener_result["ok"] = False
            opener_result["note"] = "未检测到打开的 Antigravity 桌面窗口"
            t1 = time.monotonic()
            await ws.send(
                json.dumps(
                    {
                        "type": "new_conversation",
                        "workspace": "",
                        "target": "ide",
                        "req_id": "req-fast-2",
                        "open_pc_window": True,
                    }
                )
            )
            got_clear2 = False
            got_init_meta2 = False
            while not (got_clear2 and got_init_meta2):
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0))
                if ev["type"] == "clear_history" and ev.get("req_id") == "req-fast-2":
                    got_clear2 = True
                elif ev["type"] == "meta_update" and ev.get("active_store") == "ide":
                    got_init_meta2 = True
            assert (time.monotonic() - t1) < 0.35
            assert not opener_done.is_set()

            saw_fallback_meta = False
            saw_fallback_toast = False
            for _ in range(6):
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                if ev["type"] == "meta_update" and ev.get("active_store") == "" and ev.get("active_title") == "Stayy":
                    saw_fallback_meta = True
                elif ev["type"] == "toast" and "未检测到打开的 Antigravity 桌面窗口" in ev.get("text", ""):
                    saw_fallback_toast = True
                if saw_fallback_meta and saw_fallback_toast:
                    break
            assert saw_fallback_meta is True
            assert saw_fallback_toast is True
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=4.0)


@pytest.mark.asyncio
async def test_replay_barrier_seq_sync_enables_delta_resume_right_after_new_conversation_and_select(
    tmp_path: Path,
) -> None:
    """Verify barrier frames (`clear_history`, `conversation_loaded`) carry `_seq` for `?resume=1` clients
    so immediate reconnects after creating/selecting a page hit `resumed=True` while legacy clients stay clean.
    """
    ide_dir = tmp_path / "ide_barrier"
    cid = "conv-barrier-001"
    tf = ide_dir / "brain" / cid / ".system_generated" / "logs" / "transcript.jsonl"
    tf.parent.mkdir(parents=True)
    tf.write_text(
        json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "你好"}, ensure_ascii=False)
        + "\n"
        + json.dumps({"step_index": 1, "type": "PLANNER_RESPONSE", "content": "你好，请问有什么需要帮忙？"}, ensure_ascii=False)
        + "\n",
        encoding="utf-8",
    )

    token = "tok-v33-barrier-02"
    srv, port = _make_server(tmp_path, token, ide_store_dir=ide_dir)
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        await asyncio.sleep(0.2)

        async with (
            websockets.connect(
                f"ws://127.0.0.1:{port}/ws?resume=1",
                additional_headers={"Authorization": f"Bearer {token}"},
            ) as ws_resume,
            websockets.connect(
                f"ws://127.0.0.1:{port}/ws",
                additional_headers={"Authorization": f"Bearer {token}"},
            ) as ws_legacy,
        ):
            hello_r = json.loads(await asyncio.wait_for(ws_resume.recv(), timeout=4.0))
            _ = json.loads(await asyncio.wait_for(ws_legacy.recv(), timeout=4.0))
            boot_id = hello_r["server_boot_id"]

            # 1. Trigger `new_conversation` -> `clear_history` barrier MUST carry `_seq` for ws_resume, NOT for ws_legacy
            await ws_resume.send(json.dumps({"type": "new_conversation", "workspace": "", "target": "cli", "req_id": "b1"}))
            ev_clear_r = json.loads(await asyncio.wait_for(ws_resume.recv(), timeout=4.0))
            ev_slots_r = json.loads(await asyncio.wait_for(ws_resume.recv(), timeout=4.0))
            ev_meta_r = json.loads(await asyncio.wait_for(ws_resume.recv(), timeout=4.0))

            ev_clear_legacy = json.loads(await asyncio.wait_for(ws_legacy.recv(), timeout=4.0))
            _ = json.loads(await asyncio.wait_for(ws_legacy.recv(), timeout=4.0))
            _ = json.loads(await asyncio.wait_for(ws_legacy.recv(), timeout=4.0))

            assert ev_clear_r["type"] == "clear_history"
            assert isinstance(ev_clear_r.get("_seq"), int) and ev_clear_r["_seq"] > 0
            assert "_seq" not in ev_clear_legacy
            assert ev_slots_r["_seq"] == ev_clear_r["_seq"] + 1
            assert ev_meta_r["_seq"] == ev_clear_r["_seq"] + 2
            new_slot = ev_clear_r["slot"]
            clear_barrier_seq = ev_clear_r["_seq"]
            latest_after_new_seq = ev_meta_r["_seq"]

            # 2a. Reconnect right from `clear_history._seq` -> MUST resume=True and replay missed slots_overview + meta_update!
            async with websockets.connect(
                f"ws://127.0.0.1:{port}/ws?resume=1&resume_boot={boot_id}&resume_seq={clear_barrier_seq}&resume_slot={new_slot}",
                additional_headers={"Authorization": f"Bearer {token}"},
            ) as ws_re1:
                h_re1 = json.loads(await asyncio.wait_for(ws_re1.recv(), timeout=4.0))
                assert h_re1["resumed"] is True
                assert h_re1["slot"] == new_slot
                rep1 = json.loads(await asyncio.wait_for(ws_re1.recv(), timeout=4.0))
                rep2 = json.loads(await asyncio.wait_for(ws_re1.recv(), timeout=4.0))
                assert [rep1["type"], rep2["type"]] == ["slots_overview", "meta_update"]

            # 2b. Reconnect from latest_after_new_seq -> MUST resume=True with 0 missed frames!
            async with websockets.connect(
                f"ws://127.0.0.1:{port}/ws?resume=1&resume_boot={boot_id}&resume_seq={latest_after_new_seq}&resume_slot={new_slot}",
                additional_headers={"Authorization": f"Bearer {token}"},
            ) as ws_re2:
                h_re2 = json.loads(await asyncio.wait_for(ws_re2.recv(), timeout=4.0))
                assert h_re2["resumed"] is True
                assert h_re2["slot"] == new_slot
                assert h_re2["resume_seq"] == latest_after_new_seq

            # 3. Trigger `select_conversation` -> `conversation_loaded` barrier MUST carry `_seq` for ws_resume only
            await ws_resume.send(json.dumps({"type": "select_conversation", "conversation_id": cid, "store": "ide"}))
            ev_loaded_r = json.loads(await asyncio.wait_for(ws_resume.recv(), timeout=4.0))
            ev_loaded_legacy = json.loads(await asyncio.wait_for(ws_legacy.recv(), timeout=4.0))
            assert ev_loaded_r["type"] == "conversation_loaded"
            assert isinstance(ev_loaded_r.get("_seq"), int) and ev_loaded_r["_seq"] > latest_after_new_seq
            assert "_seq" not in ev_loaded_legacy
            loaded_seq = ev_loaded_r["_seq"]
            loaded_slot = ev_loaded_r["slot"]

            # 4. Immediate reconnect right after `conversation_loaded` MUST ALSO hit `resumed=True`!
            async with websockets.connect(
                f"ws://127.0.0.1:{port}/ws?resume=1&resume_boot={boot_id}&resume_seq={loaded_seq}&resume_slot={loaded_slot}",
                additional_headers={"Authorization": f"Bearer {token}"},
            ) as ws_re3:
                h_re3 = json.loads(await asyncio.wait_for(ws_re3.recv(), timeout=4.0))
                assert h_re3["resumed"] is True
                assert h_re3["slot"] == loaded_slot
                assert h_re3["history"] == []
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=4.0)


@pytest.mark.asyncio
async def test_rapid_repeated_new_conversation_replaces_inflight_nav_and_caches_list_conversations(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify short TTL cache deduplicates burst `list_conversations` calls, invalidates on `new_conversation`,
    and rapid `new_conversation` switches cancel/drop stale slow PC opener results cleanly.
    """
    scan_calls = {"n": 0}
    real_scan = conv_ws_mod.list_local_conversations

    def _counting_scan(*args: Any, **kwargs: Any) -> Any:
        scan_calls["n"] += 1
        return real_scan(*args, **kwargs)

    monkeypatch.setattr(conv_ws_mod, "list_local_conversations", _counting_scan)

    def _slow_failing_opener(_ws: str = "") -> tuple[bool, str]:
        time.sleep(0.35)
        return (False, "旧慢速窗口失败不应弹出")

    token = "tok-v33-cache-03"
    srv, port = _make_server(tmp_path, token, pc_window_new_opener=_slow_failing_opener)
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        await asyncio.sleep(0.2)
        async with websockets.connect(
            f"ws://127.0.0.1:{port}/ws?resume=1",
            additional_headers={"Authorization": f"Bearer {token}"},
        ) as ws:
            _ = json.loads(await asyncio.wait_for(ws.recv(), timeout=4.0))  # hello

            # Burst 4 sequential `list_conversations` inside 2.5s TTL -> only 1 disk scan executed
            for _ in range(4):
                await ws.send(json.dumps({"type": "list_conversations"}))
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=4.0))
                assert ev["type"] == "conversations_list"
            assert scan_calls["n"] == 1

            # Rapid `new_conversation` (slow ide) immediately superseded by `new_conversation` (codex)
            await ws.send(
                json.dumps({"type": "new_conversation", "workspace": "", "target": "ide", "req_id": "old-ide", "open_pc_window": True})
            )
            await asyncio.sleep(0.05)
            await ws.send(
                json.dumps({"type": "new_conversation", "workspace": "", "target": "codex", "req_id": "new-cdx"})
            )

            await asyncio.sleep(0.55)
            received: list[dict[str, Any]] = []
            while True:
                try:
                    received.append(json.loads(await asyncio.wait_for(ws.recv(), timeout=0.12)))
                except asyncio.TimeoutError:
                    break

            assert srv._active_slot.startswith("new:")
            assert srv._slot_meta[srv._active_slot]["store"] == "codex"
            assert not any(
                ev.get("type") == "toast" and "旧慢速窗口失败不应弹出" in str(ev.get("text") or "")
                for ev in received
            )

            # `new_conversation` invalidated cache -> next `list_conversations` performs a fresh scan
            await ws.send(json.dumps({"type": "list_conversations"}))
            ev_fresh = json.loads(await asyncio.wait_for(ws.recv(), timeout=4.0))
            assert ev_fresh["type"] == "conversations_list"
            assert scan_calls["n"] == 2
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=4.0)
