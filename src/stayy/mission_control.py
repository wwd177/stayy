"""Multi-Agent Mission Control & Inbox aggregation helper (Phase 3)."""

from __future__ import annotations

import time
from typing import Any


def build_mission_control_snapshot(
    server: Any,
    *,
    ws: Any = None,
    session_id: str = "",
    approvals: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assemble strictly sanitized real-time telemetry across agents, tasks, approvals & channels."""
    agents = server.agent_registry.public_catalog() if hasattr(server, "agent_registry") else []

    running_chats: list[dict[str, Any]] = []
    for s_key, inf in list(getattr(server, "_slot_inflight", {}).items()):
        meta = getattr(server, "_slot_meta", {}).get(s_key, {})
        running_chats.append(
            {
                "slot": str(s_key),
                "conversation_id": str(meta.get("conversation_id") or ""),
                "store": str(meta.get("store") or ""),
                "title": str(meta.get("title") or "会话运行中"),
                "status": str(inf.get("status") or "正在生成..."),
                "model": str(inf.get("model") or ""),
                "started_ms": int(inf.get("started_ms") or 0),
            }
        )

    running_tasks: list[dict[str, Any]] = []
    if hasattr(server, "task_runner"):
        running_tasks = server.task_runner.active_runs_for(ws, session_id)

    terminal_count = 0
    if hasattr(server, "terminal_manager"):
        terminal_count = int(server.terminal_manager.active_count_for(ws, session_id))

    unread_items = list(getattr(server, "_unread_slots", {}).values())[-15:]

    safe_approvals: list[dict[str, Any]] = []
    for item in approvals or []:
        if not isinstance(item, dict):
            continue
        safe_approvals.append(
            {
                "event_key": str(item.get("event_key") or ""),
                "conversation_id": str(item.get("conversation_id") or ""),
                "label": str(item.get("label") or "待确认操作"),
                "context_summary": str(item.get("context_summary") or ""),
                "verified": bool(item.get("verified", False)),
                "mode": "manual_screen_only",
                "auto_invoke": False,
                "detected_ms": int(item.get("detected_ms") or 0),
            }
        )

    notify_channels: list[str] = []
    notifier = getattr(server, "bark_notifier", None)
    if notifier is not None:
        if hasattr(notifier, "configured_channels"):
            notify_channels = list(notifier.configured_channels())
        elif getattr(notifier, "enabled", False):
            notify_channels = ["bark"]

    ecosystem_summary: dict[str, Any] = {
        "super_teams": (
            server.super_teams_service.cached_telemetry_summary()
            if hasattr(server, "super_teams_service") and server.super_teams_service is not None
            else {"configured": False, "online": False, "busy_count": 0}
        ),
        "ai_cleaner": (
            server.ai_cleaner_service.cached_telemetry_summary()
            if hasattr(server, "ai_cleaner_service") and server.ai_cleaner_service is not None
            else {"configured": False, "scanning": False, "active_scan_id": "", "cumulative_freed_bytes": 0, "last_full_scan_at": ""}
        ),
    }

    return {
        "agents": agents,
        "running_chats": running_chats,
        "running_tasks": running_tasks,
        "terminal_count": terminal_count,
        "pending_approvals": safe_approvals,
        "unread_items": unread_items,
        "notify_channels": notify_channels,
        "ecosystem": ecosystem_summary,
        "capabilities": server._build_capabilities(),
        "timestamp_ms": int(time.time() * 1000),
    }
