"""Ecosystem integrations for external local desktop tools (AI Cleaner & Super Teams)."""

from __future__ import annotations

from .ai_cleaner import VALID_ZONE_SLUGS, AiCleanerService
from .super_teams import (
    SuperTeamsBridgeService,
    project_chat_detail_offline,
    project_state_summary_offline,
)

__all__ = [
    "AiCleanerService",
    "SuperTeamsBridgeService",
    "VALID_ZONE_SLUGS",
    "project_chat_detail_offline",
    "project_state_summary_offline",
]
