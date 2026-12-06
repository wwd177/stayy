"""Modular Stayy PWA server mixins, shared protocol helpers, and security guard."""

from __future__ import annotations

from .admin_api import AdminApiMixin
from .chat_runtime import ChatRuntimeMixin
from .compat import wp_attr
from .conversations_ws import ConversationsMixin
from .guard import SessionExecutionGuard
from .http_protocol import (
    _POINTER_DESKTOP_ACTIONS,
    _TOPOLOGY_MISMATCH_REASONS,
    ASSETS_DIR,
    CONTINUATION_MAP_FILE,
    DEFAULT_SLOT_KEY,
    FRONTEND_V2_DIST_DIR,
    MAX_UPLOAD_BYTES,
    MD_IMAGE_LOCAL_RE,
    MD_LINK_LOCAL_IMG_RE,
    PROJECT_ROOT,
    SERVICE_WORKER_JS,
    STATIC_DIR,
    _consume_chunked_post_body,
    _extend_deduplicated_turns,
    _HttpPostFriendlyServerConnection,
    _local_uri_or_path_to_path,
    _UploadState,
    ensure_web_access_token,
    extract_pwa_media_and_text,
    get_lan_ipv4,
    harvest_recent_cli_turn_images,
    read_ide_live_turn_snapshot,
)
from .http_routes import HttpRoutesMixin
from .remote_desktop import RemoteDesktopMixin
from .ws_protocol import WsProtocolMixin

__all__ = [
    "ASSETS_DIR",
    "AdminApiMixin",
    "CONTINUATION_MAP_FILE",
    "ChatRuntimeMixin",
    "ConversationsMixin",
    "DEFAULT_SLOT_KEY",
    "FRONTEND_V2_DIST_DIR",
    "HttpRoutesMixin",
    "MAX_UPLOAD_BYTES",
    "MD_IMAGE_LOCAL_RE",
    "MD_LINK_LOCAL_IMG_RE",
    "PROJECT_ROOT",
    "RemoteDesktopMixin",
    "SERVICE_WORKER_JS",
    "STATIC_DIR",
    "SessionExecutionGuard",
    "WsProtocolMixin",
    "_HttpPostFriendlyServerConnection",
    "_POINTER_DESKTOP_ACTIONS",
    "_TOPOLOGY_MISMATCH_REASONS",
    "_UploadState",
    "_consume_chunked_post_body",
    "_extend_deduplicated_turns",
    "_local_uri_or_path_to_path",
    "ensure_web_access_token",
    "extract_pwa_media_and_text",
    "get_lan_ipv4",
    "harvest_recent_cli_turn_images",
    "read_ide_live_turn_snapshot",
    "wp_attr",
]
