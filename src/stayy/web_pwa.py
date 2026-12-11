"""Dedicated Mobile-First Progressive Web App (PWA) server for Stayy."""

from __future__ import annotations

import asyncio
import inspect
import logging
import os
import secrets
import sys
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import websockets
from websockets.asyncio.server import ServerConnection
from websockets.extensions.permessage_deflate import ServerPerMessageDeflateFactory

from .agents import AgentRegistry
from .agy_session import STREAM_BUFFER_LIMIT, SessionManager
from .approvals import ApprovalReadonlyTracker, inspect_ide_actions_readonly
from .audit import AuditLogger
from .auth import AuthManager, atomic_write_env_token, cleanup_admin_state, write_admin_state
from .beacon import resolve_explicit_beacon_target
from .config import BridgeConfig, resolve_agy_executable
from .conversations import load_conversation_detail
from .desktop_stream import AdaptiveStreamController, DesktopLatencyTracker
from .ecosystem import AiCleanerService, SuperTeamsBridgeService
from .desktop_tools import (
    PROJECT_INBOX_DIR,
    cancel_antigravity_ide_window_turn,
    capture_desktop_fast_jpeg_sync,
    create_and_send_antigravity_ide_new_chat,
    get_desktop_cursor_ratio,
    get_pc_clipboard_text,
    inspect_pc_system_and_ports,
    open_new_antigravity_ide_chat_window,
    perform_desktop_remote_input,
    send_prompt_to_antigravity_ide_window,
    set_pc_clipboard_text,
    sync_desktop_input_barrier,
)
from .monitors import enumerate_monitors
from .notifier import BarkNotifier, MultiChannelNotifier
from .platform_adapter import get_platform_adapter
from .task_runner import WhitelistedTaskRunner, resolve_trusted_task_config_path
from .terminal import ControlledTerminalManager
from .server import (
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
    AdminApiMixin,
    ChatRuntimeMixin,
    ConversationsMixin,
    HttpRoutesMixin,
    RemoteDesktopMixin,
    SessionExecutionGuard,
    WsProtocolMixin,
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

logger = logging.getLogger(__name__)


class WebPwaServer(
    HttpRoutesMixin,
    AdminApiMixin,
    RemoteDesktopMixin,
    ConversationsMixin,
    ChatRuntimeMixin,
    WsProtocolMixin,
):
    """Stayy PWA WebSocket & HTTP server composed from focused server mixins."""

    def __init__(
        self,
        config: BridgeConfig,
        session_manager: SessionManager,
        access_token: str,
        *,
        env_path: Path | None = None,
        runtime_dir: Path | None = None,
        admin_secret: str | None = None,
        bark_notifier: BarkNotifier | None = None,
        on_ws_pre_register: Callable[[ServerConnection], Awaitable[None]] | None = None,
        ide_store_dir: Path | None = None,
        cli_store_dir: Path | None = None,
        codex_store_dir: Path | None = None,
        dsh_store_dir: Path | None = None,
        workbuddy_store_dir: Path | None = None,
        copilot_store_dir: Path | None = None,
        api_sessions_dir: Path | None = None,
        local_app_data: Path | None = None,
        ecosystem_project_dir: Path | None = None,
        continuation_map_path: Path | None = None,
        pc_window_sender: Callable[[str, str, str], tuple[bool, str]] | None = None,
        pc_window_new_opener: Callable[[], tuple[bool, str]] | None = None,
        pc_window_new_sender: Callable[[str], tuple[bool, str, str]] | None = None,
        pc_window_canceller: Callable[[str], bool] | None = None,
        ide_actions_inspector: Callable[[str], list[dict[str, Any]]] | None = None,
        ide_action_invoker: Callable[[str], tuple[bool, str]] | None = None,
        desktop_input_handler: Callable[[str, float, float, str], tuple[bool, str]] | None = None,
        pc_clipboard_getter: Callable[[], dict[str, Any]] | None = None,
        pc_clipboard_setter: Callable[[str], tuple[bool, str]] | None = None,
        pc_system_inspector: Callable[[Path | None], dict[str, Any]] | None = None,
        codex_cli_path: Path | None = None,
        static_dir: Path | None = None,
        task_runner_config_path: Path | None = None,
        ai_cleaner_service: AiCleanerService | None = None,
        super_teams_service: SuperTeamsBridgeService | None = None,
    ) -> None:
        self.config = config
        self.sessions = session_manager
        self.env_path = env_path
        self._static_dir: Path | None = Path(static_dir) if static_dir is not None else None
        isolated_base = cli_store_dir or ide_store_dir
        self.runtime_dir = runtime_dir or (
            (isolated_base.parent / ".runtime") if isolated_base is not None else (PROJECT_ROOT / ".runtime")
        )
        self.auth = AuthManager(access_token, runtime_dir=self.runtime_dir, env_path=env_path)
        self.audit_logger = AuditLogger(self.runtime_dir)
        self.admin_secret = (admin_secret or "").strip() or secrets.token_urlsafe(24)
        self.admin_port: int = 0
        self._admin_state_file: Path | None = None
        self._shutting_down: bool = False
        self._on_ws_pre_register = on_ws_pre_register

        self.ide_store_dir = ide_store_dir
        self.cli_store_dir = cli_store_dir
        self.codex_store_dir = codex_store_dir
        self.dsh_store_dir = dsh_store_dir
        self.workbuddy_store_dir = workbuddy_store_dir
        self.copilot_store_dir = copilot_store_dir
        isolated_test_dirs = ide_store_dir is not None or cli_store_dir is not None
        self._api_sessions_dir: Path | None = (
            api_sessions_dir
            if api_sessions_dir is not None
            else (
                (runtime_dir / "api_sessions")
                if runtime_dir is not None
                else (None if isolated_test_dirs else (self.runtime_dir / "api_sessions"))
            )
        )
        self._ecosystem_project_dir = ecosystem_project_dir or PROJECT_ROOT
        self._beacon_allowed_origin: str = ""
        if config.beacon_enabled and config.beacon_git_remote:
            gh_target = resolve_explicit_beacon_target(
                self._ecosystem_project_dir,
                beacon_enabled=True,
                explicit_remote=config.beacon_git_remote,
                allow_upstream_protected=config.beacon_allow_upstream,
            )
            if gh_target and gh_target[3]:
                p_gh = urlsplit(gh_target[3])
                if p_gh.netloc:
                    self._beacon_allowed_origin = p_gh.netloc.strip().lower()
        self._local_app_data = local_app_data
        self._pc_window_sender: Callable[[str, str, str], tuple[bool, str]] | None = (
            pc_window_sender
            if pc_window_sender is not None
            else (send_prompt_to_antigravity_ide_window if ide_store_dir is None else None)
        )
        self._pc_window_new_opener: Callable[..., tuple[bool, str]] | None = (
            pc_window_new_opener
            if pc_window_new_opener is not None
            else (open_new_antigravity_ide_chat_window if ide_store_dir is None else None)
        )
        self._pc_window_new_sender: Callable[..., tuple[bool, str, str]] | None = (
            pc_window_new_sender
            if pc_window_new_sender is not None
            else (
                (
                    lambda prompt, workspace="": create_and_send_antigravity_ide_new_chat(
                        prompt,
                        ide_store_dir,
                        workspace=workspace,
                    )
                )
                if ide_store_dir is None
                else None
            )
        )
        self._pc_window_canceller: Callable[[str], bool] | None = (
            pc_window_canceller
            if pc_window_canceller is not None
            else (cancel_antigravity_ide_window_turn if ide_store_dir is None else None)
        )
        self._approval_tracker = ApprovalReadonlyTracker()
        self._ide_actions_inspector: Callable[[str], list[dict[str, Any]]] = (
            ide_actions_inspector
            if ide_actions_inspector is not None
            else (
                (lambda cid="": inspect_ide_actions_readonly(cid, tracker=self._approval_tracker))
                if ide_store_dir is None
                else (lambda _cid="": [])
            )
        )
        self._ide_action_invoker = ide_action_invoker
        self._custom_desktop_input = desktop_input_handler is not None
        self._desktop_input_handler: Callable[..., tuple[bool, str]] = (
            desktop_input_handler
            if desktop_input_handler is not None
            else (
                perform_desktop_remote_input
                if ide_store_dir is None
                else (lambda act, xr, yr, kn, _txt="": (False, "测试环境未启用远程桌面输入"))
            )
        )
        self._invoke_desktop_input_adapter = self._build_desktop_input_adapter(self._desktop_input_handler)
        self._platform = get_platform_adapter(
            force_headless=bool(getattr(config, "headless", False))
        )
        self._pc_clipboard_getter: Callable[[], dict[str, Any]] = (
            pc_clipboard_getter if pc_clipboard_getter is not None else self._platform.clipboard_get
        )
        self._pc_clipboard_setter: Callable[[str], tuple[bool, str]] = (
            pc_clipboard_setter if pc_clipboard_setter is not None else self._platform.clipboard_set
        )
        self._pc_system_inspector: Callable[[Path | None], dict[str, Any]] = (
            pc_system_inspector if pc_system_inspector is not None else self._platform.system_metrics
        )
        self._codex_cli_override = codex_cli_path
        self.bark_notifier = (
            bark_notifier
            if bark_notifier is not None
            else MultiChannelNotifier(
                bark_url=getattr(config, "bark_push_url", ""),
                ntfy_url=getattr(config, "ntfy_push_url", ""),
                telegram_bot_token=getattr(config, "telegram_bot_token", ""),
                telegram_chat_id=getattr(config, "telegram_chat_id", ""),
                feishu_webhook_url=getattr(config, "feishu_webhook_url", ""),
                wecom_webhook_url=getattr(config, "wecom_webhook_url", ""),
                allow_private_host=bool(
                    getattr(config, "bark_allow_private_host", False)
                    or getattr(config, "notify_allow_private_host", False)
                ),
            )
        )
        self._cont_map_path = continuation_map_path or (
            (cli_store_dir / "continuation_map.json") if cli_store_dir is not None else CONTINUATION_MAP_FILE
        )
        self._continuation_map: dict[str, str] = self._load_continuation_map()

        self._clients: set[ServerConnection] = set()
        self._client_epochs: dict[ServerConnection, int] = {}
        self._client_expiries: dict[ServerConnection, int] = {}
        self._client_session_ids: dict[ServerConnection, str] = {}
        self._gzip_capable_clients: set[ServerConnection] = set()
        self._replay_capable_clients: set[ServerConnection] = set()
        self._client_replay_keys: dict[ServerConnection, tuple[int, str]] = {}
        self._session_replay_buffers: OrderedDict[tuple[int, str], Any] = OrderedDict()
        self._live_tunnel_url: str = ""
        self._live_backup_tunnel_urls: list[str] = []
        self._managed_tunnel_origins: OrderedDict[tuple[str, str, int], float] = OrderedDict()
        self._clients_lock = asyncio.Lock()
        self.remote_desktop_enabled: bool = bool(config.remote_desktop_enabled)
        self.remote_clipboard_enabled: bool = bool(config.remote_clipboard_enabled)
        self.remote_task_runner_enabled: bool = bool(getattr(config, "remote_task_runner_enabled", False))
        self.remote_git_write_enabled: bool = bool(getattr(config, "remote_git_write_enabled", False))
        self.remote_terminal_enabled: bool = bool(getattr(config, "remote_terminal_enabled", False))
        self._media_registry: OrderedDict[str, Path] = OrderedDict()
        self._media_epochs: dict[str, int] = {}
        self._live_frame_registry: OrderedDict[str, Path] = OrderedDict()
        self._live_frame_epochs: dict[str, int] = {}
        self._tasks: set[asyncio.Task[None]] = set()

        # Shared single-producer live-screen coordinator with bounded 1-frame subscriber queues
        self._screen_subs: dict[ServerConnection, asyncio.Queue[dict[str, Any]]] = {}
        self._screen_sub_intervals: dict[ServerConnection, float] = {}
        self._screen_sub_monitors: dict[ServerConnection, str] = {}
        self._screen_sub_transports: dict[ServerConnection, str] = {}
        self._screen_sub_gens: dict[ServerConnection, int] = {}
        self._screen_sender_tasks: dict[ServerConnection, asyncio.Task[None]] = {}
        self._screen_stopping_senders: dict[ServerConnection, tuple[asyncio.Task[None], asyncio.Task[None]]] = {}
        self._screen_exiting_senders: set[asyncio.Task[None]] = set()
        self._screen_producer_task: asyncio.Task[None] | None = None
        self._screen_stopping_producers: dict[asyncio.Task[None], asyncio.Task[None] | None] = {}
        self._screen_interval: float = 0.75
        self._screen_lock = asyncio.Lock()
        self._desktop_latency_tracker = DesktopLatencyTracker(max_samples=120)
        self._desktop_adaptive_ctrl = AdaptiveStreamController(initial_tier="high")
        self._default_screen_capturer: Callable[..., Path] = (
            lambda dir_p, w=1440, q=76: capture_desktop_fast_jpeg_sync(dir_p, w, q)
        )
        self._screen_capturer: Callable[..., Path] = self._default_screen_capturer
        self._cursor_reader: Callable[..., dict[str, Any]] = get_desktop_cursor_ratio

        # Active slot currently displayed on mobile clients + per-slot isolated state
        self._active_slot: str = DEFAULT_SLOT_KEY
        self._slot_history: dict[str, list[dict[str, Any]]] = {DEFAULT_SLOT_KEY: []}
        self._slot_local_turns: dict[str, list[dict[str, Any]]] = {}
        self._slot_inflight: dict[str, dict[str, Any]] = {}
        self._slot_followup_queue: dict[str, list[dict[str, Any]]] = {}
        self._slot_codex_procs: dict[str, asyncio.subprocess.Process] = {}
        self._slot_meta: dict[str, dict[str, Any]] = {
            DEFAULT_SLOT_KEY: {
                "conversation_id": "",
                "title": "",
                "store": "ide" if self._pc_window_new_sender is not None else "",
            }
        }
        self._unread_slots: dict[str, dict[str, Any]] = {}
        self._slot_last_touched: dict[str, float] = {DEFAULT_SLOT_KEY: time.monotonic()}
        self._processed_client_ids: OrderedDict[str, float] = OrderedDict()
        self._cancelled_reply_ids: set[str] = set()
        self._run_stop_event: asyncio.Event | None = None
        self._server_boot_id: str = uuid.uuid4().hex[:12]
        self._nav_seq: int = 0
        self._watch_gen: int = 0
        self._ide_watch_sig: tuple[str, str, int, int] = ("", "", 0, 0)
        self._conv_list_cache: tuple[tuple[Any, ...], float, list[Any], list[str]] | None = None
        self._conv_list_cache_gen: int = 0
        self._conv_list_inflight_task: asyncio.Task[tuple[list[Any], list[str]]] | None = None
        self._conv_list_inflight_key: tuple[Any, ...] | None = None
        self._last_bark_scan_mono: float = 0.0
        self.pc_ide_poll_interval: float = 0.55
        self.pc_ide_accept_timeout: float = 10.0
        self._revoke_exec_lock = threading.Lock()
        self._remote_desktop_guard_lock = threading.Lock()
        self._remote_desktop_toggle_lock = asyncio.Lock()
        self._remote_desktop_gen: int = 1
        self._task_runner_gen: int = 1
        self._git_write_gen: int = 1
        self._terminal_gen: int = 1
        self._git_write_lock = asyncio.Lock()
        self._pending_frame_tasks: dict[asyncio.Task[Any], int] = {}
        self._cancelled_frame_tasks: set[asyncio.Task[Any]] = set()
        self._remote_desktop_barrier_dirty: bool = False
        self._admin_tasks: set[asyncio.Task[Any]] = set()
        self._admin_writers: set[asyncio.StreamWriter] = set()
        self._active_agent_cancels: dict[str, asyncio.Event] = {}
        self._active_agent_procs: dict[str, asyncio.subprocess.Process] = {}
        self._inflight_comp_keys: set[str] = set()
        self.execution_guard = SessionExecutionGuard(self)
        resolved_tasks_cfg = resolve_trusted_task_config_path(
            self._ecosystem_project_dir,
            str(getattr(config, "task_runner_config_file", "") or ""),
            explicit_path=task_runner_config_path,
        )
        self.task_runner = WhitelistedTaskRunner(
            project_dir=self._ecosystem_project_dir,
            config_path=resolved_tasks_cfg,
            secret_provider=self._collect_runtime_secrets,
        )
        self.terminal_manager = ControlledTerminalManager(
            secret_provider=self._collect_runtime_secrets,
        )
        self.agent_registry = AgentRegistry(
            config,
            project_dir=self._ecosystem_project_dir,
            runtime_dir=self.runtime_dir,
            ide_store_dir=ide_store_dir,
            codex_cli_path=codex_cli_path,
            local_app_data=local_app_data,
            has_pc_ide_sender=self._pc_window_sender is not None,
        )
        self.ai_cleaner_service = ai_cleaner_service or AiCleanerService(
            configured_exe=getattr(config, "ai_cleaner_exe", ""),
            local_app_data=local_app_data,
            project_dir=self._ecosystem_project_dir,
            runtime_dir=self.runtime_dir,
            isolated_test=isolated_test_dirs,
            protected_paths_fn=self._collect_protected_inbox_paths,
        )
        self.super_teams_service = super_teams_service or SuperTeamsBridgeService(
            configured_dir=getattr(config, "super_teams_dir", ""),
            project_dir=self._ecosystem_project_dir,
            embedded_data_dir=(self.runtime_dir / "super_teams") if isolated_test_dirs else None,
            allow_agent_write_fn=lambda: bool(self.config.stayy_allow_agent_write),
            allowed_workspace_roots=[self.config.agy_workspace],
            allowed_local_llm_ports=getattr(self.config, "stayy_allow_local_llm_ports", (11434, 1234)),
            isolated_test=isolated_test_dirs,
            config=self.config,
            agent_registry=self.agent_registry,
            active_workspace_fn=lambda: self._session_for_slot(self._active_slot).workspace,
        )
        self._isolated_test_dirs = bool(isolated_test_dirs)
        self._auto_start_embedded_in_test: bool = False
        self._st_subscribers: set[ServerConnection] = set()
        self._st_sse_task: asyncio.Task[None] | None = None
        self._st_sse_stop: asyncio.Event | None = None
        self._st_sse_lock = asyncio.Lock()
        self._st_chat_busy_state: dict[str, bool] = {}

    def _collect_protected_inbox_paths(self) -> set[Path]:
        """Collect Stayy active inbox & runtime paths to keep them immune during Space Cleaner runs."""
        protected: set[Path] = {Path(PROJECT_INBOX_DIR), Path(self.runtime_dir)}
        try:
            active_ws = self._session_for_slot(self._active_slot).workspace
            if active_ws:
                ws_inbox = Path(active_ws) / "inbox"
                if ws_inbox.exists():
                    protected.add(ws_inbox)
        except Exception:
            pass
        return protected

    @staticmethod
    def _callable_accepts_param(fn: Any, param_name: str, positional_index: int) -> tuple[bool, bool]:
        """Return `(accepts_extra_arg, accepts_keyword_param_name)` preserving legacy mock compatibility."""
        try:
            sig = inspect.signature(fn)
        except (TypeError, ValueError):
            return (False, False)
        pos_cnt = 0
        has_var_pos = False
        has_var_kw = False
        has_named = False
        for p in sig.parameters.values():
            if p.kind == inspect.Parameter.VAR_POSITIONAL:
                has_var_pos = True
            elif p.kind == inspect.Parameter.VAR_KEYWORD:
                has_var_kw = True
            else:
                if p.name == param_name and p.kind in (
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                    inspect.Parameter.KEYWORD_ONLY,
                ):
                    has_named = True
                if p.kind in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                ):
                    pos_cnt += 1
        accepts = has_named or has_var_kw or has_var_pos or (pos_cnt > positional_index)
        return (accepts, has_named or has_var_kw)

    def _invoke_pc_window_new_opener(self, workspace: str = "") -> tuple[bool, str]:
        fn = self._pc_window_new_opener
        if fn is None:
            return (False, "未注册电脑端新建窗口处理器")
        accepts, has_kw = self._callable_accepts_param(fn, "workspace", 0)
        if accepts:
            return fn(workspace=workspace) if has_kw else fn(workspace)
        return fn()

    def _invoke_pc_window_new_sender(self, prompt: str, workspace: str = "") -> tuple[bool, str, str]:
        fn = self._pc_window_new_sender
        if fn is None:
            return (False, "", "未注册电脑端新建发送处理器")
        accepts, has_kw = self._callable_accepts_param(fn, "workspace", 1)
        if accepts:
            return fn(prompt, workspace=workspace) if has_kw else fn(prompt, workspace)
        return fn(prompt)

    def _collect_runtime_secrets(self) -> list[str]:
        return [
            str(self.auth.access_token or ""),
            str(self.admin_secret or ""),
            str(getattr(self.config, "cloudflare_tunnel_token", "") or ""),
            str(getattr(self.config, "deepseek_api_key", "") or ""),
            str(getattr(self.config, "doubao_ark_api_key", "") or ""),
            str(getattr(self.config, "bark_push_url", "") or ""),
            str(getattr(self.config, "ntfy_push_url", "") or ""),
            str(getattr(self.config, "telegram_bot_token", "") or ""),
            str(getattr(self.config, "feishu_webhook_url", "") or ""),
            str(getattr(self.config, "wecom_webhook_url", "") or ""),
        ]

    @property
    def access_token(self) -> str:
        return self.auth.access_token

    @access_token.setter
    def access_token(self, value: str) -> None:
        self.auth.access_token = (value or "").strip()

    def _prune_inactive_slots(self, max_slots: int = 128) -> None:
        """Evict oldest idle, non-active slots so long-running servers keep memory bounded."""
        cur_slot = getattr(self, "_active_slot", DEFAULT_SLOT_KEY)
        self._slot_last_touched[cur_slot] = time.monotonic()
        if len(self._slot_history) <= max_slots and len(self._slot_meta) <= max_slots:
            return
        protected = {DEFAULT_SLOT_KEY, cur_slot} | set(self._slot_inflight.keys())
        candidates = sorted(
            (k for k in (set(self._slot_history.keys()) | set(self._slot_meta.keys())) if k not in protected),
            key=lambda k: self._slot_last_touched.get(k, 0.0),
        )
        excess = max(len(self._slot_history), len(self._slot_meta)) - max_slots
        sess_map = getattr(self.sessions, "_sessions", None)
        removed = 0
        for sk in candidates:
            if removed >= excess:
                break
            if isinstance(sess_map, dict):
                s_obj = sess_map.get(f"pwa:{sk}")
                if s_obj is not None and getattr(s_obj, "is_running", False):
                    continue
                sess_map.pop(f"pwa:{sk}", None)
            self._slot_history.pop(sk, None)
            self._slot_meta.pop(sk, None)
            self._slot_local_turns.pop(sk, None)
            self._unread_slots.pop(sk, None)
            self._slot_last_touched.pop(sk, None)
            removed += 1

    async def run(self, stop_event: asyncio.Event | None = None) -> None:
        logger.info(
            "Starting Stayy server at http://%s:%d (LAN: http://%s:%d)",
            self.config.web_pwa_host,
            self.config.web_pwa_port,
            get_lan_ipv4(),
            self.config.web_pwa_port,
        )
        serve_kwargs: dict[str, Any] = {
            "process_request": self._process_request,
            "create_connection": _HttpPostFriendlyServerConnection,
            "extensions": [
                ServerPerMessageDeflateFactory(
                    server_max_window_bits=12,
                    client_max_window_bits=12,
                    compress_settings={"memLevel": 5, "level": 3},
                )
            ],
            "ping_interval": 20,
            "ping_timeout": 60,
            "close_timeout": 5,
            "max_size": 16 * 1024 * 1024,
        }
        if sys.platform == "win32":
            serve_kwargs["reuse_address"] = False

        admin_srv: asyncio.AbstractServer | None = None
        admin_write_task: asyncio.Task[Path] | None = None
        expected_admin_file = self.runtime_dir / "admin.json"
        shutting_down = False
        try:
            if self.config.agy_prewarm:
                pw_task = asyncio.create_task(self._session_for_slot(DEFAULT_SLOT_KEY).prewarm())
                self._tasks.add(pw_task)
                pw_task.add_done_callback(self._tasks.discard)

            for coro in (self._ide_watch_loop(), self._cache_clean_loop(), self._session_expiry_sweep_loop()):
                bg_task = asyncio.create_task(coro)
                self._tasks.add(bg_task)
                bg_task.add_done_callback(self._tasks.discard)

            admin_srv = await asyncio.start_server(self._handle_admin_http, "127.0.0.1", 0, limit=8192)
            sock_addr = admin_srv.sockets[0].getsockname()
            bound_admin_port = int(sock_addr[1])

            async with websockets.serve(
                self._handle_ws,
                self.config.web_pwa_host,
                self.config.web_pwa_port,
                **serve_kwargs,
            ):
                admin_write_task = asyncio.create_task(
                    asyncio.to_thread(
                        write_admin_state,
                        self.runtime_dir,
                        bound_admin_port,
                        self.admin_secret,
                        os.getpid(),
                    )
                )

                def _cleanup_late_admin_state(done_t: asyncio.Task[Path]) -> None:
                    if not shutting_down or done_t.cancelled():
                        return
                    try:
                        late_path = done_t.result()
                    except Exception:
                        return
                    try:
                        cleanup_admin_state(late_path or expected_admin_file)
                    except Exception as exc:
                        logger.warning("Failed to remove late admin state file: %s", exc)

                admin_write_task.add_done_callback(_cleanup_late_admin_state)
                self._admin_state_file = await asyncio.shield(admin_write_task)
                self.admin_port = bound_admin_port
                logger.info("Stayy loopback admin control plane listening on 127.0.0.1:%d", bound_admin_port)
                if (
                    self.super_teams_service.is_embedded_enabled()
                    and not self._isolated_test_dirs
                    and (not os.environ.get("PYTEST_CURRENT_TEST") or self._auto_start_embedded_in_test)
                ):
                    st_boot = asyncio.create_task(self.super_teams_service.start_embedded_daemon())
                    self._tasks.add(st_boot)
                    st_boot.add_done_callback(self._tasks.discard)
                self._run_stop_event = stop_event if stop_event is not None else asyncio.Event()
                await self._run_stop_event.wait()
        finally:
            self._shutting_down = True
            shutting_down = True
            if admin_srv is not None:
                try:
                    admin_srv.close()
                except Exception as exc:
                    logger.warning("Admin server close error: %s", exc)
            for aw in list(self._admin_writers):
                try:
                    aw.close()
                except Exception:
                    pass
            inflight_admin = [t for t in list(self._admin_tasks) if not t.done()]
            for at in inflight_admin:
                at.cancel()
            if inflight_admin:
                try:
                    await asyncio.wait_for(
                        asyncio.gather(*inflight_admin, return_exceptions=True), timeout=2.0
                    )
                except Exception as exc:
                    logger.warning("Admin in-flight requests shutdown wait error: %s", exc)
            if admin_srv is not None:
                try:
                    await asyncio.wait_for(admin_srv.wait_closed(), timeout=1.5)
                except Exception as exc:
                    logger.warning("Admin server shutdown error: %s", exc)
            if admin_write_task is not None and not admin_write_task.done():
                try:
                    self._admin_state_file = await asyncio.wait_for(
                        asyncio.shield(admin_write_task), timeout=2.0
                    )
                except Exception as exc:
                    logger.warning("Admin state write finish wait error: %s", exc)
            elif admin_write_task is not None and admin_write_task.done() and not admin_write_task.cancelled():
                try:
                    self._admin_state_file = admin_write_task.result()
                except Exception:
                    pass
            try:
                cleanup_admin_state(self._admin_state_file or expected_admin_file)
            except Exception as exc:
                logger.warning("Failed to remove admin state file: %s", exc)
            try:
                async with self._screen_lock:
                    subs_ws = list(self._screen_subs.keys())
                for sws in subs_ws:
                    try:
                        await asyncio.wait_for(self._unsubscribe_live_screen(sws), timeout=1.0)
                    except Exception as exc:
                        logger.warning("Failed to unsubscribe live screen during shutdown: %s", exc)
            except Exception as exc:
                logger.warning("Failed to collect live screen subscribers during shutdown: %s", exc)
            for ft in list(self._pending_frame_tasks.keys()):
                ft.cancel()
            if self._pending_frame_tasks:
                try:
                    await asyncio.wait_for(
                        asyncio.gather(*list(self._pending_frame_tasks.keys()), return_exceptions=True),
                        timeout=1.5,
                    )
                except Exception:
                    pass
            for task in list(self._tasks):
                task.cancel()
            if self._tasks:
                try:
                    await asyncio.wait_for(asyncio.gather(*self._tasks, return_exceptions=True), timeout=2.0)
                except Exception as exc:
                    logger.warning("Background tasks shutdown wait error: %s", exc)
            try:
                await asyncio.wait_for(self._stop_super_teams_sse(force=True), timeout=2.0)
            except Exception as exc:
                logger.warning("Super Teams SSE shutdown wait error: %s", exc)
            try:
                await asyncio.wait_for(self.super_teams_service.stop_embedded_daemon(), timeout=5.0)
            except Exception as exc:
                logger.warning("Super Teams embedded daemon shutdown wait error: %s", exc)
            try:
                await asyncio.wait_for(self.ai_cleaner_service.shutdown(), timeout=2.5)
            except Exception as exc:
                logger.warning("AI Cleaner shutdown wait error: %s", exc)
            if hasattr(self.sessions, "shutdown_all"):
                try:
                    await asyncio.wait_for(self.sessions.shutdown_all(), timeout=3.0)
                except Exception as exc:
                    logger.warning("Sessions shutdown wait error: %s", exc)
            try:
                await asyncio.wait_for(self.task_runner.cancel_all(reason="server_shutdown"), timeout=3.0)
            except Exception as exc:
                logger.warning("Task runner shutdown wait error: %s", exc)
            try:
                await asyncio.wait_for(self.terminal_manager.cancel_all(reason="server_shutdown"), timeout=3.0)
            except Exception as exc:
                logger.warning("Terminal manager shutdown wait error: %s", exc)
            try:
                fl_ok = await asyncio.to_thread(self.audit_logger.flush)
                if not fl_ok:
                    logger.warning("Final audit flush failed during server shutdown: %s", self.audit_logger.last_write_error)
            except Exception as exc:
                logger.warning("Final audit flush raised exception during shutdown: %s", exc)
