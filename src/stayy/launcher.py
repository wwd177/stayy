"""Windows 11 translucent glassmorphic desktop console for Stayy.

Features:
- Isolated local-first AI coding + 3.2x optical loupe / virtual trackpad PC remote control hub
- Short-lived one-time QR pairing codes + instant 1-click key rotation & mobile session revocation
- Explicit opt-in self-hosted GitHub Pages beacon with HTTP read-back identity verification
- Live PC conversation telemetry (Antigravity IDE + Codex Desktop synced chat counts)
- Auto-healing service watchdog, sleep-prevention toggle, and one-click Firewall UAC helper
"""

from __future__ import annotations

import base64
import contextlib
import ctypes
from ctypes import wintypes
import io
import json
import math
import os
import queue
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import tkinter as tk
import urllib.error
import urllib.request
import webbrowser
import zlib
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, ttk
from typing import Any, Callable

from dotenv import dotenv_values

from .auth import atomic_update_env_vars, load_or_create_host_id
from .win_tray import WindowsTrayController
from .beacon import (
    detect_candidate_beacon_remote,
    load_beacon_state,
    publish_ios_pwa_and_beacon,
    resolve_explicit_beacon_target,
    save_beacon_state,
    verify_published_beacon,
)
from .conversations import list_local_conversations
from .maintenance import discover_default_cache_targets, run_safe_cache_cleanup
from .tunnel_utils import (
    STAYY_SECRET_ENV_KEYS_TO_STRIP,
    build_cloudflared_launch,
    format_http_host,
    query_cloudflared_quicktunnel_url,
    resolve_local_probe_host,
    sanitized_subprocess_env,
    scrub_secrets_from_text,
    validate_named_tunnel_config,
)
from .web_pwa import ensure_web_access_token, get_lan_ipv4

APP_TITLE = "Stayy"
LEGACY_TITLES: tuple[str, ...] = ()
MUTEX_NAME = "Local\\StayyLauncherSingleton_v1"

IS_FROZEN = bool(getattr(sys, "frozen", False))
PROJECT_DIR = (
    Path(sys.executable).resolve().parent
    if IS_FROZEN
    else Path(__file__).resolve().parents[2]
)
BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", PROJECT_DIR)) if IS_FROZEN else PROJECT_DIR
RUNTIME_DIR = PROJECT_DIR / ".runtime"
_BUNDLE_ICON = BUNDLE_DIR / "assets" / "app.ico"
ICON_PATH = _BUNDLE_ICON if _BUNDLE_ICON.is_file() else (PROJECT_DIR / "assets" / "app.ico")
UI_PREFS_PATH = PROJECT_DIR / ".launcher_ui.json"
STARTUP_SHORTCUT_NAME = "Stayy.lnk"
LEGACY_STARTUP_SHORTCUTS: tuple[str, ...] = ()

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
TRYCLOUDFLARE_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)

GLASS_PRESETS: tuple[tuple[str, float], ...] = (
    ("深透 82%", 0.82),
    ("凝霜 90%", 0.90),
    ("微透 95%", 0.95),
    ("纯实 100%", 1.00),
)

FIREWALL_RULE_NAME = "Stayy LAN"


# ---------------------------------------------------------------------------
# Pure-stdlib anti-aliased RGBA PNG builders for frosted glass surfaces & orbs
# ---------------------------------------------------------------------------

def _pack_png_rgba(width: int, height: int, raw_rows: bytes) -> bytes:
    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(raw_rows, level=6)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _hex_rgb(hex_color: str) -> tuple[float, float, float]:
    h = hex_color.lstrip("#")
    return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))


def render_glass_card_b64(
    width: int,
    height: int,
    *,
    radius: int = 16,
    outer_bg: str = "#070B14",
    top_fill: str = "#121D31",
    bottom_fill: str = "#0B1322",
    rim_top: str = "#67E8F9",
    rim_bottom: str = "#22324A",
    rim_top_alpha: float = 0.36,
    rim_bottom_alpha: float = 0.14,
) -> str:
    """Render an anti-aliased frosted glass rounded panel with a 1px specular top rim."""
    width = max(width, 24)
    height = max(height, 24)
    obr, obg, obb = _hex_rgb(outer_bg)
    tfr, tfg, tfb = _hex_rgb(top_fill)
    bfr, bfg, bfb = _hex_rgb(bottom_fill)
    rtr, rtg, rtb = _hex_rgb(rim_top)
    rbr, rbg, rbb = _hex_rgb(rim_bottom)

    hw = width * 0.5
    hh = height * 0.5
    rad = min(float(radius), hw - 1.0, hh - 1.0)
    bx = hw - 0.5 - rad
    by = hh - 0.5 - rad

    rows = bytearray()
    inv_h = 1.0 / max(height - 1, 1)

    for y in range(height):
        vy = y * inv_h
        sheen = math.exp(-vy * 5.8) * 0.08
        fill_r = tfr + (bfr - tfr) * vy + 255.0 * sheen
        fill_g = tfg + (bfg - tfg) * vy + 255.0 * sheen
        fill_b = tfb + (bfb - tfb) * vy + 255.0 * sheen

        rim_r = rtr + (rbr - rtr) * vy
        rim_g = rtg + (rbg - rtg) * vy
        rim_b = rtb + (rbb - rtb) * vy
        rim_a = rim_top_alpha + (rim_bottom_alpha - rim_top_alpha) * vy

        py = abs(y - (hh - 0.5)) - by
        rows.append(0)

        if py <= -1.5 and 2 <= y <= height - 3:
            br_r = int(min(255.0, fill_r * (1.0 - rim_a) + rim_r * rim_a) + 0.5)
            br_g = int(min(255.0, fill_g * (1.0 - rim_a) + rim_g * rim_a) + 0.5)
            br_b = int(min(255.0, fill_b * (1.0 - rim_a) + rim_b * rim_a) + 0.5)

            in_r = int(min(255.0, fill_r) + 0.5)
            in_g = int(min(255.0, fill_g) + 0.5)
            in_b = int(min(255.0, fill_b) + 0.5)

            rows.extend((br_r, br_g, br_b, 255))
            rows.extend(bytes((in_r, in_g, in_b, 255)) * (width - 2))
            rows.extend((br_r, br_g, br_b, 255))
            continue

        for x in range(width):
            px = abs(x - (hw - 0.5)) - bx
            if px <= 0.0 and py <= 0.0:
                d = max(px, py) - rad
            else:
                d = math.hypot(max(px, 0.0), max(py, 0.0)) - rad

            cov = 0.0 if d >= 0.5 else (1.0 if d <= -0.5 else (0.5 - d))
            if cov <= 0.0:
                rows.extend((int(obr), int(obg), int(obb), 255))
                continue

            rim_w = max(0.0, 1.0 - abs(d + 0.55) * 1.15) * rim_a
            cr = min(255.0, fill_r * (1.0 - rim_w) + rim_r * rim_w)
            cg = min(255.0, fill_g * (1.0 - rim_w) + rim_g * rim_w)
            cb = min(255.0, fill_b * (1.0 - rim_w) + rim_b * rim_w)

            out_r = int(obr * (1.0 - cov) + cr * cov + 0.5)
            out_g = int(obg * (1.0 - cov) + cg * cov + 0.5)
            out_b = int(obb * (1.0 - cov) + cb * cov + 0.5)
            rows.extend((out_r, out_g, out_b, 255))

    return base64.b64encode(_pack_png_rgba(width, height, bytes(rows))).decode("ascii")


def render_glow_orb_b64(size: int, core_hex: str, bg_hex: str) -> str:
    """Render an anti-aliased status orb with a soft luminous radial halo."""
    br, bg, bb = _hex_rgb(bg_hex)
    cr, cg, cb = _hex_rgb(core_hex)
    cx = cy = (size - 1) * 0.5
    core_r = size * 0.23
    rows = bytearray()
    for y in range(size):
        rows.append(0)
        for x in range(size):
            dist = math.hypot(x - cx, y - cy)
            halo = math.exp(-((dist / (size * 0.34)) ** 2) * 2.1) * 0.44
            core = max(0.0, min(1.0, 0.5 - (dist - core_r) * 1.25))
            a = min(1.0, core + halo * (1.0 - core))
            spec = max(0.0, min(1.0, 1.0 - math.hypot(x - (cx - 1.2), y - (cy - 1.2)) / (core_r * 0.9))) * core * 0.35
            r = min(255.0, br * (1.0 - a) + cr * a + 255.0 * spec)
            g = min(255.0, bg * (1.0 - a) + cg * a + 255.0 * spec)
            b = min(255.0, bb * (1.0 - a) + cb * a + 255.0 * spec)
            rows.extend((int(r + 0.5), int(g + 0.5), int(b + 0.5), 255))
    return base64.b64encode(_pack_png_rgba(size, size, bytes(rows))).decode("ascii")


# ---------------------------------------------------------------------------
# Win32 / DWM helpers (64-bit HANDLE/HWND safe)
# ---------------------------------------------------------------------------

_KERNEL32_LAST_ERR: Any = None


def _setup_win32_prototypes() -> None:
    global _KERNEL32_LAST_ERR
    if sys.platform != "win32":
        return
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _KERNEL32_LAST_ERR = k32
    k32_exec = ctypes.windll.kernel32
    u32 = ctypes.windll.user32
    k32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    k32.CreateMutexW.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.SetThreadExecutionState.argtypes = [wintypes.DWORD]
    k32.SetThreadExecutionState.restype = wintypes.DWORD
    k32_exec.SetThreadExecutionState.argtypes = [wintypes.DWORD]
    k32_exec.SetThreadExecutionState.restype = wintypes.DWORD

    u32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    u32.FindWindowW.restype = wintypes.HWND
    u32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    u32.ShowWindow.restype = wintypes.BOOL
    u32.SetForegroundWindow.argtypes = [wintypes.HWND]
    u32.SetForegroundWindow.restype = wintypes.BOOL
    u32.GetParent.argtypes = [wintypes.HWND]
    u32.GetParent.restype = wintypes.HWND


_setup_win32_prototypes()


def acquire_single_instance_mutex(mutex_name: str = MUTEX_NAME) -> int | None:
    if sys.platform != "win32":
        return 1
    k32 = _KERNEL32_LAST_ERR
    if k32 is None:
        _setup_win32_prototypes()
        k32 = _KERNEL32_LAST_ERR
    u32 = ctypes.windll.user32
    ctypes.set_last_error(0)
    handle = k32.CreateMutexW(None, False, mutex_name)
    last_err = int(ctypes.get_last_error())
    if not handle:
        print(
            f"[Launcher] 创建单实例互斥锁失败 (winerr={last_err})，已拒绝启动以保护运行时隔离。",
            file=sys.stderr,
        )
        return None
    if last_err == 183:  # ERROR_ALREADY_EXISTS
        try:
            if mutex_name == MUTEX_NAME:
                hwnd = u32.FindWindowW(None, APP_TITLE)
                if hwnd:
                    u32.ShowWindow(hwnd, 9)
                    u32.SetForegroundWindow(hwnd)
        finally:
            k32.CloseHandle(wintypes.HANDLE(handle))
        return None
    return int(handle)


def close_mutex_handle(handle: int | None) -> None:
    if sys.platform == "win32" and handle and handle != 1:
        try:
            k32 = _KERNEL32_LAST_ERR or ctypes.windll.kernel32
            k32.CloseHandle(wintypes.HANDLE(handle))
        except Exception:
            pass


def enable_high_dpi() -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def set_windows_app_id() -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Stayy.RemoteHub.Console")
    except Exception:
        pass


def _call_win32_set_thread_execution_state(flags: int) -> int:
    if sys.platform != "win32":
        return 0
    return int(ctypes.windll.kernel32.SetThreadExecutionState(wintypes.DWORD(flags)))


class _KeepAwakeController:
    """Own Win32 `SetThreadExecutionState` on a single persistent worker thread (#18)."""

    ES_CONTINUOUS = 0x80000000
    ES_SYSTEM_REQUIRED = 0x00000001

    def __init__(
        self,
        apply_fn: Callable[[int], int] | None = None,
        *,
        force_enable: bool | None = None,
    ) -> None:
        self._enabled = (sys.platform == "win32") if force_enable is None else bool(force_enable)
        self._apply_fn = apply_fn or _call_win32_set_thread_execution_state
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._desired = False
        self._active_state = False
        self._stop = False
        self._req_seq = 0
        self._done_seq = 0
        self._thread: threading.Thread | None = None
        self._thread_id: int | None = None

    def _worker_loop(self) -> None:
        with self._cond:
            self._thread_id = threading.get_ident()
            while True:
                while not self._stop and self._done_seq >= self._req_seq:
                    self._cond.wait()
                target_seq = self._req_seq
                want = self._desired and not self._stop
                stopping = self._stop
                if stopping and target_seq == self._done_seq and not self._active_state:
                    break
                flags = (
                    (self.ES_CONTINUOUS | self.ES_SYSTEM_REQUIRED)
                    if want
                    else self.ES_CONTINUOUS
                )
                self._lock.release()
                try:
                    self._apply_fn(flags)
                except Exception:
                    pass
                finally:
                    self._lock.acquire()
                self._active_state = want
                self._done_seq = max(self._done_seq, target_seq)
                self._cond.notify_all()
                if self._stop and self._done_seq >= self._req_seq and not self._active_state:
                    break

    def set_prevent(self, prevent: bool, *, wait_timeout: float = 2.0) -> None:
        if not self._enabled:
            return
        with self._cond:
            if self._stop:
                return
            want = bool(prevent)
            if not want and (self._thread is None or not self._thread.is_alive()) and not self._active_state:
                return
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(
                    target=self._worker_loop,
                    name="Stayy-KeepAwake",
                    daemon=True,
                )
                self._thread.start()
            self._desired = want
            self._req_seq += 1
            target_seq = self._req_seq
            self._cond.notify_all()
            deadline = time.monotonic() + max(0.1, float(wait_timeout))
            while self._done_seq < target_seq and not self._stop:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                self._cond.wait(timeout=rem)

    def shutdown(self, wait_timeout: float = 2.0) -> None:
        thread_ref: threading.Thread | None = None
        with self._cond:
            self._stop = True
            self._desired = False
            if self._thread is not None and self._thread.is_alive():
                self._req_seq += 1
                self._cond.notify_all()
                thread_ref = self._thread
        if thread_ref is not None and threading.current_thread() is not thread_ref:
            thread_ref.join(timeout=max(0.1, float(wait_timeout)))
        with self._cond:
            if thread_ref is not None and not thread_ref.is_alive():
                self._thread = None


_KEEP_AWAKE_CONTROLLER = _KeepAwakeController()


def set_prevent_system_sleep(prevent: bool) -> None:
    """Keep Windows CPU/network awake on one persistent thread (still lets monitor turn off)."""
    try:
        _KEEP_AWAKE_CONTROLLER.set_prevent(prevent)
    except Exception:
        pass


def apply_win11_glass_dwm(root: tk.Misc) -> None:
    """Apply Windows 11 DWM dark mode, rounded corners, seamless caption & glass rim."""
    if sys.platform != "win32":
        return
    try:
        root.update_idletasks()
        frame_str = root.wm_frame()  # type: ignore[attr-defined]
        hwnd = int(frame_str, 16) if frame_str and frame_str != "0x0" else ctypes.windll.user32.GetParent(root.winfo_id())
        if not hwnd:
            hwnd = root.winfo_id()

        dwm = ctypes.windll.dwmapi
        dwm.DwmSetWindowAttribute.argtypes = [
            wintypes.HWND,
            wintypes.DWORD,
            wintypes.LPCVOID,
            wintypes.DWORD,
        ]
        dwm.DwmSetWindowAttribute.restype = ctypes.c_long

        def _set_int(attr: int, val: int) -> None:
            c_val = ctypes.c_int(val)
            dwm.DwmSetWindowAttribute(
                wintypes.HWND(hwnd),
                wintypes.DWORD(attr),
                ctypes.byref(c_val),
                ctypes.sizeof(c_val),
            )

        _set_int(20, 1)          # DWMWA_USE_IMMERSIVE_DARK_MODE
        _set_int(33, 2)          # DWMWA_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND
        _set_int(35, 0x00171717) # DWMWA_CAPTION_COLOR (#171717)
        _set_int(36, 0x00ECECEC) # DWMWA_TEXT_COLOR (#ECECEC)
        _set_int(34, 0x00333333) # DWMWA_BORDER_COLOR (#333333)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Settings, Startup Shortcut & Process Helpers
# ---------------------------------------------------------------------------

@dataclass
class LauncherSettings:
    active_model: str
    workspace: str
    web_pwa_enabled: bool
    web_pwa_port: int
    web_access_token: str
    tunnel_enabled: bool
    remote_desktop_enabled: bool
    remote_clipboard_enabled: bool
    beacon_enabled: bool
    beacon_git_remote: str
    beacon_branch: str
    public_base_url: str
    project_dir: Path
    beacon_allow_upstream: bool = False
    cloudflare_tunnel_token: str = ""
    tailscale_https_url: str = ""
    host_label: str = ""
    stayy_frontend_v2: bool = False
    web_pwa_host: str = "0.0.0.0"


def _bool_env(val: object, default: bool = True) -> bool:
    if val is None or str(val).strip() == "":
        return default
    return str(val).strip().lower() in {"1", "true", "yes", "y", "on"}


def load_settings() -> LauncherSettings:
    env_file = PROJECT_DIR / ".env"
    env_data = dotenv_values(env_file) if env_file.is_file() else {}
    active_model = str(env_data.get("AGY_MODEL") or "claude-sonnet-5-5-medium").strip() or "默认模型"
    workspace = str(env_data.get("AGY_WORKSPACE") or PROJECT_DIR).strip()
    web_pwa_enabled = _bool_env(env_data.get("WEB_PWA_ENABLED"), True)
    web_pwa_host = str(env_data.get("WEB_PWA_HOST") or "0.0.0.0").strip() or "0.0.0.0"
    web_pwa_port = int(str(env_data.get("WEB_PWA_PORT") or "8766").strip() or 8766)
    raw_web_tok = str(env_data.get("WEB_ACCESS_TOKEN") or "").strip()
    web_tok = ensure_web_access_token(env_file, raw_web_tok) if web_pwa_enabled else raw_web_tok
    tunnel_enabled = _bool_env(env_data.get("CLOUDFLARE_TUNNEL_ENABLED"), True)
    remote_desktop_enabled = _bool_env(env_data.get("REMOTE_DESKTOP_ENABLED"), False)
    remote_clipboard_enabled = _bool_env(env_data.get("REMOTE_CLIPBOARD_ENABLED"), False)
    beacon_enabled = _bool_env(env_data.get("BEACON_ENABLED"), False)
    beacon_git_remote = str(env_data.get("BEACON_GIT_REMOTE") or "").strip()
    beacon_branch = str(env_data.get("BEACON_BRANCH") or "gh-pages").strip() or "gh-pages"
    beacon_allow_upstream = _bool_env(env_data.get("BEACON_ALLOW_UPSTREAM"), False)
    public_base_url = str(env_data.get("PUBLIC_BASE_URL") or "").strip().rstrip("/")
    cloudflare_tunnel_token = str(env_data.get("CLOUDFLARE_TUNNEL_TOKEN") or "").strip()
    tailscale_https_url = str(env_data.get("TAILSCALE_HTTPS_URL") or "").strip().rstrip("/")
    host_label = str(env_data.get("HOST_LABEL") or "").strip()
    stayy_frontend_v2 = _bool_env(env_data.get("STAYY_FRONTEND_V2"), False)

    return LauncherSettings(
        active_model=active_model,
        workspace=workspace,
        web_pwa_enabled=web_pwa_enabled,
        web_pwa_port=web_pwa_port,
        web_access_token=web_tok,
        tunnel_enabled=tunnel_enabled,
        remote_desktop_enabled=remote_desktop_enabled,
        remote_clipboard_enabled=remote_clipboard_enabled,
        beacon_enabled=beacon_enabled,
        beacon_git_remote=beacon_git_remote,
        beacon_branch=beacon_branch,
        public_base_url=public_base_url,
        project_dir=PROJECT_DIR,
        beacon_allow_upstream=beacon_allow_upstream,
        cloudflare_tunnel_token=cloudflare_tunnel_token,
        tailscale_https_url=tailscale_https_url,
        host_label=host_label,
        stayy_frontend_v2=stayy_frontend_v2,
        web_pwa_host=web_pwa_host,
    )


def load_ui_prefs() -> dict:
    if UI_PREFS_PATH.is_file():
        try:
            return json.loads(UI_PREFS_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"alpha": 0.92}


def save_ui_prefs(prefs: dict) -> None:
    try:
        UI_PREFS_PATH.write_text(json.dumps(prefs, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:
        pass


def _startup_dir() -> Path:
    appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    return Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"


def get_startup_shortcut_path() -> Path:
    return _startup_dir() / STARTUP_SHORTCUT_NAME


def is_autostart_enabled() -> bool:
    sdir = _startup_dir()
    if (sdir / STARTUP_SHORTCUT_NAME).is_file():
        return True
    return any((sdir / old).is_file() for old in LEGACY_STARTUP_SHORTCUTS)


def set_autostart_enabled(enable: bool) -> bool:
    sdir = _startup_dir()
    sc_path = sdir / STARTUP_SHORTCUT_NAME
    for old in LEGACY_STARTUP_SHORTCUTS:
        try:
            (sdir / old).unlink(missing_ok=True)
        except OSError:
            pass
    if not enable:
        try:
            sc_path.unlink(missing_ok=True)
            return True
        except OSError:
            return False

    icon = ICON_PATH if ICON_PATH.is_file() else (PROJECT_DIR / "assets" / "app.ico")
    if IS_FROZEN:
        target = Path(sys.executable).resolve()
        sc_args = "--minimized"
        icon_loc = str(icon if icon.is_file() else target)
    else:
        target = PROJECT_DIR / ".venv" / "Scripts" / "pythonw.exe"
        sc_args = "-X utf8 -m stayy.launcher --minimized"
        icon_loc = str(icon)
    ps = f"""
$wsh = New-Object -ComObject WScript.Shell
$sc = $wsh.CreateShortcut('{str(sc_path).replace("'", "''")}')
$sc.TargetPath = '{str(target).replace("'", "''")}'
$sc.Arguments = '{sc_args}'
$sc.WorkingDirectory = '{str(PROJECT_DIR).replace("'", "''")}'
$sc.IconLocation = '{icon_loc.replace("'", "''")},0'
$sc.Description = '开机静默启动 Stayy'
$sc.Save()
"""
    encoded_ps = base64.b64encode(ps.encode("utf-16-le")).decode("ascii")
    try:
        subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encoded_ps],
            env=sanitized_subprocess_env(),
            check=True,
            capture_output=True,
            timeout=8,
            creationflags=CREATE_NO_WINDOW,
        )
        return sc_path.is_file()
    except Exception:
        return False


def is_tcp_port_open(host: str, port: int, timeout: float = 0.35) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def probe_stayy_gateway_identity(
    host: str,
    port: int,
    timeout: float = 0.6,
    *,
    expected_host_id: str = "",
) -> str:
    """Verify whether `host:port` is our Stayy gateway (`'stayy'`), `'foreign_stayy'`, `'foreign'`, or `'closed'`."""
    probe_host = resolve_local_probe_host(host)
    if not is_tcp_port_open(probe_host, port, timeout=min(0.35, timeout)):
        return "closed"
    url_host = format_http_host(probe_host)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://{url_host}:{port}/ping", timeout=timeout) as resp:
            if resp.status != 200:
                return "foreign"
            data = json.loads(resp.read(4096).decode("utf-8", errors="replace"))
            if isinstance(data, dict) and data.get("ok") is True and data.get("service") == "stayy":
                actual_host_id = str(data.get("host_id") or "").strip()
                exp_clean = str(expected_host_id or "").strip()
                if exp_clean and actual_host_id and actual_host_id != exp_clean:
                    return "foreign_stayy"
                return "stayy"
            return "foreign"
    except Exception:
        return "foreign"


def _allocate_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def probe_cloudflared_ready(metrics_port: int, timeout: float = 0.8) -> tuple[bool, int]:
    """Query cloudflared `/ready` metrics endpoint, returning `(is_ready, ready_connections)`."""
    if metrics_port <= 0:
        return False, -1
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    url = f"http://127.0.0.1:{int(metrics_port)}/ready"
    raw = b""
    status_code = 0
    try:
        with opener.open(url, timeout=timeout) as resp:
            status_code = int(resp.status)
            raw = resp.read(8192)
    except urllib.error.HTTPError as err:
        status_code = int(err.code)
        try:
            raw = err.read(8192)
        except Exception:
            raw = b""
        finally:
            try:
                err.close()
            except Exception:
                pass
    except Exception:
        return False, -1
    try:
        data = json.loads(raw.decode("utf-8", errors="replace")) if raw else {}
    except Exception:
        data = {}
    ready_conns = int(data.get("readyConnections", 0) or 0) if isinstance(data, dict) else 0
    return (status_code == 200 and ready_conns > 0), ready_conns


def probe_tunnel_e2e_ping(tunnel_url: str, expected_service: str, timeout: float = 6.0) -> bool:
    """Verify end-to-end reachability of a published Cloudflare Quick Tunnel `/ping` endpoint."""
    clean = (tunnel_url or "").strip().rstrip("/")
    if not clean:
        return False

    def _parse_ping(resp: object) -> bool:
        if getattr(resp, "status", 0) != 200:
            return False
        data = json.loads(resp.read(4096).decode("utf-8", errors="replace"))
        return (
            isinstance(data, dict)
            and data.get("ok") is True
            and data.get("service") == expected_service
        )

    hdrs = {"Cache-Control": "no-store", "User-Agent": "StayyLauncher/1.0"}
    req1 = urllib.request.Request(f"{clean}/ping?_t={int(time.time())}", headers=hdrs)
    try:
        with urllib.request.urlopen(req1, timeout=timeout) as resp:
            if _parse_ping(resp):
                return True
    except Exception:
        pass

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req2 = urllib.request.Request(f"{clean}/ping?_t={int(time.time())}", headers=hdrs)
    try:
        with opener.open(req2, timeout=min(float(timeout), 4.0)) as resp:
            if _parse_ping(resp):
                return True
    except Exception:
        pass
    return False


def _build_external_server_query_ps(
    *,
    target_port: int | None = None,
    project_dir: Path | None = None,
) -> str:
    port_val = int(target_port) if (target_port is not None and int(target_port) > 0) else 0
    proj_norm = str(project_dir.resolve()).rstrip("\\/") if project_dir is not None else ""
    proj_ps = proj_norm.replace("'", "''")
    return f"""
$targetPort = {port_val}
$projDir = '{proj_ps}'
$projPrefix = if ($projDir) {{ $projDir + '\\' }} else {{ '' }}
$projRegex = if ($projDir) {{ '(?i)' + [regex]::Escape($projDir) + '(?:[\\\\/"''\\s]|$)' }} else {{ '' }}
$pidPorts = @{{}}
$targetListeners = 0
if ($targetPort -gt 0) {{
    try {{
        Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {{
            $opid = [int]$_.OwningProcess
            $lp = [int]$_.LocalPort
            if (-not $pidPorts.ContainsKey($opid)) {{
                $pidPorts[$opid] = New-Object 'System.Collections.Generic.HashSet[int]'
            }}
            [void]$pidPorts[$opid].Add($lp)
            if ($lp -eq $targetPort) {{ $targetListeners += 1 }}
        }}
    }} catch {{}}
}}
$procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
$procByPid = @{{}}
$childPortsByParent = @{{}}
foreach ($p in $procs) {{
    $pId = [int]$p.ProcessId
    $procByPid[$pId] = $p
    $ppid = [int]$p.ParentProcessId
    if ($targetPort -gt 0 -and $pidPorts.ContainsKey($pId)) {{
        if (-not $childPortsByParent.ContainsKey($ppid)) {{
            $childPortsByParent[$ppid] = New-Object 'System.Collections.Generic.HashSet[int]'
        }}
        foreach ($lp in $pidPorts[$pId]) {{
            [void]$childPortsByParent[$ppid].Add($lp)
        }}
    }}
}}
$srv = @(
    $procs | Where-Object {{
        $pId = [int]$_.ProcessId
        $ppid = [int]$_.ParentProcessId
        $cmd = [string]$_.CommandLine
        $exe = [string]$_.ExecutablePath
        $parentExe = if ($procByPid.ContainsKey($ppid)) {{ [string]$procByPid[$ppid].ExecutablePath }} else {{ '' }}
        $isStayySrv = (
            ($_.Name -ieq 'stayy.exe' -and $cmd -like '*--run-server*') -or (
                $_.Name -like 'python*' -and
                ($cmd -like '*-m stayy.main*') -and
                ($cmd -notlike '*stayy.launcher*')
            )
        )
        if (-not $isStayySrv) {{ return $false }}
        if ($targetPort -le 0 -and -not $projDir) {{ return $true }}
        $matchesProj = $false
        if ($projDir) {{
            foreach ($candExe in @($exe, $parentExe)) {{
                if ($candExe -and (
                    $candExe.StartsWith($projPrefix, [System.StringComparison]::OrdinalIgnoreCase) -or
                    $candExe.Equals($projDir, [System.StringComparison]::OrdinalIgnoreCase)
                )) {{
                    $matchesProj = $true
                    break
                }}
            }}
            if (-not $matchesProj -and $cmd -and $projRegex -and ($cmd -match $projRegex)) {{
                $matchesProj = $true
            }}
            if (-not $matchesProj) {{ return $false }}
        }}
        if ($targetPort -gt 0) {{
            if ($pidPorts.ContainsKey($pId)) {{
                return $pidPorts[$pId].Contains($targetPort)
            }}
            if ($childPortsByParent.ContainsKey($pId) -and $childPortsByParent[$pId].Count -gt 0) {{
                return $childPortsByParent[$pId].Contains($targetPort)
            }}
            if ($cmd -match '(?:^|\\s)--port(?:=|\\s+)(\\d+)(?:\\s|$)') {{
                return ([int]$Matches[1] -eq $targetPort)
            }}
        }}
        if ($projDir) {{
            return $matchesProj
        }}
        return ($targetListeners -eq 0)
    }} | ForEach-Object {{ [int]$_.ProcessId }}
)
ConvertTo-Json -InputObject $srv -Compress
"""


def find_external_server_processes(
    exclude_pids: set[int],
    *,
    target_port: int | None = None,
    project_dir: Path | None = None,
) -> list[int]:
    """Return running Stayy backend server PIDs for this target port/project (NEVER matches qq_agy_bridge or foreign ports!)."""
    ps_script = _build_external_server_query_ps(
        target_port=target_port,
        project_dir=project_dir,
    )
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps_script],
            env=sanitized_subprocess_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
            creationflags=CREATE_NO_WINDOW,
        )
        raw = result.stdout.strip()
        if not raw or raw == "null":
            return []
        data = json.loads(raw)
        if isinstance(data, int):
            data = [data]
        return [int(p) for p in data if int(p) not in exclude_pids]
    except Exception:
        return []


def kill_pid_tree(pid: int) -> None:
    try:
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            capture_output=True,
            timeout=8,
            creationflags=CREATE_NO_WINDOW,
        )
    except Exception:
        pass


def is_lan_firewall_rule_present(port: int) -> bool:
    if sys.platform != "win32":
        return True
    try:
        res = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", f"name={FIREWALL_RULE_NAME}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=3,
            creationflags=CREATE_NO_WINDOW,
        )
        if res.returncode == 0 and str(port) in (res.stdout or ""):
            return True
    except Exception:
        pass
    return False


def request_lan_firewall_allow(port: int) -> bool:
    if sys.platform != "win32":
        return True
    try:
        args = (
            f'advfirewall firewall add rule name="{FIREWALL_RULE_NAME}" '
            f"dir=in action=allow protocol=TCP localport={int(port)}"
        )
        ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", "netsh", args, None, 0)
        return int(ret) > 32
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Glassmorphic Desktop Hub Application
# ---------------------------------------------------------------------------

def format_ecosystem_status_summary(eco_health: dict[str, Any] | None) -> str:
    """Format sanitized `/admin/health` ecosystem telemetry into a concise single-line native label."""
    if not isinstance(eco_health, dict) or not eco_health:
        return ""
    parts: list[str] = []
    st = eco_health.get("super_teams")
    if isinstance(st, dict) and st.get("configured"):
        if st.get("online"):
            busy = int(st.get("busy_count") or 0)
            parts.append(f"Super Teams {'协作中' if busy > 0 else '在线'}")
        elif str(st.get("last_error") or "").strip():
            parts.append("Super Teams 异常")
        else:
            parts.append("Super Teams 待机")
    aic = eco_health.get("ai_cleaner")
    if isinstance(aic, dict) and aic.get("configured"):
        if aic.get("scanning"):
            parts.append("AI 清理体检中")
        elif aic.get("plan_active"):
            parts.append("AI 清理待确认")
        else:
            parts.append("AI 清理就绪")
    if not parts:
        return ""
    is_builtin = (
        (isinstance(st, dict) and bool(st.get("embedded", True)))
        or (isinstance(aic, dict) and bool(aic.get("native", True)))
    )
    prefix = "内置：" if is_builtin else "生态："
    return prefix + " · ".join(parts)


class LauncherApp:
    # Authentic ChatGPT Desktop Dark Monochrome Palette
    BG = "#171717"
    GLASS_SURFACE = "#212121"
    QR_SURFACE = "#212121"
    LOG_BG = "#0D0D0D"

    TEXT_PRIMARY = "#ECECEC"
    TEXT_SECONDARY = "#B4B4B4"
    TEXT_MUTED = "#8E8EA0"

    CYAN = "#ECECEC"
    INDIGO = "#ECECEC"
    EMERALD = "#10A37F"
    AMBER = "#F59E0B"
    ROSE = "#EF4444"

    PILL_PRIMARY = "#10A37F"
    PILL_PRIMARY_HOVER = "#0D8A6A"
    PILL_INDIGO = "#2F2F2F"
    PILL_INDIGO_HOVER = "#3D3D3D"
    PILL_SLATE = "#262626"
    PILL_SLATE_HOVER = "#343434"
    PILL_DANGER = "#7F1D1D"
    PILL_DANGER_HOVER = "#991B1B"

    MAX_LOG_LINES = 2000

    def __init__(self, root: tk.Tk, settings: LauncherSettings, *, start_minimized: bool = False) -> None:
        self.root = root
        self.settings = settings
        self._prefs = load_ui_prefs()
        self._alpha: float = float(self._prefs.get("alpha", 0.92))

        self._server_proc: subprocess.Popen[str] | None = None
        self._tunnel_proc: subprocess.Popen[str] | None = None
        self._tunnel_url: str = ""
        self._pending_named_tunnel_url: str = ""
        self._tunnel_gen: int = 0
        self._tunnel_metrics_port: int = 0
        self._tunnel_started_mono: float = 0.0
        self._tunnel_unready_since_mono: float = 0.0
        self._tunnel_ready_conns: int = 0
        self._tunnel_last_e2e_check_mono: float = 0.0
        self._tunnel_e2e_fail_count: int = 0
        self._tunnel_consecutive_restarts: int = 0
        self._tunnel_last_restart_mono: float = 0.0
        self._tunnel_last_warn_mono: float = 0.0
        self._tunnel_config_error: str = ""
        self._standby_tunnel_proc: subprocess.Popen[str] | None = None
        self._standby_tunnel_url: str = ""
        self._standby_tunnel_gen: int = 0
        self._standby_tunnel_metrics_port: int = 0
        self._standby_tunnel_started_mono: float = 0.0
        self._standby_tunnel_unready_since_mono: float = 0.0
        self._standby_tunnel_ready_conns: int = 0
        self._standby_last_restart_mono: float = 0.0
        self._last_pushed_endpoints_sig: tuple[str, tuple[str, ...]] = ("", ())
        self._server_external = False
        self._port_conflict = False
        self._desired_running = True
        self._auto_restart_timestamps: list[float] = []
        self._tunnel_restart_timestamps: list[float] = []
        self._busy = False
        self._closing = False
        self._tray: WindowsTrayController | None = None

        self._ios_pages_url: str = ""
        self._beacon_synced: bool = False
        self._host_id: str = load_or_create_host_id(RUNTIME_DIR)
        self._beacon_state_lock = threading.Lock()
        self._beacon_gen: int = 0
        self._beacon_active_poll_gen: int = 0
        self._beacon_active_poll_key: tuple[int, str] | None = None
        self._poll_state_lock = threading.Lock()
        self._poll_running: bool = False
        self._poll_rerun_pending: bool = False
        self._refresh_beacon_target_from_settings()
        saved_bstate = load_beacon_state(RUNTIME_DIR)
        saved_matches_target = bool(
            saved_bstate
            and self._ios_pages_url
            and saved_bstate.get("host_id") == self._host_id
            and saved_bstate.get("pages_url") == self._ios_pages_url
        )
        if saved_matches_target:
            self._beacon_state: str = str(saved_bstate.get("state") or "waiting_pages")
            self._beacon_pending_nonce: str = str(saved_bstate.get("pending_nonce") or "")
        else:
            self._beacon_state = "waiting_pages" if self._ios_pages_url else "disabled"
            self._beacon_pending_nonce = ""
        self._beacon_enabling: bool = False
        self._beacon_candidate = (
            None if settings.beacon_git_remote else detect_candidate_beacon_remote(settings.project_dir)
        )
        default_cand_remote = (
            settings.beacon_git_remote
            or (self._beacon_candidate[0] if self._beacon_candidate else "")
        )
        self._beacon_remote_var = tk.StringVar(value=default_cand_remote)
        self._active_pair_code: str = ""
        self._active_pair_issued_mono: float = 0.0
        self._auth_state_corrupted: bool = False
        self._shutdown_done: bool = True
        self._beacon_target_cache: dict[tuple[str, str], Any] = {}
        default_qr_mode = (
            "ios"
            if (
                settings.beacon_enabled
                and self._ios_pages_url
                and not settings.public_base_url
                and saved_matches_target
                and saved_bstate.get("state") == "verified"
            )
            else ("tunnel" if (settings.public_base_url or settings.tunnel_enabled) else "lan")
        )
        self._qr_mode = tk.StringVar(value=default_qr_mode)
        self._qr_photo_ref: list[tk.PhotoImage] = []
        self._conv_stats_str = "正在扫描电脑端会话..."
        self._ecosystem_health: dict[str, Any] = {}
        self._active_model_override: str = ""

        self._op_lock = threading.Lock()
        self._log_queue: queue.Queue[tuple[str, str, str]] = queue.Queue()
        self._ui_queue: queue.Queue[Callable[[], None]] = queue.Queue()
        self._show_debug = False
        self._show_debug_var = tk.BooleanVar(value=False)
        self._autostart_var = tk.BooleanVar(value=is_autostart_enabled())
        self._keep_awake_var = tk.BooleanVar(value=bool(self._prefs.get("keep_awake", True)))
        self._remote_desktop_var = tk.BooleanVar(value=settings.remote_desktop_enabled)
        self._remote_clipboard_var = tk.BooleanVar(value=settings.remote_clipboard_enabled)

        self._img_cache: dict[tuple, tk.PhotoImage] = {}
        self._orbs: dict[str, tk.PhotoImage] = {}

        self._init_tray()
        self._configure_window(start_minimized=start_minimized)
        self._configure_dark_styles()
        self._prepare_orb_icons()
        self._build_ui()
        apply_win11_glass_dwm(self.root)
        self._apply_window_alpha(self._alpha)
        self._start_ui_loops()

        threading.Thread(target=self._refresh_conv_stats_bg, daemon=True).start()
        threading.Thread(target=self._check_firewall_bg, daemon=True).start()
        if (
            self.settings.beacon_enabled
            and self._ios_pages_url
            and saved_matches_target
            and self._beacon_pending_nonce
            and (
                self._beacon_state in {"pages_not_ready", "waiting_pages", "pushing", "pages_timeout"}
                or (self._beacon_state == "decrypt_failed" and bool(saved_bstate.get("pushed")))
            )
        ):
            with self._beacon_state_lock:
                self._start_beacon_poll_locked(
                    self._beacon_gen,
                    self._ios_pages_url,
                    self._beacon_pending_nonce,
                    self.settings.web_access_token,
                    enforce_freshness=False,
                )
        elif (
            self.settings.beacon_enabled
            and self._ios_pages_url
            and saved_matches_target
            and saved_bstate.get("state") == "verified"
        ):
            with self._beacon_state_lock:
                chk_gen = self._beacon_gen
                chk_tok = self.settings.web_access_token
            threading.Thread(
                target=self._verify_persisted_beacon_bg,
                args=(self._ios_pages_url, chk_gen, chk_tok),
                daemon=True,
            ).start()
        self.root.after(160, lambda: self._run_async(self._start_all_worker, False))

    def _configure_window(self, *, start_minimized: bool) -> None:
        self.root.title(APP_TITLE)
        self.root.configure(bg=self.BG)
        self.root.minsize(920, 620)
        w, h = 980, 690
        self.root.protocol("WM_DELETE_WINDOW", self._on_close_requested)

        if ICON_PATH.is_file():
            try:
                self.root.iconbitmap(default=str(ICON_PATH))
            except Exception:
                pass

        self.root.update_idletasks()
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        x = max((sw - w) // 2, 20)
        y = max((sh - h) // 2 - 24, 20)
        self.root.geometry(f"{w}x{h}+{x}+{y}")

        if start_minimized:
            self._minimize_to_tray()

    def _configure_dark_styles(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure(
            "Glass.Vertical.TScrollbar",
            gripcount=0,
            background="#1C2D46",
            darkcolor=self.LOG_BG,
            lightcolor=self.LOG_BG,
            troughcolor=self.LOG_BG,
            bordercolor=self.LOG_BG,
            arrowcolor="#64748B",
            relief="flat",
            borderwidth=0,
            arrowsize=0,
            width=8,
        )
        style.map(
            "Glass.Vertical.TScrollbar",
            background=[("active", "#38BDF8"), ("!active", "#1C2D46")],
        )

    def _prepare_orb_icons(self) -> None:
        for name, hex_col in (
            ("green", self.EMERALD),
            ("amber", self.AMBER),
            ("red", self.ROSE),
        ):
            b64 = render_glow_orb_b64(20, hex_col, self.GLASS_SURFACE)
            self._orbs[name] = tk.PhotoImage(data=b64)

    def _get_glass_image(
        self,
        width: int,
        height: int,
        *,
        radius: int = 16,
        rim_top: str = "#67E8F9",
        top_fill: str = "#121D31",
        bottom_fill: str = "#0C1525",
    ) -> tk.PhotoImage:
        key = (width, height, radius, rim_top, top_fill, bottom_fill)
        cached = self._img_cache.get(key)
        if cached is not None:
            return cached
        if len(self._img_cache) > 28:
            self._img_cache.clear()
        b64 = render_glass_card_b64(
            width,
            height,
            radius=radius,
            outer_bg=self.BG,
            top_fill=top_fill,
            bottom_fill=bottom_fill,
            rim_top=rim_top,
        )
        img = tk.PhotoImage(data=b64)
        self._img_cache[key] = img
        return img

    def _apply_window_alpha(self, alpha: float) -> None:
        self._alpha = max(0.75, min(1.0, alpha))
        try:
            self.root.attributes("-alpha", self._alpha)
        except Exception:
            pass
        if hasattr(self, "_alpha_btns"):
            for btn, val in self._alpha_btns:
                active = abs(val - self._alpha) < 0.015
                bg = "#ECECEC" if active else "#262626"
                fg = "#0D0D0D" if active else "#B4B4B4"
                btn._base_bg = bg  # type: ignore[attr-defined]
                btn.configure(bg=bg, fg=fg)
        self._prefs["alpha"] = round(self._alpha, 2)
        save_ui_prefs(self._prefs)

    def _build_ui(self) -> None:
        outer = tk.Frame(self.root, bg=self.BG, padx=24, pady=18)
        outer.pack(fill=tk.BOTH, expand=True)

        # ── Top Brand Header ──
        header = tk.Frame(outer, bg=self.BG)
        header.pack(fill=tk.X, pady=(0, 14))

        left_hdr = tk.Frame(header, bg=self.BG)
        left_hdr.pack(side=tk.LEFT, fill=tk.X, expand=True)

        title_row = tk.Frame(left_hdr, bg=self.BG)
        title_row.pack(fill=tk.X)

        emblem = tk.Label(
            title_row,
            text="✦",
            bg="#FFFFFF",
            fg="#0D0D0D",
            font=("Segoe UI Symbol", 13, "bold"),
            padx=7,
            pady=1,
        )
        emblem.pack(side=tk.LEFT, padx=(0, 10))

        tk.Label(
            title_row,
            text="Stayy",
            bg=self.BG,
            fg=self.TEXT_PRIMARY,
            font=("Microsoft YaHei UI", 17, "bold"),
            anchor="w",
        ).pack(side=tk.LEFT)

        self.subtitle_lbl = tk.Label(
            left_hdr,
            text="Local-First AI Coding + 3.2× Touch Loupe Remote Control   ·   Wi-Fi / Tailscale / Quick Tunnel",
            bg=self.BG,
            fg=self.TEXT_MUTED,
            font=("Microsoft YaHei UI", 9),
            anchor="w",
            pady=4,
        )
        self.subtitle_lbl.pack(fill=tk.X)

        # Right Header: Translucency Switcher + System Toggles
        right_hdr = tk.Frame(header, bg=self.BG)
        right_hdr.pack(side=tk.RIGHT, anchor="ne")

        glass_bar = tk.Frame(
            right_hdr,
            bg="#212121",
            highlightbackground="#333333",
            highlightthickness=1,
            padx=6,
            pady=4,
        )
        glass_bar.pack(side=tk.TOP, anchor="e")

        tk.Label(
            glass_bar,
            text="透感",
            bg="#212121",
            fg=self.TEXT_MUTED,
            font=("Microsoft YaHei UI", 8),
            padx=4,
        ).pack(side=tk.LEFT)

        self._alpha_btns: list[tuple[tk.Button, float]] = []
        for label, val in GLASS_PRESETS:
            b = self._make_button(
                glass_bar,
                text=label,
                command=lambda v=val: self._apply_window_alpha(v),
                bg="#262626",
                hover="#363636",
                fg="#B4B4B4",
                padx=8,
                pady=2,
                font_size=8,
            )
            b.pack(side=tk.LEFT, padx=2)
            self._alpha_btns.append((b, val))

        chk_row = tk.Frame(right_hdr, bg=self.BG)
        chk_row.pack(side=tk.TOP, anchor="e", pady=(6, 0))

        tk.Checkbutton(
            chk_row,
            text="防自动休眠 (允许息屏)",
            variable=self._keep_awake_var,
            command=self._on_toggle_keep_awake,
            bg=self.BG,
            fg=self.TEXT_SECONDARY,
            selectcolor="#101B2D",
            activebackground=self.BG,
            activeforeground=self.TEXT_PRIMARY,
            font=("Microsoft YaHei UI", 8),
            bd=0,
            highlightthickness=0,
            cursor="hand2",
        ).pack(side=tk.LEFT, padx=(0, 12))

        tk.Checkbutton(
            chk_row,
            text="开机静默自启",
            variable=self._autostart_var,
            command=self._on_toggle_autostart,
            bg=self.BG,
            fg=self.TEXT_SECONDARY,
            selectcolor="#101B2D",
            activebackground=self.BG,
            activeforeground=self.TEXT_PRIMARY,
            font=("Microsoft YaHei UI", 8),
            bd=0,
            highlightthickness=0,
            cursor="hand2",
        ).pack(side=tk.LEFT)

        cap_row = tk.Frame(right_hdr, bg=self.BG)
        cap_row.pack(side=tk.TOP, anchor="e", pady=(4, 0))

        tk.Checkbutton(
            cap_row,
            text="允许远程桌面触控",
            variable=self._remote_desktop_var,
            command=self._on_toggle_remote_desktop,
            bg=self.BG,
            fg=self.TEXT_SECONDARY,
            selectcolor="#101B2D",
            activebackground=self.BG,
            activeforeground=self.TEXT_PRIMARY,
            font=("Microsoft YaHei UI", 8),
            bd=0,
            highlightthickness=0,
            cursor="hand2",
        ).pack(side=tk.LEFT, padx=(0, 12))

        tk.Checkbutton(
            cap_row,
            text="允许远程剪贴板",
            variable=self._remote_clipboard_var,
            command=self._on_toggle_remote_clipboard,
            bg=self.BG,
            fg=self.TEXT_SECONDARY,
            selectcolor="#101B2D",
            activebackground=self.BG,
            activeforeground=self.TEXT_PRIMARY,
            font=("Microsoft YaHei UI", 8),
            bd=0,
            highlightthickness=0,
            cursor="hand2",
        ).pack(side=tk.LEFT)

        # ── Two-Column Hero Dashboard (Telemetry + Inline Live QR Card) ──
        hero_grid = tk.Frame(outer, bg=self.BG)
        hero_grid.pack(fill=tk.X, pady=(0, 12))
        hero_grid.columnconfigure(0, weight=1)
        hero_grid.columnconfigure(1, weight=0)

        left_col = tk.Frame(hero_grid, bg=self.BG)
        left_col.grid(row=0, column=0, sticky="nsew", padx=(0, 14))

        self.engine_orb_lbl, self.engine_status_lbl, self.engine_detail_lbl = self._create_glass_card(
            left_col,
            title="Stayy 核心网关 · 会话同步",
            detail=f"模型：{self.settings.active_model}  ·  {self._conv_stats_str}",
            rim_color="#454545",
            pady=(0, 10),
        )

        lan_ip = get_lan_ipv4()
        self.net_orb_lbl, self.net_status_lbl, self.net_detail_lbl = self._create_glass_card(
            left_col,
            title="网络连接 · 局域网 / 私网与安全隧道",
            detail=f"局域网：http://{lan_ip}:{self.settings.web_pwa_port}  ·  准备中...",
            rim_color="#454545",
            pady=(0, 12),
        )

        # Action Pill Bar inside Left Column (compact spacing so zero buttons ever clip)
        self.btn_bar = tk.Frame(left_col, bg=self.BG)
        self.btn_bar.pack(fill=tk.X)

        self.btn_start = self._make_button(
            self.btn_bar,
            text="▶ 启动",
            command=lambda: self._run_async(self._start_all_worker, False),
            bg=self.PILL_PRIMARY,
            hover=self.PILL_PRIMARY_HOVER,
            padx=11,
        )
        self.btn_start.pack(side=tk.LEFT, padx=(0, 5))

        self.btn_restart = self._make_button(
            self.btn_bar,
            text="↻ 重启接管",
            command=lambda: self._run_async(self._start_all_worker, True),
            bg=self.PILL_SLATE,
            hover=self.PILL_SLATE_HOVER,
            highlight="#383838",
            padx=10,
        )
        self.btn_restart.pack(side=tk.LEFT, padx=(0, 5))

        self.btn_stop = self._make_button(
            self.btn_bar,
            text="■ 停止",
            command=lambda: self._run_async(self._stop_all_worker, True),
            bg=self.PILL_DANGER,
            hover=self.PILL_DANGER_HOVER,
            padx=10,
        )
        self.btn_stop.pack(side=tk.LEFT, padx=(0, 6))

        self.btn_revoke = self._make_button(
            self.btn_bar,
            text="🔒 踢出并换密",
            command=lambda: self._run_async(self._revoke_tokens_worker),
            bg="#3B1D24",
            hover="#5C2532",
            highlight="#6B2C3B",
            fg="#FCA5A5",
            padx=9,
        )
        self.btn_revoke.pack(side=tk.LEFT, padx=(0, 6))

        self.btn_open_web = self._make_button(
            self.btn_bar,
            text="🖥 网页",
            command=self._open_local_browser,
            bg="#ECECEC",
            hover="#FFFFFF",
            fg="#0D0D0D",
            padx=9,
        )
        self.btn_open_web.pack(side=tk.LEFT, padx=(0, 5))

        self.btn_folder = self._make_button(
            self.btn_bar,
            text="📂 目录",
            command=self._open_config_folder,
            bg=self.PILL_SLATE,
            hover=self.PILL_SLATE_HOVER,
            highlight="#383838",
            padx=9,
        )
        self.btn_folder.pack(side=tk.LEFT, padx=(0, 5))

        self.btn_clean = self._make_button(
            self.btn_bar,
            text="🧹 清理",
            command=self._clean_cache_async,
            bg=self.PILL_SLATE,
            hover=self.PILL_SLATE_HOVER,
            highlight="#383838",
            padx=9,
        )
        self.btn_clean.pack(side=tk.LEFT)

        # Right Column: Inline QR Pairing Card
        qr_card = tk.Frame(
            hero_grid,
            bg=self.QR_SURFACE,
            highlightbackground="#333333",
            highlightthickness=1,
            padx=14,
            pady=12,
            width=286,
        )
        qr_card.grid(row=0, column=1, sticky="ns")

        qr_hdr = tk.Frame(qr_card, bg=self.QR_SURFACE)
        qr_hdr.pack(fill=tk.X)
        tk.Label(
            qr_hdr,
            text="扫码直连",
            bg=self.QR_SURFACE,
            fg=self.TEXT_PRIMARY,
            font=("Microsoft YaHei UI", 10, "bold"),
        ).pack(side=tk.LEFT)

        self.qr_tab_ios = self._make_button(
            qr_hdr,
            text="📲 永久App",
            command=lambda: self._switch_qr_mode("ios"),
            bg="#ECECEC",
            hover="#FFFFFF",
            fg="#0D0D0D",
            padx=7,
            pady=2,
            font_size=8,
        )
        self.qr_tab_lan = self._make_button(
            qr_hdr,
            text="Wi-Fi",
            command=lambda: self._switch_qr_mode("lan"),
            bg="#2F2F2F",
            hover="#3D3D3D",
            fg="#B4B4B4",
            padx=7,
            pady=2,
            font_size=8,
        )
        self.qr_tab_tunnel = self._make_button(
            qr_hdr,
            text="外网",
            command=lambda: self._switch_qr_mode("tunnel"),
            bg="#2F2F2F",
            hover="#3D3D3D",
            fg="#B4B4B4",
            padx=7,
            pady=2,
            font_size=8,
        )
        self.qr_tab_tunnel.pack(side=tk.RIGHT, padx=(3, 0))
        self.qr_tab_lan.pack(side=tk.RIGHT, padx=(3, 0))
        self.qr_tab_ios.pack(side=tk.RIGHT)

        self.qr_img_lbl = tk.Label(
            qr_card,
            bg=self.QR_SURFACE,
            fg=self.TEXT_SECONDARY,
            font=("Microsoft YaHei UI", 8),
            pady=4,
        )
        self.qr_img_lbl.pack(pady=(6, 2))

        # Inline setup panel shown inside `📲 永久App` tab until beacon is verified
        self._beacon_setup_frame = tk.Frame(qr_card, bg=self.QR_SURFACE)
        self._beacon_setup_title = tk.Label(
            self._beacon_setup_frame,
            text="📲 一键启用永久手机 App",
            bg=self.QR_SURFACE,
            fg=self.TEXT_PRIMARY,
            font=("Microsoft YaHei UI", 9, "bold"),
        )
        self._beacon_setup_title.pack(anchor="w", pady=(4, 2))
        self._beacon_setup_desc = tk.Label(
            self._beacon_setup_frame,
            text="",
            bg=self.QR_SURFACE,
            fg=self.TEXT_SECONDARY,
            font=("Microsoft YaHei UI", 8),
            justify=tk.LEFT,
            wraplength=252,
        )
        self._beacon_setup_desc.pack(anchor="w", pady=(0, 5))
        self._beacon_remote_entry = tk.Entry(
            self._beacon_setup_frame,
            textvariable=self._beacon_remote_var,
            bg="#111111",
            fg=self.TEXT_PRIMARY,
            insertbackground=self.TEXT_PRIMARY,
            relief=tk.FLAT,
            font=("Consolas", 8),
        )
        self._beacon_remote_entry.pack(fill=tk.X, ipady=4, pady=(0, 6))
        beacon_btn_row = tk.Frame(self._beacon_setup_frame, bg=self.QR_SURFACE)
        beacon_btn_row.pack(fill=tk.X)
        self._beacon_enable_btn = self._make_button(
            beacon_btn_row,
            text="一键启用并同步信标",
            command=self._enable_permanent_app_clicked,
            bg="#10A37F",
            hover="#0E8F6E",
            fg="#FFFFFF",
            padx=10,
            pady=4,
            font_size=8,
        )
        self._beacon_enable_btn.pack(side=tk.LEFT)
        self._beacon_pages_btn = self._make_button(
            beacon_btn_row,
            text="Pages 设置",
            command=self._open_pages_settings,
            bg="#2F2F2F",
            hover="#3D3D3D",
            padx=8,
            pady=4,
            font_size=8,
        )

        self.qr_url_lbl = tk.Label(
            qr_card,
            text="",
            bg=self.QR_SURFACE,
            fg=self.TEXT_SECONDARY,
            font=("Consolas", 8),
            wraplength=250,
        )
        self.qr_url_lbl.pack()

        qr_actions = tk.Frame(qr_card, bg=self.QR_SURFACE)
        qr_actions.pack(pady=(6, 0))

        self._make_button(
            qr_actions,
            text="复制一次性配对链接",
            command=self._copy_qr_link,
            bg="#2F2F2F",
            hover="#3D3D3D",
            padx=10,
            pady=4,
            font_size=8,
        ).pack(side=tk.LEFT, padx=3)

        self.fw_btn = self._make_button(
            qr_actions,
            text="放行防火墙",
            command=self._allow_firewall,
            bg="#2F2F2F",
            hover="#10A37F",
            padx=9,
            pady=4,
            font_size=8,
        )

        self._render_inline_qr()

        # ── Log Stream Header ──
        log_hdr = tk.Frame(outer, bg=self.BG)
        log_hdr.pack(fill=tk.X, pady=(2, 6))

        tk.Label(
            log_hdr,
            text="实时运行流",
            bg=self.BG,
            fg=self.TEXT_PRIMARY,
            font=("Microsoft YaHei UI", 10, "bold"),
        ).pack(side=tk.LEFT)

        self._make_button(
            log_hdr,
            text="清空日志",
            command=self._clear_logs,
            bg="#101B2D",
            hover="#1B2E4B",
            fg=self.TEXT_SECONDARY,
            padx=10,
            pady=2,
            font_size=8,
        ).pack(side=tk.RIGHT)

        self.btn_audit = self._make_button(
            log_hdr,
            text="🛡 设备与审计",
            command=self._open_devices_audit_dialog,
            bg="#162133",
            hover="#22334D",
            highlight="#2D4263",
            fg="#93C5FD",
            padx=10,
            pady=2,
            font_size=8,
        )
        self.btn_audit.pack(side=tk.RIGHT, padx=(0, 8))

        tk.Checkbutton(
            log_hdr,
            text="显示底层隧道帧",
            variable=self._show_debug_var,
            command=lambda: setattr(self, "_show_debug", bool(self._show_debug_var.get())),
            bg=self.BG,
            fg=self.TEXT_MUTED,
            selectcolor="#101B2D",
            activebackground=self.BG,
            activeforeground=self.TEXT_PRIMARY,
            font=("Microsoft YaHei UI", 8),
            bd=0,
            highlightthickness=0,
            cursor="hand2",
        ).pack(side=tk.RIGHT, padx=(0, 12))

        # ── Frosted Glass Terminal Panel ──
        log_glass_border = tk.Frame(outer, bg="#1E324D", padx=1, pady=1)
        log_glass_border.pack(fill=tk.BOTH, expand=True)

        inner_log = tk.Frame(log_glass_border, bg=self.LOG_BG, padx=4, pady=4)
        inner_log.pack(fill=tk.BOTH, expand=True)

        self.log_text = tk.Text(
            inner_log,
            bg=self.LOG_BG,
            fg="#CBD5E1",
            insertbackground="#CBD5E1",
            selectbackground="#1E3A5F",
            font=("Consolas", 9),
            wrap=tk.WORD,
            relief=tk.FLAT,
            bd=0,
            highlightthickness=0,
            padx=10,
            pady=6,
            state=tk.DISABLED,
        )
        scrollbar = ttk.Scrollbar(
            inner_log,
            orient=tk.VERTICAL,
            command=self.log_text.yview,
            style="Glass.Vertical.TScrollbar",
        )
        self.log_text.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y, padx=(2, 0))
        self.log_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        self.log_text.tag_configure("ts", foreground="#475569")
        self.log_text.tag_configure("sys", foreground="#94A3B8")
        self.log_text.tag_configure("engine", foreground="#38BDF8")
        self.log_text.tag_configure("tunnel", foreground="#34D399")
        self.log_text.tag_configure("warn", foreground="#FBBF24")
        self.log_text.tag_configure("err", foreground="#FB7185")

        tk.Label(
            outer,
            text="最小化窗口后「Stayy」会在后台静默值守；点击『🔒 踢出并换密』可立即切断全部已连接手机会话。",
            bg=self.BG,
            fg="#475569",
            font=("Microsoft YaHei UI", 8),
            anchor="w",
            pady=5,
        ).pack(fill=tk.X)

    def _create_glass_card(
        self,
        parent: tk.Frame,
        *,
        title: str,
        detail: str,
        rim_color: str,
        pady: tuple[int, int] = (0, 8),
    ) -> tuple[tk.Label, tk.Label, tk.Label]:
        card_canvas = tk.Canvas(
            parent,
            bg=self.BG,
            height=92,
            bd=0,
            highlightthickness=0,
            relief=tk.FLAT,
        )
        card_canvas.pack(fill=tk.X, pady=pady)

        content = tk.Frame(card_canvas, bg=self.GLASS_SURFACE)

        tk.Label(
            content,
            text=title,
            bg=self.GLASS_SURFACE,
            fg="#7C93B0",
            font=("Segoe UI", 8, "bold"),
            anchor="w",
        ).pack(fill=tk.X)

        status_row = tk.Frame(content, bg=self.GLASS_SURFACE)
        status_row.pack(fill=tk.X, pady=(4, 3))

        orb_lbl = tk.Label(status_row, image=self._orbs["amber"], bg=self.GLASS_SURFACE, bd=0)
        orb_lbl.pack(side=tk.LEFT, padx=(0, 8))

        status_lbl = tk.Label(
            status_row,
            text="正在检测状态...",
            bg=self.GLASS_SURFACE,
            fg=self.TEXT_PRIMARY,
            font=("Microsoft YaHei UI", 11, "bold"),
            anchor="w",
        )
        status_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)

        detail_lbl = tk.Label(
            content,
            text=detail,
            bg=self.GLASS_SURFACE,
            fg="#64748B",
            font=("Microsoft YaHei UI", 8),
            anchor="w",
        )
        detail_lbl.pack(fill=tk.X)

        bg_item = card_canvas.create_image(0, 0, anchor="nw")
        win_item = card_canvas.create_window(16, 12, anchor="nw", window=content)
        resize_after_id: list[str | None] = [None]

        def _redraw(event: tk.Event) -> None:  # type: ignore[type-arg]
            w, h = max(event.width, 60), max(event.height, 60)
            card_canvas.itemconfigure(win_item, width=max(w - 32, 30))

            def _render() -> None:
                resize_after_id[0] = None
                if self._closing:
                    return
                img = self._get_glass_image(
                    w,
                    h,
                    radius=15,
                    rim_top=rim_color,
                    top_fill=self.GLASS_SURFACE,
                    bottom_fill=self.GLASS_SURFACE,
                )
                card_canvas.itemconfigure(bg_item, image=img)

            if resize_after_id[0] is not None:
                try:
                    self.root.after_cancel(resize_after_id[0])
                except Exception:
                    pass
            resize_after_id[0] = self.root.after(25, _render)

        card_canvas.bind("<Configure>", _redraw)
        return (orb_lbl, status_lbl, detail_lbl)

    def _make_button(
        self,
        parent: tk.Widget,
        text: str,
        command,
        bg: str,
        hover: str,
        fg: str = "#F8FAFC",
        highlight: str | None = None,
        padx: int = 14,
        pady: int = 7,
        font_size: int = 9,
    ) -> tk.Button:
        btn = tk.Button(
            parent,
            text=text,
            command=command,
            bg=bg,
            fg=fg,
            activebackground=hover,
            activeforeground="#FFFFFF",
            disabledforeground="#475569",
            font=("Microsoft YaHei UI", font_size, "bold"),
            relief=tk.FLAT,
            bd=0,
            highlightthickness=1 if highlight else 0,
            highlightbackground=highlight or bg,
            highlightcolor=highlight or bg,
            padx=padx,
            pady=pady,
            cursor="hand2",
        )
        btn._base_bg = bg  # type: ignore[attr-defined]
        btn._hover_bg = hover  # type: ignore[attr-defined]
        btn.bind(
            "<Enter>",
            lambda _e: btn.configure(bg=btn._hover_bg) if btn["state"] == tk.NORMAL else None,  # type: ignore[attr-defined]
        )
        btn.bind("<Leave>", lambda _e: btn.configure(bg=btn._base_bg))  # type: ignore[attr-defined]
        return btn

    def _read_admin_state(self) -> dict[str, Any] | None:
        adm_file = RUNTIME_DIR / "admin.json"
        if not adm_file.is_file():
            return None
        try:
            data = json.loads(adm_file.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("port") and data.get("admin_token"):
                return data
        except Exception:
            pass
        return None

    def _admin_request(
        self,
        method: str,
        path: str,
        timeout: float = 2.0,
        payload: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any] | None:
        st = self._read_admin_state()
        if not st:
            return None
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        headers = {"X-Admin-Token": str(st["admin_token"])}
        if extra_headers:
            for k, v in extra_headers.items():
                headers[k] = str(v)
        body_bytes: bytes | None = None
        if payload is not None:
            body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
        elif method.upper() == "POST":
            body_bytes = b"{}"
        req = urllib.request.Request(
            f"http://127.0.0.1:{int(st['port'])}{path}",
            method=method.upper(),
            data=body_bytes,
            headers=headers,
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                return json.loads(resp.read(262144).decode("utf-8", errors="replace"))
        except Exception:
            return None

    def _refresh_beacon_target_from_settings(self) -> None:
        gh_info = resolve_explicit_beacon_target(
            self.settings.project_dir,
            beacon_enabled=self.settings.beacon_enabled,
            explicit_remote=self.settings.beacon_git_remote,
            allow_upstream_protected=self.settings.beacon_allow_upstream,
        )
        self._ios_pages_url = gh_info[3] if gh_info else ""
        if hasattr(self, "_beacon_target_cache"):
            self._beacon_target_cache.clear()

    def _refresh_pair_code_worker(self) -> None:
        res = self._admin_request("POST", "/admin/pair")
        if res and res.get("ok") and res.get("code"):
            self._auth_state_corrupted = False
            self._active_pair_code = str(res["code"])
            self._active_pair_issued_mono = time.monotonic()
            self._post_ui(self._render_inline_qr)
        elif res and res.get("error") == "auth_state_corrupted":
            self._active_pair_code = ""
            if not bool(getattr(self, "_auth_state_corrupted", False)):
                self._auth_state_corrupted = True
                self._enqueue_log("安全", "认证状态处于隔离保护（auth_state 异常），请点击「撤销」轮换密钥或重启服务恢复。", "err")
            self._post_ui(self._render_inline_qr)

    def _revoke_tokens_worker(self) -> None:
        self._enqueue_log("安全", "正在轮换访问密钥并强制踢出全部已连接手机...", "warn")
        res = self._admin_request("POST", "/admin/revoke", timeout=4.0)
        if not res or not res.get("ok"):
            self._enqueue_log("安全", "撤销失败：Stayy 服务未就绪或写入 .env 失败。", "err")
            return
        self._auth_state_corrupted = False
        self.settings = load_settings()
        self._refresh_beacon_target_from_settings()
        closed_n = int(res.get("closed_clients") or 0)
        new_ep = int(res.get("auth_epoch") or 0)
        self._active_pair_code = ""
        with self._get_beacon_lock():
            self._beacon_gen += 1
            self._beacon_synced = False
            self._beacon_pending_nonce = ""
            if self._ios_pages_url:
                self._beacon_state = "pushing"
                try:
                    cur_b = load_beacon_state(RUNTIME_DIR)
                    cur_b.update(
                        {
                            "state": "pushing",
                            "pages_url": self._ios_pages_url,
                            "host_id": self._host_id,
                            "pending_nonce": "",
                            "pushed": False,
                            "updated_ms": int(time.time() * 1000),
                        }
                    )
                    save_beacon_state(RUNTIME_DIR, cur_b)
                except Exception:
                    pass
        pair_res = self._admin_request("POST", "/admin/pair")
        if pair_res and pair_res.get("ok"):
            self._active_pair_code = str(pair_res.get("code") or "")
            self._active_pair_issued_mono = time.monotonic()
        self._post_ui(self._render_inline_qr)
        self._enqueue_log(
            "安全",
            f"✓ 已轮换密钥至第 {new_ep} 代并强制断开 {closed_n} 台在线设备，旧会话已全部失效。",
            "tunnel",
        )
        if self._ios_pages_url:
            sync_url = self.settings.public_base_url or self._tunnel_url or f"http://{get_lan_ipv4()}:{self.settings.web_pwa_port}"
            threading.Thread(
                target=self._sync_ios_beacon_worker,
                args=(sync_url, self._tunnel_gen),
                daemon=True,
            ).start()

    def _open_devices_audit_dialog(self) -> None:
        dlg = tk.Toplevel(self.root)
        dlg.title("Stayy · 已连接设备与安全审计日志")
        dlg.configure(bg=self.BG)
        dlg.geometry("760x540")
        dlg.minsize(640, 440)
        dlg.transient(self.root)

        hdr = tk.Frame(dlg, bg=self.BG)
        hdr.pack(fill=tk.X, padx=14, pady=(12, 8))
        tk.Label(
            hdr,
            text="已配对手机设备（支持单设备精确撤销）与脱敏安全审计",
            bg=self.BG,
            fg=self.TEXT_PRIMARY,
            font=("Microsoft YaHei UI", 10, "bold"),
        ).pack(side=tk.LEFT)

        status_lbl = tk.Label(
            dlg,
            text="正在读取本机设备会话与审计记录...",
            bg=self.BG,
            fg=self.TEXT_SECONDARY,
            font=("Microsoft YaHei UI", 8.5),
            anchor="w",
        )
        status_lbl.pack(fill=tk.X, padx=14, pady=(0, 6))

        dev_box = tk.Frame(dlg, bg=self.LOG_BG, highlightbackground="#333333", highlightthickness=1)
        dev_box.pack(fill=tk.X, padx=14, pady=(0, 10))
        dev_inner = tk.Frame(dev_box, bg=self.LOG_BG)
        dev_inner.pack(fill=tk.X, padx=8, pady=6)

        tk.Label(
            dlg,
            text="最近高风险操作审计流（已脱敏，不含指令正文/密钥/剪贴板内容）",
            bg=self.BG,
            fg=self.TEXT_SECONDARY,
            font=("Microsoft YaHei UI", 8.5, "bold"),
            anchor="w",
        ).pack(fill=tk.X, padx=14, pady=(0, 4))

        audit_txt = tk.Text(
            dlg,
            height=13,
            bg=self.LOG_BG,
            fg=self.TEXT_PRIMARY,
            font=("Consolas", 9),
            bd=0,
            highlightbackground="#333333",
            highlightthickness=1,
            wrap=tk.NONE,
        )
        audit_txt.pack(fill=tk.BOTH, expand=True, padx=14, pady=(0, 12))
        audit_txt.configure(state=tk.DISABLED)

        def _render_data(d_res: dict[str, Any] | None, a_res: dict[str, Any] | None) -> None:
            if not dlg.winfo_exists():
                return
            for child in dev_inner.winfo_children():
                child.destroy()

            if not d_res or not d_res.get("ok"):
                status_lbl.configure(text="无法读取管理面：请先启动 Stayy 核心网关服务。", fg=self.AMBER)
                tk.Label(
                    dev_inner,
                    text="暂无设备数据",
                    bg=self.LOG_BG,
                    fg=self.TEXT_MUTED,
                    font=("Microsoft YaHei UI", 9),
                ).pack(anchor="w")
            else:
                ep = int(d_res.get("auth_epoch") or 1)
                corrupted = bool(d_res.get("state_corrupted"))
                sessions = list(d_res.get("sessions") or [])
                if corrupted:
                    status_lbl.configure(
                        text="⚠ 检测到 auth_state.json 状态损坏，已启用闭锁拒绝，请点右上角「踢出并换密」恢复。",
                        fg=self.ROSE,
                    )
                else:
                    status_lbl.configure(
                        text=f"当前第 {ep} 代密钥 · 已记录设备会话 {len(sessions)} 台",
                        fg=self.EMERALD,
                    )
                if not sessions:
                    tk.Label(
                        dev_inner,
                        text="暂无已记录的 s2 独立设备会话（新扫码配对的手机会显示在此处）",
                        bg=self.LOG_BG,
                        fg=self.TEXT_MUTED,
                        font=("Microsoft YaHei UI", 8.5),
                    ).pack(anchor="w", pady=2)
                for row in sessions[:8]:
                    sid = str(row.get("session_id") or "")
                    lbl = str(row.get("device_label") or "Unknown")
                    ip_s = str(row.get("ip") or "-")
                    n_conn = int(row.get("online_connections") or 0)
                    online_tag = f"在线({n_conn})" if n_conn > 0 else "离线"
                    r_frm = tk.Frame(dev_inner, bg=self.LOG_BG)
                    r_frm.pack(fill=tk.X, pady=2)
                    tk.Label(
                        r_frm,
                        text=f"• {lbl}  |  {ip_s}  |  {sid}  |  {online_tag}",
                        bg=self.LOG_BG,
                        fg=self.TEXT_PRIMARY if n_conn > 0 else self.TEXT_SECONDARY,
                        font=("Consolas", 9),
                        anchor="w",
                    ).pack(side=tk.LEFT, fill=tk.X, expand=True)

                    def _do_revoke_one(target_sid: str = sid) -> None:
                        def _w() -> None:
                            res = self._admin_request(
                                "POST",
                                "/admin/devices/revoke",
                                timeout=3.0,
                                payload={"session_id": target_sid},
                            )
                            if res and res.get("ok"):
                                self._enqueue_log(
                                    "安全",
                                    f"已单独撤销设备 {target_sid}（断开 {res.get('closed_clients', 0)} 个连接）。",
                                    "warn",
                                )
                            else:
                                err_s = (res or {}).get("error", "请求失败")
                                self._enqueue_log("安全", f"单设备撤销失败：{err_s}", "err")
                            _load_bg()

                        threading.Thread(target=_w, daemon=True).start()

                    self._make_button(
                        r_frm,
                        text="撤销此设备",
                        command=_do_revoke_one,
                        bg="#3B1D24",
                        hover="#5C2532",
                        fg="#FCA5A5",
                        padx=8,
                        pady=2,
                        font_size=8,
                    ).pack(side=tk.RIGHT)

            entries = list((a_res or {}).get("entries") or [])
            audit_txt.configure(state=tk.NORMAL)
            audit_txt.delete("1.0", tk.END)
            if not entries:
                audit_txt.insert(tk.END, "（暂无审计记录）\n")
            else:
                for ent in entries:
                    ts_s = str(ent.get("ts_iso") or ent.get("ts") or "")
                    ev = str(ent.get("event") or "")
                    dlbl = str(ent.get("device_label") or "-")
                    aip = str(ent.get("actor_ip") or "-")
                    sid_s = str(ent.get("session_id") or "-")
                    det = json.dumps(ent.get("details") or {}, ensure_ascii=False)
                    audit_txt.insert(tk.END, f"{ts_s}  [{ev}]  {dlbl} ({aip}, {sid_s})  {det}\n")
            audit_txt.configure(state=tk.DISABLED)

        def _load_bg() -> None:
            d_res = self._admin_request("GET", "/admin/devices", timeout=2.5)
            a_res = self._admin_request("GET", "/admin/audit?limit=60", timeout=2.5)
            self._post_ui(lambda: _render_data(d_res, a_res))

        self._make_button(
            hdr,
            text="↻ 刷新",
            command=lambda: threading.Thread(target=_load_bg, daemon=True).start(),
            bg=self.PILL_SLATE,
            hover=self.PILL_SLATE_HOVER,
            padx=9,
            pady=2,
            font_size=8,
        ).pack(side=tk.RIGHT)

        threading.Thread(target=_load_bg, daemon=True).start()

    def _current_qr_url(self) -> str:
        tok = self.settings.web_access_token
        mode = self._qr_mode.get()
        pair = self._active_pair_code
        frag_suffix = f"#pair={pair}" if pair else ""
        if mode == "ios":
            if self.settings.public_base_url:
                return f"{self.settings.public_base_url.rstrip('/')}/{frag_suffix}" if frag_suffix else ""
            if self._ios_pages_url and self._beacon_synced:
                # Fragment `#key=` stays strictly client-side and never enters CDN logs!
                return f"{self._ios_pages_url}#key={tok}"
            return ""
        if mode == "tunnel":
            base = self.settings.public_base_url or self._tunnel_url
            return f"{base.rstrip('/')}/{frag_suffix}" if (base and frag_suffix) else ""
        lan_ip = get_lan_ipv4()
        return f"http://{lan_ip}:{self.settings.web_pwa_port}/{frag_suffix}" if frag_suffix else ""

    def _switch_qr_mode(self, mode: str) -> None:
        self._qr_mode.set(mode)
        self._render_inline_qr()

    def _open_pages_settings(self) -> None:
        raw_rem = self._beacon_remote_var.get().strip() or self.settings.beacon_git_remote
        target = resolve_explicit_beacon_target(
            self.settings.project_dir,
            beacon_enabled=True,
            explicit_remote=raw_rem,
            allow_upstream_protected=self.settings.beacon_allow_upstream,
        )
        if target:
            _, owner, repo, _ = target
            webbrowser.open(f"https://github.com/{owner}/{repo}/settings/pages")
        else:
            webbrowser.open("https://github.com/new")

    def _enable_permanent_app_clicked(self) -> None:
        if self._beacon_enabling:
            return
        cand_rem = self._beacon_remote_var.get().strip()
        target = resolve_explicit_beacon_target(
            self.settings.project_dir,
            beacon_enabled=True,
            explicit_remote=cand_rem,
            allow_upstream_protected=self.settings.beacon_allow_upstream,
        )
        if target is None:
            self._beacon_state = "invalid_remote"
            self._enqueue_log(
                "Tunnel",
                "永久 App 未启动：请输入您自己名下的 GitHub 仓库（如 https://github.com/<user>/stayy.git，已拦截受保护上游仓库）。",
                "warn",
            )
            self._render_inline_qr()
            return

        lock = self._get_beacon_lock()
        with lock:
            self._beacon_gen += 1
            beacon_gen = self._beacon_gen
            self._beacon_enabling = True
            self._beacon_synced = False
            self._beacon_pending_nonce = ""
            self._beacon_state = "pushing"
        self._render_inline_qr()
        threading.Thread(
            target=self._enable_permanent_app_worker,
            args=(cand_rem, target, beacon_gen),
            daemon=True,
        ).start()

    def _get_beacon_lock(self) -> threading.Lock:
        lock = getattr(self, "_beacon_state_lock", None)
        if lock is None:
            lock = threading.Lock()
            self._beacon_state_lock = lock
        if not hasattr(self, "_beacon_gen"):
            self._beacon_gen = 0
        if not hasattr(self, "_beacon_active_poll_gen"):
            self._beacon_active_poll_gen = 0
        if not hasattr(self, "_beacon_active_poll_key"):
            self._beacon_active_poll_key = None
        if not hasattr(self, "_closing"):
            self._closing = False
        return lock

    def _start_beacon_poll_locked(
        self,
        gen: int,
        pages_url: str,
        expected_nonce: str,
        token_snap: str,
        *,
        enforce_freshness: bool = True,
    ) -> bool:
        if (
            getattr(self, "_closing", False)
            or not pages_url
            or not expected_nonce
            or gen != getattr(self, "_beacon_gen", 0)
            or token_snap != self.settings.web_access_token
            or expected_nonce != getattr(self, "_beacon_pending_nonce", "")
        ):
            return False
        poll_key = (gen, expected_nonce)
        if getattr(self, "_beacon_active_poll_key", None) == poll_key:
            return False
        self._beacon_active_poll_gen = gen
        self._beacon_active_poll_key = poll_key
        threading.Thread(
            target=self._poll_pending_beacon_verification,
            args=(pages_url, expected_nonce),
            kwargs={
                "poll_gen": gen,
                "token_snap": token_snap,
                "enforce_freshness": enforce_freshness,
            },
            daemon=True,
        ).start()
        return True

    def _resolve_beacon_static_dir(self) -> Path | None:
        """若启用 STAYY_FRONTEND_V2 且 static_v2 构建产物就绪，则返回供信标同步的 V2 目录；冻结态回退 _MEIPASS 静态目录。"""
        is_frozen = bool(getattr(sys, "frozen", False))
        meipass_raw = getattr(sys, "_MEIPASS", None)
        bundle_root = Path(meipass_raw) if meipass_raw else BUNDLE_DIR
        if bool(getattr(self.settings, "stayy_frontend_v2", False)):
            candidates = [Path(self.settings.project_dir) / "src" / "stayy" / "static_v2"]
            if is_frozen:
                candidates.extend(
                    [
                        bundle_root / "stayy" / "static_v2",
                        bundle_root / "src" / "stayy" / "static_v2",
                    ]
                )
            for cand in candidates:
                if (cand / "index.html").is_file():
                    return cand
        if is_frozen:
            v1_candidates = [
                Path(self.settings.project_dir) / "src" / "stayy" / "static",
                bundle_root / "stayy" / "static",
                bundle_root / "src" / "stayy" / "static",
            ]
            for cand in v1_candidates:
                if (cand / "index.html").is_file():
                    return cand
        return None

    def _enable_permanent_app_worker(
        self,
        explicit_remote: str,
        target: tuple[str, str, str, str],
        beacon_gen: int = 0,
    ) -> None:
        lock = self._get_beacon_lock()
        try:
            remote_url, owner, repo, pages_url = target
            lan_url = f"http://{get_lan_ipv4()}:{self.settings.web_pwa_port}"
            pub_url = str(getattr(self.settings, "public_base_url", "") or "").strip()
            tun_url = pub_url or self._tunnel_url or lan_url
            snap_tok = self.settings.web_access_token
            meta: dict[str, Any] = {}
            named_url = pub_url if pub_url.startswith("https://") else ""
            backups = self._active_backup_tunnel_urls()
            extra_beacon_kw: dict[str, Any] = {"backup_tunnel_urls": backups} if backups else {}
            ok, state_code, info = publish_ios_pwa_and_beacon(
                self.settings.project_dir,
                access_token=snap_tok,
                tunnel_url=tun_url,
                lan_url=lan_url,
                host_id=self._host_id,
                beacon_enabled=True,
                explicit_remote=remote_url,
                beacon_branch=self.settings.beacon_branch,
                allow_upstream_protected=self.settings.beacon_allow_upstream,
                verify_live=True,
                runtime_dir=RUNTIME_DIR,
                out_meta=meta,
                tailscale_url=str(getattr(self.settings, "tailscale_https_url", "") or ""),
                named_tunnel_url=named_url,
                host_label=str(getattr(self.settings, "host_label", "") or ""),
                static_dir=self._resolve_beacon_static_dir(),
                **extra_beacon_kw,
            )
            with lock:
                if (
                    self._closing
                    or (beacon_gen and beacon_gen != self._beacon_gen)
                    or snap_tok != self.settings.web_access_token
                ):
                    return
                if meta.get("pushed"):
                    try:
                        atomic_update_env_vars(
                            PROJECT_DIR / ".env",
                            {"BEACON_ENABLED": "true", "BEACON_GIT_REMOTE": remote_url},
                        )
                        self.settings.beacon_enabled = True
                        self.settings.beacon_git_remote = remote_url
                        self._ios_pages_url = pages_url
                    except Exception as exc:
                        self._enqueue_log("Tunnel", f"写入永久 App 配置失败：{exc}", "err")
                self._beacon_pending_nonce = str(meta.get("pending_nonce") or "")
                self._beacon_state = state_code
                self._beacon_synced = bool(ok)
                if ok:
                    self._enqueue_log("Tunnel", f"✓ 永久手机 App 已验真就绪 -> {pages_url}", "tunnel")
                elif (
                    state_code == "pages_not_ready"
                    or (state_code == "decrypt_failed" and bool(meta.get("pushed")))
                ) and self._beacon_pending_nonce:
                    self._enqueue_log(
                        "Tunnel",
                        f"已推送到 {owner}/{repo}:{self.settings.beacon_branch}，正在等待 GitHub Pages 构建生效（生效前不出码）...",
                        "warn",
                    )
                    self._start_beacon_poll_locked(
                        beacon_gen or self._beacon_gen,
                        pages_url,
                        self._beacon_pending_nonce,
                        snap_tok,
                    )
                else:
                    self._enqueue_log("Tunnel", f"永久 App 同步未就绪 [{state_code}]：{info}", "warn")
        finally:
            self._beacon_enabling = False
            self._post_ui(self._render_inline_qr)

    def _poll_pending_beacon_verification(
        self,
        pages_url: str,
        expected_nonce: str,
        *,
        poll_gen: int = 0,
        token_snap: str = "",
        enforce_freshness: bool = True,
    ) -> None:
        lock = self._get_beacon_lock()
        eff_tok = token_snap or self.settings.web_access_token
        poll_key = (poll_gen, expected_nonce)
        last_detail = ""
        try:
            for _ in range(12):
                with lock:
                    if (
                        self._closing
                        or not expected_nonce
                        or poll_gen != self._beacon_gen
                        or eff_tok != self.settings.web_access_token
                        or expected_nonce != self._beacon_pending_nonce
                    ):
                        return
                time.sleep(8.0)
                with lock:
                    if (
                        self._closing
                        or poll_gen != self._beacon_gen
                        or eff_tok != self.settings.web_access_token
                        or expected_nonce != self._beacon_pending_nonce
                    ):
                        return
                ok, scode, detail = verify_published_beacon(
                    pages_url,
                    eff_tok,
                    self._host_id,
                    expected_nonce,
                    timeout=6.0,
                    enforce_freshness=enforce_freshness,
                    allow_post_push_stale_host=True,
                )
                if detail:
                    last_detail = detail
                if ok:
                    with lock:
                        if (
                            self._closing
                            or poll_gen != self._beacon_gen
                            or eff_tok != self.settings.web_access_token
                            or expected_nonce != self._beacon_pending_nonce
                        ):
                            return
                        self._beacon_synced = True
                        self._beacon_state = "verified"
                        try:
                            cur = load_beacon_state(RUNTIME_DIR)
                            cur.update(
                                {
                                    "state": "verified",
                                    "pages_url": pages_url,
                                    "host_id": self._host_id,
                                    "pending_nonce": expected_nonce,
                                    "pushed": True,
                                    "updated_ms": int(time.time() * 1000),
                                }
                            )
                            save_beacon_state(RUNTIME_DIR, cur)
                        except Exception:
                            pass
                    self._enqueue_log("Tunnel", f"✓ GitHub Pages 已正式生效 -> {pages_url}", "tunnel")
                    self._post_ui(self._render_inline_qr)
                    return
                if scode in {"host_conflict", "auth_denied"}:
                    with lock:
                        if (
                            self._closing
                            or poll_gen != self._beacon_gen
                            or eff_tok != self.settings.web_access_token
                            or expected_nonce != self._beacon_pending_nonce
                        ):
                            return
                        self._beacon_state = scode
                        self._beacon_synced = False
                        self._beacon_pending_nonce = ""
                        try:
                            cur = load_beacon_state(RUNTIME_DIR)
                            cur.update(
                                {
                                    "state": scode,
                                    "pages_url": pages_url,
                                    "host_id": self._host_id,
                                    "pending_nonce": "",
                                    "updated_ms": int(time.time() * 1000),
                                }
                            )
                            save_beacon_state(RUNTIME_DIR, cur)
                        except Exception:
                            pass
                    self._enqueue_log(
                        "Tunnel",
                        detail if scode == "auth_denied" else "目标 GitHub Pages 与本机 host_id 冲突，已停止等待。",
                        "err",
                    )
                    self._post_ui(self._render_inline_qr)
                    return

            with lock:
                if (
                    self._closing
                    or poll_gen != self._beacon_gen
                    or eff_tok != self.settings.web_access_token
                    or expected_nonce != self._beacon_pending_nonce
                ):
                    return
                self._beacon_synced = False
                self._beacon_state = "pages_timeout"
                try:
                    cur = load_beacon_state(RUNTIME_DIR)
                    cur.update(
                        {
                            "state": "pages_timeout",
                            "pages_url": pages_url,
                            "host_id": self._host_id,
                            "pending_nonce": expected_nonce,
                            "pushed": True,
                            "updated_ms": int(time.time() * 1000),
                        }
                    )
                    save_beacon_state(RUNTIME_DIR, cur)
                except Exception:
                    pass
            hint = f"（{last_detail}）" if last_detail else ""
            self._enqueue_log("Tunnel", f"等待 GitHub Pages 生效超时，请确认 Pages 部署状态后重试{hint}", "warn")
            self._post_ui(self._render_inline_qr)
        finally:
            with lock:
                if getattr(self, "_beacon_active_poll_key", None) == poll_key:
                    self._beacon_active_poll_key = None
                    self._beacon_active_poll_gen = 0

    def _verify_persisted_beacon_bg(
        self,
        pages_url: str,
        check_gen: int = 0,
        token_snap: str = "",
    ) -> None:
        lock = self._get_beacon_lock()
        eff_tok = token_snap or self.settings.web_access_token
        ok, scode, detail = verify_published_beacon(
            pages_url,
            eff_tok,
            self._host_id,
            "",
            timeout=6.0,
            ignore_nonce=True,
        )
        with lock:
            if (
                self._closing
                or check_gen != self._beacon_gen
                or eff_tok != self.settings.web_access_token
            ):
                return
            if ok:
                self._beacon_synced = True
                self._beacon_state = "verified"
                self._enqueue_log("Tunnel", f"✓ 已核验本机历史信标依然归属当前密钥 -> {pages_url}", "tunnel")
            elif scode in {"host_conflict", "decrypt_failed", "auth_denied"}:
                self._beacon_synced = False
                self._beacon_state = scode
                self._enqueue_log("Tunnel", f"历史信标核验失效 [{scode}]：{detail}", "warn")
        self._post_ui(self._render_inline_qr)

    def _render_inline_qr(self) -> None:
        if self._closing:
            return
        if not self.qr_tab_ios.winfo_ismapped():
            self.qr_tab_ios.pack(side=tk.RIGHT)

        m = self._qr_mode.get()
        for btn, active in (
            (self.qr_tab_ios, m == "ios"),
            (self.qr_tab_lan, m == "lan"),
            (self.qr_tab_tunnel, m == "tunnel"),
        ):
            bg = "#ECECEC" if active else "#2F2F2F"
            fg = "#0D0D0D" if active else "#B4B4B4"
            btn._base_bg = bg  # type: ignore[attr-defined]
            btn.configure(bg=bg, fg=fg)

        if bool(getattr(self, "_auth_state_corrupted", False)):
            if self._beacon_setup_frame.winfo_ismapped():
                self._beacon_setup_frame.pack_forget()
            if not self.qr_img_lbl.winfo_ismapped():
                self.qr_img_lbl.pack(pady=(6, 2), before=self.qr_url_lbl)
            self._qr_photo_ref.clear()
            self.qr_img_lbl.configure(
                image="",
                text="\n认证状态隔离保护中（auth_state 异常）\n请点击下方「撤销」轮换密钥以恢复配对\n",
            )
            self.qr_url_lbl.configure(text="⚠ 隔离保护中，已暂停签发配对码")
            return

        if m == "ios" and not self.settings.public_base_url and not (self._ios_pages_url and self._beacon_synced):
            self.qr_img_lbl.pack_forget()
            if not self._beacon_setup_frame.winfo_ismapped():
                self._beacon_setup_frame.pack(fill=tk.X, pady=(6, 4))

            raw_rem = self._beacon_remote_var.get().strip()
            cache_key = (raw_rem, self.settings.beacon_branch)
            if cache_key in self._beacon_target_cache:
                cand = self._beacon_target_cache[cache_key]
            else:
                cand = resolve_explicit_beacon_target(
                    self.settings.project_dir,
                    beacon_enabled=True,
                    explicit_remote=raw_rem,
                    allow_upstream_protected=self.settings.beacon_allow_upstream,
                )
                self._beacon_target_cache[cache_key] = cand
            target_line = (
                f"目标：{cand[1]}/{cand[2]} ({self.settings.beacon_branch})\n入口：{cand[3]}"
                if cand
                else "请填写您自己的 GitHub 仓库 HTTPS 地址（已拒绝覆盖上游保护仓库）"
            )
            if self._beacon_state == "pushing" or self._beacon_enabling:
                state_tip = "正在推送静态壳并读回验真，请稍候..."
            elif self._beacon_state in {"pages_not_ready", "waiting_pages"}:
                state_tip = "已推送，等待 GitHub Pages 部署生效（旧版或 404 期间不出码）。请确保仓库 Pages 源为 gh-pages 分支。"
            elif self._beacon_state == "pages_timeout":
                state_tip = "等待 GitHub Pages 生效超时，请检查仓库 Actions/Pages 部署状态后点击「重新检测/同步」。"
            elif self._beacon_state == "ownership_unverified":
                state_tip = "无法核实远端信标分支状态（git ls-remote 失败或未授权），已阻止覆盖推送，请检查网络或凭据。"
            elif self._beacon_state == "auth_denied":
                state_tip = "权限受限（HTTP 401/403）：请将目标仓库设为 Public 公开，或在 GitHub Pages 设置页确认已启用 Pages。"
            elif self._beacon_state == "push_failed":
                state_tip = "推送 gh-pages 分支失败，请检查本机 Git 登录凭据、仓库写权限或网络连接。"
            elif self._beacon_state == "decrypt_failed":
                state_tip = "在线信标与本机当前密钥不匹配（CDN 缓存未刷新或已被其他主机覆写），请点击重新同步。"
            elif self._beacon_state == "invalid_remote":
                state_tip = "仓库地址无效或属于受保护上游仓库，请改填您自己名下的 GitHub 仓库 HTTPS 地址。"
            elif self._beacon_state == "host_conflict":
                state_tip = "冲突：目标 Pages 当前绑定其他主机 host_id，请改用新仓库或同机重置。"
            else:
                state_tip = "仅发布静态 PWA 壳与加密信标，明文密钥永不入库/不进日志。"
            self._beacon_setup_desc.configure(text=f"{target_line}\n{state_tip}")
            self._beacon_enable_btn.configure(
                text="同步验真中..." if self._beacon_enabling else ("重新检测/同步" if self._beacon_state in {"pages_not_ready", "pages_timeout", "auth_denied", "decrypt_failed", "ownership_unverified"} else "一键启用并同步信标")
            )
            if self._beacon_state in {"pages_not_ready", "waiting_pages", "pages_timeout", "auth_denied"} and cand:
                if not self._beacon_pages_btn.winfo_ismapped():
                    self._beacon_pages_btn.pack(side=tk.LEFT, padx=(6, 0))
            elif self._beacon_pages_btn.winfo_ismapped():
                self._beacon_pages_btn.pack_forget()
            self.qr_url_lbl.configure(text="未验真前不显示 #key 永久二维码")
            return

        if self._beacon_setup_frame.winfo_ismapped():
            self._beacon_setup_frame.pack_forget()
        if not self.qr_img_lbl.winfo_ismapped():
            self.qr_img_lbl.pack(pady=(6, 2), before=self.qr_url_lbl)

        target_u = self._current_qr_url()
        if not target_u:
            if m == "lan":
                self.qr_img_lbl.configure(
                    image="",
                    text="\n正在向本机网关申请一次性配对码...\n请稍候 1~3 秒，或点击下方「刷码」\n",
                )
                self.qr_url_lbl.configure(text="等待一次性配对码")
            elif m == "tunnel" and (self.settings.public_base_url or self._tunnel_url):
                self.qr_img_lbl.configure(
                    image="",
                    text="\n外网入口已就绪，正在生成一次性配对码...\n请稍候 1~3 秒，或点击下方「刷码」\n",
                )
                self.qr_url_lbl.configure(text="等待一次性配对码")
            else:
                self.qr_img_lbl.configure(
                    image="",
                    text="\n正在建立外网连接...\n（同 Wi-Fi 可点 Wi-Fi 扫码，或配置 Tailscale）\n",
                )
                self.qr_url_lbl.configure(text="等待公网/隧道地址就绪")
            return

        try:
            import segno
            buf = io.BytesIO()
            segno.make(target_u, error="m").save(
                buf, kind="png", scale=4, border=2, dark="#ECECEC", light=self.QR_SURFACE
            )
            b64 = base64.b64encode(buf.getvalue()).decode("ascii")
            photo = tk.PhotoImage(data=b64)
            self._qr_photo_ref.clear()
            self._qr_photo_ref.append(photo)
            self.qr_img_lbl.configure(image=photo, text="")
            if m == "ios":
                self.qr_url_lbl.configure(
                    text=(
                        "已验真 · 手机扫码 → 分享/菜单 → 添加到主屏幕"
                        if self._beacon_synced
                        else "固定公网入口 (一次性配对码)"
                    )
                )
            elif m == "lan":
                masked = target_u.split("#")[0].split("?")[0]
                self.qr_url_lbl.configure(text=f"仅限可信内网 · {masked} (一次性配对码)")
            else:
                masked = target_u.split("#")[0].split("?")[0] + (" (一次性配对码)" if self._active_pair_code else "")
                self.qr_url_lbl.configure(text=masked)
        except Exception as exc:
            self.qr_img_lbl.configure(image="", text=f"二维码渲染失败：{exc}")

    def _copy_qr_link(self) -> None:
        if self._qr_mode.get() == "ios" and not self.settings.public_base_url and not self._beacon_synced:
            self.qr_url_lbl.configure(text="⚠ 请先点击「一键启用并同步信标」并等待验真")
            return
        self.qr_url_lbl.configure(text="正在生成一次性配对链接...")

        def _worker() -> None:
            res = self._admin_request("POST", "/admin/pair")
            new_code = str(res["code"]) if (res and res.get("ok") and res.get("code")) else ""
            err_code = str(res.get("error") or "") if isinstance(res, dict) else ""

            def _apply() -> None:
                if self._closing:
                    return
                if err_code == "auth_state_corrupted":
                    self._active_pair_code = ""
                    self._auth_state_corrupted = True
                    self._render_inline_qr()
                    return
                if new_code:
                    self._auth_state_corrupted = False
                    self._active_pair_code = new_code
                    self._active_pair_issued_mono = time.monotonic()
                u = self._current_qr_url()
                if not u:
                    self._render_inline_qr()
                    self.qr_url_lbl.configure(text="⚠ 服务或通道未就绪，暂无法生成配对链接")
                    return
                self.root.clipboard_clear()
                self.root.clipboard_append(u)
                self._render_inline_qr()
                self.qr_url_lbl.configure(text="✓ 已复制一次性配对链接！")

            self._post_ui(_apply)

        threading.Thread(target=_worker, daemon=True).start()

    def _local_probe_host(self) -> str:
        raw_host = str(getattr(self.settings, "web_pwa_host", "0.0.0.0") or "0.0.0.0")
        return resolve_local_probe_host(raw_host)

    def _open_local_browser(self) -> None:
        def _worker() -> None:
            url_host = format_http_host(self._local_probe_host())
            res = self._admin_request("POST", "/admin/pair")
            if res and res.get("ok") and res.get("code"):
                url = f"http://{url_host}:{self.settings.web_pwa_port}/#pair={res['code']}"
            else:
                url = f"http://{url_host}:{self.settings.web_pwa_port}/"
            self._post_ui(lambda target=url: webbrowser.open(target))

        threading.Thread(target=_worker, daemon=True).start()

    def _check_firewall_bg(self) -> None:
        ok = is_lan_firewall_rule_present(self.settings.web_pwa_port)
        if not ok:
            self._post_ui(lambda: self.fw_btn.pack(side=tk.LEFT, padx=3))

    def _allow_firewall(self) -> None:
        if request_lan_firewall_allow(self.settings.web_pwa_port):
            self.qr_url_lbl.configure(text=f"✓ 已放行局域网端口 {self.settings.web_pwa_port}")
            self.fw_btn.pack_forget()

    def _refresh_conv_stats_bg(self) -> None:
        try:
            items = list_local_conversations(limit=500)
            n_ide = sum(1 for x in items if x.store == "ide")
            n_codex = sum(1 for x in items if x.store == "codex")
            n_dsh = sum(1 for x in items if x.store == "dsh")
            n_wb = sum(1 for x in items if x.store == "workbuddy")
            n_cli = sum(1 for x in items if x.store == "cli")
            n_other = len(items) - n_ide - n_codex - n_dsh - n_wb - n_cli
            parts = [f"Antigravity {n_ide}"]
            if n_codex > 0:
                parts.append(f"Codex {n_codex}")
            if n_dsh > 0:
                parts.append(f"DeepSeek {n_dsh}")
            if n_wb > 0:
                parts.append(f"WorkBuddy {n_wb}")
            if n_cli + n_other > 0:
                parts.append(f"其他 {n_cli + n_other}")
            self._conv_stats_str = f"{' · '.join(parts)}（共 {len(items)}）"
            self._post_ui(self._refresh_engine_detail_label)
        except Exception:
            pass

    def _on_toggle_autostart(self) -> None:
        want = bool(self._autostart_var.get())
        ok = set_autostart_enabled(want)
        if not ok:
            self._autostart_var.set(not want)
            self._enqueue_log("系统", "设置开机自启快捷方式失败。", "err")
            return
        msg = "已开启开机静默自启（开机后自动最小化值守）。" if want else "已关闭开机自启。"
        self._enqueue_log("系统", msg, "sys")

    def _on_toggle_keep_awake(self) -> None:
        want = bool(self._keep_awake_var.get())
        self._prefs["keep_awake"] = want
        save_ui_prefs(self._prefs)
        set_prevent_system_sleep(want and self._desired_running)
        msg = "已开启防自动休眠保活（屏幕仍可正常熄灭省电）。" if want else "已关闭防休眠保活。"
        self._enqueue_log("系统", msg, "sys")

    def _persist_and_apply_capability_toggle(
        self,
        env_key: str,
        payload_key: str,
        want: bool,
        label: str,
    ) -> tuple[bool, bool, str]:
        env_path = self.settings.project_dir / ".env"
        try:
            atomic_update_env_vars(env_path, {env_key: "true" if want else "false"})
        except Exception as exc:
            return False, False, f"更新「{label}」配置失败（无法写入 .env：{exc}）。"

        self.settings = load_settings()
        res = self._admin_request("POST", "/admin/capabilities", payload={payload_key: want})
        state_txt = "已开启" if want else "已关闭"
        if res and res.get("ok"):
            return True, True, f"{state_txt}「{label}」（已实时下发至在线网关）。"
        return True, False, f"{state_txt}「{label}」（已保存，下次启动生效）。"

    def _apply_capability_toggle(self, env_key: str, payload_key: str, want: bool, label: str) -> None:
        def _worker() -> None:
            ok_env, _applied_live, msg = self._persist_and_apply_capability_toggle(
                env_key, payload_key, want, label
            )
            if ok_env:
                self._enqueue_log("安全", msg, "sys")
            else:
                if payload_key == "remote_desktop" and hasattr(self, "_remote_desktop_var"):
                    self._post_ui(lambda: self._remote_desktop_var.set(not want))
                elif payload_key == "remote_clipboard" and hasattr(self, "_remote_clipboard_var"):
                    self._post_ui(lambda: self._remote_clipboard_var.set(not want))
                self._enqueue_log("安全", msg, "err")

        threading.Thread(target=_worker, daemon=True).start()

    def _on_toggle_remote_desktop(self) -> None:
        want = bool(self._remote_desktop_var.get())
        self._apply_capability_toggle("REMOTE_DESKTOP_ENABLED", "remote_desktop", want, "远程桌面触控")

    def _on_toggle_remote_clipboard(self) -> None:
        want = bool(self._remote_clipboard_var.get())
        self._apply_capability_toggle("REMOTE_CLIPBOARD_ENABLED", "remote_clipboard", want, "远程剪贴板读写")

    def _enqueue_log(self, source: str, message: str, tag: str = "sys") -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        self._log_queue.put((ts, source, f"{tag}|{message}"))

    def _post_ui(self, fn: Callable[[], None]) -> None:
        if not self._closing:
            self._ui_queue.put(fn)

    def _start_ui_loops(self) -> None:
        self._drain_ui_and_logs()
        self._schedule_health_poll()

    def _drain_ui_and_logs(self) -> None:
        if self._closing:
            return
        try:
            for _ in range(50):
                try:
                    fn = self._ui_queue.get_nowait()
                except queue.Empty:
                    break
                try:
                    fn()
                except tk.TclError:
                    return
                except Exception as exc:
                    self._enqueue_log("系统", f"界面回调异常：{exc}", "warn")

            batch: list[tuple[str, str, str, str]] = []
            for _ in range(80):
                try:
                    ts, source, payload = self._log_queue.get_nowait()
                except queue.Empty:
                    break
                tag, _, msg = payload.partition("|")
                batch.append((ts, source, tag, msg))

            if batch:
                self.log_text.configure(state=tk.NORMAL)
                for ts, source, tag, msg in batch:
                    self.log_text.insert(tk.END, f"{ts}  ", "ts")
                    self.log_text.insert(tk.END, f"[{source}] ", tag)
                    self.log_text.insert(
                        tk.END,
                        f"{msg}\n",
                        "err" if tag == "err" else ("warn" if tag == "warn" else ""),
                    )

                line_count = int(self.log_text.index("end-1c").split(".")[0])
                if line_count > self.MAX_LOG_LINES:
                    self.log_text.delete("1.0", f"{line_count - self.MAX_LOG_LINES}.0")
                self.log_text.see(tk.END)
                self.log_text.configure(state=tk.DISABLED)
        except tk.TclError:
            return
        finally:
            if not self._closing:
                with contextlib.suppress(tk.TclError):
                    self.root.after(80, self._drain_ui_and_logs)

    def _schedule_health_poll(self) -> None:
        if self._closing:
            return
        threading.Thread(target=self._health_poll_worker, daemon=True).start()
        self.root.after(3500, self._schedule_health_poll)

    def _health_poll_worker(self, force: bool = False) -> None:
        with self._poll_state_lock:
            if self._poll_running:
                if force:
                    self._poll_rerun_pending = True
                return
            self._poll_running = True
        try:
            while True:
                try:
                    self._health_poll_once(force=force)
                except Exception as exc:
                    if not self._closing and hasattr(self, "_enqueue_log"):
                        self._enqueue_log("系统", f"健康轮询异常：{exc}", "warn")
                with self._poll_state_lock:
                    if self._poll_rerun_pending and not self._closing:
                        self._poll_rerun_pending = False
                        force = True
                        continue
                    self._poll_running = False
                    return
        except BaseException:
            with self._poll_state_lock:
                self._poll_running = False
                self._poll_rerun_pending = False
            raise

    def _health_poll_once(self, force: bool = False) -> None:
        if self._closing or (self._busy and not force):
            return
        probe_host = self._local_probe_host()
        gw_ident = probe_stayy_gateway_identity(
            probe_host,
            self.settings.web_pwa_port,
            timeout=0.45,
            expected_host_id=str(getattr(self, "_host_id", "") or ""),
        )
        pwa_open = gw_ident == "stayy"
        if pwa_open:
            extra_hdrs = {"X-Check-Pair-Code": self._active_pair_code} if self._active_pair_code else None
            chk = self._admin_request(
                "GET",
                "/admin/health",
                timeout=1.2,
                extra_headers=extra_hdrs,
            )
            if chk and chk.get("ok") and isinstance(chk.get("ecosystem"), dict):
                self._ecosystem_health = dict(chk["ecosystem"])
            elif not chk or not chk.get("ok"):
                self._ecosystem_health = {}
            if chk and chk.get("ok"):
                try:
                    self._active_ws_clients = max(0, int(chk.get("clients") or 0))
                except (TypeError, ValueError):
                    self._active_ws_clients = 0
                gw_eps = chk.get("endpoints") if isinstance(chk.get("endpoints"), dict) else {}
                gw_pri = str(gw_eps.get("tunnel_url") or "").strip().rstrip("/")
                gw_bks = tuple(
                    str(u).strip().rstrip("/")
                    for u in (gw_eps.get("backup_tunnel_urls") or ())
                    if str(u).strip()
                )
                cur_pri = (
                    str(getattr(self.settings, "public_base_url", "") or "").strip().rstrip("/")
                    or str(getattr(self, "_tunnel_url", "") or "").strip().rstrip("/")
                )
                cur_bks = tuple(self._active_backup_tunnel_urls())
                if (cur_pri or cur_bks) and (gw_pri, gw_bks) != (cur_pri, cur_bks):
                    self._push_endpoints_to_gateway_bg(force=True)
            else:
                self._active_ws_clients = 0
            if chk and chk.get("ok") and chk.get("state_corrupted") is True:
                self._active_pair_code = ""
                if not bool(getattr(self, "_auth_state_corrupted", False)):
                    self._auth_state_corrupted = True
                    self._enqueue_log("安全", "认证状态处于隔离保护（auth_state 异常），请点击「撤销」轮换密钥或重启服务恢复。", "err")
                    self._post_ui(self._render_inline_qr)
            elif chk and chk.get("ok") and not chk.get("state_corrupted"):
                was_corrupted = bool(getattr(self, "_auth_state_corrupted", False))
                self._auth_state_corrupted = False
                need_pair_refresh = (
                    not self._active_pair_code
                    or (time.monotonic() - self._active_pair_issued_mono) >= 240.0
                    or chk.get("pair_code_valid") is False
                )
                if need_pair_refresh:
                    res = self._admin_request("POST", "/admin/pair")
                    if res and res.get("ok") and res.get("code"):
                        self._active_pair_code = str(res["code"])
                        self._active_pair_issued_mono = time.monotonic()
                        self._post_ui(self._render_inline_qr)
                    elif res and res.get("error") == "auth_state_corrupted":
                        self._active_pair_code = ""
                        self._auth_state_corrupted = True
                        self._enqueue_log("安全", "认证状态处于隔离保护（auth_state 异常），请点击「撤销」轮换密钥或重启服务恢复。", "err")
                        self._post_ui(self._render_inline_qr)
                    elif was_corrupted:
                        self._post_ui(self._render_inline_qr)
                elif was_corrupted:
                    self._post_ui(self._render_inline_qr)
        else:
            self._ecosystem_health = {}
            self._active_ws_clients = 0
        srv_alive = self._server_proc is not None and self._server_proc.poll() is None
        tun_alive = self._tunnel_proc is not None and self._tunnel_proc.poll() is None

        tun_ready = False
        now_m = time.monotonic()
        if tun_alive and self._tunnel_metrics_port > 0:
            tun_ready, ready_conns = probe_cloudflared_ready(self._tunnel_metrics_port, timeout=0.8)
            self._tunnel_ready_conns = max(0, int(ready_conns))
            if tun_ready:
                self._tunnel_unready_since_mono = 0.0
                if not self._tunnel_url and self._is_quick_tunnel_mode():
                    fb_url = query_cloudflared_quicktunnel_url(self._tunnel_metrics_port, timeout=0.8)
                    if fb_url and not self._closing and not self._tunnel_url:
                        self._tunnel_url = fb_url
                        self._enqueue_log("Tunnel", f"全球 4G/5G 加密隧道已就绪：{self._tunnel_url}", "tunnel")
                        self._post_ui(self._render_inline_qr)
                        self._push_endpoints_to_gateway_bg(force=True)
                        if self.settings.beacon_enabled and self._ios_pages_url and not self._closing:
                            threading.Thread(
                                target=self._sync_ios_beacon_worker,
                                args=(self._tunnel_url, self._tunnel_gen),
                                daemon=True,
                            ).start()
                if (
                    self._pending_named_tunnel_url
                    and not self._tunnel_url
                    and pwa_open
                    and (srv_alive or self._server_external)
                ):
                    cand_url = self._pending_named_tunnel_url
                    snap_gen = self._tunnel_gen
                    snap_proc = self._tunnel_proc
                    ok_pub_e2e = probe_tunnel_e2e_ping(cand_url, "stayy", timeout=4.0)
                    tun_still_alive = snap_proc is not None and snap_proc.poll() is None
                    if (
                        ok_pub_e2e
                        and not self._closing
                        and tun_still_alive
                        and self._tunnel_gen == snap_gen
                        and self._tunnel_proc is snap_proc
                        and self._pending_named_tunnel_url == cand_url
                        and not self._tunnel_url
                    ):
                        self._tunnel_url = cand_url
                        self._pending_named_tunnel_url = ""
                        self._tunnel_last_e2e_check_mono = time.monotonic()
                        self._tunnel_e2e_fail_count = 0
                        self._enqueue_log(
                            "Tunnel",
                            f"Cloudflare Named Tunnel 已就绪：{self._tunnel_url}",
                            "tunnel",
                        )
                        self._post_ui(self._render_inline_qr)
                        self._push_endpoints_to_gateway_bg(force=True)
                        if self.settings.beacon_enabled and self._ios_pages_url and not self._closing:
                            threading.Thread(
                                target=self._sync_ios_beacon_worker,
                                args=(self._tunnel_url, self._tunnel_gen),
                                daemon=True,
                            ).start()
                if self._tunnel_started_mono > 0.0 and (now_m - self._tunnel_started_mono) >= 35.0:
                    self._tunnel_consecutive_restarts = 0
                active_ws_clients = max(0, int(getattr(self, "_active_ws_clients", 0) or 0))
                if active_ws_clients > 0:
                    # 已有活跃手机/浏览器 WebSocket 在线且本地 Edge 就绪，绝不因本机代理回环抖动误杀隧道
                    self._tunnel_e2e_fail_count = 0
                elif (
                    self._tunnel_url
                    and self._tunnel_started_mono > 0.0
                    and (now_m - self._tunnel_started_mono) >= 25.0
                    and (self._tunnel_last_e2e_check_mono == 0.0 or (now_m - self._tunnel_last_e2e_check_mono) >= 90.0)
                ):
                    self._tunnel_last_e2e_check_mono = now_m
                    ok_e2e = probe_tunnel_e2e_ping(self._tunnel_url, "stayy", timeout=8.0)
                    self._tunnel_e2e_fail_count = 0 if ok_e2e else (self._tunnel_e2e_fail_count + 1)
            else:
                if self._tunnel_started_mono > 0.0 and (now_m - self._tunnel_started_mono) >= 18.0:
                    if self._tunnel_unready_since_mono == 0.0:
                        self._tunnel_unready_since_mono = now_m
                else:
                    self._tunnel_unready_since_mono = 0.0
        else:
            self._tunnel_ready_conns = 0
            self._tunnel_unready_since_mono = 0.0
            if not tun_alive:
                self._pending_named_tunnel_url = ""

        # Standby quick tunnel health telemetry
        sb_proc = getattr(self, "_standby_tunnel_proc", None)
        sb_alive = sb_proc is not None and sb_proc.poll() is None
        sb_metrics_port = int(getattr(self, "_standby_tunnel_metrics_port", 0) or 0)
        sb_started_mono = float(getattr(self, "_standby_tunnel_started_mono", 0.0) or 0.0)
        sb_unready_since = float(getattr(self, "_standby_tunnel_unready_since_mono", 0.0) or 0.0)
        sb_url = str(getattr(self, "_standby_tunnel_url", "") or "").strip()
        sb_ready = False
        if sb_alive and sb_metrics_port > 0:
            sb_ready, sb_conns = probe_cloudflared_ready(sb_metrics_port, timeout=0.8)
            self._standby_tunnel_ready_conns = max(0, int(sb_conns))
            if sb_ready:
                self._standby_tunnel_unready_since_mono = 0.0
                if not sb_url and self._is_quick_tunnel_mode():
                    fb_sb = query_cloudflared_quicktunnel_url(sb_metrics_port, timeout=0.8)
                    if fb_sb and fb_sb != self._tunnel_url and not self._closing:
                        self._standby_tunnel_url = fb_sb
                        sb_url = fb_sb
                        self._enqueue_log(
                            "Tunnel",
                            f"热备 4G/5G 加密隧道已就绪（双通道零中断容灾）：{sb_url}",
                            "tunnel",
                        )
                        self._push_endpoints_to_gateway_bg(force=True)
                        if self.settings.beacon_enabled and self._ios_pages_url and self._tunnel_url:
                            threading.Thread(
                                target=self._sync_ios_beacon_worker,
                                args=(self._tunnel_url, self._tunnel_gen),
                                daemon=True,
                            ).start()
            else:
                if sb_started_mono > 0.0 and (now_m - sb_started_mono) >= 18.0:
                    if sb_unready_since == 0.0:
                        self._standby_tunnel_unready_since_mono = now_m
                        sb_unready_since = now_m
                else:
                    self._standby_tunnel_unready_since_mono = 0.0
                    sb_unready_since = 0.0
        else:
            self._standby_tunnel_ready_conns = 0
            self._standby_tunnel_unready_since_mono = 0.0
            sb_unready_since = 0.0

        # Preserve established Quick Tunnel hostname during transient proxy/Edge reconnects (75s grace vs 40s cold start)
        unready_limit_sec = 75.0 if self._tunnel_url else 40.0
        e2e_fail_threshold = 6 if tun_ready else 3
        tun_zombie = tun_alive and (
            (self._tunnel_unready_since_mono > 0.0 and (now_m - self._tunnel_unready_since_mono) >= unready_limit_sec)
            or self._tunnel_e2e_fail_count >= e2e_fail_threshold
        )
        sb_unready_limit_sec = 75.0 if sb_url else 40.0
        sb_zombie = sb_alive and sb_unready_since > 0.0 and (now_m - sb_unready_since) >= sb_unready_limit_sec

        need_srv_heal = (
            self._desired_running
            and not self._busy
            and not srv_alive
            and not self._server_external
            and not self._port_conflict
            and not self._closing
        )
        need_tun_heal = (
            self._desired_running
            and not self._busy
            and not self._port_conflict
            and not self._tunnel_config_error
            and self.settings.web_pwa_enabled
            and self.settings.tunnel_enabled
            and pwa_open
            and ((not tun_alive) or tun_zombie)
            and not self._closing
        )
        need_standby_heal = (
            self._desired_running
            and not self._busy
            and not self._port_conflict
            and not self._tunnel_config_error
            and not self._closing
            and pwa_open
            and self._is_quick_tunnel_mode()
            and tun_alive
            and tun_ready
            and bool(self._tunnel_url)
            and self._tunnel_started_mono > 0.0
            and (now_m - self._tunnel_started_mono) >= 2.0
            and ((not sb_alive) or sb_zombie)
        )

        if (need_srv_heal or need_tun_heal or need_standby_heal) and self._op_lock.acquire(blocking=False):
            try:
                if (
                    self._desired_running
                    and not self._closing
                    and not self._server_external
                    and not self._port_conflict
                    and (self._server_proc is None or self._server_proc.poll() is not None)
                ):
                    now = time.monotonic()
                    self._auto_restart_timestamps = [t for t in self._auto_restart_timestamps if now - t < 120.0]
                    if len(self._auto_restart_timestamps) < 3:
                        self._auto_restart_timestamps.append(now)
                        self._enqueue_log("系统", "检测到核心服务未就绪，正在自动自愈拉起...", "warn")
                        self._launch_server()
                        srv_alive = self._server_proc is not None and self._server_proc.poll() is None

                tun_proc_cur = self._tunnel_proc
                tun_alive_in_lock = tun_proc_cur is not None and tun_proc_cur.poll() is None
                if (
                    self._desired_running
                    and not self._closing
                    and not self._port_conflict
                    and self.settings.web_pwa_enabled
                    and self.settings.tunnel_enabled
                    and pwa_open
                    and ((not tun_alive_in_lock) or tun_zombie)
                ):
                    # 0-second seamless promotion when warm standby quick tunnel is healthy
                    if self._promote_standby_tunnel_locked():
                        tun_alive = self._tunnel_proc is not None and self._tunnel_proc.poll() is None
                        tun_ready = True
                    else:
                        now_t = time.monotonic()
                        cooldown_sec = (
                            0.0
                            if self._tunnel_last_restart_mono == 0.0
                            else min(60.0, 8.0 * (2 ** min(self._tunnel_consecutive_restarts, 3)))
                        )
                        if (now_t - self._tunnel_last_restart_mono) >= cooldown_sec:
                            self._tunnel_last_restart_mono = now_t
                            self._tunnel_consecutive_restarts += 1
                            if tun_alive_in_lock and tun_proc_cur is not None:
                                self._enqueue_log(
                                    "Tunnel",
                                    f"检测到外网隧道假死（readyConnections={self._tunnel_ready_conns}，端到端连续失败={self._tunnel_e2e_fail_count}），正在自动重建隧道...",
                                    "warn",
                                )
                                self._tunnel_gen += 1
                                kill_pid_tree(tun_proc_cur.pid)
                                self._tunnel_proc = None
                                self._tunnel_url = ""
                                self._pending_named_tunnel_url = ""
                            else:
                                self._enqueue_log("Tunnel", "检测到外网加密隧道中断，正在自动重连并同步信标...", "warn")
                            self._launch_tunnel()
                            tun_alive = self._tunnel_proc is not None and self._tunnel_proc.poll() is None
                            tun_ready = False

                sb_proc_cur = getattr(self, "_standby_tunnel_proc", None)
                sb_alive_in_lock = sb_proc_cur is not None and sb_proc_cur.poll() is None
                tun_alive_now = self._tunnel_proc is not None and self._tunnel_proc.poll() is None
                if (
                    self._desired_running
                    and not self._closing
                    and not self._port_conflict
                    and not self._tunnel_config_error
                    and pwa_open
                    and self._is_quick_tunnel_mode()
                    and tun_alive_now
                    and bool(self._tunnel_url)
                    and ((not sb_alive_in_lock) or sb_zombie)
                ):
                    now_sb = time.monotonic()
                    last_sb_restart = float(getattr(self, "_standby_last_restart_mono", 0.0) or 0.0)
                    if last_sb_restart == 0.0 or (now_sb - last_sb_restart) >= 15.0:
                        self._standby_last_restart_mono = now_sb
                        if sb_alive_in_lock and sb_proc_cur is not None:
                            self._standby_tunnel_gen = int(getattr(self, "_standby_tunnel_gen", 0) or 0) + 1
                            kill_pid_tree(sb_proc_cur.pid)
                            self._standby_tunnel_proc = None
                            self._standby_tunnel_url = ""
                            self._standby_tunnel_metrics_port = 0
                            self._standby_tunnel_ready_conns = 0
                            self._standby_tunnel_unready_since_mono = 0.0
                        self._launch_standby_tunnel()
            finally:
                self._op_lock.release()

        self._post_ui(
            lambda p=pwa_open, s=srv_alive, t=tun_alive, r=tun_ready: self._refresh_status_ui(p, s, t, r)
        )

    def _refresh_status_ui(self, pwa_open: bool, srv_alive: bool, tun_alive: bool, tun_ready: bool = False) -> None:
        if self._closing:
            return
        lan_ip = get_lan_ipv4()
        port = self.settings.web_pwa_port

        eco_snapshot = dict(self._ecosystem_health) if pwa_open else {}
        eco_summary = format_ecosystem_status_summary(eco_snapshot if eco_snapshot else None)
        if self._tray is not None:
            self._tray.set_service_running(bool(pwa_open and (srv_alive or self._server_external) and not self._port_conflict))
            self._tray.set_ecosystem_summary(eco_summary)
        self._refresh_engine_detail_label(eco_summary=eco_summary)

        if self._port_conflict:
            self._set_card(
                self.engine_orb_lbl,
                self.engine_status_lbl,
                "red",
                f"端口冲突 · 本地 :{port} 已被其他未知程序占用（已阻止公网隧道映射）",
            )
            self._set_card(self.net_orb_lbl, self.net_status_lbl, "red", "网络与外网隧道已安全阻断")
            return

        if srv_alive and pwa_open:
            self._set_card(
                self.engine_orb_lbl,
                self.engine_status_lbl,
                "green",
                f"在线值守中 · 本地端口 :{port} 已就绪",
            )
        elif self._server_external and pwa_open:
            self._set_card(
                self.engine_orb_lbl,
                self.engine_status_lbl,
                "green",
                f"后台运行中 · 端口 :{port} 已连通（可点『重启并接管』统一管理）",
            )
        elif srv_alive:
            self._set_card(self.engine_orb_lbl, self.engine_status_lbl, "amber", "正在启动 Stayy 核心网关...")
        else:
            self._set_card(self.engine_orb_lbl, self.engine_status_lbl, "red", "服务已停止")

        if pwa_open:
            has_named_token = bool(str(getattr(self.settings, "cloudflare_tunnel_token", "") or "").strip())
            if has_named_token:
                ext_addr = self._tunnel_url if (tun_alive and tun_ready and self._tunnel_url) else ""
            else:
                ext_addr = self.settings.public_base_url or (self._tunnel_url if (tun_alive and tun_ready) else "")

            if self._tunnel_config_error:
                self._set_card(
                    self.net_orb_lbl,
                    self.net_status_lbl,
                    "red",
                    "固定隧道配置错误 · 已阻止启动（局域网仍可用）",
                )
                self.net_detail_lbl.configure(
                    text=f"局域网：http://{lan_ip}:{port}   ·   错误：{self._tunnel_config_error[:62]}"
                )
            elif ext_addr:
                has_standby = bool(self._active_backup_tunnel_urls())
                self._set_card(
                    self.net_orb_lbl,
                    self.net_status_lbl,
                    "green",
                    "三通道全通 · Wi-Fi + 主/备双活加密隧道" if has_standby else "双通道全通 · Wi-Fi 直连 + 安全外网通道",
                )
                self.net_detail_lbl.configure(
                    text=f"局域网：http://{lan_ip}:{port}   ·   外网：{ext_addr}" + (" (+热备)" if has_standby else "")
                )
            elif tun_alive and not tun_ready and self._tunnel_started_mono > 0.0 and (time.monotonic() - self._tunnel_started_mono) >= 12.0:
                self._set_card(
                    self.net_orb_lbl,
                    self.net_status_lbl,
                    "amber",
                    "外网隧道重连中（Edge 连接=0）· Wi-Fi 局域网正常",
                )
                self.net_detail_lbl.configure(
                    text=f"局域网：http://{lan_ip}:{port}   ·   正重连 Cloudflare Edge..."
                )
            elif tun_alive:
                self._set_card(
                    self.net_orb_lbl,
                    self.net_status_lbl,
                    "green",
                    f"Wi-Fi 直连已就绪 (http://{lan_ip}:{port}) · 正在分配隧道...",
                )
            else:
                self._set_card(
                    self.net_orb_lbl,
                    self.net_status_lbl,
                    "green",
                    f"局域网直连已就绪 · http://{lan_ip}:{port}",
                )
                self.net_detail_lbl.configure(text="手机连同一 Wi-Fi（或 Tailscale 私网）扫右侧二维码即可配对")
        else:
            self._set_card(self.net_orb_lbl, self.net_status_lbl, "red", "网络监听未启动")

    def _refresh_engine_detail_label(self, *, eco_summary: str | None = None) -> None:
        if self._closing or not hasattr(self, "engine_detail_lbl"):
            return
        if self._active_model_override:
            model_part = f"当前模型：{self._active_model_override} (额度自动容灾切换)"
        else:
            model_part = f"模型：{self.settings.active_model}"
        eco_part = eco_summary if eco_summary is not None else format_ecosystem_status_summary(dict(self._ecosystem_health))
        segs = [model_part, f"会话：{self._conv_stats_str}"]
        if eco_part:
            segs.append(eco_part)
        self.engine_detail_lbl.configure(text="  ·  ".join(segs))

    def _set_card(self, orb_lbl: tk.Label, lbl: tk.Label, orb_key: str, text: str) -> None:
        orb_img = self._orbs.get(orb_key)
        if orb_img is not None:
            orb_lbl.configure(image=orb_img)
        lbl.configure(text=text)

    def _set_buttons_busy(self, busy: bool) -> None:
        state = tk.DISABLED if busy else tk.NORMAL
        for btn in (self.btn_start, self.btn_restart, self.btn_stop, self.btn_revoke):
            btn.configure(state=state)

    def _run_async(self, fn, *args) -> None:
        def _wrapper() -> None:
            if not self._op_lock.acquire(blocking=False):
                return
            try:
                self._busy = True
                self._post_ui(lambda: self._set_buttons_busy(True))
                fn(*args)
            finally:
                self._busy = False
                self._op_lock.release()
                if not self._closing:
                    self._post_ui(lambda: self._set_buttons_busy(False))
                    self._health_poll_worker(force=True)

        threading.Thread(target=_wrapper, daemon=True).start()

    def _start_all_worker(self, takeover: bool) -> None:
        self._desired_running = True
        if self._keep_awake_var.get():
            set_prevent_system_sleep(True)
        self._auto_restart_timestamps.clear()
        self.settings = load_settings()
        self._refresh_beacon_target_from_settings()
        if self._ios_pages_url and getattr(self, "_beacon_state", "") == "disabled":
            self._beacon_state = "waiting_pages"
        elif not self._ios_pages_url and not self.settings.beacon_enabled:
            self._beacon_state = "disabled"
        self._post_ui(self._render_inline_qr)
        threading.Thread(target=self._refresh_conv_stats_bg, daemon=True).start()

        probe_host = self._local_probe_host()
        exp_host_id = str(getattr(self, "_host_id", "") or "")
        self._port_conflict = False

        if takeover:
            pre_ident = probe_stayy_gateway_identity(
                probe_host,
                self.settings.web_pwa_port,
                timeout=0.6,
                expected_host_id=exp_host_id,
            )
            if pre_ident in {"foreign_stayy", "foreign"}:
                self._port_conflict = True
                self._enqueue_log(
                    "系统",
                    f"端口 {self.settings.web_pwa_port} 已被其他{' Stayy 安装实例' if pre_ident == 'foreign_stayy' else '本地服务'}占用，已拒绝接管以免误杀其他实例。请修改 WEB_PWA_PORT 或先手动停止对应实例。",
                    "err",
                )
                self._post_ui(lambda: self._refresh_status_ui(False, False, False, False))
                return
            self._enqueue_log("系统", "正在平滑重启并接管 Stayy 全部服务...", "sys")
            self._stop_all_internal(include_external=True)
            time.sleep(0.5)
        else:
            self._enqueue_log("系统", "正在启动 Stayy 核心网关...", "sys")

        managed_pids: set[int] = {os.getpid()}
        if self._server_proc and self._server_proc.poll() is None:
            managed_pids.add(self._server_proc.pid)

        ext_srv = find_external_server_processes(
            managed_pids,
            target_port=self.settings.web_pwa_port,
            project_dir=self.settings.project_dir,
        )
        gw_ident = probe_stayy_gateway_identity(
            probe_host,
            self.settings.web_pwa_port,
            timeout=0.6,
            expected_host_id=exp_host_id,
        )
        if gw_ident not in {"stayy", "foreign", "foreign_stayy"} and ext_srv:
            for _ in range(8):
                time.sleep(0.25)
                gw_ident = probe_stayy_gateway_identity(
                    probe_host,
                    self.settings.web_pwa_port,
                    timeout=0.45,
                    expected_host_id=exp_host_id,
                )
                if gw_ident in {"stayy", "foreign", "foreign_stayy"}:
                    break

        if self._server_proc and self._server_proc.poll() is None:
            self._server_external = False
            self._enqueue_log("系统", "Stayy 核心网关已在本窗口运行中。", "sys")
        elif gw_ident == "stayy":
            self._server_external = True
            self._enqueue_log(
                "系统",
                "检测到后台已有通过身份校验的 Stayy 核心进程，已安全复用（点『↻ 重启接管』可加载最新配置）。",
                "sys",
            )
        elif gw_ident == "foreign_stayy":
            self._server_external = False
            self._port_conflict = True
            self._enqueue_log(
                "系统",
                f"实例冲突：本地端口 :{self.settings.web_pwa_port} 正由另一份 Stayy 安装运行（host_id 不匹配），已拒绝误接管，请修改 WEB_PWA_PORT。",
                "err",
            )
            return
        elif gw_ident == "foreign":
            self._server_external = False
            self._port_conflict = True
            self._enqueue_log(
                "系统",
                f"端口冲突：本地端口 :{self.settings.web_pwa_port} 已被其他非 Stayy 程序占用！已中止建立公网隧道，请修改 WEB_PWA_PORT 或关闭占用程序。",
                "err",
            )
            return
        else:
            self._server_external = False
            self._launch_server()
            for _ in range(12):
                time.sleep(0.25)
                gw_ident = probe_stayy_gateway_identity(
                    probe_host,
                    self.settings.web_pwa_port,
                    timeout=0.45,
                    expected_host_id=exp_host_id,
                )
                if gw_ident == "stayy":
                    break
                if self._server_proc is not None and self._server_proc.poll() is not None:
                    break

        if gw_ident == "stayy":
            self._refresh_pair_code_worker()

        if self.settings.web_pwa_enabled and self.settings.tunnel_enabled and gw_ident == "stayy":
            if self._tunnel_proc is None or self._tunnel_proc.poll() is not None:
                self._launch_tunnel()

    def _launch_server(self) -> None:
        venv_python = self.settings.project_dir / ".venv" / "Scripts" / "python.exe"
        py_exe = venv_python if venv_python.is_file() else Path(sys.executable)
        if py_exe.name.lower() == "pythonw.exe":
            candidate = py_exe.with_name("python.exe")
            if candidate.is_file():
                py_exe = candidate

        env = sanitized_subprocess_env()
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUNBUFFERED"] = "1"
        agy_bin = Path(os.environ.get("LOCALAPPDATA", "")) / "agy" / "bin"
        if agy_bin.is_dir():
            env["PATH"] = f"{agy_bin};{env.get('PATH', '')}"

        env_flag_path = self.settings.project_dir / ".env"
        cmd = (
            [str(Path(sys.executable).resolve()), "--run-server", "--env", str(env_flag_path)]
            if IS_FROZEN
            else [str(py_exe), "-X", "utf8", "-u", "-m", "stayy.main", "--env", str(env_flag_path)]
        )
        self._enqueue_log("系统", "正在拉起 Stayy 核心网关服务...", "sys")
        try:
            self._server_proc = subprocess.Popen(
                cmd,
                cwd=str(self.settings.project_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                env=env,
                creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
            )
            threading.Thread(
                target=self._stream_process_output,
                args=(self._server_proc, "Engine", "engine"),
                daemon=True,
            ).start()
        except Exception as exc:
            self._enqueue_log("系统", f"启动核心引擎失败：{exc}", "err")

    def _is_quick_tunnel_mode(self) -> bool:
        return bool(
            getattr(self.settings, "web_pwa_enabled", False)
            and getattr(self.settings, "tunnel_enabled", False)
            and not str(getattr(self.settings, "cloudflare_tunnel_token", "") or "").strip()
            and not str(getattr(self.settings, "public_base_url", "") or "").strip()
        )

    def _active_backup_tunnel_urls(self) -> list[str]:
        sb_proc = getattr(self, "_standby_tunnel_proc", None)
        sb_url = str(getattr(self, "_standby_tunnel_url", "") or "").strip().rstrip("/")
        pri_url = str(getattr(self, "_tunnel_url", "") or "").strip().rstrip("/")
        if sb_proc is not None and sb_proc.poll() is None and sb_url and sb_url != pri_url:
            return [sb_url]
        return []

    def _push_endpoints_to_gateway_bg(self, *, force: bool = False) -> None:
        if getattr(self, "_closing", False) or not hasattr(self, "_admin_request"):
            return
        primary = (
            str(getattr(self.settings, "public_base_url", "") or "").strip().rstrip("/")
            or str(getattr(self, "_tunnel_url", "") or "").strip().rstrip("/")
        )
        backups = self._active_backup_tunnel_urls()
        if not primary and not backups:
            return
        sig = (primary, tuple(backups))
        if not force and getattr(self, "_last_pushed_endpoints_sig", None) == sig:
            return
        pages_u = str(getattr(self, "_ios_pages_url", "") or "").strip()

        def _worker() -> None:
            if getattr(self, "_closing", False):
                return
            res = self._admin_request(
                "POST",
                "/admin/endpoints",
                payload={"tunnel_url": primary, "backup_tunnel_urls": backups, "pages_url": pages_u},
                timeout=1.5,
            )
            if res and res.get("ok"):
                self._last_pushed_endpoints_sig = sig

        threading.Thread(target=_worker, daemon=True).start()

    def _promote_standby_tunnel_locked(self) -> bool:
        """Promote a live, URL-ready warm standby quick tunnel to primary with zero cold-start delay."""
        if not self._is_quick_tunnel_mode():
            return False
        sb_proc = getattr(self, "_standby_tunnel_proc", None)
        sb_url = str(getattr(self, "_standby_tunnel_url", "") or "").strip().rstrip("/")
        if sb_proc is None or sb_proc.poll() is not None or not sb_url:
            return False

        old_proc = getattr(self, "_tunnel_proc", None)
        if old_proc is not None and old_proc is not sb_proc and old_proc.poll() is None:
            kill_pid_tree(old_proc.pid)

        self._tunnel_gen = int(getattr(self, "_tunnel_gen", 0) or 0) + 1
        self._tunnel_proc = sb_proc
        self._tunnel_url = sb_url
        self._pending_named_tunnel_url = ""
        self._tunnel_metrics_port = int(getattr(self, "_standby_tunnel_metrics_port", 0) or 0)
        self._tunnel_started_mono = float(getattr(self, "_standby_tunnel_started_mono", 0.0) or time.monotonic())
        self._tunnel_unready_since_mono = 0.0
        self._tunnel_ready_conns = max(1, int(getattr(self, "_standby_tunnel_ready_conns", 0) or 0))
        self._tunnel_last_e2e_check_mono = 0.0
        self._tunnel_e2e_fail_count = 0
        self._tunnel_consecutive_restarts = 0
        self._tunnel_last_restart_mono = time.monotonic()

        self._standby_tunnel_gen = int(getattr(self, "_standby_tunnel_gen", 0) or 0) + 1
        self._standby_tunnel_proc = None
        self._standby_tunnel_url = ""
        self._standby_tunnel_metrics_port = 0
        self._standby_tunnel_started_mono = 0.0
        self._standby_tunnel_unready_since_mono = 0.0
        self._standby_tunnel_ready_conns = 0
        self._standby_last_restart_mono = time.monotonic()

        if hasattr(self, "_enqueue_log"):
            self._enqueue_log("Tunnel", f"⚡ 主隧道异常，已 0 秒无缝切换至热备加密隧道：{self._tunnel_url}", "tunnel")
        if hasattr(self, "_post_ui") and hasattr(self, "_render_inline_qr"):
            self._post_ui(self._render_inline_qr)
        self._push_endpoints_to_gateway_bg(force=True)
        if getattr(self.settings, "beacon_enabled", False) and getattr(self, "_ios_pages_url", "") and not getattr(self, "_closing", False):
            threading.Thread(
                target=self._sync_ios_beacon_worker,
                args=(self._tunnel_url, self._tunnel_gen),
                daemon=True,
            ).start()
        return True

    def _launch_standby_tunnel(self) -> None:
        if not self._is_quick_tunnel_mode() or getattr(self, "_closing", False):
            return
        cur_sb = getattr(self, "_standby_tunnel_proc", None)
        if cur_sb is not None and cur_sb.poll() is None:
            return
        cf_exe = self.settings.project_dir / "bin" / "cloudflared.exe"
        if not cf_exe.is_file():
            which_cf = shutil.which("cloudflared")
            if which_cf and Path(which_cf).is_file():
                cf_exe = Path(which_cf)
            else:
                return

        self._standby_tunnel_gen = int(getattr(self, "_standby_tunnel_gen", 0) or 0) + 1
        sb_gen = self._standby_tunnel_gen
        metrics_port = _allocate_loopback_port()
        self._standby_tunnel_metrics_port = metrics_port
        self._standby_tunnel_started_mono = time.monotonic()
        self._standby_tunnel_unready_since_mono = 0.0
        self._standby_tunnel_ready_conns = 0
        self._standby_tunnel_url = ""
        try:
            cmd, env, _ = build_cloudflared_launch(
                cf_exe,
                self.settings.web_pwa_port,
                metrics_port,
                local_host=self._local_probe_host(),
            )
            self._standby_tunnel_proc = subprocess.Popen(
                cmd,
                cwd=str(self.settings.project_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                env=env,
                creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
            )
            threading.Thread(
                target=self._stream_process_output,
                args=(self._standby_tunnel_proc, "StandbyTunnel", "tunnel", sb_gen),
                daemon=True,
            ).start()
        except Exception as exc:
            self._standby_tunnel_proc = None
            self._standby_tunnel_url = ""
            self._standby_tunnel_metrics_port = 0
            if hasattr(self, "_enqueue_log"):
                self._enqueue_log("Tunnel", f"拉起热备加密隧道失败（不影响主隧道）：{exc}", "warn")

    def _launch_tunnel(self) -> None:
        ok_cfg, mode_or_err, val_or_err = validate_named_tunnel_config(
            self.settings.cloudflare_tunnel_token,
            self.settings.public_base_url,
        )
        if not ok_cfg:
            safe_err = scrub_secrets_from_text(
                val_or_err,
                [self.settings.cloudflare_tunnel_token, self.settings.web_access_token],
            )
            self._tunnel_config_error = safe_err
            self._enqueue_log("Tunnel", f"✗ {safe_err}", "err")
            return
        self._tunnel_config_error = ""

        cf_exe = self.settings.project_dir / "bin" / "cloudflared.exe"
        if not cf_exe.is_file():
            which_cf = shutil.which("cloudflared")
            if which_cf and Path(which_cf).is_file():
                cf_exe = Path(which_cf)
            else:
                self._enqueue_log("系统", "未检测到 cloudflared.exe，当前可通过同 Wi-Fi 局域网扫码配对。", "warn")
                return

        self._tunnel_gen += 1
        cur_gen = self._tunnel_gen
        metrics_port = _allocate_loopback_port()
        self._tunnel_metrics_port = metrics_port
        self._tunnel_started_mono = time.monotonic()
        self._tunnel_unready_since_mono = 0.0
        self._tunnel_ready_conns = 0
        self._tunnel_last_e2e_check_mono = 0.0
        self._tunnel_e2e_fail_count = 0
        self._tunnel_url = ""
        self._pending_named_tunnel_url = ""
        self._beacon_synced = False
        try:
            cmd, env, pub_hint = build_cloudflared_launch(
                cf_exe,
                self.settings.web_pwa_port,
                metrics_port,
                local_host=self._local_probe_host(),
                tunnel_token=self.settings.cloudflare_tunnel_token,
                public_base_url=self.settings.public_base_url,
            )
        except Exception as exc:
            safe_exc = scrub_secrets_from_text(
                str(exc),
                [self.settings.cloudflare_tunnel_token, self.settings.web_access_token],
            )
            self._tunnel_config_error = safe_exc
            self._enqueue_log("Tunnel", f"✗ 隧道参数校验失败：{safe_exc}", "err")
            self._post_ui(self._render_inline_qr)
            return

        is_named = mode_or_err == "named"
        if is_named and pub_hint:
            self._pending_named_tunnel_url = pub_hint
            self._enqueue_log(
                "Tunnel",
                f"正在建立 Cloudflare Named Tunnel 固定公网隧道 -> {pub_hint}（等待隧道就绪）...",
                "sys",
            )
        else:
            self._enqueue_log("系统", "正在建立全球 4G/5G 加密隧道 (HTTP/2 直连)...", "sys")
        try:
            self._tunnel_proc = subprocess.Popen(
                cmd,
                cwd=str(self.settings.project_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                env=env,
                creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
            )
            threading.Thread(
                target=self._stream_process_output,
                args=(self._tunnel_proc, "Tunnel", "tunnel", cur_gen),
                daemon=True,
            ).start()
            if is_named and pub_hint:
                threading.Thread(target=self._health_poll_worker, daemon=True).start()
        except Exception as exc:
            self._pending_named_tunnel_url = ""
            self._tunnel_url = ""
            safe_exc = scrub_secrets_from_text(
                str(exc),
                [self.settings.cloudflare_tunnel_token, self.settings.web_access_token],
            )
            self._tunnel_config_error = f"启动加密隧道失败：{safe_exc}"
            self._enqueue_log("系统", self._tunnel_config_error, "warn")
            self._post_ui(self._render_inline_qr)

    def _stream_process_output(
        self,
        proc: subprocess.Popen[str],
        source: str,
        default_tag: str,
        tun_gen: int = 0,
    ) -> None:
        assert proc.stdout is not None
        try:
            for raw_line in proc.stdout:
                if self._closing:
                    break
                line = ANSI_RE.sub("", raw_line).rstrip("\r\n")
                line = scrub_secrets_from_text(line, self._collect_log_secrets())
                if not line.strip():
                    continue

                if source == "Tunnel":
                    m_cf = TRYCLOUDFLARE_RE.search(line)
                    if m_cf and tun_gen == self._tunnel_gen and not self._tunnel_url:
                        self._tunnel_url = m_cf.group(0)
                        self._enqueue_log(
                            "Tunnel",
                            f"全球 4G/5G 加密隧道已就绪：{self._tunnel_url}",
                            "tunnel",
                        )
                        self._post_ui(self._render_inline_qr)
                        self._push_endpoints_to_gateway_bg(force=True)
                        threading.Thread(target=self._health_poll_worker, daemon=True).start()
                        threading.Thread(
                            target=self._sync_ios_beacon_worker,
                            args=(self._tunnel_url, tun_gen),
                            daemon=True,
                        ).start()
                    if not self._show_debug:
                        if any(
                            marker in line
                            for marker in (
                                "Unregistered tunnel connection",
                                "Failed to dial",
                                "Unable to establish connection",
                                "connection with edge closed",
                                "ERR ",
                            )
                        ):
                            now_w = time.monotonic()
                            if (now_w - self._tunnel_last_warn_mono) >= 15.0:
                                self._tunnel_last_warn_mono = now_w
                                self._enqueue_log("Tunnel", line, "warn")
                        continue

                if source == "StandbyTunnel":
                    m_sb = TRYCLOUDFLARE_RE.search(line)
                    if (
                        m_sb
                        and tun_gen == int(getattr(self, "_standby_tunnel_gen", 0) or 0)
                        and not getattr(self, "_standby_tunnel_url", "")
                    ):
                        sb_found = m_sb.group(0)
                        if sb_found != self._tunnel_url:
                            self._standby_tunnel_url = sb_found
                            self._enqueue_log(
                                "Tunnel",
                                f"热备 4G/5G 加密隧道已就绪（双通道零中断容灾）：{self._standby_tunnel_url}",
                                "tunnel",
                            )
                            self._push_endpoints_to_gateway_bg(force=True)
                            if self._tunnel_url and self._ios_pages_url and self.settings.beacon_enabled:
                                threading.Thread(
                                    target=self._sync_ios_beacon_worker,
                                    args=(self._tunnel_url, self._tunnel_gen),
                                    daemon=True,
                                ).start()
                    if not self._show_debug:
                        continue

                if source == "Engine" and "auto-switching to " in line:
                    new_m = line.split("auto-switching to ", 1)[1].split()[0].strip()
                    if new_m:
                        self._active_model_override = new_m
                        self._post_ui(self._refresh_engine_detail_label)

                tag = default_tag
                if "[ERROR]" in line or "未找到 agy" in line:
                    tag = "err"
                elif "[WARNING]" in line or "[warn]" in line.lower():
                    tag = "warn"

                self._enqueue_log(source, line, tag)
        except Exception as exc:
            if not self._closing:
                self._enqueue_log("系统", f"{source} 日志流中断：{exc}", "warn")
        finally:
            code = proc.poll()
            if not self._closing and code is not None:
                self._enqueue_log("系统", f"{source} 进程已退出（退出码 {code}）。", "warn")

    def _sync_ios_beacon_worker(self, tunnel_url: str, tun_gen: int = 0) -> None:
        if not self._ios_pages_url or (tun_gen and tun_gen != self._tunnel_gen):
            return
        lock = self._get_beacon_lock()
        with lock:
            if self._closing:
                return
            self._beacon_gen += 1
            my_gen = self._beacon_gen
            snap_token = self.settings.web_access_token
        lan_url = f"http://{get_lan_ipv4()}:{self.settings.web_pwa_port}"
        eff_tunnel = (tunnel_url or "").strip() or lan_url
        meta: dict[str, Any] = {}
        pub_url = str(getattr(self.settings, "public_base_url", "") or "").strip()
        named_url = pub_url if pub_url.startswith("https://") else ""
        backups = self._active_backup_tunnel_urls()
        extra_beacon_kw: dict[str, Any] = {"backup_tunnel_urls": backups} if backups else {}
        ok, state_code, info = publish_ios_pwa_and_beacon(
            self.settings.project_dir,
            access_token=snap_token,
            tunnel_url=eff_tunnel,
            lan_url=lan_url,
            host_id=self._host_id,
            beacon_enabled=self.settings.beacon_enabled,
            explicit_remote=self.settings.beacon_git_remote,
            beacon_branch=self.settings.beacon_branch,
            allow_upstream_protected=self.settings.beacon_allow_upstream,
            verify_live=True,
            runtime_dir=RUNTIME_DIR,
            out_meta=meta,
            tailscale_url=str(getattr(self.settings, "tailscale_https_url", "") or ""),
            named_tunnel_url=named_url,
            host_label=str(getattr(self.settings, "host_label", "") or ""),
            static_dir=self._resolve_beacon_static_dir(),
            **extra_beacon_kw,
        )
        with lock:
            if (
                self._closing
                or my_gen != self._beacon_gen
                or (tun_gen and tun_gen != self._tunnel_gen)
                or snap_token != self.settings.web_access_token
            ):
                return
            self._beacon_state = state_code
            self._beacon_pending_nonce = str(meta.get("pending_nonce") or "")
            if ok:
                self._beacon_synced = True
                self._enqueue_log(
                    "Tunnel",
                    f"✓ 已推送并读回验真用户自建信标 -> {info}",
                    "tunnel",
                )
            else:
                self._beacon_synced = False
                self._enqueue_log("Tunnel", f"信标未就绪 [{state_code}]：{info}", "warn")
                if (
                    state_code == "pages_not_ready"
                    or (state_code == "decrypt_failed" and bool(meta.get("pushed")))
                ) and self._beacon_pending_nonce:
                    self._start_beacon_poll_locked(
                        my_gen,
                        self._ios_pages_url,
                        self._beacon_pending_nonce,
                        snap_token,
                    )
        self._post_ui(self._render_inline_qr)

    def _stop_all_worker(self, include_external: bool) -> None:
        self._desired_running = False
        set_prevent_system_sleep(False)
        self._enqueue_log("系统", "正在停止 Stayy 后台服务...", "sys")
        self._stop_all_internal(include_external=include_external)
        self._active_pair_code = ""
        self._post_ui(self._render_inline_qr)
        self._enqueue_log("系统", "所有 Stayy 服务已安全停止。", "sys")

    def _collect_log_secrets(self) -> list[str]:
        secrets_out: list[str] = [
            str(getattr(self.settings, "cloudflare_tunnel_token", "") or ""),
            str(getattr(self.settings, "web_access_token", "") or ""),
        ]
        try:
            env_file = Path(self.settings.project_dir) / ".env"
            cached_path = getattr(self, "_log_secrets_env_path", None)
            cached_mtime = getattr(self, "_log_secrets_env_mtime_ns", None)
            cached_vals: list[str] | None = getattr(self, "_log_secrets_env_vals", None)
            cur_mtime: int | None = None
            try:
                cur_mtime = env_file.stat().st_mtime_ns if env_file.is_file() else None
            except OSError:
                cur_mtime = None
            if cached_vals is None or cached_path != env_file or cached_mtime != cur_mtime:
                env_vals = dotenv_values(env_file) if cur_mtime is not None else {}
                loaded: list[str] = []
                for k in STAYY_SECRET_ENV_KEYS_TO_STRIP:
                    val = str(env_vals.get(k) or "").strip()
                    if val:
                        loaded.append(val)
                self._log_secrets_env_path = env_file
                self._log_secrets_env_mtime_ns = cur_mtime
                self._log_secrets_env_vals = loaded
                cached_vals = loaded
            secrets_out.extend(cached_vals)
        except Exception:
            pass
        return secrets_out

    def _stop_all_internal(self, include_external: bool) -> None:
        self._ecosystem_health = {}
        self._tunnel_gen += 1
        with self._get_beacon_lock():
            self._beacon_gen += 1
            self._beacon_synced = False
        if self._tunnel_proc and self._tunnel_proc.poll() is None:
            kill_pid_tree(self._tunnel_proc.pid)
        self._tunnel_proc = None
        self._tunnel_url = ""
        self._pending_named_tunnel_url = ""
        self._tunnel_config_error = ""
        self._tunnel_metrics_port = 0
        self._tunnel_started_mono = 0.0
        self._tunnel_ready_conns = 0
        self._tunnel_unready_since_mono = 0.0
        self._tunnel_e2e_fail_count = 0
        self._standby_tunnel_gen = int(getattr(self, "_standby_tunnel_gen", 0) or 0) + 1
        sb_proc = getattr(self, "_standby_tunnel_proc", None)
        if sb_proc is not None and sb_proc.poll() is None:
            kill_pid_tree(sb_proc.pid)
        self._standby_tunnel_proc = None
        self._standby_tunnel_url = ""
        self._standby_tunnel_metrics_port = 0
        self._standby_tunnel_started_mono = 0.0
        self._standby_tunnel_unready_since_mono = 0.0
        self._standby_tunnel_ready_conns = 0
        self._last_pushed_endpoints_sig = ("", ())
        self._beacon_synced = False

        if self._server_proc and self._server_proc.poll() is None:
            try:
                self._admin_request("POST", "/admin/shutdown", timeout=0.8)
            except Exception:
                pass
            try:
                self._server_proc.wait(timeout=3.5)
            except Exception:
                pass
            if self._server_proc.poll() is None:
                kill_pid_tree(self._server_proc.pid)
        self._server_proc = None
        self._server_external = False
        self._port_conflict = False

        if include_external:
            for pid in find_external_server_processes(
                {os.getpid()},
                target_port=self.settings.web_pwa_port,
                project_dir=self.settings.project_dir,
            ):
                kill_pid_tree(pid)

    def _open_config_folder(self) -> None:
        try:
            os.startfile(str(self.settings.project_dir))  # type: ignore[attr-defined]
        except Exception as exc:
            self._enqueue_log("系统", f"打开目录失败：{exc}", "err")

    def _clean_cache_async(self) -> None:
        def _worker() -> None:
            targets = discover_default_cache_targets(self.settings.project_dir)
            rep = run_safe_cache_cleanup(targets, force_all_expired_zero=True)
            self._enqueue_log("系统", rep.format_human(), "sys")

        threading.Thread(target=_worker, daemon=True).start()

    def _clear_logs(self) -> None:
        self.log_text.configure(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        self.log_text.configure(state=tk.DISABLED)

    def _has_running_managed_services(self) -> bool:
        srv_alive = self._server_proc is not None and self._server_proc.poll() is None
        tun_alive = self._tunnel_proc is not None and self._tunnel_proc.poll() is None
        sb_proc = getattr(self, "_standby_tunnel_proc", None)
        sb_alive = sb_proc is not None and sb_proc.poll() is None
        return srv_alive or tun_alive or sb_alive

    def _init_tray(self) -> None:
        if self._tray is not None or not WindowsTrayController.is_supported():
            return
        host_lbl = str(getattr(self.settings, "host_label", "") or "").strip() or "Stayy"
        try:
            ctrl = WindowsTrayController(
                host_label=host_lbl,
                tooltip=f"{APP_TITLE} ({host_lbl}) — 桌面控制中心",
                on_show=lambda: self._post_ui(self._restore_from_tray),
                on_exit=lambda: self._post_ui(self._exit_from_tray),
                icon_path=ICON_PATH if ICON_PATH.is_file() else None,
            )
            if ctrl.start():
                self._tray = ctrl
        except Exception:
            self._tray = None

    def _minimize_to_tray(self) -> None:
        if self._tray is not None and getattr(self._tray, "_active", False):
            self.root.withdraw()
        else:
            self.root.iconify()

    def _restore_from_tray(self) -> None:
        if self._closing:
            return
        try:
            self.root.deiconify()
            if self.root.state() == "iconic":
                self.root.state("normal")
            self.root.lift()
            self.root.focus_force()
        except Exception:
            pass

    def _begin_shutdown(self) -> None:
        self._desired_running = False
        self._closing = True
        self._shutdown_done = False
        try:
            self.root.withdraw()
        except Exception:
            pass
        shutdown_deadline = time.monotonic() + 6.0

        def _shutdown_bg() -> None:
            try:
                if self._tray is not None:
                    self._tray.stop()
                self._stop_all_internal(include_external=False)
            finally:
                self._shutdown_done = True

        def _poll_shutdown() -> None:
            if self._shutdown_done or time.monotonic() >= shutdown_deadline:
                try:
                    self.root.quit()
                except Exception:
                    pass
                return
            self.root.after(60, _poll_shutdown)

        threading.Thread(target=_shutdown_bg, daemon=True).start()
        self.root.after(60, _poll_shutdown)

    def _exit_from_tray(self) -> None:
        if self._closing:
            return
        self._begin_shutdown()

    def _on_close_requested(self) -> None:
        if self._has_running_managed_services():
            choice = messagebox.askyesnocancel(
                "关闭 Stayy",
                "Stayy 当前正在运行中。\n\n"
                "• 点击「是」：停止后台服务并彻底退出\n"
                "• 点击「否」：最小化到系统托盘，继续安静值守\n"
                "• 点击「取消」：返回窗口",
                parent=self.root,
            )
            if choice is None:
                return
            if choice is False:
                self._minimize_to_tray()
                return

            self._begin_shutdown()
            return

        self._closing = True
        if self._tray is not None:
            self._tray.stop()
        self._stop_all_internal(include_external=False)
        self.root.destroy()


def main() -> None:
    if "--run-server" in sys.argv[1:]:
        server_argv = [arg for arg in sys.argv[1:] if arg != "--run-server"]
        from .main import main as server_main

        server_main(server_argv)
        return

    enable_high_dpi()
    set_windows_app_id()

    mutex_handle = acquire_single_instance_mutex()
    if mutex_handle is None:
        return

    try:
        start_minimized = "--minimized" in sys.argv
        root: tk.Tk | None = None
        try:
            settings = load_settings()
            root = tk.Tk()
            LauncherApp(root, settings, start_minimized=start_minimized)
            root.mainloop()
        finally:
            try:
                _KEEP_AWAKE_CONTROLLER.shutdown()
            except Exception:
                pass
            if root is not None:
                try:
                    root.destroy()
                except Exception:
                    pass
    finally:
        close_mutex_handle(mutex_handle)


if __name__ == "__main__":
    main()
