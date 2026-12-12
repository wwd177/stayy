"""Platform, Win32 glass/mutex/keep-awake, settings, and tunnel/gateway probe helpers for Stayy Launcher."""

from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes
import json
import math
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dotenv import dotenv_values

from .tunnel_utils import format_http_host, resolve_local_probe_host, sanitized_subprocess_env
from .web_pwa import ensure_web_access_token


def _ln_attr(name: str, default: Any) -> Any:
    """Resolve optional monkeypatch overrides applied onto `stayy.launcher` by tests."""
    mod = sys.modules.get("stayy.launcher")
    if mod is not None and hasattr(mod, name):
        return getattr(mod, name)
    return default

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
    k32 = _ln_attr("_KERNEL32_LAST_ERR", _KERNEL32_LAST_ERR)
    if k32 is None:
        _setup_win32_prototypes()
        k32 = _ln_attr("_KERNEL32_LAST_ERR", _KERNEL32_LAST_ERR)
    ct = _ln_attr("ctypes", ctypes)
    u32 = ct.windll.user32
    ct.set_last_error(0)
    handle = k32.CreateMutexW(None, False, mutex_name)
    last_err = int(ct.get_last_error())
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
            k32 = _ln_attr("_KERNEL32_LAST_ERR", _KERNEL32_LAST_ERR) or ctypes.windll.kernel32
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
    stayy_frontend_v2: bool = True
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
    stayy_frontend_v2 = _bool_env(env_data.get("STAYY_FRONTEND_V2"), True)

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

