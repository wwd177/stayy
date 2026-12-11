"""Desktop capture, secure media validation, and workspace/Git inspection utilities for Stayy."""

from __future__ import annotations

import base64
import codecs
import contextlib
import hashlib
import json
import logging
import math
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .monitors import (
    MonitorRect,
    MonitorTopology,
    enumerate_monitors,
    is_point_in_any_monitor,
    map_cursor_to_ratio,
    map_ratio_to_screen_xy,
    validate_input_target,
)
from .tunnel_utils import sanitized_stayy_subprocess_env, sanitized_subprocess_env

logger = logging.getLogger(__name__)
_DESKTOP_UIA_LOCK = threading.Lock()
_ACTIVE_INPUT_GUARD_TLS = threading.local()
_GDIP_LOCK = threading.Lock()
_IDE_ACTION_LOCK = threading.Lock()
_IDE_ACTION_TOKENS: dict[str, dict[str, Any]] = {}


@contextlib.contextmanager
def desktop_input_authorization_scope(guard: Callable[[], bool]):
    """Bind a thread-local authorization predicate rechecked inside `_DESKTOP_UIA_LOCK` before dispatch."""
    prev = getattr(_ACTIVE_INPUT_GUARD_TLS, "guard", None)
    _ACTIVE_INPUT_GUARD_TLS.guard = guard
    _ACTIVE_INPUT_GUARD_TLS.last_clicks_completed = 0
    try:
        yield
    finally:
        if prev is None:
            if hasattr(_ACTIVE_INPUT_GUARD_TLS, "guard"):
                delattr(_ACTIVE_INPUT_GUARD_TLS, "guard")
        else:
            _ACTIVE_INPUT_GUARD_TLS.guard = prev


def sync_desktop_input_barrier() -> None:
    """Drain any in-flight critical section holding `_DESKTOP_UIA_LOCK` before returning from revocation."""
    with _DESKTOP_UIA_LOCK:
        pass


def get_last_desktop_input_clicks() -> int:
    """Read and clear physical mouse clicks committed on this thread so thread-pool workers never leak counts."""
    val = int(getattr(_ACTIVE_INPUT_GUARD_TLS, "last_clicks_completed", 0) or 0)
    _ACTIVE_INPUT_GUARD_TLS.last_clicks_completed = 0
    return val

THOUGHT_TAG_RE = re.compile(
    r"<(?:thought|thinking|analysis)\b[^>]*>.*?</(?:thought|thinking|analysis)>",
    re.IGNORECASE | re.DOTALL,
)
SEND_IMAGE_RE = re.compile(r"\[SEND_IMAGE:\s*[\"']?([^\]\"'\r\n]+?)[\"']?\s*\]", re.IGNORECASE)
SEND_FILE_RE = re.compile(r"\[SEND_FILE:\s*[\"']?([^\]\"'\r\n]+?)[\"']?\s*\]", re.IGNORECASE)

_PROJECT_ROOT = (
    Path(sys.executable).resolve().parent
    if getattr(sys, "frozen", False)
    else Path(__file__).resolve().parents[2]
)
PROJECT_INBOX_DIR = _PROJECT_ROOT / "inbox"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

ALLOWED_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"}
MAX_SEND_IMAGE_BYTES = 20 * 1024 * 1024
MAX_SEND_FILE_BYTES = 100 * 1024 * 1024
SENSITIVE_FILENAMES = {
    ".env",
    ".env.local",
    ".env.production",
    "agents.local.json",
    "admin.json",
    "beacon_state.json",
    "auth_state.json",
    ".auth_epoch_hwm",
    ".auth_state.initialized",
    ".auth_rotation_pending",
    "audit.jsonl",
    ".continuation_map.json",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "auth.json",
    "passkey.json",
    "cookies.sqlite",
    "credentials.json",
}
SENSITIVE_KEY_SUFFIXES = {".pem", ".key", ".p12", ".pfx"}


def is_sensitive_path(path_or_rel: Path | str) -> bool:
    """Return True when filename, parent dir, or suffix matches credentials, private keys, or Stayy runtime secrets."""
    p = Path(str(path_or_rel))
    if any(part.strip().lower() in {".runtime", ".git"} for part in p.parts):
        return True
    name_low = p.name.strip().lower()
    if not name_low:
        return False
    if name_low in SENSITIVE_FILENAMES or name_low.startswith(".env"):
        return True
    return Path(name_low).suffix in SENSITIVE_KEY_SUFFIXES

HIDDEN_DIR_SKIP = {
    ".git",
    ".runtime",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
}

MODEL_ALIASES: dict[str, str] = {
    "fast": "claude-sonnet-5-5-low",
    "balanced": "claude-sonnet-5-5-medium",
    "smart": "claude-opus-5-5-medium",
    "opus": "claude-opus-5-5-medium",
    "sonnet": "claude-sonnet-5-5-medium",
    "gemini": "gemini-4-neon-medium",
    "flash": "gemini-3.8-flash-medium",
}


def sanitize_filename(name: str) -> str:
    """Keep a safe basename without path traversal characters."""
    base = Path(name or "file.bin").name
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", base).strip(" .")
    return (cleaned or "file.bin")[:120]


def is_safe_outbound_file(path: Path, *, image_only: bool = False) -> bool:
    """Block sensitive credential files and enforce extension / size limits."""
    try:
        resolved = path.resolve()
        if not resolved.is_file():
            return False
        name_low = resolved.name.lower()
        if is_sensitive_path(resolved):
            logger.warning("Blocked sending sensitive file: %s", resolved)
            return False
        size = resolved.stat().st_size
        if image_only:
            if resolved.suffix.lower() not in ALLOWED_IMAGE_EXTS:
                return False
            return 0 < size <= MAX_SEND_IMAGE_BYTES
        return 0 < size <= MAX_SEND_FILE_BYTES
    except OSError:
        return False


def prune_inbox(inbox_dir: Path, keep: int = 35, prefix_only: str = "") -> None:
    if not inbox_dir.is_dir():
        return
    files = sorted(
        (
            p
            for p in inbox_dir.iterdir()
            if p.is_file() and (not prefix_only or p.name.startswith(prefix_only))
        ),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for old in files[keep:]:
        try:
            old.unlink()
        except OSError:
            pass


_WIN32_DPI_READY = False
_JPEG_ENCODER_CLSID_BYTES: bytes | None = None


def _ensure_win32_dpi_aware() -> None:
    global _WIN32_DPI_READY
    if _WIN32_DPI_READY or sys.platform != "win32":
        return
    _WIN32_DPI_READY = True
    try:
        import ctypes

        user32 = ctypes.windll.user32
        # Try Per-Monitor V2 DPI Awareness (-4) first, fallback to system DPI aware
        try:
            user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
        except Exception:
            user32.SetProcessDPIAware()
    except Exception:
        pass


def get_desktop_cursor_ratio(rect: MonitorRect | None = None) -> dict[str, Any]:
    """Return current Windows physical cursor position normalized to `rect` (or VirtualScreen `[0.0, 1.0]`)."""
    if sys.platform != "win32":
        if rect is not None:
            return {
                "x_ratio": 0.5,
                "y_ratio": 0.5,
                "screen_w": rect.width,
                "screen_h": rect.height,
                "monitor_id": rect.id,
                "monitor_device": rect.device_name,
                "rect_sig": rect.rect_sig,
                "in_bounds": True,
            }
        return {"x_ratio": 0.5, "y_ratio": 0.5, "screen_w": 1920, "screen_h": 1080}
    _ensure_win32_dpi_aware()
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        pt = wintypes.POINT()
        if rect is not None:
            if user32.GetCursorPos(ctypes.byref(pt)):
                return map_cursor_to_ratio(int(pt.x), int(pt.y), rect)
            return {
                "x_ratio": 0.5,
                "y_ratio": 0.5,
                "screen_w": rect.width,
                "screen_h": rect.height,
                "monitor_id": rect.id,
                "monitor_device": rect.device_name,
                "rect_sig": rect.rect_sig,
                "in_bounds": False,
            }
        vx = int(user32.GetSystemMetrics(76))
        vy = int(user32.GetSystemMetrics(77))
        vw = max(1, int(user32.GetSystemMetrics(78)))
        vh = max(1, int(user32.GetSystemMetrics(79)))
        if user32.GetCursorPos(ctypes.byref(pt)):
            xr = max(0.0, min(1.0, (pt.x - vx) / max(1, vw - 1)))
            yr = max(0.0, min(1.0, (pt.y - vy) / max(1, vh - 1)))
            return {"x_ratio": round(xr, 5), "y_ratio": round(yr, 5), "screen_w": vw, "screen_h": vh}
        return {"x_ratio": 0.5, "y_ratio": 0.5, "screen_w": vw, "screen_h": vh}
    except Exception:
        if rect is not None:
            return {
                "x_ratio": 0.5,
                "y_ratio": 0.5,
                "screen_w": rect.width,
                "screen_h": rect.height,
                "monitor_id": rect.id,
                "monitor_device": rect.device_name,
                "rect_sig": rect.rect_sig,
                "in_bounds": False,
            }
        return {"x_ratio": 0.5, "y_ratio": 0.5, "screen_w": 1920, "screen_h": 1080}


def _capture_desktop_gdiplus_fast(
    dest: Path, max_width: int, quality: int, *, rect: MonitorRect | None = None
) -> bool:
    """Serialize Win32 GDI/GDI+ desktop capture across threads."""
    if sys.platform != "win32":
        return False
    with _GDIP_LOCK:
        return _capture_desktop_gdiplus_fast_locked(dest, max_width, quality, rect=rect)


def _capture_desktop_gdiplus_fast_locked(
    dest: Path, max_width: int, quality: int, *, rect: MonitorRect | None = None
) -> bool:
    """Fast ~35ms pure-ctypes Win32 GDI + GDI+ JPEG screen capture with hardware cursor stamped at exact hotspot."""
    if sys.platform != "win32":
        return False
    _ensure_win32_dpi_aware()
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
    gdiplus = ctypes.WinDLL("gdiplus", use_last_error=True)

    # Explicit 64-bit Win32 handle types so HBITMAP / HDC / HCURSOR / GpBitmap pointers > 0x7FFFFFFF are NEVER truncated!
    user32.GetSystemMetrics.argtypes = [ctypes.c_int]
    user32.GetSystemMetrics.restype = ctypes.c_int
    user32.GetDC.argtypes = [wintypes.HWND]
    user32.GetDC.restype = wintypes.HDC
    user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
    user32.ReleaseDC.restype = ctypes.c_int
    user32.GetCursorInfo.argtypes = [ctypes.c_void_p]
    user32.GetCursorInfo.restype = wintypes.BOOL
    user32.GetIconInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    user32.GetIconInfo.restype = wintypes.BOOL
    user32.DrawIconEx.argtypes = [
        wintypes.HDC, ctypes.c_int, ctypes.c_int, wintypes.HANDLE,
        ctypes.c_int, ctypes.c_int, wintypes.UINT, wintypes.HBRUSH, wintypes.UINT,
    ]
    user32.DrawIconEx.restype = wintypes.BOOL

    gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
    gdi32.CreateCompatibleDC.restype = wintypes.HDC
    gdi32.CreateCompatibleBitmap.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int]
    gdi32.CreateCompatibleBitmap.restype = wintypes.HBITMAP
    gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
    gdi32.SelectObject.restype = wintypes.HGDIOBJ
    gdi32.BitBlt.argtypes = [
        wintypes.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HDC, ctypes.c_int, ctypes.c_int, wintypes.DWORD,
    ]
    gdi32.BitBlt.restype = wintypes.BOOL
    gdi32.StretchBlt.argtypes = [
        wintypes.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.DWORD,
    ]
    gdi32.StretchBlt.restype = wintypes.BOOL
    gdi32.SetStretchBltMode.argtypes = [wintypes.HDC, ctypes.c_int]
    gdi32.SetBrushOrgEx.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    gdi32.DeleteObject.restype = wintypes.BOOL
    gdi32.DeleteDC.argtypes = [wintypes.HDC]
    gdi32.DeleteDC.restype = wintypes.BOOL
    gdi32.CreateDIBSection.argtypes = [
        wintypes.HDC,
        ctypes.c_void_p,
        wintypes.UINT,
        ctypes.POINTER(ctypes.c_void_p),
        wintypes.HANDLE,
        wintypes.DWORD,
    ]
    gdi32.CreateDIBSection.restype = wintypes.HBITMAP

    gdiplus.GdiplusStartup.argtypes = [ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_void_p]
    gdiplus.GdiplusShutdown.argtypes = [ctypes.c_size_t]
    gdiplus.GdipCreateBitmapFromScan0.argtypes = [
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    gdiplus.GdipSaveImageToFile.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_void_p]
    gdiplus.GdipDisposeImage.argtypes = [ctypes.c_void_p]

    class BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [
            ("biSize", wintypes.DWORD),
            ("biWidth", wintypes.LONG),
            ("biHeight", wintypes.LONG),
            ("biPlanes", wintypes.WORD),
            ("biBitCount", wintypes.WORD),
            ("biCompression", wintypes.DWORD),
            ("biSizeImage", wintypes.DWORD),
            ("biXPelsPerMeter", wintypes.LONG),
            ("biYPelsPerMeter", wintypes.LONG),
            ("biClrUsed", wintypes.DWORD),
            ("biClrImportant", wintypes.DWORD),
        ]

    class CURSORINFO(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("flags", wintypes.DWORD),
            ("hCursor", wintypes.HANDLE),
            ("ptScreenPos", wintypes.POINT),
        ]

    class ICONINFO(ctypes.Structure):
        _fields_ = [
            ("fIcon", wintypes.BOOL),
            ("xHotspot", wintypes.DWORD),
            ("yHotspot", wintypes.DWORD),
            ("hbmMask", wintypes.HBITMAP),
            ("hbmColor", wintypes.HBITMAP),
        ]

    class GdiplusStartupInput(ctypes.Structure):
        _fields_ = [
            ("GdiplusVersion", ctypes.c_uint32),
            ("DebugEventCallback", ctypes.c_void_p),
            ("SuppressBackgroundThread", wintypes.BOOL),
            ("SuppressExternalCodecs", wintypes.BOOL),
        ]

    class EncoderParameter(ctypes.Structure):
        _fields_ = [
            ("Guid", ctypes.c_byte * 16),
            ("NumberOfValues", ctypes.c_ulong),
            ("Type", ctypes.c_ulong),
            ("Value", ctypes.c_void_p),
        ]

    class EncoderParameters(ctypes.Structure):
        _fields_ = [
            ("Count", ctypes.c_uint),
            ("Parameter", EncoderParameter * 1),
        ]

    if rect is not None:
        vx = int(rect.left)
        vy = int(rect.top)
        vw = max(1, int(rect.width))
        vh = max(1, int(rect.height))
    else:
        vx = int(user32.GetSystemMetrics(76))
        vy = int(user32.GetSystemMetrics(77))
        vw = int(user32.GetSystemMetrics(78))
        vh = int(user32.GetSystemMetrics(79))
    if vw <= 0 or vh <= 0:
        return False

    target_w = min(vw, max(320, int(max_width)))
    target_h = max(180, int(round(vh * (target_w / float(vw)))))

    hdc_screen = user32.GetDC(0)
    if not hdc_screen:
        return False
    hdc_src = 0
    hbmp_src = 0
    old_src = 0
    hdc_dst = 0
    hbmp_dst = 0
    old_dst = 0
    gdip_token = ctypes.c_size_t(0)
    gp_bitmap = ctypes.c_void_p(0)

    try:
        hdc_src = gdi32.CreateCompatibleDC(hdc_screen)
        hbmp_src = gdi32.CreateCompatibleBitmap(hdc_screen, vw, vh)
        if not hdc_src or not hbmp_src:
            return False
        old_src = gdi32.SelectObject(hdc_src, hbmp_src)
        # SRCCOPY (0x00CC0020) | CAPTUREBLT (0x40000000)
        if not gdi32.BitBlt(hdc_src, 0, 0, vw, vh, hdc_screen, vx, vy, 0x40CC0020):
            return False

        # Stamp hardware mouse cursor onto `hdc_src` with hotspot compensation so mobile user sees real PC pointer!
        ci = CURSORINFO()
        ci.cbSize = ctypes.sizeof(CURSORINFO)
        if user32.GetCursorInfo(ctypes.byref(ci)) and (ci.flags & 0x00000001) and ci.hCursor:
            hx, hy = 0, 0
            ii = ICONINFO()
            if user32.GetIconInfo(ci.hCursor, ctypes.byref(ii)):
                hx = int(ii.xHotspot)
                hy = int(ii.yHotspot)
                if ii.hbmMask:
                    gdi32.DeleteObject(ii.hbmMask)
                if ii.hbmColor:
                    gdi32.DeleteObject(ii.hbmColor)
            cx = int(ci.ptScreenPos.x - vx - hx)
            cy = int(ci.ptScreenPos.y - vy - hy)
            if -64 <= cx < vw + 64 and -64 <= cy < vh + 64:
                user32.DrawIconEx(
                    hdc_src,
                    cx,
                    cy,
                    ci.hCursor,
                    0,
                    0,
                    0,
                    0,
                    0x0003,  # DI_NORMAL
                )

        # Render into a top-down 32-bit RGB DIB section and wrap its raw pixel buffer via `GdipCreateBitmapFromScan0`
        # (PixelFormat32bppRGB = 0x0022009, completely compliant with GDI+ memory contract!)
        hdc_dst = gdi32.CreateCompatibleDC(hdc_screen)
        if not hdc_dst:
            return False
        bmi = BITMAPINFOHEADER()
        bmi.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        bmi.biWidth = target_w
        bmi.biHeight = -target_h  # Top-down scanlines
        bmi.biPlanes = 1
        bmi.biBitCount = 32
        bmi.biCompression = 0  # BI_RGB
        bits_ptr = ctypes.c_void_p(0)
        hbmp_dst = gdi32.CreateDIBSection(hdc_screen, ctypes.byref(bmi), 0, ctypes.byref(bits_ptr), None, 0)
        if not hbmp_dst or not bits_ptr.value:
            return False
        old_dst = gdi32.SelectObject(hdc_dst, hbmp_dst)
        if target_w < vw:
            gdi32.SetStretchBltMode(hdc_dst, 4)  # HALFTONE crisp downscale
            gdi32.SetBrushOrgEx(hdc_dst, 0, 0, None)
            if not gdi32.StretchBlt(hdc_dst, 0, 0, target_w, target_h, hdc_src, 0, 0, vw, vh, 0x00CC0020):
                return False
        else:
            if not gdi32.BitBlt(hdc_dst, 0, 0, target_w, target_h, hdc_src, 0, 0, 0x00CC0020):
                return False
        gdi32.GdiFlush()

        startup_in = GdiplusStartupInput(1, None, False, False)
        if gdiplus.GdiplusStartup(ctypes.byref(gdip_token), ctypes.byref(startup_in), None) != 0:
            return False

        stride = target_w * 4
        # PixelFormat32bppRGB = 0x00022009 (ignores GDI's zeroed alpha byte!)
        if gdiplus.GdipCreateBitmapFromScan0(
            target_w, target_h, stride, 0x00022009, bits_ptr, ctypes.byref(gp_bitmap)
        ) != 0 or not gp_bitmap:
            return False

        # Standard Windows GDI+ Built-in JPEG Encoder CLSID: {557CF401-1A04-11D3-9A73-0000F81EF32E}
        jpeg_clsid = uuid.UUID("{557cf401-1a04-11d3-9a73-0000f81ef32e}").bytes_le
        # EncoderQuality GUID: {1D5BE4B5-FA4A-452D-9CDD-5DB35105E7EB}
        qual_guid = uuid.UUID("{1d5be4b5-fa4a-452d-9cdd-5db35105e7eb}").bytes_le

        q_val = ctypes.c_ulong(max(30, min(95, int(quality))))
        enc_params = EncoderParameters()
        enc_params.Count = 1
        enc_params.Parameter[0].Guid = (ctypes.c_byte * 16).from_buffer_copy(qual_guid)
        enc_params.Parameter[0].NumberOfValues = 1
        enc_params.Parameter[0].Type = 4  # EncoderParameterValueTypeLong
        enc_params.Parameter[0].Value = ctypes.cast(ctypes.pointer(q_val), ctypes.c_void_p)

        clsid_buf = (ctypes.c_byte * 16).from_buffer_copy(jpeg_clsid)
        status = gdiplus.GdipSaveImageToFile(
            gp_bitmap,
            ctypes.c_wchar_p(str(dest)),
            ctypes.byref(clsid_buf),
            ctypes.byref(enc_params),
        )
        return status == 0 and dest.is_file() and dest.stat().st_size > 0
    except Exception as exc:
        logger.debug("Fast GDI+ capture fallback triggered: %s", exc)
        return False
    finally:
        if gp_bitmap:
            gdiplus.GdipDisposeImage(gp_bitmap)
        if gdip_token.value:
            gdiplus.GdiplusShutdown(gdip_token)
        if old_dst and hdc_dst:
            gdi32.SelectObject(hdc_dst, old_dst)
        if hbmp_dst:
            gdi32.DeleteObject(hbmp_dst)
        if hdc_dst:
            gdi32.DeleteDC(hdc_dst)
        if old_src and hdc_src:
            gdi32.SelectObject(hdc_src, old_src)
        if hbmp_src:
            gdi32.DeleteObject(hbmp_src)
        if hdc_src:
            gdi32.DeleteDC(hdc_src)
        if hdc_screen:
            user32.ReleaseDC(0, hdc_screen)


def capture_desktop_fast_jpeg_sync(
    inbox_dir: Path,
    max_width: int = 1600,
    quality: int = 80,
    *,
    rect: MonitorRect | None = None,
) -> Path:
    """Capture a scaled, crisp JPEG desktop frame (~100-180 KB) with live cursor in ~35ms."""
    preview_dir = inbox_dir / "previews"
    preview_dir.mkdir(parents=True, exist_ok=True)
    dest = preview_dir / f"preview_{int(time.time() * 1000)}_{uuid.uuid4().hex[:5]}.jpg"

    if rect is None or rect.id == "all":
        gdip_ok = _capture_desktop_gdiplus_fast(dest, max_width=max_width, quality=quality)
    else:
        gdip_ok = _capture_desktop_gdiplus_fast(dest, max_width=max_width, quality=quality, rect=rect)
    if gdip_ok:
        prune_inbox(preview_dir, keep=28, prefix_only="preview_")
        return dest

    if rect is not None:
        ps_bounds = (
            f"$bounds = New-Object System.Drawing.Rectangle ({int(rect.left)}, {int(rect.top)}, "
            f"{max(1, int(rect.width))}, {max(1, int(rect.height))})"
        )
    else:
        ps_bounds = "$bounds = [System.Windows.Forms.SystemInformation]::VirtualScreen"

    ps_script = f"""
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class DpiHelper {{
    [DllImport("user32.dll")]
    public static extern bool SetProcessDPIAware();
}}
"@
[DpiHelper]::SetProcessDPIAware() | Out-Null
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
{ps_bounds}
$srcBmp = New-Object System.Drawing.Bitmap $bounds.Width, $bounds.Height
$srcGfx = [System.Drawing.Graphics]::FromImage($srcBmp)
$srcGfx.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
$srcGfx.Dispose()

$targetW = [Math]::Min($bounds.Width, {int(max_width)})
$targetH = [int]([Math]::Round($bounds.Height * ($targetW / [double]$bounds.Width)))
if ($targetW -lt $bounds.Width) {{
    $outBmp = New-Object System.Drawing.Bitmap $targetW, $targetH
    $outGfx = [System.Drawing.Graphics]::FromImage($outBmp)
    $outGfx.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $outGfx.DrawImage($srcBmp, 0, 0, $targetW, $targetH)
    $outGfx.Dispose()
    $srcBmp.Dispose()
}} else {{
    $outBmp = $srcBmp
}}

$codec = [System.Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object {{ $_.MimeType -eq 'image/jpeg' }} | Select-Object -First 1
$ep = New-Object System.Drawing.Imaging.EncoderParameters 1
$ep.Param[0] = New-Object System.Drawing.Imaging.EncoderParameter ([System.Drawing.Imaging.Encoder]::Quality, [long]{int(quality)})
$outBmp.Save('{str(dest).replace("'", "''")}', $codec, $ep)
$ep.Dispose()
$outBmp.Dispose()
"""
    subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            ps_script,
        ],
        env=sanitized_subprocess_env(),
        check=True,
        capture_output=True,
        timeout=15,
        creationflags=CREATE_NO_WINDOW if sys.platform == "win32" else 0,
    )
    prune_inbox(preview_dir, keep=28, prefix_only="preview_")
    return dest


def _resolve_inside_workspace(workspace: Path, rel_path: str) -> Path | None:
    """Resolve a relative path strictly inside `workspace`, preventing path traversal."""
    try:
        ws_root = workspace.resolve()
        clean_rel = (rel_path or "").strip().lstrip("/\\")
        target = (ws_root / clean_rel).resolve() if clean_rel else ws_root
        if target != ws_root and ws_root not in target.parents:
            return None
        return target
    except OSError:
        return None


_READONLY_GIT_EXTRA_STRIP_ENV_KEYS: tuple[str, ...] = (
    "GIT_EXEC_PATH",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "GIT_EDITOR",
    "VISUAL",
    "EDITOR",
    "GIT_PAGER",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_EXTERNAL_DIFF",
)


def _safe_readonly_git_env() -> dict[str, str]:
    env = sanitized_stayy_subprocess_env(extra_strip=_READONLY_GIT_EXTRA_STRIP_ENV_KEYS)
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _build_readonly_git_argv(*subargs: str) -> list[str]:
    return [
        "git",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "diff.external=",
        "-c",
        "core.pager=cat",
        "-c",
        "credential.helper=",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.mnemonicPrefix=false",
        *subargs,
    ]


def _unescape_git_c_quoted(token: str) -> str | None:
    if len(token) < 2 or not (token.startswith('"') and token.endswith('"')):
        return None
    inner = token[1:-1]
    out = bytearray()
    i = 0
    n = len(inner)
    simple_escapes = {
        "a": 7,
        "b": 8,
        "t": 9,
        "n": 10,
        "v": 11,
        "f": 12,
        "r": 13,
        '"': ord('"'),
        "\\": ord("\\"),
    }
    while i < n:
        ch = inner[i]
        if ch != "\\":
            out.extend(ch.encode("utf-8"))
            i += 1
            continue
        if i + 1 >= n:
            return None
        nxt = inner[i + 1]
        if nxt in simple_escapes:
            out.append(simple_escapes[nxt])
            i += 2
        elif "0" <= nxt <= "7":
            oct_str = inner[i + 1 : i + 4]
            if len(oct_str) != 3 or not all("0" <= c <= "7" for c in oct_str):
                return None
            val = int(oct_str, 8)
            if val > 255:
                return None
            out.append(val)
            i += 4
        else:
            return None
    return out.decode("utf-8", errors="surrogateescape")


def _parse_diff_git_header_paths(line: str) -> tuple[str, str] | None:
    """Strictly parse `diff --git a/<p1> b/<p2>`; return None (fail-closed) if ambiguous or malformed."""
    if not line.startswith("diff --git "):
        return None
    rest = line[len("diff --git ") :]
    if not rest:
        return None

    def _consume_quoted(text: str, start: int) -> tuple[str, int] | None:
        if start >= len(text) or text[start] != '"':
            return None
        i = start + 1
        while i < len(text):
            if text[i] == "\\":
                i += 2
                continue
            if text[i] == '"':
                decoded = _unescape_git_c_quoted(text[start : i + 1])
                if decoded is None:
                    return None
                return decoded, i + 1
            i += 1
        return None

    def _strip_prefix(raw_p: str, prefix: str) -> str | None:
        if not raw_p.startswith(prefix):
            return None
        clean = raw_p[len(prefix) :]
        if not clean or "\x00" in clean or clean.startswith("/"):
            return None
        return clean

    if rest.startswith('"'):
        first = _consume_quoted(rest, 0)
        if first is None:
            return None
        raw1, idx = first
        if idx >= len(rest) or rest[idx] != " ":
            return None
        second_part = rest[idx + 1 :]
        if second_part.startswith('"'):
            second = _consume_quoted(second_part, 0)
            if second is None or second[1] != len(second_part):
                return None
            raw2 = second[0]
        else:
            if '"' in second_part:
                return None
            raw2 = second_part
        p1 = _strip_prefix(raw1, "a/")
        p2 = _strip_prefix(raw2, "b/")
        return (p1, p2) if (p1 and p2) else None

    if rest.endswith('"') and ' "b/' in rest:
        split_at = rest.rfind(' "b/')
        raw1 = rest[:split_at]
        second_part = rest[split_at + 1 :]
        if '"' in raw1:
            return None
        second = _consume_quoted(second_part, 0)
        if second is None or second[1] != len(second_part):
            return None
        p1 = _strip_prefix(raw1, "a/")
        p2 = _strip_prefix(second[0], "b/")
        return (p1, p2) if (p1 and p2) else None

    if '"' in rest or not rest.startswith("a/"):
        return None
    candidates: list[tuple[str, str]] = []
    search_pos = 2
    while True:
        idx = rest.find(" b/", search_pos)
        if idx < 0:
            break
        p1 = _strip_prefix(rest[:idx], "a/")
        p2 = _strip_prefix(rest[idx + 1 :], "b/")
        if p1 and p2:
            candidates.append((p1, p2))
        search_pos = idx + 1
    if len(candidates) == 1:
        return candidates[0]
    if len(candidates) > 1:
        exact = [pair for pair in candidates if pair[0] == pair[1]]
        if len(exact) == 1:
            return exact[0]
    return None


def inspect_workspace_git(workspace: Path) -> dict[str, Any]:
    """Return branch name and changed/untracked files for `workspace` (like Termote / Claude Code UI)."""
    ws = workspace.resolve()
    if not ws.is_dir():
        return {"is_git": False, "branch": "", "changes": []}

    extra: dict[str, Any] = {"env": _safe_readonly_git_env()}
    if sys.platform == "win32":
        extra["creationflags"] = CREATE_NO_WINDOW
    try:
        branch_res = subprocess.run(
            _build_readonly_git_argv("rev-parse", "--abbrev-ref", "HEAD"),
            cwd=str(ws),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=4,
            **extra,
        )
        if branch_res.returncode != 0:
            inside_res = subprocess.run(
                _build_readonly_git_argv("rev-parse", "--is-inside-work-tree"),
                cwd=str(ws),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
                **extra,
            )
            if inside_res.returncode != 0 or (inside_res.stdout or "").strip().lower() != "true":
                return {"is_git": False, "branch": "", "changes": []}
            sym_res = subprocess.run(
                _build_readonly_git_argv("symbolic-ref", "--short", "HEAD"),
                cwd=str(ws),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4,
                **extra,
            )
            branch = (sym_res.stdout or "").strip() or "HEAD"
        else:
            branch = branch_res.stdout.strip()

        st_res = subprocess.run(
            _build_readonly_git_argv("-c", "core.quotepath=false", "status", "--porcelain=v1", "-uall"),
            cwd=str(ws),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            **extra,
        )
        changes: list[dict[str, Any]] = []
        for raw in (st_res.stdout or "").splitlines():
            if len(raw) < 4:
                continue
            xy = raw[:2]
            code = xy.strip() or "M"
            idx_st = xy[0]
            wt_st = xy[1]
            is_untracked = xy == "??"
            is_staged = idx_st not in {" ", "?", "!"}
            is_unstaged = (wt_st not in {" ", "!"}) or is_untracked
            rel = raw[3:].strip()
            if " -> " in rel:
                old_rel, new_rel = rel.split(" -> ", 1)
                old_rel = old_rel.strip().strip('"')
                new_rel = new_rel.strip().strip('"')
                if is_sensitive_path(old_rel) or is_sensitive_path(new_rel):
                    continue
                rel = new_rel
            else:
                rel = rel.strip('"')
                if is_sensitive_path(rel):
                    continue
            changes.append(
                {
                    "status": code,
                    "path": rel,
                    "index_status": idx_st,
                    "worktree_status": wt_st,
                    "staged": is_staged,
                    "unstaged": is_unstaged,
                    "untracked": is_untracked,
                }
            )
            if len(changes) >= 120:
                truncated = True
                break
        ahead = 0
        behind = 0
        try:
            ab_res = subprocess.run(
                _build_readonly_git_argv("rev-list", "--left-right", "--count", "@{u}...HEAD"),
                cwd=str(ws),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=2.5,
                **extra,
            )
            if ab_res.returncode == 0:
                parts = (ab_res.stdout or "").strip().split()
                if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                    behind = int(parts[0])
                    ahead = int(parts[1])
        except Exception:
            pass

        recent_commits: list[dict[str, str]] = []
        try:
            log_res = subprocess.run(
                _build_readonly_git_argv(
                    "-c",
                    "core.quotepath=false",
                    "log",
                    "-n",
                    "12",
                    "--format=%H%x1f%h%x1f%s%x1f%an%x1f%cr",
                ),
                cwd=str(ws),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3.0,
                **extra,
            )
            if log_res.returncode == 0:
                for raw_ln in (log_res.stdout or "").splitlines():
                    cols = raw_ln.split("\x1f")
                    if len(cols) >= 5 and re.fullmatch(r"[0-9a-fA-F]{7,40}", cols[0].strip()):
                        recent_commits.append(
                            {
                                "sha": cols[0].strip(),
                                "short_sha": cols[1].strip()[:12],
                                "subject": cols[2].strip()[:180],
                                "author": cols[3].strip()[:64],
                                "rel_time": cols[4].strip()[:48],
                            }
                        )
        except Exception:
            pass

        return {
            "is_git": True,
            "branch": branch,
            "ahead": ahead,
            "behind": behind,
            "changes": changes,
            "recent_commits": recent_commits,
            "truncated": locals().get("truncated", False),
        }
    except Exception:
        return {"is_git": False, "branch": "", "ahead": 0, "behind": 0, "changes": [], "recent_commits": []}


_SAFE_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")


def get_workspace_commit_detail(workspace: Path, commit_sha: str, max_chars: int = 24000) -> dict[str, Any]:
    """Read bounded commit metadata, diffstat, and redacted patch for a validated commit hash."""
    sha = str(commit_sha or "").strip()
    if not _SAFE_COMMIT_SHA_RE.fullmatch(sha):
        return {"ok": False, "sha": sha, "error": "无效的提交哈希格式。"}
    ws = workspace.resolve()
    if not ws.is_dir():
        return {"ok": False, "sha": sha, "error": "工作区目录不存在。"}

    extra: dict[str, Any] = {"env": _safe_readonly_git_env()}
    if sys.platform == "win32":
        extra["creationflags"] = CREATE_NO_WINDOW
    try:
        meta_res = subprocess.run(
            _build_readonly_git_argv(
                "-c",
                "core.quotepath=false",
                "show",
                "-s",
                "--no-ext-diff",
                "--no-textconv",
                "--format=%H%x1f%h%x1f%s%x1f%an%x1f%ai%x1f%cr",
                sha,
                "--",
            ),
            cwd=str(ws),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=4.0,
            **extra,
        )
        if meta_res.returncode != 0:
            return {"ok": False, "sha": sha, "error": "未找到该提交或当前目录非 Git 仓库。"}
        cols = (meta_res.stdout or "").strip().split("\x1f")
        full_sha = cols[0].strip() if len(cols) > 0 else sha
        short_sha = cols[1].strip()[:12] if len(cols) > 1 else sha[:8]
        subject = cols[2].strip()[:200] if len(cols) > 2 else ""
        author = cols[3].strip()[:64] if len(cols) > 3 else ""
        date_iso = cols[4].strip()[:32] if len(cols) > 4 else ""
        rel_time = cols[5].strip()[:48] if len(cols) > 5 else ""

        safe_max = min(max(2048, int(max_chars)), 64000)
        raw_patch = _run_git_diff_bounded(
            _build_readonly_git_argv(
                "-c",
                "core.quotepath=false",
                "show",
                "--no-color",
                "--no-ext-diff",
                "--no-textconv",
                "--stat",
                "--patch",
                "--format=",
                sha,
                "--",
            ),
            ws,
            extra,
            max_bytes=safe_max * 2,
            timeout_sec=5.0,
        )
        # Filter out any diff sections belonging to sensitive files (or unparseable headers fail-closed)
        filtered_lines: list[str] = []
        skip_section = False
        for ln in raw_patch.splitlines():
            if ln.startswith("diff --git "):
                skip_section = False
                parsed_pair = _parse_diff_git_header_paths(ln)
                if (
                    parsed_pair is None
                    or is_sensitive_path(parsed_pair[0])
                    or is_sensitive_path(parsed_pair[1])
                ):
                    skip_section = True
                    filtered_lines.append("diff --git [受保护敏感文件变更已隐藏]")
                    continue
            if skip_section:
                continue
            if ln.startswith(("--- a/", "+++ b/", "rename from ", "rename to ")):
                ref_p = ln.split(" ", 1)[1].strip().strip('"')
                if ref_p.startswith(("a/", "b/")):
                    ref_p = ref_p[2:]
                if ref_p and is_sensitive_path(ref_p):
                    skip_section = True
                    filtered_lines.append("[受保护敏感文件差异已隐藏]")
                    continue
            filtered_lines.append(ln)
        diff_txt = "\n".join(filtered_lines)
        if len(diff_txt) > safe_max:
            diff_txt = diff_txt[:safe_max] + "\n\n... (提交差异较长，已截断显示)"
        return {
            "ok": True,
            "sha": full_sha,
            "short_sha": short_sha,
            "subject": subject,
            "author": author,
            "date": date_iso,
            "rel_time": rel_time,
            "diff": diff_txt or "（无文本差异）",
        }
    except Exception as exc:
        return {"ok": False, "sha": sha, "error": f"读取提交详情失败：{exc}"}


def _run_git_diff_bounded(args: list[str], cwd: Path, extra: dict[str, Any], max_bytes: int, timeout_sec: float = 5.0) -> str:
    """Capture `git diff` stdout up to `max_bytes` without pipe deadlock or hanging processes."""
    proc = subprocess.Popen(
        args,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        **extra,
    )
    buf = bytearray()
    timed_out = threading.Event()

    def _kill_on_timeout() -> None:
        timed_out.set()
        with contextlib.suppress(Exception):
            if proc.poll() is None:
                proc.kill()

    timer = threading.Timer(max(0.5, float(timeout_sec)), _kill_on_timeout)
    timer.daemon = True
    timer.start()
    try:
        assert proc.stdout is not None
        while len(buf) < max_bytes and not timed_out.is_set():
            chunk = proc.stdout.read(min(8192, max_bytes - len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
    finally:
        timer.cancel()
        if proc.poll() is None:
            with contextlib.suppress(Exception):
                proc.kill()
        if proc.stdout:
            with contextlib.suppress(Exception):
                proc.stdout.close()
        with contextlib.suppress(Exception):
            proc.wait(timeout=1.5)
    return buf.decode("utf-8", errors="replace")


def get_workspace_file_diff(workspace: Path, rel_path: str, max_chars: int = 24000) -> dict[str, Any]:
    """Return bounded unified git diff (or bounded new-file preview for untracked files) inside `workspace`."""
    target = _resolve_inside_workspace(workspace, rel_path)
    if target is None or is_sensitive_path(target):
        return {"ok": False, "path": rel_path, "diff": "无法读取该路径或敏感配置文件已受保护。"}

    ws = workspace.resolve()
    rel_clean = str(target.relative_to(ws)).replace("\\", "/")
    extra: dict[str, Any] = {"env": _safe_readonly_git_env()}
    if sys.platform == "win32":
        extra["creationflags"] = CREATE_NO_WINDOW
    try:
        st_chk = subprocess.run(
            _build_readonly_git_argv("-c", "core.quotepath=false", "status", "--porcelain=v1"),
            cwd=str(ws),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=4,
            **extra,
        )
        for st_line in (st_chk.stdout or "").splitlines():
            if len(st_line) < 4:
                continue
            rel_st = st_line[3:].strip()
            if " -> " in rel_st:
                old_st, new_st = rel_st.split(" -> ", 1)
                old_clean = old_st.strip().strip('"')
                new_clean = new_st.strip().strip('"')
                if (new_clean == rel_clean or old_clean == rel_clean) and (
                    is_sensitive_path(old_clean) or is_sensitive_path(new_clean)
                ):
                    return {"ok": False, "path": rel_clean, "diff": "无法读取该路径或敏感配置文件已受保护。"}

        max_diff_bytes = max(max_chars * 4, 65536)
        diff_txt = _run_git_diff_bounded(
            _build_readonly_git_argv(
                "-c",
                "core.quotepath=false",
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "HEAD",
                "--",
                rel_clean,
            ),
            ws,
            extra,
            max_diff_bytes,
        ).strip()
        if not diff_txt:
            # Might be untracked or repo has no HEAD commit yet
            diff_txt = _run_git_diff_bounded(
                _build_readonly_git_argv(
                    "-c",
                    "core.quotepath=false",
                    "diff",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--",
                    rel_clean,
                ),
                ws,
                extra,
                max_diff_bytes,
            ).strip()
        if not diff_txt and target.is_file():
            with target.open("rb") as fh:
                raw_bytes = fh.read(max_diff_bytes + 1)
            if b"\x00" in raw_bytes[:2048]:
                return {"ok": True, "path": rel_clean, "diff": "（二进制文件，不支持文本 Diff 预览）"}
            raw_truncated = len(raw_bytes) > max_diff_bytes
            raw_txt = raw_bytes[:max_diff_bytes].decode("utf-8", errors="replace")
            raw_lines = raw_txt.splitlines()
            lines_truncated = len(raw_lines) > 300
            added = "\n".join(f"+{ln}" for ln in raw_lines[:300])
            suffix_note = "\n... (文件较长，已截断预览前部内容)" if (raw_truncated or lines_truncated) else ""
            diff_txt = f"--- /dev/null\n+++ b/{rel_clean}\n@@ 新文件预览 @@\n{added}{suffix_note}"
        for dline in diff_txt.splitlines():
            if dline.startswith("diff --git "):
                parsed_pair = _parse_diff_git_header_paths(dline)
                if (
                    parsed_pair is None
                    or is_sensitive_path(parsed_pair[0])
                    or is_sensitive_path(parsed_pair[1])
                ):
                    return {"ok": False, "path": rel_clean, "diff": "无法读取该路径或敏感配置文件已受保护。"}
                continue
            ref_path = ""
            if dline.startswith("--- a/"):
                ref_path = dline[6:].strip()
            elif dline.startswith("+++ b/"):
                ref_path = dline[6:].strip()
            elif dline.startswith("rename from "):
                ref_path = dline[12:].strip()
            elif dline.startswith("rename to "):
                ref_path = dline[10:].strip()
            if ref_path and is_sensitive_path(ref_path.strip('"')):
                return {"ok": False, "path": rel_clean, "diff": "无法读取该路径或敏感配置文件已受保护。"}
        if len(diff_txt) > max_chars:
            diff_txt = diff_txt[:max_chars] + "\n\n... (Diff 较长，已截断显示前 24KB)"
        return {"ok": True, "path": rel_clean, "diff": diff_txt or "（无文本差异或二进制文件）"}
    except Exception as exc:
        return {"ok": False, "path": rel_clean, "diff": f"读取 Diff 失败：{exc}"}


def list_workspace_directory(workspace: Path, rel_dir: str = "") -> dict[str, Any]:
    """List directories and safe files inside `workspace / rel_dir` for mobile file explorer."""
    target = _resolve_inside_workspace(workspace, rel_dir)
    ws = workspace.resolve()
    if target is None or not target.is_dir():
        return {"ok": False, "rel_dir": "", "entries": []}

    rel_norm = "" if target == ws else str(target.relative_to(ws)).replace("\\", "/")
    dirs: list[dict[str, Any]] = []
    files: list[dict[str, Any]] = []

    try:
        for child in sorted(target.iterdir(), key=lambda p: p.name.lower()):
            name = child.name
            if is_sensitive_path(child):
                continue
            child_rel = str(child.relative_to(ws)).replace("\\", "/")
            if child.is_dir():
                if name in HIDDEN_DIR_SKIP:
                    continue
                dirs.append({"name": name, "rel_path": child_rel, "is_dir": True, "size": 0})
            elif child.is_file():
                try:
                    sz = child.stat().st_size
                except OSError:
                    sz = 0
                files.append({"name": name, "rel_path": child_rel, "is_dir": False, "size": sz})
    except OSError:
        pass

    return {
        "ok": True,
        "workspace": str(ws),
        "rel_dir": rel_norm,
        "entries": (dirs + files)[:180],
    }


def search_workspace_files(
    workspace: Path,
    query: str,
    *,
    mode: str = "all",
    max_matches: int = 60,
    max_files: int = 2500,
    timeout_sec: float = 3.5,
) -> dict[str, Any]:
    """Bounded read-only filename + content search inside `workspace`, skipping sensitive/binary/reparse paths."""
    q = str(query or "").strip()
    if not q:
        return {"ok": False, "query": "", "error": "请输入要搜索的文件名或代码关键词。", "files": [], "matches": []}
    if len(q) > 120:
        return {"ok": False, "query": q[:120], "error": "搜索关键词过长（最多 120 字符）。", "files": [], "matches": []}

    ws = workspace.resolve()
    if not ws.is_dir():
        return {"ok": False, "query": q, "error": "工作区目录不存在。", "files": [], "matches": []}

    clean_mode = str(mode or "all").strip().lower()
    if clean_mode not in {"all", "files", "content"}:
        clean_mode = "all"

    q_low = q.lower()
    safe_max_matches = min(max(10, int(max_matches)), 120)
    safe_max_files = min(max(100, int(max_files)), 5000)
    deadline = time.monotonic() + max(0.5, min(float(timeout_sec), 6.0))

    matched_files: list[dict[str, Any]] = []
    content_matches: list[dict[str, Any]] = []
    scanned_files = 0
    truncated = False

    def _is_reparse(path: Path) -> bool:
        try:
            if path.is_symlink():
                return True
            st = os.lstat(path)
            attrs = getattr(st, "st_file_attributes", 0)
            return bool(attrs & 0x0400)
        except OSError:
            return True

    for root_str, dirnames, filenames in os.walk(str(ws), topdown=True, followlinks=False):
        if time.monotonic() >= deadline:
            truncated = True
            break
        root_p = Path(root_str)
        # Prune hidden/heavy/sensitive/reparse directories in-place
        kept_dirs: list[str] = []
        for dname in sorted(dirnames, key=str.lower):
            if dname in HIDDEN_DIR_SKIP:
                continue
            dp = root_p / dname
            if _is_reparse(dp) or is_sensitive_path(dp):
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames, key=str.lower):
            if time.monotonic() >= deadline or scanned_files >= safe_max_files:
                truncated = True
                break
            fp = root_p / fname
            if _is_reparse(fp) or is_sensitive_path(fp):
                continue
            try:
                rel_p = str(fp.relative_to(ws)).replace("\\", "/")
            except ValueError:
                continue
            scanned_files += 1
            try:
                st = fp.stat()
                fsize = int(st.st_size)
            except OSError:
                continue

            if clean_mode in {"all", "files"} and len(matched_files) < 30 and q_low in rel_p.lower():
                matched_files.append({"path": rel_p, "name": fname, "size": fsize})

            if clean_mode in {"all", "content"} and len(content_matches) < safe_max_matches:
                if fsize == 0 or fsize > 512 * 1024:
                    continue
                if fp.suffix.lower() in ALLOWED_IMAGE_EXTS:
                    continue
                try:
                    with fp.open("rb") as fh:
                        raw = fh.read(512 * 1024)
                except OSError:
                    continue
                if b"\x00" in raw[:2048]:
                    continue
                text = raw.decode("utf-8", errors="replace")
                if q_low not in text.lower():
                    continue
                per_file_hits = 0
                for lineno, line_txt in enumerate(text.splitlines(), start=1):
                    idx = line_txt.lower().find(q_low)
                    if idx >= 0:
                        start_col = max(0, idx - 36)
                        snippet = line_txt[start_col : start_col + 200].strip()
                        content_matches.append(
                            {
                                "path": rel_p,
                                "line": lineno,
                                "col": idx + 1,
                                "preview": snippet[:220],
                            }
                        )
                        per_file_hits += 1
                        if len(content_matches) >= safe_max_matches or per_file_hits >= 6:
                            if len(content_matches) >= safe_max_matches:
                                truncated = True
                            break
        if truncated and len(content_matches) >= safe_max_matches and len(matched_files) >= 30:
            break

    return {
        "ok": True,
        "query": q,
        "mode": clean_mode,
        "files": matched_files,
        "matches": content_matches,
        "scanned_files": scanned_files,
        "truncated": truncated,
    }


def read_workspace_file_preview(
    workspace: Path,
    rel_path: str,
    max_chars: int = 24000,
    *,
    start_line: int = 1,
    line_count: int = 0,
) -> dict[str, Any]:
    """Read a safe UTF-8 text preview (or image metadata) of a file inside `workspace`, with optional line windowing."""
    safe_max_chars = min(max(1024, int(max_chars)), 128000)
    safe_start_line = max(1, int(start_line or 1))
    safe_line_count = min(max(0, int(line_count or 0)), 800)
    target = _resolve_inside_workspace(workspace, rel_path)
    ws = workspace.resolve()
    if target is None or not target.is_file() or is_sensitive_path(target):
        return {"ok": False, "path": rel_path, "error": "文件不存在或属于受保护的隐私配置。"}

    rel_clean = str(target.relative_to(ws)).replace("\\", "/")
    ext = target.suffix.lower()
    is_img = ext in ALLOWED_IMAGE_EXTS
    try:
        size = int(target.stat().st_size)
    except OSError as exc:
        return {"ok": False, "path": rel_clean, "error": str(exc)}
    if size > MAX_SEND_FILE_BYTES:
        return {"ok": False, "path": rel_clean, "error": "文件体积过大，超过安全预览上限。"}
    if is_img:
        if size <= 0 or size > MAX_SEND_IMAGE_BYTES:
            return {"ok": False, "path": rel_clean, "error": "图片文件为空或超过安全预览上限。"}
        return {"ok": True, "path": rel_clean, "name": target.name, "size": size, "is_image": True, "content": ""}

    if size == 0:
        return {
            "ok": True,
            "path": rel_clean,
            "name": target.name,
            "size": 0,
            "is_image": False,
            "is_binary": False,
            "truncated": False,
            "start_line": 1,
            "total_lines": 0,
            "content": "",
        }

    try:
        with target.open("rb") as fh:
            head_probe = fh.read(2048)
            if b"\x00" in head_probe:
                return {
                    "ok": True,
                    "path": rel_clean,
                    "name": target.name,
                    "size": size,
                    "is_image": False,
                    "is_binary": True,
                    "content": "",
                }
            fh.seek(0)
            window_mode = safe_start_line > 1 or safe_line_count > 0
            max_scan_bytes = min(size, 4 * 1024 * 1024) if window_mode else min(size, max(safe_max_chars * 3, 256 * 1024))
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            bytes_read = 0
            carry = ""
            total_lines = 0
            selected_lines: list[str] = []
            win_end = (safe_start_line - 1) + (safe_line_count or 300) if window_mode else 0
            hit_scan_cap = False

            while bytes_read < max_scan_bytes:
                chunk = fh.read(min(65536, max_scan_bytes - bytes_read))
                if not chunk:
                    break
                bytes_read += len(chunk)
                is_eof = bytes_read >= size
                text_chunk = decoder.decode(chunk, final=is_eof)
                combined = carry + text_chunk
                parts = combined.splitlines(keepends=True)
                if parts and not (parts[-1].endswith("\n") or parts[-1].endswith("\r")) and not is_eof:
                    carry = parts.pop()
                else:
                    carry = ""
                for raw_ln in parts:
                    line_txt = raw_ln.rstrip("\r\n")
                    idx0 = total_lines
                    total_lines += 1
                    if window_mode:
                        if (safe_start_line - 1) <= idx0 < win_end:
                            selected_lines.append(line_txt)
                    else:
                        selected_lines.append(line_txt)
            if carry:
                idx0 = total_lines
                total_lines += 1
                if not window_mode or ((safe_start_line - 1) <= idx0 < win_end):
                    selected_lines.append(carry.rstrip("\r\n"))
            if bytes_read < size:
                hit_scan_cap = True

        txt = "\n".join(selected_lines)
        if window_mode:
            actual_start = safe_start_line if total_lines >= safe_start_line else max(1, total_lines + 1)
            truncated = (win_end < total_lines) or hit_scan_cap or (len(txt) > safe_max_chars)
        else:
            actual_start = 1
            truncated = hit_scan_cap or (len(txt) > safe_max_chars)
        if len(txt) > safe_max_chars:
            txt = txt[:safe_max_chars]
        return {
            "ok": True,
            "path": rel_clean,
            "name": target.name,
            "size": size,
            "is_image": False,
            "is_binary": False,
            "truncated": truncated,
            "start_line": actual_start,
            "total_lines": total_lines,
            "content": txt,
        }
    except OSError as exc:
        return {"ok": False, "path": rel_clean, "error": str(exc)}


_CACHED_CODEX_CLI: Path | None = None
_CODEX_CLI_CHECKED: bool = False


def find_codex_cli_executable() -> Path | None:
    """Locate official OpenAI `codex.exe` CLI (PATH or WindowsApps `OpenAI.Codex` bundle)."""
    global _CACHED_CODEX_CLI, _CODEX_CLI_CHECKED
    if _CODEX_CLI_CHECKED:
        return _CACHED_CODEX_CLI
    _CODEX_CLI_CHECKED = True

    direct = shutil.which("codex")
    if direct:
        p = Path(direct)
        if p.is_file():
            _CACHED_CODEX_CLI = p
            return p

    if sys.platform == "win32":
        try:
            res = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-WindowStyle",
                    "Hidden",
                    "-Command",
                    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
                    "$pkg = Get-AppxPackage -Name 'OpenAI.Codex' -ErrorAction SilentlyContinue | "
                    "Sort-Object Version -Descending | Select-Object -First 1; "
                    "if ($pkg) { Join-Path $pkg.InstallLocation 'app\\resources\\codex.exe' }",
                ],
                env=sanitized_subprocess_env(),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                creationflags=CREATE_NO_WINDOW,
            )
            cand_raw = (res.stdout or "").strip().splitlines()
            if cand_raw:
                cand = Path(cand_raw[-1].strip())
                if cand.is_file():
                    _CACHED_CODEX_CLI = cand
                    return cand
        except Exception as exc:
            logger.debug("Codex CLI discovery skipped: %s", exc)

    return None


def _run_powershell_script(
    ps_script: str,
    *,
    env: dict[str, str] | None = None,
    timeout: float = 16.0,
    sta: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Execute a PowerShell script via UTF-8 Base64 stdin pipe (immune to Win32 32,767-char WinError 206 & GBK encoding)."""
    b64_payload = base64.b64encode(ps_script.encode("utf-8")).decode("ascii")
    bootstrap = (
        "$raw = [Console]::In.ReadToEnd().Trim(); "
        "if ($raw) { Invoke-Expression ([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($raw))) }"
    )
    cmd = ["powershell.exe"]
    if sta:
        cmd.append("-Sta")
    cmd.extend(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", bootstrap])
    return subprocess.run(
        cmd,
        input=b64_payload,
        env=sanitized_subprocess_env(env),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )


def send_prompt_to_antigravity_ide_window(
    conversation_id: str,
    title: str,
    prompt: str,
) -> tuple[bool, str]:
    """Deliver a user prompt directly into the live PC Antigravity Desktop IDE window via Windows UIA.

    Switches to `conversation_id` in the left Sidebar if another chat is currently shown, verifies the
    active webview Document URL matches `/c/<conversation_id>`, pastes `prompt` via Clipboard (`Ctrl+V`,
    immune to Chinese Pinyin IME composition), and presses `Enter`.
    """
    if sys.platform != "win32":
        return (False, "仅支持 Windows 桌面窗口投递")

    cid = (conversation_id or "").strip()
    if not cid:
        return (False, "会话 ID 为空")

    ps_script = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class AgyWin32 {
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, int dx, int dy, int dwData, UIntPtr dwExtraInfo);
    [DllImport("user32.dll")] public static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);

    public static void ClickAt(int x, int y) {
        SetCursorPos(x, y);
        System.Threading.Thread.Sleep(35);
        mouse_event(0x0002, 0, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(25);
        mouse_event(0x0004, 0, 0, 0, UIntPtr.Zero);
    }

    public static void WheelDownAt(int x, int y) {
        SetCursorPos(x, y);
        System.Threading.Thread.Sleep(30);
        mouse_event(0x0800, 0, 0, -480, UIntPtr.Zero);
    }

    public static void PasteAndEnter() {
        keybd_event(0x11, 0, 0, UIntPtr.Zero);
        keybd_event(0x56, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(25);
        keybd_event(0x56, 0, 0x0002, UIntPtr.Zero);
        keybd_event(0x11, 0, 0x0002, UIntPtr.Zero);
    }

    public static void PressEnter() {
        keybd_event(0x0D, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(25);
        keybd_event(0x0D, 0, 0x0002, UIntPtr.Zero);
    }
}
"@

[AgyWin32]::SetProcessDPIAware() | Out-Null

$targetCid = $env:AGY_TARGET_CID
$targetTitle = $env:AGY_TARGET_TITLE
$promptBytes = [Convert]::FromBase64String($env:AGY_PROMPT_B64)
$promptText = [System.Text.Encoding]::UTF8.GetString($promptBytes)
$ideBrainDir = $env:AGY_IDE_BRAIN_DIR

function Get-ActiveCid($winEl) {
    $docCond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Document
    )
    $docs = $winEl.FindAll([System.Windows.Automation.TreeScope]::Descendants, $docCond)
    foreach ($d in $docs) {
        try {
            $vp = $null
            if ($d.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
                $u = [string]$vp.Current.Value
                if ($u -match '/c/([A-Za-z0-9_-]{6,80})') {
                    return $Matches[1]
                }
            }
        } catch {}
    }
    return ""
}

function Find-ChatInputBox($winEl) {
    $wRect = $winEl.Current.BoundingRectangle
    $minTop = if (-not $wRect.IsEmpty) { $wRect.Top + 88 } else { 80 }
    $inputNameRe = 'Message input|Ask anything|输入任何问题|询问任何问题|有问题|发送消息|输入消息|向.*提问|Prompt|Chat input|继续对话'
    $excludeRe = 'Editor content|Monaco|编辑器|Search|搜索|查找|Filter|筛选|Command|命令面板|Terminal|终端|xterm'
    $composerBtnRe = '^(Send|发送|提交|Stop|停止|Attach|添加|上传|切换模型|Select model)\b|发送消息|Send message'

    $orTypes = New-Object System.Windows.Automation.OrCondition(
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::ComboBox)),
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Edit))
    )
    $allBoxes = $winEl.FindAll([System.Windows.Automation.TreeScope]::Descendants, $orTypes)
    $composerCandidates = @()
    $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker

    foreach ($bx in $allBoxes) {
        try {
            $r = $bx.Current.BoundingRectangle
            if ($r.IsEmpty -or $r.Width -lt 130 -or $r.Height -lt 16 -or $r.Top -lt $minTop) { continue }
            $nm = [string]$bx.Current.Name
            $cls = [string]$bx.Current.ClassName
            $aid = [string]$bx.Current.AutomationId
            if ("$nm $cls $aid" -match $excludeRe) { continue }
            if ($nm -match $inputNameRe) {
                return $bx
            }
            # Secondary positive check (never blind fallback!): compact height <= 220px AND parent container holds a chat composer button
            if ($bx.Current.IsKeyboardFocusable -and $r.Height -le 220 -and $r.Width -ge 175) {
                $parent = $walker.GetParent($bx)
                if ($null -ne $parent) {
                    $btnCond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)
                    $sibBtns = $parent.FindAll([System.Windows.Automation.TreeScope]::Descendants, $btnCond)
                    foreach ($sb in $sibBtns) {
                        if ([string]$sb.Current.Name -match $composerBtnRe) {
                            $composerCandidates += $bx
                            break
                        }
                    }
                }
            }
        } catch {}
    }
    if ($composerCandidates.Count -eq 1) { return $composerCandidates[0] }
    return $null
}

$root = [System.Windows.Automation.AutomationElement]::RootElement
$topChildren = $root.FindAll(
    [System.Windows.Automation.TreeScope]::Children,
    [System.Windows.Automation.Condition]::TrueCondition
)

$agyWin = $null
$bestScore = -1
foreach ($el in $topChildren) {
    try {
        $hwndVal = $el.Current.NativeWindowHandle
        if ($hwndVal -eq 0) { continue }
        $proc = Get-Process -Id $el.Current.ProcessId -ErrorAction SilentlyContinue
        if ($null -eq $proc -or $proc.ProcessName -ne 'Antigravity') { continue }
        $score = 10
        $wName = [string]$el.Current.Name
        if ($wName -match 'Antigravity') { $score += 20 }
        if ($targetTitle.Length -ge 3 -and $wName.IndexOf($targetTitle.Substring(0, [Math]::Min(10, $targetTitle.Length)), [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $score += 60
        }
        $curDocCid = Get-ActiveCid $el
        if ($curDocCid -eq $targetCid) {
            $agyWin = $el
            break
        }
        if ($score -gt $bestScore) {
            $bestScore = $score
            $agyWin = $el
        }
    } catch {}
}

if ($null -eq $agyWin) {
    Write-Output "ERR:未检测到打开的 Antigravity 桌面端窗口"
    exit 0
}

$hwnd = [IntPtr]$agyWin.Current.NativeWindowHandle
$winPid = $agyWin.Current.ProcessId
if ([AgyWin32]::IsIconic($hwnd)) {
    [AgyWin32]::ShowWindow($hwnd, 9) | Out-Null
    Start-Sleep -Milliseconds 220
}
try {
    $wshell = New-Object -ComObject WScript.Shell
    $wshell.AppActivate($winPid) | Out-Null
} catch {}
# Nudge Alt key state legally so Windows ForegroundLock permits bringing user's own IDE window to front
[AgyWin32]::keybd_event(0x12, 0, 0, [UIntPtr]::Zero)
[AgyWin32]::keybd_event(0x12, 0, 0x0002, [UIntPtr]::Zero)
[AgyWin32]::BringWindowToTop($hwnd) | Out-Null
[AgyWin32]::SetForegroundWindow($hwnd) | Out-Null
Start-Sleep -Milliseconds 150

function Find-ConversationLink($scopeEl, $cidStr, $titleStr) {
    $linkCond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Hyperlink
    )
    $links = $scopeEl.FindAll([System.Windows.Automation.TreeScope]::Descendants, $linkCond)
    $bestByTitle = $null
    foreach ($lnk in $links) {
        try {
            $vp = $null
            if ($lnk.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
                $href = [string]$vp.Current.Value
                if ($href -match ("/c/" + [regex]::Escape($cidStr) + "([/?#]|$)")) {
                    return $lnk
                }
            }
            if ($null -eq $bestByTitle -and $titleStr.Length -gt 0) {
                $rawName = [string]$lnk.Current.Name
                $cleanName = ($rawName -replace '\s+\d+\s*(秒|分钟|小时|天|周|个月|年).*$', '').Trim()
                if ($cleanName -eq $titleStr) {
                    $bestByTitle = $lnk
                } elseif ($cleanName.Length -ge 4) {
                    $stem = ($cleanName -replace '(\.\.\.|…)+$', '').Trim()
                    if ($stem.Length -ge 4 -and $titleStr.StartsWith($stem, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $bestByTitle = $lnk
                    } elseif ($cleanName.StartsWith($titleStr, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $bestByTitle = $lnk
                    }
                }
            }
        } catch {}
    }
    return $bestByTitle
}

function Activate-Element($el) {
    $rect = $el.Current.BoundingRectangle
    if (-not $rect.IsEmpty -and $rect.Width -gt 4 -and $rect.Height -gt 4) {
        $x = [int]($rect.Left + [Math]::Min(90, $rect.Width / 2))
        $y = [int]($rect.Top + ($rect.Height / 2))
        [AgyWin32]::ClickAt($x, $y)
        return $true
    }
    $inv = $null
    if ($el.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$inv)) {
        $inv.Invoke()
        return $true
    }
    return $false
}

$activeCid = Get-ActiveCid $agyWin
if ($activeCid -ne $targetCid) {
    $navCond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Custom
    )
    $sidebar = $null
    $allDesc = $agyWin.FindAll(
        [System.Windows.Automation.TreeScope]::Descendants,
        (New-Object System.Windows.Automation.PropertyCondition(
            [System.Windows.Automation.AutomationElement]::NameProperty,
            "Sidebar"
        ))
    )
    if ($allDesc.Count -gt 0) {
        $sidebar = $allDesc.Item(0)
    } else {
        $toggleBtns = $agyWin.FindAll(
            [System.Windows.Automation.TreeScope]::Descendants,
            (New-Object System.Windows.Automation.PropertyCondition(
                [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
                [System.Windows.Automation.ControlType]::Button
            ))
        )
        foreach ($b in $toggleBtns) {
            if ($b.Current.Name -match '切换侧边栏|Toggle Sidebar') {
                Activate-Element $b | Out-Null
                Start-Sleep -Milliseconds 280
                break
            }
        }
        $allDesc2 = $agyWin.FindAll(
            [System.Windows.Automation.TreeScope]::Descendants,
            (New-Object System.Windows.Automation.PropertyCondition(
                [System.Windows.Automation.AutomationElement]::NameProperty,
                "Sidebar"
            ))
        )
        if ($allDesc2.Count -gt 0) { $sidebar = $allDesc2.Item(0) }
    }

    $searchScope = if ($null -ne $sidebar) { $sidebar } else { $agyWin }
    $targetLink = Find-ConversationLink $searchScope $targetCid $targetTitle

    if ($null -eq $targetLink -and $null -ne $sidebar) {
        $sRect = $sidebar.Current.BoundingRectangle
        if (-not $sRect.IsEmpty -and $sRect.Width -gt 20 -and $sRect.Height -gt 60) {
            $sx = [int]($sRect.Left + ($sRect.Width / 2))
            $sy = [int]($sRect.Top + ($sRect.Height * 0.65))
            for ($sc = 0; $sc -lt 4; $sc++) {
                [AgyWin32]::WheelDownAt($sx, $sy)
                Start-Sleep -Milliseconds 220
                $targetLink = Find-ConversationLink $sidebar $targetCid $targetTitle
                if ($null -ne $targetLink) { break }
            }
        }
    }

    $clickedLink = $false
    if ($null -ne $targetLink) {
        $clickedLink = Activate-Element $targetLink
        for ($w = 0; $w -lt 14; $w++) {
            Start-Sleep -Milliseconds 180
            $activeCid = Get-ActiveCid $agyWin
            if ($activeCid -eq $targetCid) { break }
        }
    }

    $activeCid = Get-ActiveCid $agyWin
    $winTitleNow = [string]$agyWin.Current.Name
    $titleAligned = ($targetTitle.Length -ge 3 -and $winTitleNow.IndexOf($targetTitle.Substring(0, [Math]::Min(8, $targetTitle.Length)), [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
    if ($activeCid -ne $targetCid -and -not ($activeCid -eq "" -and ($clickedLink -or $titleAligned))) {
        Write-Output "ERR:桌面端当前未能确认切换到该会话窗口"
        exit 0
    }
}

$msgBox = Find-ChatInputBox $agyWin
if ($null -eq $msgBox) {
    Write-Output "ERR:未找到桌面端对话输入框"
    exit 0
}

$boxRect = $msgBox.Current.BoundingRectangle
if ($boxRect.IsEmpty -or $boxRect.Width -lt 30 -or $boxRect.Height -lt 10) {
    Write-Output "ERR:桌面端对话输入框当前不可见"
    exit 0
}

$clipKind = "empty"
$oldClipText = ""
$oldClipImg = $null
$oldClipFiles = $null
try {
    if ([System.Windows.Forms.Clipboard]::ContainsText()) {
        $clipKind = "text"
        $oldClipText = [System.Windows.Forms.Clipboard]::GetText()
    } elseif ([System.Windows.Forms.Clipboard]::ContainsImage()) {
        $clipKind = "image"
        $oldClipImg = [System.Windows.Forms.Clipboard]::GetImage()
    } elseif ([System.Windows.Forms.Clipboard]::ContainsFileDropList()) {
        $clipKind = "files"
        $oldClipFiles = [System.Windows.Forms.Clipboard]::GetFileDropList()
    }
} catch {}

[AgyWin32]::SetForegroundWindow($hwnd) | Out-Null
Start-Sleep -Milliseconds 40
if ([AgyWin32]::GetForegroundWindow() -ne $hwnd) {
    Write-Output "ERR:桌面窗口未处于前台焦点（可能电脑已锁屏），已安全中止投递"
    exit 0
}

$cx = [int]($boxRect.Left + [Math]::Min(120, $boxRect.Width / 2))
$cy = [int]($boxRect.Top + ($boxRect.Height / 2))
[AgyWin32]::ClickAt($cx, $cy)
Start-Sleep -Milliseconds 140

[System.Windows.Forms.Clipboard]::SetText($promptText)
$clipSeqAfterSet = [AgyWin32]::GetClipboardSequenceNumber()
Start-Sleep -Milliseconds 50

try {
    $recheckCid = Get-ActiveCid $agyWin
    if ([AgyWin32]::GetForegroundWindow() -ne $hwnd -or ($recheckCid -ne "" -and $recheckCid -ne $targetCid)) {
        Write-Output "ERR:桌面窗口焦点或目标会话发生变化，已安全中止投递"
        exit 0
    }
    [AgyWin32]::PasteAndEnter()
    Start-Sleep -Milliseconds 230
    if ([AgyWin32]::GetForegroundWindow() -ne $hwnd) {
        Write-Output "ERR:粘贴后桌面窗口失去焦点，已中止回车提交（草稿保留在输入框）"
        exit 0
    }
    [AgyWin32]::PressEnter()
    Start-Sleep -Milliseconds 180
} finally {
    try {
        if ([AgyWin32]::GetClipboardSequenceNumber() -eq $clipSeqAfterSet) {
            if ($clipKind -eq "text") { [System.Windows.Forms.Clipboard]::SetText($oldClipText) }
            elseif ($clipKind -eq "image" -and $null -ne $oldClipImg) { [System.Windows.Forms.Clipboard]::SetImage($oldClipImg) }
            elseif ($clipKind -eq "files" -and $null -ne $oldClipFiles) { [System.Windows.Forms.Clipboard]::SetFileDropList($oldClipFiles) }
            else { [System.Windows.Forms.Clipboard]::Clear() }
        }
    } catch {}
}

Write-Output "OK:已投递至电脑端 Antigravity 窗口"
"""

    env = os.environ.copy()
    env["AGY_TARGET_CID"] = cid
    env["AGY_TARGET_TITLE"] = (title or "").strip()
    env["AGY_PROMPT_B64"] = base64.b64encode((prompt or "").encode("utf-8")).decode("ascii")

    with _DESKTOP_UIA_LOCK:
        try:
            res = _run_powershell_script(ps_script, env=env, timeout=16, sta=True)
            lines = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
            for ln in reversed(lines):
                if ln.startswith("OK:"):
                    return (True, ln.removeprefix("OK:").strip())
                if ln.startswith("ERR:"):
                    return (False, ln.removeprefix("ERR:").strip())
            err_tail = (res.stderr or "").strip()[:160]
            return (False, f"桌面窗口投递未返回确认 {err_tail}".strip())
        except Exception as exc:
            return (False, f"桌面窗口投递异常：{exc}")


def cancel_antigravity_ide_window_turn(conversation_id: str) -> bool:
    """Click the Stop/Cancel button in the open PC Antigravity IDE window if matching `conversation_id`."""
    if sys.platform != "win32" or not (conversation_id or "").strip():
        return False

    ps_script = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class AgyStopWin32 {
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, int dx, int dy, int dwData, UIntPtr dwExtraInfo);
    public static void ClickAt(int x, int y) {
        SetCursorPos(x, y);
        System.Threading.Thread.Sleep(30);
        mouse_event(0x0002, 0, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(25);
        mouse_event(0x0004, 0, 0, 0, UIntPtr.Zero);
    }
}
"@
[AgyStopWin32]::SetProcessDPIAware() | Out-Null
$cid = $env:AGY_TARGET_CID
$root = [System.Windows.Automation.AutomationElement]::RootElement
foreach ($el in $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition)) {
    try {
        if ($el.Current.NativeWindowHandle -eq 0) { continue }
        $p = Get-Process -Id $el.Current.ProcessId -ErrorAction SilentlyContinue
        if ($null -eq $p -or $p.ProcessName -ne 'Antigravity') { continue }
        $docs = $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Document)))
        $matched = $false
        foreach ($d in $docs) {
            try {
                $vp = $d.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
                if ([string]$vp.Current.Value -match ("/c/" + [regex]::Escape($cid))) { $matched = $true; break }
            } catch {}
        }
        if (-not $matched) { continue }
        $btns = $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)))
        foreach ($b in $btns) {
            if ($b.Current.Name -match '取消|停止|Stop|Cancel') {
                $r = $b.Current.BoundingRectangle
                if (-not $r.IsEmpty -and $r.Width -gt 6) {
                    [AgyStopWin32]::SetForegroundWindow([IntPtr]$el.Current.NativeWindowHandle) | Out-Null
                    [AgyStopWin32]::ClickAt([int]($r.Left + $r.Width / 2), [int]($r.Top + $r.Height / 2))
                    Write-Output "STOPPED"
                    exit 0
                }
            }
        }
    } catch {}
}
"""
    encoded = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
    env = sanitized_subprocess_env()
    env["AGY_TARGET_CID"] = conversation_id.strip()
    with _DESKTOP_UIA_LOCK:
        try:
            res = subprocess.run(
                ["powershell.exe", "-Sta", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encoded],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=8,
                creationflags=CREATE_NO_WINDOW,
            )
            return "STOPPED" in (res.stdout or "")
        except Exception:
            return False


def _normalize_workspace_target(workspace: str = "") -> tuple[str, str]:
    raw = str(workspace or "").strip()
    if not raw:
        return ("", "")
    try:
        resolved = str(Path(raw).expanduser().resolve())
    except OSError:
        resolved = os.path.abspath(raw)
    name = Path(resolved).name.strip() or resolved
    return (resolved, name)


def open_new_antigravity_ide_chat_window(workspace: str = "") -> tuple[bool, str]:
    """Click `+ 新建会话` (`New Conversation`) in the matching open PC Antigravity Desktop window."""
    if sys.platform != "win32":
        return (False, "仅支持 Windows 桌面窗口操作")

    ws_full, ws_name = _normalize_workspace_target(workspace)
    ps_script = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class AgyNewWin32 {
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, int dx, int dy, int dwData, UIntPtr dwExtraInfo);
    public static void ClickAt(int x, int y) {
        SetCursorPos(x, y);
        System.Threading.Thread.Sleep(35);
        mouse_event(0x0002, 0, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(25);
        mouse_event(0x0004, 0, 0, 0, UIntPtr.Zero);
    }
}
"@
[AgyNewWin32]::SetProcessDPIAware() | Out-Null

$targetWsFull = ""
$targetWsName = ""
try {
    if ($env:AGY_TARGET_WS_B64) { $targetWsFull = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:AGY_TARGET_WS_B64)) }
    if ($env:AGY_TARGET_WS_NAME_B64) { $targetWsName = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:AGY_TARGET_WS_NAME_B64)) }
} catch {}

$agyPids = @{}
foreach ($ap in (Get-Process -Name 'Antigravity' -ErrorAction SilentlyContinue)) {
    $agyPids[[int]$ap.Id] = $true
}
if ($agyPids.Count -eq 0) {
    Write-Output "ERR:未检测到打开的 Antigravity 桌面窗口"
    exit 0
}

$root = [System.Windows.Automation.AutomationElement]::RootElement
$agyWin = $null
$openedTitles = @()
foreach ($el in $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition)) {
    try {
        if ($el.Current.NativeWindowHandle -eq 0) { continue }
        if (-not $agyPids.ContainsKey([int]$el.Current.ProcessId)) { continue }
        $wTitle = [string]$el.Current.Name
        if ($wTitle -ne "") { $openedTitles += $wTitle }
        if ($targetWsName -ne "") {
            $escName = [Regex]::Escape($targetWsName)
            $segRe = "(?i)(?:^|[\s\-\u2014\u2013\|:：/\\])$escName(?:$|[\s\-\u2014\u2013\|:：])"
            $fullMatch = ($targetWsFull -ne "" -and $wTitle.IndexOf($targetWsFull, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
            if (($wTitle -match $segRe) -or $fullMatch) {
                $agyWin = $el
                break
            }
        } else {
            $agyWin = $el
            if ($wTitle -match 'Antigravity') { break }
        }
    } catch {}
}
if ($null -eq $agyWin) {
    if ($targetWsName -ne "") {
        $openedDesc = if ($openedTitles.Count -gt 0) { ($openedTitles -join " / ") } else { "无" }
        Write-Output "ERR:电脑端未检测到工作区为「$targetWsName」的 Antigravity 窗口（当前已打开：$openedDesc），已拦截以防误投至其他项目"
    } else {
        Write-Output "ERR:未检测到打开的 Antigravity 桌面窗口"
    }
    exit 0
}

$hwnd = [IntPtr]$agyWin.Current.NativeWindowHandle
if ([AgyNewWin32]::IsIconic($hwnd)) {
    [AgyNewWin32]::ShowWindow($hwnd, 9) | Out-Null
    Start-Sleep -Milliseconds 140
}
try { (New-Object -ComObject WScript.Shell).AppActivate($agyWin.Current.ProcessId) | Out-Null } catch {}
[AgyNewWin32]::BringWindowToTop($hwnd) | Out-Null
[AgyNewWin32]::SetForegroundWindow($hwnd) | Out-Null
Start-Sleep -Milliseconds 80

function Activate-El($el) {
    $r = $el.Current.BoundingRectangle
    if (-not $r.IsEmpty -and $r.Width -gt 4 -and $r.Height -gt 4) {
        [AgyNewWin32]::ClickAt([int]($r.Left + [Math]::Min(80, $r.Width / 2)), [int]($r.Top + $r.Height / 2))
        return $true
    }
    $inv = $null
    if ($el.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$inv)) {
        $inv.Invoke()
        return $true
    }
    return $false
}

$sidebarDesc = $agyWin.FindAll([System.Windows.Automation.TreeScope]::Descendants, (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, "Sidebar")))
if ($sidebarDesc.Count -eq 0) {
    $btns = $agyWin.FindAll([System.Windows.Automation.TreeScope]::Descendants, (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)))
    foreach ($b in $btns) {
        if ($b.Current.Name -match '切换侧边栏|Toggle Sidebar') {
            Activate-El $b | Out-Null
            Start-Sleep -Milliseconds 180
            break
        }
    }
}

$orCond = New-Object System.Windows.Automation.OrCondition(
    (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)),
    (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Hyperlink))
)
$candidates = $agyWin.FindAll([System.Windows.Automation.TreeScope]::Descendants, $orCond)
$newBtn = $null
foreach ($c in $candidates) {
    $nm = [string]$c.Current.Name
    if ($nm -match '新建会话|新建对话|New Conversation|New Chat') {
        $newBtn = $c
        break
    }
}

if ($null -eq $newBtn) {
    Write-Output "ERR:未在桌面窗口中找到「新建会话」按钮"
    exit 0
}

Activate-El $newBtn | Out-Null
Start-Sleep -Milliseconds 120
Write-Output "OK:已在电脑端打开新对话窗口"
"""
    encoded = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
    run_env = sanitized_subprocess_env()
    if ws_full:
        run_env["AGY_TARGET_WS_B64"] = base64.b64encode(ws_full.encode("utf-8")).decode("ascii")
    if ws_name:
        run_env["AGY_TARGET_WS_NAME_B64"] = base64.b64encode(ws_name.encode("utf-8")).decode("ascii")
    with _DESKTOP_UIA_LOCK:
        try:
            res = subprocess.run(
                ["powershell.exe", "-Sta", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encoded],
                env=run_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=6,
                creationflags=CREATE_NO_WINDOW,
            )
            for ln in reversed([x.strip() for x in (res.stdout or "").splitlines() if x.strip()]):
                if ln.startswith("OK:"):
                    return (True, ln.removeprefix("OK:").strip())
                if ln.startswith("ERR:"):
                    return (False, ln.removeprefix("ERR:").strip())
            return (False, "打开电脑端新对话未返回确认")
        except Exception as exc:
            return (False, f"打开电脑端新对话异常：{exc}")


def create_and_send_antigravity_ide_new_chat(
    prompt: str,
    ide_store_dir: Path | None = None,
    workspace: str = "",
) -> tuple[bool, str, str]:
    """Create a brand-new conversation in the workspace-matched PC Antigravity window, submit `prompt`, and return `(ok, new_cid, note)`."""
    if sys.platform != "win32":
        return (False, "", "仅支持 Windows 桌面窗口投递")

    ws_full, ws_name = _normalize_workspace_target(workspace)
    ide_root = ide_store_dir if ide_store_dir is not None else (Path.home() / ".gemini" / "antigravity")
    brain_dir = ide_root / "brain"
    before_ids: set[str] = set()
    if brain_dir.is_dir():
        try:
            before_ids = {d.name for d in brain_dir.iterdir() if d.is_dir()}
        except OSError:
            pass

    ps_script = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class AgyCreateWin32 {
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, int dx, int dy, int dwData, UIntPtr dwExtraInfo);
    [DllImport("user32.dll")] public static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);

    public static void ClickAt(int x, int y) {
        SetCursorPos(x, y);
        System.Threading.Thread.Sleep(35);
        mouse_event(0x0002, 0, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(25);
        mouse_event(0x0004, 0, 0, 0, UIntPtr.Zero);
    }
    public static void PasteClip() {
        keybd_event(0x11, 0, 0, UIntPtr.Zero);
        keybd_event(0x56, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(25);
        keybd_event(0x56, 0, 0x0002, UIntPtr.Zero);
        keybd_event(0x11, 0, 0x0002, UIntPtr.Zero);
    }
    public static void PressEnter() {
        keybd_event(0x0D, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(25);
        keybd_event(0x0D, 0, 0x0002, UIntPtr.Zero);
    }
}
"@
[AgyCreateWin32]::SetProcessDPIAware() | Out-Null

$promptBytes = [Convert]::FromBase64String($env:AGY_PROMPT_B64)
$promptText = [System.Text.Encoding]::UTF8.GetString($promptBytes)
$ideBrainDir = $env:AGY_IDE_BRAIN_DIR

$targetWsFull = ""
$targetWsName = ""
try {
    if ($env:AGY_TARGET_WS_B64) { $targetWsFull = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:AGY_TARGET_WS_B64)) }
    if ($env:AGY_TARGET_WS_NAME_B64) { $targetWsName = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:AGY_TARGET_WS_NAME_B64)) }
} catch {}

$root = [System.Windows.Automation.AutomationElement]::RootElement
$agyWin = $null
$openedTitles = @()
foreach ($el in $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition)) {
    try {
        if ($el.Current.NativeWindowHandle -eq 0) { continue }
        $p = Get-Process -Id $el.Current.ProcessId -ErrorAction SilentlyContinue
        if ($null -eq $p -or $p.ProcessName -ne 'Antigravity') { continue }
        $wTitle = [string]$el.Current.Name
        if ($wTitle -ne "") { $openedTitles += $wTitle }
        if ($targetWsName -ne "") {
            $escName = [Regex]::Escape($targetWsName)
            $segRe = "(?i)(?:^|[\s\-\u2014\u2013\|:：/\\])$escName(?:$|[\s\-\u2014\u2013\|:：])"
            $fullMatch = ($targetWsFull -ne "" -and $wTitle.IndexOf($targetWsFull, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
            if (($wTitle -match $segRe) -or $fullMatch) {
                $agyWin = $el
                break
            }
        } else {
            $agyWin = $el
            if ($wTitle -match 'Antigravity') { break }
        }
    } catch {}
}
if ($null -eq $agyWin) {
    if ($targetWsName -ne "") {
        $openedDesc = if ($openedTitles.Count -gt 0) { ($openedTitles -join " / ") } else { "无" }
        Write-Output "ERR:电脑端未检测到工作区为「$targetWsName」的 Antigravity 窗口（当前已打开：$openedDesc），已拦截以防误投至其他项目"
    } else {
        Write-Output "ERR:未检测到打开的 Antigravity 桌面端窗口"
    }
    exit 0
}

$hwnd = [IntPtr]$agyWin.Current.NativeWindowHandle
if ([AgyCreateWin32]::IsIconic($hwnd)) {
    [AgyCreateWin32]::ShowWindow($hwnd, 9) | Out-Null
    Start-Sleep -Milliseconds 220
}
try { (New-Object -ComObject WScript.Shell).AppActivate($agyWin.Current.ProcessId) | Out-Null } catch {}
[AgyCreateWin32]::BringWindowToTop($hwnd) | Out-Null
[AgyCreateWin32]::SetForegroundWindow($hwnd) | Out-Null
Start-Sleep -Milliseconds 140

function Get-ActiveCid($winEl) {
    $docCond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Document
    )
    foreach ($d in $winEl.FindAll([System.Windows.Automation.TreeScope]::Descendants, $docCond)) {
        try {
            $vp = $d.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
            if ($null -ne $vp) {
                $u = [string]$vp.Current.Value
                if ($u -match '/c/([A-Za-z0-9_-]{6,80})') {
                    return $Matches[1]
                }
            }
        } catch {}
    }
    return ""
}

function Activate-El($el) {
    $r = $el.Current.BoundingRectangle
    if (-not $r.IsEmpty -and $r.Width -gt 4 -and $r.Height -gt 4) {
        [AgyCreateWin32]::ClickAt([int]($r.Left + [Math]::Min(80, $r.Width / 2)), [int]($r.Top + $r.Height / 2))
        return $true
    }
    $inv = $null
    if ($el.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$inv)) {
        $inv.Invoke()
        return $true
    }
    return $false
}

$prevCid = Get-ActiveCid $agyWin
$prevHasHistory = $false
if ($prevCid -ne "" -and $ideBrainDir -ne "") {
    $prevTf = Join-Path $ideBrainDir "$prevCid\.system_generated\logs\transcript.jsonl"
    if (Test-Path -LiteralPath $prevTf) {
        try {
            if ((Get-Item -LiteralPath $prevTf).Length -gt 0) { $prevHasHistory = $true }
        } catch { $prevHasHistory = $true }
    }
}

if ($prevHasHistory) {
    $sidebarDesc = $agyWin.FindAll([System.Windows.Automation.TreeScope]::Descendants, (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, "Sidebar")))
    if ($sidebarDesc.Count -eq 0) {
        $btns = $agyWin.FindAll([System.Windows.Automation.TreeScope]::Descendants, (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)))
        foreach ($b in $btns) {
            if ($b.Current.Name -match '切换侧边栏|Toggle Sidebar') {
                Activate-El $b | Out-Null
                Start-Sleep -Milliseconds 260
                break
            }
        }
    }
    $orCond = New-Object System.Windows.Automation.OrCondition(
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)),
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Hyperlink))
    )
    $newBtn = $null
    foreach ($c in $agyWin.FindAll([System.Windows.Automation.TreeScope]::Descendants, $orCond)) {
        if ([string]$c.Current.Name -match '新建会话|新建对话|New Conversation|New Chat') {
            $newBtn = $c
            break
        }
    }
    if ($null -eq $newBtn) {
        Write-Output "ERR:未找到桌面窗口「新建会话」按钮"
        exit 0
    }
    Activate-El $newBtn | Out-Null
    for ($i = 0; $i -lt 12; $i++) {
        Start-Sleep -Milliseconds 160
        $curCid = Get-ActiveCid $agyWin
        if ($curCid -ne $prevCid) { break }
    }
    $afterClickCid = Get-ActiveCid $agyWin
    if ($afterClickCid -ne "" -and $afterClickCid -eq $prevCid) {
        Write-Output "ERR:桌面窗口未能切换到新建会话页"
        exit 0
    }
}

$msgBox = $null
$wRect2 = $agyWin.Current.BoundingRectangle
$minTop2 = if (-not $wRect2.IsEmpty) { $wRect2.Top + 88 } else { 80 }
$inRe2 = 'Message input|Ask anything|输入任何问题|询问任何问题|有问题|发送消息|输入消息|向.*提问|Prompt|Chat input|继续对话'
$exRe2 = 'Editor content|Monaco|编辑器|Search|搜索|查找|Filter|筛选|Command|命令面板|Terminal|终端|xterm'
$orCondBox = New-Object System.Windows.Automation.OrCondition(
    (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::ComboBox)),
    (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Edit))
)
foreach ($bx2 in $agyWin.FindAll([System.Windows.Automation.TreeScope]::Descendants, $orCondBox)) {
    try {
        $r2 = $bx2.Current.BoundingRectangle
        if ($r2.IsEmpty -or $r2.Width -lt 130 -or $r2.Height -lt 16 -or $r2.Top -lt $minTop2) { continue }
        $nm2 = [string]$bx2.Current.Name
        $cls2 = [string]$bx2.Current.ClassName
        if ("$nm2 $cls2" -match $exRe2) { continue }
        if ($nm2 -match $inRe2) { $msgBox = $bx2; break }
    } catch {}
}
if ($null -eq $msgBox) {
    Write-Output "ERR:未找到新建会话输入框"
    exit 0
}
$boxRect = $msgBox.Current.BoundingRectangle
if ($boxRect.IsEmpty -or $boxRect.Width -lt 30 -or $boxRect.Height -lt 10) {
    Write-Output "ERR:新建会话输入框不可见"
    exit 0
}

$clipKind = "empty"
$oldClipText = ""
$oldClipImg = $null
$oldClipFiles = $null
try {
    if ([System.Windows.Forms.Clipboard]::ContainsText()) {
        $clipKind = "text"
        $oldClipText = [System.Windows.Forms.Clipboard]::GetText()
    } elseif ([System.Windows.Forms.Clipboard]::ContainsImage()) {
        $clipKind = "image"
        $oldClipImg = [System.Windows.Forms.Clipboard]::GetImage()
    } elseif ([System.Windows.Forms.Clipboard]::ContainsFileDropList()) {
        $clipKind = "files"
        $oldClipFiles = [System.Windows.Forms.Clipboard]::GetFileDropList()
    }
} catch {}

[AgyCreateWin32]::SetForegroundWindow($hwnd) | Out-Null
Start-Sleep -Milliseconds 40
if ([AgyCreateWin32]::GetForegroundWindow() -ne $hwnd) {
    Write-Output "ERR:桌面窗口未处于前台焦点，已安全中止新建投递"
    exit 0
}

[AgyCreateWin32]::ClickAt([int]($boxRect.Left + [Math]::Min(120, $boxRect.Width / 2)), [int]($boxRect.Top + $boxRect.Height / 2))
Start-Sleep -Milliseconds 140

[System.Windows.Forms.Clipboard]::SetText($promptText)
$clipSeqAfterSet = [AgyCreateWin32]::GetClipboardSequenceNumber()
Start-Sleep -Milliseconds 50

$newCid = ""
try {
    if ([AgyCreateWin32]::GetForegroundWindow() -ne $hwnd) {
        Write-Output "ERR:桌面窗口失去焦点，已安全中止新建投递"
        exit 0
    }
    [AgyCreateWin32]::PasteClip()
    Start-Sleep -Milliseconds 230
    if ([AgyCreateWin32]::GetForegroundWindow() -ne $hwnd) {
        Write-Output "ERR:粘贴后桌面窗口失去焦点，已中止回车提交（草稿保留在输入框）"
        exit 0
    }
    [AgyCreateWin32]::PressEnter()

    for ($w = 0; $w -lt 22; $w++) {
        Start-Sleep -Milliseconds 180
        $cand = Get-ActiveCid $agyWin
        if ($cand -ne "" -and ((-not $prevHasHistory) -or ($cand -ne $prevCid))) {
            $newCid = $cand
            break
        }
    }
} finally {
    try {
        if ([AgyCreateWin32]::GetClipboardSequenceNumber() -eq $clipSeqAfterSet) {
            if ($clipKind -eq "text") { [System.Windows.Forms.Clipboard]::SetText($oldClipText) }
            elseif ($clipKind -eq "image" -and $null -ne $oldClipImg) { [System.Windows.Forms.Clipboard]::SetImage($oldClipImg) }
            elseif ($clipKind -eq "files" -and $null -ne $oldClipFiles) { [System.Windows.Forms.Clipboard]::SetFileDropList($oldClipFiles) }
            else { [System.Windows.Forms.Clipboard]::Clear() }
        }
    } catch {}
}

Write-Output "OK:$newCid"
"""
    env = os.environ.copy()
    env["AGY_PROMPT_B64"] = base64.b64encode((prompt or "").encode("utf-8")).decode("ascii")
    env["AGY_IDE_BRAIN_DIR"] = str(brain_dir)
    if ws_full:
        env["AGY_TARGET_WS_B64"] = base64.b64encode(ws_full.encode("utf-8")).decode("ascii")
    if ws_name:
        env["AGY_TARGET_WS_NAME_B64"] = base64.b64encode(ws_name.encode("utf-8")).decode("ascii")

    with _DESKTOP_UIA_LOCK:
        try:
            res = _run_powershell_script(ps_script, env=env, timeout=18, sta=True)
            ok_matched = False
            new_cid = ""
            for ln in reversed([x.strip() for x in (res.stdout or "").splitlines() if x.strip()]):
                if ln.startswith("OK:"):
                    ok_matched = True
                    new_cid = ln.removeprefix("OK:").strip()
                    break
                if ln.startswith("ERR:"):
                    return (False, "", ln.removeprefix("ERR:").strip())

            if not ok_matched:
                return (False, "", "新建桌面会话未返回确认")

            # Fallback: only accept an unambiguous single newly created brain/<uuid> directory
            if not new_cid and brain_dir.is_dir():
                for _ in range(10):
                    time.sleep(0.45)
                    try:
                        candidates = [
                            d
                            for d in brain_dir.iterdir()
                            if d.is_dir() and d.name != "tempmediaStorage" and d.name not in before_ids
                        ]
                        if len(candidates) == 1:
                            new_cid = candidates[0].name
                            break
                        if len(candidates) > 1:
                            break
                    except OSError:
                        pass

            if not new_cid:
                return (False, "", "未能唯一定位新建桌面会话 ID，请点击同步刷新")

            return (True, new_cid, "已在电脑端新建 Antigravity 会话并发送")
        except Exception as exc:
            return (False, "", f"新建桌面会话异常：{exc}")


def inspect_antigravity_ide_actions(conversation_id: str = "") -> list[dict[str, Any]]:
    """Read-only scan of open Antigravity IDE windows for pending confirmation buttons + bounded card context.

    Does NOT issue any auto-click token (enforces Branch B safety).
    Marks detections as `verified: False` when conversation ID or confirmation context cannot be confirmed.
    """
    if sys.platform != "win32":
        return []

    ps_script = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$reqCid = $env:AGY_REQ_CID
$exactAllow = @(
    'proceed', 'accept', 'accept all', 'allow', 'allow once', 'approve',
    'run', 'run command', 'continue', 'retry', 'confirm',
    '继续', '接受', '全部接受', '允许', '仅允许一次', '同意', '运行', '执行', '重试', '确认'
)

$walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
$root = [System.Windows.Automation.AutomationElement]::RootElement
$found = @()
foreach ($el in $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition)) {
    try {
        $hwnd = [long]$el.Current.NativeWindowHandle
        if ($hwnd -eq 0) { continue }
        $p = Get-Process -Id $el.Current.ProcessId -ErrorAction SilentlyContinue
        if ($null -eq $p -or $p.ProcessName -ne 'Antigravity') { continue }

        $activeCid = ""
        $docCond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Document)
        foreach ($d in $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, $docCond)) {
            try {
                $vp = $d.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
                if ($null -ne $vp -and ([string]$vp.Current.Value -match '/c/([A-Za-z0-9_-]{6,80})')) {
                    $activeCid = $Matches[1]
                    break
                }
            } catch {}
        }
        if ($reqCid -ne "" -and $activeCid -ne "" -and $activeCid -ne $reqCid) { continue }

        $btnCond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)
        foreach ($b in $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, $btnCond)) {
            try {
                if (-not $b.Current.IsEnabled -or $b.Current.IsOffscreen) { continue }
                $invCheck = $null
                if (-not $b.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$invCheck)) { continue }
                $nm = ([string]$b.Current.Name).Trim()
                if ($exactAllow -notcontains $nm.ToLowerInvariant()) { continue }
                $r = $b.Current.BoundingRectangle
                if ($r.IsEmpty -or $r.Width -lt 18 -or $r.Height -lt 14) { continue }

                # Collect bounded context text from ancestor card container (up to 6 levels, 400 chars)
                $ctxParts = New-Object System.Collections.Generic.List[string]
                $container = $b
                for ($depth = 0; $depth -lt 5; $depth++) {
                    $par = $walker.GetParent($container)
                    if ($null -eq $par -or [long]$par.Current.NativeWindowHandle -eq $hwnd) { break }
                    $container = $par
                    $pr = $container.Current.BoundingRectangle
                    if (-not $pr.IsEmpty -and $pr.Height -ge 72 -and $pr.Width -ge 180) { break }
                }
                if ($null -ne $container) {
                    $txtCond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Text)
                    foreach ($tNode in $container.FindAll([System.Windows.Automation.TreeScope]::Descendants, $txtCond)) {
                        $tStr = ([string]$tNode.Current.Name).Trim()
                        if ($tStr -and $tStr -ne $nm -and $ctxParts.Count -lt 12) {
                            $ctxParts.Add($tStr)
                        }
                    }
                }
                $rawCtx = ($ctxParts -join ' · ')
                $isTrunc = $false
                if ($rawCtx.Length -gt 400) {
                    $rawCtx = $rawCtx.Substring(0, 400)
                    $isTrunc = $true
                }

                $found += [PSCustomObject]@{
                    hwnd = $hwnd
                    cid  = $activeCid
                    label = $nm
                    context_summary = $rawCtx
                    truncated = $isTrunc
                }
                if ($found.Count -ge 6) { break }
            } catch {}
        }
    } catch {}
}
ConvertTo-Json -InputObject @($found) -Compress
"""
    req_cid = (conversation_id or "").strip()
    env = os.environ.copy()
    env["AGY_REQ_CID"] = req_cid

    try:
        res = _run_powershell_script(ps_script, env=env, timeout=6, sta=True)
        raw = (res.stdout or "").strip()
        if not raw or raw == "null":
            return []
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            parsed = [parsed]
        if not isinstance(parsed, list):
            return []

        out: list[dict[str, Any]] = []
        for item in parsed[:6]:
            if not isinstance(item, dict):
                continue
            hwnd = int(item.get("hwnd") or 0)
            label = str(item.get("label") or "").strip()
            cid = str(item.get("cid") or "").strip()
            ctx = str(item.get("context_summary") or "").strip()
            trunc = bool(item.get("truncated"))
            if not hwnd or not label:
                continue

            # Strict fail-closed verification flags
            verified = True
            reason = ""
            if not cid or (req_cid and cid != req_cid):
                verified = False
                reason = "unverified_window"
            elif not ctx:
                verified = False
                reason = "missing_context"
            elif trunc:
                verified = False
                reason = "context_truncated"

            ekey = hashlib.sha256(f"{hwnd}|{cid}|{label}|{ctx[:160]}".encode("utf-8")).hexdigest()[:16]
            out.append(
                {
                    "hwnd": hwnd,
                    "conversation_id": cid,
                    "label": label,
                    "context_summary": ctx,
                    "truncated": trunc,
                    "verified": verified,
                    "reason": reason,
                    "mode": "manual_screen_only",
                    "event_key": ekey,
                }
            )
        return out
    except Exception as exc:
        logger.debug("inspect_antigravity_ide_actions failed: %s", exc)
        return []


def invoke_antigravity_ide_action(action_token: str) -> tuple[bool, str]:
    """Branch B safety policy: Stayy disables blind token-based button invocation."""
    _ = action_token
    return (
        False,
        "为防连续同文审批弹窗替身误触，Stayy 已禁用盲点自动放行，请使用 3.2× 放大镜看屏手动点击。",
    )


ALLOWED_REMOTE_KEYS: dict[str, int] = {
    "enter": 0x0D,
    "esc": 0x1B,
    "space": 0x20,
    "tab": 0x09,
    "backspace": 0x08,
    "delete": 0x2E,
    "up": 0x26,
    "down": 0x28,
    "left": 0x25,
    "right": 0x27,
    "home": 0x24,
    "end": 0x23,
    "pgup": 0x21,
    "pgdn": 0x22,
}

ALLOWED_REMOTE_HOTKEYS: dict[str, tuple[list[int], int]] = {
    "ctrl+c": ([0x11], 0x43),
    "ctrl+v": ([0x11], 0x56),
    "ctrl+x": ([0x11], 0x58),
    "ctrl+z": ([0x11], 0x5A),
    "ctrl+y": ([0x11], 0x59),
    "ctrl+a": ([0x11], 0x41),
    "ctrl+s": ([0x11], 0x53),
    "ctrl+w": ([0x11], 0x57),
    "ctrl+r": ([0x11], 0x52),
    "ctrl+f": ([0x11], 0x46),
    "ctrl+shift+p": ([0x11, 0x10], 0x50),
    "ctrl+`": ([0x11], 0xC0),
    "alt+tab": ([0x12], 0x09),
    "win+d": ([0x5B], 0x44),
}


def _send_unicode_text_win32(text: str, press_enter: bool = False) -> int:
    """Inject single-line Unicode UTF-16LE code units in atomic chunks via Win32 `SendInput(KEYEVENTF_UNICODE)`.

    Embedded CR/LF characters are converted to spaces so `press_enter=False` can NEVER accidentally execute
    commands or submit chat forms; `VK_RETURN` is sent strictly at the end only when `press_enter=True`.
    Returns the number of characters successfully delivered.
    """
    import ctypes
    from ctypes import wintypes

    ULONG_PTR = ctypes.c_uint64 if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_uint32

    class KEYBDINPUT(ctypes.Structure):
        _fields_ = [
            ("wVk", wintypes.WORD),
            ("wScan", wintypes.WORD),
            ("dwFlags", wintypes.DWORD),
            ("time", wintypes.DWORD),
            ("dwExtraInfo", ULONG_PTR),
        ]

    class MOUSEINPUT(ctypes.Structure):
        _fields_ = [
            ("dx", wintypes.LONG),
            ("dy", wintypes.LONG),
            ("mouseData", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("time", wintypes.DWORD),
            ("dwExtraInfo", ULONG_PTR),
        ]

    class _INPUT_UNION(ctypes.Union):
        _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]

    class INPUT(ctypes.Structure):
        _fields_ = [("type", wintypes.DWORD), ("u", _INPUT_UNION)]

    safe_single_line = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    send_input_fn = ctypes.windll.user32.SendInput
    send_input_fn.argtypes = [wintypes.UINT, ctypes.c_void_p, ctypes.c_int]
    send_input_fn.restype = wintypes.UINT

    delivered_chars = 0
    chunk_size = 64
    for start_idx in range(0, len(safe_single_line), chunk_size):
        sub = safe_single_line[start_idx : start_idx + chunk_size]
        batch: list[INPUT] = []
        for ch in sub:
            utf16_bytes = ch.encode("utf-16-le")
            for offset in range(0, len(utf16_bytes), 2):
                unit = int.from_bytes(utf16_bytes[offset : offset + 2], "little")
                for flg in (0x0004, 0x0004 | 0x0002):
                    inp = INPUT(type=1)
                    inp.u.ki = KEYBDINPUT(0, unit, flg, 0, 0)
                    batch.append(inp)
        if not batch:
            continue
        arr = (INPUT * len(batch))(*batch)
        sent = int(send_input_fn(len(batch), ctypes.byref(arr), ctypes.sizeof(INPUT)))
        if sent != len(batch):
            if delivered_chars == 0 and sent == 0:
                raise RuntimeError("Win32 SendInput 被系统安全策略拦截（如当前前台为管理员权限窗口）")
            raise RuntimeError(f"输入仅部分送达（已完成约 {delivered_chars} 字，后续被目标窗口中断，未重复重发）")
        delivered_chars += len(sub)

    if press_enter:
        ent_batch: list[INPUT] = []
        for flg in (0, 0x0002):
            inp = INPUT(type=1)
            inp.u.ki = KEYBDINPUT(0x0D, 0, flg, 0, 0)
            ent_batch.append(inp)
        ent_arr = (INPUT * 2)(*ent_batch)
        sent_ent = int(send_input_fn(2, ctypes.byref(ent_arr), ctypes.sizeof(INPUT)))
        if sent_ent != 2:
            raise RuntimeError(f"已输入 {delivered_chars} 字，但末尾回车键未能完整送达")

    return delivered_chars


def perform_desktop_remote_input(
    action: str,
    x_ratio: float | None = None,
    y_ratio: float | None = None,
    key_name: str = "",
    text: str = "",
    *,
    monitor_id: str = "all",
    expected_device: str = "",
    expected_rect_sig: str = "",
    expected_topology_sig: str = "",
    strict_topology: bool = False,
    pre_dispatch_guard: Callable[[], bool] | None = None,
) -> tuple[bool, str]:
    """Perform DPI-accurate remote mouse/scroll (0-px cursor verify + anti-misclick guard), whitelisted key/hotkey, or Unicode text input on Windows."""
    _ACTIVE_INPUT_GUARD_TLS.last_clicks_completed = 0
    if sys.platform != "win32":
        return (False, "仅支持 Windows 远程桌面控制")

    act = (action or "").strip().lower()
    allowed_actions = {
        "click",
        "double_click",
        "right_click",
        "move",
        "scroll_up",
        "scroll_down",
        "key",
        "hotkey",
        "type_text",
    }
    if act not in allowed_actions:
        return (False, f"不支持的远程动作：{act}")

    xr = 0.5
    yr = 0.5
    vk = 0
    hotkey_spec: tuple[list[int], int] | None = None
    clean_text = ""

    if act == "key":
        k_clean = (key_name or "").strip().lower()
        if k_clean not in ALLOWED_REMOTE_KEYS:
            return (False, f"按键不在安全白名单中：{k_clean}")
        vk = ALLOWED_REMOTE_KEYS[k_clean]
    elif act == "hotkey":
        hk_clean = (key_name or "").strip().lower()
        if hk_clean not in ALLOWED_REMOTE_HOTKEYS:
            return (False, f"组合键不在安全白名单中：{hk_clean}")
        hotkey_spec = ALLOWED_REMOTE_HOTKEYS[hk_clean]
    elif act == "type_text":
        clean_text = str(text or "").replace("\x00", "")
        if not clean_text:
            return (False, "输入文本不能为空")
        if len(clean_text) > 2000:
            return (False, "单次直输文本上限为 2000 字")
    else:
        if x_ratio is None or y_ratio is None or isinstance(x_ratio, bool) or isinstance(y_ratio, bool):
            return (False, "远程坐标格式无效")
        try:
            xr_val = float(x_ratio)
            yr_val = float(y_ratio)
        except (TypeError, ValueError, OverflowError):
            return (False, "远程坐标格式无效")
        if not (math.isfinite(xr_val) and math.isfinite(yr_val)):
            return (False, "远程坐标必须为有限数值")
        if xr_val < 0.0 or xr_val > 1.0 or yr_val < 0.0 or yr_val > 1.0:
            return (False, "远程坐标超出屏幕边界")
        xr = xr_val
        yr = yr_val

    _ensure_win32_dpi_aware()
    with _DESKTOP_UIA_LOCK:
        eff_guard = (
            pre_dispatch_guard
            if pre_dispatch_guard is not None
            else getattr(_ACTIVE_INPUT_GUARD_TLS, "guard", None)
        )

        def _check_guard() -> tuple[bool, str] | None:
            if eff_guard is not None and not eff_guard():
                return (False, "会话已失效或远程桌面授权已撤销，已取消输入")
            return None

        guard_err = _check_guard()
        if guard_err is not None:
            return guard_err

        try:
            import ctypes
            from ctypes import wintypes

            px = 0
            py = 0
            topo: MonitorTopology | None = None
            target_rect: MonitorRect | None = None
            if act in {"move", "click", "double_click", "right_click", "scroll_up", "scroll_down"}:
                topo = enumerate_monitors()
                needs_check = bool(
                    strict_topology
                    or expected_topology_sig
                    or expected_rect_sig
                    or expected_device
                    or ((monitor_id or "all").strip() != "all")
                )
                if needs_check:
                    ok_tgt, target_rect, err_reason = validate_input_target(
                        topo,
                        monitor_id,
                        expected_device=expected_device,
                        expected_rect_sig=expected_rect_sig,
                        expected_topology_sig=expected_topology_sig,
                        require_topology_sig=strict_topology,
                    )
                    if not ok_tgt or target_rect is None:
                        return (False, err_reason)
                else:
                    target_rect = topo.virtual_rect
                px, py = map_ratio_to_screen_xy(xr, yr, target_rect)
                if not is_point_in_any_monitor(topo, px, py):
                    return (False, "目标坐标落在实际显示器范围之外（异形多屏空白区），已拦截误触")

            user32 = ctypes.windll.user32
            user32.mouse_event.argtypes = [
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.DWORD,
                ctypes.c_size_t,
            ]
            user32.keybd_event.argtypes = [
                wintypes.BYTE,
                wintypes.BYTE,
                wintypes.DWORD,
                ctypes.c_size_t,
            ]
            user32.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
            user32.SetCursorPos.restype = wintypes.BOOL
            user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
            user32.GetCursorPos.restype = wintypes.BOOL

            # Note: Win32 SetCursorPos/GetCursorPos/mouse_event are discrete syscalls, not a kernel transaction;
            # 0-px exact readback, removing pre-press dwell sleep, and pre-press checks minimize drift/cross-screen races.
            def _verify_cursor_still_at_target() -> tuple[bool, str] | None:
                g_err = _check_guard()
                if g_err is not None:
                    return g_err
                pt = wintypes.POINT()
                if not user32.GetCursorPos(ctypes.byref(pt)):
                    return (False, f"光标实际位置核验失败 ({px}, {py})，已取消输入")
                ax, ay = int(pt.x), int(pt.y)
                if (
                    ax != px
                    or ay != py
                    or (
                        target_rect is not None
                        and not (target_rect.left <= ax < target_rect.right and target_rect.top <= ay < target_rect.bottom)
                    )
                    or (topo is not None and not is_point_in_any_monitor(topo, ax, ay))
                ):
                    return (
                        False,
                        f"光标实际位置 ({ax}, {ay}) 与目标 ({px}, {py}) 不符或已越出目标屏幕，已取消输入",
                    )
                return None

            def _move_cursor_checked() -> tuple[bool, str] | None:
                g_err = _check_guard()
                if g_err is not None:
                    return g_err
                if not user32.SetCursorPos(px, py):
                    return (False, f"光标定位至 ({px}, {py}) 失败，已取消输入")
                return _verify_cursor_still_at_target()

            if act == "move":
                err = _move_cursor_checked()
                if err is not None:
                    return err
                return (True, f"已移动光标至 ({px}, {py})")
            if act == "click":
                err = _move_cursor_checked()
                if err is not None:
                    return err
                user32.mouse_event(0x0002, 0, 0, 0, 0)
                time.sleep(0.015)
                user32.mouse_event(0x0004, 0, 0, 0, 0)
                _ACTIVE_INPUT_GUARD_TLS.last_clicks_completed = 1
                return (True, f"已点击桌面 ({px}, {py})")
            if act == "double_click":
                err = _move_cursor_checked()
                if err is not None:
                    return err
                user32.mouse_event(0x0002, 0, 0, 0, 0)
                time.sleep(0.012)
                user32.mouse_event(0x0004, 0, 0, 0, 0)
                _ACTIVE_INPUT_GUARD_TLS.last_clicks_completed = 1
                time.sleep(0.035)
                err2 = _verify_cursor_still_at_target()
                if err2 is not None:
                    return (False, f"已单击一次，第二次点击已取消：{err2[1]}")
                user32.mouse_event(0x0002, 0, 0, 0, 0)
                time.sleep(0.012)
                user32.mouse_event(0x0004, 0, 0, 0, 0)
                _ACTIVE_INPUT_GUARD_TLS.last_clicks_completed = 2
                return (True, f"已双击桌面 ({px}, {py})")
            if act == "right_click":
                err = _move_cursor_checked()
                if err is not None:
                    return err
                user32.mouse_event(0x0008, 0, 0, 0, 0)
                time.sleep(0.015)
                user32.mouse_event(0x0010, 0, 0, 0, 0)
                _ACTIVE_INPUT_GUARD_TLS.last_clicks_completed = 1
                return (True, f"已右键点击 ({px}, {py})")
            if act in {"scroll_up", "scroll_down"}:
                err = _move_cursor_checked()
                if err is not None:
                    return err
                delta = 360 if act == "scroll_up" else (-360 & 0xFFFFFFFF)
                user32.mouse_event(0x0800, 0, 0, delta, 0)
                return (True, "已滚动画面")
            if act == "key":
                user32.keybd_event(vk, 0, 0, 0)
                time.sleep(0.015)
                user32.keybd_event(vk, 0, 0x0002, 0)
                return (True, f"已发送按键 {key_name.upper()}")
            if act == "hotkey" and hotkey_spec is not None:
                mods, main_vk = hotkey_spec
                pressed_mods: list[int] = []
                try:
                    for mv in mods:
                        user32.keybd_event(mv, 0, 0, 0)
                        pressed_mods.append(mv)
                    time.sleep(0.012)
                    user32.keybd_event(main_vk, 0, 0, 0)
                    time.sleep(0.018)
                    user32.keybd_event(main_vk, 0, 0x0002, 0)
                finally:
                    for mv in reversed(pressed_mods):
                        user32.keybd_event(mv, 0, 0x0002, 0)
                return (True, f"已发送快捷键 {key_name.upper()}")
            if act == "type_text":
                press_ent = (key_name or "").strip().lower() == "enter"
                n_sent = _send_unicode_text_win32(clean_text, press_enter=press_ent)
                suffix = " 并回车" if press_ent else ""
                return (True, f"已输入 {n_sent} 字到电脑焦点{suffix}")
            return (False, "未知动作")
        except Exception as exc:
            return (False, f"远程桌面输入异常：{exc}")

def get_pc_clipboard_text(max_chars: int = 12000) -> dict[str, Any]:
    """Read plain text from the PC clipboard safely without persisting sensitive content."""
    if sys.platform != "win32":
        return {"ok": False, "text": "", "truncated": False}

    ps_script = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms
if ([System.Windows.Forms.Clipboard]::ContainsText()) {
    $t = [System.Windows.Forms.Clipboard]::GetText()
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($t))
    Write-Output "CLIP_B64:$b64"
} else {
    Write-Output "CLIP_EMPTY"
}
"""
    encoded = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
    with _DESKTOP_UIA_LOCK:
        try:
            res = subprocess.run(
                ["powershell.exe", "-Sta", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encoded],
                env=sanitized_subprocess_env(),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                creationflags=CREATE_NO_WINDOW,
            )
            for ln in reversed([x.strip() for x in (res.stdout or "").splitlines() if x.strip()]):
                if ln.startswith("CLIP_B64:"):
                    raw_txt = base64.b64decode(ln.removeprefix("CLIP_B64:")).decode("utf-8", errors="replace")
                    truncated = len(raw_txt) > max_chars
                    return {"ok": True, "text": raw_txt[:max_chars], "truncated": truncated, "length": len(raw_txt)}
                if ln == "CLIP_EMPTY":
                    return {"ok": True, "text": "", "truncated": False, "length": 0}
            return {"ok": False, "text": "", "truncated": False}
        except Exception as exc:
            return {"ok": False, "text": "", "truncated": False, "error": str(exc)}


def set_pc_clipboard_text(text: str) -> tuple[bool, str]:
    """Write UTF-8 text from mobile directly into the PC Windows clipboard."""
    if sys.platform != "win32":
        return (False, "仅支持 Windows 剪贴板同步")
    val = str(text or "")
    if not val:
        return (False, "剪贴板文本为空")
    if len(val.encode("utf-8")) > 65536:
        return (False, "文本超过 64KB 安全上限")

    ps_script = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms
$bytes = [Convert]::FromBase64String($env:AGY_CLIP_SET_B64)
$txt = [System.Text.Encoding]::UTF8.GetString($bytes)
[System.Windows.Forms.Clipboard]::SetText($txt)
Write-Output "OK"
"""
    encoded = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
    env = sanitized_subprocess_env()
    env["AGY_CLIP_SET_B64"] = base64.b64encode(val.encode("utf-8")).decode("ascii")
    with _DESKTOP_UIA_LOCK:
        try:
            res = subprocess.run(
                ["powershell.exe", "-Sta", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encoded],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                creationflags=CREATE_NO_WINDOW,
            )
            if "OK" in (res.stdout or ""):
                return (True, f"已写入电脑剪贴板（{len(val)} 字）")
            return (False, "写入电脑剪贴板未确认")
        except Exception as exc:
            return (False, f"写入电脑剪贴板失败：{exc}")


def inspect_pc_system_and_ports(workspace: Path | None = None) -> dict[str, Any]:
    """Return a fast read-only snapshot of PC CPU/RAM/Disk/Battery & active local dev ports."""
    target_disk = workspace if (workspace and workspace.exists()) else Path.cwd()
    disk_free_gb = 0.0
    disk_total_gb = 0.0
    try:
        du = shutil.disk_usage(target_disk)
        disk_free_gb = round(du.free / (1024**3), 1)
        disk_total_gb = round(du.total / (1024**3), 1)
    except OSError:
        pass

    info: dict[str, Any] = {
        "cpu_pct": 0,
        "ram_used_gb": 0.0,
        "ram_total_gb": 0.0,
        "ram_pct": 0,
        "disk_free_gb": disk_free_gb,
        "disk_total_gb": disk_total_gb,
        "battery_pct": None,
        "charging": None,
        "ports": [],
    }
    if sys.platform != "win32":
        return info

    ps_script = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Measure-Object -Property LoadPercentage -Average
$bat = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1
$totalMb = if ($os) { [double]$os.TotalVisibleMemorySize / 1024.0 } else { 0 }
$freeMb = if ($os) { [double]$os.FreePhysicalMemory / 1024.0 } else { 0 }
$usedMb = [Math]::Max(0, $totalMb - $freeMb)

$conns = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalPort -ge 1024 -and $_.LocalPort -lt 49152 } |
    Sort-Object LocalPort
$seenPorts = @{}
$ports = @()
foreach ($c in $conns) {
    $pt = [int]$c.LocalPort
    if ($seenPorts.ContainsKey($pt)) { continue }
    $p = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
    $pname = if ($p) { [string]$p.ProcessName } else { "" }
    if ($pname -in @("svchost", "System", "lsass", "services", "wininit", "spoolsv")) { continue }
    $seenPorts[$pt] = $true
    $ports += [PSCustomObject]@{
        port = $pt
        pid = [int]$c.OwningProcess
        process = $pname
        addr = [string]$c.LocalAddress
    }
    if ($ports.Count -ge 16) { break }
}

$out = [PSCustomObject]@{
    cpu_pct = if ($cpu -and $null -ne $cpu.Average) { [int][Math]::Round($cpu.Average) } else { 0 }
    ram_used_gb = [Math]::Round($usedMb / 1024.0, 1)
    ram_total_gb = [Math]::Round($totalMb / 1024.0, 1)
    ram_pct = if ($totalMb -gt 0) { [int][Math]::Round(($usedMb / $totalMb) * 100) } else { 0 }
    battery_pct = if ($bat) { [int]$bat.EstimatedChargeRemaining } else { $null }
    charging = if ($bat) { [bool]($bat.BatteryStatus -eq 2) } else { $null }
    ports = @($ports)
}
ConvertTo-Json -InputObject $out -Depth 4 -Compress
"""
    encoded = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encoded],
            env=sanitized_subprocess_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6,
            creationflags=CREATE_NO_WINDOW,
        )
        raw = (res.stdout or "").strip()
        if raw:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                info.update(parsed)
    except Exception as exc:
        logger.debug("inspect_pc_system_and_ports warning: %s", exc)
    return info


def _build_win32_window_apis() -> tuple[Any, Any, Any]:
    """Create isolated WinDLL handles with explicit 64-bit Win32 prototypes for window enumeration & focus."""
    import ctypes
    from ctypes import wintypes

    u32 = ctypes.WinDLL("user32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    try:
        dwm: Any = ctypes.WinDLL("dwmapi", use_last_error=True)
        dwm.DwmGetWindowAttribute.argtypes = [wintypes.HWND, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
        dwm.DwmGetWindowAttribute.restype = ctypes.c_long
    except Exception:
        dwm = None

    u32.GetForegroundWindow.argtypes = []
    u32.GetForegroundWindow.restype = wintypes.HWND
    u32.IsWindow.argtypes = [wintypes.HWND]
    u32.IsWindow.restype = wintypes.BOOL
    u32.IsWindowVisible.argtypes = [wintypes.HWND]
    u32.IsWindowVisible.restype = wintypes.BOOL
    u32.IsIconic.argtypes = [wintypes.HWND]
    u32.IsIconic.restype = wintypes.BOOL
    u32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
    u32.GetWindowLongW.restype = ctypes.c_long
    u32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    u32.GetWindowTextLengthW.restype = ctypes.c_int
    u32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    u32.GetWindowTextW.restype = ctypes.c_int
    u32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    u32.GetWindowThreadProcessId.restype = wintypes.DWORD
    u32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    u32.ShowWindow.restype = wintypes.BOOL
    u32.BringWindowToTop.argtypes = [wintypes.HWND]
    u32.BringWindowToTop.restype = wintypes.BOOL
    u32.SetForegroundWindow.argtypes = [wintypes.HWND]
    u32.SetForegroundWindow.restype = wintypes.BOOL
    u32.AttachThreadInput.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.BOOL]
    u32.AttachThreadInput.restype = wintypes.BOOL

    k32.GetCurrentThreadId.argtypes = []
    k32.GetCurrentThreadId.restype = wintypes.DWORD
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    return u32, k32, dwm


def list_desktop_windows(max_items: int = 20) -> list[dict[str, Any]]:
    """Fast pure-Win32 enumeration of visible top-level desktop windows for remote switching."""
    if sys.platform != "win32":
        return []
    import ctypes
    from ctypes import wintypes

    safe_limit = min(max(1, int(max_items)), 30)
    try:
        user32, kernel32, dwmapi = _build_win32_window_apis()
    except Exception:
        return []

    fg_hwnd = int(user32.GetForegroundWindow() or 0)
    GWL_EXSTYLE = -20
    WS_EX_TOOLWINDOW = 0x00000080
    DWMWA_CLOAKED = 14
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    SKIP_TITLES = {"Program Manager", "Windows Input Experience", "Settings", "Microsoft Text Input Application"}

    def _proc_basename(pid: int) -> str:
        if pid <= 0:
            return ""
        hproc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not hproc:
            return ""
        try:
            buf = ctypes.create_unicode_buffer(260)
            sz = wintypes.DWORD(260)
            if kernel32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(sz)):
                return Path(buf.value).stem[:40]
        except Exception:
            pass
        finally:
            kernel32.CloseHandle(hproc)
        return ""

    windows: list[dict[str, Any]] = []
    EnumWindowsProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [EnumWindowsProc, wintypes.LPARAM]
    user32.EnumWindows.restype = wintypes.BOOL

    def _cb(hwnd: int, _lparam: int) -> int:
        if len(windows) >= safe_limit:
            return 0
        if not user32.IsWindowVisible(hwnd):
            return 1
        ex_style = int(user32.GetWindowLongW(hwnd, GWL_EXSTYLE) or 0)
        if ex_style & WS_EX_TOOLWINDOW:
            return 1
        if dwmapi is not None:
            cloaked = ctypes.c_int(0)
            try:
                if (
                    dwmapi.DwmGetWindowAttribute(
                        hwnd, DWMWA_CLOAKED, ctypes.byref(cloaked), ctypes.sizeof(cloaked)
                    )
                    == 0
                    and cloaked.value != 0
                ):
                    return 1
            except Exception:
                pass
        length = int(user32.GetWindowTextLengthW(hwnd) or 0)
        if length <= 0:
            return 1
        buf = ctypes.create_unicode_buffer(min(length + 1, 256))
        user32.GetWindowTextW(hwnd, buf, len(buf))
        title = buf.value.strip()
        if not title or title in SKIP_TITLES:
            return 1
        pid_val = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_val))
        pid = int(pid_val.value)
        windows.append(
            {
                "hwnd": int(hwnd),
                "title": title[:120],
                "process": _proc_basename(pid),
                "pid": pid,
                "minimized": bool(user32.IsIconic(hwnd)),
                "active": int(hwnd) == fg_hwnd,
            }
        )
        return 1

    try:
        user32.EnumWindows(EnumWindowsProc(_cb), 0)
    except Exception as exc:
        logger.debug("list_desktop_windows warning: %s", exc)
        return []
    return windows


def focus_desktop_window(hwnd: int) -> tuple[bool, str]:
    """Bring a visible top-level Win32 window to foreground under `_DESKTOP_UIA_LOCK` and active authorization gate."""
    if sys.platform != "win32":
        return False, "当前平台不支持窗口焦点切换。"
    try:
        target = int(hwnd)
    except (TypeError, ValueError):
        return False, "无效的窗口句柄。"
    if target <= 0:
        return False, "无效的窗口句柄。"
    with _DESKTOP_UIA_LOCK:
        guard = getattr(_ACTIVE_INPUT_GUARD_TLS, "guard", None)
        if guard is not None and not guard():
            return False, "桌面控制权限已撤销，已阻止切换窗口。"
        try:
            import ctypes

            user32, kernel32, _dwm = _build_win32_window_apis()
            if not user32.IsWindow(target) or not user32.IsWindowVisible(target):
                return False, "目标窗口已关闭或不可见。"
            SW_RESTORE = 9
            if user32.IsIconic(target):
                user32.ShowWindow(target, SW_RESTORE)
            fg = int(user32.GetForegroundWindow() or 0)
            cur_tid = int(kernel32.GetCurrentThreadId())
            fg_tid = int(user32.GetWindowThreadProcessId(fg, None)) if fg else 0
            tgt_tid = int(user32.GetWindowThreadProcessId(target, None))
            attached_fg = False
            attached_tgt = False
            try:
                if fg_tid and fg_tid != cur_tid:
                    attached_fg = bool(user32.AttachThreadInput(cur_tid, fg_tid, True))
                if tgt_tid and tgt_tid != cur_tid:
                    attached_tgt = bool(user32.AttachThreadInput(cur_tid, tgt_tid, True))
                user32.BringWindowToTop(target)
                user32.SetForegroundWindow(target)
            finally:
                if attached_tgt:
                    user32.AttachThreadInput(cur_tid, tgt_tid, False)
                if attached_fg:
                    user32.AttachThreadInput(cur_tid, fg_tid, False)
            length = int(user32.GetWindowTextLengthW(target) or 0)
            buf = ctypes.create_unicode_buffer(min(length + 1, 128)) if length > 0 else None
            if buf is not None:
                user32.GetWindowTextW(target, buf, len(buf))
                title = buf.value.strip()
            else:
                title = ""
            return True, f"已切换到窗口：{title}" if title else "已切换目标窗口"
        except Exception as exc:
            return False, f"切换窗口失败：{exc}"
