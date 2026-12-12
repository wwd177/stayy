"""Desktop capture, remote Win32 input, clipboard/system metrics, and facade re-exports for Stayy."""

from __future__ import annotations

import base64
import contextlib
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

from .ide_uia import (
    _DESKTOP_UIA_LOCK,
    _IDE_ACTION_LOCK,
    _IDE_ACTION_TOKENS,
    _normalize_workspace_target,
    _run_powershell_script,
    cancel_antigravity_ide_window_turn,
    create_and_send_antigravity_ide_new_chat,
    find_codex_cli_executable,
    inspect_antigravity_ide_actions,
    invoke_antigravity_ide_action,
    open_new_antigravity_ide_chat_window,
    send_prompt_to_antigravity_ide_window,
)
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
from .workspace_fs import (
    ALLOWED_IMAGE_EXTS,
    CREATE_NO_WINDOW,
    HIDDEN_DIR_SKIP,
    MAX_SEND_FILE_BYTES,
    MAX_SEND_IMAGE_BYTES,
    MODEL_ALIASES,
    SENSITIVE_FILENAMES,
    SENSITIVE_KEY_SUFFIXES,
    _READONLY_GIT_EXTRA_STRIP_ENV_KEYS,
    _build_readonly_git_argv,
    _parse_diff_git_header_paths,
    _resolve_inside_workspace,
    _run_git_diff_bounded,
    _safe_readonly_git_env,
    _unescape_git_c_quoted,
    get_workspace_commit_detail,
    get_workspace_file_diff,
    inspect_workspace_git,
    is_safe_outbound_file,
    is_sensitive_path,
    list_workspace_directory,
    prune_inbox,
    read_workspace_file_preview,
    sanitize_filename,
    search_workspace_files,
)

logger = logging.getLogger(__name__)
_ACTIVE_INPUT_GUARD_TLS = threading.local()
_GDIP_LOCK = threading.Lock()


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
