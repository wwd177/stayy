"""Optional Win32 system tray controller built with 64-bit-safe ctypes prototypes."""

from __future__ import annotations

import ctypes
import logging
import sys
import threading
from collections.abc import Callable
from typing import Any

logger = logging.getLogger("stayy.win_tray")

if sys.platform == "win32":
    from ctypes import wintypes

_NIM_ADD = 0x00000000
_NIM_MODIFY = 0x00000001
_NIM_DELETE = 0x00000002
_NIF_MESSAGE = 0x00000001
_NIF_ICON = 0x00000002
_NIF_TIP = 0x00000004
_WM_USER = 0x0400
_WM_TRAYICON = _WM_USER + 20
_WM_CLOSE = 0x0010
_WM_DESTROY = 0x0002
_WM_COMMAND = 0x0111
_WM_RBUTTONUP = 0x0205
_WM_LBUTTONDBLCLK = 0x0203
_MF_STRING = 0x00000000
_MF_SEPARATOR = 0x00000800
_TPM_RETURNCMD = 0x0100
_IDI_APPLICATION = 32512

CMD_SHOW_WINDOW = 1001
CMD_EXIT_APP = 1002


def build_tray_menu_items(
    *,
    running: bool,
    host_label: str = "Stayy",
    ecosystem_summary: str = "",
) -> list[dict[str, Any]]:
    """Build deterministic tray menu metadata shared by UI and tests."""
    clean_host = str(host_label or "Stayy").strip() or "Stayy"
    state_txt = "运行中" if running else "已暂停"
    items: list[dict[str, Any]] = [
        {"id": CMD_SHOW_WINDOW, "kind": "item", "label": f"显示 {clean_host} 控制台"},
        {"id": 0, "kind": "status", "label": f"服务状态：{state_txt}", "enabled": False},
    ]
    clean_eco = str(ecosystem_summary or "").strip()
    if clean_eco:
        items.append({"id": 0, "kind": "status", "label": clean_eco[:72], "enabled": False})
    items.extend(
        [
            {"id": 0, "kind": "separator"},
            {"id": CMD_EXIT_APP, "kind": "item", "label": "停止后台并退出 Stayy"},
        ]
    )
    return items


class WindowsTrayController:
    """Thread-isolated Windows Shell_NotifyIconW tray controller with clean shutdown."""

    def __init__(
        self,
        *,
        host_label: str = "Stayy",
        tooltip: str = "Stayy — 桌面控制中心",
        on_show: Callable[[], None] | None = None,
        on_exit: Callable[[], None] | None = None,
        icon_path: Any = None,
    ) -> None:
        self.host_label = str(host_label or "Stayy").strip() or "Stayy"
        self.tooltip = str(tooltip or "Stayy").strip()[:120]
        self._on_show = on_show
        self._on_exit = on_exit
        self._icon_path = icon_path
        self._running = True
        self._ecosystem_summary = ""
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop_evt = threading.Event()
        self._hwnd: int = 0
        self._active = False

    @staticmethod
    def is_supported() -> bool:
        return sys.platform == "win32"

    def set_service_running(self, running: bool) -> None:
        self._running = bool(running)

    def set_ecosystem_summary(self, summary: str) -> None:
        self._ecosystem_summary = str(summary or "").strip()[:72]

    def snapshot_menu(self) -> list[dict[str, Any]]:
        return build_tray_menu_items(
            running=self._running,
            host_label=self.host_label,
            ecosystem_summary=self._ecosystem_summary,
        )

    def start(self) -> bool:
        if not self.is_supported():
            return False
        with self._lock:
            if self._active or (self._thread is not None and self._thread.is_alive()):
                return True
            self._stop_evt.clear()
            ready_evt = threading.Event()
            started_ok = [False]

            def _tray_thread() -> None:
                try:
                    user32 = ctypes.WinDLL("user32", use_last_error=True)
                    shell32 = ctypes.WinDLL("shell32", use_last_error=True)

                    LRESULT = ctypes.c_ssize_t
                    WPARAM = ctypes.c_size_t
                    LPARAM = ctypes.c_ssize_t
                    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, WPARAM, LPARAM)

                    class NOTIFYICONDATAW(ctypes.Structure):
                        _fields_ = [
                            ("cbSize", wintypes.DWORD),
                            ("hWnd", wintypes.HWND),
                            ("uID", wintypes.UINT),
                            ("uFlags", wintypes.UINT),
                            ("uCallbackMessage", wintypes.UINT),
                            ("hIcon", wintypes.HICON),
                            ("szTip", wintypes.WCHAR * 128),
                            ("dwState", wintypes.DWORD),
                            ("dwStateMask", wintypes.DWORD),
                            ("szInfo", wintypes.WCHAR * 256),
                            ("uTimeoutOrVersion", wintypes.UINT),
                            ("szInfoTitle", wintypes.WCHAR * 64),
                            ("dwInfoFlags", wintypes.DWORD),
                            ("guidItem", ctypes.c_byte * 16),
                            ("hBalloonIcon", wintypes.HICON),
                        ]

                    class POINT(ctypes.Structure):
                        _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]

                    user32.CreateWindowExW.argtypes = [
                        wintypes.DWORD,
                        wintypes.LPCWSTR,
                        wintypes.LPCWSTR,
                        wintypes.DWORD,
                        ctypes.c_int,
                        ctypes.c_int,
                        ctypes.c_int,
                        ctypes.c_int,
                        wintypes.HWND,
                        wintypes.HMENU,
                        wintypes.HINSTANCE,
                        wintypes.LPVOID,
                    ]
                    user32.CreateWindowExW.restype = wintypes.HWND
                    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
                    user32.DefWindowProcW.restype = LRESULT
                    user32.DestroyWindow.argtypes = [wintypes.HWND]
                    user32.DestroyWindow.restype = wintypes.BOOL
                    user32.LoadIconW.argtypes = [wintypes.HINSTANCE, ctypes.c_void_p]
                    user32.LoadIconW.restype = wintypes.HICON
                    user32.LoadImageW.argtypes = [
                        wintypes.HINSTANCE,
                        wintypes.LPCWSTR,
                        wintypes.UINT,
                        ctypes.c_int,
                        ctypes.c_int,
                        wintypes.UINT,
                    ]
                    user32.LoadImageW.restype = wintypes.HANDLE
                    user32.DestroyIcon.argtypes = [wintypes.HICON]
                    user32.DestroyIcon.restype = wintypes.BOOL
                    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
                    user32.PostMessageW.restype = wintypes.BOOL
                    user32.CreatePopupMenu.argtypes = []
                    user32.CreatePopupMenu.restype = wintypes.HMENU
                    user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, WPARAM, wintypes.LPCWSTR]
                    user32.AppendMenuW.restype = wintypes.BOOL
                    user32.TrackPopupMenu.argtypes = [
                        wintypes.HMENU,
                        wintypes.UINT,
                        ctypes.c_int,
                        ctypes.c_int,
                        ctypes.c_int,
                        wintypes.HWND,
                        ctypes.c_void_p,
                    ]
                    user32.TrackPopupMenu.restype = wintypes.BOOL
                    user32.DestroyMenu.argtypes = [wintypes.HMENU]
                    user32.DestroyMenu.restype = wintypes.BOOL
                    user32.GetCursorPos.argtypes = [ctypes.POINTER(POINT)]
                    user32.GetCursorPos.restype = wintypes.BOOL
                    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
                    user32.SetForegroundWindow.restype = wintypes.BOOL
                    user32.PeekMessageW.argtypes = [
                        ctypes.POINTER(wintypes.MSG),
                        wintypes.HWND,
                        wintypes.UINT,
                        wintypes.UINT,
                        wintypes.UINT,
                    ]
                    user32.PeekMessageW.restype = wintypes.BOOL
                    user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
                    user32.TranslateMessage.restype = wintypes.BOOL
                    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
                    user32.DispatchMessageW.restype = LRESULT
                    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
                    user32.PostMessageW.restype = wintypes.BOOL
                    user32.SetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
                    user32.SetWindowLongPtrW.restype = ctypes.c_void_p
                    shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
                    shell32.Shell_NotifyIconW.restype = wintypes.BOOL

                    hwnd = user32.CreateWindowExW(
                        0, "STATIC", "StayyTrayHidden", 0, 0, 0, 0, 0, None, None, None, None
                    )
                    if not hwnd:
                        return

                    def _show_popup(target_hwnd: int) -> None:
                        hmenu = user32.CreatePopupMenu()
                        if not hmenu:
                            return
                        try:
                            for item in self.snapshot_menu():
                                if item["kind"] == "separator":
                                    user32.AppendMenuW(hmenu, _MF_SEPARATOR, 0, None)
                                elif item["id"]:
                                    user32.AppendMenuW(hmenu, _MF_STRING, int(item["id"]), str(item["label"]))
                                else:
                                    user32.AppendMenuW(hmenu, _MF_STRING | 0x0001, 0, str(item["label"]))
                            pt = POINT()
                            user32.GetCursorPos(ctypes.byref(pt))
                            user32.SetForegroundWindow(target_hwnd)
                            cmd = user32.TrackPopupMenu(hmenu, _TPM_RETURNCMD, pt.x, pt.y, 0, target_hwnd, None)
                            user32.PostMessageW(target_hwnd, 0, 0, 0)
                            try:
                                if cmd == CMD_SHOW_WINDOW and self._on_show is not None:
                                    self._on_show()
                                elif cmd == CMD_EXIT_APP and self._on_exit is not None:
                                    self._on_exit()
                            except Exception:
                                pass
                        finally:
                            user32.DestroyMenu(hmenu)

                    @WNDPROC
                    def _wndproc(h: Any, msg_id: int, wp: int, lp: int) -> int:
                        if msg_id == _WM_TRAYICON:
                            if lp == _WM_LBUTTONDBLCLK and self._on_show is not None:
                                try:
                                    self._on_show()
                                except Exception:
                                    pass
                                return 0
                            if lp == _WM_RBUTTONUP:
                                _show_popup(int(h))
                                return 0
                        elif msg_id in {_WM_CLOSE, _WM_DESTROY}:
                            self._stop_evt.set()
                            return 0
                        return int(user32.DefWindowProcW(h, msg_id, wp, lp))

                    # Retain callback reference for window lifetime
                    _wndproc_ref = _wndproc
                    user32.SetWindowLongPtrW(hwnd, -4, ctypes.cast(_wndproc_ref, ctypes.c_void_p))

                    custom_hicon = None
                    if self._icon_path:
                        try:
                            import os as _os

                            icon_str = _os.fspath(self._icon_path)
                            if _os.path.isfile(icon_str):
                                # IMAGE_ICON=1, LR_LOADFROMFILE=0x0010 | LR_DEFAULTSIZE=0x0040
                                custom_hicon = user32.LoadImageW(None, icon_str, 1, 0, 0, 0x0050)
                        except Exception:
                            custom_hicon = None

                    nid = NOTIFYICONDATAW()
                    nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
                    nid.hWnd = hwnd
                    nid.uID = 1
                    nid.uFlags = _NIF_MESSAGE | _NIF_ICON | _NIF_TIP
                    nid.uCallbackMessage = _WM_TRAYICON
                    nid.hIcon = custom_hicon or user32.LoadIconW(None, ctypes.c_void_p(_IDI_APPLICATION))
                    nid.szTip = self.tooltip[:127]

                    if not shell32.Shell_NotifyIconW(_NIM_ADD, ctypes.byref(nid)):
                        if custom_hicon:
                            user32.DestroyIcon(custom_hicon)
                        user32.DestroyWindow(hwnd)
                        return

                    self._hwnd = int(hwnd)
                    self._active = True
                    started_ok[0] = True
                    ready_evt.set()

                    msg = wintypes.MSG()
                    try:
                        while not self._stop_evt.is_set():
                            while user32.PeekMessageW(ctypes.byref(msg), hwnd, 0, 0, 1):
                                user32.TranslateMessage(ctypes.byref(msg))
                                user32.DispatchMessageW(ctypes.byref(msg))
                            self._stop_evt.wait(0.08)
                    finally:
                        shell32.Shell_NotifyIconW(_NIM_DELETE, ctypes.byref(nid))
                        if custom_hicon:
                            user32.DestroyIcon(custom_hicon)
                        user32.DestroyWindow(hwnd)
                        self._hwnd = 0
                        self._active = False
                except Exception as exc:
                    logger.debug("WindowsTrayController thread error: %s", exc)
                finally:
                    ready_evt.set()

            t = threading.Thread(target=_tray_thread, name="stayy-win-tray", daemon=True)
            self._thread = t
            t.start()
            ready_evt.wait(timeout=2.0)
            return started_ok[0]

    def stop(self) -> None:
        self._stop_evt.set()
        hwnd = self._hwnd
        if hwnd and sys.platform == "win32":
            try:
                user32 = ctypes.WinDLL("user32", use_last_error=True)
                user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, ctypes.c_size_t, ctypes.c_ssize_t]
                user32.PostMessageW.restype = wintypes.BOOL
                user32.PostMessageW(hwnd, _WM_CLOSE, 0, 0)
            except Exception:
                pass
        with self._lock:
            t = self._thread
            self._thread = None
        if t is not None and t.is_alive():
            t.join(timeout=1.5)
        self._active = False
