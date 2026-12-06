"""Win32 multi-monitor enumeration, topology fingerprinting, and DPI-accurate coordinate mapping."""

from __future__ import annotations

import ctypes
import hashlib
import math
import sys
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class MonitorRect:
    """Physical pixel bounds and identity of a target display surface."""

    id: str
    device_name: str
    label: str
    left: int
    top: int
    width: int
    height: int
    primary: bool = False

    @property
    def right(self) -> int:
        return self.left + self.width

    @property
    def bottom(self) -> int:
        return self.top + self.height

    @property
    def rect_sig(self) -> str:
        return f"{self.left},{self.top},{self.width},{self.height}"

    def to_wire_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "device_name": self.device_name,
            "label": self.label,
            "left": self.left,
            "top": self.top,
            "width": self.width,
            "height": self.height,
            "primary": self.primary,
            "rect_sig": self.rect_sig,
        }


@dataclass(frozen=True)
class MonitorTopology:
    """Snapshot of all physical monitors plus the combined virtual screen and a deterministic topology hash."""

    monitors: tuple[MonitorRect, ...]
    virtual_rect: MonitorRect
    topology_sig: str
    synthetic: bool = False

    def get(self, monitor_id: str) -> MonitorRect | None:
        clean = (monitor_id or "all").strip() or "all"
        if clean == "all":
            return self.virtual_rect
        for m in self.monitors:
            if m.id == clean:
                return m
        return None

    def wire_list(self) -> list[dict[str, Any]]:
        if len(self.monitors) <= 1:
            return [self.monitors[0].to_wire_dict()] if self.monitors else [self.virtual_rect.to_wire_dict()]
        return [*(m.to_wire_dict() for m in self.monitors), self.virtual_rect.to_wire_dict()]


def compute_topology_signature(physical_monitors: list[MonitorRect] | tuple[MonitorRect, ...]) -> str:
    """Compute a deterministic fingerprint covering monitor identity, primary flag, order, and bounds."""
    canonical = "|".join(
        f"{m.device_name}:{int(bool(m.primary))}:{m.left},{m.top},{m.width},{m.height}"
        for m in physical_monitors
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def build_topology_from_rects(
    raw_rects: list[tuple[str, int, int, int, int, bool]],
    *,
    virtual_bounds: tuple[int, int, int, int] | None = None,
    synthetic: bool | None = None,
) -> MonitorTopology:
    """Construct a normalized `MonitorTopology` from `(device_name, left, top, width, height, primary)` items."""
    has_invalid_dims = any(int(r[3]) <= 0 or int(r[4]) <= 0 for r in raw_rects)
    is_synthetic = bool(synthetic) or (not raw_rects) or has_invalid_dims
    ordered = sorted(
        raw_rects,
        key=lambda r: (not bool(r[5]), int(r[1]), int(r[2]), str(r[0])),
    )
    physical: list[MonitorRect] = []
    sub_idx = 1
    for idx, (dev, left, top, width, height, primary) in enumerate(ordered):
        w = max(1, int(width))
        h = max(1, int(height))
        if primary:
            lbl = f"主屏 {w}×{h}"
        elif len(ordered) == 1:
            lbl = f"显示器 {w}×{h}"
        else:
            lbl = f"副屏 {sub_idx} ({w}×{h})"
            sub_idx += 1
        physical.append(
            MonitorRect(
                id=str(idx),
                device_name=str(dev or f"DISPLAY{idx + 1}"),
                label=lbl,
                left=int(left),
                top=int(top),
                width=w,
                height=h,
                primary=bool(primary),
            )
        )

    if not physical:
        is_synthetic = True
        vx, vy, vw, vh = virtual_bounds or (0, 0, 1920, 1080)
        physical.append(
            MonitorRect(
                id="0",
                device_name="DISPLAY0",
                label=f"主屏 {vw}×{vh}",
                left=int(vx),
                top=int(vy),
                width=max(1, int(vw)),
                height=max(1, int(vh)),
                primary=True,
            )
        )

    if virtual_bounds is not None and virtual_bounds[2] > 0 and virtual_bounds[3] > 0:
        vx, vy, vw, vh = (
            int(virtual_bounds[0]),
            int(virtual_bounds[1]),
            int(virtual_bounds[2]),
            int(virtual_bounds[3]),
        )
    else:
        min_x = min(m.left for m in physical)
        min_y = min(m.top for m in physical)
        max_x = max(m.right for m in physical)
        max_y = max(m.bottom for m in physical)
        vx, vy, vw, vh = min_x, min_y, max(1, max_x - min_x), max(1, max_y - min_y)

    virt = MonitorRect(
        id="all",
        device_name="__VIRTUAL__",
        label=f"全部屏幕 {vw}×{vh}",
        left=vx,
        top=vy,
        width=vw,
        height=vh,
        primary=False,
    )
    return MonitorTopology(
        monitors=tuple(physical),
        virtual_rect=virt,
        topology_sig=compute_topology_signature(physical),
        synthetic=is_synthetic,
    )


if sys.platform == "win32":
    from ctypes import wintypes

    class RECT(ctypes.Structure):
        _fields_ = [
            ("left", wintypes.LONG),
            ("top", wintypes.LONG),
            ("right", wintypes.LONG),
            ("bottom", wintypes.LONG),
        ]

    class MONITORINFOEXW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("rcMonitor", RECT),
            ("rcWork", RECT),
            ("dwFlags", wintypes.DWORD),
            ("szDevice", wintypes.WCHAR * 32),
        ]

    _HMONITOR_T = getattr(wintypes, "HMONITOR", ctypes.c_void_p)
    monitor_enum_proc = ctypes.WINFUNCTYPE(
        wintypes.BOOL, _HMONITOR_T, wintypes.HDC, ctypes.POINTER(RECT), wintypes.LPARAM
    )

    _WIN32_USER32 = ctypes.WinDLL("user32", use_last_error=True)
    _WIN32_USER32.GetSystemMetrics.argtypes = [ctypes.c_int]
    _WIN32_USER32.GetSystemMetrics.restype = ctypes.c_int
    _WIN32_USER32.EnumDisplayMonitors.argtypes = [
        wintypes.HDC,
        ctypes.POINTER(RECT),
        monitor_enum_proc,
        wintypes.LPARAM,
    ]
    _WIN32_USER32.EnumDisplayMonitors.restype = wintypes.BOOL
    _WIN32_USER32.GetMonitorInfoW.argtypes = [_HMONITOR_T, ctypes.POINTER(MONITORINFOEXW)]
    _WIN32_USER32.GetMonitorInfoW.restype = wintypes.BOOL
    _SET_DPI_CONTEXT = getattr(_WIN32_USER32, "SetProcessDpiAwarenessContext", None)
    if _SET_DPI_CONTEXT is not None:
        _SET_DPI_CONTEXT.argtypes = [ctypes.c_void_p]
        _SET_DPI_CONTEXT.restype = wintypes.BOOL
    _SET_DPI_AWARE = getattr(_WIN32_USER32, "SetProcessDPIAware", None)
    if _SET_DPI_AWARE is not None:
        _SET_DPI_AWARE.argtypes = []
        _SET_DPI_AWARE.restype = wintypes.BOOL


def _ensure_dpi_aware_win32() -> None:
    if sys.platform != "win32":
        return
    try:
        if _SET_DPI_CONTEXT is not None:
            try:
                _SET_DPI_CONTEXT(ctypes.c_void_p(-4))
                return
            except Exception:
                pass
        if _SET_DPI_AWARE is not None:
            _SET_DPI_AWARE()
    except Exception:
        pass


def enumerate_monitors() -> MonitorTopology:
    """Enumerate live Windows displays in Per-Monitor V2 DPI coordinates with safe fallback."""
    if sys.platform != "win32":
        return build_topology_from_rects(
            [("DISPLAY1", 0, 0, 1920, 1080, True)],
            virtual_bounds=(0, 0, 1920, 1080),
        )

    _ensure_dpi_aware_win32()

    vx = int(_WIN32_USER32.GetSystemMetrics(76))
    vy = int(_WIN32_USER32.GetSystemMetrics(77))
    vw = max(1, int(_WIN32_USER32.GetSystemMetrics(78)))
    vh = max(1, int(_WIN32_USER32.GetSystemMetrics(79)))

    collected: list[tuple[str, int, int, int, int, bool]] = []

    @monitor_enum_proc
    def _cb(hmon, _hdc, _lprc, _lparam):
        try:
            info = MONITORINFOEXW()
            info.cbSize = ctypes.sizeof(MONITORINFOEXW)
            if _WIN32_USER32.GetMonitorInfoW(hmon, ctypes.byref(info)):
                r = info.rcMonitor
                w = max(1, int(r.right) - int(r.left))
                h = max(1, int(r.bottom) - int(r.top))
                is_prim = bool(int(info.dwFlags) & 1)
                dev = str(info.szDevice or "").strip() or f"DISPLAY{len(collected) + 1}"
                collected.append((dev, int(r.left), int(r.top), w, h, is_prim))
        except Exception:
            pass
        return True

    try:
        _WIN32_USER32.EnumDisplayMonitors(None, None, _cb, 0)
    except Exception:
        collected.clear()

    is_fallback = False
    if not collected:
        is_fallback = True
        collected.append(("DISPLAY0", vx, vy, vw, vh, True))

    return build_topology_from_rects(collected, virtual_bounds=(vx, vy, vw, vh), synthetic=is_fallback)


def resolve_monitor_target(topology: MonitorTopology, monitor_id: str) -> MonitorRect | None:
    return topology.get(monitor_id)


def validate_input_target(
    topology: MonitorTopology,
    monitor_id: str,
    expected_device: str = "",
    expected_rect_sig: str = "",
    expected_topology_sig: str = "",
    *,
    require_topology_sig: bool = True,
) -> tuple[bool, MonitorRect | None, str]:
    """Verify live display identity, bounds, and topology hash before dispatching pointer input."""
    clean_mid = (monitor_id or "all").strip() or "all"
    target = topology.get(clean_mid)
    if target is None:
        return False, None, "目标显示器已断开或不存在，已取消本次点击，请刷新画面"

    if require_topology_sig:
        if topology.synthetic:
            return False, None, "未能获取真实显示器拓扑，已阻止盲点误触，请刷新画面"
        if not expected_topology_sig:
            return False, None, "缺少显示器拓扑指纹，请刷新远程桌面画面"
        if not expected_rect_sig:
            return False, None, "缺少目标屏幕几何签名，请刷新远程桌面画面"

    if expected_topology_sig and expected_topology_sig != topology.topology_sig:
        return False, None, "显示器布局已发生变化，已拦截潜在误点击，请刷新画面"

    if expected_rect_sig and expected_rect_sig != target.rect_sig:
        return False, None, "目标屏幕分辨率或位置已变化，请刷新画面"

    if clean_mid != "all":
        if require_topology_sig and not expected_device:
            return False, None, "缺少目标显示器设备标识，请刷新画面"
        if expected_device and expected_device != target.device_name:
            return False, None, "显示器设备身份已变化，已拦截跨屏误点击，请刷新画面"

    return True, target, "ok"


def is_point_in_any_monitor(topology: MonitorTopology, px: int, py: int) -> bool:
    """Return True only when physical pixel `(px, py)` lies inside an actual physical monitor rect."""
    return any(m.left <= px < m.right and m.top <= py < m.bottom for m in topology.monitors)


def map_ratio_to_screen_xy(x_ratio: float, y_ratio: float, rect: MonitorRect) -> tuple[int, int]:
    """Map normalized `[0.0, 1.0]` frame coordinates to physical pixel coordinates (including negative monitors)."""
    xr = float(x_ratio)
    yr = float(y_ratio)
    if not (math.isfinite(xr) and math.isfinite(yr)):
        raise ValueError("远程坐标比例必须为有限数值")
    if xr < 0.0 or xr > 1.0 or yr < 0.0 or yr > 1.0:
        raise ValueError("远程坐标比例超出 [0.0, 1.0] 边界")
    px = int(round(rect.left + max(0, rect.width - 1) * xr))
    py = int(round(rect.top + max(0, rect.height - 1) * yr))
    return px, py


def map_cursor_to_ratio(px: int, py: int, rect: MonitorRect) -> dict[str, Any]:
    """Map physical desktop cursor coordinates into normalized ratios relative to `rect`."""
    in_bounds = (rect.left <= px < rect.right) and (rect.top <= py < rect.bottom)
    xr = max(0.0, min(1.0, (px - rect.left) / max(1, rect.width - 1)))
    yr = max(0.0, min(1.0, (py - rect.top) / max(1, rect.height - 1)))
    return {
        "x_ratio": round(xr, 5),
        "y_ratio": round(yr, 5),
        "screen_w": rect.width,
        "screen_h": rect.height,
        "monitor_id": rect.id,
        "monitor_device": rect.device_name,
        "rect_sig": rect.rect_sig,
        "in_bounds": in_bounds,
    }
