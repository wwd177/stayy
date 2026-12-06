"""Desktop stream latency telemetry, adaptive quality controller, and binary STF1 framing."""

from __future__ import annotations

import json
import struct
import threading
import time
from collections import deque
from typing import Any

BINARY_FRAME_MAGIC = b"STF1"
_MAX_E2E_MS = 60000.0

STREAM_PROFILES: dict[str, dict[str, Any]] = {
    "high": {
        "tier": "high",
        "max_width": 1440,
        "quality": 78,
        "interval_sec": 0.55,
    },
    "balanced": {
        "tier": "balanced",
        "max_width": 1280,
        "quality": 68,
        "interval_sec": 0.75,
    },
    "eco": {
        "tier": "eco",
        "max_width": 960,
        "quality": 54,
        "interval_sec": 1.15,
    },
}


def _compute_percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (max(0.0, min(100.0, pct)) / 100.0) * (len(ordered) - 1)
    lo = int(rank)
    hi = min(len(ordered) - 1, lo + 1)
    frac = rank - lo
    return ordered[lo] + (ordered[hi] - ordered[lo]) * frac


class DesktopLatencyTracker:
    """Thread-safe rolling P50/P95 tracker for server capture and client E2E latency."""

    def __init__(self, max_samples: int = 120) -> None:
        cap = max(10, int(max_samples))
        self._lock = threading.Lock()
        self._capture_ms: deque[float] = deque(maxlen=cap)
        self._e2e_ms: deque[float] = deque(maxlen=cap)
        self._frame_bytes: deque[int] = deque(maxlen=cap)
        self._frame_ts: deque[float] = deque(maxlen=min(cap, 40))
        self._total_frames: int = 0
        self._dropped_frames: int = 0

    def record_capture(self, capture_ms: float, byte_len: int = 0, *, now_mono: float | None = None) -> None:
        ts = time.monotonic() if now_mono is None else float(now_mono)
        val_ms = max(0.0, min(_MAX_E2E_MS, float(capture_ms)))
        sz = max(0, int(byte_len))
        with self._lock:
            self._capture_ms.append(val_ms)
            self._frame_bytes.append(sz)
            self._frame_ts.append(ts)
            self._total_frames += 1

    def record_ack(
        self,
        sent_ms: float,
        client_render_ms: float = 0.0,
        *,
        now_ms: float | None = None,
    ) -> float | None:
        if float(sent_ms) <= 0:
            return None
        _ = client_render_ms  # Client render time is already included inside (cur_ms - sent_ms) when onload ACKs
        cur_ms = (time.time() * 1000.0) if now_ms is None else float(now_ms)
        e2e = max(0.0, min(_MAX_E2E_MS, cur_ms - float(sent_ms)))
        with self._lock:
            self._e2e_ms.append(e2e)
        return e2e

    def record_drop(self) -> None:
        with self._lock:
            self._dropped_frames += 1

    def summary(self) -> dict[str, Any]:
        with self._lock:
            caps = list(self._capture_ms)
            e2es = list(self._e2e_ms)
            sizes = list(self._frame_bytes)
            tss = list(self._frame_ts)
            total = self._total_frames
            dropped = self._dropped_frames

        fps = 0.0
        if len(tss) >= 2:
            span = tss[-1] - tss[0]
            if span > 0.05:
                fps = min(60.0, (len(tss) - 1) / span)

        avg_kb = (sum(sizes) / len(sizes) / 1024.0) if sizes else 0.0
        return {
            "capture_p50_ms": round(_compute_percentile(caps, 50.0), 1),
            "capture_p95_ms": round(_compute_percentile(caps, 95.0), 1),
            "e2e_p50_ms": round(_compute_percentile(e2es, 50.0), 1),
            "e2e_p95_ms": round(_compute_percentile(e2es, 95.0), 1),
            "fps": round(fps, 2),
            "avg_kb": round(avg_kb, 1),
            "sample_count": len(caps),
            "ack_count": len(e2es),
            "total_frames": total,
            "dropped_frames": dropped,
        }


class AdaptiveStreamController:
    """Three-tier hysteresis controller balancing sharpness and mobile frame pacing."""

    def __init__(self, initial_tier: str = "high") -> None:
        self._lock = threading.Lock()
        self._tier: str = initial_tier if initial_tier in STREAM_PROFILES else "high"
        self._slow_streak: int = 0
        self._fast_streak: int = 0

    def current_tier(self) -> str:
        with self._lock:
            return self._tier

    def current_profile(self) -> dict[str, Any]:
        with self._lock:
            return dict(STREAM_PROFILES[self._tier])

    def update(self, *, e2e_p95_ms: float | None = None, capture_ms: float | None = None) -> dict[str, Any]:
        is_slow = (e2e_p95_ms is not None and e2e_p95_ms >= 900.0) or (
            capture_ms is not None and capture_ms >= 280.0
        )
        is_fast = (e2e_p95_ms is None or e2e_p95_ms <= 0.0 or e2e_p95_ms <= 340.0) and (
            capture_ms is None or capture_ms <= 120.0
        )
        with self._lock:
            if is_slow:
                self._slow_streak += 1
                self._fast_streak = 0
                if self._slow_streak >= 2:
                    if self._tier == "high":
                        self._tier = "balanced"
                    elif self._tier == "balanced":
                        self._tier = "eco"
                    self._slow_streak = 0
            elif is_fast:
                self._fast_streak += 1
                self._slow_streak = 0
                if self._fast_streak >= 4:
                    if self._tier == "eco":
                        self._tier = "balanced"
                    elif self._tier == "balanced":
                        self._tier = "high"
                    self._fast_streak = 0
            else:
                self._slow_streak = 0
                self._fast_streak = 0
            return dict(STREAM_PROFILES[self._tier])


def pack_binary_desktop_frame(header: dict[str, Any], jpeg_bytes: bytes) -> bytes:
    """Pack STF1 binary desktop frame: 4-byte magic + big-endian uint32 JSON header + JPEG payload."""
    hdr_bytes = json.dumps(header, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return BINARY_FRAME_MAGIC + struct.pack(">I", len(hdr_bytes)) + hdr_bytes + jpeg_bytes


def unpack_binary_desktop_frame(payload: bytes) -> tuple[dict[str, Any], bytes]:
    """Parse and validate an STF1 binary desktop frame back into (header_dict, jpeg_bytes)."""
    if not isinstance(payload, (bytes, bytearray)) or len(payload) < 8:
        raise ValueError("binary frame too short")
    raw = bytes(payload)
    if raw[:4] != BINARY_FRAME_MAGIC:
        raise ValueError("invalid binary frame magic")
    hdr_len = struct.unpack(">I", raw[4:8])[0]
    if hdr_len <= 0 or (8 + hdr_len) > len(raw):
        raise ValueError("invalid binary frame header length")
    header_obj = json.loads(raw[8 : 8 + hdr_len].decode("utf-8"))
    if not isinstance(header_obj, dict):
        raise ValueError("binary frame header must be a JSON object")
    return header_obj, raw[8 + hdr_len :]
