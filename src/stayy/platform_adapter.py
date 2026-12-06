"""Cross-platform host capability, metrics, clipboard, and sleep adapters for Stayy."""

from __future__ import annotations

import ctypes
import ipaddress
import os
import shutil
import sys
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from .desktop_tools import (
    get_pc_clipboard_text,
    inspect_pc_system_and_ports,
    set_pc_clipboard_text,
)


class PlatformAdapter(ABC):
    """Abstract platform contract separating Windows desktop control from Linux/Headless hosts."""

    name: str
    is_headless: bool
    supports_desktop_control: bool
    supports_clipboard: bool

    @abstractmethod
    def system_metrics(self, workspace: Path | None = None) -> dict[str, Any]:
        """Return sanitized host telemetry (CPU/RAM/disk/ports)."""

    @abstractmethod
    def clipboard_get(self, max_chars: int = 12000) -> dict[str, Any]:
        """Read clipboard text if supported and permitted."""

    @abstractmethod
    def clipboard_set(self, text: str) -> tuple[bool, str]:
        """Write clipboard text if supported and permitted."""

    @abstractmethod
    def set_prevent_sleep(self, enabled: bool) -> bool:
        """Best-effort wake-lock control while Stayy serves remote connections."""


class WindowsPlatformAdapter(PlatformAdapter):
    """Desktop-capable Windows adapter backed by GDI/SendInput/Win32 APIs."""

    name = "windows"
    is_headless = False

    def __init__(self) -> None:
        win_native = sys.platform == "win32"
        self.supports_desktop_control = win_native
        self.supports_clipboard = win_native

    def system_metrics(self, workspace: Path | None = None) -> dict[str, Any]:
        data = inspect_pc_system_and_ports(workspace)
        data.setdefault("platform", self.name)
        data.setdefault("headless", False)
        return data

    def clipboard_get(self, max_chars: int = 12000) -> dict[str, Any]:
        return get_pc_clipboard_text(max_chars=max_chars)

    def clipboard_set(self, text: str) -> tuple[bool, str]:
        return set_pc_clipboard_text(text)

    def set_prevent_sleep(self, enabled: bool) -> bool:
        if sys.platform != "win32":
            return False
        es_continuous = 0x80000000
        es_system_required = 0x00000001
        flags = (es_continuous | es_system_required) if enabled else es_continuous
        try:
            res = ctypes.windll.kernel32.SetThreadExecutionState(flags)
            return bool(res)
        except Exception:
            return False


def _decode_proc_hex_addr(hex_ip: str) -> str:
    raw = str(hex_ip or "").strip()
    if len(raw) == 8:
        try:
            # /proc/net/tcp stores little-endian 32-bit IPv4 on little-endian Linux hosts
            b = bytes.fromhex(raw)
            return ".".join(str(x) for x in reversed(b))
        except Exception:
            return raw
    if len(raw) == 32:
        try:
            # /proc/net/tcp6 encodes IPv6 as four 32-bit little-endian words on x86_64/arm64 Linux hosts
            raw_bytes = bytes.fromhex(raw)
            v6_bytes = b"".join(raw_bytes[i : i + 4][::-1] for i in range(0, 16, 4))
            addr = ipaddress.IPv6Address(v6_bytes)
            if addr.ipv4_mapped is not None:
                return str(addr.ipv4_mapped)
            return addr.compressed
        except Exception:
            return raw
    return raw


def _read_proc_listening_ports(proc_root: Path, *, limit: int = 16) -> list[dict[str, Any]]:
    inode_owner: dict[str, tuple[int, str]] = {}
    try:
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            comm_name = ""
            try:
                comm_name = (entry / "comm").read_text(encoding="utf-8", errors="ignore").strip()[:48]
            except OSError:
                comm_name = ""
            fd_dir = entry / "fd"
            try:
                for fd in fd_dir.iterdir():
                    try:
                        target = os.readlink(fd)
                    except OSError:
                        continue
                    if target.startswith("socket:[") and target.endswith("]"):
                        inode = target[8:-1]
                        if inode.isdigit() and inode not in inode_owner:
                            inode_owner[inode] = (pid, comm_name)
            except OSError:
                continue
    except OSError:
        pass

    by_port: dict[int, dict[str, Any]] = {}
    for proto_file in ("net/tcp", "net/tcp6"):
        fpath = proc_root / proto_file
        if not fpath.is_file():
            continue
        try:
            lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            cols = line.split()
            if len(cols) < 10:
                continue
            local_ep, state_hex, inode = cols[1], cols[3].upper(), cols[9]
            if state_hex != "0A" or ":" not in local_ep:
                continue
            hex_ip, hex_port = local_ep.rsplit(":", 1)
            try:
                port = int(hex_port, 16)
            except ValueError:
                continue
            if not (1 <= port < 49152):
                continue
            pid, proc_name = inode_owner.get(inode, (0, ""))
            cand = {
                "port": port,
                "pid": pid,
                "process": proc_name,
                "addr": _decode_proc_hex_addr(hex_ip),
            }
            existing = by_port.get(port)
            if existing is None or (not existing["pid"] and pid):
                by_port[port] = cand

    return [by_port[p] for p in sorted(by_port.keys())[:limit]]


class LinuxHeadlessAdapter(PlatformAdapter):
    """Headless POSIX/Linux adapter supporting CLI/workspace/task/git/PTY with desktop I/O disabled."""

    name = "linux_headless"
    is_headless = True
    supports_desktop_control = False
    supports_clipboard = False

    def system_metrics(
        self,
        workspace: Path | None = None,
        *,
        proc_root: Path | None = None,
    ) -> dict[str, Any]:
        target_disk = workspace if (workspace and workspace.exists()) else Path.cwd()
        disk_free_gb = 0.0
        disk_total_gb = 0.0
        try:
            usage = shutil.disk_usage(target_disk)
            disk_free_gb = round(usage.free / (1024**3), 1)
            disk_total_gb = round(usage.total / (1024**3), 1)
        except OSError:
            disk_free_gb = 0.0
            disk_total_gb = 0.0

        proc_base = proc_root if proc_root is not None else Path("/proc")
        ram_total_gb = 0.0
        ram_used_gb = 0.0
        ram_pct = 0.0
        meminfo = proc_base / "meminfo"
        if meminfo.is_file():
            try:
                vals_kb: dict[str, int] = {}
                for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if ":" not in line:
                        continue
                    k, rest = line.split(":", 1)
                    num_part = rest.strip().split()[0] if rest.strip() else "0"
                    if num_part.isdigit():
                        vals_kb[k.strip()] = int(num_part)
                total_kb = vals_kb.get("MemTotal", 0)
                avail_kb = vals_kb.get("MemAvailable", vals_kb.get("MemFree", 0))
                if total_kb > 0:
                    used_kb = max(0, total_kb - avail_kb)
                    ram_total_gb = round(total_kb / (1024**2), 1)
                    ram_used_gb = round(used_kb / (1024**2), 1)
                    ram_pct = round((used_kb / total_kb) * 100.0, 1)
            except OSError:
                pass

        load_avg = 0.0
        loadavg_path = proc_base / "loadavg"
        if loadavg_path.is_file():
            try:
                first_tok = loadavg_path.read_text(encoding="utf-8", errors="ignore").split()[0]
                load_avg = round(float(first_tok), 2)
            except Exception:
                load_avg = 0.0

        cpus = max(1, os.cpu_count() or 1)
        cpu_pct = round(min(100.0, (load_avg / cpus) * 100.0), 1) if load_avg > 0 else 0.0
        ports = _read_proc_listening_ports(proc_base)
        return {
            "ok": True,
            "platform": self.name,
            "headless": True,
            "cpu_pct": cpu_pct,
            "load_avg": load_avg,
            "ram_pct": ram_pct,
            "ram_used_gb": ram_used_gb,
            "ram_total_gb": ram_total_gb,
            "disk_free_gb": disk_free_gb,
            "disk_total_gb": disk_total_gb,
            "battery_pct": None,
            "charging": None,
            "ports": ports,
        }

    def clipboard_get(self, max_chars: int = 12000) -> dict[str, Any]:
        del max_chars
        return {
            "ok": False,
            "text": "",
            "truncated": False,
            "error": "headless_disabled",
        }

    def clipboard_set(self, text: str) -> tuple[bool, str]:
        del text
        return (False, "Linux/Headless 模式下已禁用远程剪贴板写入")

    def set_prevent_sleep(self, enabled: bool) -> bool:
        del enabled
        return False


def get_platform_adapter(
    platform_override: str | None = None,
    *,
    force_headless: bool = False,
) -> PlatformAdapter:
    """Resolve active platform adapter cleanly; headless mode always disables desktop/clipboard control."""
    if force_headless:
        return LinuxHeadlessAdapter()
    target = (platform_override or sys.platform).strip().lower()
    if target in {"win32", "windows"}:
        return WindowsPlatformAdapter()
    return LinuxHeadlessAdapter()
