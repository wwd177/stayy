from __future__ import annotations

import asyncio
import ctypes
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
import websockets

from stayy.agy_session import SessionManager
from stayy.config import BridgeConfig
from stayy.web_pwa import WebPwaServer

if sys.platform == "win32":
    from ctypes import wintypes


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_cfg(tmp_path: Path, workspace: Path, **overrides: Any) -> BridgeConfig:
    base: dict[str, Any] = {
        "agy_executable": sys.executable,
        "agy_workspace": workspace,
        "agy_model": "balanced-test",
        "agy_effort": "",
        "agy_timeout_seconds": 30,
        "progress_notice_delay_seconds": 0,
        "log_level": "DEBUG",
        "web_pwa_enabled": True,
        "web_pwa_host": "127.0.0.1",
        "web_pwa_port": _free_port(),
        "web_access_token": "phase2-tier3-secret-token-2026",
        "remote_terminal_enabled": False,
    }
    base.update(overrides)
    return BridgeConfig(**base)


def _admin_http_json(
    port: int, secret: str, method: str, path: str, body: dict[str, Any] | None = None
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"X-Admin-Token": secret}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return int(err.code), json.loads(err.read().decode("utf-8"))


def _is_pid_alive(pid: int) -> bool:
    if not pid or pid <= 0:
        return False
    if sys.platform != "win32":
        try:
            os.kill(int(pid), 0)
            return True
        except OSError:
            return False
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k32.GetExitCodeProcess.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    h = k32.OpenProcess(0x0400, False, int(pid))
    if not h or int(h) == ctypes.c_void_p(-1).value:
        h = k32.OpenProcess(0x1000, False, int(pid))
    if not h or int(h) == ctypes.c_void_p(-1).value:
        return False
    try:
        code = wintypes.DWORD(0)
        if not k32.GetExitCodeProcess(h, ctypes.byref(code)):
            return False
        return int(code.value) == 259
    finally:
        k32.CloseHandle(h)


def _wait_all_pids_dead(pids: list[int], timeout_sec: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if all(not _is_pid_alive(p) for p in pids):
            return True
        time.sleep(0.05)
    return all(not _is_pid_alive(p) for p in pids)


async def _recv_until_type(
    ws: websockets.ClientConnection, want_types: set[str], *, timeout: float = 6.0
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while True:
        rem = max(0.1, deadline - time.monotonic())
        msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=rem))
        if msg.get("type") in want_types:
            return msg


async def _collect_term_output_until(
    ws: websockets.ClientConnection,
    term_id: str,
    needle: str,
    *,
    timeout: float = 8.0,
) -> str:
    buf: list[str] = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rem = max(0.1, deadline - time.monotonic())
        msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=rem))
        if msg.get("type") == "term_output" and msg.get("term_id") == term_id:
            buf.append(str(msg.get("chunk") or ""))
            joined = "".join(buf)
            if needle in joined:
                return joined
    raise AssertionError(f"Timed out waiting for {needle!r} in ConPTY output; got: {''.join(buf)!r}")


_CHILD_SPAWNER = """from __future__ import annotations
import os, pathlib, subprocess, sys, time
role = sys.argv[1]
pf = pathlib.Path(sys.argv[2])
dur = float(sys.argv[3])
with pf.open("a", encoding="utf-8") as f:
    f.write(f"{os.getpid()}\\n")
    f.flush()
if role == "parent":
    subprocess.Popen([sys.executable, __file__, "child", str(pf), str(dur)])
    print("PTY_SPAWN_READY", flush=True)
time.sleep(dur)
"""


@pytest.mark.asyncio
async def test_terminal_default_disabled_fail_closed(tmp_path: Path) -> None:
    """REMOTE_TERMINAL_ENABLED defaults to False and never spawns PTY sessions or leaks inheritance from task/git."""
    ws_dir = tmp_path / "ws_term_def"
    ws_dir.mkdir()
    cfg = _make_cfg(
        tmp_path,
        ws_dir,
        remote_task_runner_enabled=True,
        remote_git_write_enabled=True,
    )
    assert cfg.remote_terminal_enabled is False

    rt = tmp_path / ".rt_term_def"
    env_p = tmp_path / ".env.term_def"
    env_p.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")

    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        env_path=env_p,
        runtime_dir=rt,
        admin_secret="term-def-admin",
        ide_store_dir=tmp_path / "ide_td",
        cli_store_dir=tmp_path / "cli_td",
        pc_system_inspector=lambda _w: {"ok": True},
    )
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)
        tok = srv.auth.issue_session_token(ttl_sec=3600, device_label="TermDefPhone", ip="10.4.0.1")
        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws"
        async with websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={tok}"}) as ws:
            hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
            assert hello["capabilities"]["remote_task_runner"]["enabled"] is True
            assert hello["capabilities"]["remote_git_write"]["enabled"] is True
            assert hello["capabilities"]["remote_terminal"]["enabled"] is False

            await ws.send(json.dumps({"type": "term_open", "cols": 80, "rows": 24}))
            denied = await _recv_until_type(ws, {"capability_disabled"})
            assert denied["capability"] == "remote_terminal"
            assert srv.terminal_manager.active_count_for() == 0
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=4.0)


@pytest.mark.asyncio
async def test_controlled_conpty_io_env_redaction_and_revocation_isolation(tmp_path: Path) -> None:
    """Verify ConPTY I/O, secret-stripped env, resize, single-device 4001 tree-kill (peer B survives), capability off & global revoke."""
    ws_dir = tmp_path / "ws_conpty"
    ws_dir.mkdir()
    spawner_py = ws_dir / "_pty_spawner.py"
    spawner_py.write_text(_CHILD_SPAWNER, encoding="utf-8")

    secret_tok = "phase2-tier3-secret-token-2026"
    cfg = _make_cfg(
        tmp_path,
        ws_dir,
        remote_terminal_enabled=True,
        web_access_token=secret_tok,
    )
    rt = tmp_path / ".rt_conpty"
    env_p = tmp_path / ".env.conpty"
    env_p.write_text(f"WEB_ACCESS_TOKEN={secret_tok}\n", encoding="utf-8")

    old_tok_env = os.environ.get("WEB_ACCESS_TOKEN")
    os.environ["WEB_ACCESS_TOKEN"] = secret_tok
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        secret_tok,
        env_path=env_p,
        runtime_dir=rt,
        admin_secret="conpty-admin-secret",
        ide_store_dir=tmp_path / "ide_cp",
        cli_store_dir=tmp_path / "cli_cp",
        pc_system_inspector=lambda _w: {"ok": True},
    )
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)

        tok_a = srv.auth.issue_session_token(ttl_sec=3600, device_label="DevA", ip="10.5.0.1")
        tok_b = srv.auth.issue_session_token(ttl_sec=3600, device_label="DevB", ip="10.5.0.2")
        sid_a = tok_a.split(".")[3]
        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws"

        async with (
            websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={tok_a}"}) as ws_a,
            websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={tok_b}"}) as ws_b,
        ):
            hello_a = json.loads(await asyncio.wait_for(ws_a.recv(), timeout=3.0))
            assert hello_a["capabilities"]["remote_terminal"]["enabled"] is True
            assert json.loads(await asyncio.wait_for(ws_b.recv(), timeout=3.0))["type"] == "hello"

            # Open terminal on DevA & DevB
            await ws_a.send(json.dumps({"type": "term_open", "cols": 90, "rows": 25}))
            st_a = await _recv_until_type(ws_a, {"term_started"}, timeout=6.0)
            tid_a = st_a["term_id"]
            pid_a_shell = int(st_a["pid"])
            assert pid_a_shell > 0
            if sys.platform == "win32":
                assert st_a["job_attached"] is True
                assert st_a["backend"] == "conpty"

            await ws_b.send(json.dumps({"type": "term_open", "cols": 80, "rows": 24}))
            st_b = await _recv_until_type(ws_b, {"term_started"}, timeout=6.0)
            tid_b = st_b["term_id"]
            pid_b_shell = int(st_b["pid"])
            assert pid_b_shell > 0

            # Resize & run command verifying ConPTY output + secret env stripping
            await ws_a.send(json.dumps({"type": "term_resize", "term_id": tid_a, "cols": 100, "rows": 30}))
            await ws_a.send(
                json.dumps(
                    {
                        "type": "term_input",
                        "term_id": tid_a,
                        "data": f'"{sys.executable}" -c "import os; print(\'CONPTY_ENV:\' + str(\'WEB_ACCESS_TOKEN\' in os.environ) + \':PIN_42\')"\r',
                    }
                )
            )
            out1 = await _collect_term_output_until(ws_a, tid_a, "CONPTY_ENV:False:PIN_42", timeout=10.0)
            assert secret_tok not in out1

            # Spawn child process inside DevA ConPTY -> revoke DevA -> DevA shell + child tree dead, DevB alive!
            pid_file_a = tmp_path / "pty_pids_a.txt"
            await ws_a.send(
                json.dumps(
                    {
                        "type": "term_input",
                        "term_id": tid_a,
                        "data": f'"{sys.executable}" "{spawner_py}" parent "{pid_file_a}" 25\r',
                    }
                )
            )
            await _collect_term_output_until(ws_a, tid_a, "PTY_SPAWN_READY", timeout=10.0)
            deadline = time.monotonic() + 5.0
            child_pids_a: list[int] = []
            while time.monotonic() < deadline:
                if pid_file_a.is_file():
                    child_pids_a = [int(x) for x in pid_file_a.read_text(encoding="utf-8").splitlines() if x.strip().isdigit()]
                    if len(child_pids_a) >= 2:
                        break
                await asyncio.sleep(0.05)
            assert len(child_pids_a) >= 2
            tree_a = [pid_a_shell, *child_pids_a[:2]]
            assert all(_is_pid_alive(p) for p in tree_a)

            st_rev, rev_res = await asyncio.to_thread(
                _admin_http_json,
                srv.admin_port,
                srv.admin_secret,
                "POST",
                "/admin/devices/revoke",
                {"session_id": sid_a},
            )
            assert st_rev == 200 and rev_res["ok"] is True
            assert _wait_all_pids_dead(tree_a, timeout_sec=3.0), f"DevA PTY tree leaked: {tree_a}"

            with pytest.raises(websockets.exceptions.ConnectionClosed) as exc_a:
                while True:
                    await asyncio.wait_for(ws_a.recv(), timeout=3.0)
            assert (exc_a.value.rcvd.code if exc_a.value.rcvd else None) == 4001

            # Peer B terminal continues running interactively
            assert _is_pid_alive(pid_b_shell)
            await ws_b.send(json.dumps({"type": "term_input", "term_id": tid_b, "data": "echo PEER_B_STILL_OK\r"}))
            await _collect_term_output_until(ws_b, tid_b, "PEER_B_STILL_OK", timeout=8.0)

            # Disabling remote_terminal capability immediately terminates Peer B's terminal
            st_off, off_res = await asyncio.to_thread(
                _admin_http_json,
                srv.admin_port,
                srv.admin_secret,
                "POST",
                "/admin/capabilities",
                {"remote_terminal": False},
            )
            assert st_off == 200 and off_res["ok"] is True and off_res["cleanup_ok"] is True
            assert _wait_all_pids_dead([pid_b_shell], timeout_sec=3.0), "Peer B PTY survived capability disable"
            assert srv.terminal_manager.active_count_for() == 0

            # Audit trail recorded term_open without leaking inputs
            audit_txt = (rt / "audit.jsonl").read_text(encoding="utf-8")
            assert "term_open" in audit_txt
            assert "PEER_B_STILL_OK" not in audit_txt
            assert secret_tok not in audit_txt
    finally:
        if old_tok_env is None:
            os.environ.pop("WEB_ACCESS_TOKEN", None)
        else:
            os.environ["WEB_ACCESS_TOKEN"] = old_tok_env
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=4.0)
