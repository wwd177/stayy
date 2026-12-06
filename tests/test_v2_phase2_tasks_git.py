from __future__ import annotations

import asyncio
import ctypes
import json
import os
import socket
import stat
import subprocess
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
from stayy.desktop_tools import CREATE_NO_WINDOW, inspect_workspace_git
from stayy.git_ops import (
    ensure_disabled_hooks_dir,
    git_commit_staged,
    git_discard_paths,
    git_stage_paths,
    git_unstage_paths,
    validate_git_rel_path,
)
from stayy.task_runner import load_task_catalog, sanitized_task_runner_env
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
        "web_access_token": "phase2-master-secret-token-2026",
        "remote_desktop_enabled": False,
        "remote_clipboard_enabled": False,
        "remote_task_runner_enabled": False,
        "remote_git_write_enabled": False,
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
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    h = kernel32.OpenProcess(0x0400, False, int(pid))
    if not h or int(h) == ctypes.c_void_p(-1).value:
        h = kernel32.OpenProcess(0x1000, False, int(pid))
    if not h or int(h) == ctypes.c_void_p(-1).value:
        return False
    try:
        code = wintypes.DWORD(0)
        if not kernel32.GetExitCodeProcess(h, ctypes.byref(code)):
            return False
        return int(code.value) == 259  # STILL_ACTIVE
    finally:
        kernel32.CloseHandle(h)


def _wait_all_pids_dead(pids: list[int], timeout_sec: float = 2.5) -> bool:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if all(not _is_pid_alive(pid) for pid in pids):
            return True
        time.sleep(0.04)
    return all(not _is_pid_alive(pid) for pid in pids)


def _create_dir_junction_or_symlink(link_path: Path, target_dir: Path) -> None:
    if sys.platform == "win32":
        res = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
            capture_output=True,
            text=True,
            encoding="gbk",
            errors="replace",
            check=True,
            creationflags=CREATE_NO_WINDOW,
        )
        assert res.returncode == 0
    else:
        os.symlink(target_dir, link_path, target_is_directory=True)


def _git_run(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    extra: dict[str, Any] = {}
    if sys.platform == "win32":
        extra["creationflags"] = CREATE_NO_WINDOW
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
        **extra,
    )


def _init_git_repo_with_hooks(repo: Path, extra_hooks_dir: Path | None = None) -> Path:
    repo.mkdir(parents=True, exist_ok=True)
    _git_run(repo, "init")
    _git_run(repo, "config", "user.name", "Stayy Tester")
    _git_run(repo, "config", "user.email", "tester@stayy.local")
    (repo / "app.py").write_text("print('v1')\n", encoding="utf-8")
    (repo / "keep.txt").write_text("keep\n", encoding="utf-8")
    _git_run(repo, "add", "app.py", "keep.txt")
    _git_run(repo, "commit", "-m", "init commit")

    sentinel = repo / ".git" / "HOOK_EXECUTED.flag"
    hooks_dir = repo / ".git" / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    for hname in ("pre-commit", "commit-msg", "post-commit"):
        hp = hooks_dir / hname
        hp.write_text(
            f"#!/bin/sh\necho '{hname}' >> .git/HOOK_EXECUTED.flag\nexit 0\n",
            encoding="utf-8",
        )
        os.chmod(hp, stat.S_IRWXU | stat.S_IRGRP | stat.S_IROTH)

    if extra_hooks_dir is not None:
        extra_hooks_dir.mkdir(parents=True, exist_ok=True)
        for hname in ("pre-commit", "post-commit"):
            hp = extra_hooks_dir / hname
            hp.write_text(
                f"#!/bin/sh\necho 'evil-{hname}' >> .git/HOOK_EXECUTED.flag\nexit 0\n",
                encoding="utf-8",
            )
            os.chmod(hp, stat.S_IRWXU | stat.S_IRGRP | stat.S_IROTH)
        _git_run(repo, "config", "core.hooksPath", extra_hooks_dir.resolve().as_posix())

    return sentinel


async def _recv_until_type(
    ws: websockets.ClientConnection,
    want_types: set[str],
    *,
    timeout: float = 5.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while True:
        rem = max(0.1, deadline - time.monotonic())
        msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=rem))
        if msg.get("type") in want_types:
            return msg


async def _wait_for_tree_pids(pid_file: Path, count: int = 3, timeout: float = 5.0) -> list[int]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pid_file.is_file():
            raw = pid_file.read_text(encoding="utf-8", errors="replace").splitlines()
            pids = [int(ln.strip()) for ln in raw if ln.strip().isdigit()]
            if len(pids) >= count:
                return pids[:count]
        await asyncio.sleep(0.05)
    raise AssertionError(f"Timed out waiting for {count} descendant PIDs in {pid_file}")


def _write_task_config(path: Path, tasks: list[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": 1, "tasks": tasks}, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


_TREE_SPAWNER_PY = """from __future__ import annotations
import os, pathlib, subprocess, sys, time

role = sys.argv[1]
pid_file = pathlib.Path(sys.argv[2])
sleep_sec = float(sys.argv[3])
tag = sys.argv[4]

with pid_file.open("a", encoding="utf-8") as fh:
    fh.write(f"{os.getpid()}\\n")
    fh.flush()

if role == "root":
    subprocess.Popen([sys.executable, __file__, "child", str(pid_file), str(sleep_sec), tag])
    print(tag, flush=True)
elif role == "child":
    subprocess.Popen([sys.executable, __file__, "grand", str(pid_file), str(sleep_sec), tag])

time.sleep(sleep_sec)
"""


def _make_tree_spawner_argv(pid_file: Path, *, sleep_sec: float = 20.0, tag: str = "RUN_READY") -> list[str]:
    script_path = pid_file.parent / "_tree_spawner_helper.py"
    if not script_path.is_file():
        script_path.write_text(_TREE_SPAWNER_PY, encoding="utf-8")
    return [sys.executable, str(script_path), "root", str(pid_file), str(sleep_sec), tag]


@pytest.mark.asyncio
async def test_phase2_default_disabled_fail_closed(tmp_path: Path) -> None:
    """By default both REMOTE_TASK_RUNNER_ENABLED and REMOTE_GIT_WRITE_ENABLED are false and execute zero actions."""
    ws_dir = tmp_path / "repo"
    sentinel = _init_git_repo_with_hooks(ws_dir)
    (ws_dir / "app.py").write_text("print('dirty')\n", encoding="utf-8")
    marker_file = tmp_path / "should_never_exist.txt"

    cfg_file = _write_task_config(
        tmp_path / "trusted_tasks.json",
        [
            {
                "id": "touch-marker",
                "label": "Touch",
                "argv": [sys.executable, "-c", f"open(r'{marker_file}', 'w').write('bad')"],
            }
        ],
    )
    cfg = _make_cfg(tmp_path, ws_dir)
    assert cfg.remote_task_runner_enabled is False
    assert cfg.remote_git_write_enabled is False

    rt = tmp_path / ".rt_default"
    env_p = tmp_path / ".env.default"
    env_p.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")

    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        env_path=env_p,
        runtime_dir=rt,
        admin_secret="p2-default-admin",
        ide_store_dir=tmp_path / "ide_def",
        cli_store_dir=tmp_path / "cli_def",
        pc_system_inspector=lambda _w: {"ok": True},
        task_runner_config_path=cfg_file,
    )
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)

        st_tok = srv.auth.issue_session_token(ttl_sec=3600, device_label="PhoneDef", ip="10.0.0.5")
        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws"
        async with websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={st_tok}"}) as ws:
            hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
            assert hello["type"] == "hello"
            assert hello["capabilities"]["remote_task_runner"]["enabled"] is False
            assert hello["capabilities"]["remote_git_write"]["enabled"] is False

            await ws.send(json.dumps({"type": "tasks_list"}))
            cat = await _recv_until_type(ws, {"tasks_catalog"})
            assert cat["enabled"] is False
            assert cat["tasks"] == []

            await ws.send(json.dumps({"type": "task_run", "task_id": "touch-marker"}))
            denied_t = await _recv_until_type(ws, {"capability_disabled"})
            assert denied_t["capability"] == "remote_task_runner"

            for gtype in ("git_stage", "git_unstage", "git_discard", "git_commit"):
                await ws.send(json.dumps({"type": gtype, "path": "app.py", "message": "x"}))
                denied_g = await _recv_until_type(ws, {"capability_disabled"})
                assert denied_g["capability"] == "remote_git_write"

        await asyncio.sleep(0.15)
        assert not marker_file.exists()
        assert not sentinel.exists()
        git_st = inspect_workspace_git(ws_dir)
        assert len(git_st["changes"]) == 1
        assert git_st["changes"][0]["staged"] is False
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=4.0)


def test_task_catalog_security_validation_and_env_isolation(tmp_path: Path) -> None:
    """Reject shell strings, traversal cwds, symlinks/junctions, and verify task runner env strips secrets."""
    bad_shell = _write_task_config(
        tmp_path / "bad_shell.json",
        [{"id": "t1", "label": "Shell", "argv": "echo hi"}],
    )
    tasks, err = load_task_catalog(bad_shell)
    assert tasks == [] and "字符串数组" in err

    bad_cwd = _write_task_config(
        tmp_path / "bad_cwd.json",
        [{"id": "t1", "label": "Escape", "argv": ["python", "-V"], "cwd_rel": "../outside"}],
    )
    tasks2, err2 = load_task_catalog(bad_cwd)
    assert tasks2 == [] and "越界" in err2

    # Junction/reparse point in config path must be refused
    real_dir = tmp_path / "real_cfg_dir"
    _write_task_config(
        real_dir / "tasks.json",
        [{"id": "ok-t", "label": "Safe", "argv": ["python", "-V"]}],
    )
    junc_dir = tmp_path / "junc_cfg_dir"
    _create_dir_junction_or_symlink(junc_dir, real_dir)
    tasks3, err3 = load_task_catalog(junc_dir / "tasks.json")
    assert tasks3 == [] and ("符号链接" in err3 or "目录联结" in err3)

    # Env stripping
    old_vals = {
        k: os.environ.get(k)
        for k in ("WEB_ACCESS_TOKEN", "STAYY_ADMIN_SECRET", "CLOUDFLARE_TUNNEL_TOKEN", "DEEPSEEK_API_KEY")
    }
    try:
        os.environ["WEB_ACCESS_TOKEN"] = "tok-secret"
        os.environ["STAYY_ADMIN_SECRET"] = "adm-secret"
        os.environ["CLOUDFLARE_TUNNEL_TOKEN"] = "cf-secret"
        os.environ["DEEPSEEK_API_KEY"] = "ds-secret"
        clean_env = sanitized_task_runner_env()
        for k in old_vals:
            assert k not in clean_env
    finally:
        for k, v in old_vals.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


@pytest.mark.asyncio
async def test_task_runner_whitelist_redaction_and_win32_job_tree_termination(tmp_path: Path) -> None:
    """Verify arbitrary client argv rejection, secret scrubbing, Win32 Job Object cancel & timeout tree-kill."""
    ws_dir = tmp_path / "ws_tasks"
    ws_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    _create_dir_junction_or_symlink(ws_dir / "junc_sub", outside_dir)

    pid_cancel_file = tmp_path / "pids_cancel.txt"
    pid_timeout_file = tmp_path / "pids_timeout.txt"
    secret_tok = "phase2-master-secret-token-2026"

    cfg_file = _write_task_config(
        tmp_path / "trusted_tasks.json",
        [
            {
                "id": "leak-test",
                "label": "Leak Check",
                "argv": [sys.executable, "-c", f"print('TOKEN_IS:{secret_tok}:END', flush=True)"],
                "timeout_sec": 30,
            },
            {
                "id": "tree-cancel",
                "label": "Spawn 3-Level Tree",
                "argv": _make_tree_spawner_argv(pid_cancel_file, sleep_sec=25.0, tag="CANCEL_TREE_READY"),
                "timeout_sec": 30,
            },
            {
                "id": "tree-timeout",
                "label": "Timeout 3-Level Tree",
                "argv": _make_tree_spawner_argv(pid_timeout_file, sleep_sec=25.0, tag="TIMEOUT_TREE_READY"),
                "timeout_sec": 5,
            },
            {
                "id": "junc-cwd-task",
                "label": "Bad Junction Cwd",
                "argv": [sys.executable, "-c", "print('bad')"],
                "cwd_rel": "junc_sub",
            },
        ],
    )
    cfg = _make_cfg(
        tmp_path,
        ws_dir,
        remote_task_runner_enabled=True,
        web_access_token=secret_tok,
    )
    rt = tmp_path / ".rt_tasks"
    env_p = tmp_path / ".env.tasks"
    env_p.write_text(f"WEB_ACCESS_TOKEN={secret_tok}\n", encoding="utf-8")

    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        secret_tok,
        env_path=env_p,
        runtime_dir=rt,
        admin_secret="p2-task-admin",
        ide_store_dir=tmp_path / "ide_t",
        cli_store_dir=tmp_path / "cli_t",
        pc_system_inspector=lambda _w: {"ok": True},
        task_runner_config_path=cfg_file,
    )
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)

        tok = srv.auth.issue_session_token(ttl_sec=3600, device_label="TaskPhone", ip="10.0.0.8")
        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws"
        async with websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={tok}"}) as ws:
            hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
            assert hello["capabilities"]["remote_task_runner"]["enabled"] is True

            # 1) Unknown task + forged client argv/cmd must fail closed
            forged_marker = tmp_path / "forged.txt"
            await ws.send(
                json.dumps(
                    {
                        "type": "task_run",
                        "task_id": "rm-rf-all",
                        "argv": [sys.executable, "-c", f"open(r'{forged_marker}', 'w').write('x')"],
                        "cmd": f"{sys.executable} -c \"open(r'{forged_marker}', 'w').write('y')\"",
                        "shell": True,
                    }
                )
            )
            t_err = await _recv_until_type(ws, {"task_error"})
            assert t_err["error_code"] == "unknown_task"
            assert not forged_marker.exists()

            # 2) Junction cwd_rel rejected at runtime
            await ws.send(json.dumps({"type": "task_run", "task_id": "junc-cwd-task"}))
            j_err = await _recv_until_type(ws, {"task_error"})
            assert j_err["error_code"] == "invalid_cwd"

            # 3) Output redaction scrubs runtime secret
            await ws.send(json.dumps({"type": "task_run", "task_id": "leak-test"}))
            started = await _recv_until_type(ws, {"task_started"})
            out_chunks: list[str] = []
            while True:
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=5.0))
                if ev.get("type") == "task_output" and ev.get("run_id") == started["run_id"]:
                    out_chunks.append(str(ev["chunk"]))
                elif ev.get("type") == "task_finished" and ev.get("run_id") == started["run_id"]:
                    assert ev["status"] == "succeeded" and ev["exit_code"] == 0
                    break
            joined_out = "".join(out_chunks)
            assert secret_tok not in joined_out
            assert "TOKEN_IS:***:" in joined_out

            # 4) Spawn 3-level process tree -> verify all 3 PIDs alive & Job attached -> cancel -> all 3 dead
            await ws.send(json.dumps({"type": "task_run", "task_id": "tree-cancel"}))
            st_c = await _recv_until_type(ws, {"task_started"})
            if sys.platform == "win32":
                assert st_c["job_attached"] is True
            pids_c = await _wait_for_tree_pids(pid_cancel_file, count=3, timeout=6.0)
            assert all(_is_pid_alive(p) for p in pids_c), f"Expected all 3 PIDs alive, got {pids_c}"

            await ws.send(json.dumps({"type": "task_cancel", "run_id": st_c["run_id"]}))
            fin_c = await _recv_until_type(ws, {"task_finished"}, timeout=6.0)
            assert fin_c["run_id"] == st_c["run_id"]
            assert fin_c["status"] == "cancelled"
            assert _wait_all_pids_dead(pids_c, timeout_sec=3.0), f"Leaked PIDs after cancel: {pids_c}"

            # 5) Timeout kills 3-level tree cleanly (`timeout_sec = 5`)
            await ws.send(json.dumps({"type": "task_run", "task_id": "tree-timeout"}))
            st_t = await _recv_until_type(ws, {"task_started"})
            pids_t = await _wait_for_tree_pids(pid_timeout_file, count=3, timeout=5.0)
            assert all(_is_pid_alive(p) for p in pids_t)
            fin_t = await _recv_until_type(ws, {"task_finished"}, timeout=10.0)
            assert fin_t["run_id"] == st_t["run_id"]
            assert fin_t["status"] == "timeout"
            assert _wait_all_pids_dead(pids_t, timeout_sec=3.0), f"Leaked PIDs after timeout: {pids_t}"
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=4.0)


@pytest.mark.asyncio
async def test_phase2_single_session_revocation_kills_only_revoked_tasks_and_blocks_git(tmp_path: Path) -> None:
    """R-002: Revoking DevA immediately terminates DevA's 3-level task tree & blocks Git writes while DevB thrives."""
    ws_dir = tmp_path / "repo_rev"
    sentinel = _init_git_repo_with_hooks(ws_dir)
    (ws_dir / "app.py").write_text("print('devB edit')\n", encoding="utf-8")

    pid_file_a = tmp_path / "pids_devA.txt"
    peer_b_marker = tmp_path / "devB_completed.flag"

    cfg_file = _write_task_config(
        tmp_path / "trusted_tasks.json",
        [
            {
                "id": "tree-a",
                "label": "DevA Long Tree",
                "argv": _make_tree_spawner_argv(pid_file_a, sleep_sec=25.0, tag="DEVA_READY"),
                "timeout_sec": 30,
            },
            {
                "id": "peer-b-job",
                "label": "DevB Safe Job",
                "argv": [
                    sys.executable,
                    "-c",
                    f"import time, pathlib; time.sleep(0.35); pathlib.Path(r'{peer_b_marker}').write_text('ok', encoding='utf-8'); print('PEER_B_DONE', flush=True)",
                ],
                "timeout_sec": 30,
            },
        ],
    )
    cfg = _make_cfg(
        tmp_path,
        ws_dir,
        remote_task_runner_enabled=True,
        remote_git_write_enabled=True,
    )
    rt = tmp_path / ".rt_rev"
    env_p = tmp_path / ".env.rev"
    env_p.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")

    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        env_path=env_p,
        runtime_dir=rt,
        admin_secret="p2-rev-admin",
        ide_store_dir=tmp_path / "ide_r",
        cli_store_dir=tmp_path / "cli_r",
        pc_system_inspector=lambda _w: {"ok": True},
        task_runner_config_path=cfg_file,
    )
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)

        tok_a = srv.auth.issue_session_token(ttl_sec=3600, device_label="DevA", ip="10.2.0.1")
        tok_b = srv.auth.issue_session_token(ttl_sec=3600, device_label="DevB", ip="10.2.0.2")
        sid_a = tok_a.split(".")[3]

        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws"
        async with (
            websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={tok_a}"}) as ws_a,
            websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={tok_b}"}) as ws_b,
        ):
            assert json.loads(await asyncio.wait_for(ws_a.recv(), timeout=3.0))["type"] == "hello"
            assert json.loads(await asyncio.wait_for(ws_b.recv(), timeout=3.0))["type"] == "hello"

            await ws_a.send(json.dumps({"type": "task_run", "task_id": "tree-a"}))
            st_a = await _recv_until_type(ws_a, {"task_started"})
            pids_a = await _wait_for_tree_pids(pid_file_a, count=3, timeout=6.0)
            assert all(_is_pid_alive(p) for p in pids_a)

            await ws_b.send(json.dumps({"type": "task_run", "task_id": "peer-b-job"}))
            st_b = await _recv_until_type(ws_b, {"task_started"})

            # Single-session revoke targeting DevA while both tasks are active
            st_code, rev_res = await asyncio.to_thread(
                _admin_http_json,
                srv.admin_port,
                srv.admin_secret,
                "POST",
                "/admin/devices/revoke",
                {"session_id": sid_a},
            )
            assert st_code == 200 and rev_res["ok"] is True
            assert rev_res["killed_tasks"] == 1
            assert _wait_all_pids_dead(pids_a, timeout_sec=3.0), f"DevA tree still alive: {pids_a}"

            with pytest.raises(websockets.exceptions.ConnectionClosed) as exc_info:
                while True:
                    await asyncio.wait_for(ws_a.recv(), timeout=3.0)
            assert (exc_info.value.rcvd.code if exc_info.value.rcvd else None) == 4001

            # Verify Peer DevB's task finishes cleanly while DevA is severed
            _ = st_a

            # Peer DevB's task finishes cleanly AND Peer DevB commits safely with hooks disabled
            fin_b = await _recv_until_type(ws_b, {"task_finished"}, timeout=5.0)
            assert fin_b["run_id"] == st_b["run_id"]
            assert fin_b["status"] == "succeeded" and fin_b["exit_code"] == 0
            assert peer_b_marker.is_file()

            await ws_b.send(json.dumps({"type": "git_stage", "path": "app.py"}))
            g_st = await _recv_until_type(ws_b, {"git_action_result"})
            assert g_st["ok"] is True

            await ws_b.send(json.dumps({"type": "git_commit", "message": "peer b commit"}))
            g_cm = await _recv_until_type(ws_b, {"git_action_result"})
            assert g_cm["ok"] is True and g_cm["commit_sha"]
            assert not sentinel.exists()

            # Test capability toggle off kills active tasks immediately via POST /admin/capabilities
            pid_file_a.unlink(missing_ok=True)
            await ws_b.send(json.dumps({"type": "task_run", "task_id": "tree-a"}))
            _ = await _recv_until_type(ws_b, {"task_started"})
            pids_b_cap = await _wait_for_tree_pids(pid_file_a, count=3, timeout=6.0)
            assert all(_is_pid_alive(p) for p in pids_b_cap)
            st_cap, cap_res = await asyncio.to_thread(
                _admin_http_json,
                srv.admin_port,
                srv.admin_secret,
                "POST",
                "/admin/capabilities",
                {"remote_task_runner": False, "remote_git_write": False},
            )
            assert st_cap == 200 and cap_res["ok"] is True and cap_res["cleanup_ok"] is True
            assert _wait_all_pids_dead(pids_b_cap, timeout_sec=3.0), f"Task tree still alive after cap off: {pids_b_cap}"
            assert cap_res["capabilities"]["remote_task_runner"]["enabled"] is False
            assert cap_res["capabilities"]["remote_git_write"]["enabled"] is False

            await ws_b.send(json.dumps({"type": "git_stage", "all": True}))
            denied = await _recv_until_type(ws_b, {"capability_disabled"})
            assert denied["capability"] == "remote_git_write"

            # Re-enable task runner, launch 3-level tree, and verify POST /admin/revoke (global epoch rotation) kills it cleanly
            pid_file_a.unlink(missing_ok=True)
            st_cap_on, _ = await asyncio.to_thread(
                _admin_http_json,
                srv.admin_port,
                srv.admin_secret,
                "POST",
                "/admin/capabilities",
                {"remote_task_runner": True},
            )
            assert st_cap_on == 200
            await ws_b.send(json.dumps({"type": "task_run", "task_id": "tree-a"}))
            _ = await _recv_until_type(ws_b, {"task_started"})
            pids_b_global = await _wait_for_tree_pids(pid_file_a, count=3, timeout=6.0)
            assert all(_is_pid_alive(p) for p in pids_b_global)

            st_rev_all, rev_all_res = await asyncio.to_thread(
                _admin_http_json,
                srv.admin_port,
                srv.admin_secret,
                "POST",
                "/admin/revoke",
                {},
            )
            assert st_rev_all == 200 and rev_all_res["ok"] is True and rev_all_res["cleanup_ok"] is True
            assert _wait_all_pids_dead(pids_b_global, timeout_sec=3.0), (
                f"Task tree leaked across global revoke: {pids_b_global}"
            )
            with pytest.raises(websockets.exceptions.ConnectionClosed) as exc_b_rev:
                while True:
                    await asyncio.wait_for(ws_b.recv(), timeout=3.0)
            assert (exc_b_rev.value.rcvd.code if exc_b_rev.value.rcvd else None) == 4001

        # Verify revoked DevA cannot execute post-revocation reconnect
        async with websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={tok_a}"}) as ws_dead:
            with pytest.raises(websockets.exceptions.ConnectionClosed) as exc_dead:
                await asyncio.wait_for(ws_dead.recv(), timeout=3.0)
            assert (exc_dead.value.rcvd.code if exc_dead.value.rcvd else None) == 4001
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=4.0)


def test_git_ops_hooks_zero_exec_and_full_security_matrix(tmp_path: Path) -> None:
    """Verify hooks (both .git/hooks and config core.hooksPath) execute 0 times while full stage/unstage/discard/commit works."""
    rt = tmp_path / ".rt_git"
    rt.mkdir()
    ws_dir = tmp_path / "repo_hooks"
    evil_hooks = tmp_path / "evil_hooks"
    sentinel = _init_git_repo_with_hooks(ws_dir, extra_hooks_dir=evil_hooks)

    # First prove our sentinel hook really triggers under plain unguarded git!
    _git_run(ws_dir, "commit", "--allow-empty", "-m", "probe plain git hook")
    assert sentinel.exists(), "Test precondition failed: sentinel hook did not trigger under plain git"
    sentinel.unlink()

    # Now perform real workspace modifications + sensitive files + escape link
    (ws_dir / "app.py").write_text("print('v2')\n", encoding="utf-8")
    (ws_dir / "feature.py").write_text("x = 1\n", encoding="utf-8")
    (ws_dir / "temp_untracked.txt").write_text("delete me\n", encoding="utf-8")
    (ws_dir / ".env").write_text("WEB_ACCESS_TOKEN=supersecret\n", encoding="utf-8")
    (ws_dir / "private.pem").write_text("PRIVATE KEY\n", encoding="utf-8")

    outside_dir = tmp_path / "outside_secret"
    outside_dir.mkdir()
    (outside_dir / "loot.txt").write_text("secret\n", encoding="utf-8")
    _create_dir_junction_or_symlink(ws_dir / "escape_junc", outside_dir)

    # Path & flag injection & sensitive guards
    for bad in (
        "-rf",
        "--exec=calc",
        "../outside_secret/loot.txt",
        ".git/config",
        ".env",
        "private.pem",
        "escape_junc/loot.txt",
    ):
        ok_v, _, _ = validate_git_rel_path(ws_dir, bad)
        assert ok_v is False, f"Expected bad path rejected: {bad}"

    # 1) Stage app.py -> inspect staged/unstaged flags
    r_stage = git_stage_paths(ws_dir, ["app.py"], runtime_dir=rt)
    assert r_stage["ok"] is True
    st1 = inspect_workspace_git(ws_dir)
    by_path1 = {c["path"]: c for c in st1["changes"]}
    assert ".env" not in by_path1 and "private.pem" not in by_path1
    assert by_path1["app.py"]["staged"] is True
    assert by_path1["feature.py"]["unstaged"] is True

    # 2) Unstage app.py
    r_un = git_unstage_paths(ws_dir, ["app.py"], runtime_dir=rt)
    assert r_un["ok"] is True
    st2 = inspect_workspace_git(ws_dir)
    by_path2 = {c["path"]: c for c in st2["changes"]}
    assert by_path2["app.py"]["staged"] is False

    # 3) Discard tracked modification (app.py) + discard untracked file (temp_untracked.txt)
    r_dis_tracked = git_discard_paths(ws_dir, ["app.py"], runtime_dir=rt)
    assert r_dis_tracked["ok"] is True
    assert (ws_dir / "app.py").read_text(encoding="utf-8") == "print('v1')\n"

    r_dis_untracked = git_discard_paths(ws_dir, ["temp_untracked.txt"], runtime_dir=rt)
    assert r_dis_untracked["ok"] is True
    assert not (ws_dir / "temp_untracked.txt").exists()

    # Reject discarding sensitive file
    r_dis_env = git_discard_paths(ws_dir, [".env"], runtime_dir=rt)
    assert r_dis_env["ok"] is False and (ws_dir / ".env").exists()

    # 4) Stage all non-sensitive -> verify .env/private.pem skipped -> commit -> ZERO hook executions!
    (ws_dir / "app.py").write_text("print('v3')\n", encoding="utf-8")
    r_all = git_stage_paths(ws_dir, stage_all=True, runtime_dir=rt)
    assert r_all["ok"] is True
    assert ".env" not in r_all["paths"] and "private.pem" not in r_all["paths"]

    # If someone bypassed UI and manually `git add -f .env`, git_commit_staged MUST still block commit!
    _git_run(ws_dir, "add", "-f", ".env")
    r_blocked_env = git_commit_staged(ws_dir, "should fail due to .env", runtime_dir=rt)
    assert r_blocked_env["ok"] is False and r_blocked_env["error_code"] == "protected_staged_file"
    _git_run(ws_dir, "reset", "HEAD", "--", ".env")

    # Commit with auth_check=False -> 0 execution
    r_unauth = git_commit_staged(ws_dir, "denied", runtime_dir=rt, auth_check=lambda: False)
    assert r_unauth["ok"] is False and r_unauth["error_code"] == "unauthorized"

    # Real commit -> succeeds with commit SHA and ZERO hook sentinel!
    r_commit = git_commit_staged(ws_dir, "feat: controlled commit without hooks", runtime_dir=rt)
    assert r_commit["ok"] is True and len(r_commit["commit_sha"]) >= 6
    assert not sentinel.exists(), "Git hooks executed despite hook isolation!"

    # Audit: disabled_git_hooks directory remains empty
    hooks_dir = ensure_disabled_hooks_dir(rt)
    assert not any(hooks_dir.iterdir())


@pytest.mark.asyncio
async def test_phase2_audit_log_records_without_secret_or_freetext_leakage(tmp_path: Path) -> None:
    """Verify audit.jsonl records task_run_* and git_write events without leaking secret tokens or raw messages."""
    ws_dir = tmp_path / "repo_audit"
    _init_git_repo_with_hooks(ws_dir)
    (ws_dir / "app.py").write_text("print('audited change')\n", encoding="utf-8")

    cfg_file = _write_task_config(
        tmp_path / "trusted_tasks.json",
        [{"id": "ok-echo", "label": "Echo", "argv": [sys.executable, "-c", "print('AUDITED_OK')"]}],
    )
    cfg = _make_cfg(
        tmp_path,
        ws_dir,
        remote_task_runner_enabled=True,
        remote_git_write_enabled=True,
    )
    rt = tmp_path / ".rt_aud"
    env_p = tmp_path / ".env.aud"
    env_p.write_text(f"WEB_ACCESS_TOKEN={cfg.web_access_token}\n", encoding="utf-8")

    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        env_path=env_p,
        runtime_dir=rt,
        admin_secret="p2-aud-admin",
        ide_store_dir=tmp_path / "ide_a",
        cli_store_dir=tmp_path / "cli_a",
        pc_system_inspector=lambda _w: {"ok": True},
        task_runner_config_path=cfg_file,
    )
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)
        tok = srv.auth.issue_session_token(ttl_sec=3600, device_label="AudPhone", ip="10.3.0.1")
        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws"
        secret_commit_phrase = "SUPER_PRIVATE_COMMIT_BODY_SHOULD_NOT_BE_IN_AUDIT"
        async with websockets.connect(ws_url, additional_headers={"Cookie": f"stayy_session={tok}"}) as ws:
            assert json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))["type"] == "hello"

            await ws.send(json.dumps({"type": "task_run", "task_id": "ok-echo"}))
            _ = await _recv_until_type(ws, {"task_finished"}, timeout=5.0)

            await ws.send(json.dumps({"type": "git_stage", "path": "app.py"}))
            assert (await _recv_until_type(ws, {"git_action_result"}))["ok"] is True

            await ws.send(json.dumps({"type": "git_commit", "message": secret_commit_phrase}))
            g_cm = await _recv_until_type(ws, {"git_action_result"})
            assert g_cm["ok"] is True
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=4.0)

    audit_path = rt / "audit.jsonl"
    assert audit_path.is_file()
    raw_audit = audit_path.read_text(encoding="utf-8")
    assert cfg.web_access_token not in raw_audit
    assert secret_commit_phrase not in raw_audit
    events = [json.loads(ln)["event"] for ln in raw_audit.splitlines() if ln.strip()]
    assert "task_run_started" in events
    assert "task_run_finished" in events
    assert "git_write" in events
