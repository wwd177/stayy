from __future__ import annotations

import asyncio
import json
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import websockets

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stayy.agy_session import SessionManager  # noqa: E402
from stayy.config import BridgeConfig  # noqa: E402
from stayy.desktop_tools import (  # noqa: E402
    _build_win32_window_apis,
    get_workspace_commit_detail,
    inspect_workspace_git,
    list_desktop_windows,
    read_workspace_file_preview,
    search_workspace_files,
)
from stayy.web_pwa import WebPwaServer  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_cfg(tmp_path: Path, *, workspace: Path, remote_desktop: bool = True) -> BridgeConfig:
    port = _free_port()
    return BridgeConfig(
        agy_executable=sys.executable,
        agy_workspace=workspace,
        web_access_token="v25-native-core-token-1234567890",
        web_pwa_port=port,
        web_pwa_host="127.0.0.1",
        user_memory_file=tmp_path / "memory" / "MEMORY.md",
        allowed_origins=(f"http://127.0.0.1:{port}",),
        remote_desktop_enabled=remote_desktop,
        remote_terminal_enabled=False,
        remote_task_runner_enabled=False,
        remote_git_write_enabled=False,
        stayy_allow_agent_write=False,
        beacon_enabled=False,
        stayy_frontend_v2=True,
    )


def _git(ws: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=str(ws),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return res.stdout.strip()


def test_search_workspace_files_and_windowed_preview_respect_security_boundaries(tmp_path: Path) -> None:
    """V2.5: search_workspace_files finds paths & lines while skipping sensitive, binary, and hidden dirs."""
    ws = tmp_path / "repo"
    (ws / "src").mkdir(parents=True)
    (ws / ".runtime").mkdir(parents=True)
    (ws / "node_modules" / "pkg").mkdir(parents=True)

    lines = [f"line_{i:03d} = {i}" for i in range(1, 201)]
    lines[119] = "def stayy_native_needle(x): return x + 1"
    (ws / "src" / "needle_helper.py").write_text("\n".join(lines), encoding="utf-8")
    (ws / ".env").write_text("SECRET=stayy_native_needle_leak\n", encoding="utf-8")
    (ws / ".runtime" / "auth_state.json").write_text('{"k":"stayy_native_needle_rt"}', encoding="utf-8")
    (ws / "node_modules" / "pkg" / "index.js").write_text("const stayy_native_needle = 1;\n", encoding="utf-8")
    (ws / "src" / "blob.bin").write_bytes(b"\x00\x01stayy_native_needle\x00\x02")

    res = search_workspace_files(ws, "needle")
    assert res["ok"] is True
    file_paths = [f["path"] for f in res["files"]]
    match_paths = [m["path"] for m in res["matches"]]
    assert "src/needle_helper.py" in file_paths
    assert "src/needle_helper.py" in match_paths
    assert not any(".env" in p or ".runtime" in p or "node_modules" in p or "blob.bin" in p for p in file_paths + match_paths)
    hit = next(m for m in res["matches"] if m["path"] == "src/needle_helper.py")
    assert hit["line"] == 120
    assert "stayy_native_needle" in hit["preview"]

    # Windowed file preview around line 120 returns exact line window + total_lines
    prev = read_workspace_file_preview(ws, "src/needle_helper.py", start_line=115, line_count=15)
    assert prev["ok"] is True
    assert prev["start_line"] == 115
    assert prev["total_lines"] == 200
    assert len(prev["content"].splitlines()) == 15
    assert "def stayy_native_needle" in prev["content"]


def test_git_recent_commits_and_commit_detail_redact_sensitive_and_block_injection(tmp_path: Path) -> None:
    """V2.5: inspect_workspace_git includes recent_commits; get_workspace_commit_detail validates SHA and redacts .env."""
    ws = tmp_path / "gitrepo"
    ws.mkdir()
    _git(ws, "init")
    _git(ws, "config", "user.email", "dev@example.com")
    _git(ws, "config", "user.name", "Stayy Dev")

    (ws / "app.py").write_text("print('v1')\n", encoding="utf-8")
    (ws / ".env").write_text("TOP_SECRET_TOKEN=super-secret-value\n", encoding="utf-8")
    _git(ws, "add", "app.py", ".env")
    _git(ws, "commit", "-m", "feat: initial native core")
    sha1 = _git(ws, "rev-parse", "HEAD")

    info = inspect_workspace_git(ws)
    assert info["is_git"] is True
    assert isinstance(info.get("recent_commits"), list) and len(info["recent_commits"]) == 1
    assert info["recent_commits"][0]["sha"] == sha1
    assert info["recent_commits"][0]["subject"] == "feat: initial native core"
    assert info["ahead"] == 0 and info["behind"] == 0

    # Reject flag injection or non-hex commit sha
    bad = get_workspace_commit_detail(ws, "--stat")
    assert bad["ok"] is False

    detail = get_workspace_commit_detail(ws, sha1)
    assert detail["ok"] is True
    assert detail["short_sha"] == sha1[: len(detail["short_sha"])]
    assert "print('v1')" in detail["diff"]
    assert "super-secret-value" not in detail["diff"]
    assert "受保护敏感文件" in detail["diff"]


def test_win32_window_apis_initialize_without_name_error() -> None:
    """V2.5: _build_win32_window_apis and list_desktop_windows execute cleanly without missing imports or ctypes errors."""
    if sys.platform == "win32":
        u32, k32, _dwm = _build_win32_window_apis()
        assert u32 is not None and k32 is not None
    wins = list_desktop_windows(10)
    assert isinstance(wins, list)


@pytest.mark.asyncio
async def test_ws_v25_workspace_search_commit_desktop_windows_and_snapshot_attach(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end WS test for V2.5 workspace_search, workspace_git_commit, desktop_windows, focus & attach_snapshot."""
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    _git(ws_dir, "init")
    _git(ws_dir, "config", "user.email", "dev@example.com")
    _git(ws_dir, "config", "user.name", "Stayy Dev")
    (ws_dir / "main.py").write_text("alpha = 1\nbeta_target = 42\ngamma = 3\n", encoding="utf-8")
    _git(ws_dir, "add", "main.py")
    _git(ws_dir, "commit", "-m", "chore: seed main.py")
    head_sha = _git(ws_dir, "rev-parse", "HEAD")

    fake_shot = tmp_path / "fake_frame.jpg"
    fake_shot.write_bytes(b"\xff\xd8\xff\xe0" + b"\x00" * 64 + b"\xff\xd9")

    focused_hwnds: list[int] = []
    import stayy.server.ws_protocol as ws_proto_mod

    monkeypatch.setattr(
        ws_proto_mod,
        "list_desktop_windows",
        lambda _n=20: [{"hwnd": 9001, "title": "Antigravity IDE", "process": "Antigravity", "pid": 1234, "minimized": False, "active": True}],
    )
    monkeypatch.setattr(
        ws_proto_mod,
        "focus_desktop_window",
        lambda hwnd: (focused_hwnds.append(int(hwnd)) or True, "已切换到窗口：Antigravity IDE"),
    )

    cfg = _make_cfg(tmp_path, workspace=ws_dir, remote_desktop=True)
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        cfg.web_access_token,
        runtime_dir=tmp_path / "rt",
        ide_store_dir=tmp_path / "ide_empty",
        cli_store_dir=tmp_path / "cli_empty",
        codex_store_dir=tmp_path / "codex_empty",
        dsh_store_dir=tmp_path / "dsh_empty",
        workbuddy_store_dir=tmp_path / "wb_empty",
        copilot_store_dir=tmp_path / "cop_empty",
        api_sessions_dir=tmp_path / "api_empty",
    )
    srv._screen_capturer = lambda *_a, **_kw: fake_shot
    srv._cursor_reader = lambda *_a, **_kw: {"screen_w": 1920, "screen_h": 1080, "x_ratio": 0.5, "y_ratio": 0.5}

    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)

        ws_url = f"ws://127.0.0.1:{cfg.web_pwa_port}/ws?token={cfg.web_access_token}"
        async with websockets.connect(ws_url, open_timeout=5) as ws:
            hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
            assert hello["type"] == "hello"

            # 1. workspace_search
            await ws.send(json.dumps({"type": "workspace_search", "query": "beta_target"}))
            sres = None
            for _ in range(10):
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if ev.get("type") == "workspace_search_result":
                    sres = ev
                    break
            assert sres is not None and sres["ok"] is True
            assert any(m["path"] == "main.py" and m["line"] == 2 for m in sres["matches"])

            # 2. workspace_file with line window & highlight_line
            await ws.send(
                json.dumps({"type": "workspace_file", "path": "main.py", "start_line": 2, "line_count": 2, "highlight_line": 2})
            )
            fres = None
            for _ in range(10):
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if ev.get("type") == "workspace_file":
                    fres = ev
                    break
            assert fres is not None and fres["ok"] is True
            assert fres["start_line"] == 2 and fres["total_lines"] == 3 and fres["highlight_line"] == 2

            # 3. workspace_git_commit
            await ws.send(json.dumps({"type": "workspace_git_commit", "sha": head_sha}))
            cres = None
            for _ in range(10):
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if ev.get("type") == "workspace_git_commit_detail":
                    cres = ev
                    break
            assert cres is not None and cres["ok"] is True and "beta_target" in cres["diff"]

            # 4. desktop_windows + desktop_focus_window
            await ws.send(json.dumps({"type": "desktop_windows"}))
            wres = None
            for _ in range(10):
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if ev.get("type") == "desktop_windows_list":
                    wres = ev
                    break
            assert wres is not None and len(wres["windows"]) == 1 and wres["windows"][0]["hwnd"] == 9001

            await ws.send(json.dumps({"type": "desktop_focus_window", "hwnd": 9001}))
            foc_res = None
            for _ in range(10):
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if ev.get("type") == "desktop_window_focused":
                    foc_res = ev
                    break
            assert foc_res is not None and foc_res["ok"] is True and focused_hwnds == [9001]

            # 5. desktop_attach_snapshot -> signed media_id & persisted desk_snap_*.jpg
            await ws.send(json.dumps({"type": "desktop_attach_snapshot", "monitor_id": "all"}))
            snap_res = None
            for _ in range(10):
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                if ev.get("type") == "desktop_snapshot_attached":
                    snap_res = ev
                    break
            assert snap_res is not None and snap_res["ok"] is True
            assert snap_res["is_image"] is True
            assert snap_res["media_id"] and snap_res["media_ticket"]
            assert Path(snap_res["path"]).is_file() and snap_res["name"].startswith("desk_snap_")
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=10)
