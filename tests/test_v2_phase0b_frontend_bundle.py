from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import socket
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest

import stayy.beacon as beacon_mod
from stayy.agy_session import SessionManager
from stayy.config import BridgeConfig
from stayy.web_pwa import PROJECT_ROOT, WebPwaServer

STATIC_V2_DIR = PROJECT_ROOT / "src" / "stayy" / "static_v2"
STATIC_LEGACY_DIR = PROJECT_ROOT / "src" / "stayy" / "static"
SAFE_ASSET_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _raw_http_exchange(port: int, raw_request: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
    """Send a raw HTTP/1.1 request over TCP without client path normalization or header merging."""
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
        sock.sendall(raw_request)
        chunks: list[bytes] = []
        while True:
            buf = sock.recv(65536)
            if not buf:
                break
            chunks.append(buf)
    raw = b"".join(chunks)
    head_bytes, _, body = raw.partition(b"\r\n\r\n")
    lines = head_bytes.decode("latin-1").split("\r\n")
    status_code = int(lines[0].split(" ")[1])
    headers: list[tuple[str, str]] = []
    for ln in lines[1:]:
        if ":" in ln:
            k, _, v = ln.partition(":")
            headers.append((k.strip(), v.strip()))
    return status_code, headers, body


class _BundleHtmlAuditParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.events: list[tuple[str, dict[str, str]]] = []
        self.in_script = False
        self.script_inline_chunks: list[str] = []
        self.script_tags: list[dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        tlow = tag.lower()
        self.events.append((tlow, attr_map))
        if tlow == "script":
            self.in_script = True
            self.script_tags.append(attr_map)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script":
            self.in_script = False

    def handle_data(self, data: str) -> None:
        if self.in_script and data.strip():
            self.script_inline_chunks.append(data.strip())


def test_static_v2_bundle_csp_and_manifest_structure() -> None:
    """Verify Vite build output under static_v2 has zero inline scripts, leading strict CSP, and flat assets/."""
    index_path = STATIC_V2_DIR / "index.html"
    manifest_path = STATIC_V2_DIR / ".vite" / "manifest.json"
    assets_dir = STATIC_V2_DIR / "assets"

    assert index_path.is_file()
    assert manifest_path.is_file()
    assert assets_dir.is_dir()

    # Assets directory must contain strictly flat single-segment filenames
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert len(manifest) >= 1
    expected_asset_names: set[str] = set()
    for entry in manifest.values():
        file_rel = str(entry["file"])
        assert file_rel.startswith("assets/") and file_rel.count("/") == 1
        fname = file_rel.split("/", 1)[1]
        assert SAFE_ASSET_RE.fullmatch(fname)
        assert (STATIC_V2_DIR / file_rel).is_file()
        expected_asset_names.add(fname)
        for css_rel in entry.get("css", []):
            assert css_rel.startswith("assets/") and css_rel.count("/") == 1
            cname = css_rel.split("/", 1)[1]
            assert SAFE_ASSET_RE.fullmatch(cname)
            assert (STATIC_V2_DIR / css_rel).is_file()
            expected_asset_names.add(cname)

    for child in assets_dir.iterdir():
        assert child.is_file() and not child.is_symlink()
        assert SAFE_ASSET_RE.fullmatch(child.name)
    assert expected_asset_names.issubset({p.name for p in assets_dir.iterdir()})

    # Parse static_v2/index.html for CSP position & zero inline scripts
    parser = _BundleHtmlAuditParser()
    parser.feed(index_path.read_text(encoding="utf-8"))
    assert parser.script_inline_chunks == []
    assert len(parser.script_tags) >= 1
    for st in parser.script_tags:
        assert st.get("src", "").startswith("./assets/")

    charset_idx = next(
        (i for i, (t, a) in enumerate(parser.events) if t == "meta" and "charset" in a),
        -1,
    )
    csp_idx = next(
        (
            i
            for i, (t, a) in enumerate(parser.events)
            if t == "meta" and a.get("http-equiv", "").lower() == "content-security-policy"
        ),
        -1,
    )
    first_asset_idx = next(
        (
            i
            for i, (t, a) in enumerate(parser.events)
            if (t == "script" and "src" in a) or (t == "link" and "stylesheet" in a.get("rel", "").lower())
        ),
        -1,
    )
    assert charset_idx >= 0 and csp_idx > charset_idx
    assert first_asset_idx > csp_idx

    csp_val = parser.events[csp_idx][1].get("content", "")
    assert "script-src 'self'" in csp_val
    script_src_part = next((d for d in csp_val.split(";") if "script-src" in d), "")
    assert "'unsafe-inline'" not in script_src_part


@pytest.mark.asyncio
async def test_web_pwa_server_static_v2_assets_head_and_traversal_guards(tmp_path: Path) -> None:
    """Verify WebPwaServer(static_dir=...) serves /, /assets/*, single Content-Length HEAD, and blocks traversal/junctions."""
    # Copy static_v2 into a temp dir so we can safely inject traversal/junction edge cases inside assets/
    temp_static = tmp_path / "static_v2_copy"
    shutil.copytree(STATIC_V2_DIR, temp_static)
    outside_dir = tmp_path / "outside_secret"
    outside_dir.mkdir(parents=True, exist_ok=True)
    secret_js = outside_dir / "leak.js"
    secret_js.write_text("console.log('leak');", encoding="utf-8")

    nested_dir = temp_static / "assets" / "sub"
    nested_dir.mkdir(parents=True, exist_ok=True)
    (nested_dir / "app.js").write_text("console.log('nested');", encoding="utf-8")

    junction_link = temp_static / "assets" / "junc_escape"
    if sys.platform == "win32":
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction_link), str(outside_dir)],
            check=True,
            capture_output=True,
        )

    symlink_file = temp_static / "assets" / "sym_leak.js"
    symlink_created = False
    try:
        os.symlink(secret_js, symlink_file)
        symlink_created = True
    except OSError:
        symlink_created = False

    manifest = json.loads((STATIC_V2_DIR / ".vite" / "manifest.json").read_text(encoding="utf-8"))
    first_entry = next(iter(manifest.values()))
    js_rel = "/" + str(first_entry["file"])
    css_rel = "/" + str(first_entry["css"][0])

    port = _free_port()
    token = "phase0b-static-v2-http-test-2026"
    env_p = tmp_path / ".env"
    env_p.write_text(f"WEB_ACCESS_TOKEN={token}\n", encoding="utf-8")
    cfg = BridgeConfig(
        agy_executable=sys.executable,
        agy_workspace=tmp_path,
        agy_model="balanced",
        web_pwa_enabled=True,
        web_pwa_host="127.0.0.1",
        web_pwa_port=port,
        web_access_token=token,
        remote_desktop_enabled=False,
        agy_prewarm=False,
    )
    srv = WebPwaServer(
        cfg,
        SessionManager(cfg),
        token,
        env_path=env_p,
        runtime_dir=tmp_path / "rt",
        ide_store_dir=tmp_path / "ide",
        cli_store_dir=tmp_path / "cli",
        codex_store_dir=tmp_path / "codex",
        dsh_store_dir=tmp_path / "dsh",
        workbuddy_store_dir=tmp_path / "wb",
        copilot_store_dir=tmp_path / "cop",
        api_sessions_dir=tmp_path / "api",
        local_app_data=tmp_path / "appdata",
        ecosystem_project_dir=tmp_path,
        continuation_map_path=tmp_path / "cmap.json",
        pc_system_inspector=lambda _w: {"ok": True},
        static_dir=temp_static,
    )
    stop_ev = asyncio.Event()
    srv_task = asyncio.create_task(srv.run(stop_ev))
    try:
        while srv.admin_port == 0:
            await asyncio.sleep(0.03)

        # 1. GET / and /index.html
        for route_path in ("/", "/index.html"):
            st, hdrs, body = await asyncio.to_thread(
                _raw_http_exchange,
                port,
                f"GET {route_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"),
            )
            assert st == 200
            hdr_dict = {k.lower(): v for k, v in hdrs}
            assert "text/html" in hdr_dict["content-type"]
            assert hdr_dict["x-content-type-options"] == "nosniff"
            assert b"<meta http-equiv=\"Content-Security-Policy\"" in body

            # Matching HEAD must have empty body & strictly ONE Content-Length matching GET body size
            st_h, hdrs_h, body_h = await asyncio.to_thread(
                _raw_http_exchange,
                port,
                f"HEAD {route_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"),
            )
            assert st_h == 200
            assert body_h == b""
            cl_vals = [v for k, v in hdrs_h if k.lower() == "content-length"]
            assert cl_vals == [str(len(body))]

        # 2. GET & HEAD for Vite fingerprinted JS and CSS assets
        for asset_path, expected_mime in ((js_rel, "application/javascript"), (css_rel, "text/css")):
            st, hdrs, body = await asyncio.to_thread(
                _raw_http_exchange,
                port,
                f"GET {asset_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"),
            )
            assert st == 200
            hdr_dict = {k.lower(): v for k, v in hdrs}
            assert expected_mime in hdr_dict["content-type"]
            assert hdr_dict["x-content-type-options"] == "nosniff"
            assert "immutable" in hdr_dict["cache-control"]
            assert len(body) > 100

            st_h, hdrs_h, body_h = await asyncio.to_thread(
                _raw_http_exchange,
                port,
                f"HEAD {asset_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"),
            )
            assert st_h == 200
            assert body_h == b""
            cl_vals = [v for k, v in hdrs_h if k.lower() == "content-length"]
            assert cl_vals == [str(len(body))]

        # 3. Path traversal, encoded dots, NUL bytes, nested dirs, junction & symlink rejection -> 404
        blocked_paths = [
            "/assets/../index.html",
            "/assets/%2e%2e/index.html",
            "/assets/sub/app.js",
            "/assets/bad%00.js",
            "/assets/junc_escape/leak.js",
            "/assets/junc_escape",
        ]
        if symlink_created:
            blocked_paths.append("/assets/sym_leak.js")

        for bad_path in blocked_paths:
            st_bad, _, _ = await asyncio.to_thread(
                _raw_http_exchange,
                port,
                f"GET {bad_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"),
            )
            assert st_bad == 404, f"Expected 404 for unsafe asset path: {bad_path}"
    finally:
        stop_ev.set()
        await asyncio.wait_for(srv_task, timeout=5.0)
        if sys.platform == "win32" and junction_link.exists():
            junction_link.rmdir()


def test_beacon_multifile_bundle_sw_injection_cleanup_and_git_publish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify multi-file beacon bundling, legacy template preservation, shell_hash sensitivity, stale cleanup, and git push."""
    # Legacy literal MUST stay intact in source constant
    assert "const REQUIRED_SHELL = ['./', './index.html'];" in beacon_mod.STATIC_PWA_SW_JS

    stage_dir = tmp_path / "stage_bundle"
    env_a, _ = beacon_mod.build_static_pwa_bundle(
        PROJECT_ROOT,
        stage_dir,
        owner="alice",
        repo="stayy-pages",
        access_token="tok-phase0b-1234",
        tunnel_url="https://t1.trycloudflare.com",
        lan_url="http://192.168.1.10:8766",
        host_id="host-0b-1",
        nonce="nonce-a",
        static_dir=STATIC_V2_DIR,
    )
    assert env_a["ct"]

    stage_assets = sorted(p.name for p in (stage_dir / "assets").iterdir())
    src_assets = sorted(p.name for p in (STATIC_V2_DIR / "assets").iterdir())
    assert stage_assets == src_assets and len(stage_assets) >= 2

    sw_a = (stage_dir / "sw.js").read_text(encoding="utf-8")
    for fname in src_assets:
        assert f"./assets/{fname}" in sw_a
    m_hash_a = re.search(r"CACHE_PREFIX \+ 'v3' \+ '-([0-9a-f]{10})'", sw_a)
    assert m_hash_a is not None
    shell_hash_a = m_hash_a.group(1)

    # Updating only tunnel URL & nonce (beacon.json) must NOT alter shell_hash
    stage_dir_b = tmp_path / "stage_bundle_b"
    beacon_mod.build_static_pwa_bundle(
        PROJECT_ROOT,
        stage_dir_b,
        owner="alice",
        repo="stayy-pages",
        access_token="tok-phase0b-1234",
        tunnel_url="https://t2-changed.trycloudflare.com",
        lan_url="http://192.168.1.11:8766",
        host_id="host-0b-1",
        nonce="nonce-b",
        static_dir=STATIC_V2_DIR,
    )
    sw_b = (stage_dir_b / "sw.js").read_text(encoding="utf-8")
    m_hash_b = re.search(r"CACHE_PREFIX \+ 'v3' \+ '-([0-9a-f]{10})'", sw_b)
    assert m_hash_b is not None and m_hash_b.group(1) == shell_hash_a

    # Mutating an asset file MUST change shell_hash
    mutated_static = tmp_path / "static_v2_mutated"
    shutil.copytree(STATIC_V2_DIR, mutated_static)
    target_js = next((mutated_static / "assets").glob("*.js"))
    target_js.write_bytes(target_js.read_bytes() + b"\n// mutated 1 byte\n")
    stage_dir_mut = tmp_path / "stage_bundle_mut"
    beacon_mod.build_static_pwa_bundle(
        PROJECT_ROOT,
        stage_dir_mut,
        owner="alice",
        repo="stayy-pages",
        access_token="tok-phase0b-1234",
        tunnel_url="https://t1.trycloudflare.com",
        lan_url="http://192.168.1.10:8766",
        host_id="host-0b-1",
        nonce="nonce-a",
        static_dir=mutated_static,
    )
    sw_mut = (stage_dir_mut / "sw.js").read_text(encoding="utf-8")
    m_hash_mut = re.search(r"CACHE_PREFIX \+ 'v3' \+ '-([0-9a-f]{10})'", sw_mut)
    assert m_hash_mut is not None and m_hash_mut.group(1) != shell_hash_a

    # Reusing the same stage_dir back on a single-file static dir MUST remove stale assets/
    single_file_static = tmp_path / "single_file_static"
    single_file_static.mkdir(parents=True, exist_ok=True)
    (single_file_static / "index.html").write_text(
        '<!doctype html><html lang="zh-CN"><head></head><body>single-file-shell</body></html>',
        encoding="utf-8",
    )
    beacon_mod.build_static_pwa_bundle(
        PROJECT_ROOT,
        stage_dir,
        owner="alice",
        repo="stayy-pages",
        access_token="tok-phase0b-1234",
        tunnel_url="https://t1.trycloudflare.com",
        lan_url="http://192.168.1.10:8766",
        host_id="host-0b-1",
        nonce="nonce-c",
        static_dir=single_file_static,
    )
    assert not (stage_dir / "assets").exists()

    # Unsafe nested directory inside assets/ must raise ValueError
    bad_static = tmp_path / "bad_static"
    shutil.copytree(STATIC_V2_DIR, bad_static)
    (bad_static / "assets" / "nested_dir").mkdir(parents=True, exist_ok=True)
    with pytest.raises(ValueError):
        beacon_mod.build_static_pwa_bundle(
            PROJECT_ROOT,
            tmp_path / "stage_bad",
            owner="alice",
            repo="stayy-pages",
            access_token="tok-phase0b-1234",
            tunnel_url="https://t1.trycloudflare.com",
            lan_url="http://192.168.1.10:8766",
            host_id="host-0b-1",
            static_dir=bad_static,
        )

    # Full git push verification into local bare repo using publish_ios_pwa_and_beacon(..., static_dir=STATIC_V2_DIR)
    bare_repo = tmp_path / "remote_beacon.git"
    subprocess.run(["git", "init", "--bare", str(bare_repo)], check=True, capture_output=True)
    proj_pub = tmp_path / "pub_proj"
    proj_pub.mkdir(parents=True, exist_ok=True)
    shutil.copytree(PROJECT_ROOT / "assets", proj_pub / "assets")
    gh_remote = "https://github.com/alice/stayy-pages.git"

    real_run = subprocess.run

    def _redirect_git(cmd: list[str], *args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if isinstance(cmd, list) and cmd and cmd[0] == "git":
            rewritten = [bare_repo.as_uri() if c == gh_remote else c for c in cmd]
            return real_run(rewritten, *args, **kwargs)
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(beacon_mod.subprocess, "run", _redirect_git)
    monkeypatch.setattr(
        beacon_mod,
        "resolve_explicit_beacon_target",
        lambda *_a, **_kw: (gh_remote, "alice", "stayy-pages", "https://alice.github.io/stayy-pages/"),
    )

    out_meta: dict[str, Any] = {}
    ok_pub, code_pub, _ = beacon_mod.publish_ios_pwa_and_beacon(
        proj_pub,
        access_token="tok-phase0b-1234",
        tunnel_url="https://t1.trycloudflare.com",
        lan_url="http://192.168.1.10:8766",
        host_id="host-0b-1",
        beacon_enabled=True,
        explicit_remote=gh_remote,
        beacon_branch="gh-pages",
        verify_live=False,
        runtime_dir=tmp_path / "pub_rt",
        out_meta=out_meta,
        static_dir=STATIC_V2_DIR,
    )
    assert ok_pub is True and code_pub == "pushed_unverified"
    assert out_meta.get("pushed") is True

    tree_res = real_run(
        ["git", "--git-dir", str(bare_repo), "ls-tree", "-r", "--name-only", "refs/heads/gh-pages"],
        check=True,
        capture_output=True,
        text=True,
    )
    committed_files = set(ln.strip() for ln in tree_res.stdout.splitlines() if ln.strip())
    assert {"index.html", "sw.js", "manifest.json", "beacon.json"}.issubset(committed_files)
    for fname in src_assets:
        assert f"assets/{fname}" in committed_files
