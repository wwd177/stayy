"""Low-level HTTP POST framing, upload staging state, and media/transcript helpers for Stayy server."""

from __future__ import annotations

import json
import logging
import re
import secrets
import socket
import sqlite3
import sys
import threading
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse, urlsplit

from websockets.asyncio.server import ServerConnection

from ..auth import atomic_write_env_token
from ..conversations import SAVED_PATH_RE, _uri_to_local_path, is_safe_conv_id_segment
from ..desktop_tools import (
    ALLOWED_IMAGE_EXTS,
    SEND_FILE_RE,
    SEND_IMAGE_RE,
    THOUGHT_TAG_RE,
    is_safe_outbound_file,
)
from .compat import wp_attr

logger = logging.getLogger("stayy.web_pwa")

_FROZEN = bool(getattr(sys, "frozen", False))
PROJECT_ROOT = (
    Path(sys.executable).resolve().parent
    if _FROZEN
    else Path(__file__).resolve().parents[3]
)
_BUNDLE_ROOT = Path(getattr(sys, "_MEIPASS", PROJECT_ROOT)) if _FROZEN else PROJECT_ROOT


def _pick_bundle_or_root(*rel_candidates: tuple[str, ...]) -> Path:
    for parts in rel_candidates:
        cand = _BUNDLE_ROOT.joinpath(*parts)
        if cand.exists():
            return cand
        local = PROJECT_ROOT.joinpath(*parts)
        if local.exists():
            return local
    return _BUNDLE_ROOT.joinpath(*rel_candidates[0])


STATIC_DIR = (
    _pick_bundle_or_root(("stayy", "static"), ("src", "stayy", "static"))
    if _FROZEN
    else Path(__file__).resolve().parents[1] / "static"
)
FRONTEND_V2_DIST_DIR = (
    _pick_bundle_or_root(("stayy", "static_v2"), ("src", "stayy", "static_v2"))
    if _FROZEN
    else Path(__file__).resolve().parents[1] / "static_v2"
)
ASSETS_DIR = _pick_bundle_or_root(("assets",)) if _FROZEN else (PROJECT_ROOT / "assets")
CONTINUATION_MAP_FILE = PROJECT_ROOT / ".continuation_map.json"

DEFAULT_SLOT_KEY = "default-chat"
MAX_UPLOAD_BYTES = 100 * 1024 * 1024

# Match Markdown images pointing to local paths or file:// URIs (including Codex `<F:/path/img.png>` syntax)
MD_IMAGE_LOCAL_RE = re.compile(
    r"!\[([^\]]*)\]\(\s*<?((?:file:///)?[A-Za-z]:[\\/][^)\r\n>]+)>?\s*\)",
    re.IGNORECASE,
)
# Match Markdown links pointing directly to local image files `[截图](<F:/.../shot.png>)` or `file:///...png`
MD_LINK_LOCAL_IMG_RE = re.compile(
    r"(?<!!)\[([^\]]+)\]\(\s*<?((?:file:///)?[A-Za-z]:[\\/][^)\r\n>]+?\.(?:png|jpg|jpeg|webp|gif|bmp))>?\s*\)",
    re.IGNORECASE,
)

SERVICE_WORKER_JS = """\
const CACHE_PREFIX = 'stayy-direct-shell-';
const CACHE_NAME = CACHE_PREFIX + '__SHELL_HASH__';
const REQUIRED_SHELL = ['/', '/index.html'];
const OPTIONAL_ASSETS = ['/manifest.json', '/icon-192.png', '/icon-512.png', '/apple-touch-icon.png'];

async function cacheUrlStrict(cache, assetUrl) {
  const res = await fetch(assetUrl, { cache: 'no-store' });
  if (!res || !res.ok || res.type !== 'basic') {
    throw new Error('DIRECT_SHELL_PRECACHE_FAILED:' + assetUrl);
  }
  await cache.put(assetUrl, res.clone());
}

function fetchWithTimeout(req, timeoutMs) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  return fetch(req, { cache: 'no-store', signal: ctrl.signal }).finally(() => clearTimeout(timer));
}

self.addEventListener('install', (e) => {
  e.waitUntil(
    caches.open(CACHE_NAME).then(async (cache) => {
      await Promise.all(REQUIRED_SHELL.map((u) => cacheUrlStrict(cache, u)));
      await Promise.allSettled(OPTIONAL_ASSETS.map((u) => cacheUrlStrict(cache, u)));
      await self.skipWaiting();
    })
  );
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter((k) => k.startsWith(CACHE_PREFIX) && k !== CACHE_NAME)
          .map((k) => caches.delete(k))
      )
    ).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (e) => {
  if (e.request.method !== 'GET') return;
  const u = new URL(e.request.url);
  if (
    u.origin !== self.location.origin ||
    u.pathname === '/ping' ||
    u.pathname === '/sw.js' ||
    u.pathname === '/ws' ||
    u.pathname.startsWith('/dl/') ||
    u.pathname.startsWith('/api/') ||
    u.pathname.startsWith('/admin/')
  ) {
    return;
  }

  const isNavShell =
    e.request.mode === 'navigate' ||
    u.pathname === '/' ||
    u.pathname === '/index.html';

  if (isNavShell) {
    e.respondWith(
      fetchWithTimeout(e.request, 3200)
        .then((res) => {
          if (!res || !res.ok) throw new Error('HTTP_' + (res ? res.status : 0));
          if (res.type === 'basic') {
            const copyA = res.clone();
            const copyB = res.clone();
            caches.open(CACHE_NAME).then((c) => Promise.allSettled([c.put('/index.html', copyA), c.put('/', copyB)]));
          }
          return res;
        })
        .catch(() =>
          caches.open(CACHE_NAME)
            .then((c) => c.match('/index.html').then((m) => m || c.match('/')))
            .then((m) => m || caches.match('/index.html').then((m2) => m2 || caches.match('/')))
        )
    );
    return;
  }

  e.respondWith(
    caches.open(CACHE_NAME).then((cache) =>
      cache.match(e.request).then((cached) => {
        if (cached) return cached;
        return fetchWithTimeout(e.request, 3500).then((res) => {
          if (res && res.ok && res.type === 'basic') {
            cache.put(e.request, res.clone());
          }
          return res;
        });
      })
    )
  );
});

self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  e.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clientsList) => {
      for (const client of clientsList) {
        if ('focus' in client) {
          return client.focus();
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow('/');
      }
      return undefined;
    })
  );
});
"""

_TOPOLOGY_MISMATCH_REASONS: tuple[str, ...] = (
    "目标显示器已断开或不存在",
    "未能获取真实显示器拓扑",
    "缺少显示器拓扑指纹",
    "缺少目标屏幕几何签名",
    "显示器布局已发生变化",
    "目标屏幕分辨率或位置已变化",
    "缺少目标显示器设备标识",
    "显示器设备身份已变化",
)
_POINTER_DESKTOP_ACTIONS: frozenset[str] = frozenset(
    {"move", "click", "double_click", "right_click", "scroll_up", "scroll_down"}
)


def _local_uri_or_path_to_path(raw: str) -> Path:
    s = (raw or "").strip().strip("<>\"'")
    if s.startswith("file://"):
        p = unquote(urlparse(s).path)
        if len(p) >= 3 and p[0] == "/" and p[2] == ":":
            p = p[1:]
        return Path(p)
    return Path(s).expanduser()


def get_lan_ipv4() -> str:
    """Detect primary LAN IPv4 address for instant Wi-Fi access."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("223.5.5.5", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith(("127.", "169.254.", "198.18.")):
                return ip
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith(("127.", "169.254.", "198.18.")):
                return ip
    except OSError:
        pass
    return "127.0.0.1"


def ensure_web_access_token(env_path: Path, current_token: str) -> str:
    """Ensure a strong cryptographic WEB_ACCESS_TOKEN exists, atomically persisting to .env if missing."""
    tok = current_token.strip()
    if len(tok) >= 16 and tok != "change-me":
        return tok
    new_tok = secrets.token_urlsafe(24)
    try:
        atomic_write_env_token(env_path, new_tok)
    except OSError as exc:
        logger.warning("Could not persist generated WEB_ACCESS_TOKEN to %s: %s", env_path, exc)
    return new_tok


def extract_pwa_media_and_text(text: str) -> tuple[str, list[Path], list[Path]]:
    """Strip <thought> tags and extract [SEND_IMAGE], [SEND_FILE], and local Markdown image/file tags."""
    cleaned = THOUGHT_TAG_RE.sub("", text or "")
    images: list[Path] = []
    files: list[Path] = []

    def _add_img(p: Path) -> bool:
        if is_safe_outbound_file(p, image_only=True):
            rp = p.resolve()
            if rp not in images:
                images.append(rp)
            return True
        return False

    def _on_send_img(m: re.Match[str]) -> str:
        raw = m.group(1).strip()
        if raw:
            _add_img(_local_uri_or_path_to_path(raw))
        return ""

    def _on_send_file(m: re.Match[str]) -> str:
        raw = m.group(1).strip()
        if raw:
            p = _local_uri_or_path_to_path(raw)
            if is_safe_outbound_file(p, image_only=False):
                rp = p.resolve()
                if rp not in files:
                    files.append(rp)
        return ""

    def _on_md_img(m: re.Match[str]) -> str:
        raw_target = m.group(2).strip()
        p = _local_uri_or_path_to_path(raw_target)
        if _add_img(p):
            return ""
        return m.group(0)

    def _on_md_link_img(m: re.Match[str]) -> str:
        label, raw_target = m.group(1).strip(), m.group(2).strip()
        p = _local_uri_or_path_to_path(raw_target)
        if _add_img(p):
            return label
        return m.group(0)

    cleaned = SEND_IMAGE_RE.sub(_on_send_img, cleaned)
    cleaned = SEND_FILE_RE.sub(_on_send_file, cleaned)
    cleaned = MD_IMAGE_LOCAL_RE.sub(_on_md_img, cleaned)
    cleaned = MD_LINK_LOCAL_IMG_RE.sub(_on_md_link_img, cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip(), images, files


def harvest_recent_cli_turn_images(
    cli_store_root: Path,
    conversation_id: str,
    since_epoch_sec: float,
) -> list[Path]:
    """Find screenshots saved by MCP / browser tools in `~/.gemini/antigravity-cli/brain/<cid>/.../media/`."""
    cid = (conversation_id or "").strip()
    if not is_safe_conv_id_segment(cid):
        return []
    media_dir = cli_store_root / "brain" / cid / ".system_generated" / "logs" / "media"
    if not media_dir.is_dir():
        return []
    found: list[tuple[float, Path]] = []
    try:
        for f in media_dir.iterdir():
            if not f.is_file() or f.suffix.lower() not in ALLOWED_IMAGE_EXTS:
                continue
            st = f.stat()
            if st.st_mtime >= (since_epoch_sec - 1.5) and is_safe_outbound_file(f, image_only=True):
                found.append((st.st_mtime, f.resolve()))
    except OSError:
        return []
    found.sort(key=lambda t: t[0])
    return [p for _, p in found[-4:]]


def _read_incremental_jsonl_lines(
    fpath: Path,
    st_res: Any,
    state_bucket: dict[str, Any],
    *,
    min_keep_line: int = 0,
    filter_fn: Any = None,
) -> tuple[int, list[tuple[int, dict[str, Any]]]]:
    """Incrementally tail a `.jsonl` transcript using inode+size+tail-fingerprint checks with half-line & truncate safety."""
    ino = int(getattr(st_res, "st_ino", 0) or 0)
    size = int(getattr(st_res, "st_size", 0) or 0)
    mtime_ns = int(getattr(st_res, "st_mtime_ns", 0) or 0)
    prev_path = str(state_bucket.get("path") or "")
    prev_ino = int(state_bucket.get("ino") or 0)
    prev_offset = int(state_bucket.get("offset") or 0)
    prev_mtime = int(state_bucket.get("mtime_ns") or 0)
    prev_size = int(state_bucket.get("size") or 0)
    prev_fp = bytes(state_bucket.get("tail_fp") or b"")
    prev_min_keep = int(state_bucket.get("min_keep_line") or 0)

    need_reset = (
        prev_path != str(fpath)
        or prev_ino != ino
        or size < prev_offset
        or min_keep_line < prev_min_keep
    )
    if not need_reset and prev_offset == size and prev_mtime == mtime_ns and prev_size == size:
        cached = list(state_bucket.get("entries") or [])
        if min_keep_line > prev_min_keep:
            cached = [(ln, ob) for ln, ob in cached if ln >= min_keep_line]
            state_bucket["entries"] = cached
            state_bucket["min_keep_line"] = min_keep_line
        pending_entry = state_bucket.get("pending_entry")
        total_lns = int(state_bucket.get("confirmed_lines") or 0)
        if pending_entry is not None:
            p_ln, p_ob = pending_entry
            if p_ln >= min_keep_line:
                cached.append((p_ln, p_ob))
            total_lns = max(total_lns, int(state_bucket.get("display_lines") or total_lns))
        return total_lns, cached

    try:
        with fpath.open("rb") as fh:
            if not need_reset and prev_offset > 0 and prev_fp:
                fp_start = max(0, prev_offset - len(prev_fp))
                fh.seek(fp_start)
                if fh.read(len(prev_fp)) != prev_fp:
                    need_reset = True

            if need_reset:
                prev_offset = 0
                state_bucket.clear()
                state_bucket["path"] = str(fpath)
                state_bucket["ino"] = ino
                state_bucket["min_keep_line"] = min_keep_line
                state_bucket["confirmed_lines"] = 0
                state_bucket["entries"] = []

            fh.seek(prev_offset)
            chunk = fh.read()
    except OSError:
        return 0, []

    last_nl = chunk.rfind(b"\n")
    entries: list[tuple[int, dict[str, Any]]] = list(state_bucket.get("entries") or [])
    confirmed_lines = int(state_bucket.get("confirmed_lines") or 0)

    if last_nl >= 0:
        complete_bytes = chunk[: last_nl + 1]
        new_offset = prev_offset + len(complete_bytes)
        tail_slice = chunk[last_nl + 1 :]
        for raw_b in complete_bytes.splitlines():
            ln_no = confirmed_lines
            confirmed_lines += 1
            if ln_no < min_keep_line:
                continue
            s = raw_b.decode("utf-8", errors="replace").strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            if filter_fn is None or filter_fn(obj):
                entries.append((ln_no, obj))
        if new_offset > 0:
            try:
                with fpath.open("rb") as fp_fh:
                    fp_start = max(0, new_offset - 64)
                    fp_fh.seek(fp_start)
                    state_bucket["tail_fp"] = fp_fh.read(new_offset - fp_start)
            except OSError:
                state_bucket["tail_fp"] = b""
        state_bucket["offset"] = new_offset
    else:
        tail_slice = chunk

    if min_keep_line > int(state_bucket.get("min_keep_line") or 0):
        entries = [(ln, ob) for ln, ob in entries if ln >= min_keep_line]
        state_bucket["min_keep_line"] = min_keep_line

    state_bucket["ino"] = ino
    state_bucket["size"] = size
    state_bucket["mtime_ns"] = mtime_ns
    state_bucket["confirmed_lines"] = confirmed_lines
    state_bucket["entries"] = entries

    display_lines = confirmed_lines
    out_entries = list(entries)
    pending_entry: tuple[int, dict[str, Any]] | None = None
    if tail_slice:
        tail_s = tail_slice.decode("utf-8", errors="replace").strip()
        if tail_s:
            display_lines = confirmed_lines + 1
            try:
                t_obj = json.loads(tail_s)
            except json.JSONDecodeError:
                t_obj = None
            if isinstance(t_obj, dict) and (filter_fn is None or filter_fn(t_obj)):
                pending_entry = (confirmed_lines, t_obj)
                if confirmed_lines >= min_keep_line:
                    out_entries.append(pending_entry)
    state_bucket["display_lines"] = display_lines
    state_bucket["pending_entry"] = pending_entry
    return display_lines, out_entries


def read_ide_live_turn_snapshot(
    ide_store_root: Path,
    conversation_id: str,
    baseline_lines: int,
    *,
    cursor_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Read live progress of an active PC Antigravity IDE turn starting at `baseline_lines`."""
    cid = (conversation_id or "").strip()
    if not is_safe_conv_id_segment(cid):
        if cursor_state is not None:
            cursor_state.clear()
        return {
            "total_lines": 0,
            "mtime_ns": 0,
            "size": 0,
            "has_db_row": False,
            "db_running": False,
            "saw_user_input": False,
            "user_input_line_nos": [],
            "saw_activity_after_user": False,
            "last_planner_had_tools": False,
            "latest_tool_name": "",
            "text": "",
            "images": [],
        }
    db_path = ide_store_root / "conversation_summaries.db"
    has_db_row = False
    db_running = False
    if db_path.is_file():
        try:
            con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.5)
            try:
                row = con.execute(
                    "SELECT status FROM conversation_summaries WHERE conversation_id = ?",
                    (cid,),
                ).fetchone()
            finally:
                con.close()
            if row is not None:
                has_db_row = True
                db_running = "RUNNING" in str(row[0] or "").upper()
        except Exception:
            pass

    tfile = ide_store_root / "brain" / cid / ".system_generated" / "logs" / "transcript.jsonl"
    if not tfile.is_file():
        if cursor_state is not None:
            cursor_state.clear()
        return {
            "total_lines": 0,
            "mtime_ns": 0,
            "size": 0,
            "has_db_row": has_db_row,
            "db_running": db_running,
            "saw_user_input": False,
            "user_input_line_nos": [],
            "saw_activity_after_user": False,
            "last_planner_had_tools": False,
            "latest_tool_name": "",
            "text": "",
            "images": [],
        }

    try:
        st = tfile.stat()
        mtime_ns, size = st.st_mtime_ns, st.st_size
    except OSError:
        st = None
        mtime_ns, size = 0, 0

    def _mark_trunc(obj: dict[str, Any]) -> bool:
        return True

    tail_entries: list[tuple[int, dict[str, Any]]] = []
    trunc_lines: set[int] = set()
    total_lines = 0
    if cursor_state is not None and st is not None:
        t_bucket = cursor_state.setdefault("transcript", {})
        total_lines, tail_entries = _read_incremental_jsonl_lines(
            tfile, st, t_bucket, min_keep_line=max(0, int(baseline_lines)), filter_fn=_mark_trunc
        )
        for ln_no, obj in tail_entries:
            trunc = obj.get("truncated_fields") or []
            if isinstance(trunc, list) and "content" in trunc and obj.get("type") == "PLANNER_RESPONSE":
                trunc_lines.add(ln_no)
    else:
        try:
            with tfile.open("r", encoding="utf-8", errors="replace") as fh:
                for ln_no, raw in enumerate(fh):
                    total_lines = ln_no + 1
                    if ln_no < baseline_lines:
                        continue
                    s = raw.strip()
                    if not s:
                        continue
                    try:
                        obj = json.loads(s)
                    except json.JSONDecodeError:
                        continue
                    tail_entries.append((ln_no, obj))
                    trunc = obj.get("truncated_fields") or []
                    if isinstance(trunc, list) and "content" in trunc and obj.get("type") == "PLANNER_RESPONSE":
                        trunc_lines.add(ln_no)
        except OSError:
            pass

    full_tfile = tfile.with_name("transcript_full.jsonl")
    if trunc_lines and full_tfile.is_file():
        full_map: dict[int, dict[str, Any]] = {}
        if cursor_state is not None:
            try:
                fst = full_tfile.stat()
                f_bucket = cursor_state.setdefault("transcript_full", {})
                _, f_entries = _read_incremental_jsonl_lines(
                    full_tfile, fst, f_bucket, min_keep_line=max(0, int(baseline_lines))
                )
                for ln_no, obj in f_entries:
                    if ln_no in trunc_lines:
                        full_map[ln_no] = obj
            except OSError:
                pass
        else:
            max_ln = max(trunc_lines)
            try:
                with full_tfile.open("r", encoding="utf-8", errors="replace") as ffull:
                    for ln_no, raw in enumerate(ffull):
                        if ln_no in trunc_lines:
                            try:
                                full_map[ln_no] = json.loads(raw)
                            except json.JSONDecodeError:
                                pass
                        if ln_no >= max_ln:
                            break
            except OSError:
                pass
        if full_map:
            tail_entries = [(ln_no, full_map.get(ln_no, obj)) for ln_no, obj in tail_entries]

    user_positions: list[tuple[int, int]] = []
    for idx, (ln_no, obj) in enumerate(tail_entries):
        if obj.get("type") == "USER_INPUT" and obj.get("source") in {"USER_EXPLICIT", None, ""}:
            user_positions.append((idx, ln_no))

    saw_user_input = len(user_positions) > 0
    user_input_line_nos = [ln_no for _, ln_no in user_positions]
    saw_activity_after_user = False
    last_planner_had_tools = False
    latest_tool_name = ""
    planner_blocks: list[str] = []
    turn_images: list[Path] = []

    def _add_img(p: Path) -> None:
        try:
            rp = p.resolve()
            if rp.is_file() and rp not in turn_images:
                turn_images.append(rp)
        except OSError:
            pass

    if saw_user_input:
        first_u_idx = user_positions[0][0]
        second_u_idx = user_positions[1][0] if len(user_positions) > 1 else len(tail_entries)
        for _, obj in tail_entries[first_u_idx + 1 : second_u_idx]:
            etype = obj.get("type")
            if etype in {"PLANNER_RESPONSE", "GENERIC"}:
                saw_activity_after_user = True

            for m_item in obj.get("media") or []:
                if isinstance(m_item, dict):
                    uri = str(m_item.get("uri") or "").strip()
                    mime = str(m_item.get("mime_type") or "").lower()
                    if uri and (mime.startswith("image/") or Path(uri).suffix.lower() in ALLOWED_IMAGE_EXTS):
                        _add_img(_uri_to_local_path(uri))

            if etype == "GENERIC":
                for sm in SAVED_PATH_RE.finditer(str(obj.get("content") or "")):
                    _add_img(_uri_to_local_path(sm.group(1)))
            elif etype == "PLANNER_RESPONSE":
                tcalls = [tc for tc in (obj.get("tool_calls") or []) if isinstance(tc, dict)]
                last_planner_had_tools = len(tcalls) > 0
                if tcalls:
                    latest_tool_name = str(tcalls[-1].get("name") or "")
                content = str(obj.get("content") or "").strip()
                if content:
                    if not planner_blocks or planner_blocks[-1] != content:
                        planner_blocks.append(content)
                    if not tcalls:
                        latest_tool_name = ""

    return {
        "total_lines": total_lines,
        "mtime_ns": mtime_ns,
        "size": size,
        "has_db_row": has_db_row,
        "db_running": db_running,
        "saw_user_input": saw_user_input,
        "user_input_line_nos": user_input_line_nos,
        "saw_activity_after_user": saw_activity_after_user,
        "last_planner_had_tools": last_planner_had_tools,
        "latest_tool_name": latest_tool_name,
        "text": "\n\n".join(planner_blocks).strip(),
        "images": turn_images[-4:],
    }


def _extend_deduplicated_turns(base_hist: list[dict[str, Any]], extra_turns: list[dict[str, Any]]) -> None:
    """Append `extra_turns` that are not already mirrored at the tail of `base_hist`.

    Deduplicates exact `id` matches anywhere in `base_hist` first, then trims the longest
    contiguous suffix-prefix `(role, text)` overlap so repeated identical wording across separate
    turns (e.g., two distinct user "继续" messages) is preserved cleanly.
    """
    seen_ids: set[str] = {
        str(m.get("id") or "").strip()
        for m in base_hist
        if isinstance(m, dict) and str(m.get("id") or "").strip()
    }
    remaining: list[dict[str, Any]] = []
    seen_extra_ids: set[str] = set()
    for item in extra_turns:
        if not isinstance(item, dict):
            continue
        item_id = str(item.get("id") or "").strip()
        if item_id:
            if item_id in seen_ids or item_id in seen_extra_ids:
                continue
            seen_extra_ids.add(item_id)
        remaining.append(item)
    if not remaining:
        return

    def _key(entry: dict[str, Any]) -> tuple[str, str]:
        return (str(entry.get("role") or ""), str(entry.get("text") or "").strip())

    tail_slice = [m for m in base_hist[-40:] if isinstance(m, dict)]
    max_k = min(len(tail_slice), len(remaining))
    overlap = 0
    for k in range(max_k, 0, -1):
        base_seg = tail_slice[-k:]
        rem_seg = remaining[:k]
        if all(
            _key(b)[1] and _key(b) == _key(r)
            for b, r in zip(base_seg, rem_seg)
        ):
            overlap = k
            break

    for item in remaining[overlap:]:
        base_hist.append(item)


class _UploadState:
    def __init__(self, path: Path, name: str, expected_size: int) -> None:
        self.path = path
        self.temp_path = path.with_name(path.name + ".part")
        self.name = name
        self.expected_size = max(0, int(expected_size))
        self.written = 0
        self._closed = False
        self._aborted = False
        self._lock = threading.Lock()
        self.fh = self.temp_path.open("wb")

    def write(self, data: bytes) -> None:
        limit_bytes = int(wp_attr("MAX_UPLOAD_BYTES", MAX_UPLOAD_BYTES))
        with self._lock:
            if self._aborted or self._closed:
                raise ValueError("上传已中止")
            if self.written + len(data) > limit_bytes:
                raise ValueError("上传文件超过 100MB 上限")
            if self.expected_size > 0 and self.written + len(data) > self.expected_size:
                raise ValueError("上传分片超出声明文件大小")
            self.fh.write(data)
            self.written += len(data)

    def _close_locked(self) -> None:
        if not self._closed:
            self._closed = True
            try:
                self.fh.close()
            except Exception:
                pass

    def _abort_locked(self) -> None:
        self._aborted = True
        self._close_locked()
        try:
            self.temp_path.unlink(missing_ok=True)
        except OSError:
            pass

    def close(self) -> None:
        with self._lock:
            self._close_locked()

    def finalize(self) -> Path:
        with self._lock:
            try:
                if self._aborted:
                    raise ValueError("上传已中止")
                if not self._closed:
                    self.fh.flush()
                    self.fh.close()
                    self._closed = True
                if self.expected_size > 0 and self.written != self.expected_size:
                    raise ValueError("上传文件不完整，请重试")
                self.temp_path.replace(self.path)
                return self.path
            except Exception:
                self._abort_locked()
                raise

    def abort(self) -> None:
        with self._lock:
            self._abort_locked()


_MAX_POST_HEAD_BYTES = 16384
_MAX_POST_BODY_BYTES = 4096
_HTTP_POST_HEADER_TOKEN_RE = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_ALLOWED_POST_COMPAT_PATHS = frozenset({"/api/pair", "/api/auth/login", "/api/auth/logout"})


def _consume_chunked_post_body(buf: bytes) -> tuple[str, str]:
    """Validate and consume HTTP/1.1 chunked framing up to `_MAX_POST_BODY_BYTES`.

    Returns `('complete' | 'need_more' | 'bad_request' | 'too_large', reason)`.
    """
    pos = 0
    total_data = 0
    buf_len = len(buf)
    while True:
        line_end = buf.find(b"\r\n", pos)
        if line_end < 0:
            if (buf_len - pos) > 64:
                return "bad_request", "Chunk size line too long"
            return "need_more", ""
        if (line_end - pos) > 64:
            return "bad_request", "Chunk size line too long"
        size_part = buf[pos:line_end].split(b";", 1)[0].strip()
        if not re.fullmatch(rb"[0-9A-Fa-f]{1,8}", size_part):
            return "bad_request", "Invalid chunk size"
        chunk_size = int(size_part, 16)
        if chunk_size > _MAX_POST_BODY_BYTES or (total_data + chunk_size) > _MAX_POST_BODY_BYTES:
            return "too_large", "Payload too large"
        data_start = line_end + 2
        if chunk_size == 0:
            tr_pos = data_start
            tr_bytes = 0
            while True:
                tr_end = buf.find(b"\r\n", tr_pos)
                if tr_end < 0:
                    if (buf_len - tr_pos) + tr_bytes > 2048:
                        return "bad_request", "Chunk trailer too large"
                    return "need_more", ""
                if tr_end == tr_pos:
                    return "complete", ""
                tr_line = buf[tr_pos:tr_end]
                tr_bytes += len(tr_line) + 2
                if tr_bytes > 2048 or b":" not in tr_line:
                    return "bad_request", "Invalid chunk trailer"
                tr_pos = tr_end + 2
        if buf_len < data_start + chunk_size + 2:
            if (buf_len - data_start) > chunk_size + 2:
                return "bad_request", "Malformed chunk body"
            return "need_more", ""
        if buf[data_start + chunk_size : data_start + chunk_size + 2] != b"\r\n":
            return "bad_request", "Missing chunk CRLF"
        total_data += chunk_size
        pos = data_start + chunk_size + 2


class _HttpPostFriendlyServerConnection(ServerConnection):
    """Safely unchunk/consume small auth HTTP POST bodies (e.g. from `cloudflared`) before `websockets.Request.parse`.

    `websockets/17.x` raises `NotImplementedError` on `Transfer-Encoding` and `ValueError` on non-zero
    `Content-Length` before `process_request` runs, causing reverse proxies like Cloudflare Tunnel to return 502.
    Non-POST traffic and non-auth paths bypass directly to `super().data_received`.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._post_mode: str = "init"  # 'init' | 'passthrough' | 'post_body' | 'post_done'
        self._post_buf = bytearray()
        self._post_cleaned_head: bytes = b""
        self._post_body_mode: str = ""  # 'none' | 'chunked' | 'cl'
        self._post_expected_cl: int = 0

    def _send_early_http_error(self, status: int, reason: str) -> None:
        self._post_mode = "post_done"
        self._post_buf.clear()
        body = json.dumps({"ok": False, "error": reason.lower().replace(" ", "_")}).encode("utf-8")
        resp = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii") + body
        if self.transport is not None:
            try:
                self.transport.write(resp)
            except Exception:
                pass
            try:
                self.transport.close()
            except Exception:
                pass

    def _try_complete_post_body(self) -> None:
        if self._post_body_mode == "none":
            self._finish_cleaned_post()
            return
        raw_body = bytes(self._post_buf)
        if self._post_body_mode == "cl":
            if len(raw_body) >= self._post_expected_cl:
                self._finish_cleaned_post()
            return
        if self._post_body_mode == "chunked":
            state, _reason = _consume_chunked_post_body(raw_body)
            if state == "complete":
                self._finish_cleaned_post()
            elif state == "too_large":
                self._send_early_http_error(413, "Payload Too Large")
            elif state == "bad_request":
                self._send_early_http_error(400, "Bad Request")

    def _finish_cleaned_post(self) -> None:
        head_bytes = self._post_cleaned_head
        self._post_cleaned_head = b""
        self._post_mode = "post_done"
        self._post_buf.clear()
        super().data_received(head_bytes)

    def data_received(self, data: bytes) -> None:
        if self._post_mode == "passthrough":
            super().data_received(data)
            return
        if self._post_mode == "post_done":
            return

        self._post_buf.extend(data)
        if self._post_mode == "post_body":
            if len(self._post_buf) > (_MAX_POST_BODY_BYTES + 2560):
                self._send_early_http_error(413, "Payload Too Large")
                return
            self._try_complete_post_body()
            return

        # Mode == 'init': inspect initial bytes / HTTP request line & headers
        buf_bytes = bytes(self._post_buf)
        if len(buf_bytes) < 5:
            if not b"POST ".startswith(buf_bytes):
                self._post_mode = "passthrough"
                self._post_buf.clear()
                super().data_received(buf_bytes)
            return
        if not buf_bytes.startswith(b"POST "):
            self._post_mode = "passthrough"
            self._post_buf.clear()
            super().data_received(buf_bytes)
            return

        first_eol = buf_bytes.find(b"\r\n")
        if first_eol >= 0:
            req_parts = buf_bytes[:first_eol].split(b" ")
            req_path = urlsplit(req_parts[1].decode("ascii", "ignore")).path if len(req_parts) >= 2 else ""
            if req_path not in _ALLOWED_POST_COMPAT_PATHS:
                self._post_mode = "passthrough"
                self._post_buf.clear()
                super().data_received(buf_bytes)
                return
        elif len(buf_bytes) > 512:
            self._post_mode = "passthrough"
            self._post_buf.clear()
            super().data_received(buf_bytes)
            return

        hdr_end = buf_bytes.find(b"\r\n\r\n")
        if hdr_end < 0:
            if len(buf_bytes) > _MAX_POST_HEAD_BYTES:
                self._send_early_http_error(400, "Bad Request")
            return
        if hdr_end > _MAX_POST_HEAD_BYTES:
            self._send_early_http_error(400, "Bad Request")
            return

        head_block = buf_bytes[:hdr_end]
        rest = buf_bytes[hdr_end + 4 :]
        lines = head_block.split(b"\r\n")
        req_line = lines[0]
        kept_lines: list[bytes] = []
        te_vals: list[str] = []
        cl_vals: list[str] = []

        for hline in lines[1:]:
            if not hline:
                continue
            if hline[:1] in {b" ", b"\t"} or b":" not in hline:
                self._send_early_http_error(400, "Bad Request")
                return
            name_b, _, val_b = hline.partition(b":")
            if not _HTTP_POST_HEADER_TOKEN_RE.fullmatch(name_b):
                self._send_early_http_error(400, "Bad Request")
                return
            lname = name_b.decode("ascii").lower()
            val_s = val_b.decode("latin-1").strip()
            if lname == "transfer-encoding":
                te_vals.append(val_s)
                continue
            if lname == "content-length":
                cl_vals.append(val_s)
                continue
            if lname == "expect":
                continue
            kept_lines.append(hline)

        # Strict RFC 9112 / anti-smuggling checks
        if te_vals and cl_vals:
            self._send_early_http_error(400, "Bad Request")
            return
        if te_vals:
            codings = [c.strip().lower() for v in te_vals for c in v.split(",") if c.strip()]
            if codings != ["chunked"]:
                self._send_early_http_error(400, "Bad Request")
                return
            self._post_body_mode = "chunked"
        elif cl_vals:
            cl_ints: list[int] = []
            for cv in cl_vals:
                if not re.fullmatch(r"[0-9]+", cv):
                    self._send_early_http_error(400, "Bad Request")
                    return
                cl_ints.append(int(cv))
            if len(set(cl_ints)) != 1:
                self._send_early_http_error(400, "Bad Request")
                return
            cl_num = cl_ints[0]
            if cl_num > _MAX_POST_BODY_BYTES:
                self._send_early_http_error(413, "Payload Too Large")
                return
            self._post_body_mode = "cl" if cl_num > 0 else "none"
            self._post_expected_cl = cl_num
        else:
            self._post_body_mode = "none"

        self._post_cleaned_head = b"\r\n".join([req_line, *kept_lines, b"Content-Length: 0", b"", b""])
        self._post_mode = "post_body"
        self._post_buf = bytearray(rest)
        if len(self._post_buf) > (_MAX_POST_BODY_BYTES + 2560):
            self._send_early_http_error(413, "Payload Too Large")
            return
        self._try_complete_post_body()
