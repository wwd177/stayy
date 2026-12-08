"""HTTP routes, CORS/Origin validation, credential extraction, and media ticket mixin."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import math
import mimetypes
import os
import re
import socket
import stat
import time
import uuid
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit

from websockets.asyncio.server import ServerConnection
from websockets.datastructures import Headers
from websockets.http11 import Request, Response

from ..auth import parse_device_label
from ..desktop_tools import is_safe_outbound_file
from ..tunnel_utils import validate_named_tunnel_config, validate_tailscale_https_url
from .compat import wp_attr
from .http_protocol import ASSETS_DIR, FRONTEND_V2_DIST_DIR, SERVICE_WORKER_JS, STATIC_DIR

_SAFE_STATIC_ASSET_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_FINGERPRINTED_ASSET_RE = re.compile(r"-[A-Za-z0-9_-]{6,}\.(?:js|mjs|css)$", re.IGNORECASE)
_SAFE_INLINE_IMAGE_MIMES: frozenset[str] = frozenset(
    {
        "image/png",
        "image/jpeg",
        "image/gif",
        "image/webp",
        "image/bmp",
        "image/avif",
    }
)
_ACTIVE_DOCUMENT_EXTS: frozenset[str] = frozenset(
    {".svg", ".svgz", ".html", ".htm", ".xhtml", ".xml", ".mhtml"}
)
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


def _is_reparse_or_link(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)


class HttpRoutesMixin:
    """Provides HTTP endpoints (`/`, `/ping`, `/dl/`, `/assets/`, `/api/pair`, `/api/auth/login`, `/api/auth/logout`) and ticket management."""

    def _resolve_static_dir(self) -> Path:
        override = getattr(self, "_static_dir", None)
        if override is not None:
            return Path(override)
        if bool(getattr(self.config, "stayy_frontend_v2", False)):
            v2_dir = Path(wp_attr("FRONTEND_V2_DIST_DIR", FRONTEND_V2_DIST_DIR))
            if (v2_dir / "index.html").is_file():
                return v2_dir
        return Path(wp_attr("STATIC_DIR", STATIC_DIR))

    def _build_direct_sw_js(self) -> str:
        """Render `/sw.js` with concrete shell asset list & content hash for offline shell caching."""
        template = str(wp_attr("SERVICE_WORKER_JS", SERVICE_WORKER_JS))
        if "__SHELL_HASH__" not in template and "const REQUIRED_SHELL = ['/', '/index.html'];" not in template:
            return template

        static_dir = self._resolve_static_dir()
        meta_sig: list[tuple[str, int, int]] = []
        html_file = static_dir / "index.html"
        if html_file.is_file() and not html_file.is_symlink() and not _is_reparse_or_link(html_file):
            try:
                hst = os.lstat(html_file)
                meta_sig.append(("index.html", int(hst.st_mtime_ns), int(hst.st_size)))
            except OSError:
                pass
        assets_dir_path = static_dir / "assets"
        asset_entries: list[Path] = []
        if assets_dir_path.is_dir() and not assets_dir_path.is_symlink() and not _is_reparse_or_link(assets_dir_path):
            try:
                resolved_root = assets_dir_path.resolve(strict=True)
                for item in sorted(assets_dir_path.iterdir(), key=lambda p: p.name):
                    if item.is_symlink() or _is_reparse_or_link(item) or not item.is_file():
                        continue
                    if not _SAFE_STATIC_ASSET_NAME_RE.fullmatch(item.name):
                        continue
                    resolved_item = item.resolve(strict=True)
                    if resolved_item.parent != resolved_root:
                        continue
                    ast = os.lstat(resolved_item)
                    meta_sig.append((f"assets/{item.name}", int(ast.st_mtime_ns), int(ast.st_size)))
                    asset_entries.append(resolved_item)
            except OSError:
                pass

        cache_sig = (str(static_dir), template, tuple(meta_sig))
        cached_sw = getattr(self, "_direct_sw_js_cache", None)
        if isinstance(cached_sw, tuple) and len(cached_sw) == 2 and cached_sw[0] == cache_sig:
            return str(cached_sw[1])

        required_shell = ["/", "/index.html"]
        hasher = hashlib.sha256()

        if html_file.is_file() and not html_file.is_symlink() and not _is_reparse_or_link(html_file):
            try:
                html_bytes = html_file.read_bytes()
                hasher.update(b"index.html\x00")
                hasher.update(len(html_bytes).to_bytes(8, "big"))
                hasher.update(html_bytes)
            except OSError:
                pass

        for resolved_item in asset_entries:
            try:
                asset_bytes = resolved_item.read_bytes()
                rel_url = f"/assets/{resolved_item.name}"
                required_shell.append(rel_url)
                hasher.update(rel_url.encode("utf-8") + b"\x00")
                hasher.update(len(asset_bytes).to_bytes(8, "big"))
                hasher.update(asset_bytes)
            except OSError:
                pass

        shell_hash = hasher.hexdigest()[:10] or "direct0000"
        sw_js = template.replace("__SHELL_HASH__", shell_hash)
        sw_js = sw_js.replace(
            "const REQUIRED_SHELL = ['/', '/index.html'];",
            f"const REQUIRED_SHELL = {json.dumps(required_shell)};",
            1,
        )
        self._direct_sw_js_cache = (cache_sig, sw_js)
        return sw_js

    def _host_label(self) -> str:
        raw = str(getattr(self.config, "host_label", "") or "").strip()
        if raw:
            return raw
        try:
            return socket.gethostname() or "Stayy Host"
        except OSError:
            return "Stayy Host"

    def _public_endpoints_summary(self) -> dict[str, Any]:
        """Return strictly non-credential validated endpoint hints for this host."""
        summary: dict[str, Any] = {}
        ok_ts, ts_mode, ts_val = validate_tailscale_https_url(getattr(self.config, "tailscale_https_url", ""))
        if ok_ts and ts_mode == "tailscale" and ts_val:
            summary["tailscale_url"] = ts_val
        raw_pub = str(getattr(self.config, "public_base_url", "") or "").strip().rstrip("/")
        raw_tok = str(getattr(self.config, "cloudflare_tunnel_token", "") or "")
        if raw_tok.strip():
            ok_cf, cf_mode, cf_val = validate_named_tunnel_config(raw_tok, raw_pub)
            if ok_cf and cf_mode == "named" and cf_val:
                summary["named_tunnel_url"] = cf_val
        elif raw_pub.startswith("https://"):
            summary["named_tunnel_url"] = raw_pub
        live_tun = str(getattr(self, "_live_tunnel_url", "") or "").strip().rstrip("/")
        if live_tun:
            summary["tunnel_url"] = live_tun
        live_backups = [
            str(u).strip().rstrip("/")
            for u in (getattr(self, "_live_backup_tunnel_urls", None) or ())
            if str(u).strip()
        ]
        if live_backups:
            summary["backup_tunnel_urls"] = live_backups
        return summary

    def _client_ip(self, connection: ServerConnection, headers: Headers | None = None) -> str:
        peer_ip = "unknown"
        peer = connection.remote_address
        if isinstance(peer, tuple) and peer:
            peer_ip = str(peer[0])
        # Only trust proxy headers when socket originates from local loopback AND tunnel proxy trust is explicitly enabled
        if (
            self.config.trust_cf_proxy_headers
            and headers is not None
            and peer_ip in {"127.0.0.1", "::1", "::ffff:127.0.0.1"}
        ):
            cf_ip = headers.get("CF-Connecting-IP", "").strip()
            if cf_ip:
                return cf_ip[:64]
        return peer_ip

    def _is_ip_locked(self, ip: str) -> bool:
        return self.auth.is_ip_locked(ip)

    def _record_auth_failure(self, ip: str) -> None:
        self.auth.record_auth_failure(ip)

    @staticmethod
    def _origin_tuple_from_url(raw_url: str) -> tuple[str, str, int] | None:
        raw = (raw_url or "").strip()
        if not raw:
            return None
        try:
            p = urlsplit(raw)
        except Exception:
            return None
        scheme = p.scheme.lower()
        host = (p.hostname or "").strip().lower()
        if scheme not in {"http", "https"} or not host:
            return None
        try:
            port = int(p.port) if p.port is not None else (443 if scheme == "https" else 80)
        except ValueError:
            return None
        return (scheme, host, port)

    @staticmethod
    def _parse_host_header(host_hdr: str) -> tuple[str, int | None]:
        raw = (host_hdr or "").strip()
        if not raw:
            return "", None
        try:
            p = urlsplit(f"//{raw}")
            return (p.hostname or "").strip().lower(), p.port
        except Exception:
            return raw.lower(), None

    def _explicit_allowed_origin_tuples(self) -> set[tuple[str, str, int]]:
        allowed: set[tuple[str, str, int]] = set()
        if self.config.public_base_url:
            pub_tup = self._origin_tuple_from_url(self.config.public_base_url)
            if pub_tup is not None:
                allowed.add(pub_tup)
        ok_ts, ts_mode, ts_val = validate_tailscale_https_url(getattr(self.config, "tailscale_https_url", ""))
        if ok_ts and ts_mode == "tailscale" and ts_val:
            ts_tup = self._origin_tuple_from_url(ts_val)
            if ts_tup is not None:
                allowed.add(ts_tup)
        for orig in self.config.allowed_origins:
            tup = self._origin_tuple_from_url(orig)
            if tup is not None:
                allowed.add(tup)
        if self._beacon_allowed_origin:
            b_host, b_port = self._parse_host_header(self._beacon_allowed_origin)
            if b_host:
                allowed.add(("https", b_host, b_port or 443))
        managed = getattr(self, "_managed_tunnel_origins", None)
        if isinstance(managed, dict) and managed:
            now_mono = time.monotonic()
            expired_keys = [k for k, exp_m in list(managed.items()) if exp_m <= now_mono]
            for ek in expired_keys:
                managed.pop(ek, None)
            for mtup in managed.keys():
                allowed.add(mtup)
        return allowed

    def _allowed_origin_tuples(self, host_hdr: str, *, is_https: bool = False) -> set[tuple[str, str, int]]:
        allowed = self._explicit_allowed_origin_tuples()
        h_host, h_port = self._parse_host_header(host_hdr)
        if h_host and not any(ek_host == h_host for _, ek_host, _ in allowed):
            if h_host.endswith(".trycloudflare.com") or h_host.endswith(".ts.net"):
                allowed.add(("https", h_host, h_port or 443))
            elif is_https:
                allowed.add(("https", h_host, h_port or 443))
            else:
                allowed.add(("http", h_host, h_port or 80))
        return allowed

    def _allowed_origin_set(self, host_hdr: str) -> set[str]:
        allowed: set[str] = set()
        if host_hdr:
            allowed.add(host_hdr.strip().lower())
        for orig in self.config.allowed_origins:
            p = urlsplit(orig.strip())
            if p.netloc:
                allowed.add(p.netloc.strip().lower())
        if self.config.public_base_url:
            p_pub = urlsplit(self.config.public_base_url)
            if p_pub.netloc:
                allowed.add(p_pub.netloc.strip().lower())
        if self._beacon_allowed_origin:
            allowed.add(self._beacon_allowed_origin)
        managed = getattr(self, "_managed_tunnel_origins", None)
        if isinstance(managed, dict) and managed:
            now_mono = time.monotonic()
            for (m_scheme, m_host, m_port), exp_m in list(managed.items()):
                if exp_m <= now_mono:
                    managed.pop((m_scheme, m_host, m_port), None)
                    continue
                is_default_port = (m_scheme == "https" and m_port == 443) or (m_scheme == "http" and m_port == 80)
                allowed.add(m_host if is_default_port else f"{m_host}:{m_port}")
        return allowed

    @staticmethod
    def _extract_peer_ip(
        connection: ServerConnection | None = None,
        peer_ip: str | None = None,
    ) -> str | None:
        if peer_ip is not None:
            return str(peer_ip).strip()
        if connection is not None:
            peer = getattr(connection, "remote_address", None)
            if isinstance(peer, tuple) and peer:
                return str(peer[0]).strip()
        return None

    @staticmethod
    def _is_loopback_peer_ip(ip_str: str | None) -> bool:
        if not ip_str:
            return False
        s = ip_str.strip().lower()
        if s in {"127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost"}:
            return True
        try:
            ip_obj = ipaddress.ip_address(s)
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                return bool(ip_obj.ipv4_mapped.is_loopback)
            return bool(ip_obj.is_loopback)
        except ValueError:
            return False

    def _is_trusted_proxy_peer(
        self,
        headers: Headers | None,
        *,
        connection: ServerConnection | None = None,
        peer_ip: str | None = None,
    ) -> bool:
        if headers is None or not bool(self.config.trust_cf_proxy_headers):
            return False
        resolved_peer = self._extract_peer_ip(connection, peer_ip)
        if resolved_peer is not None:
            return self._is_loopback_peer_ip(resolved_peer)
        # Fallback for direct unit-test calls without connection/peer_ip: only trust when Host itself is loopback
        h_host, _ = self._parse_host_header(str(headers.get("Host") or ""))
        return self._is_loopback_peer_ip(h_host)

    def _is_allowed_origin(
        self,
        origin_hdr: str,
        host_hdr: str,
        headers: Headers | None = None,
        *,
        connection: ServerConnection | None = None,
        peer_ip: str | None = None,
    ) -> bool:
        if not origin_hdr:
            return True
        tup = self._origin_tuple_from_url(origin_hdr)
        if tup is None:
            return False
        explicit_tups = self._explicit_allowed_origin_tuples()
        if tup in explicit_tups:
            return True
        if any(ek_host == tup[1] for _, ek_host, _ in explicit_tups):
            return False
        xf_https = (
            self._is_trusted_proxy_peer(headers, connection=connection, peer_ip=peer_ip)
            and (headers.get("X-Forwarded-Proto") or "").strip().lower() == "https"
        )
        h_host, _ = self._parse_host_header(host_hdr)
        req_https = bool(xf_https or h_host.endswith(".trycloudflare.com") or h_host.endswith(".ts.net"))
        return tup in self._allowed_origin_tuples(host_hdr, is_https=req_https)

    def _is_same_origin_post(
        self,
        headers: Headers | None,
        *,
        connection: ServerConnection | None = None,
        peer_ip: str | None = None,
    ) -> bool:
        if headers is None:
            return True
        sfs = (headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sfs and sfs not in {"same-origin", "same-site", "none"}:
            return False
        origin_hdr = (headers.get("Origin") or "").strip()
        host_hdr = (headers.get("Host") or "").strip()
        if origin_hdr:
            return self._is_allowed_origin(
                origin_hdr, host_hdr, headers, connection=connection, peer_ip=peer_ip
            )
        return True

    def _is_https_request(
        self,
        headers: Headers | None,
        *,
        connection: ServerConnection | None = None,
        peer_ip: str | None = None,
    ) -> bool:
        xf_proto = (
            (headers.get("X-Forwarded-Proto") or "").strip().lower()
            if self._is_trusted_proxy_peer(headers, connection=connection, peer_ip=peer_ip)
            else ""
        )
        if xf_proto == "https":
            return True
        if headers is not None:
            host_hdr = (headers.get("Host") or "").strip()
            h_host, _ = self._parse_host_header(host_hdr)
            raw_pub_url = str(getattr(self.config, "public_base_url", "") or "").strip()
            if raw_pub_url.lower().startswith("https://") and h_host:
                pub_tup = self._origin_tuple_from_url(raw_pub_url)
                if pub_tup is not None and pub_tup[1] == h_host:
                    return True
            raw_ts_url = str(getattr(self.config, "tailscale_https_url", "") or "").strip()
            if raw_ts_url and h_host.endswith(".ts.net"):
                ts_tup = self._origin_tuple_from_url(raw_ts_url)
                if ts_tup is not None and ts_tup[1] == h_host:
                    return True
            if h_host.endswith(".trycloudflare.com"):
                resolved_peer = self._extract_peer_ip(connection, peer_ip)
                if resolved_peer is None or self._is_loopback_peer_ip(resolved_peer):
                    return True
        return False

    def _session_cookie_header(
        self,
        sess_tok: str,
        headers: Headers | None,
        *,
        max_age: int | None = None,
        connection: ServerConnection | None = None,
        peer_ip: str | None = None,
    ) -> str:
        is_https = self._is_https_request(headers, connection=connection, peer_ip=peer_ip)
        if is_https:
            age = max_age if max_age is not None else 2592000
            return f"__Host-stayy_session={sess_tok}; Path=/; Max-Age={age}; HttpOnly; SameSite=Strict; Secure"
        age = max_age if max_age is not None else 86400
        return f"stayy_session={sess_tok}; Path=/; Max-Age={age}; HttpOnly; SameSite=Strict"

    def _cors_headers(
        self,
        headers: Headers | None,
        *,
        connection: ServerConnection | None = None,
        peer_ip: str | None = None,
    ) -> dict[str, str]:
        if headers is None:
            return {}
        origin_hdr = (headers.get("Origin") or "").strip()
        host_hdr = (headers.get("Host") or "").strip()
        if origin_hdr and self._is_allowed_origin(
            origin_hdr, host_hdr, headers, connection=connection, peer_ip=peer_ip
        ):
            p = urlsplit(origin_hdr)
            # Only reflect CORS header when cross-origin (origin netloc != host)
            if p.netloc.strip().lower() != host_hdr.strip().lower():
                return {"Access-Control-Allow-Origin": origin_hdr, "Vary": "Origin"}
        return {}

    def _extract_credential_and_ticket(self, query: str, headers: Headers | None) -> tuple[str, str]:
        qs = parse_qs(query or "")
        q_tok = (qs.get("token") or [""])[0].strip()
        ticket = (qs.get("ticket") or [""])[0].strip()
        if q_tok:
            return q_tok, ticket
        if headers is not None:
            auth_hdr = (headers.get("Authorization") or "").strip()
            if auth_hdr.lower().startswith("bearer "):
                bearer = auth_hdr[7:].strip()
                if bearer:
                    return bearer, ticket
            raw_cookie = headers.get("Cookie", "")
            if raw_cookie:
                try:
                    jar = SimpleCookie()
                    jar.load(raw_cookie)
                    for ck_name in ("__Host-stayy_session", "stayy_session"):
                        morsel = jar.get(ck_name)
                        if morsel and morsel.value:
                            return morsel.value.strip(), ticket
                except Exception:
                    pass
        return "", ticket

    def _verify_token(self, token: str, ip: str, *, record_failure: bool = True) -> bool:
        ok, _ = self.auth.verify_credential(token, ip, record_failure=record_failure)
        return ok

    def register_media(self, path: Path, *, already_resolved: bool = False) -> str:
        resolved = path if already_resolved else path.resolve()
        cur_ep = self.auth.current_epoch()
        path_to_id: dict[Path, str] | None = getattr(self, "_media_path_to_id", None)
        if path_to_id is None:
            path_to_id = {p: mid for mid, p in self._media_registry.items()}
            self._media_path_to_id = path_to_id
        existing_id = path_to_id.get(resolved)
        if existing_id is not None:
            if self._media_registry.get(existing_id) == resolved:
                self._media_registry.move_to_end(existing_id)
                self._media_epochs[existing_id] = cur_ep
                return existing_id
            path_to_id.pop(resolved, None)
        # Reconcile if external caller mutated `_media_registry` directly without updating reverse map
        if len(path_to_id) != len(self._media_registry):
            path_to_id.clear()
            for mid, p in self._media_registry.items():
                path_to_id[p] = mid
            existing_id = path_to_id.get(resolved)
            if existing_id is not None and self._media_registry.get(existing_id) == resolved:
                self._media_registry.move_to_end(existing_id)
                self._media_epochs[existing_id] = cur_ep
                return existing_id
        media_id = uuid.uuid4().hex
        self._media_registry[media_id] = resolved
        self._media_epochs[media_id] = cur_ep
        path_to_id[resolved] = media_id
        while len(self._media_registry) > 400:
            evicted_id, evicted_path = self._media_registry.popitem(last=False)
            self._media_epochs.pop(evicted_id, None)
            if path_to_id.get(evicted_path) == evicted_id:
                path_to_id.pop(evicted_path, None)
        return media_id

    def _media_ref(
        self,
        path: Path,
        *,
        session_id: str = "",
        session_exp_ts: int = 0,
        already_resolved: bool = False,
        **extra: Any,
    ) -> dict[str, Any]:
        mid = self.register_media(path, already_resolved=already_resolved)
        item: dict[str, Any] = {
            "media_id": mid,
            "media_ticket": self.auth.issue_media_ticket(
                mid,
                session_id=session_id,
                session_exp_ts=session_exp_ts,
            ),
        }
        item.update(extra)
        return item

    def register_live_frame(self, path: Path) -> str:
        resolved = path.resolve()
        cur_ep = self.auth.current_epoch()
        for existing_id, existing_path in self._live_frame_registry.items():
            if existing_path == resolved:
                self._live_frame_registry.move_to_end(existing_id)
                self._live_frame_epochs[existing_id] = cur_ep
                return existing_id
        frame_id = f"lf-{uuid.uuid4().hex}"
        self._live_frame_registry[frame_id] = resolved
        self._live_frame_epochs[frame_id] = cur_ep
        while len(self._live_frame_registry) > 24:
            evicted_id, _ = self._live_frame_registry.popitem(last=False)
            self._live_frame_epochs.pop(evicted_id, None)
        return frame_id

    def _issue_refreshed_media_ticket(
        self,
        media_id: str,
        *,
        session_id: str = "",
        session_exp_ts: int = 0,
    ) -> str:
        """Issue a fresh media ticket if `media_id` exists in the active epoch and passes path safety."""
        clean_id = (media_id or "").strip()
        if not clean_id:
            return ""
        cur_ep = self.auth.current_epoch()
        target: Path | None = None
        ttl = 3600.0
        if clean_id in self._media_registry and self._media_epochs.get(clean_id, 0) == cur_ep:
            target = self._media_registry.get(clean_id)
        elif clean_id in self._live_frame_registry and self._live_frame_epochs.get(clean_id, 0) == cur_ep:
            target = self._live_frame_registry.get(clean_id)
            ttl = 180.0
        if target is None or not is_safe_outbound_file(target, image_only=False):
            return ""
        return self.auth.issue_media_ticket(
            clean_id,
            ttl_sec=ttl,
            session_id=session_id,
            session_exp_ts=session_exp_ts,
        )

    def _live_frame_ref(
        self,
        path: Path,
        *,
        session_id: str = "",
        session_exp_ts: int = 0,
        **extra: Any,
    ) -> dict[str, Any]:
        fid = self.register_live_frame(path)
        item: dict[str, Any] = {
            "media_id": fid,
            "media_ticket": self.auth.issue_media_ticket(
                fid,
                ttl_sec=180.0,
                session_id=session_id,
                session_exp_ts=session_exp_ts,
            ),
        }
        item.update(extra)
        return item

    def _personalize_media_list(
        self,
        raw_list: list[Any],
        *,
        session_id: str = "",
        session_exp_ts: int = 0,
    ) -> list[Any]:
        new_list: list[Any] = []
        for sub in raw_list:
            if not isinstance(sub, dict):
                new_list.append(sub)
                continue
            sub_copy = dict(sub)
            mid = str(sub_copy.get("media_id") or "").strip()
            if mid:
                if mid in self._media_registry or mid in self._live_frame_registry:
                    ttl = 180.0 if mid in self._live_frame_registry else 3600.0
                    sub_copy["media_ticket"] = self.auth.issue_media_ticket(
                        mid,
                        ttl_sec=ttl,
                        session_id=session_id,
                        session_exp_ts=session_exp_ts,
                    )
                    sub_copy.pop("media_unavailable", None)
                else:
                    sub_copy["media_ticket"] = ""
                    sub_copy["media_unavailable"] = True
            new_list.append(sub_copy)
        return new_list

    def _personalize_media_entry(
        self,
        item: dict[str, Any],
        *,
        session_id: str = "",
        session_exp_ts: int = 0,
    ) -> dict[str, Any]:
        item_copy = dict(item)
        for key in ("images", "files", "attachments"):
            raw_list = item.get(key)
            if isinstance(raw_list, list) and raw_list:
                item_copy[key] = self._personalize_media_list(
                    raw_list,
                    session_id=session_id,
                    session_exp_ts=session_exp_ts,
                )
        return item_copy

    def _personalize_payload_for_client(
        self,
        payload: dict[str, Any],
        *,
        session_id: str,
        session_exp_ts: int,
    ) -> dict[str, Any]:
        """Bind all media tickets inside an outbound WS payload to the recipient `session_id` (or `m1` if empty)."""
        if not any(k in payload for k in ("media_id", "item", "history", "images", "files", "attachments")):
            return payload
        out = dict(payload)
        mid = str(out.get("media_id") or "").strip()
        if mid:
            if mid in self._media_registry or mid in self._live_frame_registry:
                ttl = 180.0 if mid in self._live_frame_registry else 3600.0
                out["media_ticket"] = self.auth.issue_media_ticket(
                    mid,
                    ttl_sec=ttl,
                    session_id=session_id,
                    session_exp_ts=session_exp_ts,
                )
            else:
                out["media_ticket"] = ""
        if isinstance(out.get("item"), dict):
            out["item"] = self._personalize_media_entry(
                out["item"], session_id=session_id, session_exp_ts=session_exp_ts
            )
        if isinstance(out.get("history"), list):
            out["history"] = self._refresh_history_media_tickets(
                out["history"], session_id=session_id, session_exp_ts=session_exp_ts
            )
        for key in ("images", "files", "attachments"):
            if isinstance(out.get(key), list) and out[key]:
                out[key] = self._personalize_media_list(
                    out[key], session_id=session_id, session_exp_ts=session_exp_ts
                )
        return out

    def _refresh_history_media_tickets(
        self,
        history: list[dict[str, Any]],
        *,
        session_id: str = "",
        session_exp_ts: int = 0,
    ) -> list[dict[str, Any]]:
        """Return a shallow-safe copy of `history` with refreshed media tickets (never mutating stored dicts)."""
        if not history:
            return []
        refreshed: list[dict[str, Any]] = []
        for item in history:
            if not isinstance(item, dict):
                refreshed.append(item)
                continue
            refreshed.append(
                self._personalize_media_entry(
                    item, session_id=session_id, session_exp_ts=session_exp_ts
                )
            )
        return refreshed

    def _display_model_for_store(self, store: str, fallback: str = "default", override: str = "") -> str:
        clean_ovr = (override or "").strip()
        if store == "ide":
            return "Antigravity 电脑端"
        if store == "codex":
            return f"Codex ({clean_ovr})" if clean_ovr else "Codex 电脑端"
        if store and store != "cli":
            ag = self.agent_registry.get_agent(store)
            if ag is not None:
                if clean_ovr:
                    return f"{ag.name} ({clean_ovr})"
                return ag.name or store
            return clean_ovr or store
        return clean_ovr or fallback or "default"

    @staticmethod
    def _safe_int_param(val: Any, default: int, *, min_val: int, max_val: int) -> int:
        if val is None or isinstance(val, bool):
            return default
        try:
            n = int(val)
        except (TypeError, ValueError):
            return default
        return max(min_val, min(max_val, n))

    @staticmethod
    def _safe_float_param(val: Any, default: float, *, min_val: float, max_val: float) -> float:
        if val is None or isinstance(val, bool):
            return default
        try:
            f = float(val)
        except (TypeError, ValueError):
            return default
        if not math.isfinite(f):
            return default
        return max(min_val, min(max_val, f))

    def _cors_headers_for_request(
        self,
        headers: Headers | None,
        connection: ServerConnection | None = None,
    ) -> dict[str, str]:
        if type(self)._cors_headers is not HttpRoutesMixin._cors_headers or "_cors_headers" in getattr(self, "__dict__", {}):
            return self._cors_headers(headers)
        return self._cors_headers(headers, connection=connection)

    def _http_response(
        self,
        status: int,
        reason: str,
        body: bytes,
        content_type: str,
        extra_headers: dict[str, str] | list[tuple[str, str]] | None = None,
    ) -> Response:
        extra_items: list[tuple[str, str]] = (
            list(extra_headers.items())
            if isinstance(extra_headers, dict)
            else list(extra_headers or ())
        )
        has_custom_cl = any(k.lower() == "content-length" for k, _ in extra_items)
        base_hdrs = [("Content-Type", content_type)]
        if not has_custom_cl:
            base_hdrs.append(("Content-Length", str(len(body))))
        base_hdrs.extend(
            [
                ("X-Content-Type-Options", "nosniff"),
                ("Connection", "close"),
            ]
        )
        hdrs = Headers(base_hdrs)
        for k, v in extra_items:
            hdrs[k] = v
        return Response(status, reason, hdrs, body)

    def _http_response_for_method(
        self,
        is_head: bool,
        status: int,
        reason: str,
        body: bytes,
        content_type: str,
        extra_headers: dict[str, str] | list[tuple[str, str]] | None = None,
    ) -> Response:
        if not is_head:
            return self._http_response(status, reason, body, content_type, extra_headers)
        if isinstance(extra_headers, list):
            has_cl = any(k.lower() == "content-length" for k, _ in extra_headers)
            hdrs_out: dict[str, str] | list[tuple[str, str]] = (
                extra_headers if has_cl else [*extra_headers, ("Content-Length", str(len(body)))]
            )
        else:
            hdr_dict = dict(extra_headers or {})
            if not any(k.lower() == "content-length" for k in hdr_dict):
                hdr_dict["Content-Length"] = str(len(body))
            hdrs_out = hdr_dict
        return self._http_response(status, reason, b"", content_type, hdrs_out)

    async def _process_request(
        self, connection: ServerConnection, request: Request
    ) -> Response | None:
        parsed = urlsplit(request.path)
        path = parsed.path

        if path == "/ws":
            return None

        # Never expose control-plane admin routes on the public/business listener!
        if path.startswith("/admin"):
            return self._http_response(404, "Not Found", b"Not Found", "text/plain")

        req_method = str(getattr(request, "method", "GET") or "GET").upper()
        is_head = req_method == "HEAD"
        ip = self._client_ip(connection, request.headers)

        if req_method == "POST":
            if path not in {"/api/pair", "/api/auth/login", "/api/auth/logout"}:
                return self._http_response(405, "Method Not Allowed", b"Method Not Allowed", "text/plain")
            if not self._is_same_origin_post(request.headers, connection=connection):
                return self._http_response(
                    403,
                    "Forbidden",
                    json.dumps({"ok": False, "error": "forbidden_origin"}).encode("utf-8"),
                    "application/json; charset=utf-8",
                    {"Cache-Control": "no-store"},
                )

            if path == "/api/pair":
                pair_code = (request.headers.get("X-Pair-Code") or "").strip()
                ua_label = parse_device_label(request.headers.get("User-Agent") or "")
                is_https = self._is_https_request(request.headers, connection=connection)
                exp_sec = 2592000 if is_https else 86400
                pair_status, issued_sess, sid_pair, _ep, issued_exp = self.auth.exchange_pairing_code_detailed(
                    pair_code, ip, session_ttl_sec=float(exp_sec), device_label=ua_label
                )
                if pair_status == "unauthorized":
                    self.audit_logger.record(
                        "pair_failed",
                        actor_ip=ip,
                        device_label=ua_label,
                        details={"status": "unauthorized"},
                    )
                    return self._http_response(
                        401,
                        "Unauthorized",
                        json.dumps({"ok": False, "error": "invalid_or_expired_pairing_code"}).encode("utf-8"),
                        "application/json; charset=utf-8",
                        {"Cache-Control": "no-store"},
                    )
                if pair_status != "ok" or not issued_sess:
                    return self._http_response(
                        500,
                        "Internal Server Error",
                        json.dumps({"ok": False, "error": "session_issue_failed"}).encode("utf-8"),
                        "application/json; charset=utf-8",
                        {"Cache-Control": "no-store"},
                    )
                if int(issued_exp) <= int(time.time()):
                    return self._http_response(
                        401,
                        "Unauthorized",
                        json.dumps({"ok": False, "error": "session_expired"}).encode("utf-8"),
                        "application/json; charset=utf-8",
                        {"Cache-Control": "no-store"},
                    )
                await asyncio.to_thread(
                    self.audit_logger.record,
                    "pair_success",
                    actor_ip=ip,
                    session_id=sid_pair,
                    device_label=ua_label,
                    details={"mode": "https" if is_https else "http"},
                )
                actual_exp_sec = int(issued_exp) - int(time.time())
                if actual_exp_sec <= 0:
                    return self._http_response(
                        401,
                        "Unauthorized",
                        json.dumps({"ok": False, "error": "session_expired"}).encode("utf-8"),
                        "application/json; charset=utf-8",
                        {"Cache-Control": "no-store"},
                    )
                return self._http_response(
                    200,
                    "OK",
                    json.dumps({"ok": True, "expires_in": actual_exp_sec}).encode("utf-8"),
                    "application/json; charset=utf-8",
                    {
                        "Cache-Control": "no-store",
                        "Set-Cookie": self._session_cookie_header(
                            issued_sess, request.headers, max_age=actual_exp_sec, connection=connection
                        ),
                    },
                )

            if path == "/api/auth/logout":
                cred, _ = self._extract_credential_and_ticket("", request.headers)
                revoked_sid = ""
                if cred:
                    ok_s, _ep_s, _exp_s, sid_s = self.auth.verify_credential_detailed(
                        cred, ip, allow_master=False, record_failure=False
                    )
                    if ok_s and sid_s:
                        rev_res = await self._revoke_single_session_detailed(
                            sid_s, actor_ip=ip, reason_tag="logout"
                        )
                        if not rev_res.get("ok"):
                            err_reason = str(rev_res.get("reason") or "revoke_failed")
                            err_status = 409 if err_reason in {"not_found", "already_revoked", "conflict"} else 500
                            err_phrase = "Conflict" if err_status == 409 else "Internal Server Error"
                            return self._http_response(
                                err_status,
                                err_phrase,
                                json.dumps({"ok": False, "revoked": False, "error": err_reason}).encode("utf-8"),
                                "application/json; charset=utf-8",
                                {"Cache-Control": "no-store"},
                            )
                        revoked_sid = sid_s
                        ua_label = parse_device_label(request.headers.get("User-Agent") or "")
                        await asyncio.to_thread(
                            self.audit_logger.record,
                            "session_logout",
                            actor_ip=ip,
                            session_id=sid_s,
                            device_label=ua_label,
                        )
                return self._http_response(
                    200,
                    "OK",
                    json.dumps({"ok": True, "revoked": bool(revoked_sid)}).encode("utf-8"),
                    "application/json; charset=utf-8",
                    [
                        ("Cache-Control", "no-store"),
                        ("Set-Cookie", "stayy_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"),
                        ("Set-Cookie", "__Host-stayy_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict; Secure"),
                    ],
                )

            # POST /api/auth/login (explicit token submitted via header -> exchange for signed session cookie)
            auth_hdr = (request.headers.get("Authorization") or "").strip()
            tok_hdr = (
                auth_hdr[7:].strip()
                if auth_hdr.lower().startswith("bearer ")
                else (request.headers.get("X-Access-Token") or "").strip()
            )
            ua_label = parse_device_label(request.headers.get("User-Agent") or "")
            is_https = self._is_https_request(request.headers, connection=connection)
            exp_sec = 2592000 if is_https else 86400
            login_status, sess_tok, sid_login, issued_exp = self.auth.authenticate_and_issue_session_detailed(
                tok_hdr,
                ip,
                ttl_sec=float(exp_sec),
                device_label=ua_label,
                allow_master=True,
            )
            if login_status == "unauthorized":
                self.audit_logger.record(
                    "login_failed",
                    actor_ip=ip,
                    device_label=ua_label,
                    details={"status": "unauthorized"},
                )
                return self._http_response(
                    401,
                    "Unauthorized",
                    json.dumps({"ok": False, "error": "unauthorized"}).encode("utf-8"),
                    "application/json; charset=utf-8",
                    {"Cache-Control": "no-store"},
                )
            if login_status != "ok" or not sess_tok:
                return self._http_response(
                    500,
                    "Internal Server Error",
                    json.dumps({"ok": False, "error": "session_issue_failed"}).encode("utf-8"),
                    "application/json; charset=utf-8",
                    {"Cache-Control": "no-store"},
                )
            if int(issued_exp) <= int(time.time()):
                return self._http_response(
                    401,
                    "Unauthorized",
                    json.dumps({"ok": False, "error": "session_expired"}).encode("utf-8"),
                    "application/json; charset=utf-8",
                    {"Cache-Control": "no-store"},
                )
            await asyncio.to_thread(
                self.audit_logger.record,
                "login_success",
                actor_ip=ip,
                session_id=sid_login,
                device_label=ua_label,
                details={"mode": "https" if is_https else "http"},
            )
            actual_exp_sec = int(issued_exp) - int(time.time())
            if actual_exp_sec <= 0:
                return self._http_response(
                    401,
                    "Unauthorized",
                    json.dumps({"ok": False, "error": "session_expired"}).encode("utf-8"),
                    "application/json; charset=utf-8",
                    {"Cache-Control": "no-store"},
                )
            return self._http_response(
                200,
                "OK",
                json.dumps({"ok": True, "expires_in": actual_exp_sec}).encode("utf-8"),
                "application/json; charset=utf-8",
                {
                    "Cache-Control": "no-store",
                    "Set-Cookie": self._session_cookie_header(
                        sess_tok, request.headers, max_age=actual_exp_sec, connection=connection
                    ),
                },
            )

        if req_method not in {"GET", "HEAD"}:
            return self._http_response(405, "Method Not Allowed", b"Method Not Allowed", "text/plain")

        if path in {"/", "/index.html"}:
            static_dir = self._resolve_static_dir()
            html_file = static_dir / "index.html"
            if not html_file.is_file():
                return self._http_response_for_method(
                    is_head, 404, "Not Found", b"Missing index.html", "text/plain"
                )
            if is_head:
                st_sz = (await asyncio.to_thread(html_file.stat)).st_size
                return self._http_response(
                    200,
                    "OK",
                    b"",
                    "text/html; charset=utf-8",
                    {"Cache-Control": "no-cache", "Content-Length": str(st_sz)},
                )
            body = await asyncio.to_thread(html_file.read_bytes)
            return self._http_response(
                200,
                "OK",
                body,
                "text/html; charset=utf-8",
                {"Cache-Control": "no-cache"},
            )

        if path.startswith("/assets/"):
            raw_rel = path.removeprefix("/assets/")
            decoded_rel = unquote(raw_rel)
            if (
                not raw_rel
                or "/" in raw_rel
                or "\\" in raw_rel
                or "/" in decoded_rel
                or "\\" in decoded_rel
                or ".." in decoded_rel
                or "\x00" in decoded_rel
                or not _SAFE_STATIC_ASSET_NAME_RE.fullmatch(raw_rel)
            ):
                return self._http_response_for_method(is_head, 404, "Not Found", b"Not Found", "text/plain")
            static_dir = self._resolve_static_dir()
            assets_dir_path = static_dir / "assets"
            if (
                not assets_dir_path.is_dir()
                or _is_reparse_or_link(assets_dir_path)
            ):
                return self._http_response_for_method(is_head, 404, "Not Found", b"Not Found", "text/plain")
            candidate = assets_dir_path / raw_rel
            if candidate.is_symlink() or not candidate.is_file():
                return self._http_response_for_method(is_head, 404, "Not Found", b"Not Found", "text/plain")
            try:
                resolved_root = assets_dir_path.resolve(strict=True)
                resolved_file = candidate.resolve(strict=True)
            except OSError:
                return self._http_response_for_method(is_head, 404, "Not Found", b"Not Found", "text/plain")
            if resolved_file.parent != resolved_root:
                return self._http_response_for_method(is_head, 404, "Not Found", b"Not Found", "text/plain")
            ext = resolved_file.suffix.lower()
            if ext in {".js", ".mjs"}:
                mime = "application/javascript; charset=utf-8"
            elif ext == ".css":
                mime = "text/css; charset=utf-8"
            else:
                guessed, _ = mimetypes.guess_type(str(resolved_file))
                mime = guessed or "application/octet-stream"
            cache_ctrl = (
                "public, max-age=31536000, immutable"
                if _FINGERPRINTED_ASSET_RE.search(raw_rel)
                else "no-cache"
            )
            if is_head:
                st_sz = (await asyncio.to_thread(resolved_file.stat)).st_size
                return self._http_response(
                    200,
                    "OK",
                    b"",
                    mime,
                    {"Cache-Control": cache_ctrl, "Content-Length": str(st_sz)},
                )
            body = await asyncio.to_thread(resolved_file.read_bytes)
            return self._http_response(
                200,
                "OK",
                body,
                mime,
                {"Cache-Control": cache_ctrl},
            )

        if path == "/manifest.json":
            manifest = {
                "id": "./",
                "name": "Stayy",
                "short_name": "Stayy",
                "description": "Local-first AI Coding & Precision PC Remote Hub",
                "start_url": "./",
                "scope": "./",
                "display": "standalone",
                "background_color": "#090a0d",
                "theme_color": "#090a0d",
                "orientation": "portrait-primary",
                "icons": [
                    {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"},
                    {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
                ],
            }
            body = json.dumps(manifest, ensure_ascii=False).encode("utf-8")
            return self._http_response_for_method(
                is_head,
                200,
                "OK",
                body,
                "application/manifest+json",
                {"Cache-Control": "private, no-cache"},
            )

        if path == "/sw.js":
            sw_js = await asyncio.to_thread(self._build_direct_sw_js)
            return self._http_response_for_method(
                is_head,
                200,
                "OK",
                sw_js.encode("utf-8"),
                "application/javascript; charset=utf-8",
                {"Cache-Control": "no-cache"},
            )

        if path == "/ping":
            body = json.dumps(
                {
                    "ok": True,
                    "service": "stayy",
                    "host_id": self.auth.host_id,
                    "host_label": self._host_label(),
                    "protocol_version": 2,
                    "ts": int(time.time() * 1000),
                },
                ensure_ascii=False,
            ).encode("utf-8")
            hdrs_ping = {"Cache-Control": "no-store", **self._cors_headers_for_request(request.headers, connection)}
            return self._http_response_for_method(
                is_head,
                200,
                "OK",
                body,
                "application/json; charset=utf-8",
                hdrs_ping,
            )

        if path in {"/apple-touch-icon.png", "/icon-192.png", "/icon-512.png"}:
            assets_dir = Path(wp_attr("ASSETS_DIR", ASSETS_DIR))
            icon_file = assets_dir / path.lstrip("/")
            if not icon_file.is_file() and path == "/apple-touch-icon.png":
                icon_file = assets_dir / "icon-192.png"
            if icon_file.is_file():
                cors_icon = self._cors_headers_for_request(request.headers, connection)
                if is_head:
                    st_sz = (await asyncio.to_thread(icon_file.stat)).st_size
                    return self._http_response(
                        200,
                        "OK",
                        b"",
                        "image/png",
                        {"Cache-Control": "max-age=86400", "Content-Length": str(st_sz), **cors_icon},
                    )
                body = await asyncio.to_thread(icon_file.read_bytes)
                return self._http_response(
                    200,
                    "OK",
                    body,
                    "image/png",
                    {"Cache-Control": "max-age=86400", **cors_icon},
                )

        if path == "/favicon.ico":
            assets_dir = Path(wp_attr("ASSETS_DIR", ASSETS_DIR))
            ico_file = assets_dir / "app.ico"
            if ico_file.is_file():
                if is_head:
                    st_sz = (await asyncio.to_thread(ico_file.stat)).st_size
                    return self._http_response(
                        200,
                        "OK",
                        b"",
                        "image/x-icon",
                        {"Cache-Control": "max-age=86400", "Content-Length": str(st_sz)},
                    )
                body = await asyncio.to_thread(ico_file.read_bytes)
                return self._http_response(200, "OK", body, "image/x-icon", {"Cache-Control": "max-age=86400"})

        if path.startswith("/dl/"):
            cors = self._cors_headers_for_request(request.headers, connection)
            ip = self._client_ip(connection, request.headers)
            if self.auth.is_media_ip_locked(ip):
                return self._http_response_for_method(
                    is_head,
                    429,
                    "Too Many Requests",
                    b"",
                    "application/octet-stream",
                    {"Cache-Control": "no-store", **cors},
                )
            cred, ticket = self._extract_credential_and_ticket(parsed.query, request.headers)
            media_id = path.removeprefix("/dl/").strip("/")

            ok_cred = (
                bool(cred)
                and self.auth.verify_credential_detailed(cred, ip, record_failure=False)[0]
            )
            ticket_status = self.auth.verify_media_ticket_status(ticket, media_id) if ticket else "invalid"
            if not (ok_cred or ticket_status == "valid"):
                if ticket_status != "expired":
                    self.auth.record_media_auth_failure(ip)
                return self._http_response_for_method(
                    is_head,
                    401,
                    "Unauthorized",
                    b"",
                    "application/octet-stream",
                    {"Cache-Control": "no-store", **cors},
                )

            cur_ep = self.auth.current_epoch()
            target: Path | None = None
            if media_id in self._media_registry and self._media_epochs.get(media_id, 0) == cur_ep:
                target = self._media_registry.get(media_id)
            elif media_id in self._live_frame_registry and self._live_frame_epochs.get(media_id, 0) == cur_ep:
                target = self._live_frame_registry.get(media_id)
            if target is None or not is_safe_outbound_file(target, image_only=False):
                return self._http_response_for_method(
                    is_head,
                    404,
                    "Not Found",
                    b"",
                    "text/plain",
                    {"Cache-Control": "no-store", **cors},
                )

            try:
                if is_head:
                    file_size = (await asyncio.to_thread(target.stat)).st_size
                    body = b""
                else:
                    body = await asyncio.to_thread(target.read_bytes)
                    file_size = len(body)
            except (FileNotFoundError, OSError):
                return self._http_response_for_method(
                    is_head,
                    404,
                    "Not Found",
                    b"",
                    "text/plain",
                    {"Cache-Control": "no-store", **cors},
                )
            mime, _ = mimetypes.guess_type(str(target))
            mime = (mime or "application/octet-stream").lower()
            ext_low = target.suffix.lower()
            is_safe_inline = (
                mime in _SAFE_INLINE_IMAGE_MIMES and ext_low not in _ACTIVE_DOCUMENT_EXTS
            )
            disp_type = "inline" if is_safe_inline else "attachment"
            resp_mime = mime if is_safe_inline else (
                "application/octet-stream" if ext_low in _ACTIVE_DOCUMENT_EXTS or "svg" in mime or "html" in mime else mime
            )
            encoded_name = quote(target.name)
            extra_headers = {
                "Content-Disposition": f"{disp_type}; filename*=UTF-8''{encoded_name}",
                "Cache-Control": "private, no-store",
                **({"Content-Length": str(file_size)} if is_head else {}),
                **cors,
            }
            if not is_safe_inline:
                extra_headers["Content-Security-Policy"] = (
                    "sandbox; default-src 'none'; script-src 'none'; style-src 'none'"
                )
            return self._http_response(
                200,
                "OK",
                b"" if is_head else body,
                resp_mime,
                extra_headers,
            )

        return self._http_response_for_method(is_head, 404, "Not Found", b"Not Found", "text/plain")
