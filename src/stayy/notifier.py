"""Privacy-preserving Bark push notifier with SSRF guards, no-redirect transport, and bounded dedup."""

from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict
from urllib.parse import parse_qsl, urlparse

logger = logging.getLogger(__name__)

# Fixed sanitized notification copy (zero commands, paths, secrets, screenshots, or approval actions)
SAFE_NOTIFY_TITLE = "Stayy 提醒"
SAFE_NOTIFY_TEMPLATES: dict[str, str] = {
    "approval": "电脑端有待查看的确认请求，请打开 Stayy 查看。",
    "turn_done": "电脑端 AI 任务已完成，请打开 Stayy 查看。",
    "task_done": "电脑端白名单任务已结束，请打开 Stayy 查看。",
    "super_teams_done": "Super Teams 多智能体讨论已完成，请打开 Stayy 查看。",
    "ai_cleaner_done": "AI 清理助手空间体检已完成，请打开 Stayy 查看。",
}
SAFE_NOTIFY_BODY = SAFE_NOTIFY_TEMPLATES["approval"]

TELEGRAM_ALLOWED_HOSTS: frozenset[str] = frozenset({"api.telegram.org"})
FEISHU_ALLOWED_HOSTS: frozenset[str] = frozenset({"open.feishu.cn", "open.larksuite.com"})
WECOM_ALLOWED_HOSTS: frozenset[str] = frozenset({"qyapi.weixin.qq.com"})


def redact_url(raw_url: str) -> str:
    """Mask device token / path / query segments so URLs never leak to logs or --doctor output."""
    s = (raw_url or "").strip()
    if not s:
        return ""
    try:
        p = urlparse(s)
        host = p.hostname or "unknown"
        port_part = f":{p.port}" if p.port else ""
        return f"{p.scheme or 'https'}://{host}{port_part}/***"
    except Exception:
        return "https://***/***"


def _scrub_url_secrets(err_text: str, raw_url: str) -> str:
    red = redact_url(raw_url)
    s = str(err_text or "")
    clean = (raw_url or "").strip()
    if clean:
        s = s.replace(clean, red)
        try:
            p = urlparse(clean)
            if p.path and p.path != "/":
                s = s.replace(p.path, "/***")
            for seg in p.path.split("/"):
                if len(seg) >= 6:
                    s = s.replace(seg, "***")
            if p.query:
                s = s.replace(p.query, "***")
                for _qk, qv in parse_qsl(p.query, keep_blank_values=True):
                    if len(qv) >= 6:
                        s = s.replace(qv, "***")
        except Exception:
            pass
    return s


_CLOUD_METADATA_IPS: frozenset[str] = frozenset({"169.254.169.254", "100.100.100.200"})
_TUN_FAKEIP_NET = ipaddress.ip_network("198.18.0.0/15")


def _is_public_domain_host(host: str) -> bool:
    h = (host or "").strip().lower()
    if not h or "." not in h:
        return False
    if h in {"localhost", "metadata.google.internal"} or h.endswith((".local", ".internal", ".localhost")):
        return False
    try:
        ipaddress.ip_address(h)
        return False
    except ValueError:
        return True


def _is_disallowed_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_host: bool,
    allow_tun_fakeip: bool = False,
) -> bool:
    check_ip = (
        ip_obj.ipv4_mapped
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None
        else ip_obj
    )
    # Always block cloud metadata IPs, link-local (169.254.0.0/16), multicast, and unspecified
    if (
        str(check_ip) in _CLOUD_METADATA_IPS
        or check_ip.is_link_local
        or check_ip.is_multicast
        or check_ip.is_unspecified
    ):
        return True
    if allow_tun_fakeip and isinstance(check_ip, ipaddress.IPv4Address) and check_ip in _TUN_FAKEIP_NET:
        return False
    if not allow_private_host:
        if (
            check_ip.is_private
            or check_ip.is_loopback
            or check_ip.is_reserved
            or not check_ip.is_global
        ):
            return True
    return False


def resolve_and_validate_webhook_url(
    raw_url: str,
    *,
    allowed_hosts: frozenset[str] | set[str] | None = None,
    allow_private_host: bool = False,
    label: str = "通知目标",
) -> tuple[bool, str, list[str]]:
    """Resolve webhook/notification URL ONCE and enforce HTTPS, host allowlist, and non-SSRF public IPs."""
    s = (raw_url or "").strip()
    if not s:
        return False, f"未配置 {label}", []
    try:
        parsed = urlparse(s)
    except Exception:
        return False, f"{label} 格式无效", []

    if parsed.scheme.lower() != "https":
        return False, f"{label} 必须使用 HTTPS 协议", []
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False, f"{label} 不允许包含 URL 凭据", []
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, f"{label} 缺少有效主机名", []
    if allowed_hosts is not None and host not in allowed_hosts:
        return False, f"{label} 域名不在官方安全白名单中 ({redact_url(s)})", []
    if host == "metadata.google.internal" or (host == "localhost" and not allow_private_host):
        return False, f"{label} 禁止指向本机或元数据域名", []

    try:
        port = parsed.port or 443
    except ValueError:
        return False, f"{label} 端口格式无效 ({redact_url(s)})", []
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, f"{label} 主机解析失败 ({redact_url(s)}): {_scrub_url_secrets(str(exc), s)}", []

    if not infos:
        return False, f"{label} 主机无可用地址 ({redact_url(s)})", []

    allow_tun_fakeip = _is_public_domain_host(host)
    pinned_ips: list[str] = []
    for _, _, _, _, sockaddr in infos:
        ip_str = str(sockaddr[0]).split("%")[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return False, f"{label} 解析地址无效", []
        if _is_disallowed_ip(
            ip_obj,
            allow_private_host=allow_private_host,
            allow_tun_fakeip=allow_tun_fakeip,
        ):
            return False, f"{label} 目标地址被安全策略拦截 ({redact_url(s)})", []
        if ip_str not in pinned_ips:
            pinned_ips.append(ip_str)

    return True, "ok", pinned_ips


def resolve_and_validate_bark_url(
    raw_url: str, *, allow_private_host: bool = False
) -> tuple[bool, str, list[str]]:
    """Resolve `BARK_PUSH_URL` ONCE and validate scheme, host, and resolved public IP addresses."""
    return resolve_and_validate_webhook_url(
        raw_url,
        allowed_hosts=None,
        allow_private_host=allow_private_host,
        label="BARK_PUSH_URL",
    )


def validate_bark_url(raw_url: str, *, allow_private_host: bool = False) -> tuple[bool, str]:
    """Validate `BARK_PUSH_URL` strictly against HTTPS and SSRF IP rules."""
    ok, msg, _ = resolve_and_validate_bark_url(raw_url, allow_private_host=allow_private_host)
    return ok, msg


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "HTTP redirects are disabled for Bark SSRF protection",
            headers,
            fp,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects directly to pre-validated IP(s) with TLS SNI verified against hostname."""

    def __init__(
        self,
        host: str,
        *,
        pinned_ips: list[str],
        port: int | None = None,
        timeout: float = 6.0,
    ) -> None:
        self._orig_host = host
        self._pinned_ips = pinned_ips
        self.connected_ip: str = ""
        self.tls_server_hostname: str = ""
        ctx = ssl.create_default_context()
        super().__init__(host, port=port, timeout=timeout, context=ctx)

    def connect(self) -> None:
        last_exc: Exception | None = None
        for ip_addr in self._pinned_ips:
            raw_sock = None
            try:
                raw_sock = socket.create_connection(
                    (ip_addr, self.port), self.timeout, self.source_address
                )
                self.tls_server_hostname = self.host or self._orig_host
                self.sock = self._context.wrap_socket(
                    raw_sock, server_hostname=self.tls_server_hostname
                )
                self.connected_ip = ip_addr
                return
            except Exception as exc:
                last_exc = exc
                if raw_sock is not None:
                    try:
                        raw_sock.close()
                    except OSError:
                        pass
        if last_exc is not None:
            raise last_exc
        raise OSError("No pinned IP addresses available for Bark connection")


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, pinned_ips: list[str]) -> None:
        super().__init__()
        self._pinned_ips = pinned_ips

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        def _factory(host: str, **kwargs):
            return _PinnedHTTPSConnection(
                host,
                pinned_ips=self._pinned_ips,
                timeout=float(kwargs.get("timeout", 6.0)),
            )

        return self.do_open(_factory, req)


def _safe_int_not_bool(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _check_channel_business_response(channel: str, resp: Any, target_url: str) -> tuple[bool, str]:
    """Inspect bounded JSON body if `resp.read()` is available and reject HTTP-200 business rejections."""
    read_fn = getattr(resp, "read", None)
    if not callable(read_fn):
        return True, ""
    try:
        raw_bytes = read_fn(16384)
    except Exception:
        return True, ""
    if not raw_bytes or not isinstance(raw_bytes, (bytes, bytearray, str)):
        return True, ""
    raw_txt = raw_bytes.decode("utf-8", errors="replace") if isinstance(raw_bytes, (bytes, bytearray)) else raw_bytes
    s = raw_txt.strip()
    if not s or not s.startswith("{"):
        return True, ""
    try:
        data = json.loads(s)
    except json.JSONDecodeError:
        return True, ""
    if not isinstance(data, dict):
        return True, ""

    ch = (channel or "").strip().lower()
    err_detail = ""
    if ch == "wecom":
        ec = _safe_int_not_bool(data.get("errcode"))
        if ec is not None and ec != 0:
            err_detail = f"errcode={ec} {str(data.get('errmsg') or '').strip()}".strip()
    elif ch == "feishu":
        fc = _safe_int_not_bool(data.get("code"))
        sc = _safe_int_not_bool(data.get("StatusCode"))
        if fc is not None and fc != 0:
            err_detail = f"code={fc} {str(data.get('msg') or '').strip()}".strip()
        elif sc is not None and sc != 0:
            err_detail = f"StatusCode={sc} {str(data.get('StatusMessage') or '').strip()}".strip()
    elif ch == "telegram":
        if "ok" in data and data.get("ok") is not True:
            ec = _safe_int_not_bool(data.get("error_code"))
            desc = str(data.get("description") or "").strip()
            err_detail = f"ok=false {f'error_code={ec} ' if ec is not None else ''}{desc}".strip()
    elif ch == "bark":
        bc = _safe_int_not_bool(data.get("code"))
        if bc is not None and bc != 200:
            err_detail = f"code={bc} {str(data.get('message') or '').strip()}".strip()
    elif ch == "ntfy":
        err_msg = str(data.get("error") or "").strip()
        n_http = _safe_int_not_bool(data.get("http"))
        if err_msg:
            err_detail = err_msg
        elif n_http is not None and not (200 <= n_http < 300):
            err_detail = f"http={n_http}"

    if err_detail:
        clean_detail = _scrub_url_secrets(err_detail[:220], target_url)
        return False, clean_detail
    return True, ""


def post_sanitized_bark_push(
    push_url: str,
    *,
    kind: str = "approval",
    allow_private_host: bool = False,
    timeout: float = 6.0,
    opener_factory=None,
) -> tuple[bool, str]:
    """Send fixed sanitized notification payload over pinned HTTPS with proxies and redirects disabled."""
    ok_url, reason, pinned_ips = resolve_and_validate_bark_url(
        push_url, allow_private_host=allow_private_host
    )
    if not ok_url:
        return False, reason

    body_text = SAFE_NOTIFY_TEMPLATES.get(kind, SAFE_NOTIFY_BODY)
    payload = {
        "title": SAFE_NOTIFY_TITLE,
        "body": body_text,
        "group": "stayy",
    }
    raw_body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        push_url.strip(),
        data=raw_body,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "Stayy-Notifier/0.3",
        },
    )
    opener = (
        opener_factory()
        if opener_factory is not None
        else urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _PinnedHTTPSHandler(pinned_ips),
            _NoRedirectHandler(),
        )
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            code = getattr(resp, "status", 200)
            if 200 <= int(code) < 300:
                ok_biz, biz_err = _check_channel_business_response("bark", resp, push_url)
                if not ok_biz:
                    return False, f"Bark 业务拒收 ({redact_url(push_url)}): {biz_err}"
                return True, f"已通过 {redact_url(push_url)} 发送提醒"
            return False, f"Bark 返回非成功状态 HTTP {code}"
    except Exception as exc:
        err_str = _scrub_url_secrets(str(exc), push_url)
        return False, f"Bark 推送失败 ({redact_url(push_url)}): {err_str}"


class BarkNotifier:
    """Rate-limited, bounded-TTL event-instance notifier with cooldown coalescing."""

    def __init__(
        self,
        push_url: str = "",
        *,
        allow_private_host: bool = False,
        cooldown_seconds: float = 30.0,
        event_ttl_seconds: float = 6 * 3600.0,
        sender_fn=post_sanitized_bark_push,
    ) -> None:
        self.push_url = (push_url or "").strip()
        self.allow_private_host = bool(allow_private_host)
        self.cooldown_seconds = max(1.0, float(cooldown_seconds))
        self.event_ttl_seconds = max(60.0, float(event_ttl_seconds))
        self._sender_fn = sender_fn
        self._lock = threading.Lock()
        self._seen_events: OrderedDict[str, float] = OrderedDict()
        self._last_sent_mono: float = 0.0
        self._pending_coalesced: bool = False
        self._pending_kind: str = ""

    @property
    def enabled(self) -> bool:
        return bool(self.push_url)

    def _prune_locked(self, now: float) -> None:
        cutoff = now - self.event_ttl_seconds
        expired = [k for k, ts in self._seen_events.items() if ts < cutoff]
        for k in expired:
            self._seen_events.pop(k, None)
        while len(self._seen_events) > 512:
            self._seen_events.popitem(last=False)

    def notify_for_events(
        self,
        event_keys: list[str],
        *,
        kind: str = "approval",
        now_mono: float | None = None,
    ) -> tuple[bool, str]:
        """Notify if any unseen event_key is present, coalescing bursts inside cooldown."""
        if not self.enabled:
            return False, "disabled"

        clean_kind = kind if kind in SAFE_NOTIFY_TEMPLATES else "approval"
        now = time.monotonic() if now_mono is None else float(now_mono)
        with self._lock:
            self._prune_locked(now)
            has_new = False
            for k in event_keys:
                clean_k = (k or "").strip()
                if clean_k and clean_k not in self._seen_events:
                    self._seen_events[clean_k] = now
                    has_new = True

            if has_new:
                if not self._pending_coalesced or clean_kind == "approval":
                    self._pending_kind = clean_kind
                self._pending_coalesced = True

            if not self._pending_coalesced:
                return False, "no_new_event"

            if self._last_sent_mono > 0.0 and (now - self._last_sent_mono) < self.cooldown_seconds:
                return False, "coalesced_in_cooldown"

            send_kind = self._pending_kind or "approval"
            self._pending_coalesced = False
            self._pending_kind = ""
            self._last_sent_mono = now
            target_url = self.push_url
            allow_priv = self.allow_private_host

        try:
            try:
                ok, detail = self._sender_fn(
                    target_url,
                    kind=send_kind,
                    allow_private_host=allow_priv,
                )
            except TypeError:
                ok, detail = self._sender_fn(target_url, allow_private_host=allow_priv)
        except Exception as exc:
            ok = False
            detail = f"Bark 推送异常 ({redact_url(target_url)}): {_scrub_url_secrets(str(exc), target_url)}"
        if not ok:
            with self._lock:
                if not self._pending_coalesced or send_kind == "approval":
                    self._pending_kind = send_kind
                self._pending_coalesced = True
                if self._last_sent_mono == now:
                    self._last_sent_mono = now - self.cooldown_seconds + min(5.0, self.cooldown_seconds)
            logger.warning("%s", detail)
        return ok, detail


def post_sanitized_channel_push(
    channel: str,
    target_url: str,
    *,
    kind: str = "approval",
    chat_id: str = "",
    allow_private_host: bool = False,
    timeout: float = 6.0,
    opener_factory=None,
) -> tuple[bool, str]:
    """Send fixed sanitized notification copy to Bark / ntfy / Telegram / Feishu / WeCom under strict SSRF guards."""
    ch = (channel or "").strip().lower()
    if ch == "bark":
        return post_sanitized_bark_push(
            target_url,
            kind=kind,
            allow_private_host=allow_private_host,
            timeout=timeout,
            opener_factory=opener_factory,
        )

    allowed_map: dict[str, tuple[frozenset[str] | None, str]] = {
        "ntfy": (None, "NTFY_PUSH_URL"),
        "telegram": (TELEGRAM_ALLOWED_HOSTS, "Telegram API"),
        "feishu": (FEISHU_ALLOWED_HOSTS, "FEISHU_WEBHOOK_URL"),
        "wecom": (WECOM_ALLOWED_HOSTS, "WECOM_WEBHOOK_URL"),
    }
    if ch not in allowed_map:
        return False, f"不支持的通知渠道：{ch}"

    allowed_hosts, label = allowed_map[ch]
    eff_allow_private = allow_private_host if ch == "ntfy" else False
    ok_url, reason, pinned_ips = resolve_and_validate_webhook_url(
        target_url,
        allowed_hosts=allowed_hosts,
        allow_private_host=eff_allow_private,
        label=label,
    )
    if not ok_url:
        return False, reason

    body_text = SAFE_NOTIFY_TEMPLATES.get(kind, SAFE_NOTIFY_BODY)
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": "Stayy-Notifier/2.0",
    }
    if ch == "ntfy":
        raw_body = body_text.encode("utf-8")
        headers = {
            "Content-Type": "text/plain; charset=utf-8",
            "Title": "Stayy",
            "Tags": "stayy",
            "User-Agent": "Stayy-Notifier/2.0",
        }
    elif ch == "telegram":
        clean_cid = (chat_id or "").strip()
        if not clean_cid:
            return False, "未配置 TELEGRAM_CHAT_ID"
        raw_body = json.dumps(
            {
                "chat_id": clean_cid,
                "text": f"{SAFE_NOTIFY_TITLE}：{body_text}",
                "disable_web_page_preview": True,
            },
            ensure_ascii=False,
        ).encode("utf-8")
    elif ch == "feishu":
        raw_body = json.dumps(
            {
                "msg_type": "text",
                "content": {"text": f"{SAFE_NOTIFY_TITLE}：{body_text}"},
            },
            ensure_ascii=False,
        ).encode("utf-8")
    else:  # wecom
        raw_body = json.dumps(
            {
                "msgtype": "text",
                "text": {"content": f"{SAFE_NOTIFY_TITLE}：{body_text}"},
            },
            ensure_ascii=False,
        ).encode("utf-8")

    req = urllib.request.Request(
        target_url.strip(),
        data=raw_body,
        method="POST",
        headers=headers,
    )
    opener = (
        opener_factory()
        if opener_factory is not None
        else urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _PinnedHTTPSHandler(pinned_ips),
            _NoRedirectHandler(),
        )
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            code = getattr(resp, "status", 200)
            if 200 <= int(code) < 300:
                ok_biz, biz_err = _check_channel_business_response(ch, resp, target_url)
                if not ok_biz:
                    return False, f"{ch} 业务拒收 ({redact_url(target_url)}): {biz_err}"
                return True, f"已通过 {ch} ({redact_url(target_url)}) 发送提醒"
            return False, f"{ch} 返回非成功状态 HTTP {code}"
    except Exception as exc:
        err_str = _scrub_url_secrets(str(exc), target_url)
        return False, f"{ch} 推送失败 ({redact_url(target_url)}): {err_str}"


class MultiChannelNotifier:
    """Privacy-preserving multi-channel notification dispatcher compatible with `BarkNotifier`."""

    def __init__(
        self,
        *,
        bark_url: str = "",
        ntfy_url: str = "",
        telegram_bot_token: str = "",
        telegram_chat_id: str = "",
        feishu_webhook_url: str = "",
        wecom_webhook_url: str = "",
        allow_private_host: bool = False,
        cooldown_seconds: float = 30.0,
        event_ttl_seconds: float = 6 * 3600.0,
        sender_fn=post_sanitized_channel_push,
    ) -> None:
        self.push_url = (bark_url or "").strip()
        self.ntfy_push_url = (ntfy_url or "").strip()
        self.telegram_bot_token = (telegram_bot_token or "").strip()
        self.telegram_chat_id = (telegram_chat_id or "").strip()
        self.feishu_webhook_url = (feishu_webhook_url or "").strip()
        self.wecom_webhook_url = (wecom_webhook_url or "").strip()
        self.allow_private_host = bool(allow_private_host)
        self.cooldown_seconds = max(1.0, float(cooldown_seconds))
        self.event_ttl_seconds = max(60.0, float(event_ttl_seconds))
        self._sender_fn = sender_fn
        self._lock = threading.Lock()
        self._seen_events: OrderedDict[str, float] = OrderedDict()
        self._last_sent_mono: float = 0.0
        self._pending_coalesced: bool = False
        self._pending_kind: str = ""

    def configured_channels(self) -> list[str]:
        channels: list[str] = []
        if self.push_url:
            channels.append("bark")
        if self.ntfy_push_url:
            channels.append("ntfy")
        if self.telegram_bot_token and self.telegram_chat_id:
            channels.append("telegram")
        if self.feishu_webhook_url:
            channels.append("feishu")
        if self.wecom_webhook_url:
            channels.append("wecom")
        return channels

    @property
    def enabled(self) -> bool:
        return len(self.configured_channels()) > 0

    def _prune_locked(self, now: float) -> None:
        cutoff = now - self.event_ttl_seconds
        expired = [k for k, ts in self._seen_events.items() if ts < cutoff]
        for k in expired:
            self._seen_events.pop(k, None)
        while len(self._seen_events) > 512:
            self._seen_events.popitem(last=False)

    def notify_for_events(
        self,
        event_keys: list[str],
        *,
        kind: str = "approval",
        now_mono: float | None = None,
    ) -> tuple[bool, str]:
        """Broadcast a sanitized reminder once per burst across all configured secure channels."""
        targets: list[tuple[str, str, str]] = []
        if self.push_url:
            targets.append(("bark", self.push_url, ""))
        if self.ntfy_push_url:
            targets.append(("ntfy", self.ntfy_push_url, ""))
        if self.telegram_bot_token and self.telegram_chat_id:
            targets.append(
                (
                    "telegram",
                    f"https://api.telegram.org/bot{self.telegram_bot_token}/sendMessage",
                    self.telegram_chat_id,
                )
            )
        if self.feishu_webhook_url:
            targets.append(("feishu", self.feishu_webhook_url, ""))
        if self.wecom_webhook_url:
            targets.append(("wecom", self.wecom_webhook_url, ""))

        if not targets:
            return False, "disabled"

        clean_kind = kind if kind in SAFE_NOTIFY_TEMPLATES else "approval"
        now = time.monotonic() if now_mono is None else float(now_mono)
        with self._lock:
            self._prune_locked(now)
            has_new = False
            for k in event_keys:
                clean_k = (k or "").strip()
                if clean_k and clean_k not in self._seen_events:
                    self._seen_events[clean_k] = now
                    has_new = True

            if has_new:
                if not self._pending_coalesced or clean_kind == "approval":
                    self._pending_kind = clean_kind
                self._pending_coalesced = True

            if not self._pending_coalesced:
                return False, "no_new_event"

            if self._last_sent_mono > 0.0 and (now - self._last_sent_mono) < self.cooldown_seconds:
                return False, "coalesced_in_cooldown"

            send_kind = self._pending_kind or "approval"
            self._pending_coalesced = False
            self._pending_kind = ""
            self._last_sent_mono = now
            allow_priv = self.allow_private_host

        success_msgs: list[str] = []
        fail_msgs: list[str] = []
        for ch_name, ch_url, ch_cid in targets:
            try:
                ok, detail = self._sender_fn(
                    ch_name,
                    ch_url,
                    kind=send_kind,
                    chat_id=ch_cid,
                    allow_private_host=allow_priv,
                )
            except Exception as exc:
                ok = False
                detail = f"{ch_name} 推送异常 ({redact_url(ch_url)}): {_scrub_url_secrets(str(exc), ch_url)}"
            if ok:
                success_msgs.append(detail)
            else:
                fail_msgs.append(detail)
                logger.warning("%s", detail)

        if success_msgs:
            return True, "; ".join(success_msgs)

        with self._lock:
            if not self._pending_coalesced or send_kind == "approval":
                self._pending_kind = send_kind
            self._pending_coalesced = True
            if self._last_sent_mono == now:
                self._last_sent_mono = now - self.cooldown_seconds + min(5.0, self.cooldown_seconds)
        return False, "; ".join(fail_msgs) or "delivery_failed"
