"""Secure Cloudflare Named Tunnel & Quick Tunnel configuration, env isolation, and secret scrubbing helpers."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SECRET_ENV_KEYS_TO_STRIP: tuple[str, ...] = (
    "TUNNEL_TOKEN",
    "CLOUDFLARE_TUNNEL_TOKEN",
)
STAYY_SECRET_ENV_KEYS_TO_STRIP: tuple[str, ...] = (
    "TUNNEL_TOKEN",
    "CLOUDFLARE_TUNNEL_TOKEN",
    "WEB_ACCESS_TOKEN",
    "STAYY_ADMIN_TOKEN",
    "STAYY_ADMIN_SECRET",
    "DEEPSEEK_API_KEY",
    "DOUBAO_ARK_API_KEY",
    "BARK_PUSH_URL",
    "NTFY_PUSH_URL",
    "TELEGRAM_BOT_TOKEN",
    "FEISHU_WEBHOOK_URL",
    "WECOM_WEBHOOK_URL",
)
_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _is_disallowed_public_host(host: str) -> bool:
    clean = (host or "").strip().lower().rstrip(".")
    if not clean:
        return True
    if clean in {"localhost", "metadata.google.internal"} or clean.endswith(".localhost") or clean.endswith(".local"):
        return True
    try:
        ip_obj = ipaddress.ip_address(clean.strip("[]"))
    except ValueError:
        return False
    check_ip = (
        ip_obj.ipv4_mapped
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None
        else ip_obj
    )
    return (
        check_ip.is_private
        or check_ip.is_loopback
        or check_ip.is_link_local
        or check_ip.is_multicast
        or check_ip.is_reserved
        or check_ip.is_unspecified
        or not check_ip.is_global
    )


_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_ALLOWED_TAILSCALE_HTTPS_PORTS: frozenset[int] = frozenset({443, 8443, 10000})


def _parse_strict_https_url(
    raw_url: str,
    *,
    field_name: str,
    err_suffix: str,
) -> tuple[bool, str, tuple[str, str]]:
    """Parse and strictly validate a public/tailnet `https://` URL returning `(ok, msg_or_norm, host_low)`."""
    trimmed = str(raw_url or "").strip().rstrip("/")
    if not trimmed:
        return False, f"{field_name} 不能为空", ("", "")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in trimmed):
        return False, f"{field_name} 包含非法空白或控制字符，{err_suffix}", ("", "")
    try:
        parsed = urlsplit(trimmed)
    except Exception:
        return False, f"{field_name} 格式无效，{err_suffix}", ("", "")

    if parsed.scheme.lower() != "https":
        return False, f"{field_name} 必须使用 https:// 协议", ("", "")
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or "?" in trimmed
        or "#" in trimmed
        or parsed.query
        or parsed.fragment
    ):
        return False, f"{field_name} 不允许包含用户名密码、查询参数或锚点", ("", "")

    if parsed.netloc.endswith(":"):
        return False, f"{field_name} 端口格式无效（存在空端口分隔符），{err_suffix}", ("", "")
    try:
        port_val = parsed.port
    except ValueError:
        return False, f"{field_name} 端口格式无效，{err_suffix}", ("", "")
    if port_val is not None and not (1 <= port_val <= 65535):
        return False, f"{field_name} 端口超出合法范围，{err_suffix}", ("", "")

    host = (parsed.hostname or "").strip()
    if host.endswith(".."):
        return False, f"{field_name} 主机名格式无效（不允许连续尾点），{err_suffix}", ("", "")
    port_suffix = f":{port_val}" if port_val is not None else ""
    return True, f"https://{{host}}{port_suffix}{parsed.path}".rstrip("/"), (host, port_suffix)


def validate_named_tunnel_config(tunnel_token: str, public_base_url: str) -> tuple[bool, str, str]:
    """Validate Cloudflare Named Tunnel config.

    Returns `(ok, mode_or_error, value)`:
    - When `tunnel_token` is empty -> `(True, "quick", normalized_public_base_url)`
    - When `tunnel_token` is non-empty -> requires strict public `https://` `PUBLIC_BASE_URL`
      and NEVER silently falls back to Quick Tunnel on misconfiguration.
    """
    raw_tok = str(tunnel_token or "")
    tok = raw_tok.strip()
    raw_pub = str(public_base_url or "")
    pub = raw_pub.strip().rstrip("/")
    if not raw_tok:
        return True, "quick", pub

    if not tok or any(ch.isspace() for ch in raw_tok):
        return False, "error", "CLOUDFLARE_TUNNEL_TOKEN 格式无效（包含空白或换行），已阻止启动隧道"

    if not pub:
        return (
            False,
            "error",
            "已配置 CLOUDFLARE_TUNNEL_TOKEN，必须同时设置 https:// 开头的 PUBLIC_BASE_URL（已阻止回退临时隧道）",
        )

    ok_url, tmpl_or_err, (host, _ps) = _parse_strict_https_url(
        pub,
        field_name="PUBLIC_BASE_URL",
        err_suffix="无法启动固定隧道",
    )
    if not ok_url:
        return False, "error", tmpl_or_err

    if _is_disallowed_public_host(host):
        return False, "error", "Named Tunnel 要求 PUBLIC_BASE_URL 使用公网可达域名，禁止 localhost 或私网/回环 IP"

    host_one_dot = host[:-1] if host.endswith(".") else host
    try:
        ip_obj = ipaddress.ip_address(host_one_dot.strip("[]"))
        normalized_host = f"[{ip_obj.compressed}]" if ip_obj.version == 6 else ip_obj.compressed
    except ValueError:
        host_low = host_one_dot.lower()
        labels = host_low.split(".")
        if (
            not host_low
            or len(host_low) > 253
            or len(labels) < 2
            or any(not lbl for lbl in labels)
            or not all(_HOSTNAME_LABEL_RE.match(lbl) for lbl in labels)
        ):
            return False, "error", "PUBLIC_BASE_URL 主机名格式无效（须为合法多级公网域名），无法启动固定隧道"
        normalized_host = host_low

    return True, "named", tmpl_or_err.replace("{host}", normalized_host, 1)


def validate_tailscale_https_url(raw_url: str) -> tuple[bool, str, str]:
    """Validate optional Tailscale Serve HTTPS URL (`https://<node>.<tailnet>.ts.net[:port]`)."""
    raw_str = str(raw_url or "")
    trimmed = raw_str.strip().rstrip("/")
    if not raw_str:
        return True, "disabled", ""
    if not trimmed:
        return False, "error", "TAILSCALE_HTTPS_URL 格式无效（仅包含空白字符）"

    ok_url, tmpl_or_err, (host, _ps) = _parse_strict_https_url(
        raw_str,
        field_name="TAILSCALE_HTTPS_URL",
        err_suffix="请填写 https://<host>.ts.net 域名",
    )
    if not ok_url:
        return False, "error", tmpl_or_err

    host_one_dot = host[:-1] if host.endswith(".") else host
    try:
        ipaddress.ip_address(host_one_dot.strip("[]"))
        return False, "error", "TAILSCALE_HTTPS_URL 必须为 .ts.net 域名，不允许直接使用 IP"
    except ValueError:
        pass

    host_low = host_one_dot.lower()
    labels = host_low.split(".")
    if (
        len(host_low) > 253
        or len(labels) < 3
        or labels[-2:] != ["ts", "net"]
        or any(not lbl or not _HOSTNAME_LABEL_RE.match(lbl) for lbl in labels)
    ):
        return False, "error", "TAILSCALE_HTTPS_URL 域名必须以 .ts.net 结尾且包含节点与 tailnet 名称（如 pc.tail123.ts.net）"

    return True, "tailscale", tmpl_or_err.replace("{host}", host_low, 1)


def build_tailscale_serve_command(local_port: int, *, https_port: int = 443) -> list[str]:
    """Build argv list (without shell=True) to expose local Stayy over Tailscale HTTPS Serve."""
    if isinstance(local_port, bool) or not isinstance(local_port, int) or not (1 <= local_port <= 65535):
        raise ValueError(f"Invalid local_port for Tailscale Serve: {local_port!r}")
    if isinstance(https_port, bool) or not isinstance(https_port, int) or https_port not in _ALLOWED_TAILSCALE_HTTPS_PORTS:
        raise ValueError(f"Unsupported Tailscale Serve HTTPS port: {https_port!r}")
    return [
        "tailscale",
        "serve",
        "--bg",
        f"--https={https_port}",
        f"http://127.0.0.1:{int(local_port)}",
    ]


def _find_tailscale_binary(which: Callable[[str], str | None]) -> str:
    found = which("tailscale")
    if found:
        return str(found)
    if which is shutil.which and sys.platform == "win32":
        for base in (os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", "")):
            if not base:
                continue
            cand = Path(base) / "Tailscale" / "tailscale.exe"
            if cand.is_file():
                return str(cand)
    return ""


def _run_short_cli(
    runner: Callable[..., subprocess.CompletedProcess[str]],
    cmd: list[str],
    *,
    timeout: float = 4.0,
) -> subprocess.CompletedProcess[str]:
    kwargs: dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": timeout,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = _CREATE_NO_WINDOW
    try:
        return runner(cmd, **kwargs)
    except TypeError:
        kwargs.pop("creationflags", None)
        kwargs.pop("encoding", None)
        kwargs.pop("errors", None)
        return runner(cmd, **kwargs)


def _extract_serve_targets(serve_obj: Any) -> list[str]:
    targets: list[str] = []
    if not isinstance(serve_obj, dict):
        return targets

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            proxy_val = node.get("Proxy")
            if isinstance(proxy_val, str) and proxy_val.strip():
                targets.append(proxy_val.strip())
            for v in node.values():
                _walk(v)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(serve_obj)
    # Deduplicate preserving order
    seen: set[str] = set()
    return [t for t in targets if not (t in seen or seen.add(t))]


def _serve_target_matches_port(target: str, local_port: int) -> bool:
    raw = str(target or "").strip()
    if not raw:
        return False
    cand = raw if "://" in raw else f"http://{raw}"
    try:
        parsed = urlsplit(cand)
        if parsed.port is not None:
            return parsed.port == int(local_port)
        scheme = parsed.scheme.lower()
        if scheme == "https":
            return int(local_port) == 443
        if scheme == "http":
            return int(local_port) == 80
    except ValueError:
        return False
    return False


def detect_tailscale_status(
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    which: Callable[[str], str | None] = shutil.which,
    local_port: int = 8766,
) -> dict[str, Any]:
    """Detect Tailscale CLI installation, tailnet state, DNS HTTPS origin, and active `serve` config."""
    rec_cmd = build_tailscale_serve_command(local_port)
    exe = _find_tailscale_binary(which)
    base: dict[str, Any] = {
        "installed": bool(exe),
        "running": False,
        "backend_state": "NotInstalled" if not exe else "Unknown",
        "dns_name": "",
        "https_url": "",
        "cert_domains": [],
        "serve_configured": False,
        "serve_targets": [],
        "recommended_serve_cmd": rec_cmd,
        "detail": "未安装 Tailscale CLI（可选）",
    }
    if not exe:
        return base

    try:
        st_res = _run_short_cli(runner, [exe, "status", "--json"])
    except Exception as exc:
        base["backend_state"] = "Error"
        base["detail"] = f"检测 Tailscale 状态异常：{exc}"
        return base

    if st_res.returncode != 0 or not (st_res.stdout or "").strip():
        err_msg = (st_res.stderr or st_res.stdout or "").strip()[:160]
        base["backend_state"] = "Stopped"
        base["detail"] = f"Tailscale 未运行或未登录：{err_msg or 'status 返回非零'}"
        return base

    try:
        status_json = json.loads(st_res.stdout)
    except Exception:
        base["backend_state"] = "InvalidOutput"
        base["detail"] = "Tailscale status --json 输出解析失败"
        return base

    backend_state = str(status_json.get("BackendState") or "").strip()
    self_node = status_json.get("Self") if isinstance(status_json.get("Self"), dict) else {}
    raw_dns = str(self_node.get("DNSName") or "").strip().rstrip(".")
    cert_domains = [
        str(d).strip().rstrip(".")
        for d in (status_json.get("CertDomains") or [])
        if str(d).strip()
    ]
    running = backend_state == "Running"
    cand_url = f"https://{raw_dns}" if raw_dns else (f"https://{cert_domains[0]}" if cert_domains else "")
    ok_ts, _, norm_ts = validate_tailscale_https_url(cand_url) if cand_url else (False, "", "")
    https_url = norm_ts if ok_ts else ""

    serve_targets: list[str] = []
    serve_configured = False
    if running:
        try:
            sv_res = _run_short_cli(runner, [exe, "serve", "status", "--json"])
            if sv_res.returncode == 0 and (sv_res.stdout or "").strip():
                serve_json = json.loads(sv_res.stdout)
                serve_targets = _extract_serve_targets(serve_json)
                serve_configured = any(_serve_target_matches_port(tgt, local_port) for tgt in serve_targets)
        except Exception:
            serve_targets = []

    base.update(
        {
            "running": running,
            "backend_state": backend_state or ("Running" if running else "Unknown"),
            "dns_name": raw_dns,
            "https_url": https_url,
            "cert_domains": cert_domains,
            "serve_configured": serve_configured,
            "serve_targets": serve_targets,
            "detail": (
                f"Tailscale 已连接 ({https_url or raw_dns})"
                if running
                else f"Tailscale 当前状态：{backend_state or '未就绪'}"
            ),
        }
    )
    return base


def build_connectivity_plan(
    *,
    tunnel_token: str = "",
    public_base_url: str = "",
    tailscale_https_url: str = "",
    lan_url: str = "",
    local_port: int = 8766,
) -> dict[str, Any]:
    """Assemble prioritized connectivity channels (`tailscale > named_tunnel > quick_tunnel > lan`)."""
    errors: list[str] = []
    channels: list[dict[str, Any]] = []

    ok_ts, ts_mode, ts_val = validate_tailscale_https_url(tailscale_https_url)
    if not ok_ts:
        errors.append(ts_val)
    elif ts_mode == "tailscale" and ts_val:
        channels.append({"kind": "tailscale", "priority": 1, "url": ts_val, "https": True})

    ok_cf, cf_mode, cf_val = validate_named_tunnel_config(tunnel_token, public_base_url)
    if not ok_cf:
        errors.append(cf_val)
    elif cf_mode == "named" and cf_val:
        channels.append({"kind": "named_tunnel", "priority": 2, "url": cf_val, "https": True})
    else:
        channels.append({"kind": "quick_tunnel", "priority": 3, "url": "", "https": True})

    clean_lan = str(lan_url or "").strip().rstrip("/")
    if clean_lan:
        channels.append({"kind": "lan", "priority": 4, "url": clean_lan, "https": clean_lan.startswith("https://")})

    channels.sort(key=lambda ch: int(ch["priority"]))
    preferred = next((ch["kind"] for ch in channels if ch.get("url")), channels[0]["kind"] if channels else "lan")
    return {
        "ok": not errors,
        "errors": errors,
        "preferred_channel": preferred,
        "channels": channels,
        "recommended_serve_cmd": build_tailscale_serve_command(local_port),
    }


def sanitized_subprocess_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a subprocess environment copy with tunnel secret variables stripped (case-insensitive)."""
    src = os.environ if base_env is None else base_env
    strip_upper = {k.upper() for k in SECRET_ENV_KEYS_TO_STRIP}
    return {str(k): str(v) for k, v in src.items() if str(k).upper() not in strip_upper}


def sanitized_stayy_subprocess_env(
    base_env: Mapping[str, str] | None = None,
    *,
    extra_strip: Iterable[str] = (),
) -> dict[str, str]:
    """Return a subprocess environment copy with all Stayy secret keys and `extra_strip` removed (case-insensitive)."""
    src = os.environ if base_env is None else base_env
    strip_upper = {str(k).upper() for k in STAYY_SECRET_ENV_KEYS_TO_STRIP}
    for key in extra_strip:
        clean_k = str(key or "").strip()
        if clean_k:
            strip_upper.add(clean_k.upper())
    return {str(k): str(v) for k, v in src.items() if str(k).upper() not in strip_upper}


def resolve_local_probe_host(bind_host: str) -> str:
    """Map `WEB_PWA_HOST` bind address (wildcard/loopback/specific NIC) to a locally reachable host."""
    clean = str(bind_host or "").strip()
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1].strip()
    if not clean or clean in {"0.0.0.0", "*"}:
        return "127.0.0.1"
    if clean in {"::", "[::]"}:
        return "::1"
    return clean


def format_http_host(host: str) -> str:
    """Format a host/IP safely for HTTP URL authority (bracketing bare IPv6 literals)."""
    clean = str(host or "").strip()
    if ":" in clean and not (clean.startswith("[") and clean.endswith("]")):
        return f"[{clean}]"
    return clean


def build_cloudflared_launch(
    cf_exe: Path,
    local_port: int,
    metrics_port: int,
    *,
    local_host: str = "127.0.0.1",
    tunnel_token: str = "",
    public_base_url: str = "",
    base_env: Mapping[str, str] | None = None,
) -> tuple[list[str], dict[str, str], str]:
    """Build `(argv, env, target_url_hint)` for Quick Tunnel or Named Tunnel without leaking secrets to argv."""
    ok, mode, detail = validate_named_tunnel_config(tunnel_token, public_base_url)
    if not ok:
        raise ValueError(detail)

    probe_host = resolve_local_probe_host(local_host)
    url_host = format_http_host(probe_host)

    env = sanitized_subprocess_env(base_env)
    for proxy_key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env.pop(proxy_key, None)
    no_proxy_items = ["127.0.0.1", "localhost", "::1"]
    if probe_host not in no_proxy_items:
        no_proxy_items.append(probe_host)
    no_proxy_str = ",".join(no_proxy_items)
    env["NO_PROXY"] = no_proxy_str
    env["no_proxy"] = no_proxy_str

    if mode == "named":
        tok = tunnel_token.strip()
        cmd = [
            str(cf_exe),
            "tunnel",
            "--metrics",
            f"127.0.0.1:{int(metrics_port)}",
            "--protocol",
            "http2",
            "--edge-ip-version",
            "4",
            "--retries",
            "20",
            "--grace-period",
            "45s",
            "--no-autoupdate",
            "run",
        ]
        env["TUNNEL_TOKEN"] = tok
        return cmd, env, detail

    cmd = [
        str(cf_exe),
        "tunnel",
        "--url",
        f"http://{url_host}:{int(local_port)}",
        "--metrics",
        f"127.0.0.1:{int(metrics_port)}",
        "--protocol",
        "http2",
        "--edge-ip-version",
        "4",
        "--retries",
        "20",
        "--grace-period",
        "45s",
        "--proxy-tcp-keepalive",
        "15s",
        "--proxy-keepalive-timeout",
        "2m",
        "--no-autoupdate",
    ]
    return cmd, env, ""


def query_cloudflared_quicktunnel_url(metrics_port: int, *, timeout: float = 0.8) -> str:
    """Query local cloudflared metrics `/quicktunnel` endpoint for the assigned trycloudflare HTTPS URL."""
    if isinstance(metrics_port, bool) or not isinstance(metrics_port, int) or not (1 <= metrics_port <= 65535):
        return ""
    url = f"http://127.0.0.1:{int(metrics_port)}/quicktunnel"
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(url, headers={"Accept": "application/json", "Cache-Control": "no-cache"})
        with opener.open(req, timeout=timeout) as resp:
            if getattr(resp, "status", 200) != 200:
                return ""
            raw = resp.read(16384).decode("utf-8", errors="replace")
        data = json.loads(raw)
        if not isinstance(data, dict):
            return ""
        hostname = str(data.get("hostname") or "").strip().lower().rstrip(".")
        if not hostname or not hostname.endswith(".trycloudflare.com"):
            return ""
        cand = f"https://{hostname}"
        ok_u, tmpl_or_err, (host, _ps) = _parse_strict_https_url(
            cand,
            field_name="QUICK_TUNNEL_URL",
            err_suffix="invalid quicktunnel hostname",
        )
        if not ok_u or _is_disallowed_public_host(host):
            return ""
        return tmpl_or_err.replace("{host}", host.lower(), 1).rstrip("/")
    except Exception:
        return ""


def scrub_secrets_from_text(text: str, secrets_to_mask: Sequence[str]) -> str:
    """Redact any non-empty sensitive strings from log lines before UI display or persistence."""
    out = str(text or "")
    for sec in secrets_to_mask:
        clean = str(sec or "").strip()
        if clean:
            out = out.replace(clean, "***")
    return out
