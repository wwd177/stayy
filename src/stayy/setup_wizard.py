"""Automated installer, configurator, and zero-leak health doctor for Stayy.

Examples:
  python -m stayy.setup_wizard --non-interactive --with-tunnel --create-shortcut --doctor --json
  python -m stayy.setup_wizard --doctor --json
"""

from __future__ import annotations

import argparse
import base64
import json
import logging
import os
import platform
import secrets
import shutil
import subprocess
import sys
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

from dotenv import dotenv_values

from .agents import AgentRegistry
from .agents.base import is_path_safe_no_reparse
from .agents.desktop_apps import is_pe_executable_file
from .auth import atomic_write_env_token, restrict_file_to_current_user
from .config import BridgeConfig, resolve_agy_executable
from .conversations import _default_codex_dir, _default_ide_dir, list_local_conversations
from .desktop_tools import find_codex_cli_executable
from .ecosystem.super_teams import EMBEDDED_REQUIRED_FILES, _discover_trusted_node_exe
from .notifier import redact_url
from .platform_adapter import get_platform_adapter
from .tunnel_utils import (
    _find_tailscale_binary,
    _run_short_cli,
    build_connectivity_plan,
    build_tailscale_serve_command,
    detect_tailscale_status,
    validate_named_tunnel_config,
    validate_tailscale_https_url,
)
from .web_pwa import get_lan_ipv4

logger = logging.getLogger(__name__)
PROJECT_ROOT = (
    Path(sys.executable).resolve().parent
    if getattr(sys, "frozen", False)
    else Path(__file__).resolve().parents[2]
)
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def _update_env_key(lines: list[str], key: str, value: str, *, only_if_empty: bool = False) -> list[str]:
    prefix = f"{key}="
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith(prefix):
            cur_val = stripped[len(prefix) :].strip()
            if only_if_empty and cur_val and cur_val != "change-me":
                return lines
            lines[idx] = f"{key}={value}"
            return lines
    lines.append(f"{key}={value}")
    return lines


_DEPRECATED_ENV_PREFIXES: tuple[str, ...] = (
    "ONEBOT_",
    "ALLOWED_QQ_USERS=",
    "BOT_QQ=",
    "NAPCAT_DIR=",
    "CLEAN_QQ_FORMATTING=",
    "MAX_MESSAGE_LENGTH=",
    "MESSAGE_DEBOUNCE_SECONDS=",
    "AGY_PREWARM_USERS=",
)


def _atomic_write_env_updates(
    env_path: Path,
    updates: dict[str, tuple[str, bool]],
) -> Path:
    """Atomically apply `(value, only_if_empty)` updates to `env_path`, stripping legacy keys and tightening ACL."""
    lines = [
        ln
        for ln in env_path.read_text(encoding="utf-8-sig").splitlines()
        if not any(ln.strip().startswith(p) for p in _DEPRECATED_ENV_PREFIXES)
    ]
    for key, (val, only_if_empty) in updates.items():
        lines = _update_env_key(lines, key, val, only_if_empty=only_if_empty)

    tmp = env_path.with_name(f".{env_path.name}.{secrets.token_hex(4)}.tmp")
    try:
        tmp.write_text("", encoding="utf-8")
        restrict_file_to_current_user(tmp)
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.replace(tmp, env_path)
        restrict_file_to_current_user(env_path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return env_path


def ensure_env_configured(
    project_dir: Path = PROJECT_ROOT,
    *,
    force_overwrite: bool = False,
    workspace: str = "",
    pwa_port: int = 0,
    headless: bool = False,
) -> Path:
    """Create or update .env safely with strong cryptographic tokens and secure defaults."""
    env_path = project_dir / ".env"
    example_path = project_dir / ".env.example"

    if not env_path.is_file() or force_overwrite:
        if example_path.is_file():
            base_text = example_path.read_text(encoding="utf-8-sig")
        else:
            base_text = (
                "WEB_PWA_ENABLED=true\n"
                "WEB_PWA_PORT=8766\n"
                "CLOUDFLARE_TUNNEL_ENABLED=true\n"
                "AGY_DANGEROUSLY_SKIP_PERMISSIONS=false\n"
                "BEACON_ENABLED=false\n"
            )
        init_tmp = env_path.with_name(f".{env_path.name}.{secrets.token_hex(4)}.init.tmp")
        try:
            init_tmp.write_text("", encoding="utf-8")
            restrict_file_to_current_user(init_tmp)
            init_tmp.write_text(base_text, encoding="utf-8")
            os.replace(init_tmp, env_path)
            restrict_file_to_current_user(env_path)
        except Exception:
            try:
                init_tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    updates: dict[str, tuple[str, bool]] = {
        "WEB_ACCESS_TOKEN": (secrets.token_urlsafe(24), True),
        "AGY_SYSTEM_PROMPT_FILE": ("prompts/persona.md", True),
        "AGY_DANGEROUSLY_SKIP_PERMISSIONS": ("false", True),
        "WEB_PWA_PORT": ("8766", True),
    }
    if headless:
        updates["STAYY_HEADLESS"] = ("true", False)
    if workspace.strip():
        updates["AGY_WORKSPACE"] = (str(Path(workspace.strip()).expanduser().resolve()), False)
    if pwa_port > 0:
        updates["WEB_PWA_PORT"] = (str(pwa_port), False)
    _atomic_write_env_updates(env_path, updates)

    mem_target = project_dir / "memory" / "user_profile.md"
    mem_example = project_dir / "memory" / "user_profile.example.md"
    if not mem_target.is_file() and mem_example.is_file():
        mem_target.parent.mkdir(parents=True, exist_ok=True)
        mem_target.write_text(mem_example.read_text(encoding="utf-8"), encoding="utf-8")

    return env_path


def configure_named_tunnel(
    project_dir: Path = PROJECT_ROOT,
    *,
    tunnel_token: str,
    public_base_url: str,
    trust_cf_proxy_headers: bool = True,
) -> tuple[bool, str]:
    """Validate and atomically persist Cloudflare Named Tunnel configuration into `.env` without leaking token."""
    raw_tok = str(tunnel_token or "")
    tok = raw_tok.strip()
    if not tok:
        return False, "请提供有效的 CLOUDFLARE_TUNNEL_TOKEN（或设置环境变量 STAYY_WIZARD_TUNNEL_TOKEN）"

    ok, _mode, norm_or_err = validate_named_tunnel_config(raw_tok, public_base_url)
    if not ok:
        safe_err = _scrub_secret_text(norm_or_err, [raw_tok, tok])
        return False, safe_err

    env_path = ensure_env_configured(project_dir)
    _atomic_write_env_updates(
        env_path,
        {
            "CLOUDFLARE_TUNNEL_ENABLED": ("true", False),
            "CLOUDFLARE_TUNNEL_TOKEN": (tok, False),
            "PUBLIC_BASE_URL": (norm_or_err, False),
            "TRUST_CF_PROXY_HEADERS": ("true" if trust_cf_proxy_headers else "false", False),
        },
    )
    return True, f"已配置 Cloudflare Named Tunnel 固定公网域名：{norm_or_err}（Token 已安全脱敏写入 .env）"


def configure_tailscale_https(
    project_dir: Path = PROJECT_ROOT,
    *,
    tailscale_url: str = "",
    local_port: int = 8766,
    https_port: int = 443,
    apply_serve: bool = False,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    which: Callable[[str], str | None] = shutil.which,
) -> tuple[bool, str, dict[str, Any]]:
    """Detect or validate Tailscale HTTPS URL, optionally apply `tailscale serve`, and persist into `.env`."""
    status_info = detect_tailscale_status(runner=runner, which=which, local_port=local_port)
    candidate_url = str(tailscale_url or "").strip() or str(status_info.get("https_url") or "")
    if not candidate_url:
        detail = str(status_info.get("detail") or "未检测到可用 .ts.net 域名")
        return False, f"无法确定 Tailscale HTTPS 地址：{detail}", status_info

    ok_ts, _ts_mode, norm_or_err = validate_tailscale_https_url(candidate_url)
    if not ok_ts:
        return False, norm_or_err, status_info

    try:
        serve_cmd = build_tailscale_serve_command(local_port, https_port=https_port)
    except ValueError as exc:
        return False, str(exc), status_info

    if apply_serve:
        ts_exe = _find_tailscale_binary(which)
        if not ts_exe:
            return False, "未检测到 Tailscale CLI，无法执行 tailscale serve（.env 未被修改）", status_info
        exec_cmd = [ts_exe, *serve_cmd[1:]]
        try:
            res = _run_short_cli(runner, exec_cmd, timeout=8.0)
        except Exception as exc:
            return False, f"执行 tailscale serve 失败：{exc}", status_info
        if res.returncode != 0:
            err = (res.stderr or res.stdout or "").strip()[:160]
            return False, f"tailscale serve 执行返回错误：{err or res.returncode}", status_info

    env_path = ensure_env_configured(project_dir)
    _atomic_write_env_updates(
        env_path,
        {
            "TAILSCALE_HTTPS_URL": (norm_or_err, False),
        },
    )
    return True, f"已启用 Tailscale HTTPS 私网入口：{norm_or_err}", status_info


def ensure_cloudflared(project_dir: Path = PROJECT_ROOT) -> tuple[bool, str]:
    """Locate or download official cloudflared binary for encrypted 4G/5G tunnel access."""
    bin_dir = project_dir / "bin"
    exe_name = "cloudflared.exe" if sys.platform == "win32" else "cloudflared"
    local_bin = bin_dir / exe_name
    if local_bin.is_file():
        return True, str(local_bin)

    sys_found = shutil.which("cloudflared")
    if sys_found:
        return True, sys_found

    machine = platform.machine().lower()
    is_arm = "arm" in machine or "aarch64" in machine
    if sys.platform == "win32":
        asset = "cloudflared-windows-arm64.exe" if is_arm else "cloudflared-windows-amd64.exe"
    elif sys.platform == "linux":
        asset = "cloudflared-linux-arm64" if is_arm else "cloudflared-linux-amd64"
    else:
        return False, "macOS 请运行 `brew install cloudflared` 安装外网隧道组件（局域网扫码无需此组件）"

    url = f"https://github.com/cloudflare/cloudflared/releases/latest/download/{asset}"
    try:
        bin_dir.mkdir(parents=True, exist_ok=True)
        tmp_dest = bin_dir / f"{exe_name}.part"
        req = urllib.request.Request(url, headers={"User-Agent": "Stayy-Setup/0.1"})
        with urllib.request.urlopen(req, timeout=60) as resp, tmp_dest.open("wb") as out:
            shutil.copyfileobj(resp, out)
        tmp_dest.replace(local_bin)
        if sys.platform != "win32":
            local_bin.chmod(0o755)
        return True, str(local_bin)
    except Exception as exc:
        return False, f"自动下载 cloudflared 失败（不影响同 Wi-Fi 局域网使用）：{exc}"


def _read_lnk_metadata_win32(lnk_path: Path) -> dict[str, str]:
    """Inspect a Windows `.lnk` file's TargetPath, Arguments, and WorkingDirectory safely."""
    if sys.platform != "win32" or not lnk_path.is_file():
        return {}
    ps = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$ws = New-Object -ComObject WScript.Shell; "
        f"$s = $ws.CreateShortcut('{str(lnk_path).replace(chr(39), chr(39)*2)}'); "
        "ConvertTo-Json -Compress ([PSCustomObject]@{target=$s.TargetPath;args=$s.Arguments;wd=$s.WorkingDirectory})"
    )
    encoded = base64.b64encode(ps.encode("utf-16-le")).decode("ascii")
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
            creationflags=CREATE_NO_WINDOW,
        )
        if res.returncode == 0 and res.stdout.strip():
            obj = json.loads(res.stdout.strip().splitlines()[-1])
            return {k: str(v or "") for k, v in obj.items()}
    except Exception:
        pass
    return {}


def is_shortcut_owned_by_stayy(meta: dict[str, str], project_dir: Path) -> bool:
    """Return True ONLY if the shortcut metadata explicitly targets this Stayy project directory."""
    if not meta:
        return False
    proj_norm = os.path.normcase(str(project_dir.resolve()))
    wd_norm = os.path.normcase(str(Path(meta.get("wd") or "").resolve())) if meta.get("wd") else ""
    target_norm = os.path.normcase(meta.get("target") or "")
    args_norm = (meta.get("args") or "").lower()
    if "-m stayy." in args_norm and (wd_norm == proj_norm or proj_norm in target_norm):
        return True
    return False


def create_windows_desktop_shortcut(
    project_dir: Path = PROJECT_ROOT,
    shortcut_name: str = "Stayy.lnk",
    *,
    desktop_dir: Path | None = None,
) -> tuple[bool, str]:
    """Create a Windows Desktop `Stayy.lnk` without EVER deleting Antigravity / other user shortcuts."""
    if sys.platform != "win32":
        return False, "桌面 .lnk 快捷方式仅适用于 Windows"

    venv_pyw = project_dir / ".venv" / "Scripts" / "pythonw.exe"
    target_exe = venv_pyw if venv_pyw.is_file() else Path(sys.executable)
    icon_path = project_dir / "assets" / "app.ico"

    desk_expr = (
        f"'{str(desktop_dir).replace(chr(39), chr(39)*2)}'"
        if desktop_dir is not None
        else "[Environment]::GetFolderPath('Desktop')"
    )
    resolved_desk = desktop_dir if desktop_dir is not None else Path.home() / "Desktop"
    lnk_candidate = (
        (desktop_dir / shortcut_name)
        if desktop_dir is not None
        else Path(os.path.expandvars(r"%USERPROFILE%\Desktop")) / shortcut_name
    )

    # Check pre-existing Stayy.lnk target before overwriting!
    if desktop_dir is not None and lnk_candidate.is_file():
        meta = _read_lnk_metadata_win32(lnk_candidate)
        if meta and not is_shortcut_owned_by_stayy(meta, project_dir):
            # Preserve user's custom unrelated shortcut under the same name!
            shortcut_name = "Stayy Remote Hub.lnk"

    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        f"$desk = {desk_expr}; "
        f"$lnkPath = Join-Path $desk '{shortcut_name.replace(chr(39), chr(39)*2)}'; "
        "if (Test-Path -LiteralPath $lnkPath) { "
        "  $wsChk = New-Object -ComObject WScript.Shell; "
        "  $existing = $wsChk.CreateShortcut($lnkPath); "
        f"  $projNorm = '{str(project_dir.resolve()).replace(chr(39), chr(39)*2)}'.ToLowerInvariant(); "
        "  $wdLow = ([string]$existing.WorkingDirectory).ToLowerInvariant(); "
        "  $argLow = ([string]$existing.Arguments).ToLowerInvariant(); "
        "  if ($argLow -notlike '*-m stayy.*' -and $wdLow -ne $projNorm) { "
        "    $lnkPath = Join-Path $desk 'Stayy Remote Hub.lnk'; "
        "  } "
        "} "
        "$ws = New-Object -ComObject WScript.Shell; "
        "$s = $ws.CreateShortcut($lnkPath); "
        f"$s.TargetPath = '{str(target_exe).replace(chr(39), chr(39)*2)}'; "
        "$s.Arguments = '-X utf8 -m stayy.launcher'; "
        f"$s.WorkingDirectory = '{str(project_dir.resolve()).replace(chr(39), chr(39)*2)}'; "
        f"if (Test-Path '{str(icon_path).replace(chr(39), chr(39)*2)}') {{ $s.IconLocation = '{str(icon_path).replace(chr(39), chr(39)*2)},0' }}; "
        "$s.Description = 'Stayy — Hardened Local-First AI Coding & Precision PC Remote Hub'; "
        "$s.Save(); "
        "Write-Output $lnkPath"
    )
    encoded_cmd = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            creationflags=CREATE_NO_WINDOW,
        )
        if res.returncode == 0 and res.stdout.strip():
            return True, res.stdout.strip().splitlines()[-1]
        return False, (res.stderr or "创建快捷方式失败").strip()
    except Exception as exc:
        return False, str(exc)


def detect_local_backends(
    agy_executable: str = "agy",
    *,
    ide_store_dir: Path | None = None,
    codex_store_dir: Path | None = None,
    ide_exe_override: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Detect available local AI backends across Antigravity IDE, Codex Desktop, and `agy` CLI."""
    agy_resolved = resolve_agy_executable(agy_executable)
    cli_exists = bool(shutil.which(agy_resolved) or Path(agy_resolved).is_file())

    ide_dir = ide_store_dir if ide_store_dir is not None else _default_ide_dir()
    local_app_data = os.getenv("LOCALAPPDATA", "")
    ide_exe = ide_exe_override or (
        Path(local_app_data) / "Programs" / "Antigravity" / "Antigravity.exe" if local_app_data else Path("__missing__")
    )
    ide_exists = bool(
        ide_exe.is_file()
        or (ide_dir / "brain").is_dir()
        or (ide_dir / "conversation_summaries.db").is_file()
    )

    codex_dir = codex_store_dir if codex_store_dir is not None else _default_codex_dir()
    codex_cli = find_codex_cli_executable()
    codex_exists = bool(
        codex_cli is not None
        or (codex_dir / "sessions").is_dir()
        or (codex_dir / "session_index.jsonl").is_file()
        or any(codex_dir.glob("state_*.sqlite"))
    )

    return {
        "antigravity_ide": {"available": ide_exists, "detail": str(ide_exe if ide_exe.is_file() else ide_dir)},
        "codex_desktop": {"available": codex_exists, "detail": str(codex_cli or codex_dir)},
        "antigravity_cli": {"available": cli_exists, "detail": agy_resolved if cli_exists else "未安装 agy CLI"},
    }


def _scrub_secret_text(text: str, secrets_to_mask: list[str]) -> str:
    out = text
    for sec in secrets_to_mask:
        if sec and len(sec) >= 6:
            out = out.replace(sec, "***REDACTED***")
    return out


def run_doctor(
    project_dir: Path = PROJECT_ROOT,
    *,
    ide_store_dir: Path | None = None,
    codex_store_dir: Path | None = None,
    ide_exe_override: Path | None = None,
    headless: bool | None = None,
) -> dict[str, Any]:
    """Run comprehensive environment diagnostics with ZERO plaintext secret emission."""
    env_path = project_dir / ".env"
    checks: list[dict[str, Any]] = []

    py_ok = sys.version_info >= (3, 11)
    checks.append(
        {
            "name": "python_version",
            "ok": py_ok,
            "detail": f"Python {platform.python_version()} ({sys.executable})",
        }
    )

    env_vals = dotenv_values(env_path) if env_path.is_file() else {}
    env_headless = str(env_vals.get("STAYY_HEADLESS") or "").strip().lower() in {"1", "true", "yes", "on"}
    doctor_headless = bool(headless) if headless is not None else (env_headless or not sys.platform.startswith("win"))
    agy_cfg = str(env_vals.get("AGY_EXECUTABLE") or "agy")
    raw_token = str(env_vals.get("WEB_ACCESS_TOKEN") or "").strip()
    raw_bark = str(env_vals.get("BARK_PUSH_URL") or "").strip()
    raw_ntfy = str(env_vals.get("NTFY_PUSH_URL") or "").strip()
    raw_tg = str(env_vals.get("TELEGRAM_BOT_TOKEN") or "").strip()
    raw_feishu = str(env_vals.get("FEISHU_WEBHOOK_URL") or "").strip()
    raw_wecom = str(env_vals.get("WECOM_WEBHOOK_URL") or "").strip()
    raw_cf_token = str(env_vals.get("CLOUDFLARE_TUNNEL_TOKEN") or "").strip()
    raw_ds_key = str(env_vals.get("DEEPSEEK_API_KEY") or "").strip()
    raw_ark_key = str(env_vals.get("DOUBAO_ARK_API_KEY") or "").strip()
    secret_list = [raw_token, raw_bark, raw_ntfy, raw_tg, raw_feishu, raw_wecom, raw_cf_token, raw_ds_key, raw_ark_key]

    backends = detect_local_backends(
        agy_cfg,
        ide_store_dir=ide_store_dir,
        codex_store_dir=codex_store_dir,
        ide_exe_override=ide_exe_override,
    )
    any_backend = any(v["available"] for v in backends.values())
    avail_names = [k for k, v in backends.items() if v["available"]]
    checks.append(
        {
            "name": "local_ai_backends",
            "ok": bool(any_backend or doctor_headless),
            "backends": backends,
            "detail": (
                f"已检测到本机 AI 后端：{', '.join(avail_names)}"
                if any_backend
                else (
                    "Linux/Headless 模式：未检测到桌面 IDE，已允许仅使用远程 API/CLI 生态后端"
                    if doctor_headless
                    else "未检测到 Antigravity IDE、Codex Desktop 或 agy CLI，请先安装至少其一"
                )
            ),
        }
    )

    cfg_ok = False
    pwa_lan_base_url = ""
    token_configured = False
    bark_configured = False
    bark_target_redacted = ""
    skip_perm_warn = False
    parsed_cfg: BridgeConfig | None = None

    if env_path.is_file():
        try:
            cfg = BridgeConfig.from_env(env_path)
            parsed_cfg = cfg
            if cfg.web_access_token:
                secret_list.append(cfg.web_access_token)
            if cfg.bark_push_url:
                secret_list.append(cfg.bark_push_url)
            if cfg.cloudflare_tunnel_token:
                secret_list.append(cfg.cloudflare_tunnel_token)
            if cfg.deepseek_api_key:
                secret_list.append(cfg.deepseek_api_key)
            if cfg.doubao_ark_api_key:
                secret_list.append(cfg.doubao_ark_api_key)
            token_configured = len(cfg.web_access_token.strip()) >= 16 and cfg.web_access_token.strip() != "change-me"
            cfg_ok = cfg.web_pwa_enabled and token_configured
            lan_ip = get_lan_ipv4()
            if cfg_ok:
                pwa_lan_base_url = f"http://{lan_ip}:{cfg.web_pwa_port}/"
            bark_configured = bool(cfg.bark_push_url)
            bark_target_redacted = redact_url(cfg.bark_push_url) if cfg.bark_push_url else ""
            skip_perm_warn = bool(cfg.agy_dangerously_skip_permissions)
        except Exception as exc:
            cfg_ok = False
            logger.debug("Doctor config parse error: %s", _scrub_secret_text(str(exc), secret_list))

    checks.append(
        {
            "name": "env_config",
            "ok": cfg_ok,
            "token_configured": token_configured,
            "bark_configured": bark_configured,
            "bark_target": bark_target_redacted,
            "skip_permissions_enabled": skip_perm_warn,
            "detail": ".env 配置已就绪（高强度访问密钥已启用，输出已脱敏）" if cfg_ok else ".env 未初始化或密钥无效",
        }
    )

    cf_bin = project_dir / "bin" / ("cloudflared.exe" if sys.platform == "win32" else "cloudflared")
    cf_path = str(cf_bin) if cf_bin.is_file() else (shutil.which("cloudflared") or "")
    tun_tok = parsed_cfg.cloudflare_tunnel_token if parsed_cfg else raw_cf_token
    tun_pub = parsed_cfg.public_base_url if parsed_cfg else str(env_vals.get("PUBLIC_BASE_URL") or "").strip()
    ok_tun, mode_or_err, tun_detail = validate_named_tunnel_config(tun_tok, tun_pub)
    tun_mode = "named" if (ok_tun and mode_or_err == "named") else ("invalid_named" if not ok_tun else "quick")
    checks.append(
        {
            "name": "cloudflare_tunnel_optional",
            "ok": ok_tun,
            "installed": bool(cf_path),
            "tunnel_mode": tun_mode,
            "named_token_configured": bool(tun_tok),
            "detail": (
                f"Named Tunnel ({tun_detail}) | {cf_path or '未安装 cloudflared'}"
                if tun_mode == "named"
                else (
                    _scrub_secret_text(tun_detail, secret_list)
                    if not ok_tun
                    else (cf_path if cf_path else "未安装（同 Wi-Fi 局域网与 Tailscale 不受影响）")
                )
            ),
        }
    )

    checks.append(
        {
            "name": "tunnel_mode",
            "ok": ok_tun,
            "mode": (
                "named_tunnel"
                if tun_mode == "named"
                else ("named_tunnel_misconfigured" if tun_mode == "invalid_named" else "quick_tunnel")
            ),
            "detail": (
                f"Named Tunnel 已配置 ({tun_detail})"
                if tun_mode == "named"
                else (
                    _scrub_secret_text(f"Named Tunnel 配置错误：{tun_detail}", secret_list)
                    if not ok_tun
                    else "Quick Tunnel（随机 trycloudflare.com）或直连模式"
                )
            ),
        }
    )

    local_port = parsed_cfg.web_pwa_port if parsed_cfg else 8766
    ts_cfg_url = (
        parsed_cfg.tailscale_https_url
        if parsed_cfg is not None
        else str(env_vals.get("TAILSCALE_HTTPS_URL") or "").strip()
    )
    ok_ts, ts_mode, ts_val = validate_tailscale_https_url(ts_cfg_url)
    ts_runtime = detect_tailscale_status(local_port=local_port)
    checks.append(
        {
            "name": "tailscale_https_optional",
            "ok": ok_ts,
            "configured": bool(ts_cfg_url),
            "installed": bool(ts_runtime.get("installed")),
            "running": bool(ts_runtime.get("running")),
            "serve_configured": bool(ts_runtime.get("serve_configured")),
            "tailscale_url": ts_val if ok_ts else "",
            "recommended_serve_cmd": ts_runtime.get("recommended_serve_cmd") or [],
            "detail": (
                f"Tailscale HTTPS 已启用 ({ts_val})"
                if (ok_ts and ts_mode == "tailscale")
                else (
                    _scrub_secret_text(ts_val, secret_list)
                    if not ok_ts
                    else str(ts_runtime.get("detail") or "未配置 Tailscale HTTPS（可选）")
                )
            ),
        }
    )

    try:
        convs = list_local_conversations(
            limit=500,
            ide_dir=ide_store_dir,
            codex_dir=codex_store_dir,
        )
        conv_detail = (
            f"已发现本机对话共 {len(convs)} 个"
            f"（Antigravity {sum(1 for x in convs if x.store=='ide')} · "
            f"Codex {sum(1 for x in convs if x.store=='codex')} · "
            f"远程 {sum(1 for x in convs if x.store=='cli')}）"
        )
    except Exception as exc:
        conv_detail = _scrub_secret_text(f"扫描会话异常：{exc}", secret_list)
    checks.append({"name": "local_conversations", "ok": True, "detail": conv_detail})

    ecosystem_summary: dict[str, Any] = {
        "agents_configured": 0,
        "desktop_apps_installed": 0,
        "allow_agent_write": bool(parsed_cfg.stayy_allow_agent_write) if parsed_cfg else False,
    }
    try:
        eco_cfg = parsed_cfg or BridgeConfig(
            agy_executable=resolve_agy_executable(agy_cfg),
            agy_workspace=project_dir,
            web_access_token=raw_token or "doctor-placeholder-token",
        )
        reg = AgentRegistry(
            eco_cfg,
            project_dir=project_dir,
            ide_store_dir=ide_store_dir,
            has_pc_ide_sender=bool(backends.get("antigravity_ide", {}).get("available")),
        )
        cat = reg.public_catalog()
        eco_cli_api = [a for a in cat if a.get("kind") != "desktop_app" and a.get("configured")]
        eco_desktop = [a for a in cat if a.get("kind") == "desktop_app" and a.get("installed")]
        ecosystem_summary = {
            "agents_configured": len(eco_cli_api),
            "desktop_apps_installed": len(eco_desktop),
            "allow_agent_write": bool(eco_cfg.stayy_allow_agent_write),
            "agent_ids": [str(a.get("id") or "") for a in eco_cli_api],
        }
        eco_detail = (
            f"生态插件已就绪：可对话代理 {len(eco_cli_api)} 个 · 桌面 AI 应用 {len(eco_desktop)} 个"
            f"（写入权限={'开启' if eco_cfg.stayy_allow_agent_write else '默认只读'}）"
        )
    except Exception as exc:
        eco_detail = _scrub_secret_text(f"扫描生态插件异常：{exc}", secret_list)
    checks.append({"name": "ecosystem", "ok": True, **ecosystem_summary, "detail": eco_detail})

    # Embedded native modules readiness check (Super Teams daemon + bundled AI Cleaner + vault hygiene)
    emb_st_dir = project_dir / "src" / "stayy" / "embedded" / "super_teams"
    emb_st_safe = True
    emb_st_files_ok = False
    if emb_st_dir.is_dir():
        emb_st_safe = is_path_safe_no_reparse(emb_st_dir)
        if emb_st_safe:
            emb_st_files_ok = all(
                (emb_st_dir / fname).is_file() and is_path_safe_no_reparse(emb_st_dir / fname)
                for fname in EMBEDDED_REQUIRED_FILES
            )
    node_exe = _discover_trusted_node_exe()
    st_vault_dir = project_dir / "data" / "super_teams"
    st_vault_safe = (not st_vault_dir.exists()) or is_path_safe_no_reparse(st_vault_dir)
    st_embedded_ready = bool(emb_st_files_ok and node_exe is not None and st_vault_safe)

    bundled_aic = project_dir / "bin" / "aicleaner" / "AICleaner.exe"
    aic_exists = bundled_aic.exists()
    aic_safe = (not aic_exists) or is_path_safe_no_reparse(bundled_aic)
    aic_bundled_ready = bool(aic_exists and aic_safe and is_pe_executable_file(bundled_aic))

    emb_security_ok = bool(emb_st_safe and st_vault_safe and aic_safe)
    embedded_modules_summary: dict[str, Any] = {
        "super_teams": {
            "ready": st_embedded_ready,
            "embedded_files_ok": emb_st_files_ok,
            "node_available": node_exe is not None,
            "vault_safe": st_vault_safe,
        },
        "ai_cleaner": {
            "ready": aic_bundled_ready,
            "bundled": aic_bundled_ready,
            "path_safe": aic_safe,
        },
    }
    st_lbl = "内置就绪" if st_embedded_ready else ("安全校验异常" if not (emb_st_safe and st_vault_safe) else "未打包或缺少 Node.js")
    aic_lbl = "内置就绪" if aic_bundled_ready else ("安全校验异常" if not aic_safe else "未内置（可回落系统受信安装）")
    checks.append(
        {
            "name": "embedded_modules",
            "ok": emb_security_ok,
            **embedded_modules_summary,
            "detail": f"内置本地程序：Super Teams {st_lbl} · AI 清理助手 {aic_lbl}",
        }
    )

    connectivity_plan = build_connectivity_plan(
        tunnel_token=tun_tok,
        public_base_url=tun_pub,
        tailscale_https_url=ts_cfg_url,
        lan_url=pwa_lan_base_url,
        local_port=local_port,
    )

    is_headless = (
        bool(headless)
        if headless is not None
        else (
            bool(parsed_cfg.headless)
            if parsed_cfg
            else env_headless
        )
    )
    plat = get_platform_adapter(force_headless=is_headless)
    platform_summary: dict[str, Any] = {
        "name": plat.name,
        "is_headless": plat.is_headless,
        "supports_desktop_control": plat.supports_desktop_control,
        "supports_clipboard": plat.supports_clipboard,
    }
    checks.append(
        {
            "name": "platform_adapter",
            "ok": True,
            "platform": platform_summary,
            "detail": (
                f"平台适配器: {plat.name}"
                f"（desktop={'开' if plat.supports_desktop_control else '关'} · "
                f"clipboard={'开' if plat.supports_clipboard else '关'}）"
            ),
        }
    )

    v2_flag = bool(parsed_cfg.stayy_frontend_v2) if parsed_cfg else (
        str(env_vals.get("STAYY_FRONTEND_V2") or "").strip().lower() in {"1", "true", "yes", "on"}
    )
    v2_dist_ready = (
        (project_dir / "src" / "stayy" / "static_v2" / "index.html").is_file()
        or (project_dir / "frontend" / "dist" / "index.html").is_file()
    )
    frontend_ui_channel = "v2" if (v2_flag and v2_dist_ready) else "legacy"
    checks.append(
        {
            "name": "frontend_ui",
            "ok": True,
            "channel": frontend_ui_channel,
            "v2_requested": v2_flag,
            "v2_dist_ready": v2_dist_ready,
            "detail": (
                "前端通道: V2 (src/stayy/static_v2)"
                if frontend_ui_channel == "v2"
                else (
                    "前端通道: 内置稳定单页版（STAYY_FRONTEND_V2=true 但未构建 static_v2，已安全回退）"
                    if v2_flag
                    else "前端通道: 内置稳定单页版 (STAYY_FRONTEND_V2=false)"
                )
            ),
        }
    )

    overall = all(bool(c["ok"]) for c in checks)
    return {
        "ok": overall,
        "app_name": "Stayy",
        "project_dir": str(project_dir),
        "pwa_lan_url": pwa_lan_base_url,
        "token_configured": token_configured,
        "bark_configured": bark_configured,
        "bark_target": bark_target_redacted,
        "connectivity": connectivity_plan,
        "ecosystem": ecosystem_summary,
        "platform": platform_summary,
        "frontend_ui_channel": frontend_ui_channel,
        "v2_dist_ready": v2_dist_ready,
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Stayy — 自动初始化与零泄漏环境自检工具")
    parser.add_argument("--non-interactive", action="store_true", help="无人值守一键配置")
    parser.add_argument("--workspace", default="", help="默认工作区目录路径")
    parser.add_argument("--port", type=int, default=0, help="移动端服务监听端口（默认 8766）")
    parser.add_argument("--host-label", default="", help="设置当前主机易读名称 (HOST_LABEL)")
    parser.add_argument("--with-tunnel", action="store_true", help="自动下载 cloudflared 以支持 4G/5G 外网连接")
    parser.add_argument("--configure-named-tunnel", action="store_true", help="配置固定公网 Cloudflare Named Tunnel")
    parser.add_argument("--public-base-url", default="", help="Named Tunnel 固定公网 HTTPS 域名 (PUBLIC_BASE_URL)")
    parser.add_argument(
        "--tunnel-token",
        default="",
        help="Cloudflare Tunnel Token（建议优先通过 STAYY_WIZARD_TUNNEL_TOKEN 环境变量传入）",
    )
    parser.add_argument("--configure-tailscale", action="store_true", help="配置零信任私网 Tailscale HTTPS")
    parser.add_argument("--tailscale-url", default="", help="Tailscale HTTPS 地址（留空自动探测 .ts.net 域名）")
    parser.add_argument("--apply-tailscale-serve", action="store_true", help="自动执行 tailscale serve --bg 绑定本地端口")
    parser.add_argument("--create-shortcut", action="store_true", help="在 Windows 桌面创建 Stayy 快捷方式")
    parser.add_argument("--headless", action="store_true", help="启用无桌面服务器模式 (STAYY_HEADLESS=true)")
    parser.add_argument("--doctor", action="store_true", help="运行完整环境自检报告")
    parser.add_argument("--json", action="store_true", help="以脱敏 JSON 输出结果")
    args = parser.parse_args(argv)

    actions_taken: list[str] = []
    wizard_failed = False

    if (
        not args.doctor
        or args.non_interactive
        or args.headless
        or args.workspace
        or args.port > 0
        or args.host_label
        or not (PROJECT_ROOT / ".env").is_file()
    ):
        env_file = ensure_env_configured(
            PROJECT_ROOT,
            workspace=args.workspace,
            pwa_port=args.port,
            headless=bool(args.headless),
        )
        if args.host_label.strip():
            _atomic_write_env_updates(env_file, {"HOST_LABEL": (args.host_label.strip(), False)})
            actions_taken.append(f"已设置主机显示名称：{args.host_label.strip()}")
        else:
            actions_taken.append(f"已配置环境变量文件：{env_file}")

    if args.configure_named_tunnel:
        raw_cf_tok = args.tunnel_token or os.getenv("STAYY_WIZARD_TUNNEL_TOKEN", "")
        ok_nt, msg_nt = configure_named_tunnel(
            PROJECT_ROOT,
            tunnel_token=raw_cf_tok,
            public_base_url=args.public_base_url,
        )
        actions_taken.append(f"Named Tunnel：{'✓ ' if ok_nt else '✗ '}{msg_nt}")
        if not ok_nt:
            wizard_failed = True

    if args.configure_tailscale:
        eff_port = args.port if args.port > 0 else 8766
        if eff_port == 8766 and (PROJECT_ROOT / ".env").is_file():
            try:
                eff_port = int(str(dotenv_values(PROJECT_ROOT / ".env").get("WEB_PWA_PORT") or 8766))
            except ValueError:
                eff_port = 8766
        ok_ts, msg_ts, _st = configure_tailscale_https(
            PROJECT_ROOT,
            tailscale_url=args.tailscale_url,
            local_port=eff_port,
            apply_serve=args.apply_tailscale_serve,
        )
        actions_taken.append(f"Tailscale HTTPS：{'✓ ' if ok_ts else '✗ '}{msg_ts}")
        if not ok_ts:
            wizard_failed = True

    if args.with_tunnel:
        ok_cf, msg_cf = ensure_cloudflared(PROJECT_ROOT)
        actions_taken.append(f"外网隧道组件：{'已就绪 ' + msg_cf if ok_cf else msg_cf}")

    if args.create_shortcut and sys.platform == "win32":
        ok_sc, msg_sc = create_windows_desktop_shortcut(PROJECT_ROOT)
        actions_taken.append(f"桌面快捷方式：{'已创建 ' + msg_sc if ok_sc else msg_sc}")

    report = run_doctor(PROJECT_ROOT, headless=True if args.headless else None)
    report["actions"] = actions_taken
    report["ok"] = bool(report["ok"]) and not wizard_failed

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("\n=== Stayy 部署自检报告 ===")
        for act in actions_taken:
            print(f"  [完成] {act}")
        for c in report["checks"]:
            mark = "OK" if c["ok"] else "FAIL"
            print(f"  [{mark}] {c['name']}: {c['detail']}")
        if report["pwa_lan_url"]:
            print(f"\n  手机端局域网入口: {report['pwa_lan_url']} （配对请使用启动器二维码，密钥不落地输出）")
            print("  启动桌面控制台  : .\\.venv\\Scripts\\pythonw.exe -X utf8 -m stayy.launcher")
            print("  命令行无界面启动: .\\start_all.ps1")
        print()

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
