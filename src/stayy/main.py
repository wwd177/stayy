from __future__ import annotations

import argparse
import asyncio
import dataclasses
import logging
import sys
from pathlib import Path

from .agy_session import SessionManager
from .config import BridgeConfig
from .platform_adapter import get_platform_adapter
from .setup_wizard import detect_local_backends
from .web_pwa import WebPwaServer, ensure_web_access_token, get_lan_ipv4


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Stayy — 本地优先 AI 研发控制台网关")
    parser.add_argument("--env", default=".env", help="环境配置文件路径（默认 .env）")
    parser.add_argument("--port", type=int, default=0, help="覆盖 WEB_PWA_PORT")
    parser.add_argument(
        "--headless",
        action="store_true",
        help="无桌面模式（Linux/SSH/无头主机：强制禁用桌面画面与剪贴板控制）",
    )
    ui_grp = parser.add_mutually_exclusive_group()
    ui_grp.add_argument("--v2-ui", action="store_true", help="（兼容选项）默认已使用现代模块化 Vite 前端")
    ui_grp.add_argument("--legacy-ui", action="store_true", help="（已退役兼容选项）v1.0.0 起旧单页前端已退役，将忽略并继续使用默认前端")
    return parser.parse_args(argv)


def _apply_cli_overrides(config: BridgeConfig, args: argparse.Namespace) -> BridgeConfig:
    updates: dict[str, object] = {}
    if int(getattr(args, "port", 0) or 0) > 0:
        updates["web_pwa_port"] = int(args.port)
    eff_headless = bool(getattr(args, "headless", False) or getattr(config, "headless", False))
    if eff_headless:
        updates["headless"] = True
        updates["remote_desktop_enabled"] = False
        updates["remote_clipboard_enabled"] = False
    if bool(getattr(args, "v2_ui", False)):
        updates["stayy_frontend_v2"] = True
    elif bool(getattr(args, "legacy_ui", False)):
        logging.getLogger("stayy").warning(
            "--legacy-ui 已在 v1.0.0 退役，Stayy 将继续提供默认现代 Vite 前端 (src/stayy/static_v2)。"
        )
        updates["stayy_frontend_v2"] = True
    return dataclasses.replace(config, **updates) if updates else config


def _setup_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level, logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def _check_preflight(config: BridgeConfig, *, headless: bool = False) -> bool:
    logger = logging.getLogger("stayy")
    ok = True

    if not config.web_pwa_enabled:
        logger.error("WEB_PWA_ENABLED 当前为关闭状态，请在 .env 中设为 true。")
        ok = False

    backends = detect_local_backends(config.agy_executable)
    if not any(v["available"] for v in backends.values()):
        if headless or bool(getattr(config, "headless", False)):
            logger.warning(
                "Headless 模式下未检测到本地桌面 IDE，仅开放工作区、白名单任务、Git 与受控终端。"
            )
        else:
            logger.error(
                "未检测到可用的 Antigravity IDE、Codex Desktop 或 agy CLI。请先安装至少其一后重试。"
            )
            ok = False
    else:
        avail = [k for k, v in backends.items() if v["available"]]
        logger.info("已检测本机 AI 后端: %s", ", ".join(avail))

    plat = get_platform_adapter(force_headless=bool(headless or getattr(config, "headless", False)))
    logger.info("运行平台适配器 : %s (headless=%s)", plat.name, plat.is_headless)

    if config.agy_dangerously_skip_permissions:
        logger.warning(
            "[安全提示] AGY_DANGEROUSLY_SKIP_PERMISSIONS=true 已显式开启：CLI 子进程将跳过权限确认弹窗！"
        )

    return ok


async def _run_async(config: BridgeConfig, env_file: Path) -> None:
    logger = logging.getLogger("stayy")
    logger.info("=== Stayy 核心网关启动 (port=%d) ===", config.web_pwa_port)
    logger.info("默认模型         : %s", config.agy_model or "默认")
    logger.info(
        "额度自动容灾链   : %s (冷却 %dm)",
        " -> ".join(config.agy_fallback_models[:5]) if config.agy_fallback_models else "未启用",
        config.quota_cooldown_minutes,
    )

    sessions = SessionManager(config)
    try:
        web_token = ensure_web_access_token(env_file, config.web_access_token)
        lan_ip = get_lan_ipv4()
        logger.info(
            "Stayy 局域网入口 : http://%s:%d/ （密钥保护与代次撤销已启用）",
            lan_ip,
            config.web_pwa_port,
        )
        pwa = WebPwaServer(config, session_manager=sessions, access_token=web_token, env_path=env_file)
        await pwa.run()
    except asyncio.CancelledError:
        pass
    finally:
        await sessions.shutdown_all()


def main(argv: list[str] | None = None) -> None:
    args = _parse_args(argv)
    raw_env = str(args.env or ".env")
    env_file = Path(raw_env)
    if getattr(sys, "frozen", False) and not env_file.is_absolute():
        exe_env = Path(sys.executable).resolve().parent / env_file
        if exe_env.is_file() or not env_file.is_file():
            env_file = exe_env
    if not env_file.is_file():
        from .setup_wizard import ensure_env_configured
        ensure_env_configured(env_file.parent if str(env_file.parent) not in {"", "."} else Path.cwd())

    try:
        config = BridgeConfig.from_env(env_file)
    except Exception as exc:
        print(f"配置加载失败: {exc}", file=sys.stderr)
        sys.exit(1)

    config = _apply_cli_overrides(config, args)
    _setup_logging(config.log_level)

    if not _check_preflight(config, headless=bool(args.headless or config.headless)):
        sys.exit(1)

    try:
        asyncio.run(_run_async(config, env_file))
    except KeyboardInterrupt:
        logging.getLogger("stayy").info("收到退出信号，已安全关闭 Stayy 服务。")


if __name__ == "__main__":
    main()
