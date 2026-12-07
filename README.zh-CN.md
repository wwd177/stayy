# Stayy

[English](README.md) · [简体中文](README.zh-CN.md)

> **人离开电脑时，用手机安全监控 AI 编程会话、执行受控任务与 Git 操作、通过二进制桌面流与 `3.2×` 放大镜精准干预——本地优先，绝不把主机交给第三方云端机器人。**

**Stayy** 是一套面向开发者打造的**本地优先（Local-First）移动 AI 编程与高精度电脑远控中枢**（支持 **Windows 10/11 桌面主机** 与 **Linux Headless 服务器**），统一接入 **Google Antigravity IDE**、**OpenAI Codex Desktop**、**`agy` CLI** 及多生态代理，兼顾极致的移动端操作手感与纵深安全边界。

---

## V2.0 核心架构演进

1. **模块化 V2 前端与零停机灰度回滚（`STAYY_FRONTEND_V2`）**
   - 将原单页前端拆分为 `frontend/` 现代工程（Vite 6 + TypeScript 5.7 + 严格 CSP `script-src 'self'` 零内联脚本 + 双层沙箱 Canvas 预览），编译输出至 `src/stayy/static_v2/`。
   - 默认仍保留稳定单页版（`STAYY_FRONTEND_V2=false`），支持 `--v2-ui` / `--legacy-ui` 命令行临时切换与 `static_v2` 缺失自动回退，按 [iOS 真机验收清单](docs/IOS_PWA_VERIFICATION_CHECKLIST.md) 验完即可一键切流或秒级回滚。
2. **两阶段零凭据建连与多主机强隔离**
   - 严禁携 Token 并发竞速探测：Phase 1 仅以零凭据 `GET /ping`（`credentials: 'omit'`）验明 `host_id`，按 `tailscale > named_tunnel > tunnel > direct > lan` 仅向唯一胜出主机鉴权；HTTPS 壳下硬拦截明文降级。
   - 客户端按 `stayy_h:<hostId>:` 命名空间完全隔离多主机凭据、草稿、置顶与活跃会话，切换主机具备 `connEpoch` 原子防串台屏障。
3. **三级风险分级远程执行与统一 `SessionExecutionGuard` 屏障**
   - **Tier 1 — 白名单 Task Runner（默认关闭 `REMOTE_TASK_RUNNER_ENABLED=false`）**：仅认主机受信 `config/tasks.json`，禁 `shell=True`，Windows 绑定 **Win32 Job Object** 实现超时/取消/断连/单设备吊销时整棵进程树即时清理。
   - **Tier 2 — 受控 Git 写闭环（默认关闭 `REMOTE_GIT_WRITE_ENABLED=false`）**：开放 `stage`/`unstage`/`discard`/`commit`，强制 `--literal-pathspecs`、空目录锁定 `core.hooksPath`、`core.fsmonitor=false`、`--no-verify`、敏感文件拦阻与跨工作区漂移拒绝。
   - **Tier 3 — 交互式受控终端（默认关闭 `REMOTE_TERMINAL_ENABLED=false`）**：Windows ConPTY / POSIX PTY，强制显式风险确认、凭据环境变量清洗与单设备 `4001` 吊销即时全树回收。
4. **`STF1` 二进制桌面流、`3.2×` 光学放大镜与 P50/P95 自适应遥测**
   - 连续实时屏幕升级为 WebSocket 二进制帧（`STF1`），内置 `DesktopLatencyTracker` 实时统计 `capture`/`e2e` P50/P95 并按 `high`/`balanced`/`eco` 三档滞回自适应调质；同时完整保留单帧 `/dl/` 票据容错契约。
   - 配备 **`3.2×` 触摸放大镜**、**虚拟触控板** 及安全开发者快捷键（`Ctrl+Shift+P`、`Ctrl+F`、``Ctrl+` ``、`Ctrl+S`、`Ctrl+W`、`Home`、`End`）。
5. **多渠道防 SSRF 脱敏通知、Mission Control 看板与语音隐私门禁**
   - 支持 **Bark / ntfy / Telegram / 飞书 / 企业微信** 脱敏提醒（零回复原文外泄），全渠道复用单次 DNS 禁私网 IP、固定 IP+SNI、禁重定向与域名白名单。
   - **Mission Control** 只读聚合多会话状态（严格零盲目自动审批）；云端 STT 上传前强制按主机弹出显式授权且支持设置内一键撤回，本地播报纯走设备端 `speechSynthesis`。
6. **跨平台适配与 Win32 原生托盘**
   - 抽离 `PlatformAdapter`：Windows 完整支持桌面操控、剪贴板与纯 `ctypes` Win32 托盘；Linux 无桌面主机支持 `--headless` 自动降级运行。

---

## 核心特性与安全基线

- **抗 TOCTOU 安全审批**：只读扫描待确认卡片上下文并一键跳转 `3.2×` 光学屏亲手确认，拒绝盲目自动点击。
- **控制面物理隔离与单设备吊销**：`/admin/*` 仅绑定 `127.0.0.1` 随机端口与当前用户独占 ACL（`.runtime/admin.json`）；支持撤销单台设备（`4001`，零波及同伴设备）或全端换密踢出。
- **多生态 Agent 统一中枢**：内置 `src/stayy/agents/` 适配 **Antigravity IDE**、**Codex Desktop**、**`agy` CLI**、**DeepSeek Harness (`dsh`)**、**WorkBuddy**、**GitHub Copilot CLI** 及 OpenAI 兼容端点（`agents.local.json`），默认只读（`STAYY_ALLOW_AGENT_WRITE=false`）。
- **多种网络接入**：原生支持同 Wi-Fi 局域网、**Tailscale Serve HTTPS（`.ts.net`）**、**Cloudflare Named / Quick Tunnel** 以及显式开启的自托管加密 GitHub Pages 永久信标（默认 `BEACON_ENABLED=false`）。

---

## 快速开始

### Windows 10 / 11
```powershell
git clone https://github.com/wwd177/stayy.git
cd stayy
powershell -ExecutionPolicy Bypass -File .\scripts\install_windows.ps1
```
或使用 `uv` 锁定安装：
```powershell
uv sync --locked --dev
.\.venv\Scripts\python.exe -X utf8 -m stayy.setup_wizard --non-interactive --doctor --json
```
双击桌面 **`Stayy.lnk`**（或运行 `.\.venv\Scripts\pythonw.exe -X utf8 -m stayy.launcher`）后手机扫码配对。如需不改 `.env` 直接临时体验 V2 前端：
```powershell
.\.venv\Scripts\python.exe -X utf8 -u -m stayy.main --v2-ui
```

### Linux Headless（服务器 / SSH 主机）
```bash
git clone https://github.com/wwd177/stayy.git
cd stayy
bash ./scripts/install_linux_headless.sh
./.venv/bin/python -X utf8 -u -m stayy.main --headless --v2-ui
```

> 更多自动化配置与分阶段上线指引见：[INSTALL_FOR_AI.md](INSTALL_FOR_AI.md)、[iOS 真机验收清单](docs/IOS_PWA_VERIFICATION_CHECKLIST.md) 与 [V2.0 灰度发布与替代验证手册](docs/RELEASE_V2_ROLLOUT_GUIDE.md)。

---

## 全量测试与门禁验证

```powershell
# 后端全量行为测试与安全门禁（128 项用例）
.\.venv\Scripts\pytest.exe -q

# 前端类型检查、生产构建与单元测试（23 项用例）
cd frontend
npm ci
npx tsc --noEmit
npm run build
npx vitest run
```

## 开源协议

[MIT License](LICENSE)
