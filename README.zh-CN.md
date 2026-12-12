<div align="center">

# Stayy

**本地优先（Local-First）的 AI 编程移动驾驶舱与高精度电脑远控中枢**

人离开电脑时，用手机优雅接管本机 **Antigravity IDE**、**OpenAI Codex**、**Claude Code** 与开发工作台——安全、顺滑、零第三方云端接管风险。

[English](README.md) · [简体中文](README.zh-CN.md) · [AI 自动部署指南](INSTALL_FOR_AI.md) · [安全策略](SECURITY.md) · [更新日志](CHANGELOG.md)

[![Release](https://img.shields.io/badge/release-v1.0.0-10b981?style=flat-square)](https://github.com/wwd177/stayy/releases/tag/v1.0.0)
[![CI](https://github.com/wwd177/stayy/actions/workflows/ci.yml/badge.svg)](https://github.com/wwd177/stayy/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776ab?style=flat-square)](pyproject.toml)
[![Frontend](https://img.shields.io/badge/frontend-Vite%206%20%2B%20TypeScript-646cff?style=flat-square)](frontend/package.json)

</div>

---

## 实机界面一览

<table>
  <tr>
    <td align="center" width="33%">
      <img src="docs/media/mobile-chat-dark.png" alt="曜石暗夜手机端 AI 驾驶舱" width="260" /><br />
      <b>曜石暗夜手机端驾驶舱</b><br />
      <sub>折叠思考链、Markdown 表格与语法高亮</sub>
    </td>
    <td align="center" width="33%">
      <img src="docs/media/mobile-remote-loupe.png" alt="3.2 倍光学放大镜与实时桌面流" width="260" /><br />
      <b>3.2× 光学放大镜与 STF1 实时流</b><br />
      <sub>毫米级精准点按与实时 P50/P95 延迟遥测</sub>
    </td>
    <td align="center" width="33%">
      <img src="docs/media/mobile-home-light.png" alt="瓷白浅色手机端首页" width="260" /><br />
      <b>瓷白浅色主题首页</b><br />
      <sub>电脑端会话一键无缝接力与快捷入口</sub>
    </td>
  </tr>
</table>

<div align="center">
  <img src="docs/media/desktop-workbench.png" alt="工作区 Git 检视与受控操作台" width="880" /><br />
  <sub><b>全栈工作区中枢</b> — Git Diff 与禁 Hook 受控提交、白名单任务、代码检索与按需终端</sub>
</div>

---

## 为什么选择 Stayy？

当你离开工位而本地 AI 编程代理仍在运行，传统方案往往陷入两难：要么把电脑权限交给第三方云端机器人，要么在手机小屏上费力盲点桌面按钮。

**Stayy** 100% 运行在你自己的电脑上，为开发者打造原生手感的移动 PWA 驾驶舱：

- **`3.2×` 光学放大镜 + 虚拟触控板**：按住屏幕任意微小按钮立即浮现 `3.2×` 高清光学放大镜（智能边缘翻转 + 拖出边界防误触取消）；支持惯性虚拟触控板、`1×–5×` 双指缩放、直接 Unicode 中文输入及开发者快捷键（`Ctrl+Shift+P`、`Ctrl+S`、`Home`、`End` 等）。
- **抗 TOCTOU 安全审批（拒绝盲目自动点击）**：绝不让过期通知盲目代点弹窗。Stayy 只读扫描待确认卡片上下文，一键拉起 `3.2×` 光学桌面流，由你亲眼确认并精准点击目标按钮。
- **双活隧道高可用与断网防串台**：支持主备双 Cloudflare 隧道自动故障切换；全链路单调 `connEpoch` 屏障自动丢弃旧通道迟到帧；Wi-Fi / 5G 切网时按消息序号无重复续传；断网期间新建对话自动排队并在握手完成后投递。
- **两阶段零凭据建连与单设备精准吊销**：Phase 1 仅以零凭据 `GET /ping`（`credentials: 'omit'`）验明 `host_id`，仅向唯一胜出主机使用一次性短时配对码（`?pair=`）换取 `HttpOnly` Cookie；支持从电脑端独立吊销单台手机会话（`4001`）而不影响同伴设备。

---

## 核心能力矩阵

| 模块 | 关键特性 |
| :--- | :--- |
| **多 Agent 统一驾驶舱** (`src/stayy/agents/`) | 原生同步 **Antigravity IDE**、**OpenAI Codex**、**`agy` CLI**、**DeepSeek Harness (`dsh`)**、**WorkBuddy**、**GitHub Copilot CLI** 及 OpenAI 兼容端点（**Ollama**、**DeepSeek API**、**豆包 Ark**，通过 `agents.local.json` 扩展）。默认只读安全基线（`STAYY_ALLOW_AGENT_WRITE=false`）。 |
| **高精度电脑远控** | `STF1` WebSocket 二进制桌面流，基于实时 `P50/P95` 延迟遥测自动切换 `high` / `balanced` / `eco` 画质档位；支持多显示器/多窗口切换、`3.2×` 光学放大镜、虚拟触控板以及一键截屏发给 AI 诊断。 |
| **工作区开发工作台** | 默认只读的文件浏览器与全仓检索（支持选行引用 `path:L1-L2`）、Git Diff 与近期提交审阅；按需开启 **Tier 1** 白名单任务执行器（Win32 Job Object 整树回收）、**Tier 2** 禁 Hook 受控 Git 写入（`--no-verify` + 空 `core.hooksPath`）以及 **Tier 3** ConPTY / POSIX PTY 终端。 |
| **纵深安全边界** | 严格 CSP（`script-src 'self'` 零内联脚本）、`sandbox=""` Canvas 预览隔离、CSWSH WebSocket `Origin` 强校验、物理隔离的 `127.0.0.1` 回环 `/admin/*` 控制面（独占 ACL + 一键换密踢出）、防 SSRF 脱敏锁屏通知（Bark / ntfy / Telegram / 飞书 / 企业微信）及云端语音 STT 显式授权门禁。 |
| **跨平台主机支持** | **Windows 10 / 11** 毛玻璃桌面控制台 + Win32 原生托盘（`python -m stayy.launcher`），以及 **Linux Headless** 轻量网关（`python -m stayy.main --headless`）。 |

---

## 安全边界与双活连接架构

```mermaid
flowchart LR
    Phone["手机 / 桌面 PWA\n(Vite 6 + TypeScript V2\n严格 CSP · sandbox=''\nHttpOnly Cookie)"]

    subgraph Discovery["Phase 1: 零凭据主机发现"]
        Ping["GET /ping (credentials: omit)\n验明 host_id 并按优先级择优"]
    end

    subgraph Transport["高可用传输通道"]
        LAN["同 Wi-Fi 局域网 / Tailscale (.ts.net)"]
        HA["主备双活\nCloudflare 隧道"]
    end

    subgraph Host["本地主机工作站 (默认端口 :8766)"]
        GW["Stayy 网关 (WebPwaServer)\nCSWSH Origin 校验 · Epoch 屏障\nSTF1 二进制桌面流 · 序号断点续传"]
        Admin["物理隔离控制面\n127.0.0.1:<随机端口>\n.runtime/admin.json (当前用户独占 ACL)\n/admin/pair · /admin/revoke"]
        Agents["多 Agent 适配层\nAntigravity · Codex · CLI · OpenAI API"]
        WS["工作区中枢\n文件 · 检索 · Git · 白名单任务 · PTY"]
        Desk["高精度桌面操控\nGDI+ 截屏 · 3.2× 放大镜 · 键鼠输入"]
    end

    Phone --> Ping
    Ping --> LAN
    Ping --> HA
    LAN --> GW
    HA --> GW
    GW --> Agents
    GW --> WS
    GW --> Desk
    Admin -. "仅限本机桌面控制台调用\n(永不暴露至公网或局域网)" .- GW
```

---

## 30 秒极速上手

### Windows 10 / 11（完整桌面控制台与远控）

```powershell
git clone https://github.com/wwd177/stayy.git
cd stayy
uv sync --locked
.\.venv\Scripts\python.exe -X utf8 -m stayy.setup_wizard --non-interactive --with-tunnel --create-shortcut --doctor --json
```

启动桌面毛玻璃控制台（或直接双击桌面 **`Stayy.lnk`**），用手机扫描窗口中的**一次性配对二维码**即可连接：

```powershell
.\.venv\Scripts\pythonw.exe -X utf8 -m stayy.launcher
```

> 也支持一键脚本安装：`powershell -ExecutionPolicy Bypass -File .\scripts\install_windows.ps1`。
> 如果由 AI 编程代理自动部署，请直接阅读 [INSTALL_FOR_AI.md](INSTALL_FOR_AI.md)。

### Linux Headless（服务器远程 AI 编程、Git、任务与 PTY）

```bash
git clone https://github.com/wwd177/stayy.git
cd stayy
bash ./scripts/install_linux_headless.sh
./.venv/bin/python -X utf8 -u -m stayy.main --headless
```

---

## 连接模式对比

| 连接方式 | 适用场景 | 无需外部中继？ | 启用方式 |
| :--- | :--- | :---: | :--- |
| **同 Wi-Fi 局域网（LAN）** | 办公室 / 居家零延迟直连 | 是 | 开箱即用，默认监听 `8766` |
| **Tailscale Serve（`.ts.net`）** | 私有零信任全网 HTTPS 直连 | 是（自有组网） | 自动探测或配置 `PUBLIC_BASE_URL` |
| **Cloudflare 隧道（Named / Quick）** | 5G 外网访问，支持主备双活容灾 | 可选 | `stayy.launcher` 内一键启停与自愈 |
| **自托管 GitHub Pages 永久信标** | 固定 iOS 主屏 PWA 入口地址 | 默认关闭（按需开启） | 在自有仓库开启 `BEACON_ENABLED=true` |

---

## 工程门禁与本地验证

仓库配置 3-Job 跨平台 GitHub Actions CI（`frontend-ci`、`backend-windows`、`backend-linux-headless`），本地可一键运行全量真实行为测试与安全门禁：

```powershell
# 后端全量行为测试与安全门禁（189 项用例）
uv lock --check
.\.venv\Scripts\python.exe -X utf8 -m compileall -q src tests
.\.venv\Scripts\pytest.exe -q

# 前端类型检查、74 项 Vitest 单元测试、Vite 生产构建与 21 项 Playwright 端到端测试
cd frontend
npm ci
npm run typecheck
npx vitest run --maxWorkers=2 --testTimeout=20000
npm run build
npx playwright test
```

架构目录与贡献流程请参阅 [CONTRIBUTING.md](CONTRIBUTING.md)，安全威胁模型与漏洞披露请参阅 [SECURITY.md](SECURITY.md)。

---

## 开源协议

基于 [MIT License](LICENSE) 开源发布。

<sub>v1.0 开源瘦身前的历史单体快照完整不可变保留在 Git Tag [`archive/v3.3-monolith`](https://github.com/wwd177/stayy/releases/tag/archive/v3.3-monolith)。</sub>
