<div align="center">

# Stayy

**Local-first mobile cockpit for AI coding agents & precision PC remote control.**

Stay connected to your local **Antigravity IDE**, **OpenAI Codex**, **Claude Code**, and desktop workstation from your phone — securely, smoothly, and without handing your machine to third-party cloud bots.

[English](README.md) · [简体中文](README.zh-CN.md) · [AI Agent Setup](INSTALL_FOR_AI.md) · [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md)

[![Release](https://img.shields.io/badge/release-v1.0.0-10b981?style=flat-square)](https://github.com/wwd177/stayy/releases/tag/v1.0.0)
[![CI](https://github.com/wwd177/stayy/actions/workflows/ci.yml/badge.svg)](https://github.com/wwd177/stayy/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776ab?style=flat-square)](pyproject.toml)
[![Frontend](https://img.shields.io/badge/frontend-Vite%206%20%2B%20TypeScript-646cff?style=flat-square)](frontend/package.json)

</div>

---

## Visual Showcase

<table>
  <tr>
    <td align="center" width="33%">
      <img src="docs/media/mobile-chat-dark.png" alt="Obsidian Dark Mobile AI Cockpit" width="260" /><br />
      <b>Obsidian Dark Cockpit</b><br />
      <sub>Collapsible reasoning steps, tables &amp; syntax highlighting</sub>
    </td>
    <td align="center" width="33%">
      <img src="docs/media/mobile-remote-loupe.png" alt="3.2x Optical Loupe Remote Desktop" width="260" /><br />
      <b>3.2× Optical Loupe &amp; STF1 Stream</b><br />
      <sub>Pinpoint touch targeting with live P50/P95 telemetry</sub>
    </td>
    <td align="center" width="33%">
      <img src="docs/media/mobile-home-light.png" alt="Ceramic White Light Theme Home" width="260" /><br />
      <b>Ceramic White Light Theme</b><br />
      <sub>Instant desktop session handoff &amp; quick actions</sub>
    </td>
  </tr>
</table>

<div align="center">
  <img src="docs/media/desktop-workbench.png" alt="Workspace Git Inspector & Controlled Writes" width="880" /><br />
  <sub><b>Workspace Cockpit</b> — Git diffs, hook-isolated controlled commits, whitelisted tasks, files &amp; opt-in PTY terminal</sub>
</div>

---

## Why Stayy?

When you step away from your desk while an AI coding agent is working, existing tools force a bad trade-off: either expose your workstation to cloud relays or squint at tiny remote-desktop buttons on a phone screen.

**Stayy** runs **100% locally** on your machine and gives your phone a native-feeling PWA cockpit built specifically for developer workflows:

- **Precision `3.2×` Optical Loupe + Virtual Trackpad**: Touch-hold any tiny IDE approval button to open a crisp `3.2×` magnifier with smart edge-flipping and drag-out-to-cancel safety, or switch to a ballistic virtual trackpad (`1×–5×` pinch zoom, direct Unicode typing, and developer hotkeys like `Ctrl+Shift+P` / `Ctrl+S` / `Home` / `End`).
- **Anti-TOCTOU Safe Approval Inspection**: Instead of letting stale push notifications blindly click whatever dialog appeared on screen, Stayy scans pending confirmation cards **read-only** and jumps straight into the `3.2×` optical screen view so you verify and click the exact dialog yourself.
- **Dual-Tunnel HA & Rock-Solid Reconnection**: Active-standby Cloudflare tunnels, monotonic `connEpoch` barriers that drop late frames from stale sockets, sequence-based session resume across Wi-Fi / 5G handoffs, and offline-queued new-conversation creation.
- **Zero-Credential Two-Phase Discovery**: Clients never spray access tokens across candidate endpoints. Phase 1 probes `GET /ping` with `credentials: 'omit'` to verify `host_id`, then authenticates only to the winning verified host via short-lived one-time pairing codes (`?pair=`) into `HttpOnly` session cookies.

---

## Core Capabilities

| Area | Highlights |
| :--- | :--- |
| **Multi-Agent Cockpit** (`src/stayy/agents/`) | Unified live sync for **Antigravity IDE**, **OpenAI Codex**, **`agy` CLI**, **DeepSeek Harness (`dsh`)**, **WorkBuddy**, **GitHub Copilot CLI**, and OpenAI-compatible local/cloud endpoints (**Ollama**, **DeepSeek API**, **Doubao Ark** via `agents.local.json`). Default read-only safety (`STAYY_ALLOW_AGENT_WRITE=false`). |
| **Precision Remote Control** | `STF1` WebSocket binary desktop streaming with adaptive quality (`high` / `balanced` / `eco`) driven by real-time `P50/P95` latency telemetry, multi-monitor & window switching, `3.2×` optical loupe, virtual trackpad, and 1-tap screenshot-to-AI attachment. |
| **Workspace Cockpit** | Safe-by-default file explorer, full-repo search with `path:L1-L2` line quoting, Git diff & commit inspection, **Tier 1** whitelisted Task Runner (Win32 Job Object tree kill), **Tier 2** hook-isolated Git writes (`--no-verify`, empty `core.hooksPath`), and **Tier 3** opt-in ConPTY/POSIX PTY terminal. |
| **Hardened Security Model** | Strict CSP (`script-src 'self'`), `sandbox=""` Canvas preview iframe, CSWSH WebSocket `Origin` validation, isolated `127.0.0.1` loopback `/admin/*` control plane with per-device revocation (`4001`) and 1-click key rotation, SSRF-hardened lock-screen alerts (Bark / ntfy / Telegram / Feishu / WeCom), and explicit voice cloud-STT consent gate. |
| **Cross-Platform Hosts** | **Windows 10 / 11** glassmorphic desktop console + Win32 native tray (`python -m stayy.launcher`) and **Linux Headless** gateway (`python -m stayy.main --headless`). |

---

## Architecture & Security Boundaries

```mermaid
flowchart LR
    Phone["Mobile / Desktop PWA\n(Vite 6 + TypeScript V2\nStrict CSP · sandbox=''\nHttpOnly Cookie)"]

    subgraph Discovery["Phase 1: Zero-Credential Discovery"]
        Ping["GET /ping (credentials: omit)\nVerify host_id & rank transport"]
    end

    subgraph Transport["Resilient Transport Layer"]
        LAN["LAN / Tailscale Serve (.ts.net)"]
        HA["Active + Standby\nCloudflare Tunnels"]
    end

    subgraph Host["Local Host Workstation (Default Port :8766)"]
        GW["Stayy Gateway (WebPwaServer)\nCSWSH Origin Check · Epoch Guard\nSTF1 Binary Stream · Seq Resume"]
        Admin["Isolated Control Plane\n127.0.0.1:<ephemeral>\n.runtime/admin.json (Current-User ACL)\n/admin/pair · /admin/revoke"]
        Agents["Multi-Agent Adapters\nAntigravity · Codex · CLI · OpenAI API"]
        WS["Workspace Cockpit\nFiles · Search · Git · Tasks · PTY"]
        Desk["Precision Desktop\nGDI+ Capture · 3.2× Loupe · Input"]
    end

    Phone --> Ping
    Ping --> LAN
    Ping --> HA
    LAN --> GW
    HA --> GW
    GW --> Agents
    GW --> WS
    GW --> Desk
    Admin -. "Local Desktop Hub Only\n(Never Exposed Externally)" .- GW
```

---

## Quick Start

### Windows 10 / 11 (Desktop Console + Full Remote Control)

```powershell
git clone https://github.com/wwd177/stayy.git
cd stayy
uv sync --locked
.\.venv\Scripts\python.exe -X utf8 -m stayy.setup_wizard --non-interactive --with-tunnel --create-shortcut --doctor --json
```

Launch the desktop glassmorphic console (or double-click **`Stayy.lnk`** on your Desktop) and scan the **one-time pairing QR code** from your phone:

```powershell
.\.venv\Scripts\pythonw.exe -X utf8 -m stayy.launcher
```

> Prefer the automated Windows installer? Run `powershell -ExecutionPolicy Bypass -File .\scripts\install_windows.ps1`.
> Deploying with an AI coding agent? Follow [INSTALL_FOR_AI.md](INSTALL_FOR_AI.md).

### Linux Headless (Remote AI Coding, Git, Tasks & PTY)

```bash
git clone https://github.com/wwd177/stayy.git
cd stayy
bash ./scripts/install_linux_headless.sh
./.venv/bin/python -X utf8 -u -m stayy.main --headless
```

---

## Connection Modes

| Mode | Best For | Zero External Infra? | Setup |
| :--- | :--- | :---: | :--- |
| **Same Wi-Fi LAN** | Instant local use at home / office | Yes | Works out of the box on port `8766` |
| **Tailscale Serve (`.ts.net`)** | Private zero-trust HTTPS from anywhere | Yes (your tailnet) | Set `PUBLIC_BASE_URL` or auto-detected via Tailscale |
| **Cloudflare Tunnel (Named / Quick)** | Cellular 5G access with dual-tunnel HA | Optional | Managed automatically in `stayy.launcher` |
| **Self-Hosted GitHub Pages Beacon** | Fixed iOS Home Screen PWA entry URL | Opt-in (`false` by default) | Enable `BEACON_ENABLED=true` on your own repo |

---

## Verification & Engineering Gates

Stayy ships with deterministic backend, frontend, and browser E2E verification suites enforced by cross-platform CI (`frontend-ci`, `backend-windows`, `backend-linux-headless`):

```powershell
# Backend (189 tests: security gates, protocol, HA failover, platform adapters)
uv lock --check
.\.venv\Scripts\python.exe -X utf8 -m compileall -q src tests
.\.venv\Scripts\pytest.exe -q

# Frontend (TypeScript strict check, 74 Vitest unit tests, Vite V2 bundle, 21 Playwright E2E)
cd frontend
npm ci
npm run typecheck
npx vitest run --maxWorkers=2 --testTimeout=20000
npm run build
npx playwright test
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for architecture layout and PR guidelines, and [SECURITY.md](SECURITY.md) for threat model and vulnerability reporting.

---

## License

Released under the [MIT License](LICENSE).

<sub>The pre-v1.0 monolithic archive snapshot is preserved immutably at tag [`archive/v3.3-monolith`](https://github.com/wwd177/stayy/releases/tag/archive/v3.3-monolith).</sub>
