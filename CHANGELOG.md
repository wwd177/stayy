# Changelog

All notable changes to **Stayy** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-12

First public open-source milestone release of **Stayy** — a hardened, local-first mobile cockpit for AI coding agents and precision PC remote control.

### Added
- **Multi-Agent Mobile Cockpit (`src/stayy/agents/`)**: Unified mobile interface supporting Antigravity IDE/CLI, OpenAI Codex, Claude Code, and local desktop AI agent handoff with streaming Markdown, syntax highlighting, collapsible reasoning chains, and live session switching.
- **Precision PC Remote Control**: High-FPS `STF1` binary desktop streaming, `3.2×` optical loupe magnifier for pinpoint taps on small UI targets, virtual trackpad mode, developer shortcut bar (`Ctrl+Shift+P`, `Ctrl+S`, `Home`/`End`, etc.), multi-monitor and window switching, and one-tap screenshot-to-AI attachment.
- **Dual-Tunnel High Availability & Resilient Reconnection**: Active-standby Cloudflare tunnel failover, two-phase zero-credential pairing (`?pair=` -> `HttpOnly` cookie), per-device session revocation (`4001`), epoch-guarded WebSocket reconnection, sequence-based session resume, and offline-queued new-conversation creation.
- **Workspace Cockpit**: Safe-by-default workspace file browser, full-repo search with line-range code quoting, Git diff/commit inspection with opt-in controlled write actions, whitelisted task runner, and opt-in PTY terminal access.
- **Cross-Platform CI & OSS Governance**: 3-job GitHub Actions CI (`frontend-ci`, `backend-windows`, `backend-linux-headless`), `SECURITY.md`, `CONTRIBUTING.md`, Issue/PR templates, and bilingual documentation (`README.md` / `README.zh-CN.md`).

### Changed
- **Promoted Vite + TypeScript V2 PWA to Sole Default Frontend**: Built directly into `src/stayy/static_v2/` with strict CSP, `sandbox=""` Canvas isolation, and Service Worker cache-version coordination; retired the legacy ~10,000-line single-file V1 shell (`src/stayy/static/index.html`).
- **Modularized Core Architecture**: Split monolithic `desktop_tools.py` and `launcher.py` into focused, maintainable modules (`workspace_fs.py`, `ide_uia.py`, `launcher_platform.py`, `launcher_tunnels.py`) while preserving full backward-compatible re-exports.
- **Decoupled Core Repository**: Extracted experimental bundled plugins (`Super Teams` and `Space Cleaner`) out of the core repository to keep Stayy lean, auditable, and laser-focused.

### Historical Archive
- The pre-refactor monolith snapshot is preserved immutably under the Git tag [`archive/v3.3-monolith`](https://github.com/wwd177/stayy/releases/tag/archive/v3.3-monolith).
