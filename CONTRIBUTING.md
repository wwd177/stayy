# Contributing to Stayy

Thank you for your interest in contributing to **Stayy**! This guide covers our architecture, local development workflow, and mandatory verification gates.

## Architecture Overview

```text
stayy/
├── src/stayy/
│   ├── main.py                # Headless gateway entrypoint (Windows & Linux)
│   ├── launcher.py            # Windows 11 glassmorphic desktop console & tray host
│   ├── launcher_platform.py   # Win32 DWM/DPI/KeepAwake/mutex/firewall & gateway probes
│   ├── launcher_tunnels.py    # Dual-tunnel HA & GitHub Pages encrypted beacon mixin
│   ├── auth.py                # Pairing codes, HttpOnly cookies, ACL & secret-safe storage
│   ├── web_pwa.py             # WebSocket & HTTP gateway coordinator
│   ├── server/                # Protocol handlers (HTTP, WS, chat, desktop, workspace, files)
│   ├── agents/                # Multi-agent adapters (Antigravity, Codex, Claude Code, etc.)
│   ├── desktop_tools.py       # Screen capture, Win32 input, clipboard, window switching
│   ├── desktop_stream.py      # STF1 binary desktop streaming protocol
│   ├── workspace_fs.py        # Safe workspace browser, search & read-only Git inspection
│   ├── ide_uia.py             # Antigravity IDE UIA & Codex CLI discovery
│   ├── static_v2/             # Prebuilt Vite V2 production bundle (served by default)
│   └── ...
├── frontend/                  # TypeScript + Vite V2 PWA source, Vitest unit & Playwright E2E
├── tests/                     # Python pytest suite (security gates, protocol, HA, platform)
├── scripts/                   # Windows / Linux installers & PyInstaller bundle builder
└── docs/                      # Architecture notes, media & verification checklists
```

## Development Setup

### Prerequisites

- **Python 3.11+** (3.12 recommended) and [`uv`](https://docs.astral.sh/uv/)
- **Node.js 22+** and `npm`

### Install Dependencies

```bash
# Backend (locked environment with dev tools)
uv sync --locked

# Frontend
cd frontend
npm ci
```

## Running Locally

```bash
# Headless gateway (Windows or Linux)
uv run python -X utf8 -u -m stayy.main

# Windows desktop glassmorphic launcher
uv run python -X utf8 -m stayy.launcher

# Rebuild production frontend bundle into src/stayy/static_v2/
cd frontend && npm run build
```

> **Note**: When modifying files under `frontend/`, remember to run `npm run build` so `src/stayy/static_v2/` stays in sync for Python runtime and tests.

## Mandatory Verification Gates

All pull requests must pass the full backend and frontend verification suites without skipped or stubbed assertions:

```bash
# Backend checks
uv lock --check
uv run python -X utf8 -m compileall -q src tests
uv run pytest -q

# Frontend checks
cd frontend
npm run typecheck
npx vitest run --maxWorkers=2 --testTimeout=20000
npm run build
npx playwright test
```

## Pull Request Guidelines

1. **Keep changes focused**: Follow Conventional Commits (`feat:`, `fix:`, `refactor:`, `docs:`, `test:`, `chore:`).
2. **Never weaken security boundaries**: Do not bypass `test_security_gates.py`, relax CSP/sandbox rules, or enable privileged features by default.
3. **Zero personal paths or secrets**: Never commit `.env`, `.runtime/`, machine-specific absolute paths, or tokens.
4. **Add behavior tests**: Every bug fix or new capability should include a deterministic regression test proving both the happy path and edge/failure paths.
