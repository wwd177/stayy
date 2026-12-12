# INSTALL_FOR_AI.md — AI Agent Automated Setup Guide for Stayy (v1.0.0)

If you are an AI coding agent deploying **Stayy** on a user's workstation, follow these deterministic, security-first steps.

> **Platform Scope**:
> - **Windows 10 / 11**: Full feature set — Antigravity IDE / Codex live sync, `STF1` binary desktop streaming + `3.2×` optical loupe & virtual trackpad, Win32 native tray, glassmorphic desktop launcher, and `Stayy.lnk` desktop shortcut.
> - **Linux Headless**: Supported via `--headless` (`scripts/install_linux_headless.sh`) for remote AI coding, workspace inspection, whitelisted tasks, controlled Git operations, and opt-in POSIX PTY access.

---

## Step 1: Verify At Least One Local AI Backend Exists

Stayy works with any of the following backends (auto-checked by `stayy.setup_wizard --doctor`):
- **Google Antigravity IDE** (`%LOCALAPPDATA%\Programs\Antigravity\Antigravity.exe` or `~/.gemini/antigravity`)
- **OpenAI Codex Desktop / CLI** (`codex` or `~/.codex`)
- **Antigravity CLI** (`agy`)
- **Additional Adapters (`src/stayy/agents/`)**: DeepSeek Harness (`dsh`), WorkBuddy (`workbuddy`), GitHub Copilot CLI (`copilot`), or OpenAI-compatible local/cloud endpoints via `agents.local.json`.

---

## Step 2: Create Isolated Environment & Install Locked Dependencies

**Windows (recommended — `uv` locked install):**
```powershell
uv sync --locked
```

*(Fallback without `uv`: `python -m venv .venv` and `.\.venv\Scripts\pip install -e ".[dev]"`)*

**Linux Headless:**
```bash
bash ./scripts/install_linux_headless.sh
```

> **Note**: Production Vite V2 frontend assets are prebuilt under `src/stayy/static_v2/` and served by default. Only run `cd frontend && npm ci && npm run build` if you modify TypeScript/CSS files under `frontend/`.

---

## Step 3: Initialize `.env`, Optional Tunnel Binary & Shortcut

**Windows:**
```powershell
.\.venv\Scripts\python.exe -X utf8 -m stayy.setup_wizard --non-interactive --with-tunnel --create-shortcut --doctor --json
```

Security & Configuration Defaults:
- Default port: **`8766`**.
- Safe-by-default toggles (all default `false`): `AGY_DANGEROUSLY_SKIP_PERMISSIONS`, `STAYY_ALLOW_AGENT_WRITE`, `REMOTE_DESKTOP_ENABLED`, `REMOTE_CLIPBOARD_ENABLED`, `REMOTE_TASK_RUNNER_ENABLED`, `REMOTE_GIT_WRITE_ENABLED`, `REMOTE_TERMINAL_ENABLED`, and `BEACON_ENABLED`.
- Do **not** enable `BEACON_ENABLED` unless the user explicitly configures their own GitHub Pages repository.
- Confirm `"ok": true` and `"v2_dist_ready": true` in the redacted JSON doctor output. Never print `.env` secrets or raw tokens.

---

## Step 4: Verify Security Gates & Behavior Suites

```powershell
uv lock --check
.\.venv\Scripts\python.exe -X utf8 -m compileall -q src tests
.\.venv\Scripts\pytest.exe -q
```

If frontend files were edited, also run:
```powershell
cd frontend
npm run typecheck
npx vitest run --maxWorkers=2 --testTimeout=20000
npm run build
```

---

## Step 5: Launch Stayy

- **Windows Desktop Console (Recommended)**:
  ```powershell
  Start-Process -FilePath ".\.venv\Scripts\pythonw.exe" -ArgumentList "-X utf8 -m stayy.launcher" -WorkingDirectory (Get-Location)
  ```
- **Headless Gateway (Windows or Linux)**:
  ```bash
  ./.venv/bin/python -X utf8 -u -m stayy.main --headless
  ```

Finally, instruct the user to scan the **one-time pairing QR code** displayed in the **Stayy** desktop window from their phone.
