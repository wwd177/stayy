# Security Policy

Stayy is a **local-first** AI coding cockpit and precision remote control hub designed to run on your own workstation. Security boundaries are treated as first-class engineering requirements, enforced by automated security gates (`tests/test_security_gates.py`, `tests/test_v03_features.py`, and Playwright E2E CSP assertions).

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.x` (`main`) | Yes |
| `< 1.0` (`archive/v3.3-monolith`) | No (archived snapshot) |

## Default Security Posture (Safe-by-Default)

Out of the box, Stayy ships with conservative defaults:

- **Zero-Credential Two-Phase Pairing**: Mobile devices pair via short-lived one-time pairing codes (`?pair=`) exchanged over `POST /auth/pair` into `HttpOnly`, `SameSite=Lax` session cookies. Master access tokens are never placed in media URLs (`?token=`) or Web Manifests.
- **Strict Per-Device Session Revocation**: Each paired phone receives an independent device session (`sid`) that can be revoked individually (`4001`) from the desktop hub without interrupting other devices.
- **CSWSH & Origin Defense**: Cookie-authenticated WebSocket upgrades strictly validate the `Origin` header and reject cross-origin requests.
- **Strict CSP & Sandboxed Preview**: The V2 PWA enforces a restrictive Content Security Policy and renders untrusted HTML/SVG previews inside a locked `sandbox=""` iframe.
- **Opt-In Privileged Capabilities**:
  - `REMOTE_DESKTOP_ENABLED=false` (desktop mouse/keyboard/loupe control disabled by default)
  - `REMOTE_CLIPBOARD_ENABLED=false` (clipboard sync disabled by default)
  - `AGY_DANGEROUSLY_SKIP_PERMISSIONS=false` (agent approval prompts enforced)
  - `REMOTE_TASKS_ENABLED=false`, `REMOTE_GIT_WRITE_ENABLED=false`, `REMOTE_TERMINAL_ENABLED=false` (workspace actions default to read-only)
  - `BEACON_ENABLED=false` (no external GitHub Pages beacon publishing unless explicitly enabled)
- **Workspace & Secret Boundary**: File inspection, Git views, uploads, and media delivery enforce canonical path traversal checks and block sensitive files (`.env`, private keys, credentials) as well as symlink/junction escapes.
- **Voice Privacy Gate**: Cloud STT is disabled until explicitly consented by the user and can be revoked in one click; local `speechSynthesis` stays on-device.

## Threat Model Scope

Stayy assumes:
1. You control the host workstation where Stayy runs.
2. You keep `.env`, `.runtime/`, and pairing QR codes private.
3. Remote exposure uses either your private LAN/Tailscale network or an authenticated HTTPS tunnel (Cloudflare Named/Quick Tunnel).

Never commit `.env`, `.runtime/`, `memory/`, or local tunnel credentials to Git.

## Reporting a Vulnerability

If you discover a security vulnerability, **please do not open a public GitHub Issue**.

1. Use **GitHub Private Vulnerability Reporting** on this repository (`Security` -> `Advisories` -> `Report a vulnerability`), or contact the maintainer privately via GitHub profile channels.
2. Include:
   - Affected version / commit SHA
   - Steps to reproduce or minimal PoC
   - Impact assessment and suggested remediation (if any)

### Response Expectations

- **Acknowledgement**: within 72 hours.
- **Triage & Fix Plan**: within 7 days for confirmed High/Critical issues.
- **Disclosure**: coordinated disclosure after a patched release and regression test are merged.
