## Summary

<!-- Briefly explain what this PR changes and why. -->

## Type of Change

- [ ] Bug fix (non-breaking change fixing an issue)
- [ ] New feature (non-breaking change adding capability)
- [ ] Refactoring / architecture cleanup
- [ ] Documentation / CI / tooling

## Verification Evidence

Please list the commands run and their results:

- [ ] `uv lock --check`
- [ ] `uv run python -X utf8 -m compileall -q src tests`
- [ ] `uv run pytest -q`
- [ ] `cd frontend && npm run typecheck`
- [ ] `cd frontend && npx vitest run --maxWorkers=2 --testTimeout=20000`
- [ ] `cd frontend && npm run build` (and synced `src/stayy/static_v2/` if frontend changed)
- [ ] `cd frontend && npx playwright test` (for UI / WebSocket / security changes)

## Security & Hygiene Checklist

- [ ] No secrets, `.env`, `.runtime/`, or machine-specific hardcoded paths introduced
- [ ] All privileged capabilities remain opt-in (`false` by default)
- [ ] Security gates (`tests/test_security_gates.py`) and CSP/sandbox assertions remain intact
