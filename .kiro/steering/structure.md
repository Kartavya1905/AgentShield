---
inclusion: always
---
> Authored by Claude Code, not generated in Kiro.

# Structure

- `backend/agentshield/core`: schemas, canonical JSON, ids, db, config. Imports nothing else from the package.
- Safety modules (`gateway, passport, immune, sentinel, sync, decision, execution, blackbox, state, twin, policy`) import only `core` and interfaces.
- `backend/agentshield/environments/<env>/`: all environment-specific logic (ActionSpecs, adapter, simulator). Core never imports it.
- `backend/tests/{unit,integration,property,adversarial}`; `frontend/e2e` for Playwright.
- `policies/` and `scenarios/` hold YAML data, not code.
- Context files: CLAUDE.md, docs/ROADMAP.md, docs/PROGRESS.md, docs/DECISIONS.md.
