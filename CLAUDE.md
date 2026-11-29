# AgentShield: Claude Code instructions

Runtime safety middleware for AI agents (Kiroween 2026, Frankenstein). Plan: docs/ROADMAP.md. Status: docs/PROGRESS.md. Decisions: docs/DECISIONS.md. Threat model: docs/THREAT_MODEL.md. Read only the sections you need; update incrementally.

## Commands (Windows, from `backend/`)
- Setup: `py -3.12 -m venv .venv` then `.venv\Scripts\python -m pip install -e ".[dev]"`
- Test: `.venv\Scripts\python -m pytest` (run targeted tests first)
- Lint: `.venv\Scripts\python -m ruff check .` and `.venv\Scripts\python -m ruff format .`
- Serve: `.venv\Scripts\agentshield serve` (127.0.0.1:8700). Frontend port: 3700.
- Setup also needs the SDK: `.venv\Scripts\python -m pip install -e ..\sdk\python`
- Benchmark: `.venv\Scripts\agentshield bench --seed 42` (writes benchmarks/results/latest)
- Frontend (from `frontend/`, Node from `C:\Program Files\nodejs`): `npm install`, `npm run dev` (port 3700), `npm test`, `npm run typecheck`, `$env:PW_CHANNEL="msedge"; npm run e2e` (starts its own servers on 8701/3701)
- Optional LLM (needs local Ollama): `.venv\Scripts\agentshield llm-status`, `llm-run --scenario <yaml> --model qwen2.5:1.5b`; live test: `$env:AGENTSHIELD_LIVE_LLM="1"` then pytest `-k live`
- Demo data: start the API, then `backend\.venv\Scripts\python scripts\seed_demo.py` from the repo root

## Rules
- $0 only: free, local, open-source. Deterministic mode must work with no LLM, GPU, key or network.
- One milestone at a time; stop for approval between milestones. Milestone reports under 150 words.
- Minimize tokens: targeted reads and edits, no code in chat, no unrequested features.
- Security rules in `.kiro/steering/security.md` are non-negotiable. Never weaken tests.
- Never gitignore `.kiro/`. Files Claude Code writes under `.kiro/` start with "Authored by Claude Code". Never fabricate Kiro activity.
- Core packages never import `environments/`.
- Commits: repo-local email is the GitHub noreply address; commit or push only when asked.
