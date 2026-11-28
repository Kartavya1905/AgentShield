---
inclusion: always
---
> Authored by Claude Code, not generated in Kiro.

# Tech and $0 rules

- Python 3.12, FastAPI, Pydantic v2, stdlib sqlite3 (WAL), cryptography, PyYAML (`safe_load` only), NetworkX. Optional: z3-solver, Ollama with an open-weight model.
- Frontend: React + TypeScript + Vite, Tailwind, React Flow, Recharts. SSE for live updates.
- Tests: pytest, Hypothesis, Vitest, Playwright.
- $0 at runtime: no paid APIs, cloud, databases, auth, trials, or services that need payment details. Everything runs offline after install. Deterministic mode needs no LLM, GPU, key, or network.
- No Redis, Kafka, Postgres, Kubernetes, ORMs, LangChain/LangGraph unless a measured need is recorded in docs/DECISIONS.md.
- Commands (from `backend/`): `.venv\Scripts\python -m pytest`, `.venv\Scripts\python -m ruff check .`, `.venv\Scripts\agentshield serve` (port 8700). Frontend dev port 3700.
