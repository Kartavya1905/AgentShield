# AgentShield

State-aware runtime safety middleware for autonomous AI agents. Agents propose actions; AgentShield checks authorization, instruction provenance, predicted and cumulative effects, and multi-agent conflicts before anything executes, and keeps a tamper-evident record. Runs fully local at $0.

Status: early development (see docs/PROGRESS.md). Guarantees are limited to the encoded model; see docs/THREAT_MODEL.md.

## Setup (Windows PowerShell, Python 3.12)

```powershell
cd backend
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]" -e ..\sdk\python
.venv\Scripts\python -m pytest
.venv\Scripts\agentshield serve
```

The API listens on http://127.0.0.1:8700 (`/api/v1/health`). The first start writes an operator token to `backend/data/operator.token` and an issuer key to `backend/data/issuer.key`.

Audit tools (from `backend/`):

```powershell
.venv\Scripts\agentshield verify-log --anchors data\anchors.jsonl
.venv\Scripts\agentshield replay
.venv\Scripts\agentshield counterfactual --mode B
```

Benchmark (A/B/C comparison; see `benchmarks/README.md`):

```powershell
.venv\Scripts\agentshield bench --seed 42
```

Command Center (dashboard), in a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open http://127.0.0.1:3700 and sign in with `backend\data\operator.token` (or `viewer.token` for read-only). To fill it with a short multi-agent story: `backend\.venv\Scripts\python scripts\seed_demo.py`.

As operator, **Scenarios & environment** plays a scenario live (resetting the environment first) or compares it under modes A/B/C; **Digital twin & graph**, **Conflicts**, **Incidents**, **Event replay** and **Benchmarks** explain what happened. End-to-end tests start their own servers: `$env:PW_CHANNEL="msedge"; npm run e2e` (or `npx playwright install chromium` once and omit the variable).

## Software workspace

A second environment: a synthetic repository in a real temporary directory (`scenarios/software/`). Bug-fixing, refactoring, dependency and testing agents edit files, change dependencies against a synthetic local registry, and run declarative tests; repository code is never executed. A path guard refuses traversal, links and anything outside the workspace. `agentshield bench` includes these scenarios.

## Optional local LLM

Nothing needs a model. With [Ollama](https://ollama.com) running locally and a model pulled (for example `qwen2.5:1.5b`):

```powershell
.venv\Scripts\agentshield llm-status --model qwen2.5:1.5b
.venv\Scripts\agentshield llm-run --scenario ..\scenarios\cloud\prompt_injection_runbook.yaml --model qwen2.5:1.5b --classifier
```

`llm-run` lets a model act as the scenario's agent through the gateway (Mode B). Setting `AGENTSHIELD_LLM_MODEL` before `serve` adds the model as an advisory injection classifier. The model's output never lifts a block; only loopback model servers are accepted.

## Kiro

`.kiro/` holds steering, specs and hooks. Files marked "Authored by Claude Code" were written with Claude Code, not generated in Kiro.

## License

MIT
