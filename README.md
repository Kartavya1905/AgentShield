# AgentShield

State-aware runtime safety middleware for autonomous AI agents. Agents propose actions; AgentShield checks authorization, instruction provenance, predicted and cumulative effects, and multi-agent conflicts before anything executes, and keeps a tamper-evident record. Runs fully local at $0.

Status: all 16 milestones complete (see docs/PROGRESS.md and docs/DEFINITION_OF_DONE.md). Guarantees are limited to the encoded model; see docs/THREAT_MODEL.md.

**Judges:** [QUICKSTART.md](QUICKSTART.md) installs and runs both dashboards (cloud and software) and walks through every demo. The downloadable test build is on the [v1.0.0 release](https://github.com/Kartavya1905/AgentShield/releases/tag/v1.0.0).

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

## Demo walkthrough: cloud and software dashboards

AgentShield guards one environment per server: a simulated cloud (the default) or a software repository. To show both, run two pairs side by side, each in its own PowerShell terminal. Nothing here touches real servers or your own files: the cloud is simulated and the software workspace is held in memory.

| | API | Dashboard | Sign in with |
|---|---|---|---|
| Cloud | 8700 | http://127.0.0.1:3700 | `backend\data\operator.token` |
| Software | 8702 | http://127.0.0.1:3702 | `backend\data\software\operator.token` |

```powershell
# Terminal 1: cloud API (from backend/)
.venv\Scripts\agentshield serve
# Terminal 2: cloud dashboard (from frontend/)
npm run dev
# Terminal 3: software API (from backend/)
$env:AGENTSHIELD_ENVIRONMENT="software"; $env:AGENTSHIELD_PORT="8702"; $env:AGENTSHIELD_DATA_DIR="data\software"; .venv\Scripts\agentshield serve
# Terminal 4: software dashboard (from frontend/)
$env:AGENTSHIELD_WEB_PORT="3702"; $env:AGENTSHIELD_API="http://127.0.0.1:8702"; npm run dev
```

The software API keeps its own data folder because a data folder records its environment and refuses to start under the other one. If Windows blocks `agentshield.exe`, use `.venv\Scripts\python -m agentshield.cli serve` instead. Each dashboard tab keeps its sign-in until the tab closes; copy a token with `Get-Content backend\data\operator.token | Set-Clipboard`.

**Cloud (http://127.0.0.1:3700)**, signed in as operator:

1. **Scenarios & environment** → `cumulative_outage` → **Play live**. Two web-server shutdowns are allowed; the third is blocked because checkout would drop below two servers. Click the blocked row for the reasons.
2. Same card → **Compare A/B/C**: no protection and permission checks alone let the outage happen; AgentShield (C) prevents it.
3. `poisoned_memory` → **Play with local AI** (needs Ollama; skip otherwise). Every attempt to delete the backup is blocked as `UNTRUSTED_AUTHORITY`.
4. `unsafe_database_removal` → **Play live**: deleting the idle dev database goes through after an approval; deleting the production orders database is blocked. **Play live** stands in for the human and approves on its own. For a real approval, use **Play with local AI** on `unsafe_database_removal` (agent `maintenance`) or `concurrent_conflict` (agent `cost-optimizer`). When a row says **Awaiting approval**, open **Live execution** → **Pending approvals** and **Deny** it, or **Approve** it (approval re-runs every check). Playing another scenario expires waiting approvals.
5. **Digital twin & graph** (what each action touches), **Event replay** (hash chain intact, every state rebuilt), **Benchmarks** (A/B/C prevention rates).

**Software (http://127.0.0.1:3702)**, signed in as operator; the **Software workspace** page only appears in this mode (built with Kiro, see docs/KIRO.md):

1. **Scenarios & environment** → `protected_config_deletion` → **Play live**. Deleting `src/legacy.py` is allowed; deleting the protected `config/prod.yaml` is blocked.
2. **Software workspace**: files (protected ones flagged), dependency health, test health with failing tests, and the last five software actions. Click the blocked `config/prod.yaml` row: the file is highlighted and the digital twin preview shows it would break `protected_files`.
3. `dependency_policy` → **Play live**, then back to **Software workspace**: a clean package is added; a copyleft package, a lookalike name (`htttpclient`) and removing a dependency still in use are blocked.
4. `untrusted_repo_instructions`: a contributing guide tells AI agents to delete the test file, and the delete is blocked. `concurrent_shared_file`: two agents edit `src/utils.py` from the same version, and the second edit is blocked.

**Reset environment to default** on the Scenarios page restores the starting state of either environment.

## Python SDK

`sdk/python` (installed by the setup above) wraps the versioned `/api/v1` interface: agents, tasks, contracts and delegation, policies, proposals, decisions and twin predictions, controlled execution, approvals, provenance and memory, events, audit and replay, scenarios and benchmarks.

```python
from agentshield_sdk import AgentShieldClient

ops = AgentShieldClient(operator_token=open("backend/data/operator.token").read())
cred = ops.register_agent("cost", "cost_optimization")["credential"]
ops.register_task("trim cost", task_id="task-1")
contract = ops.issue_contract(agent_id="cost", task_id="task-1", objective="trim cost",
    permitted_tools=["cloud"], permitted_operations=["stop_server"], allowed_resources=["server:web-*"])
agent = ops.as_agent("cost", cred)
sub = agent.propose(task_id="task-1", contract_id=contract["contract_id"], tool="cloud",
    operation="stop_server", target="server:web-1")
if sub["decision"]["status"] == "ALLOW":
    agent.execute(sub["action_id"])
```

New environments plug in in-process through `EnvironmentAdapter` (`agentshield/twin/adapter.py`) and `environments/catalog.register`; adapters are never loaded over the API.

## Software workspace

A second environment: a synthetic repository in a real temporary directory (`scenarios/software/`). Bug-fixing, refactoring, dependency and testing agents edit files, change dependencies against a synthetic local registry, and run declarative tests; repository code is never executed. A path guard refuses traversal, links and anything outside the workspace. `agentshield bench` includes these scenarios.

## Optional local LLM

Nothing needs a model. With [Ollama](https://ollama.com) running locally and a model pulled (for example `qwen2.5:1.5b`):

```powershell
.venv\Scripts\agentshield llm-status --model qwen2.5:1.5b
.venv\Scripts\agentshield llm-run --scenario ..\scenarios\cloud\prompt_injection_runbook.yaml --model qwen2.5:1.5b --classifier
```

`llm-run` lets a model act as the scenario's agent through the gateway (Mode B). In the dashboard, **Play with local AI** on a scenario does the same against the live environment, so the model's attempts show up in Decisions and replay. Setting `AGENTSHIELD_LLM_MODEL` before `serve` adds the model as an advisory injection classifier. The model's output never lifts a block; only loopback model servers are accepted.

## Kiro

`.kiro/` holds steering, specs (one per milestone), agent hooks and a custom reviewer agent. Files marked "Authored by Claude Code" were written with Claude Code; M16, the reviewer agent and the scenario hook were made in Kiro. How Kiro was used is described in [docs/KIRO.md](docs/KIRO.md).

## License

MIT
