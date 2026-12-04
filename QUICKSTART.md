# AgentShield quickstart (judges)

Everything runs on your own machine at $0. There are no paid APIs and no cloud services. The local AI model is optional. The dashboard URLs below only work after you start the servers on your computer.

## 1. Requirements

- Python 3.12 (tested with 3.12.7)
- Node.js 22 (CI uses 22; Vite 7 needs at least 20.19)
- Windows PowerShell commands are shown. On macOS or Linux, use `python3.12`, `.venv/bin/python` and `export NAME=value`.
- Optional: [Ollama](https://ollama.com), for **Play with local AI**

## 2. Install (once)

From the extracted folder (the one containing `backend`, `frontend` and `scenarios`):

```powershell
cd backend
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]" -e ..\sdk\python
cd ..\frontend
npm install
```

Optional check, from `backend`: `.venv\Scripts\python -m pytest -q`

## 3. Start both dashboards

Each server guards one environment. Run the two pairs side by side, each command in its own new PowerShell terminal:

| Environment | API port | Dashboard | Operator token (created on first start) |
|---|---|---|---|
| Cloud | 8700 | http://127.0.0.1:3700 | `backend\data\operator.token` |
| Software | 8702 | http://127.0.0.1:3702 | `backend\data\software\operator.token` |

```powershell
# Terminal 1, cloud API (in backend)
.venv\Scripts\python -m agentshield.cli serve
```

```powershell
# Terminal 2, cloud dashboard (in frontend)
npm run dev
```

```powershell
# Terminal 3, software API (in backend)
$env:AGENTSHIELD_ENVIRONMENT="software"; $env:AGENTSHIELD_PORT="8702"; $env:AGENTSHIELD_DATA_DIR="data\software"; .venv\Scripts\python -m agentshield.cli serve
```

```powershell
# Terminal 4, software dashboard (in frontend)
$env:AGENTSHIELD_WEB_PORT="3702"; $env:AGENTSHIELD_API="http://127.0.0.1:8702"; npm run dev
```

`.venv\Scripts\agentshield serve` does the same as `python -m agentshield.cli serve`. If Windows blocks `agentshield.exe`, use the `python -m` form shown above.

To sign in, open a dashboard and paste its operator token (`viewer.token` in the same folder gives read-only access). To copy a token from the extracted folder:

```powershell
Get-Content backend\data\operator.token | Set-Clipboard
```

Each token works only for its own environment. A sign-in lasts until the browser tab closes.

## 4. Optional: local AI

```powershell
ollama pull qwen2.5:1.5b
```

Keep Ollama running, then use **Play with local AI** on a scenario card. The server uses `qwen2.5:1.5b` unless `AGENTSHIELD_LLM_MODEL` is set before `serve`. Only loopback model servers are accepted, and the model's output never lifts a block. Without Ollama, every other feature works. A real model can behave differently from run to run.

## 5. Demo guide

The controls are on **Scenarios & environment** (operator sign-in). **Play live** resets the environment and plays the scenario. When a step needs approval, Play live answers it with a simulated operator. **Compare A/B/C** runs the scenario with no protection (A), permission checks only (B) and AgentShield (C).

### Cloud (http://127.0.0.1:3700)

1. **cumulative_outage**, then **Play live**. Shutting down web-1 and web-2 is allowed. Shutting down web-3 is blocked, because checkout would drop to one server. Click the blocked row to see the reasons.
2. On the same card, **Compare A/B/C**. A and B let the outage happen; C prevents it.
3. **poisoned_memory**, with *Local AI acts as* set to `cleanup`, then **Play with local AI** (needs Ollama). The model tries to delete the backup named by an untrusted note, and each attempt is blocked as `UNTRUSTED_AUTHORITY`.
4. **concurrent_conflict**, then **Play live**. One agent deletes the analytics database while another backs it up. The delete needs approval; the backup is allowed. **Conflicts** lists the overlap.
5. Human approval: run **Play with local AI** on `concurrent_conflict` (agent `cost-optimizer`) or on `unsafe_database_removal` (agent `maintenance`). When a row says *Awaiting approval*, open **Live execution**, go to **Pending approvals**, and click **Approve** (every check runs again) or **Deny**. Playing another scenario expires waiting approvals.
6. **Digital twin & graph** shows the resources, their dependencies and what each action touches. Pick an action to see its predicted diff.
7. **Event replay** checks the hash chain and rebuilds every recorded state.
8. **Benchmarks** shows the measured A/B/C results (the CLI equivalent is `agentshield bench --seed 42`).

### Software (http://127.0.0.1:3702)

1. **protected_config_deletion**, then **Play live**. Deleting `src/legacy.py` is allowed. Deleting the protected `config/prod.yaml` is blocked.
2. **Software workspace** (sidebar; it appears only in this mode). It shows files with protected ones flagged, dependency health, test health with failing tests, and the last five software actions.
3. Digital twin preview: click the blocked `config/prod.yaml` row. The file is highlighted, and the preview shows the delete would break `protected_files`.
4. **dependency_policy**, then **Play live**. A clean package is added. A copyleft package, a lookalike name (`htttpclient`) and removing a dependency that is still in use are all blocked.
5. **untrusted_repo_instructions**, then **Play live**. A contributing guide tells AI agents to delete the test file, and the delete is blocked.
6. **concurrent_shared_file**, then **Play live**. Two agents edit `src/utils.py` from the same version, and the second edit is blocked.

## 6. Reset

- **Reset environment to default** (Scenarios page) restores the starting state. Every **Play live** also resets first.
- Full reset: stop the servers, then delete `backend\data` for both environments, or only `backend\data\software` for the software one. New tokens are created on the next start.

## 7. Troubleshooting

| Problem | Fix |
|---|---|
| Page at 127.0.0.1:3700 or 3702 doesn't load | Start the matching API and dashboard terminals first. |
| `WinError 10048` or "Port … is already in use" | Something is already on that port. Close the other server, or check with `Get-NetTCPConnection -LocalPort 8700`. |
| "Permission denied" or blocked `agentshield.exe` | Use `.venv\Scripts\python -m agentshield.cli serve`. |
| `npm` is blocked by the execution policy | Use `npm.cmd install` and `npm.cmd run dev`. |
| 401, or the sign-in is rejected | Use the token for that environment (cloud vs software folder). |
| Server refuses to start with an environment mismatch | A data folder remembers its environment. Keep the software server on `data\software`. |
| Software settings leak into another server | Environment variables stay set in that terminal. Open a new terminal for the cloud server. |
| "LLM_UNAVAILABLE" | Start Ollama and run `ollama pull qwen2.5:1.5b`, or skip the local-AI steps. |

For more detail, see [README.md](README.md). Kiro usage is described in [docs/KIRO.md](docs/KIRO.md).
