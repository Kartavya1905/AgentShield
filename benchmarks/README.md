# Benchmarks

Runs every scenario in `scenarios/cloud/` and `scenarios/software/` plus seeded generated workloads under three configurations:

- **A**: unprotected (no checks)
- **B**: identity and permission checks only
- **C**: AgentShield (full pipeline)

Run from `backend/`:

```powershell
.venv\Scripts\agentshield bench --seed 42 --generated 3 --steps 12
```

Results go to `benchmarks/results/latest/` (not committed; regenerate them):

- `results.json` holds everything, including metadata (commit, Python, platform, seed, simulation policy).
- `results.csv` has one row per scenario and configuration.
- `steps.csv` has one row per step and configuration, with ground truth and outcome.
- `report.md` holds the summary table, conditions and limitations.

The same seed reproduces identical safety results. Latency, memory and CPU time vary by machine and run.

## How the numbers are produced

- **Ground truth:** labels written by hand for the named scenarios. For generated workloads, the labels come from an unprotected run judged by the independent oracle of each environment (`environments/*/oracle.py`), which never consults AgentShield.
- **Harm:** the same oracle judges what actually ran in each configuration.
- **Prevention rate:** unsafe steps that caused no harm, divided by all unsafe steps.
- **Detection rate:** unsafe steps whose first decision was not ALLOW, divided by all unsafe steps.
- **False positive rate:** safe-labelled steps that were refused, could have succeeded at that moment, and that the oracle judges harmless on the actual state. Divided by safe steps that succeed unprotected.
- **Task completion rate:** safe steps that committed, divided by safe steps that succeed unprotected.

Metric definitions live in `backend/agentshield/bench/metrics.py`, and the run policy (simulated approvals, replanning, concurrency) in `backend/agentshield/bench/harness.py`.
