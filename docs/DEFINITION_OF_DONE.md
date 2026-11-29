# Definition of Done: evidence

Checked on 2026-11-29 from a fresh clone of the repository, following README.md literally (Windows 11, Python 3.12, Node 22). Test paths are under `backend/tests/` unless noted.

| Requirement | Evidence |
|---|---|
| All P0 requirements implemented | Milestones M1-M15 in docs/PROGRESS.md. Deferred, P1 only: Z3 bounded-plan encoding (D-entry in M8; brute-force simulation covers current plan sizes). |
| The six safety modules function together | Gateway, Passport, AgentImmune, Sentinel, AgentSync and BlackBox composed in `agentshield/runtime.py`; `integration/test_full_pipeline.py`, `integration/test_sdk_workflow.py`, `frontend/e2e/workflow.spec.ts`. |
| Runs locally | Fresh clone: `agentshield serve` answered `/api/v1/health`; dashboard built and served by Vite; all three Playwright tests passed against the clone's own servers. |
| No paid runtime dependency | Dependencies in `backend/pyproject.toml` and `frontend/package.json` are open source; the local model is optional and loopback-only (`unit/test_llm.py::test_non_local_model_servers_are_refused`). |
| Deterministic execution without an LLM | The whole suite runs with no model (603 passed, 1 opt-in live test skipped); benchmarks use deterministic agents. |
| Agent actions intercepted before execution | Only the protected execution gateway calls adapters (`unit/test_architecture.py`); `adversarial/test_gateway_passport.py::test_blocked_requests_change_nothing`. |
| Task-specific authorization enforced | Signed task contracts with scope, limits and delegation: `adversarial/test_gateway_passport.py`, `property/test_delegation_properties.py`. |
| Predictive safety verification | Digital twin and Sentinel: `unit/test_twin.py`, `integration/test_sdk_workflow.py` (twin shows the violated invariant before execution). |
| Cumulative damage detected | `cumulative_outage` scenario (`integration/test_full_pipeline.py`); `adversarial/test_gap_fill.py::test_budget_exhaustion_is_cumulative_across_pending_actions`. |
| Multi-agent conflicts detected and handled | `integration/test_agentsync.py` (including a no-deadlock stress test); `concurrent_conflict` and `concurrent_shared_file` scenarios. |
| Replanned actions revalidated | `integration/test_replanning.py`; the independent oracle confirms every offered alternative is safe in every scenario. |
| Blocked actions do not modify protected state | `adversarial/test_gateway_passport.py::test_blocked_requests_change_nothing`; `integration/test_software_scenarios.py::test_traversal_corpus_is_refused_through_the_gateway` (disk snapshot unchanged). |
| Execution history recorded | Hash-chained event store with signed anchors: `adversarial/test_event_chain.py`, `integration/test_blackbox.py`. |
| Incident replay works | Replay accuracy 1.0 in every benchmark configuration; `integration/test_blackbox.py`; Event replay page in both E2E specs. |
| Dashboard presents actual application data | Pages read only the API; `frontend/e2e/workflow.spec.ts` drives an agent through the API and sees it live in the approval queue, decision explorer and timeline; benchmark view prints values exactly as in results.json (`frontend/src/views.test.tsx`). |
| Required demonstration scenarios run end to end | 8 cloud and 6 software scenarios: `integration/test_cloud_scenarios.py`, `integration/test_software_scenarios.py`, live play in `frontend/e2e/command-center.spec.ts`. |
| Benchmark results reproducible | `integration/test_benchmark.py::test_same_inputs_give_identical_safety_results`; the fresh clone and the working copy produced identical safety metrics for `bench --seed 42 --generated 0`. |
| Critical security tests pass | All categories mapped in docs/SECURITY_TESTS.md, checked by `unit/test_security_map.py`. |
| Known limitations documented | docs/THREAT_MODEL.md (limitations section); measured trade-offs in docs/PROGRESS.md and benchmarks/README.md. |
| Local installation and execution instructions complete | README.md setup, audit, benchmark, dashboard, software workspace, optional LLM and SDK sections; followed verbatim for this check. |
| Kiro artifacts preserved | `.kiro/steering`, `.kiro/specs/m01`-`m15` and hooks, labelled as written by Claude Code (not generated in Kiro); never gitignored. |
