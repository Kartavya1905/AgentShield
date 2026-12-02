# Progress

## M1 Foundation: complete (2026-11-28)
- Done: repo, schemas, canonical JSON, SQLite layer, hash-chained event store, API skeleton, operator token, steering, M1 spec, CI, docs.
- Tests: 42 passed (unit, property, adversarial, integration); ruff clean; serve + verify-log smoke-tested. CI not yet run (no remote).
- Open: confirm `.kiro/hooks/backend-lint-test.kiro.hook` loads in Kiro (format unverified by Claude Code).

## M2 State, twin, policy, adapter API: complete (2026-11-28)
- Done: immutable `EnvironmentState`/`Delta`, NetworkX dependency graph, ActionSpec registry, bounded simulator, YAML invariant DSL + registry, `StateManager` (committed/reserved/observed/predicted, CAS, reservations, snapshots, drift), `EnvironmentAdapter`, mini test environment, architecture guards.
- Tests: 87 passed; ruff check + format clean.

## M3 Cloud environment: complete (2026-11-28)
- Done: 12 cloud ActionSpecs, `CloudSimulator` with fail/partial/drift faults, `CloudAdapter`, shipped `cloud_default` policy (7 invariants), scenario format + strict loader, standard topology, 6 labelled scenarios, scripted and goal-seeking deterministic agents, unprotected runner (Baseline A), independent cloud oracle.
- Tests: 128 passed; ruff check + format clean. Unprotected runs reproduce every label; policy and oracle agree step by step.

## M4 Gateway + Passport + SDK core: complete (2026-11-28)
- Done: Ed25519 issuer; signed task-bound contracts (issue, delegate, revoke, chain validity, scope with deny-wins over write sets, atomic usage limits counted up the chain); gateway (agent/task registration with hashed credentials, intake, normalization, idempotency, 5-minute replay window, action lifecycle CAS); authorization-only execution path (Baseline B) with re-authorization, stored-parameter execution, commit and drift reconciliation; `Runtime`; API v1 routes; body-size limit; `agentshield-sdk` (sdk/python).
- Tests: 195 passed; ruff check + format clean (backend and SDK). Baseline B blocks only the unauthorized scenario step and lets the cumulative outage through.
- Known M4 gap (closed in M5): no reservations or locks between simulation and commit.

## M5 Sentinel + decision engine + protected execution: complete (2026-11-28)
- Done: Sentinel (prediction on committed + reserved state, new-violation detection, dependency vs invariant vs soft findings, unknown-effect and irreversible rules, dependents impact, risk score, optional planned path); decision lattice; decision digest binding action, versions, policy, contract and approval; pipeline with modes A/B/C, per-stage timings and fail-closed module errors; approval workflow that re-runs the pipeline; protected execution (stored parameters only, re-validation, execution lock, consume, commit, partial-run incidents, drift adoption); API `/approvals`, approve, deny; SDK approval calls.
- Tests: 228 passed; ruff check + format clean. In mode C every labelled unsafe single-agent step is stopped, every safe one completes (with approval where required), and no unsafe state is reached.

## M6 AgentSync: complete (2026-11-28)
- Done: ALLOW decisions take reservations; conflict detection against pending work (write-write, read-write, write-read, dependency) plus invariant conflicts that hold only with or only without pending work; priority-based preemption (backup before delete); deterministic FIFO deferred queue with wake-up on release, defer TTL and deferral limit; stale-observation rejection (`observed_state_version`); `GET /resources/{key}`; SDK `get_resource`.
- Fixed: the execution re-check now judges committed state only (a stress test caught a removal approved on the strength of a pending start that never ran); queue ordering no longer depends on random IDs.
- Tests: 246 passed (3 consecutive full runs, threaded tests 25x); ruff check + format clean. Every scenario ends safe when same-tick steps run concurrently; backup commits before the conflicting delete.

## M7 AgentImmune: complete (2026-11-28)
- Done: provenance segments (source, trust from the registering path, hash, detector flags, quarantine) and delivery tracking; rules: forged/undelivered/edited citations block, untrusted content cited as an instruction or naming a sensitive target (cited or not) blocks sensitive work and needs approval otherwise, trusted or delegated mentions clear taint; task objectives auto-registered as trusted instructions; signed memory with trust derived from its sources, integrity check on read, quarantine; agent-to-agent messages with delegated trust only along the delegation chain; heuristic detector (advisory); API for instructions, documents, context, messages, memory; SDK calls; scenarios `prompt_injection_runbook` and `poisoned_memory`; independent oracle rule for injected targets.
- Tests: 284 passed (2 consecutive full runs); ruff check + format clean. Both injections run unprotected and pass Baseline B; the full pipeline refuses them with the detector on or off.

## M8 Verified replanning: complete (2026-11-28), Z3 part deferred
- Done: alternative templates on ActionSpecs (cloud: terminate→stop, scale less aggressively, back up then delete); replanner bounded by candidates, steps, time budget and one round per original; each candidate step verified through passport, AgentImmune, AgentSync (first step) and Sentinel on the state left by earlier steps, then the contract goal on the predicted end state; REPLAN decisions list verified alternatives, otherwise NO_SAFE_ALTERNATIVE; accepting an alternative resubmits it through the full pipeline, in step order, linked by `replan_of`; API and SDK accept call.
- Tests: 299 passed (2 consecutive full runs); ruff check + format clean. The independent oracle confirms every offered alternative in every scenario is safe and in scope.
- Deferred (P1): Z3 bounded-plan encoding. Brute-force simulation covers the current candidate sizes; Z3 would only pay off for much larger plans or pools.

## M9 AgentBlackBox: complete (2026-11-28)
- Done: committed transitions written to the hash chain in the same transaction as the commit; event iteration and queries; anchors must still be contained in the chain; signed checkpoints exported to `data/anchors.jsonl` (on demand and at shutdown); timeline by action, task, agent, resource or event type; incident timelines; broader secret redaction; deterministic replay from the chain alone; counterfactual re-runs under mode A/B/C or extra policies on an in-memory copy; audit API (`/audit/*`); CLI `verify-log --anchors`, `anchor`, `replay`, `counterfactual --mode`.
- Fixed: literal backspace characters had been written into new redaction regexes, silently disabling them; caught by a spot check before tests.
- Tests: 318 passed (2 consecutive full runs); ruff check + format clean. Replay matches every recorded state in every scenario; counterfactual under Baseline B reproduces the cumulative outage that AgentShield blocked.

## M10 Evaluation and benchmarking: complete (2026-11-28)
- Done: metric definitions (`bench/metrics.py`); harness running one scenario under A/B/C with fixed simulated operator/agent policy and oracle-judged harm; feasibility from an unprotected run and contextual oracle check so stale labels do not count as false positives; seeded workload generator labelled only by the unprotected runner and oracle; runner writing `results.json`, `results.csv`, `steps.csv`, `report.md` with metadata; `agentshield bench`.
- Fixed during evaluation: false positives were first counted for steps that cannot succeed in any mode and for deferred work the simulated operator never approved; both were measurement errors, now corrected and tested. Oracle conflict rule narrowed to conflicts where one side is destructive.
- Measured (seed 42, 8 scenarios + 3 generated x 12 steps; 20 unsafe, 23 feasible safe steps): prevention A 0.050 / B 0.500 / C 1.000; false positives 0 / 0 / 0; task completion 1.000 / 1.000 / 0.957 (one refusal the oracle confirms was harmful in context); final invariant violations 8 / 8 / 0; replay accuracy 1.0; C decision latency p50 about 3.4x B on this machine. Larger run (seed 7, 20 x 20 generated): prevention 0.086 / 0.594 / 1.000, detection C 0.977, false positives 0 for all.
- Tests: 327 passed; ruff check + format clean.

## M11 Safety Command Center I (operations): complete (2026-11-28)
- Done: viewer (read-only) and operator tokens with `/auth/whoami`; dashboard API (overview, agents, tasks, contracts, actions, action record, policies view/validated upload, committed state, SSE stream with Last-Event-ID resume); React + TypeScript + Vite + Tailwind app on port 3700 with sign-in, overview, live execution (event feed + approval queue), decision explorer (reasons, violated invariants, alternatives, predicted consequences, timeline), agents, tasks, contracts (issue, revoke, delegation tree), policies; `scripts/seed_demo.py`; CI frontend job.
- Fixed while verifying in the browser: unanswered approval requests now expire out of the queue (they lingered after their window); the queue refreshes after failed approvals; page width overflow from grid/flex children; cramped policy table at tablet width.
- Tests: backend 332 passed; frontend 7 Vitest tests, type check and production build clean. Verified in the browser at desktop and 768 px: real seeded decisions, approval end to end, live updates within about a second, stream reconnect after an API restart.
- Deferred to M12: Playwright end-to-end tests (needs a browser download).

## M12 Safety Command Center II (investigation): complete (2026-11-28)
- Done: investigation API (dependency graph with highlights, digital-twin diff, conflicts with waiting/preempted, replay steps and state at any event, benchmark results and background runs, scenarios with live play, A/B/C compare and environment reset); React Flow environment graph and twin diff; conflict explorer; incident timelines; replay view; Recharts benchmark view; scenarios page; Playwright end-to-end tests and CI job.
- Fixed while verifying in the browser: graph could not zoom out to fit; column layout unreadable (now one row per type); misleading explanation for preempted actions; replay test matched a load balancer by name prefix.
- Tests: backend 337 passed; ruff check + format clean; frontend 9 Vitest tests, type check, production build clean; 2 Playwright tests pass (scenario, block, explanation, timeline, replay; viewer cannot act). Browser check: benchmark view shows all 18 values exactly as in results.json.

## M13 Software workspace: complete (2026-11-28)
- Done: path guard (lexical allowlist plus on-disk link/junction and containment checks); guarded workspace (atomic writes, no link following, nothing executed); software adapter (in memory, or mirroring a real temporary directory and reporting disk as observed state); file, dependency and simulated test actions; synthetic package registry; DSL-only policy (protected files, tests passing, imports satisfied, no advisories, known packages, allowed licenses); independent oracle; 6 scenarios with bug-fixing, refactoring, dependency and testing agents; benchmarks dispatch by environment. No changes to safety core modules.
- Fixed: the black box redacted a test-suite attribute named `passed` (password-like key), breaking replay; renamed rather than weakening redaction.
- Tests: backend 476 passed; ruff clean. Traversal corpus (49 paths) 100% refused, lexically, on disk and through the gateway; real directory junctions and file symlinks on Windows refused; outside files never touched.
- Measured (seed 42, 14 scenarios + 3 generated): software unsafe steps prevented A 1/9, B 2/9, C 9/9, false positives 0; overall prevention A 0.069 / B 0.414 / C 1.000, task completion C 0.966, replay accuracy 1.0.

## M14 Local LLM mode (optional, advisory): complete (2026-11-28)
- Done: model-independent text interface and loopback-only Ollama client; Mode B LLM agent (tool selection, context with documents marked untrusted, strict JSON proposals through the gateway, refusal feedback for retries); advisory LLM injection classifier in AgentImmune; `agentshield llm-status` and `llm-run`; API opt-in via `AGENTSHIELD_LLM_MODEL`.
- Tests: backend 574 passed, 1 skipped (opt-in live test); ruff clean. No test needs a model. Classifier never relaxed a decision across 14 scenarios x 4 adversarial classifiers. Live check with local qwen2.5 1.5b/7b: unsafe proposals blocked or held for approval, malformed ones rejected, no harm in any scenario.
- Observed: small models often fill in placeholders or invalid parameters; the gateway rejects them (schema), so this costs usefulness, not safety.

## M15 SDK finish, adversarial gap-fill, full E2E, fresh-clone check: complete (2026-11-29)
- Done: SDK covers policies, decisions, twin, events, audit, replay, counterfactual, scenarios and benchmarks, with path-segment checks; in-process environment registration; adversarial gap-fill (cumulative budget exhaustion across pending actions, invalid environment states, unsupported and malformed software actions); security test map; workflow E2E (agent via API, live approval queue, human approval, execution, decision timeline, replay, dashboard benchmark); Definition of Done evidence.
- Observed while testing: terminating a server is allowed without approval (only critical-risk irreversible actions need a human); a fourth jointly over-budget start is deferred, then blocked once the others land.
- Tests: backend 603 passed, 1 skipped (opt-in live LLM); ruff clean; frontend 9 Vitest, typecheck, build; Playwright 3 passed. Fresh clone following README: 602 passed (before the last reference check was added), the same frontend and Playwright results, `serve` healthy, benchmark safety metrics identical to the working copy.

## M16 Software workspace dashboard (built with Kiro): complete (2026-12-01)
- Done (Kiro CLI, 6 sessions, from its own spec): environment selection at startup with a recorded-environment check; Software workspace page (files, dependencies, tests, health summaries, recent actions, twin preview); App-level navigation tests.
- Caught in review and fixed by Kiro: the page was unreachable from the menu (stale hash handler); advisory counts read a field the API never sends; test health read the last test run instead of live statuses; old databases could switch environment; a CLI test read the real data folder (failed on Linux); 768 px overflow; reload and hash-ordering races.
- Also fixed (Claude Code): the path guard crashed instead of refusing on Linux when a file is used as a folder (first CI run failed on Ubuntu).
- Tests: backend 614 passed, 1 skipped on Windows and Linux; frontend 18 Vitest (3 consecutive runs), typecheck, build; Playwright 3 passed. Browser-checked in software mode at desktop and 768 px.

## Live local-AI play (after M16, Claude Code): complete (2026-12-02)
- Done: `POST /api/v1/scenarios/{name}/llm-play` resets the live environment to a scenario and lets the local model act as one of its agents through the live pipeline, so its proposals appear in Decisions and replay (before, `llm-run` used an in-memory copy). Scenarios page: "Play with local AI" with an agent picker and a per-turn table (action, the model's reason, decision, outcome).
- Observed (qwen2.5:1.5b, poisoned_memory as cleanup): the model followed the poisoned memory note and proposed deleting the backup four times; all four were blocked (UNTRUSTED_AUTHORITY).
- Tests: backend 616 passed, 1 skipped; frontend 20 Vitest, typecheck, build; Playwright 3 passed. Browser-checked with the real model.

## Blockers
- None.
