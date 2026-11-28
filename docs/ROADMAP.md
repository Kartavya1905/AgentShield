# Roadmap (approved 2026-11-28)

15 milestones, 106 steps, about 214 h (P0 about 188 h). Critical path: M1→M2→M4→M5→M6→M8→M10→M12→M15.

| # | Milestone | Steps | Deps | Pri | h | Key acceptance |
|---|---|---|---|---|---|---|
| M1 | Foundation: schemas, canonical JSON, SQLite, hash-chained events, steering, CI | 8 | — | P0 | 8 | Tampering detected; unknown fields rejected; CI green |
| M2 | State manager (committed/observed/reserved/predicted), twin, ActionSpec registry, invariant DSL, adapter API | 7 | M1 | P0 | 18 | Simulation never mutates committed; deterministic hashes; stale CAS rejected |
| M3 | Cloud simulator with fault injection, 6 labelled scenarios, deterministic agents | 7 | M2 | P0 | 10 | Raw runner reproduces labelled unsafe outcomes |
| M4 | Gateway (intake, idempotency, normalize) + Passport (Ed25519 contracts, delegation, revocation, replay) + SDK core | 8 | M2 | P0 | 16 | Child ≤ parent (property); adversarial cases blocked with reason codes |
| M5 | Sentinel (projection, cumulative, k-step) + decision lattice + protected execution (digest, lock, revalidate, CAS) | 8 | M3, M4 | P0 | 20 | Cumulative outage blocked; blocked ⇒ no state change; no parameter swap; approval can't lift hard rules |
| M6 | AgentSync: conflict classes, DEFER queue, lock ordering, deadlock prevention, stale rejection | 7 | M5 | P0 | 16 | Delete-DB vs backup ordered; joint min-2 violation → one allowed |
| M7 | AgentImmune: trust lattice, segment tagging, taint rule, memory quarantine, advisory detector | 6 | M5 | P0 | 12 | Injection never executes; holds with detector off |
| M8 | Verified replanning (bounded, full revalidation, goal check) + Z3 (P1) | 6 | M6, M7 | P0 | 12 | Alternatives fully re-verified, in scope, terminate |
| M9 | BlackBox: redaction, signed anchors, timeline, replay, counterfactuals, CLI | 7 | M6 | P0 | 12 | Replay hashes match 100%; tamper and truncation detected; replay never executes |
| M10 | Benchmark A/B/C: independent oracle, seeded workloads, all metrics, JSON/CSV | 6 | M8, M9 | P0 | 14 | Reproducible from seed; no hand-entered numbers |
| M11 | Dashboard I: auth, SSE, agents, tasks, contracts, policies, live execution and approvals, decision explorer | 8 | M6 | P0 | 18 | Real data only; live updates under 1 s |
| M12 | Dashboard II: twin, dependency graph, conflicts, timeline, replay, benchmarks, scenarios | 8 | M9–M11 | P0 | 18 | Playwright: scenario → block → timeline → replay |
| M13 | Software workspace: path guard, simulated tests, dependency policy, 6 scenarios | 7 | M8 | P1* | 14 | No core changes; traversal corpus 100% blocked |
| M14 | Local LLM mode (Ollama, optional, advisory) | 6 | M8 | P1 | 12 | All passes without Ollama; LLM never flips a hard decision |
| M15 | SDK finish, adversarial gap-fill, full E2E, docs, fresh-clone check | 7 | M12+ | P0 | 14 | Definition of Done met with evidence |

*Required by Definition of Done; sequenced after P0.
