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

## Blockers
- None.
