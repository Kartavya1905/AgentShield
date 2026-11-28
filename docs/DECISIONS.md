# Decisions

- D1 State layers: committed, observed, reserved, predicted. Simulation cannot write committed state.
- D2 Sentinel evaluates against committed ⊕ active reservations, so jointly unsafe concurrent actions are caught.
- D3 Decision digest binds canonical action, touched resource versions, policy version, contract hash and TTL. `execute(action_id)` takes no parameters.
- D4 Concurrency: one process; sorted per-resource locks, no hold-and-wait, reservation TTL, CAS commits, `BEGIN IMMEDIATE`.
- D5 Decision lattice: auth failure → BLOCK; hard invariant / unknown high-risk → BLOCK or REPLAN; resolvable conflict / stale → DEFER; soft policy / irreversible / untrusted provenance → APPROVAL_REQUIRED; else ALLOW. Approval lifts only the APPROVAL_REQUIRED class. Exceptions → BLOCK.
- D6 Adapters declare ActionSpecs (schema, read/write sets, preconditions, pure effects, risk, reversibility, effect completeness, rollback, alternatives). Unregistered = unsupported.
- D7 Policies: YAML `safe_load`, declarative invariant DSL compiled without eval, versioned and hashed.
- D8 Ed25519 contracts over canonical JSON; SHA-256 event chain with signed anchors. Tamper-evident, not immutable.
- D9 Provenance: gateway assigns segment IDs; authority only from contracts; detectors advisory.
- D10 Contracts carry a goal predicate so objective preservation is checkable.
- D11 Environment simulator is separate from the twin and supports fault injection.
- D12 No LangGraph or ORM; stdlib sqlite3 with one connection serialized by an RLock.
- D13 Canonical JSON: sorted keys, compact, UTF-8, finite numbers, string keys only. Signed and limit fields use integers. Event hashes are domain-separated.
- D14 Identifiers are ASCII-only (`[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}`).
- D15 Package `agentshield` under `backend/`; ports 8700 (API) and 3700 (UI).
- D16 `.kiro/` files written by Claude Code are labelled; real Kiro use is recorded only when the user performs it.
