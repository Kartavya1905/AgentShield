# Threat model

**Assets:** committed environment state, authorization contracts and issuer key, policies, event log, operator token.

| Trusted (TCB) | Semi-trusted | Untrusted |
|---|---|---|
| Gateway, Passport verifier, decision engine, state manager, execution gateway, adapters, operator-loaded policies, issuer key, BlackBox writer | Operator/approver (local token); adapter effect models (may be wrong) | All agents including LLMs; agent-reported provenance; tool responses; documents; repo content; agent-written memory; LLM classifier output |

**Adversaries:** an agent exceeding its scope; injected instructions in content; colluding or racing agents; a replayed or tampered request; a local user editing the database file.

**Assumptions:** agents reach environments only through the gateway (cooperative integration, separate processes). The host OS and Python runtime are trusted. The data directory is readable only by the operator.

**Known limitations**
- No OS-level isolation against an agent that bypasses the middleware.
- LLM agents can misreport provenance; authorization bounds limit the damage.
- Injection detection is heuristic and never relied on. The optional LLM classifier is the same: it can miss injections and raise false alarms, and only ever adds scrutiny.
- Mode B agents are cooperative integrations: they act only through the gateway, but a model that is given other tools could bypass AgentShield; isolation against that is out of scope.
- Taint tracking covers content the gateway delivered; content an agent obtains elsewhere is invisible to it. Target matching is by name, so paraphrased or indirect references are missed, and a document that merely lists a resource taints sensitive actions on it (conservative).
- Guarantees apply to the encoded model and invariants, not the real world.
- The event log is tamper-evident; truncation is detected only against an exported anchor.
- No atomicity beyond the simulated adapters. Each software action writes at most one file (temp file then rename); there are no multi-file transactions.
- The software workspace path guard re-checks for links right before each write, but a local process racing it between check and rename is out of scope (single-user temp directory). Files are never executed; tests are declarative checks on file text.
- Black-box redaction is conservative (for example, keys containing "pass"); redacted values make replay report a mismatch rather than reproduce them.
- Operator token file permissions are best-effort on Windows.
- Execution is serialized by one in-process lock; running several AgentShield processes against one database is not supported.
- The simulated environment resets on restart; reconciliation reports and adopts the difference.
- The dashboard is meant for localhost. Anyone who can read the data directory can read the tokens; there are no per-user accounts.
