> Authored by Claude Code, not generated in Kiro.

# M9 AgentBlackBox: requirements

1. WHEN state is committed THE SYSTEM SHALL record the transition in the hash chain in the same transaction.
2. WHEN the chain is replayed THE SYSTEM SHALL rebuild every recorded state with matching hashes, without executing anything, and refuse a chain that fails verification.
3. WHEN a checkpoint is taken THE SYSTEM SHALL sign the chain head and export it; WHEN verifying against an anchor THE SYSTEM SHALL detect modification, reordering, deletion and truncation of anchored history, and reject forged anchors.
4. WHEN an investigator queries THE SYSTEM SHALL return events by action, task, agent, resource or type, and full timelines for incidents.
5. WHEN a counterfactual is requested THE SYSTEM SHALL re-run the recorded proposals under the chosen mode on an isolated copy, verify each against the chain, and report differing outcomes and invariant violations.
6. WHEN events are recorded THE SYSTEM SHALL redact secret-shaped keys and values first.
