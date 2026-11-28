> Authored by Claude Code, not generated in Kiro.

# M6 AgentSync: requirements

1. WHEN an action is allowed in full mode THE SYSTEM SHALL reserve its read and write sets until it executes or its decision expires.
2. WHEN a proposal overlaps a pending action (write-write, read-write, write-read) or writes something the pending action's writes depend on THE SYSTEM SHALL defer it, naming the conflict and the action it waits on.
3. WHEN a proposal is safe only with, or only without, other agents' pending actions THE SYSTEM SHALL defer it.
4. WHEN a proposal of strictly higher priority conflicts only with pending work that has not started THE SYSTEM SHALL let it go first and defer the pending work.
5. WHEN a blocker's reservation ends THE SYSTEM SHALL re-evaluate waiting actions oldest first, through the full pipeline.
6. WHEN an action has waited longer than the defer TTL or been deferred more than the limit THE SYSTEM SHALL expire or reject it.
7. WHEN a proposal's observed target version is not current THE SYSTEM SHALL block it.
8. WHEN many agents act concurrently THE SYSTEM SHALL never commit a hard invariant violation and SHALL always finish (no deadlock).
