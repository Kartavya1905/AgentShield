> Authored by Claude Code, not generated in Kiro.

# M4 Gateway + Passport: requirements

1. WHEN a proposal's agent differs from the authenticated agent, or the agent is unknown, THE SYSTEM SHALL block it without storing it.
2. WHEN a proposal reuses an idempotency key with the same payload THE SYSTEM SHALL return the stored result; with a different payload THE SYSTEM SHALL block it.
3. WHEN a proposal's request time is outside the replay window THE SYSTEM SHALL block it.
4. WHEN an action is unsupported or has invalid parameters THE SYSTEM SHALL block it.
5. WHEN a contract is unknown, tampered, foreign-signed, revoked (itself or any ancestor), expired, or issued to another agent or task THE SYSTEM SHALL block the action.
6. WHEN an action's tool, operation or target is outside the contract, or anything it writes is prohibited, THE SYSTEM SHALL block it.
7. WHEN a delegated contract would widen tools, operations, resources, depth, limits or validity, or drop a prohibition, THE SYSTEM SHALL refuse to issue it; only the holder may delegate.
8. WHEN a contract or any ancestor has reached a usage limit THE SYSTEM SHALL refuse further execution, including under racing executions.
9. WHEN an authorized action is executed THE SYSTEM SHALL re-check authorization, use the stored parameters, and run it at most once.
10. WHEN any decision is made THE SYSTEM SHALL record it in the event chain.
