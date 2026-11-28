> Authored by Claude Code, not generated in Kiro.

# M2 State, twin, policy: requirements

1. WHEN an action is simulated THE SYSTEM SHALL leave both the input state and committed state unchanged.
2. WHEN the same actions are simulated from the same state THE SYSTEM SHALL produce the same state hash.
3. WHEN an effect touches a resource outside its declared write set, or raises, THE SYSTEM SHALL mark the step failed.
4. WHEN simulation exceeds the step bound THE SYSTEM SHALL refuse it.
5. WHEN an action is not registered, targets the wrong type, or carries extra or invalid parameters THE SYSTEM SHALL reject it.
6. WHEN a commit's expected versions are not current, or a touched key has no expected version, THE SYSTEM SHALL reject it without side effects.
7. WHEN reservations overlap write-write or read-write THE SYSTEM SHALL refuse the later one; WHEN a reservation's TTL passes before execution starts THE SYSTEM SHALL release it.
8. WHEN state is reloaded or restored THE SYSTEM SHALL increase, never reset, resource versions.
9. WHEN a policy uses non-safe YAML tags, aliases, duplicate keys, unknown rule kinds or unknown custom functions THE SYSTEM SHALL reject it.
10. WHEN an invariant cannot be evaluated THE SYSTEM SHALL report a hard violation.
11. WHEN code outside `environments/` imports environment code, or any module uses eval/exec/pickle/subprocess, THE SYSTEM's tests SHALL fail.
