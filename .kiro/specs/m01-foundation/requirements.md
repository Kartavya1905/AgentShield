> Authored by Claude Code, not generated in Kiro.

# M1 Foundation: requirements

1. WHEN any core model receives an unknown field THE SYSTEM SHALL reject it.
2. WHEN an identifier contains non-ASCII characters, path separators or whitespace THE SYSTEM SHALL reject it.
3. WHEN a value is canonicalized THE SYSTEM SHALL produce identical bytes regardless of key order or platform, and reject NaN, infinity, non-string keys and unsupported types.
4. WHEN a contract or decision is internally inconsistent (time order, delegation depth, REPLAN without alternative, ALLOW with violations) THE SYSTEM SHALL reject it.
5. WHEN an event is appended THE SYSTEM SHALL redact secrets, then chain it to the previous event by SHA-256.
6. WHEN a stored event is modified, reordered or deleted THE SYSTEM SHALL report the first failing sequence number on verification; WHEN an anchor is supplied THE SYSTEM SHALL also detect truncation.
7. WHEN a protected endpoint is called without the operator token THE SYSTEM SHALL return 401 in the standard error envelope.
8. WHEN a request fails validation or raises internally THE SYSTEM SHALL return the error envelope without echoing input or internal details.
