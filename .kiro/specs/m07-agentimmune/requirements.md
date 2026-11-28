> Authored by Claude Code, not generated in Kiro.

# M7 AgentImmune: requirements

1. WHEN content is registered THE SYSTEM SHALL assign its trust from the registering path (operator, delegation chain, or other) and never from the content or the agent's claim.
2. WHEN a proposal cites content whose source or hash does not match, whose stored text changed, that never reached the agent, or that is quarantined THE SYSTEM SHALL block it.
3. WHEN a sensitive action cites untrusted content as its instruction, or its target is named only by untrusted content delivered to the agent THE SYSTEM SHALL block it (or require approval if so configured), with or without a citation.
4. WHEN non-sensitive work cites untrusted content as its instruction THE SYSTEM SHALL require approval.
5. WHEN memory is written THE SYSTEM SHALL sign it, derive its trust from its sources, and quarantine it if the detector flags it; WHEN it fails verification on read THE SYSTEM SHALL quarantine it and not return it.
6. WHEN an agent messages another THE SYSTEM SHALL treat the message as delegated only if the recipient's contract descends from the sender's and any instruction is within both.
7. WHEN the detector is disabled THE SYSTEM SHALL still enforce requirements 2-6.
