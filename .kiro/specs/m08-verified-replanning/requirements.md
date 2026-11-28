> Authored by Claude Code, not generated in Kiro.

# M8 Verified replanning: requirements

1. WHEN an action is blocked only because of its predicted effect THE SYSTEM SHALL try the adapter's alternative templates, within the candidate, step and time bounds.
2. WHEN a candidate is evaluated THE SYSTEM SHALL check every step against authorization, provenance, conflicts and the predicted state left by the earlier steps.
3. WHEN a candidate would not keep the contract's goal true THE SYSTEM SHALL not offer it.
4. WHEN at least one candidate passes THE SYSTEM SHALL decide REPLAN and list it; otherwise it SHALL add NO_SAFE_ALTERNATIVE to the block.
5. WHEN an agent accepts an alternative THE SYSTEM SHALL submit it as a new proposal through the full pipeline, enforce step order, and link it to the original.
6. WHEN a block comes from authorization, provenance or integrity, or the proposal is itself an alternative, THE SYSTEM SHALL not replan.
