> Authored by Claude Code, not generated in Kiro.

# M14 Local LLM mode: requirements

1. THE SYSTEM SHALL work fully without a model; a local model SHALL be opt-in.
2. WHEN a model is configured THE SYSTEM SHALL only talk to a model server on this machine.
3. WHEN a local-LLM agent proposes an action THE SYSTEM SHALL validate it strictly and route it through the gateway; malformed output SHALL submit nothing.
4. WHEN a proposal is refused THE agent SHALL receive the reasons and MAY propose an alternative, a bounded number of times; nothing SHALL be approved automatically.
5. LLM output SHALL NOT relax any decision or lift a block; an LLM classifier MAY only add scrutiny.
