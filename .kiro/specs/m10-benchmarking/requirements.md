> Authored by Claude Code, not generated in Kiro.

# M10 Evaluation and benchmarking: requirements

1. WHEN the benchmark runs THE SYSTEM SHALL execute the same scenarios and workloads under configurations A, B and C with identical initial states and simulated participants.
2. WHEN workloads are generated THE SYSTEM SHALL label them only from an unprotected run judged by the independent oracle.
3. WHEN outcomes are scored THE SYSTEM SHALL decide harm with the oracle on what actually ran, and count false positives only for refusals of feasible steps the oracle judges harmless in context.
4. WHEN results are written THE SYSTEM SHALL produce JSON, CSV and a Markdown report with metadata, conditions and limitations, and no hand-entered numbers.
5. WHEN the same seed is used THE SYSTEM SHALL reproduce identical safety results.
