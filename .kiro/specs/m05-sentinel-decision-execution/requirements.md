> Authored by Claude Code, not generated in Kiro.

# M5 Sentinel, decision engine, protected execution: requirements

1. WHEN an action would introduce a new hard invariant violation on committed plus reserved state THE SYSTEM SHALL block it, naming the violated invariant and the predicted consequences.
2. WHEN earlier actions have already used up the margin of an invariant THE SYSTEM SHALL block the action that crosses it (cumulative damage).
3. WHEN an action's effects are only partly modelled THE SYSTEM SHALL require approval below the configured risk and block at or above it.
4. WHEN findings disagree THE SYSTEM SHALL apply the fixed lattice BLOCK > DEFER > APPROVAL_REQUIRED > ALLOW; unknown codes and module errors SHALL block.
5. WHEN an operator approves THE SYSTEM SHALL re-run the whole pipeline and lift only approval-class findings.
6. WHEN an action is executed THE SYSTEM SHALL use only the stored parameters and refuse if the decision expired, the stored action changed, any bound resource version, policy or contract changed, authorization no longer holds, or a fresh prediction is no longer safe.
7. WHEN execution partially fails or the environment drifts THE SYSTEM SHALL record an incident and adopt the observed state.
8. WHEN mode A, B or C is selected THE SYSTEM SHALL run no checks, authorization only, or the full pipeline respectively.
