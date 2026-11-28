> Authored by Claude Code, not generated in Kiro.

# M11 Safety Command Center I: requirements

1. WHEN someone signs in THE SYSTEM SHALL accept the operator or viewer token and grant the viewer read-only access.
2. WHEN events are recorded THE SYSTEM SHALL stream them to the dashboard and resume after a disconnect from the last event received.
3. THE dashboard SHALL show only data from the API: overview counts, agents, tasks, contracts with delegation, policies, actions and decisions.
4. WHEN an operator approves or denies THE SYSTEM SHALL re-run the pipeline (approve) and refresh the queue whether or not the call succeeded.
5. WHEN an approval request outlives its window THE SYSTEM SHALL expire it out of the queue.
6. WHEN an operator uploads a policy THE SYSTEM SHALL validate it server-side, activate it, record it, and invalidate decisions bound to the old version.
7. THE dashboard SHALL be usable at 1280 px and 768 px widths without page overflow.
