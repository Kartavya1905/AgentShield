> Authored by Claude Code, not generated in Kiro.

# M12 Safety Command Center II: requirements

1. WHEN an action is selected THE dashboard SHALL show the dependency graph with its writes and dependents highlighted, and the digital-twin diff with any new invariant violations.
2. THE conflict explorer SHALL show conflicting, waiting and preempted decisions with an explanation of why each was held.
3. THE incident view SHALL list incidents with their timelines, and the replay view SHALL show chain integrity, replay accuracy and the state at any event.
4. THE benchmark view SHALL print measured values exactly as recorded in results.json and label the data as synthetic.
5. WHEN an operator plays a scenario live THE SYSTEM SHALL reset the environment (expiring every open decision) and run the scenario through the full pipeline; viewers SHALL NOT play, compare, reset or run benchmarks.
6. An end-to-end test SHALL cover scenario, block, explanation, timeline and replay in a real browser.
