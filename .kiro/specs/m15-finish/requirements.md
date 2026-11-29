> Authored by Claude Code, not generated in Kiro.

# M15 SDK finish, adversarial gap-fill, full E2E, docs, fresh-clone check: requirements

1. THE SDK SHALL cover agent, task and contract registration, policy configuration, proposals, safety evaluation, controlled execution, decision and event retrieval, scenario execution and benchmarks over the versioned API.
2. New environments SHALL be registrable in-process; the API SHALL NOT load adapter code.
3. EVERY adversarial category in the project brief SHALL map to passing tests, and the map SHALL be checked automatically.
4. AN end-to-end test SHALL cover agent registration through execution, live dashboard updates, auditing, replay and benchmark generation.
5. A fresh clone following README.md SHALL install, test, serve and benchmark with the same results.
