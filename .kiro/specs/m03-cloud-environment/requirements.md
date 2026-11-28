> Authored by Claude Code, not generated in Kiro.

# M3 Cloud environment: requirements

1. THE SYSTEM SHALL model servers, clusters, databases, replicas, load balancers, volumes, backups, network links and services locally, with no real cloud account.
2. WHEN a cloud action is bound THE SYSTEM SHALL validate its target type and parameters, and each effect SHALL stay within its declared write set.
3. WHEN a fault is armed THE SYSTEM SHALL fail, partially apply, or drift the next execution so the environment diverges from the twin's prediction.
4. WHEN a scenario is loaded THE SYSTEM SHALL reject unlabelled unsafe steps, unknown agents, invalid keys, aliases and topology names that are not plain names.
5. WHEN a scenario runs unprotected THE independent oracle SHALL flag exactly the steps labelled unsafe.
6. WHEN the shipped policy and the oracle evaluate the same run THEY SHALL flag unsafe state at the same steps.
7. WHEN a step has an expected alternative THE alternative SHALL be safe and meet the agent's goal.
8. THE oracle SHALL NOT import the policy engine, action specs or any safety module.
