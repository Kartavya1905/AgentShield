# M16 Software environment dashboard: requirements

1. THE dashboard SHALL add a "Software workspace" section to the Safety Command Center sidebar that is visible only when the runtime is configured with the software environment.

2. THE workspace panel SHALL show the committed state of the workspace: each file (path, version, content length, protected flag), each dependency (name, version, license, advisory count), and each test (name, status: passing/failing), reflecting the current committed state.

3. WHEN an invariant is violated THE panel SHALL surface the violation inline next to the affected resource (e.g. a dependency row marked as vulnerable, a test row marked as failing, a protected file marked as changed) using the existing violation data from `GET /graph`.

4. THE panel SHALL show a dependency health summary: total declared, count with advisories, count with disallowed licenses, and count unknown to the registry.

5. THE panel SHALL show a test health summary: total tests, passing, failing, with the names of failing tests listed.

6. WHEN an action targeting a software resource is selected THE panel SHALL highlight the affected file, dependency, or test row and show the digital twin diff (predicted state change and any new invariant violations) in a side panel, reusing the existing `TwinDiff` component.

7. THE panel SHALL show the last five actions targeting software resources, with operation, target, decision status, and a link to the Decisions page for each.

8. THE panel SHALL update when the SSE stream delivers a new event, using the same `version` prop mechanism as every other page.

9. THE panel SHALL be read-only; it exposes no controls that modify state.

10. THE panel SHALL be usable at 1280 px and 768 px widths without overflow, consistent with M11 requirement 7.

11. THE server SHALL read an environment variable `AGENTSHIELD_ENVIRONMENT` (accepted values: `cloud`, `software`; default: `cloud`) in `backend/agentshield/core/config.py`, and SHALL reject any other value with a `ValueError` before the process binds a port.

12. THE `Settings` dataclass SHALL derive `topology_path` and `scenarios_dir` from `environment` in `__post_init__` when the caller does not supply explicit paths — cloud maps to `scenarios/cloud/topologies/standard.yaml` and `scenarios/cloud`; software maps to `scenarios/software/topologies/shop.yaml` and `scenarios/software` — so that `Settings(environment="software")` is correct without passing explicit paths.

13. WHEN `AGENTSHIELD_ENVIRONMENT=software` THE server SHALL load `settings.topology_path` into a `SoftwareAdapter` in memory (no disk workspace), set `scenarios_dir` to `scenarios/software`, and report `environment: "software"` from `GET /overview`.

14. THE environment selection SHALL use `environments/catalog.py` (`kit()`) to resolve the adapter in `default_runtime`, so that `default_runtime` reduces to `kit(settings.environment).adapter(load_topology(settings.topology_path))` with no environment-specific branch.

15. THE `POST /environment/reset` endpoint SHALL use `settings.topology_path` for its no-scenario reset, so it returns to the topology matching the active environment rather than always returning to the cloud topology.

16. THE dashboard benchmark job (`POST /benchmarks/run`) SHALL benchmark the full suite from `bench.run.load_suite()` (cloud plus software, no duplicates) and SHALL use the first cloud scenario as the base for generated workloads, matching the behaviour of `cli.py _bench`.

17. THE `cli.py` counterfactual command SHALL use `kit(settings.environment).adapter` instead of the hard-coded `CloudAdapter`.

18. WHEN `AGENTSHIELD_ENVIRONMENT` is unset or set to `cloud` THE server SHALL behave identically to its current behaviour: `CloudAdapter`, `scenarios_dir` pointing to `scenarios/cloud`, and `GET /overview` returning `environment: "cloud"`.

19. THE server SHALL record the environment name in a `text_meta` table when state is first loaded into a database, and SHALL refuse to start with a clear `RuntimeError` when the configured environment differs from the recorded one, so that a data directory created under one environment cannot be restarted under a different one. A database that pre-dates this change (no recorded environment) SHALL continue to work as `cloud`.
