# M16 Software environment dashboard: tasks

- [x] 0. Environment selection at startup (reqs 11–19)
  - **`backend/agentshield/core/config.py`** ✓
  - **`backend/agentshield/api/app.py`** ✓
  - **`backend/agentshield/api/investigate.py`** — benchmark job ✓
  - **`backend/agentshield/cli.py`** — counterfactual ✓
  - **`backend/agentshield/core/migrations.py`** — migration 7 adds `text_meta` table ✓
  - **`backend/agentshield/runtime.py`** — record and check environment name on startup ✓
  - **`backend/tests/integration/test_environment_startup.py`** — full test suite including:
    `test_invalid_environment_rejected`, `test_cloud_is_default`,
    `test_overview_reports_software`, `test_software_scenario_play_and_reset` (asserts REPLAN
    decisions, no unsafe COMMITTED), `test_software_reset_no_scenario_returns_to_shop`,
    `test_same_environment_restart_works`, `test_cross_environment_restart_refused`,
    `test_legacy_database_no_recorded_environment_works_as_cloud`,
    `test_benchmark_job_in_software_mode_uses_cloud_base`,
    `test_counterfactual_cli_on_software_database` ✓
  - Bug fixes: fail-closed legacy DB (req 19), AGENTSHIELD_DATA_DIR in CLI test ✓

- [x] 1. Conditional sidebar entry (req 1)
  - In `App.tsx`, after the overview fetch succeeds, insert `["software", "Software workspace"]`
    into the navigation list when `overview.environment === "software"`.
  - Add `software: <SoftwareWorkspace version={version} selected={selected} select={setSelected} />`
    to the `page` map.
  - Guard: if the section is active but environment later changes (runtime restart), redirect
    to `overview`. ✓

- [x] 2. `SoftwareWorkspace` page scaffold (reqs 2, 8, 9, 10)
  - Create `frontend/src/pages/SoftwareWorkspace.tsx`.
  - Fetch `GET /state`, `GET /graph`, `GET /actions?limit=20` via `useLoad` with the `version`
    prop as the dependency, matching the pattern in every other page.
  - Partition `state.resources` into files, dependencies, tests, test_suite, and symlinks.
  - Build a key→violations index from `graph.nodes`.
  - Render the two-column grid that collapses to single-column below `xl` breakpoint. ✓

- [x] 3. Summary row (reqs 4, 5)
  - `SoftwareSummary` component: render stat cards for dep health (total, with advisories,
    disallowed license, unknown to registry) and test health (total, passing, failing).
  - Dep stats derived from `dependency` resources: count `attributes.vulnerable`,
    `!attributes.license_ok`, `!attributes.known` — all computable from the resource
    attributes already present in `GET /state`.
  - Test stats: read from the `test_suite:all` resource attributes (`total`, `failed`,
    `failing`), falling back to counting `test` resources directly if the suite is absent. ✓

- [x] 4. Files table (reqs 2, 3, 6)
  - Columns: path, version, size (content length in chars), protected badge, violation badges.
  - Highlight affected rows using `graph.highlight.writes` (rose) and
    `graph.highlight.dependents` (amber) when an action is selected.
  - Show symlinks as a separate inline callout within the files section when any
    `symlink` resource has `status === "untrusted"`. ✓

- [x] 5. Dependencies table (reqs 2, 3, 6)
  - Columns: name, version, license, advisory count (badge coloured rose if > 0), known badge,
    violation badges.
  - Highlight affected rows as in task 4. ✓

- [x] 6. Tests table (reqs 2, 3, 6)
  - Columns: test name, status (passing → emerald badge, failing → rose badge), linked file.
  - Highlight affected rows as in task 4. ✓

- [x] 7. Recent actions table (req 7)
  - Filter `actions` client-side: keep rows where `target` starts with `file:`,
    `dependency:`, or `test:` (resource type prefix from the target string).
  - Show up to five rows: target, operation, decision badge, action status badge.
  - Each row is clickable: calls `select(action_id)` to load the twin diff; clicking again
    deselects. ✓

- [x] 8. Twin diff side panel (req 6)
  - When `selected` is non-null, fetch `GET /actions/{id}/twin` and render the existing
    `TwinDiff` component (re-exported from `Environment.tsx`).
  - When no action is selected, show a placeholder: "Select an action to preview its effect."
  - Show current invariant violations from `graph.violations` below the twin diff, using the
    same `<Badge>` + text pattern as the cloud `Environment.tsx`. ✓

- [x] 9. Vitest tests (req 10)
  - In `frontend/src/views.test.tsx`, added:
    - Renders correctly with one vulnerable dependency: the dep row has a rose advisory badge.
    - Renders correctly with one failing test: the test row has a rose failing badge.
    - Renders correctly with a passing test: the test row has an emerald badge.
    - Twin panel shows placeholder when no action is selected. ✓

- [x] 0b. Code-review fixes (session 4): all 9 items ✓
  - Fix 1: fail-closed legacy DB in runtime.py (req 19) — when no text_meta row and committed resources exist, treat as "cloud", refuse if env_name != "cloud" ✓
  - Fix 2: AGENTSHIELD_DATA_DIR env var set before TestClient in counterfactual CLI test ✓
  - Fix 3: App.tsx sectionsRef, sectionFromHash initial state from URL hash, open={open} on SoftwareWorkspace ✓
  - Fix 4: advisories list shape (Array.isArray + length) in SoftwareSummary and DependenciesTable ✓
  - Fix 5: test health from individual test resource status (not test_suite:all) ✓
  - Fix 6: file version from attributes.version not state manager version ✓
  - Fix 7: invariant ids shown on violation badges (value={v} not value="VIOLATION") ✓
  - Fix 8: api.state() typed method in api.ts; StateResource/StateResponse in types.ts; useLoad(() => api.state()) in SoftwareWorkspace ✓
  - Fix 9: open() prop threaded through SoftwareWorkspace and RecentSoftwareActions; Details button in actions table ✓
  - Bonus: fixed Evaluate.tsx jobs?.some (optional chaining) crash when list.data is null; fixed test query ambiguity (findByRole instead of findByText for "Overview") ✓

- [x] 0c. Browser-review fixes (session 5): 4 items ✓
  - Issue 1: min-w-0 on both grid children in SoftwareWorkspace.tsx so tables scroll inside their cards instead of widening the page at 768 px ✓
  - Issue 2: App.tsx rewritten to store raw hash in state; section is computed as sectionFromHash(sections, hash) on every render, so the section always uses the current section list — no race between the hashchange handler and the overview load. Added Vitest test that starts at #/software with environment "software" and expects "Software workspace" heading; passes three runs in a row. ✓
  - Issue 3: disallowed-license rows marked inline in DependenciesTable (license_ok === false → "disallowed" badge in license cell) ✓
  - Issue 4: removed all "Fix N:" and "Issue N:" review-reference comments from SoftwareWorkspace.tsx and views.test.tsx; kept only comments that explain the code ✓
