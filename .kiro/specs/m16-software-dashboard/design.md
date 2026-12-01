# M16 Software environment dashboard: design

## Environment selection at startup (reqs 11–18)

### Settings

`Settings` gains one new field:

```python
environment: str = "cloud"   # validated: "cloud" | "software"
```

`topology_path` and `scenarios_dir` become derived: their dataclass defaults are replaced
by `None` sentinels, and `__post_init__` fills them from `environment` when the caller did
not supply explicit values. This means `Settings(environment="software")` is correct with
no extra arguments, and `Settings(environment="bogus")` raises `ValueError` before the
instance is returned. `from_env()` reads `AGENTSHIELD_ENVIRONMENT` and passes it to the
constructor, so the validation fires there too.

```
environment  topology_path                                   scenarios_dir
cloud        scenarios/cloud/topologies/standard.yaml       scenarios/cloud
software     scenarios/software/topologies/shop.yaml        scenarios/software
```

Because the derivation happens in `__post_init__`, a caller that passes an explicit
`topology_path` or `scenarios_dir` (e.g. a test overriding the topology) keeps its value
unchanged.

### Runtime factory

`default_runtime` in `app.py` replaces the hard-coded `CloudAdapter` import with a call to
`catalog.kit()`, and reduces to a single unconditional line:

```python
from agentshield.environments.catalog import kit

def default_runtime(settings: Settings, db: Database) -> Runtime:
    adapter = kit(settings.environment).adapter(load_topology(settings.topology_path))
    ...
```

No environment-specific branches remain in `app.py`.

### Overview endpoint

The existing `GET /overview` handler already includes `environment` in its response by
reading `adapter.name`. Because `SoftwareAdapter.name == "software"` and
`CloudAdapter.name == "cloud"`, the frontend receives the correct string with no handler
change needed.

### Scenarios and reset pages

The scenarios page and the environment-reset endpoint both use `settings.scenarios_dir` and
`settings.topology_path`. Because `Settings.__post_init__` now derives both from
`environment`, these pages automatically point at the right directory and topology for the
active environment with no handler changes.

### Dashboard benchmark job

The existing `run_benchmark_job` in `investigate.py` takes `scenarios = _scenarios(request)`
(which lists only the active-environment directory) and then loads `SOFTWARE_SCENARIOS`
separately, using `scenarios[0]` as the base for generated workloads. This breaks in
software mode (the base would be a software scenario).

Replace it with `load_suite()` (which always loads both directories, deduplicating by path),
and pick the base using `next(s for s in suite if s.environment == "cloud")`, matching the
pattern in `cli.py _bench`.

### Environment lock (req 19)

Migration 7 adds `CREATE TABLE text_meta (name TEXT PRIMARY KEY, value TEXT NOT NULL)`.

`Runtime.create` runs in a single transaction immediately after `db.migrate()`:

- Reads `SELECT value FROM text_meta WHERE name = 'environment'`.
- If absent (new DB or legacy DB without the row): `INSERT INTO text_meta (name, value) VALUES ('environment', <adapter.name>)`.
- If present and differs from `adapter.name`: raises `RuntimeError` with a message that names both values and directs the operator to use the matching `AGENTSHIELD_ENVIRONMENT`. This is **fail closed** per security policy — the server never starts.
- If present and matches: proceeds normally.

A legacy database that existed before migration 7 has no row in `text_meta`. On first upgrade startup it inserts the configured environment name (cloud by default), which is correct because all existing data directories contain cloud state.

## Conditional navigation entry (req 1)

`App.tsx` already derives the section list from the `SECTIONS` constant. The overview
endpoint returns `environment` in its payload. After login the app fetches `GET /overview`;
if `overview.environment === "software"` the section `["software", "Software workspace"]`
is inserted into `SECTIONS` after `"environment"`. The page renders `<SoftwareWorkspace />`.

No further backend change is needed to gate the entry; the frontend reads the environment
name it already receives.

## Data sources (reqs 2–7)

All data the page needs is already available through existing endpoints:

| Data | Endpoint | Notes |
|---|---|---|
| Files, deps, tests with attributes | `GET /state` | Returns all committed resources with `attributes`; software resources have `resource_type` in `{file, dependency, test, test_suite, symlink}` |
| Violations per resource | `GET /graph` | `nodes[].violations` lists invariant IDs; `violations[]` gives full detail |
| Digital twin diff for a selected action | `GET /actions/{id}/twin` | Returns `TwinView`; already consumed by `Environment.tsx` |
| Recent actions targeting software resources | `GET /actions?limit=20` | Filter client-side on `tool === "software"` from the `operation` prefix, or on target resource type prefix; existing `ActionRow` shape |

No new API endpoints are required. The page composes four existing calls.

## Page layout (reqs 2–10)

```
┌─────────────────────────────────────────────────────────────┐
│  Dep health summary   Test health summary   Recent actions   │
│  (3 stat cards)       (2 stat cards)        (table, 5 rows)  │
├──────────────────────────────────┬──────────────────────────┤
│  Files table                     │  Twin diff side panel     │
│  (path, ver, len, protected,     │  (shown only when an      │
│   violation badge if any)        │   action is selected)     │
├──────────────────────────────────│                           │
│  Dependencies table              │  Invariant violations     │
│  (name, ver, license, advisories,│  for selected action      │
│   violation badge if any)        │                           │
├──────────────────────────────────┤                           │
│  Tests table                     │                           │
│  (name, status badge, file ref)  │                           │
└──────────────────────────────────┴──────────────────────────┘
```

At 768 px the grid collapses to a single column; the twin panel stacks below the tables.

## Component structure

```
frontend/src/pages/SoftwareWorkspace.tsx
  SoftwareWorkspace({ version, selected, select })
    SoftwareSummary({ nodes, violations })          // stat row
    RecentSoftwareActions({ actions, open })         // 5-row table
    FilesTable({ nodes, highlight })                 // files section
    DependenciesTable({ nodes, highlight })          // deps section
    TestsTable({ nodes, highlight })                 // tests section
    <TwinDiff twin={twin} />                         // imported from Environment.tsx
```

`TwinDiff` is already exported from `Environment.tsx`; import it directly rather than
duplicating it.

The `selected` and `select` props follow the same contract as `Environment.tsx` and
`Decisions.tsx`, so `App.tsx` can share the same `selected` / `setSelected` state across
both pages.

## Highlighting (req 6)

`GET /graph?action_id=<id>` returns `highlight.writes` (keys to tint rose) and
`highlight.dependents` (keys to tint amber). The tables apply the same tint logic used in
the cloud `Environment.tsx` layout function, applied row-by-row instead of node-by-node.

## State partitioning

The page filters `state.resources` by `resource_type`:

- `file` — files table
- `dependency` — dependencies table
- `test` — tests table
- `test_suite` — feeds the test health summary (`total`, `failed`, `failing` from attributes)
- `symlink` — not shown in a dedicated table; a symlink present in the graph with
  `status === "untrusted"` contributes an inline warning in the files section

Violation matching: `graph.nodes` is indexed by `key`; each table row looks up its key to
retrieve `node.violations`.

## TypeScript types

No new types required. `SoftwareWorkspace.tsx` uses the existing `GraphData`, `TwinView`,
and `ActionRow` types from `types.ts`. The `StateResource` shape from `GET /state` is a
plain object; inline a local interface rather than polluting `types.ts`.

## Tests

- **Vitest unit** (`frontend/src/views.test.tsx`): render `<SoftwareWorkspace>` with fixture
  data covering one vulnerable dependency, one failing test, and one selected action; assert
  the violation badge appears on the dep row and the twin panel is visible.
- **Vitest unit**: assert the section is absent when `overview.environment !== "software"`.
- **Backend integration** (`backend/tests/integration/test_environment_startup.py`):
  - `test_invalid_environment_rejected`: `Settings(environment="bogus")` raises `ValueError`.
  - `test_cloud_is_default`: `Settings()`, app start, `GET /overview` →
    `environment == "cloud"`.
  - `test_overview_reports_software`: `Settings(environment="software", data_dir=tmp_path)`,
    app start, `GET /overview` → `environment == "software"`.
  - `test_software_scenario_play_and_reset`: software app, play `safe_alternative`; assert
    steps a1 and a2 have `first_decision == "REPLAN"` and no unsafe step is `COMMITTED`;
    reset returns to shop topology hash.
  - `test_software_reset_no_scenario_returns_to_shop`: standalone confirmation that
    no-body reset restores the shop hash.
  - `test_same_environment_restart_works`: create a software DB, close it, reopen with
    software settings — succeeds.
  - `test_cross_environment_restart_refused`: create a software DB, close it, attempt to
    open with cloud settings — raises `RuntimeError` naming both environments.
  - `test_legacy_database_no_recorded_environment_works_as_cloud`: create a DB at schema
    version 6 (no `text_meta` table), migrate it, then start with cloud — succeeds.
  - `test_benchmark_job_in_software_mode_uses_cloud_base`: software app,
    `POST /benchmarks/run` with `generated=0, steps=4`; poll until `done`;
    assert result metadata contains cloud scenario names.
  - `test_counterfactual_cli_on_software_database`: write a software action to a DB via
    the API, then run `cli.main(["counterfactual", "--mode", "C", "--db", str(db_path)])`
    with `AGENTSHIELD_ENVIRONMENT=software`; assert exit code 0.
