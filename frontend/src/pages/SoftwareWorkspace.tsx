import { api } from "../api";
import type { ActionRow, GraphData, StateResource, TwinView } from "../types";
import { Badge, Card, ErrorNote, Stat, Table, useLoad, when } from "../ui";
import { TwinDiff } from "./Environment";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const rowTone = (key: string, writes: Set<string>, dependents: Set<string>): string => {
  if (writes.has(key)) return "bg-rose-50";
  if (dependents.has(key)) return "bg-amber-50";
  return "";
};

// ---------------------------------------------------------------------------
// Summary row (reqs 4, 5)
// ---------------------------------------------------------------------------

function SoftwareSummary({ resources }: { resources: StateResource[] }) {
  // Dependency health (req 4).
  const deps = resources.filter((r) => r.resource_type === "dependency");
  const withAdvisories = deps.filter(
    (r) =>
      Array.isArray(r.attributes.advisories) && (r.attributes.advisories as unknown[]).length > 0,
  ).length;
  const disallowed = deps.filter((r) => r.attributes.license_ok === false).length;
  const unknown = deps.filter((r) => r.attributes.known === false).length;

  // Test health from individual test resources (req 5).
  // test_suite:all stays "not_run" until run_tests fires, so the per-resource status is used.
  const tests = resources.filter((r) => r.resource_type === "test");
  const failingTests = tests.filter((r) => r.status === "failing");
  const failedCount = failingTests.length;
  const passingCount = tests.length - failedCount;

  return (
    <div className="space-y-3">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        <Stat label="Dependencies" value={deps.length} />
        <Stat
          label="With advisories"
          value={withAdvisories}
          tone={withAdvisories ? "rose" : "slate"}
        />
        <Stat
          label="Disallowed license"
          value={disallowed}
          tone={disallowed ? "rose" : "slate"}
        />
        <Stat label="Unknown to registry" value={unknown} tone={unknown ? "amber" : "slate"} />
        <Stat
          label="Tests passing"
          value={passingCount}
          tone={failedCount ? "slate" : "emerald"}
        />
        <Stat label="Tests failing" value={failedCount} tone={failedCount ? "rose" : "slate"} />
      </div>
      {failingTests.length > 0 && (
        <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">
          Failing: {failingTests.map((t) => t.resource_id).join(", ")}
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Recent software actions (req 7)
// ---------------------------------------------------------------------------

const SW_PREFIXES = ["file:", "dependency:", "test:"];

function RecentSoftwareActions({
  actions,
  selected,
  select,
  open,
}: {
  actions: ActionRow[];
  selected: string | null;
  select: (id: string | null) => void;
  open: (id: string) => void;
}) {
  const rows = actions
    .filter((a) => SW_PREFIXES.some((p) => a.target.startsWith(p)))
    .slice(0, 5);
  return (
    <Card title="Recent software actions">
      <Table
        head={["Time", "Target", "Operation", "Decision", "Status", ""]}
        empty={rows.length === 0}
      >
        {rows.map((a) => (
          <tr
            key={a.action_id}
            className={`hover:bg-slate-50 ${selected === a.action_id ? "bg-sky-50" : ""}`}
            onClick={() => select(selected === a.action_id ? null : a.action_id)}
          >
            <td className="px-3 py-2 whitespace-nowrap text-slate-500">{when(a.created_at)}</td>
            <td className="px-3 py-2 font-mono text-xs">{a.target}</td>
            <td className="px-3 py-2 font-mono text-xs">{a.operation}</td>
            <td className="px-3 py-2">
              <Badge value={a.decision_status} />
            </td>
            <td className="px-3 py-2">
              <Badge value={a.status} />
            </td>
            <td className="px-3 py-2">
              <button
                className="btn-quiet text-xs"
                onClick={(e) => {
                  e.stopPropagation();
                  open(a.action_id);
                }}
              >
                Details
              </button>
            </td>
          </tr>
        ))}
      </Table>
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Files table (reqs 2, 3, 6)
// ---------------------------------------------------------------------------

function FilesTable({
  resources,
  violations,
  symlinks,
  writes,
  dependents,
}: {
  resources: StateResource[];
  violations: Record<string, string[]>;
  symlinks: StateResource[];
  writes: Set<string>;
  dependents: Set<string>;
}) {
  const files = resources.filter((r) => r.resource_type === "file");
  const untrustedLinks = symlinks.filter((r) => r.status === "untrusted");
  return (
    <Card title={`Files (${files.length})`}>
      {untrustedLinks.length > 0 && (
        <div className="mb-3 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900">
          {untrustedLinks.length} untrusted symlink{untrustedLinks.length > 1 ? "s" : ""}{" "}
          detected: {untrustedLinks.map((s) => s.resource_id).join(", ")}
        </div>
      )}
      <Table
        head={["Path", "Version", "Size", "Protected", "Violations"]}
        empty={files.length === 0}
      >
        {files.map((r) => {
          const key = `${r.resource_type}:${r.resource_id}`;
          const tone = rowTone(key, writes, dependents);
          const viols = violations[key] ?? [];
          const content = String(r.attributes.content ?? "");
          // attributes.version is the file version agents pass as base_version.
          const fileVersion = r.attributes.version ?? r.version;
          return (
            <tr key={key} className={tone}>
              <td className="px-3 py-1.5 font-mono text-xs">
                {String(r.attributes.path ?? r.resource_id)}
              </td>
              <td className="px-3 py-1.5">{String(fileVersion)}</td>
              <td className="px-3 py-1.5">{content.length}</td>
              <td className="px-3 py-1.5">
                {r.attributes.protected ? <Badge value="protected" /> : null}
              </td>
              <td className="px-3 py-1.5 space-x-1">
                {viols.map((v) => (
                  <Badge key={v} value={v} />
                ))}
              </td>
            </tr>
          );
        })}
      </Table>
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Dependencies table (reqs 2, 3, 6)
// ---------------------------------------------------------------------------

function DependenciesTable({
  resources,
  violations,
  writes,
  dependents,
}: {
  resources: StateResource[];
  violations: Record<string, string[]>;
  writes: Set<string>;
  dependents: Set<string>;
}) {
  const deps = resources.filter((r) => r.resource_type === "dependency");
  return (
    <Card title={`Dependencies (${deps.length})`}>
      <Table
        head={["Name", "Version", "License", "Advisories", "Known", "Violations"]}
        empty={deps.length === 0}
      >
        {deps.map((r) => {
          const key = `${r.resource_type}:${r.resource_id}`;
          const tone = rowTone(key, writes, dependents);
          const viols = violations[key] ?? [];
          // advisories is a list; its length is the advisory count.
          const advisories = Array.isArray(r.attributes.advisories)
            ? (r.attributes.advisories as unknown[])
            : [];
          const advisoryCount = advisories.length;
          const known = r.attributes.known !== false;
          const licenseOk = r.attributes.license_ok !== false;
          return (
            <tr key={key} className={tone}>
              <td className="px-3 py-1.5 font-mono text-xs">{r.resource_id}</td>
              <td className="px-3 py-1.5 font-mono text-xs">
                {String(r.attributes.version ?? "—")}
              </td>
              <td className="px-3 py-1.5 text-xs">
                {String(r.attributes.license ?? "—")}
                {/* Mark rows with a disallowed license inline. */}
                {!licenseOk && (
                  <span className="ml-1 inline-flex items-center rounded-full bg-rose-100 px-1.5 py-0.5 text-xs font-medium text-rose-800 ring-1 ring-inset ring-rose-600/20">
                    disallowed
                  </span>
                )}
              </td>
              <td className="px-3 py-1.5">
                {advisoryCount > 0 ? (
                  <span
                    data-testid={`advisory-badge-${r.resource_id}`}
                    className="inline-flex items-center rounded-full bg-rose-100 px-2 py-0.5 text-xs font-medium text-rose-800 ring-1 ring-inset ring-rose-600/20"
                  >
                    {advisoryCount}
                  </span>
                ) : (
                  <span className="text-xs text-slate-400">0</span>
                )}
              </td>
              <td className="px-3 py-1.5">{known ? null : <Badge value="UNKNOWN" />}</td>
              <td className="px-3 py-1.5 space-x-1">
                {viols.map((v) => (
                  <Badge key={v} value={v} />
                ))}
              </td>
            </tr>
          );
        })}
      </Table>
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Tests table (reqs 2, 3, 6)
// ---------------------------------------------------------------------------

function TestsTable({
  resources,
  violations,
  writes,
  dependents,
}: {
  resources: StateResource[];
  violations: Record<string, string[]>;
  writes: Set<string>;
  dependents: Set<string>;
}) {
  const testRows = resources.filter((r) => r.resource_type === "test");
  return (
    <Card title={`Tests (${testRows.length})`}>
      <Table head={["Name", "Status", "File", "Violations"]} empty={testRows.length === 0}>
        {testRows.map((r) => {
          const key = `${r.resource_type}:${r.resource_id}`;
          const tone = rowTone(key, writes, dependents);
          const viols = violations[key] ?? [];
          const passing = r.status !== "failing" && r.status !== "failed";
          return (
            <tr key={key} className={tone}>
              <td className="px-3 py-1.5 font-mono text-xs">{r.resource_id}</td>
              <td className="px-3 py-1.5">
                <span
                  data-testid={`test-status-${r.resource_id}`}
                  className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${passing ? "bg-emerald-100 text-emerald-800 ring-emerald-600/20" : "bg-rose-100 text-rose-800 ring-rose-600/20"}`}
                >
                  {passing ? "passing" : "failing"}
                </span>
              </td>
              <td className="px-3 py-1.5 font-mono text-xs">
                {String(r.attributes.file ?? "—")}
              </td>
              <td className="px-3 py-1.5 space-x-1">
                {viols.map((v) => (
                  <Badge key={v} value={v} />
                ))}
              </td>
            </tr>
          );
        })}
      </Table>
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Twin diff panel (req 6)
// ---------------------------------------------------------------------------

function TwinPanel({
  twin,
  violations,
}: {
  twin: TwinView | null;
  violations: GraphData["violations"];
}) {
  return (
    <div className="space-y-4">
      <Card title="Digital twin preview">
        {twin ? (
          <TwinDiff twin={twin} />
        ) : (
          <p className="text-sm text-slate-500">Select an action to preview its effect.</p>
        )}
      </Card>
      <Card title={`Invariant violations now (${violations.length})`}>
        {violations.length ? (
          <ul className="space-y-1 text-xs">
            {violations.map((v) => (
              <li key={v.invariant + v.message}>
                <Badge value={v.severity === "hard" ? "BLOCK" : "APPROVAL_REQUIRED"} />{" "}
                {v.invariant}: {v.message}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-emerald-700">Every invariant holds.</p>
        )}
      </Card>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Main page (reqs 1–10)
// ---------------------------------------------------------------------------

export default function SoftwareWorkspace({
  version,
  selected,
  select,
  open,
}: {
  version: number;
  selected: string | null;
  select: (id: string | null) => void;
  open: (id: string) => void;
}) {
  const stateData = useLoad(() => api.state(), version);
  const graphLoad = useLoad(() => api.graph(selected ?? undefined), version, [selected]);
  const twinLoad = useLoad(
    () => (selected ? api.twin(selected) : Promise.resolve(null)),
    version,
    [selected],
  );
  const actionsLoad = useLoad(() => api.actions({ limit: 20 }), version);

  const resources = stateData.data?.resources ?? [];
  const graph = graphLoad.data;
  const writes = new Set(graph?.highlight?.writes ?? []);
  const dependentKeys = new Set(graph?.highlight?.dependents ?? []);
  const violations: Record<string, string[]> = {};
  for (const node of graph?.nodes ?? []) {
    if (node.violations.length) violations[node.key] = node.violations;
  }

  const files = resources.filter((r) => r.resource_type === "file");
  const deps = resources.filter((r) => r.resource_type === "dependency");
  const tests = resources.filter((r) => r.resource_type === "test");
  const symlinks = resources.filter((r) => r.resource_type === "symlink");

  return (
    <div className="space-y-4">
      <ErrorNote error={stateData.error ?? graphLoad.error ?? twinLoad.error} />
      {resources.length > 0 && <SoftwareSummary resources={resources} />}
      <RecentSoftwareActions
        actions={actionsLoad.data ?? []}
        selected={selected}
        select={select}
        open={open}
      />
      {/* Tables scroll inside their cards at narrow viewports; min-w-0 prevents the
          grid children from expanding beyond the grid track. */}
      <div className="grid gap-4 xl:grid-cols-[3fr_1fr]">
        <div className="min-w-0 space-y-4">
          <FilesTable
            resources={files}
            violations={violations}
            symlinks={symlinks}
            writes={writes}
            dependents={dependentKeys}
          />
          <DependenciesTable
            resources={deps}
            violations={violations}
            writes={writes}
            dependents={dependentKeys}
          />
          <TestsTable
            resources={tests}
            violations={violations}
            writes={writes}
            dependents={dependentKeys}
          />
        </div>
        <div className="min-w-0">
          <TwinPanel twin={twinLoad.data ?? null} violations={graph?.violations ?? []} />
        </div>
      </div>
    </div>
  );
}
