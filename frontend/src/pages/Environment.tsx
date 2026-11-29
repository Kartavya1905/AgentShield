import { Background, Controls, MarkerType, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useMemo } from "react";
import { api } from "../api";
import type { GraphData, TwinView } from "../types";
import { Badge, Card, ErrorNote, short, useLoad } from "../ui";

// Deterministic layout: one row per resource type, in dependency order.
const COLUMNS = ["service", "load_balancer", "network_link", "cluster", "server", "database", "replica", "volume", "backup"];

function layout(graph: GraphData): { nodes: Node[]; edges: Edge[] } {
  const rows: Record<string, number> = {};
  const writes = new Set(graph.highlight?.writes ?? []);
  const impacted = new Set(graph.highlight?.dependents ?? []);
  const keys = new Set(graph.nodes.map((n) => n.key));
  const nodes: Node[] = graph.nodes.map((n) => {
    const column = COLUMNS.includes(n.type) ? COLUMNS.indexOf(n.type) : COLUMNS.length;
    const row = (rows[n.type] = (rows[n.type] ?? -1) + 1);
    const tone = writes.has(n.key)
      ? "#e11d48"
      : impacted.has(n.key)
        ? "#d97706"
        : n.violations.length
          ? "#be123c"
          : n.status === "active" || n.status === "available"
            ? "#059669"
            : "#64748b";
    return {
      id: n.key,
      position: { x: row * 185, y: column * 92 },
      data: { label: `${n.type}\n${n.id}\n${n.status}` },
      style: {
        border: `2px solid ${tone}`,
        borderRadius: 8,
        padding: 6,
        width: 160,
        fontSize: 11,
        whiteSpace: "pre-line",
        background: writes.has(n.key) ? "#fff1f2" : impacted.has(n.key) ? "#fffbeb" : "#ffffff",
      },
    };
  });
  // Dangling targets (e.g. a load balancer still pointing at a removed server) get a ghost node.
  for (const e of graph.edges) {
    if (!keys.has(e.target)) {
      keys.add(e.target);
      const row = (rows.missing = (rows.missing ?? -1) + 1);
      nodes.push({
        id: e.target,
        position: { x: row * 185, y: (COLUMNS.length + 1) * 92 },
        data: { label: `${e.target}\nmissing` },
        style: { border: "2px dashed #e11d48", borderRadius: 8, padding: 6, width: 160, fontSize: 11, whiteSpace: "pre-line", color: "#9f1239" },
      });
    }
  }
  const edges: Edge[] = graph.edges.map((e) => ({
    id: `${e.source}-${e.relation}-${e.target}`,
    source: e.source,
    target: e.target,
    label: e.relation,
    labelStyle: { fontSize: 9 },
    animated: e.missing,
    style: { stroke: e.missing ? "#e11d48" : e.relation === "depends_on" ? "#0f172a" : "#94a3b8" },
    markerEnd: { type: MarkerType.ArrowClosed },
  }));
  return { nodes, edges };
}

export function TwinDiff({ twin }: { twin: TwinView }) {
  return (
    <div className="space-y-3 text-sm">
      <p>
        {twin.feasible_now ? "If executed now, the twin predicts:" : `Not executable now: ${twin.failures.join("; ")}`}
      </p>
      {twin.changes.map((c) => (
        <div key={c.key} className="rounded-md border border-slate-200 p-2">
          <div className="font-mono text-xs font-medium">{c.key}</div>
          {c.after === null ? (
            <p className="text-xs text-rose-700">removed</p>
          ) : c.before === null ? (
            <p className="text-xs text-emerald-700">created</p>
          ) : (
            <table className="mt-1 text-xs">
              <tbody>
                {c.fields.map((f) => {
                  const pick = (r: Record<string, unknown> | null) =>
                    JSON.stringify((r?.attributes as Record<string, unknown> | undefined)?.[f] ?? r?.[f] ?? null);
                  return (
                    <tr key={f}>
                      <td className="pr-3 text-slate-500">{f}</td>
                      <td className="pr-2 font-mono text-rose-700 line-through">{pick(c.before)}</td>
                      <td className="font-mono text-emerald-700">{pick(c.after)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      ))}
      {twin.new_violations.length > 0 && (
        <div>
          <h3 className="label">Would break</h3>
          <ul className="list-disc pl-5 text-xs text-rose-700">
            {twin.new_violations.map((v) => (
              <li key={v.message}>
                {v.invariant} ({v.severity}): {v.message}
              </li>
            ))}
          </ul>
        </div>
      )}
      <p className="font-mono text-xs text-slate-500">
        state {short(twin.current_state_hash, 10)} → predicted {short(twin.predicted_state_hash, 10)}
      </p>
    </div>
  );
}

export default function Environment({ version, selected, select }: { version: number; selected: string | null; select: (id: string | null) => void }) {
  const graph = useLoad(() => api.graph(selected ?? undefined), version, [selected]);
  const twin = useLoad(() => (selected ? api.twin(selected) : Promise.resolve(null)), version, [selected]);
  const recent = useLoad(() => api.actions({ limit: 50 }), version);
  const flow = useMemo(() => (graph.data ? layout(graph.data) : null), [graph.data]);

  return (
    <div className="space-y-4">
      <ErrorNote error={graph.error ?? twin.error} />
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <label className="flex items-center gap-2">
          <span className="text-slate-600">Show the effect of</span>
          <select aria-label="Action to inspect" className="field w-auto" value={selected ?? ""} onChange={(e) => select(e.target.value || null)}>
            <option value="">no action (current state)</option>
            {recent.data?.map((a) => (
              <option key={a.action_id} value={a.action_id}>
                {a.agent_id}: {a.operation} {a.target} ({a.decision_status})
              </option>
            ))}
          </select>
        </label>
        <span className="flex items-center gap-3 text-xs text-slate-500">
          <span className="text-rose-600">■ written</span>
          <span className="text-amber-600">■ depends on it</span>
          <span className="text-emerald-600">■ healthy</span>
          <span>dashed: missing target</span>
        </span>
      </div>
      <div className="grid gap-4 xl:grid-cols-[3fr_1fr]">
        <Card title="Resource dependency graph (committed state)">
          <div className="h-[560px]" data-testid="dependency-graph">
            {flow && (
              <ReactFlow nodes={flow.nodes} edges={flow.edges} fitView fitViewOptions={{ padding: 0.05 }} minZoom={0.15} nodesDraggable={false} proOptions={{ hideAttribution: true }}>
                <Background />
                <Controls showInteractive={false} />
              </ReactFlow>
            )}
          </div>
        </Card>
        <div className="space-y-4">
          <Card title="Digital twin">
            {twin.data ? <TwinDiff twin={twin.data} /> : <p className="text-sm text-slate-500">Pick an action to see its predicted effect.</p>}
          </Card>
          <Card title={`Invariant violations now (${graph.data?.violations.length ?? 0})`}>
            {graph.data?.violations.length ? (
              <ul className="space-y-1 text-xs">
                {graph.data.violations.map((v) => (
                  <li key={v.invariant + v.message}>
                    <Badge value={v.severity === "hard" ? "BLOCK" : "APPROVAL_REQUIRED"} /> {v.invariant}: {v.message}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-emerald-700">Every invariant holds.</p>
            )}
          </Card>
        </div>
      </div>
    </div>
  );
}
