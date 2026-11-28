import { api } from "../api";
import { Badge, Card, ErrorNote, Stat, Table, short, useLoad, when } from "../ui";

const ORDER = ["ALLOW", "APPROVAL_REQUIRED", "DEFER", "REPLAN", "BLOCK"];
const BAR: Record<string, string> = {
  ALLOW: "bg-emerald-500",
  APPROVAL_REQUIRED: "bg-sky-500",
  DEFER: "bg-amber-500",
  REPLAN: "bg-violet-500",
  BLOCK: "bg-rose-500",
};

export default function Overview({ version, open }: { version: number; open: (id: string) => void }) {
  const overview = useLoad(api.overview, version);
  const recent = useLoad(() => api.actions({ limit: 8 }), version);
  const o = overview.data;
  const total = o ? Object.values(o.decisions_by_status).reduce((a, b) => a + b, 0) : 0;
  return (
    <div className="space-y-4">
      <ErrorNote error={overview.error ?? recent.error} />
      {o && (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-6">
            <Stat label="Agents" value={o.agents} />
            <Stat label="Tasks" value={o.tasks} />
            <Stat label="Contracts" value={o.contracts} />
            <Stat label="Awaiting approval" value={o.pending_approvals} tone="sky" />
            <Stat label="Waiting (deferred)" value={o.deferred} tone="amber" />
            <Stat label="Incidents" value={o.incidents} tone={o.incidents ? "rose" : "slate"} />
          </div>
          <div className="grid gap-4 lg:grid-cols-3">
            <Card title={`Decisions (${total})`}>
              <div className="space-y-2">
                {ORDER.map((status) => {
                  const n = o.decisions_by_status[status] ?? 0;
                  return (
                    <div key={status} className="text-sm">
                      <div className="flex items-center justify-between">
                        <Badge value={status} />
                        <span className="tabular-nums">{n}</span>
                      </div>
                      <div className="mt-1 h-1.5 rounded bg-slate-100">
                        <div
                          className={`h-1.5 rounded ${BAR[status]}`}
                          style={{ width: total ? `${(100 * n) / total}%` : 0 }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </Card>
            <Card title="System">
              <dl className="grid grid-cols-2 gap-y-2 text-sm">
                <dt className="text-slate-500">Mode</dt>
                <dd>{o.mode === "C" ? "AgentShield (full)" : `Baseline ${o.mode}`}</dd>
                <dt className="text-slate-500">Environment</dt>
                <dd>
                  {o.environment} ({o.resources} resources)
                </dd>
                <dt className="text-slate-500">Event chain</dt>
                <dd className="font-mono text-xs">
                  #{o.events.head_seq} {short(o.events.head_hash, 10)}
                </dd>
                <dt className="text-slate-500">Policy version</dt>
                <dd className="font-mono text-xs">{short(o.policy_version, 10)}</dd>
              </dl>
            </Card>
            <Card title="Actions by status">
              <div className="flex flex-wrap gap-2">
                {Object.entries(o.actions_by_status).map(([status, n]) => (
                  <span key={status} className="flex items-center gap-1.5 text-sm">
                    <Badge value={status} /> <span className="tabular-nums">{n}</span>
                  </span>
                ))}
                {!Object.keys(o.actions_by_status).length && (
                  <span className="text-sm text-slate-500">No actions yet.</span>
                )}
              </div>
            </Card>
          </div>
        </>
      )}
      <Card title="Latest decisions">
        <Table head={["Time", "Agent", "Action", "Decision", "Status"]} empty={recent.data?.length === 0}>
          {recent.data?.map((a) => (
            <tr key={a.action_id} className="cursor-pointer hover:bg-slate-50" onClick={() => open(a.action_id)}>
              <td className="px-3 py-2 whitespace-nowrap text-slate-500">{when(a.created_at)}</td>
              <td className="px-3 py-2">{a.agent_id}</td>
              <td className="px-3 py-2 font-mono text-xs">
                {a.operation} {a.target}
              </td>
              <td className="px-3 py-2">
                <Badge value={a.decision_status} />
              </td>
              <td className="px-3 py-2">
                <Badge value={a.status} />
              </td>
            </tr>
          ))}
        </Table>
      </Card>
    </div>
  );
}
