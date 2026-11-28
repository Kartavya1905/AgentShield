import { useEffect, useState } from "react";
import { api } from "../api";
import type { ActionRecord, AuditEvent } from "../types";
import { Badge, Card, ErrorNote, Json, Table, short, useLoad, when } from "../ui";

const STATUSES = ["", "AUTHORIZED", "COMMITTED", "REJECTED", "AWAITING_APPROVAL", "DEFERRED", "EXPIRED", "FAILED"];

export function DecisionDetail({ record, timeline }: { record: ActionRecord; timeline: AuditEvent[] }) {
  const d = record.decision;
  const p = record.action.proposal;
  const predicted = d.predicted_consequences;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <Badge value={d.status} />
        <Badge value={record.status} />
        <span className="font-mono text-xs text-slate-500">{record.action.action_id}</span>
      </div>
      <dl className="grid gap-x-4 gap-y-1.5 text-sm md:grid-cols-[auto_1fr]">
        <dt className="text-slate-500">Proposal</dt>
        <dd className="font-mono text-xs">
          {p.agent_id}: {p.tool}.{p.operation} {p.target.resource_type}:{p.target.resource_id} {JSON.stringify(p.parameters)}
        </dd>
        <dt className="text-slate-500">Reason codes</dt>
        <dd className="flex flex-wrap gap-1">
          {d.reason_codes.length ? d.reason_codes.map((c) => <code key={c} className="rounded bg-slate-100 px-1.5 py-0.5 text-xs">{c}</code>) : "none"}
        </dd>
        <dt className="text-slate-500">Decided by</dt>
        <dd>{d.responsible_module}</dd>
        {d.violated_constraints.length > 0 && (
          <>
            <dt className="text-slate-500">Violated</dt>
            <dd className="font-mono text-xs text-rose-700">{d.violated_constraints.join(", ")}</dd>
          </>
        )}
        <dt className="text-slate-500">Explanation</dt>
        <dd>
          <ul className="list-disc pl-5 text-xs">
            {record.details.length ? record.details.map((x) => <li key={x}>{x}</li>) : <li>No findings.</li>}
          </ul>
        </dd>
        {record.waiting_on.length > 0 && (
          <>
            <dt className="text-slate-500">Waiting on</dt>
            <dd className="font-mono text-xs">{record.waiting_on.join(", ")} (deferred {record.deferrals}×)</dd>
          </>
        )}
        {p.replan_of && (
          <>
            <dt className="text-slate-500">Alternative to</dt>
            <dd className="font-mono text-xs">{p.replan_of}</dd>
          </>
        )}
        <dt className="text-slate-500">Bound to</dt>
        <dd className="font-mono text-xs">
          digest {short(d.digest, 14)}, policy {short(d.policy_version, 10)}, expires {when(d.expires_at)}
        </dd>
        <dt className="text-slate-500">Provenance</dt>
        <dd className="text-xs">
          {p.provenance.length ? p.provenance.map((r) => `${r.source} (${r.role})`).join(", ") : "task objective only"}
        </dd>
      </dl>
      {predicted.alternatives && predicted.alternatives.length > 0 && (
        <div>
          <h3 className="label">Verified alternatives</h3>
          <ul className="space-y-1 text-sm">
            {predicted.alternatives.map((alt) => (
              <li key={alt.alternative_id} className="rounded border border-violet-200 bg-violet-50 px-2 py-1">
                <span className="font-medium">{alt.alternative_id}</span>:{" "}
                {alt.steps.map((s) => `${s.operation} ${s.target} ${JSON.stringify(s.parameters)}`).join(" → ")}
                <span className="ml-2 text-xs text-slate-500">
                  goal {alt.goal_met === null ? "not checked" : alt.goal_met ? "met" : "missed"}
                  {alt.needs_approval ? ", needs approval" : ""}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
      <div>
        <h3 className="label">Predicted consequences</h3>
        <Json value={predicted} />
      </div>
      <div>
        <h3 className="label">Timeline</h3>
        <ol className="space-y-1 text-xs">
          {timeline.map((e) => (
            <li key={e.seq} className="flex gap-3">
              <span className="w-12 font-mono text-slate-400">#{e.seq}</span>
              <span className="font-mono">{e.event_type}</span>
              <span className="ml-auto text-slate-400">{when(e.timestamp)}</span>
            </li>
          ))}
        </ol>
      </div>
    </div>
  );
}

export default function Decisions({ version, selected, select }: { version: number; selected: string | null; select: (id: string | null) => void }) {
  const [status, setStatus] = useState("");
  const [agent, setAgent] = useState("");
  const actions = useLoad(() => api.actions({ status, agent_id: agent, limit: 300 }), version, [status, agent]);
  const [detail, setDetail] = useState<{ record: ActionRecord; timeline: AuditEvent[] } | null>(null);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (!selected) return setDetail(null);
    Promise.all([api.record(selected), api.events({ action_id: selected, limit: 200 })])
      .then(([record, timeline]) => {
        setDetail({ record, timeline });
        setError(null);
      })
      .catch(setError);
  }, [selected, version]);

  return (
    <div className="grid gap-4 xl:grid-cols-[3fr_2fr]">
      <Card
        title="Safety decisions"
        actions={
          <>
            <select aria-label="Status filter" className="field w-auto py-1" value={status} onChange={(e) => setStatus(e.target.value)}>
              {STATUSES.map((s) => (
                <option key={s} value={s}>
                  {s || "All statuses"}
                </option>
              ))}
            </select>
            <input aria-label="Agent filter" className="field w-36 py-1" placeholder="Agent" value={agent} onChange={(e) => setAgent(e.target.value)} />
          </>
        }
      >
        <ErrorNote error={actions.error} />
        <Table head={["Time", "Agent", "Action", "Decision", "Reasons", "Status"]} empty={actions.data?.length === 0}>
          {actions.data?.map((a) => (
            <tr
              key={a.action_id}
              className={`cursor-pointer hover:bg-slate-50 ${selected === a.action_id ? "bg-sky-50" : ""}`}
              onClick={() => select(a.action_id)}
            >
              <td className="px-3 py-2 whitespace-nowrap text-slate-500">{when(a.created_at)}</td>
              <td className="px-3 py-2">{a.agent_id}</td>
              <td className="px-3 py-2 font-mono text-xs">
                {a.operation} {a.target}
              </td>
              <td className="px-3 py-2">
                <Badge value={a.decision_status} />
              </td>
              <td className="px-3 py-2 text-xs text-slate-600">{a.reason_codes.join(", ") || "—"}</td>
              <td className="px-3 py-2">
                <Badge value={a.status} />
              </td>
            </tr>
          ))}
        </Table>
      </Card>
      <Card title="Decision detail" actions={selected && <button className="btn-quiet" onClick={() => select(null)}>Close</button>}>
        <ErrorNote error={error} />
        {detail ? <DecisionDetail record={detail.record} timeline={detail.timeline} /> : <p className="text-sm text-slate-500">Select a decision to see why it was made.</p>}
      </Card>
    </div>
  );
}
