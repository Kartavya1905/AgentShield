import { useState } from "react";
import { api } from "../api";
import type { AuditEvent, ReplayState } from "../types";
import { Badge, Card, ErrorNote, Json, Table, short, useLoad, when } from "../ui";

export function Conflicts({ version, open }: { version: number; open: (id: string) => void }) {
  const rows = useLoad(api.conflicts, version);
  return (
    <Card title="Multi-agent conflicts">
      <ErrorNote error={rows.error} />
      <Table head={["Time", "Agent", "Action", "Conflict", "Waiting on / preempted by", "Status"]} empty={rows.data?.length === 0}>
        {rows.data?.map((r) => (
          <tr key={r.action_id} className="cursor-pointer align-top hover:bg-slate-50" onClick={() => open(r.action_id)}>
            <td className="px-3 py-2 whitespace-nowrap text-slate-500">{when(r.created_at)}</td>
            <td className="px-3 py-2">{r.agent_id}</td>
            <td className="px-3 py-2 font-mono text-xs">
              {r.operation} {r.target}
            </td>
            <td className="px-3 py-2 text-xs">
              {r.conflicts.length
                ? r.conflicts.map((c) => (
                    <div key={c.other_action + c.kind}>
                      {c.kind.replace("_", "-")} with {short(c.other_action, 14)} on {c.resources.join(", ")}
                    </div>
                  ))
                : r.preempted_by
                  ? "yielded to higher-priority work on the same resource"
                  : "safe only with, or only without, other pending actions"}
            </td>
            <td className="px-3 py-2 font-mono text-xs">
              {r.preempted_by ? `preempted by ${short(r.preempted_by, 14)}` : r.waiting_on.map((w) => short(w, 14)).join(", ") || "—"}
              {r.deferrals > 0 && <div className="text-slate-500">deferred {r.deferrals}×</div>}
            </td>
            <td className="px-3 py-2">
              <Badge value={r.status} />
            </td>
          </tr>
        ))}
      </Table>
    </Card>
  );
}

export function Incidents({ version, open }: { version: number; open: (id: string) => void }) {
  const incidents = useLoad(api.incidents, version);
  const [timeline, setTimeline] = useState<AuditEvent[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const show = (seq: number) => api.incident(seq).then(setTimeline).catch(setError);
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card title="Incidents">
        <ErrorNote error={error ?? incidents.error} />
        {incidents.data?.length === 0 && <p className="text-sm text-slate-500">No incidents recorded: no drift, partial runs or stale commits.</p>}
        <ul className="space-y-2">
          {incidents.data?.map((e) => (
            <li key={e.seq}>
              <button className="w-full rounded-md border border-rose-200 bg-rose-50/60 p-2 text-left text-sm hover:bg-rose-50" onClick={() => show(e.seq)}>
                <span className="font-mono text-xs text-slate-500">#{e.seq}</span> <span className="font-medium">{e.event_type}</span>
                <span className="ml-2 text-xs text-slate-500">{when(e.timestamp)}</span>
                <div className="mt-1 font-mono text-xs text-slate-700">{JSON.stringify(e.payload)}</div>
              </button>
            </li>
          ))}
        </ul>
      </Card>
      <Card title="Incident timeline">
        {!timeline && <p className="text-sm text-slate-500">Select an incident to reconstruct what happened around it.</p>}
        <ol className="space-y-1 text-xs">
          {timeline?.map((e) => (
            <li key={e.seq} className="flex gap-3">
              <span className="w-12 font-mono text-slate-400">#{e.seq}</span>
              <span className={`font-mono ${e.event_type.startsWith("incident.") ? "text-rose-700" : ""}`}>{e.event_type}</span>
              {e.correlation.action_id && (
                <button className="font-mono text-sky-700 hover:underline" onClick={() => open(e.correlation.action_id!)}>
                  {short(e.correlation.action_id, 14)}
                </button>
              )}
              <span className="ml-auto text-slate-400">{when(e.timestamp)}</span>
            </li>
          ))}
        </ol>
      </Card>
    </div>
  );
}

export function Replay({ version }: { version: number }) {
  const steps = useLoad(api.replaySteps, version);
  const verify = useLoad(api.verify, version);
  const [state, setState] = useState<ReplayState | null>(null);
  const [error, setError] = useState<unknown>(null);
  const r = steps.data;
  return (
    <div className="space-y-4">
      <ErrorNote error={error ?? steps.error ?? verify.error} />
      <div className="grid gap-3 md:grid-cols-3">
        <Card title="Event chain">
          <p className={`text-sm font-medium ${verify.data?.ok ? "text-emerald-700" : "text-rose-700"}`} data-testid="chain-status">
            {verify.data ? (verify.data.ok ? `Intact (${verify.data.checked} events)` : `Broken: ${verify.data.reason}`) : "…"}
          </p>
        </Card>
        <Card title="Replay">
          <p className="text-sm" data-testid="replay-accuracy">
            {r ? `${r.matched} of ${r.transitions} recorded states reproduced` : "…"}
          </p>
        </Card>
        <Card title="Accuracy">
          <p className="text-2xl font-semibold tabular-nums">{r?.accuracy == null ? "n/a" : `${(100 * r.accuracy).toFixed(1)}%`}</p>
        </Card>
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="Recorded transitions (replayed on the twin, never executed)">
          <Table head={["Event", "Kind", "Action", "Recorded hash", "Replayed"]}>
            {r?.steps.map((s) => (
              <tr
                key={s.seq}
                className="cursor-pointer hover:bg-slate-50"
                onClick={() => api.replayState(s.seq).then(setState).catch(setError)}
              >
                <td className="px-3 py-1.5 font-mono text-xs">#{s.seq}</td>
                <td className="px-3 py-1.5 text-xs">{s.kind}</td>
                <td className="px-3 py-1.5 font-mono text-xs">{short(s.action_id, 18)}</td>
                <td className="px-3 py-1.5 font-mono text-xs">{short(s.expected, 10)}</td>
                <td className="px-3 py-1.5 text-xs">{s.match ? <span className="text-emerald-700">match</span> : <span className="text-rose-700">MISMATCH</span>}</td>
              </tr>
            ))}
          </Table>
        </Card>
        <Card title={state ? `State after event #${state.seq}` : "Replayed state"}>
          {state ? (
            <>
              <p className="mb-2 font-mono text-xs text-slate-500">hash {short(state.state_hash, 16)}</p>
              <Table head={["Resource", "Status", "Attributes"]}>
                {state.resources.map((res) => (
                  <tr key={res.resource_type + res.resource_id}>
                    <td className="px-3 py-1 font-mono text-xs">
                      {res.resource_type}:{res.resource_id}
                    </td>
                    <td className="px-3 py-1 text-xs">{res.status}</td>
                    <td className="px-3 py-1 font-mono text-xs text-slate-600">{JSON.stringify(res.attributes)}</td>
                  </tr>
                ))}
              </Table>
            </>
          ) : (
            <p className="text-sm text-slate-500">Select a transition to rebuild the state at that point.</p>
          )}
        </Card>
      </div>
      {r && !r.integrity_ok && <Json value={r} />}
    </div>
  );
}
