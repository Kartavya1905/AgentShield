import { useState } from "react";
import { api, type StreamStatus } from "../api";
import type { AuditEvent, Role } from "../types";
import { Badge, Card, ErrorNote, short, useLoad, when } from "../ui";

const TONE: Record<string, string> = {
  decision: "border-l-sky-500",
  execution: "border-l-emerald-500",
  incident: "border-l-rose-500",
  state: "border-l-indigo-400",
  sync: "border-l-amber-500",
  immune: "border-l-violet-500",
};

function summary(e: AuditEvent): string {
  const p = e.payload as Record<string, any>;
  if (e.event_type === "decision.made" || e.event_type === "decision.approved") {
    const d = p.decision ?? {};
    return `${d.status} ${(d.reason_codes ?? []).join(", ")}`.trim();
  }
  if (e.event_type === "gateway.proposal") return `${p.operation} ${p.target}`;
  if (e.event_type === "execution.finished") return `${p.status}${p.error ? `: ${p.error}` : ""}`;
  if (e.event_type === "state.transition") return `${p.kind} → ${short(p.post_hash, 10)}`;
  if (e.event_type.startsWith("incident.")) return JSON.stringify(p).slice(0, 120);
  return "";
}

export default function Live({
  version,
  role,
  events,
  status,
  open,
}: {
  version: number;
  role: Role;
  events: AuditEvent[];
  status: StreamStatus;
  open: (id: string) => void;
}) {
  const approvals = useLoad(api.approvals, version);
  const [filter, setFilter] = useState("");
  const [error, setError] = useState<unknown>(null);
  const act = async (fn: () => Promise<unknown>) => {
    try {
      await fn();
      setError(null);
    } catch (e) {
      setError(e);
    }
    approvals.reload();
  };
  const shown = events.filter((e) => !filter || e.event_type.startsWith(filter)).slice(-150).reverse();

  return (
    <div className="grid gap-4 xl:grid-cols-[2fr_3fr]">
      <Card title={`Approval queue (${approvals.data?.length ?? 0})`}>
        <ErrorNote error={error ?? approvals.error} />
        {approvals.data?.length === 0 && <p className="text-sm text-slate-500">Nothing is waiting for a human.</p>}
        <ul className="space-y-3">
          {approvals.data?.map((a) => (
            <li key={a.action_id} className="rounded-md border border-sky-200 bg-sky-50/50 p-3">
              <div className="flex items-center justify-between gap-2">
                <button className="text-left font-mono text-xs text-sky-800 hover:underline" onClick={() => open(a.action_id)}>
                  {a.agent_id}: {a.operation} {a.target}
                </button>
                <Badge value="APPROVAL_REQUIRED" />
              </div>
              <ul className="mt-2 list-disc pl-5 text-xs text-slate-700">
                {a.details.map((d) => (
                  <li key={d}>{d}</li>
                ))}
              </ul>
              <p className="mt-1 text-xs text-slate-500">Approval re-runs every check; it can never lift a hard block.</p>
              {role === "operator" && (
                <div className="mt-2 flex gap-2">
                  <button className="btn" onClick={() => act(() => api.approve(a.action_id))}>
                    Approve
                  </button>
                  <button
                    className="btn-quiet"
                    onClick={() => {
                      const reason = window.prompt("Reason for denying?") ?? "";
                      if (reason) void act(() => api.deny(a.action_id, reason));
                    }}
                  >
                    Deny
                  </button>
                </div>
              )}
            </li>
          ))}
        </ul>
      </Card>
      <Card
        title="Live events"
        actions={
          <>
            <select aria-label="Event filter" className="field w-auto py-1" value={filter} onChange={(e) => setFilter(e.target.value)}>
              <option value="">All events</option>
              {["decision", "gateway", "execution", "state", "sync", "immune", "incident", "passport", "replan"].map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </select>
            <span
              data-testid="stream-status"
              className={`text-xs font-medium ${status === "live" ? "text-emerald-700" : "text-amber-700"}`}
            >
              ● {status}
            </span>
          </>
        }
      >
        <ol className="max-h-[70vh] space-y-1 overflow-y-auto">
          {shown.map((e) => (
            <li
              key={e.seq}
              className={`flex flex-wrap items-baseline gap-x-3 border-l-4 bg-slate-50 px-2 py-1 text-xs ${TONE[e.event_type.split(".")[0]] ?? "border-l-slate-300"}`}
            >
              <span className="w-12 font-mono text-slate-400">#{e.seq}</span>
              <span className="w-40 font-mono">{e.event_type}</span>
              {e.correlation.action_id ? (
                <button className="font-mono text-sky-700 hover:underline" onClick={() => open(e.correlation.action_id!)}>
                  {short(e.correlation.action_id, 14)}
                </button>
              ) : (
                <span className="text-slate-400">{e.correlation.agent_id ?? ""}</span>
              )}
              <span className="text-slate-700">{summary(e)}</span>
              <span className="ml-auto text-slate-400">{when(e.timestamp)}</span>
            </li>
          ))}
          {!shown.length && <li className="text-sm text-slate-500">Waiting for events…</li>}
        </ol>
      </Card>
    </div>
  );
}
