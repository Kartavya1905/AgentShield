import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { ApiError } from "./api";

const STATUS_STYLE: Record<string, string> = {
  ALLOW: "bg-emerald-100 text-emerald-800 ring-emerald-600/20",
  AUTHORIZED: "bg-emerald-100 text-emerald-800 ring-emerald-600/20",
  COMMITTED: "bg-emerald-50 text-emerald-700 ring-emerald-600/20",
  BLOCK: "bg-rose-100 text-rose-800 ring-rose-600/20",
  REJECTED: "bg-rose-50 text-rose-700 ring-rose-600/20",
  FAILED: "bg-rose-50 text-rose-700 ring-rose-600/20",
  DEFER: "bg-amber-100 text-amber-800 ring-amber-600/20",
  DEFERRED: "bg-amber-100 text-amber-800 ring-amber-600/20",
  APPROVAL_REQUIRED: "bg-sky-100 text-sky-800 ring-sky-600/20",
  AWAITING_APPROVAL: "bg-sky-100 text-sky-800 ring-sky-600/20",
  REPLAN: "bg-violet-100 text-violet-800 ring-violet-600/20",
  EXPIRED: "bg-slate-100 text-slate-600 ring-slate-500/20",
  EXECUTING: "bg-indigo-100 text-indigo-800 ring-indigo-600/20",
};

export function Badge({ value }: { value: string }) {
  const style = STATUS_STYLE[value] ?? "bg-slate-100 text-slate-700 ring-slate-500/20";
  return (
    <span
      data-testid="badge"
      className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${style}`}
    >
      {value.replaceAll("_", " ")}
    </span>
  );
}

export function Card({ title, actions, children }: { title?: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <section className="min-w-0 rounded-lg border border-slate-200 bg-white shadow-sm">
      {(title || actions) && (
        <header className="flex items-center justify-between gap-2 border-b border-slate-200 px-4 py-2.5">
          <h2 className="text-sm font-semibold text-slate-800">{title}</h2>
          <div className="flex items-center gap-2">{actions}</div>
        </header>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

export function Stat({ label, value, tone = "slate" }: { label: string; value: ReactNode; tone?: string }) {
  const tones: Record<string, string> = {
    slate: "text-slate-900",
    rose: "text-rose-700",
    amber: "text-amber-700",
    sky: "text-sky-700",
    emerald: "text-emerald-700",
  };
  return (
    <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 shadow-sm">
      <div className="text-xs font-medium uppercase tracking-wide text-slate-500">{label}</div>
      <div className={`mt-1 text-2xl font-semibold tabular-nums ${tones[tone] ?? tones.slate}`}>{value}</div>
    </div>
  );
}

export function Table({ head, children, empty }: { head: string[]; children: ReactNode; empty?: boolean }) {
  return (
    <div className="overflow-x-auto">
      <table className="min-w-full text-left text-sm">
        <thead>
          <tr className="border-b border-slate-200 text-xs uppercase tracking-wide text-slate-500">
            {head.map((h) => (
              <th key={h} className="px-3 py-2 font-medium">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100">{children}</tbody>
      </table>
      {empty && <p className="px-3 py-6 text-center text-sm text-slate-500">Nothing recorded yet.</p>}
    </div>
  );
}

export function ErrorNote({ error }: { error: unknown }) {
  if (!error) return null;
  const message =
    error instanceof ApiError ? `${error.code}: ${error.message}` : error instanceof Error ? error.message : String(error);
  return (
    <p role="alert" className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-800">
      {message}
    </p>
  );
}

export function Json({ value }: { value: unknown }) {
  return (
    <pre className="max-h-80 overflow-auto rounded-md bg-slate-950 p-3 text-xs leading-relaxed text-slate-100">
      {JSON.stringify(value, null, 2)}
    </pre>
  );
}

export const short = (value: string | null | undefined, n = 12) =>
  value ? (value.length > n ? value.slice(0, n) + "…" : value) : "—";

export const when = (iso: string | null | undefined) =>
  iso ? new Date(iso).toLocaleString(undefined, { dateStyle: "short", timeStyle: "medium" }) : "—";

/** Load data; reload whenever `version` (bumped by the live event stream) or `deps` change. */
export function useLoad<T>(load: () => Promise<T>, version: number, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<unknown>(null);
  const latest = useRef(load);
  latest.current = load;
  const reload = useCallback(() => {
    latest
      .current()
      .then((value) => {
        setData(value);
        setError(null);
      })
      .catch(setError);
  }, []);
  useEffect(reload, [reload, version, ...deps]);
  return { data, error, reload };
}
