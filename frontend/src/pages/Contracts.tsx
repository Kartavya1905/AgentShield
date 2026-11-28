import { useState, type FormEvent, type ReactNode } from "react";
import { api } from "../api";
import type { ContractEntry, Role } from "../types";
import { Badge, Card, ErrorNote, useLoad, when } from "../ui";

const list = (value: string) =>
  value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

function ContractNode(props: {
  entry: ContractEntry;
  role: Role;
  onRevoke: (id: string) => void;
  delegated: ReactNode[];
}) {
  const { entry, role, onRevoke, delegated } = props;
  const c = entry.contract;
  const state = entry.revoked_at ? "revoked" : entry.valid ? "valid" : "not valid";
  return (
    <li className="rounded-md border border-slate-200 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="font-mono text-xs text-slate-500">{c.contract_id}</span>
          <Badge value={entry.valid ? "ALLOW" : "BLOCK"} />
          <span className="text-xs text-slate-500">{state}</span>
        </div>
        {role === "operator" && !entry.revoked_at && (
          <button className="btn-danger" onClick={() => onRevoke(c.contract_id)}>
            Revoke
          </button>
        )}
      </div>
      <dl className="mt-2 grid gap-x-4 gap-y-1 text-sm md:grid-cols-[auto_1fr]">
        <dt className="text-slate-500">Agent / task</dt>
        <dd>
          {c.agent_id} on {c.task_id}
        </dd>
        <dt className="text-slate-500">Operations</dt>
        <dd className="font-mono text-xs">{c.permitted_operations.join(", ")}</dd>
        <dt className="text-slate-500">Allowed</dt>
        <dd className="font-mono text-xs">{c.allowed_resources.join(", ")}</dd>
        {c.prohibited_resources.length > 0 && (
          <>
            <dt className="text-slate-500">Prohibited</dt>
            <dd className="font-mono text-xs text-rose-700">{c.prohibited_resources.join(", ")}</dd>
          </>
        )}
        <dt className="text-slate-500">Limits</dt>
        <dd className="font-mono text-xs">{JSON.stringify(c.limits)}</dd>
        <dt className="text-slate-500">Delegation</dt>
        <dd>{c.may_delegate ? `allowed, depth ${c.max_delegation_depth}` : "not allowed"}</dd>
        <dt className="text-slate-500">Expires</dt>
        <dd>{when(c.expires_at)}</dd>
      </dl>
      {entry.problems.length > 0 && (
        <ul className="mt-2 list-disc pl-5 text-xs text-rose-700">
          {entry.problems.map((p) => (
            <li key={p.detail}>
              {p.code}: {p.detail}
            </li>
          ))}
        </ul>
      )}
      {delegated.length > 0 && (
        <ul className="mt-3 space-y-2 border-l-2 border-slate-200 pl-4">{delegated}</ul>
      )}
    </li>
  );
}

const FIELDS = [
  ["agent_id", "Agent ID", true],
  ["task_id", "Task ID", true],
  ["objective", "Objective", true],
  ["operations", "Operations (comma separated)", true],
  ["allowed", "Allowed resources, e.g. server:web-*", true],
  ["prohibited", "Prohibited resources", false],
  ["actions_limit", "Max executions (optional)", false],
  ["ttl", "Valid for (seconds)", false],
  ["depth", "Delegation depth (0 = none)", false],
] as const;
type FormKey = (typeof FIELDS)[number][0];

export default function Contracts({ version, role }: { version: number; role: Role }) {
  const contracts = useLoad(api.contracts, version);
  const [form, setForm] = useState<Record<FormKey, string>>({
    agent_id: "",
    task_id: "",
    objective: "",
    operations: "",
    allowed: "",
    prohibited: "",
    actions_limit: "",
    ttl: "3600",
    depth: "0",
  });
  const [error, setError] = useState<unknown>(null);

  const issue = async (event: FormEvent) => {
    event.preventDefault();
    const depth = Number(form.depth) || 0;
    try {
      await api.issueContract({
        agent_id: form.agent_id.trim(),
        task_id: form.task_id.trim(),
        objective: form.objective.trim(),
        permitted_tools: ["cloud"],
        permitted_operations: list(form.operations),
        allowed_resources: list(form.allowed),
        prohibited_resources: list(form.prohibited),
        limits: form.actions_limit ? { actions: Number(form.actions_limit) } : {},
        ttl_seconds: Number(form.ttl) || 3600,
        may_delegate: depth > 0,
        max_delegation_depth: depth,
      });
      setError(null);
      contracts.reload();
    } catch (e) {
      setError(e);
    }
  };

  const revoke = async (id: string) => {
    const reason = window.prompt("Reason for revoking this contract (and everything delegated from it)?");
    if (!reason) return;
    try {
      await api.revokeContract(id, reason);
      contracts.reload();
    } catch (e) {
      setError(e);
    }
  };

  const entries = contracts.data ?? [];
  const byParent = new Map<string, ContractEntry[]>();
  for (const entry of entries) {
    const parent = entry.contract.parent_contract_id ?? "";
    byParent.set(parent, [...(byParent.get(parent) ?? []), entry]);
  }
  const render = (entry: ContractEntry): ReactNode => (
    <ContractNode
      key={entry.contract.contract_id}
      entry={entry}
      role={role}
      onRevoke={revoke}
      delegated={(byParent.get(entry.contract.contract_id) ?? []).map(render)}
    />
  );

  return (
    <div className="space-y-4">
      {role === "operator" && (
        <Card title="Issue contract (signed by the local issuer)">
          <form onSubmit={issue} className="grid gap-3 md:grid-cols-3">
            {FIELDS.map(([key, label, required]) => (
              <label key={key}>
                <span className="label">{label}</span>
                <input
                  className="field"
                  value={form[key]}
                  onChange={(e) => setForm({ ...form, [key]: e.target.value })}
                  required={required}
                />
              </label>
            ))}
            <div className="md:col-span-3">
              <button className="btn">Issue contract</button>
            </div>
          </form>
        </Card>
      )}
      <ErrorNote error={error ?? contracts.error} />
      <Card title="Contracts and delegation">
        {entries.length === 0 ? (
          <p className="text-sm text-slate-500">No contracts issued yet.</p>
        ) : (
          <ul className="space-y-3">{(byParent.get("") ?? []).map(render)}</ul>
        )}
      </Card>
    </div>
  );
}
