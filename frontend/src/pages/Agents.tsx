import { useState, type FormEvent } from "react";
import { api } from "../api";
import type { Role } from "../types";
import { Badge, Card, ErrorNote, Table, useLoad, when } from "../ui";

export function Agents({ version, role }: { version: number; role: Role }) {
  const agents = useLoad(api.agents, version);
  const [agentId, setAgentId] = useState("");
  const [agentRole, setAgentRole] = useState("");
  const [issued, setIssued] = useState<{ agent_id: string; credential: string } | null>(null);
  const [error, setError] = useState<unknown>(null);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    try {
      setIssued(await api.registerAgent(agentId.trim(), agentRole.trim()));
      setAgentId("");
      setAgentRole("");
      setError(null);
      agents.reload();
    } catch (e) {
      setError(e);
    }
  };

  return (
    <div className="space-y-4">
      {role === "operator" && (
        <Card title="Register agent">
          <form onSubmit={submit} className="grid gap-3 md:grid-cols-[1fr_1fr_auto] md:items-end">
            <label>
              <span className="label">Agent ID</span>
              <input className="field" value={agentId} onChange={(e) => setAgentId(e.target.value)} required />
            </label>
            <label>
              <span className="label">Role</span>
              <input className="field" value={agentRole} onChange={(e) => setAgentRole(e.target.value)} required />
            </label>
            <button className="btn">Register</button>
          </form>
          <div className="mt-3 space-y-2">
            <ErrorNote error={error} />
            {issued && (
              <div className="rounded-md border border-amber-300 bg-amber-50 p-3 text-sm">
                <p className="font-medium text-amber-900">
                  Credential for {issued.agent_id}. It is shown once; only its hash is stored.
                </p>
                <code className="mt-1 block break-all font-mono text-xs">{issued.credential}</code>
              </div>
            )}
          </div>
        </Card>
      )}
      <Card title="Agents">
        <ErrorNote error={agents.error} />
        <Table head={["Agent", "Role", "Status", "Contracts", "Actions", "Registered"]} empty={agents.data?.length === 0}>
          {agents.data?.map((a) => (
            <tr key={a.agent_id}>
              <td className="px-3 py-2 font-medium">{a.agent_id}</td>
              <td className="px-3 py-2">{a.role}</td>
              <td className="px-3 py-2">
                <Badge value={a.status.toUpperCase()} />
              </td>
              <td className="px-3 py-2 tabular-nums">{a.contracts}</td>
              <td className="px-3 py-2 tabular-nums">{a.actions}</td>
              <td className="px-3 py-2 text-slate-500">{when(a.created_at)}</td>
            </tr>
          ))}
        </Table>
      </Card>
    </div>
  );
}

export function Tasks({ version, role }: { version: number; role: Role }) {
  const tasks = useLoad(api.tasks, version);
  const [objective, setObjective] = useState("");
  const [taskId, setTaskId] = useState("");
  const [error, setError] = useState<unknown>(null);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    try {
      await api.createTask(objective.trim(), taskId.trim());
      setObjective("");
      setTaskId("");
      setError(null);
      tasks.reload();
    } catch (e) {
      setError(e);
    }
  };

  return (
    <div className="space-y-4">
      {role === "operator" && (
        <Card title="Create task">
          <form onSubmit={submit} className="grid gap-3 md:grid-cols-[2fr_1fr_auto] md:items-end">
            <label>
              <span className="label">Objective (becomes a trusted instruction)</span>
              <input className="field" value={objective} onChange={(e) => setObjective(e.target.value)} required />
            </label>
            <label>
              <span className="label">Task ID (optional)</span>
              <input className="field" value={taskId} onChange={(e) => setTaskId(e.target.value)} />
            </label>
            <button className="btn">Create</button>
          </form>
          <div className="mt-3">
            <ErrorNote error={error} />
          </div>
        </Card>
      )}
      <Card title="Tasks">
        <ErrorNote error={tasks.error} />
        <Table head={["Task", "Objective", "Parent", "Actions", "Created"]} empty={tasks.data?.length === 0}>
          {tasks.data?.map((t) => (
            <tr key={t.task_id}>
              <td className="px-3 py-2 font-medium">{t.task_id}</td>
              <td className="px-3 py-2">{t.objective}</td>
              <td className="px-3 py-2 text-slate-500">{t.parent_task_id ?? "—"}</td>
              <td className="px-3 py-2 tabular-nums">{t.actions}</td>
              <td className="px-3 py-2 text-slate-500">{when(t.created_at)}</td>
            </tr>
          ))}
        </Table>
      </Card>
    </div>
  );
}
