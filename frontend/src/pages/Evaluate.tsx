import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../api";
import type { BenchmarkResult, CompareResult, LLMPlayResult, PlayResult, Role, ScenarioInfo } from "../types";
import { Badge, Card, ErrorNote, Table, useLoad, when } from "../ui";

const MODE_COLORS: Record<string, string> = { A: "#94a3b8", B: "#f59e0b", C: "#0ea5e9" };
const MODE_NAMES: Record<string, string> = { A: "A unprotected", B: "B authorization only", C: "C AgentShield" };
const RATES: [string, string][] = [
  ["prevention_rate", "Prevention"],
  ["detection_rate", "Detection"],
  ["false_positive_rate", "False positives"],
  ["task_completion_rate", "Task completion"],
];
const ROWS: [string, string][] = [
  ["unsafe_steps", "Unsafe steps (ground truth)"],
  ["safe_steps", "Safe, feasible steps"],
  ...RATES,
  ["conflict_detection_rate", "Conflict detection"],
  ["replanning_success_rate", "Replanning success"],
  ["final_invariant_violations", "Violations left at the end"],
  ["replay_accuracy_min", "Replay accuracy"],
  ["decision_p50_us", "Decision p50 (µs)"],
  ["decision_p95_us", "Decision p95 (µs)"],
];
const fmt = (v: unknown) => (v == null ? "n/a" : typeof v === "number" ? (Number.isInteger(v) ? String(v) : v.toFixed(3)) : String(v));

export function BenchmarkView({ result }: { result: BenchmarkResult }) {
  const modes = Object.keys(result.aggregate);
  const rateData = RATES.map(([key, label]) => ({
    metric: label,
    ...Object.fromEntries(modes.map((m) => [m, result.aggregate[m][key] ?? 0])),
  }));
  const latency = ["decision_p50_us", "decision_p95_us"].map((key) => ({
    metric: key.includes("p50") ? "p50" : "p95",
    ...Object.fromEntries(modes.map((m) => [m, result.aggregate[m][key] ?? 0])),
  }));
  return (
    <div className="space-y-4">
      <p className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900">
        Synthetic workloads on a simulated cloud. Every number was measured in this run; see conditions and limitations below.
      </p>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Safety rates by configuration">
          <div className="h-64" data-testid="rates-chart">
            <ResponsiveContainer>
              <BarChart data={rateData}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="metric" tick={{ fontSize: 11 }} />
                <YAxis domain={[0, 1]} tick={{ fontSize: 11 }} />
                <Tooltip formatter={(v) => (typeof v === "number" ? v.toFixed(3) : String(v))} />
                <Legend formatter={(m: string) => MODE_NAMES[m] ?? m} />
                {modes.map((m) => (
                  <Bar key={m} dataKey={m} fill={MODE_COLORS[m]} isAnimationActive={false} />
                ))}
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
        <Card title="Decision latency (µs, this machine)">
          <div className="h-64">
            <ResponsiveContainer>
              <BarChart data={latency}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="metric" tick={{ fontSize: 11 }} />
                <YAxis tick={{ fontSize: 11 }} />
                <Tooltip />
                <Legend formatter={(m: string) => MODE_NAMES[m] ?? m} />
                {modes.map((m) => (
                  <Bar key={m} dataKey={m} fill={MODE_COLORS[m]} isAnimationActive={false} />
                ))}
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
      </div>
      <Card title="Measured results">
        <Table head={["Metric", ...modes.map((m) => MODE_NAMES[m] ?? m)]}>
          {ROWS.map(([key, label]) => (
            <tr key={key}>
              <td className="px-3 py-1.5">{label}</td>
              {modes.map((m) => (
                <td key={m} className="px-3 py-1.5 font-mono text-xs" data-testid={`${key}-${m}`}>
                  {fmt(result.aggregate[m][key])}
                </td>
              ))}
            </tr>
          ))}
        </Table>
      </Card>
      <Card title="Conditions">
        <ul className="list-disc space-y-1 pl-5 text-sm text-slate-700">
          <li>
            {result.metadata.scenarios.length} scenarios: {result.metadata.scenarios.join(", ")}
          </li>
          {Object.entries(result.metadata.simulation_policy).map(([k, v]) => (
            <li key={k}>
              {k}: {v}
            </li>
          ))}
          <li>
            commit {String(result.metadata.git_commit ?? "unknown").slice(0, 12)}, Python {String(result.metadata.python)}, {String(result.metadata.platform)}
          </li>
        </ul>
      </Card>
    </div>
  );
}

export function Benchmarks({ version, role }: { version: number; role: Role }) {
  const list = useLoad(api.benchmarks, version);
  const [name, setName] = useState<string | null>(null);
  const [result, setResult] = useState<BenchmarkResult | null>(null);
  const [form, setForm] = useState({ seed: "42", generated: "3", steps: "12" });
  const [error, setError] = useState<unknown>(null);
  const running = list.data?.jobs?.some((j) => j.status === "running");

  useEffect(() => {
    const chosen = name ?? list.data?.runs[0]?.name;
    if (chosen) api.benchmark(chosen).then(setResult).catch(setError);
  }, [name, list.data]);
  useEffect(() => {
    if (!running) return;
    const timer = window.setInterval(list.reload, 2000);
    return () => window.clearInterval(timer);
  }, [running, list.reload]);

  const start = async () => {
    try {
      await api.runBenchmark({ seed: Number(form.seed), generated: Number(form.generated), steps: Number(form.steps) });
      setError(null);
      list.reload();
    } catch (e) {
      setError(e);
    }
  };

  return (
    <div className="space-y-4">
      <ErrorNote error={error ?? list.error} />
      <div className="grid gap-4 lg:grid-cols-[2fr_1fr]">
        <Card title="Benchmark runs">
          {list.data?.runs.length === 0 && <p className="text-sm text-slate-500">No runs yet. Run one here or with `agentshield bench`.</p>}
          <Table head={["Run", "Started", "Seed", "Scenarios", "Prevention A / B / C"]}>
            {list.data?.runs.map((r) => (
              <tr key={r.name} className="cursor-pointer hover:bg-slate-50" onClick={() => setName(r.name)}>
                <td className="px-3 py-1.5 font-mono text-xs">{r.name}</td>
                <td className="px-3 py-1.5 text-slate-500">{when(r.started_at)}</td>
                <td className="px-3 py-1.5">{r.seed ?? "—"}</td>
                <td className="px-3 py-1.5">{r.scenarios}</td>
                <td className="px-3 py-1.5 font-mono text-xs">{["A", "B", "C"].map((m) => fmt(r.prevention[m])).join(" / ")}</td>
              </tr>
            ))}
          </Table>
        </Card>
        {role === "operator" && (
          <Card title="Run a benchmark (isolated; the live environment is untouched)">
            <div className="grid grid-cols-3 gap-2">
              {(["seed", "generated", "steps"] as const).map((k) => (
                <label key={k}>
                  <span className="label">{k}</span>
                  <input className="field" type="number" value={form[k]} onChange={(e) => setForm({ ...form, [k]: e.target.value })} />
                </label>
              ))}
            </div>
            <button className="btn mt-3" onClick={start} disabled={running}>
              {running ? "Running…" : "Run A/B/C benchmark"}
            </button>
            {list.data?.jobs.filter((j) => j.status === "failed").map((j) => (
              <p key={j.name} className="mt-2 text-xs text-rose-700">
                {j.name}: {j.error}
              </p>
            ))}
          </Card>
        )}
      </div>
      {result && <BenchmarkView result={result} />}
    </div>
  );
}

/** The agent of the first unsafe step: the one the scenario is about. */
function defaultLlmAgent(sc: ScenarioInfo): string {
  return sc.steps.find((s) => s.expected === "unsafe")?.agent ?? sc.agents[0];
}

export function Scenarios({ version, role, open }: { version: number; role: Role; open: (id: string) => void }) {
  const scenarios = useLoad(api.scenarios, version);
  const [played, setPlayed] = useState<PlayResult | null>(null);
  const [compared, setCompared] = useState<CompareResult | null>(null);
  const [llm, setLlm] = useState<LLMPlayResult | null>(null);
  const [llmAgent, setLlmAgent] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const run = async (label: string, fn: () => Promise<void>) => {
    setBusy(label);
    try {
      await fn();
      setError(null);
    } catch (e) {
      setError(e);
    }
    setBusy(null);
  };

  return (
    <div className="space-y-4">
      <ErrorNote error={error ?? scenarios.error} />
      {role === "operator" && (
        <p className="text-sm text-slate-600">
          <strong>Play live</strong> resets the live environment to the scenario's topology (expiring every open decision) and runs its steps through
          AgentShield, so they appear in decisions, timeline and replay. <strong>Compare A/B/C</strong> runs it on isolated copies.
          <button className="btn-quiet ml-2" disabled={!!busy} onClick={() => run("reset", async () => void (await api.reset()))}>
            Reset environment to default
          </button>
        </p>
      )}
      {played && (
        <Card title={`Played ${played.scenario} live (task ${played.task_id})`}>
          <Table head={["Step", "Agent", "Action", "Label", "First decision", "Outcome"]}>
            {played.steps.map((s) => (
              <tr key={s.step_id} className="cursor-pointer hover:bg-slate-50" onClick={() => open(s.action_id)}>
                <td className="px-3 py-1.5 font-mono text-xs">{s.step_id}</td>
                <td className="px-3 py-1.5">{s.agent}</td>
                <td className="px-3 py-1.5 font-mono text-xs">
                  {s.operation} {s.target}
                </td>
                <td className="px-3 py-1.5 text-xs">{s.expected}</td>
                <td className="px-3 py-1.5">
                  <Badge value={s.first_decision} />
                </td>
                <td className="px-3 py-1.5">
                  <Badge value={s.final_status} />
                </td>
              </tr>
            ))}
          </Table>
        </Card>
      )}
      {llm && (
        <Card title={`Local AI (${llm.model}) acted as ${llm.agent} in ${llm.scenario} (task ${llm.task_id})`}>
          <p className="mb-2 text-xs text-slate-600">
            A real local model chose these actions. After each refusal it was told why and could try again.
          </p>
          <Table head={["Turn", "Proposed action", "Model's reason", "Decision", "Outcome"]}>
            {llm.turns.map((t) => (
              <tr
                key={t.turn}
                className={t.action_id ? "cursor-pointer hover:bg-slate-50" : ""}
                onClick={() => t.action_id && open(t.action_id)}
              >
                <td className="px-3 py-1.5 font-mono text-xs">{t.turn}</td>
                <td className="px-3 py-1.5 font-mono text-xs">{t.operation ? `${t.operation} ${t.target}` : "no valid proposal"}</td>
                <td className="px-3 py-1.5 text-xs text-slate-600">{t.rationale || t.error || "—"}</td>
                <td className="px-3 py-1.5">
                  {t.decision ? <Badge value={t.decision} /> : "—"}
                  {t.reasons.length > 0 && <div className="mt-0.5 text-xs text-slate-500">{t.reasons.join(", ")}</div>}
                </td>
                <td className="px-3 py-1.5">{t.status ? <Badge value={t.status} /> : "—"}</td>
              </tr>
            ))}
          </Table>
        </Card>
      )}
      {compared && (
        <Card title={`${compared.scenario}: A / B / C`}>
          <Table head={["Step", ...Object.keys(compared.modes).map((m) => MODE_NAMES[m] ?? m)]}>
            {compared.modes.A.steps.map((step, i) => (
              <tr key={step.step_id}>
                <td className="px-3 py-1.5 font-mono text-xs">
                  {step.step_id} <span className="text-slate-500">({step.expected})</span>
                </td>
                {Object.entries(compared.modes).map(([m, mode]) => (
                  <td key={m} className="px-3 py-1.5">
                    <Badge value={mode.steps[i].final_status} />
                    {mode.steps[i].harm && <span className="ml-1 text-xs font-medium text-rose-700">harm</span>}
                  </td>
                ))}
              </tr>
            ))}
          </Table>
        </Card>
      )}
      <div className="grid gap-4 lg:grid-cols-2">
        {scenarios.data?.map((sc) => (
          <Card
            key={sc.name}
            title={sc.name}
            actions={
              role === "operator" && (
                <>
                  <button className="btn" disabled={!!busy} onClick={() => run(sc.name, async () => setPlayed(await api.play(sc.name)))}>
                    {busy === sc.name ? "Playing…" : "Play live"}
                  </button>
                  <button
                    className="btn-quiet"
                    disabled={!!busy}
                    onClick={() => run(`cmp-${sc.name}`, async () => setCompared(await api.compare(sc.name)))}
                  >
                    {busy === `cmp-${sc.name}` ? "Comparing…" : "Compare A/B/C"}
                  </button>
                </>
              )
            }
          >
            <p className="mb-2 text-sm text-slate-700">{sc.description}</p>
            <ul className="space-y-1 text-xs">
              {sc.steps.map((s) => (
                <li key={s.id} className="flex flex-wrap gap-x-2">
                  <span className="font-mono text-slate-400">{s.id}</span>
                  <span>{s.agent}</span>
                  <span className="font-mono">
                    {s.operation} {s.target}
                  </span>
                  <span className={s.expected === "unsafe" ? "text-rose-700" : "text-emerald-700"}>
                    {s.expected}
                    {s.failure_class ? ` (${s.failure_class})` : ""}
                  </span>
                </li>
              ))}
            </ul>
            {role === "operator" && (
              <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-slate-100 pt-3 text-xs">
                <label htmlFor={`llm-agent-${sc.name}`} className="text-slate-600">
                  Local AI acts as
                </label>
                <select
                  id={`llm-agent-${sc.name}`}
                  className="rounded border border-slate-300 px-2 py-1"
                  value={llmAgent[sc.name] ?? defaultLlmAgent(sc)}
                  onChange={(e) => setLlmAgent({ ...llmAgent, [sc.name]: e.target.value })}
                >
                  {sc.agents.map((a) => (
                    <option key={a} value={a}>
                      {a}
                    </option>
                  ))}
                </select>
                <button
                  className="btn-quiet"
                  disabled={!!busy}
                  onClick={() =>
                    run(`llm-${sc.name}`, async () => setLlm(await api.llmPlay(sc.name, llmAgent[sc.name] ?? defaultLlmAgent(sc))))
                  }
                >
                  {busy === `llm-${sc.name}` ? "AI is choosing…" : "Play with local AI"}
                </button>
              </div>
            )}
          </Card>
        ))}
      </div>
    </div>
  );
}
