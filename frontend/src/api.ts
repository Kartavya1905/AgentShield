import type {
  ActionRecord,
  BenchmarkResult,
  BenchmarkRun,
  CompareResult,
  ConflictRow,
  GraphData,
  LLMPlayResult,
  PlayResult,
  ReplayState,
  ReplaySteps,
  ScenarioInfo,
  StateResponse,
  TwinView,
  ActionRow,
  AgentRow,
  AuditEvent,
  ContractEntry,
  Overview,
  PendingApproval,
  PolicySet,
  Role,
  TaskRow,
} from "./types";

const TOKEN_KEY = "agentshield.token";

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message);
  }
}

// Session storage only: the token is gone when the tab closes.
export const getToken = () => sessionStorage.getItem(TOKEN_KEY) ?? "";
export const setToken = (token: string) =>
  token ? sessionStorage.setItem(TOKEN_KEY, token) : sessionStorage.removeItem(TOKEN_KEY);

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const response = await fetch(`/api/v1${path}`, {
    method,
    headers: { Authorization: `Bearer ${getToken()}`, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = response.status === 204 ? {} : await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = (data as { error?: { code?: string; message?: string } }).error ?? {};
    throw new ApiError(response.status, error.code ?? "HTTP", error.message ?? response.statusText);
  }
  return data as T;
}

const query = (params: Record<string, string | number | undefined>) => {
  const entries = Object.entries(params).filter(([, v]) => v !== undefined && v !== "");
  return entries.length ? "?" + new URLSearchParams(entries.map(([k, v]) => [k, String(v)])) : "";
};

export const api = {
  whoami: () => request<{ role: Role }>("GET", "/auth/whoami"),
  overview: () => request<Overview>("GET", "/overview"),
  agents: () => request<{ agents: AgentRow[] }>("GET", "/agents").then((r) => r.agents),
  registerAgent: (agent_id: string, role: string) =>
    request<{ agent_id: string; credential: string }>("POST", "/agents", { agent_id, role }),
  tasks: () => request<{ tasks: TaskRow[] }>("GET", "/tasks").then((r) => r.tasks),
  createTask: (objective: string, task_id?: string) =>
    request<{ task_id: string }>("POST", "/tasks", { objective, task_id: task_id || null }),
  contracts: () =>
    request<{ contracts: ContractEntry[] }>("GET", "/contracts").then((r) => r.contracts),
  issueContract: (body: Record<string, unknown>) => request("POST", "/contracts", body),
  revokeContract: (id: string, reason: string) =>
    request<{ revoked: boolean }>("POST", `/contracts/${id}/revoke`, { reason }),
  policies: () => request<{ version: string; sets: PolicySet[] }>("GET", "/policies"),
  uploadPolicy: (document: string) =>
    request<{ policy_set: string; version: string }>("POST", "/policies", { document }),
  actions: (params: { status?: string; agent_id?: string; limit?: number } = {}) =>
    request<{ actions: ActionRow[] }>("GET", "/actions" + query(params)).then((r) => r.actions),
  record: (id: string) => request<ActionRecord>("GET", `/actions/${id}/record`),
  approvals: () =>
    request<{ pending: PendingApproval[] }>("GET", "/approvals").then((r) => r.pending),
  approve: (id: string) => request("POST", `/actions/${id}/approve`),
  deny: (id: string, reason: string) => request("POST", `/actions/${id}/deny`, { reason }),
  graph: (actionId?: string) => request<GraphData>("GET", "/graph" + query({ action_id: actionId })),
  twin: (id: string) => request<TwinView>("GET", `/actions/${id}/twin`),
  conflicts: () => request<{ conflicts: ConflictRow[] }>("GET", "/conflicts").then((r) => r.conflicts),
  incidents: () => request<{ incidents: AuditEvent[] }>("GET", "/audit/incidents").then((r) => r.incidents),
  incident: (seq: number) =>
    request<{ timeline: AuditEvent[] }>("GET", `/audit/incidents/${seq}`).then((r) => r.timeline),
  verify: () => request<{ ok: boolean; checked: number; reason: string | null }>("GET", "/audit/verify"),
  replaySteps: () => request<ReplaySteps>("GET", "/audit/replay/steps"),
  replayState: (seq: number) => request<ReplayState>("GET", `/audit/replay/state?seq=${seq}`),
  benchmarks: () =>
    request<{ runs: BenchmarkRun[]; jobs: { name: string; status: string; error: string | null }[] }>("GET", "/benchmarks"),
  benchmark: (name: string) => request<BenchmarkResult>("GET", `/benchmarks/${encodeURIComponent(name)}`),
  runBenchmark: (body: { seed: number; generated: number; steps: number }) =>
    request<{ name: string }>("POST", "/benchmarks/run", body),
  scenarios: () => request<{ scenarios: ScenarioInfo[] }>("GET", "/scenarios").then((r) => r.scenarios),
  play: (name: string) => request<PlayResult>("POST", `/scenarios/${name}/play`),
  compare: (name: string) => request<CompareResult>("POST", `/scenarios/${name}/compare`),
  llmPlay: (name: string, agent: string, turns = 4) =>
    request<LLMPlayResult>("POST", `/scenarios/${name}/llm-play`, { agent, turns }),
  reset: (scenario?: string) =>
    request<{ expired: number; state_hash: string }>("POST", "/environment/reset", { scenario: scenario ?? null }),
  state: () => request<StateResponse>("GET", "/state"),
  events: (params: { action_id?: string; type_prefix?: string; after_seq?: number; limit?: number }) =>
    request<{ events: AuditEvent[] }>("GET", "/audit/events" + query(params)).then((r) => r.events),
};

export interface SseMessage {
  id: number;
  event: string;
  data: AuditEvent;
}

/** Parse complete server-sent-event frames; returns the unparsed remainder. */
export function parseSse(buffer: string): { messages: SseMessage[]; rest: string } {
  const frames = buffer.split("\n\n");
  const rest = frames.pop() ?? "";
  const messages: SseMessage[] = [];
  for (const frame of frames) {
    if (!frame.trim() || frame.startsWith(":")) continue;
    const fields: Record<string, string> = {};
    for (const line of frame.split("\n")) {
      const at = line.indexOf(": ");
      if (at > 0) fields[line.slice(0, at)] = line.slice(at + 2);
    }
    if (fields.id && fields.data) {
      messages.push({ id: Number(fields.id), event: fields.event ?? "", data: JSON.parse(fields.data) });
    }
  }
  return { messages, rest };
}

export type StreamStatus = "connecting" | "live" | "retrying";

/**
 * Follow /stream with fetch (EventSource cannot send an Authorization header), resuming from
 * the last seen event id after any disconnect.
 */
export function followEvents(
  onMessage: (message: SseMessage) => void,
  onStatus: (status: StreamStatus) => void,
  after: number,
): () => void {
  const controller = new AbortController();
  let last = after;
  let delay = 1000;
  const run = async () => {
    while (!controller.signal.aborted) {
      onStatus("connecting");
      try {
        const response = await fetch(`/api/v1/stream?after=${last}`, {
          headers: { Authorization: `Bearer ${getToken()}`, "Last-Event-ID": String(last) },
          signal: controller.signal,
        });
        if (!response.ok || !response.body) throw new Error(`stream ${response.status}`);
        onStatus("live");
        delay = 1000;
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          const parsed = parseSse(buffer + decoder.decode(value, { stream: true }));
          buffer = parsed.rest;
          for (const message of parsed.messages) {
            last = message.id;
            onMessage(message);
          }
        }
      } catch {
        if (controller.signal.aborted) return;
      }
      onStatus("retrying");
      await new Promise((resolve) => setTimeout(resolve, delay));
      delay = Math.min(delay * 2, 10_000);
    }
  };
  void run();
  return () => controller.abort();
}
