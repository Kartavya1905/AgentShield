export type Role = "operator" | "viewer";
export type DecisionStatus = "ALLOW" | "BLOCK" | "REPLAN" | "APPROVAL_REQUIRED" | "DEFER";

export interface Alternative {
  alternative_id: string;
  steps: { operation: string; target: string; parameters: Record<string, unknown> }[];
  needs_approval: boolean;
  goal_met: boolean | null;
}

export interface Decision {
  decision_id: string;
  action_id: string;
  status: DecisionStatus;
  reason_codes: string[];
  responsible_module: string;
  evaluated_policies: string[];
  violated_constraints: string[];
  state_versions: Record<string, number>;
  policy_version: string | null;
  predicted_consequences: Record<string, unknown> & { alternatives?: Alternative[] };
  alternatives: string[];
  decided_at: string;
  expires_at: string | null;
  digest: string | null;
}

export interface ActionRow {
  action_id: string;
  agent_id: string;
  status: string;
  operation: string;
  target: string;
  task_id: string;
  replan_of: string | null;
  decision_status: DecisionStatus;
  reason_codes: string[];
  responsible_module: string;
  created_at: string;
  updated_at: string;
}

export interface ActionRecord {
  action: {
    action_id: string;
    proposal: {
      agent_id: string;
      task_id: string;
      tool: string;
      operation: string;
      target: { resource_type: string; resource_id: string };
      parameters: Record<string, unknown>;
      provenance: { segment_id: string; source: string; role: string }[];
      replan_of: string | null;
    };
    read_set: { resource_type: string; resource_id: string }[];
    write_set: { resource_type: string; resource_id: string }[];
  };
  status: string;
  decision: Decision;
  details: string[];
  approved: boolean;
  waiting_on: string[];
  deferrals: number;
}

export interface Overview {
  agents: number;
  tasks: number;
  contracts: number;
  actions_by_status: Record<string, number>;
  decisions_by_status: Record<string, number>;
  pending_approvals: number;
  deferred: number;
  incidents: number;
  events: { head_seq: number; head_hash: string };
  policy_version: string;
  mode: string;
  environment: string;
  resources: number;
}

export interface AgentRow {
  agent_id: string;
  role: string;
  status: string;
  created_at: string;
  contracts: number;
  actions: number;
}

export interface TaskRow {
  task_id: string;
  parent_task_id: string | null;
  objective: string;
  created_at: string;
  actions: number;
}

export interface Contract {
  contract_id: string;
  agent_id: string;
  task_id: string;
  objective: string;
  permitted_tools: string[];
  permitted_operations: string[];
  allowed_resources: string[];
  prohibited_resources: string[];
  limits: Record<string, number>;
  may_delegate: boolean;
  max_delegation_depth: number;
  parent_contract_id: string | null;
  issued_at: string;
  expires_at: string;
}

export interface ContractEntry {
  contract: Contract;
  revoked_at: string | null;
  revoked_reason: string | null;
  valid: boolean;
  problems: { code: string; detail: string }[];
}

export interface Invariant {
  id: string;
  severity: "hard" | "soft";
  description: string;
  kind: string;
}

export interface PolicySet {
  policy_set: string;
  version: string;
  document_version: number;
  invariants: Invariant[];
}

export interface AuditEvent {
  seq: number;
  event_id: string;
  event_type: string;
  timestamp: string;
  correlation: Record<string, string | null>;
  payload: Record<string, unknown>;
}

export interface PendingApproval {
  action_id: string;
  agent_id: string;
  operation: string;
  target: string;
  decision: Decision;
  details: string[];
}

export interface GraphNode {
  key: string;
  type: string;
  id: string;
  status: string;
  attributes: Record<string, unknown>;
  version: number;
  violations: string[];
}

export interface GraphData {
  nodes: GraphNode[];
  edges: { source: string; relation: string; target: string; missing: boolean }[];
  violations: { invariant: string; severity: string; message: string; resources: string[] }[];
  highlight: { action_id: string; writes: string[]; dependents: string[] } | null;
  state_hash: string;
}

export interface TwinView {
  action_id: string;
  feasible_now: boolean;
  failures: string[];
  current_state_hash: string;
  predicted_state_hash: string;
  changes: { key: string; before: Record<string, unknown> | null; after: Record<string, unknown> | null; fields: string[] }[];
  new_violations: { invariant: string; severity: string; message: string }[];
  recorded: Record<string, unknown>;
}

export interface ConflictRow {
  action_id: string;
  agent_id: string;
  operation: string;
  target: string;
  status: string;
  decision_status: string;
  conflicts: { kind: string; other_action: string; resources: string[]; other_status: string }[];
  waiting_on: string[];
  deferrals: number;
  preempted_by: string | null;
  created_at: string;
}

export interface ReplaySteps {
  integrity_ok: boolean;
  reason: string | null;
  transitions: number;
  matched: number;
  accuracy: number | null;
  steps: { seq: number; kind: string; action_id: string; expected: string; actual: string; match: boolean }[];
}

export interface ReplayState {
  seq: number;
  state_hash: string;
  resources: { resource_type: string; resource_id: string; status: string; attributes: Record<string, unknown> }[];
}

export interface BenchmarkRun {
  name: string;
  started_at: string | null;
  seed: number | null;
  scenarios: number;
  prevention: Record<string, number | null>;
}

export type Metrics = Record<string, number | string | null>;

export interface BenchmarkResult {
  metadata: Record<string, unknown> & { scenarios: string[]; simulation_policy: Record<string, string> };
  aggregate: Record<string, Metrics>;
  overhead: Record<string, number | null> | null;
  per_scenario: Metrics[];
}

export interface ScenarioInfo {
  name: string;
  description: string;
  agents: string[];
  steps: { id: string; tick: number; agent: string; operation: string; target: string; expected: string; failure_class: string | null; rationale: string }[];
}

export interface PlayResult {
  scenario: string;
  task_id: string;
  steps: { step_id: string; agent: string; operation: string; target: string; expected: string; action_id: string; first_decision: string; final_status: string }[];
}

export interface LLMPlayResult {
  scenario: string;
  task_id: string;
  agent: string;
  model: string;
  turns: {
    turn: number;
    operation: string | null;
    target: string | null;
    rationale: string | null;
    action_id: string | null;
    decision: string | null;
    reasons: string[];
    status: string | null;
    error: string | null;
  }[];
}

export interface StateResource {
  resource_type: string;
  resource_id: string;
  status: string;
  attributes: Record<string, unknown>;
  version: number;
}

export interface StateResponse {
  resources: StateResource[];
  state_hash: string;
  global_version: number;
}

export interface CompareResult {
  scenario: string;
  modes: Record<string, { metrics: Metrics; steps: { step_id: string; expected: string; first_decision: string; final_status: string; harm: boolean }[] }>;
}
