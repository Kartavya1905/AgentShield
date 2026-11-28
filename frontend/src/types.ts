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
