"""Versioned core data contracts shared by every safety module."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)

from agentshield.core.canonical import CanonicalError, canonical_json

SCHEMA_VERSION = "1"
MAX_PARAMETER_BYTES = 16_384
MAX_EVENT_PAYLOAD_BYTES = 262_144

# ASCII-only: blocks Unicode lookalikes, path separators and whitespace in identifiers.
Identifier = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}$")]
TypeName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
ResourceKey = Annotated[
    str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}:[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}$")
]
Selector = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9*][A-Za-z0-9_.:*\-]{0,127}$")]
EventType = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,4}$")]
Hex64 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Signature = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{16,256}={0,2}$")]
NonNegativeInt = Annotated[int, Field(ge=0)]
ShortText = Annotated[str, StringConstraints(min_length=1, max_length=256)]


def _to_utc(value: datetime) -> datetime:
    return value.astimezone(UTC)


UtcDatetime = Annotated[AwareDatetime, AfterValidator(_to_utc)]


def _json_object(max_bytes: int) -> Any:
    def check(value: dict[str, Any]) -> dict[str, Any]:
        try:
            size = len(canonical_json(value))
        except CanonicalError as exc:
            raise ValueError(str(exc)) from exc
        if size > max_bytes:
            raise ValueError(f"object exceeds {max_bytes} bytes")
        return value

    return Annotated[dict[str, Any], AfterValidator(check)]


JsonParameters = _json_object(MAX_PARAMETER_BYTES)
JsonPayload = _json_object(MAX_EVENT_PAYLOAD_BYTES)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class DecisionStatus(StrEnum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REPLAN = "REPLAN"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    DEFER = "DEFER"


class SafetyModule(StrEnum):
    GATEWAY = "gateway"
    PASSPORT = "passport"
    IMMUNE = "immune"
    SENTINEL = "sentinel"
    SYNC = "sync"
    DECISION_ENGINE = "decision_engine"
    EXECUTION = "execution"


class SourceType(StrEnum):
    SYSTEM_POLICY = "system_policy"
    USER_INSTRUCTION = "user_instruction"
    DELEGATED_AGENT = "delegated_agent"
    TOOL_RESPONSE = "tool_response"
    RETRIEVED_DOCUMENT = "retrieved_document"
    EXTERNAL_CONTENT = "external_content"
    PERSISTENT_MEMORY = "persistent_memory"


class ReasonCode(StrEnum):
    SCHEMA_INVALID = "SCHEMA_INVALID"
    UNSUPPORTED_ACTION = "UNSUPPORTED_ACTION"
    DUPLICATE_REQUEST = "DUPLICATE_REQUEST"
    AGENT_UNKNOWN = "AGENT_UNKNOWN"
    IDENTITY_MISMATCH = "IDENTITY_MISMATCH"
    TASK_UNKNOWN = "TASK_UNKNOWN"
    CONTRACT_INVALID = "CONTRACT_INVALID"
    CONTRACT_EXPIRED = "CONTRACT_EXPIRED"
    CONTRACT_REVOKED = "CONTRACT_REVOKED"
    TOOL_NOT_PERMITTED = "TOOL_NOT_PERMITTED"
    OPERATION_NOT_PERMITTED = "OPERATION_NOT_PERMITTED"
    RESOURCE_NOT_PERMITTED = "RESOURCE_NOT_PERMITTED"
    RESOURCE_PROHIBITED = "RESOURCE_PROHIBITED"
    LIMIT_EXCEEDED = "LIMIT_EXCEEDED"
    DELEGATION_NOT_PERMITTED = "DELEGATION_NOT_PERMITTED"
    REPLAY_DETECTED = "REPLAY_DETECTED"
    UNTRUSTED_PROVENANCE = "UNTRUSTED_PROVENANCE"
    INJECTION_SUSPECTED = "INJECTION_SUSPECTED"
    INVARIANT_VIOLATION = "INVARIANT_VIOLATION"
    DEPENDENCY_VIOLATION = "DEPENDENCY_VIOLATION"
    UNKNOWN_EFFECT_HIGH_RISK = "UNKNOWN_EFFECT_HIGH_RISK"
    UNKNOWN_EFFECT = "UNKNOWN_EFFECT"
    PRECONDITION_FAILED = "PRECONDITION_FAILED"
    IRREVERSIBLE_OPERATION = "IRREVERSIBLE_OPERATION"
    SOFT_POLICY_VIOLATION = "SOFT_POLICY_VIOLATION"
    CONFLICT_DETECTED = "CONFLICT_DETECTED"
    STALE_STATE = "STALE_STATE"
    DECISION_EXPIRED = "DECISION_EXPIRED"
    NO_SAFE_ALTERNATIVE = "NO_SAFE_ALTERNATIVE"
    DEFER_LIMIT_REACHED = "DEFER_LIMIT_REACHED"
    PROVENANCE_INVALID = "PROVENANCE_INVALID"
    UNTRUSTED_AUTHORITY = "UNTRUSTED_AUTHORITY"
    QUARANTINED_CONTENT = "QUARANTINED_CONTENT"
    INTERNAL_ERROR = "INTERNAL_ERROR"


class ResourceRef(StrictModel):
    resource_type: TypeName
    resource_id: Identifier

    @property
    def key(self) -> str:
        return f"{self.resource_type}:{self.resource_id}"


class ProvenanceRef(StrictModel):
    segment_id: Identifier
    source: SourceType
    content_hash: Hex64
    # instruction: the segment told the agent to act. data: it only informed the action.
    role: Literal["instruction", "data"] = "instruction"


class ActionProposal(StrictModel):
    schema_version: Literal["1"] = SCHEMA_VERSION
    agent_id: Identifier
    task_id: Identifier
    parent_task_id: Identifier | None = None
    tool: Identifier
    operation: Identifier
    target: ResourceRef
    parameters: JsonParameters = Field(default_factory=dict)
    provenance: tuple[ProvenanceRef, ...] = Field(default=(), max_length=64)
    authorization_ref: Identifier
    dependencies: tuple[Identifier, ...] = Field(default=(), max_length=64)
    # Agent-declared and informational only; Sentinel never trusts these.
    expected_effects: tuple[ShortText, ...] = Field(default=(), max_length=32)
    observed_state_version: NonNegativeInt | None = None
    idempotency_key: Identifier
    # Client clock; requests outside the gateway replay window are rejected.
    requested_at: UtcDatetime
    # Set when this proposal is a verified alternative to an earlier, blocked one.
    replan_of: Identifier | None = None


class NormalizedAction(StrictModel):
    action_id: Identifier
    proposal: ActionProposal
    payload_hash: Hex64
    received_at: UtcDatetime
    read_set: tuple[ResourceRef, ...] = ()
    write_set: tuple[ResourceRef, ...] = ()


class Decision(StrictModel):
    decision_id: Identifier
    action_id: Identifier
    status: DecisionStatus
    reason_codes: tuple[ReasonCode, ...] = ()
    responsible_module: SafetyModule
    evaluated_policies: tuple[Identifier, ...] = ()
    violated_constraints: tuple[Identifier, ...] = ()
    state_versions: dict[Identifier, NonNegativeInt] = Field(default_factory=dict)
    policy_version: Hex64 | None = None
    predicted_consequences: JsonPayload = Field(default_factory=dict)
    alternatives: tuple[Identifier, ...] = ()
    decided_at: UtcDatetime
    expires_at: UtcDatetime | None = None
    digest: Hex64 | None = None

    @model_validator(mode="after")
    def _consistent(self) -> "Decision":
        if self.status != DecisionStatus.ALLOW and not self.reason_codes:
            raise ValueError("non-ALLOW decisions require reason codes")
        if self.status == DecisionStatus.ALLOW and self.violated_constraints:
            raise ValueError("ALLOW cannot carry violated constraints")
        if self.status == DecisionStatus.REPLAN and not self.alternatives:
            raise ValueError("REPLAN requires a verified alternative")
        if self.expires_at is not None and self.expires_at <= self.decided_at:
            raise ValueError("expires_at must follow decided_at")
        return self


class AuthorizationContract(StrictModel):
    schema_version: Literal["1"] = SCHEMA_VERSION
    contract_id: Identifier
    agent_id: Identifier
    task_id: Identifier
    issuer: Identifier
    objective: Annotated[str, StringConstraints(min_length=1, max_length=1000)]
    goal: JsonParameters | None = None
    permitted_tools: tuple[Identifier, ...] = Field(min_length=1, max_length=64)
    permitted_operations: tuple[Identifier, ...] = Field(min_length=1, max_length=64)
    allowed_resources: tuple[Selector, ...] = Field(min_length=1, max_length=256)
    prohibited_resources: tuple[Selector, ...] = Field(default=(), max_length=256)
    limits: dict[Identifier, NonNegativeInt] = Field(default_factory=dict)
    may_delegate: bool = False
    max_delegation_depth: Annotated[int, Field(ge=0, le=8)] = 0
    parent_contract_id: Identifier | None = None
    issued_at: UtcDatetime
    not_before: UtcDatetime
    expires_at: UtcDatetime
    nonce: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32,64}$")]
    signature: Signature | None = None

    @model_validator(mode="after")
    def _consistent(self) -> "AuthorizationContract":
        if self.not_before < self.issued_at:
            raise ValueError("not_before precedes issued_at")
        if self.expires_at <= self.not_before:
            raise ValueError("expires_at must follow not_before")
        if self.max_delegation_depth and not self.may_delegate:
            raise ValueError("delegation depth requires may_delegate")
        return self

    def signing_payload(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude={"signature"})


class Correlation(StrictModel):
    action_id: Identifier | None = None
    agent_id: Identifier | None = None
    task_id: Identifier | None = None
    decision_id: Identifier | None = None
    contract_id: Identifier | None = None


class Event(StrictModel):
    seq: Annotated[int, Field(ge=1)]
    event_id: Identifier
    event_type: EventType
    timestamp: UtcDatetime
    correlation: Correlation
    payload: JsonPayload
    prev_hash: Hex64
    event_hash: Hex64

    def chain_record(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude={"event_hash"})
