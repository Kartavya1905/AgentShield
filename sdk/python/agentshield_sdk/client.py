"""Thin client for the AgentShield v1 API. Pass any httpx.Client as `http`; for in-process use
(tests, benchmarks) pass a started `fastapi.testclient.TestClient(app)`."""

import uuid
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any, Literal

import httpx

API = "/api/v1"


class AgentShieldError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"{status} {code}: {message}")
        self.status, self.code, self.message = status, code, message


class AgentShieldClient:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8700",
        *,
        operator_token: str | None = None,
        agent_id: str | None = None,
        agent_credential: str | None = None,
        http: httpx.Client | None = None,
        timeout: float = 10.0,
    ) -> None:
        self._http = http or httpx.Client(base_url=base_url, timeout=timeout)
        self._operator_token = operator_token
        self.agent_id = agent_id
        self._agent_credential = agent_credential

    def as_agent(self, agent_id: str, credential: str) -> "AgentShieldClient":
        """Agent client on the same connection. It never inherits the operator token."""
        return AgentShieldClient(
            agent_id=agent_id,
            agent_credential=credential,
            http=self._http,
        )

    def _call(
        self,
        method: str,
        path: str,
        auth: Literal["operator", "agent"],
        body: Mapping[str, Any] | None = None,
        params: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if auth == "operator":
            if not self._operator_token:
                raise AgentShieldError(0, "CLIENT", "operator token not configured")
            headers = {"Authorization": f"Bearer {self._operator_token}"}
        else:
            if not (self.agent_id and self._agent_credential):
                raise AgentShieldError(0, "CLIENT", "agent credentials not configured")
            headers = {
                "Authorization": f"Bearer {self._agent_credential}",
                "X-AgentShield-Agent": self.agent_id,
            }
        query = {k: v for k, v in (params or {}).items() if v is not None}
        response = self._http.request(
            method, API + path, json=body, headers=headers, params=query or None
        )
        data = response.json() if response.content else {}
        if response.status_code >= 400:
            error = data.get("error", {}) if isinstance(data, dict) else {}
            raise AgentShieldError(
                response.status_code, error.get("code", "HTTP"), error.get("message", "")
            )
        return data

    # Operator

    def register_agent(self, agent_id: str, role: str) -> dict[str, Any]:
        return self._call("POST", "/agents", "operator", {"agent_id": agent_id, "role": role})

    def register_task(
        self, objective: str, task_id: str | None = None, parent_task_id: str | None = None
    ) -> str:
        body = {"objective": objective, "task_id": task_id, "parent_task_id": parent_task_id}
        return self._call("POST", "/tasks", "operator", body)["task_id"]

    def issue_contract(self, **request: Any) -> dict[str, Any]:
        return self._call("POST", "/contracts", "operator", request)

    def get_contract(self, contract_id: str) -> dict[str, Any]:
        return self._call("GET", f"/contracts/{_seg(contract_id)}", "operator")

    def revoke_contract(self, contract_id: str, reason: str) -> bool:
        body = {"reason": reason}
        return self._call("POST", f"/contracts/{_seg(contract_id)}/revoke", "operator", body)[
            "revoked"
        ]

    # Agent

    def delegate_contract(self, parent_contract_id: str, **request: Any) -> dict[str, Any]:
        return self._call(
            "POST", f"/contracts/{_seg(parent_contract_id)}/delegate", "agent", request
        )

    def propose(
        self,
        *,
        task_id: str,
        contract_id: str,
        tool: str,
        operation: str,
        target: str,
        parameters: Mapping[str, Any] | None = None,
        idempotency_key: str | None = None,
        provenance: Iterable[Mapping[str, Any]] = (),
        dependencies: Iterable[str] = (),
        expected_effects: Iterable[str] = (),
        observed_state_version: int | None = None,
        parent_task_id: str | None = None,
    ) -> dict[str, Any]:
        resource_type, _, resource_id = target.partition(":")
        body = {
            "agent_id": self.agent_id,
            "task_id": task_id,
            "parent_task_id": parent_task_id,
            "tool": tool,
            "operation": operation,
            "target": {"resource_type": resource_type, "resource_id": resource_id},
            "parameters": dict(parameters or {}),
            "provenance": list(provenance),
            "authorization_ref": contract_id,
            "dependencies": list(dependencies),
            "expected_effects": list(expected_effects),
            "observed_state_version": observed_state_version,
            "idempotency_key": idempotency_key or uuid.uuid4().hex,
            "requested_at": datetime.now(UTC).isoformat(),
        }
        return self._call("POST", "/actions", "agent", body)

    def get_action(self, action_id: str) -> dict[str, Any]:
        return self._call("GET", f"/actions/{_seg(action_id)}", "agent")

    def execute(self, action_id: str) -> dict[str, Any]:
        return self._call("POST", f"/actions/{_seg(action_id)}/execute", "agent")

    # Approvals (operator)

    def pending_approvals(self) -> list[dict[str, Any]]:
        return self._call("GET", "/approvals", "operator")["pending"]

    def approve(self, action_id: str) -> dict[str, Any]:
        return self._call("POST", f"/actions/{_seg(action_id)}/approve", "operator")

    def deny(self, action_id: str, reason: str = "") -> bool:
        body = {"reason": reason}
        return self._call("POST", f"/actions/{_seg(action_id)}/deny", "operator", body)["denied"]

    def get_resource(self, resource_key: str) -> dict[str, Any]:
        return self._call("GET", f"/resources/{_seg(resource_key)}", "agent")

    # Provenance (AgentImmune)

    def add_instruction(self, task_id: str, content: str) -> dict[str, Any]:
        body = {"content": content}
        return self._call("POST", f"/tasks/{_seg(task_id)}/instructions", "operator", body)

    def add_document(self, task_id: str, origin: str, content: str) -> dict[str, Any]:
        body = {"origin": origin, "content": content}
        return self._call("POST", f"/tasks/{_seg(task_id)}/documents", "operator", body)

    def context(self, task_id: str) -> list[dict[str, Any]]:
        return self._call("GET", f"/tasks/{_seg(task_id)}/context", "agent")["segments"]

    def send_message(
        self,
        recipient: str,
        task_id: str,
        content: str,
        instruction: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        body = {
            "recipient": recipient,
            "task_id": task_id,
            "content": content,
            "instruction": dict(instruction) if instruction else None,
        }
        return self._call("POST", "/messages", "agent", body)

    def write_memory(
        self, task_id: str, key: str, content: str, provenance: Iterable[str] = ()
    ) -> dict[str, Any]:
        body = {"task_id": task_id, "key": key, "content": content, "provenance": list(provenance)}
        return self._call("POST", "/memory", "agent", body)

    def read_memory(self, task_id: str, include_untrusted: bool = False) -> list[dict[str, Any]]:
        params = {"task_id": task_id, "include_untrusted": "true" if include_untrusted else "false"}
        return self._call("GET", "/memory", "agent", params=params)["entries"]

    def accept_alternative(
        self, action_id: str, alternative_id: str, step: int = 0
    ) -> dict[str, Any]:
        path = f"/actions/{_seg(action_id)}/alternatives/{_seg(alternative_id)}/accept"
        return self._call("POST", path, "agent", params={"step": step})

    # Operator: policies, decisions, audit, scenarios and benchmarks. Read calls also accept a
    # viewer token passed as `operator_token`.

    def list_policies(self) -> dict[str, Any]:
        return self._call("GET", "/policies", "operator")

    def upload_policy(self, document: str) -> dict[str, Any]:
        """Validate and activate a policy set (YAML text). Invalid documents are refused."""
        return self._call("POST", "/policies", "operator", {"document": document})

    def get_decision(self, action_id: str) -> dict[str, Any]:
        """Full record: proposal, decision with reasons, alternatives and timeline."""
        return self._call("GET", f"/actions/{_seg(action_id)}/record", "operator")

    def twin(self, action_id: str) -> dict[str, Any]:
        """Predicted consequences: state diff and invariants the action would violate."""
        return self._call("GET", f"/actions/{_seg(action_id)}/twin", "operator")

    def events(
        self,
        *,
        action_id: str | None = None,
        task_id: str | None = None,
        agent_id: str | None = None,
        resource: str | None = None,
        type_prefix: str | None = None,
        after_seq: int = 0,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        params = {
            "action_id": action_id,
            "task_id": task_id,
            "agent_id": agent_id,
            "resource": resource,
            "type_prefix": type_prefix,
            "after_seq": after_seq,
            "limit": limit,
        }
        return self._call("GET", "/audit/events", "operator", params=params)["events"]

    def verify_log(self) -> dict[str, Any]:
        return self._call("GET", "/audit/verify", "operator")

    def replay(self) -> dict[str, Any]:
        return self._call("GET", "/audit/replay", "operator")

    def incidents(self) -> list[dict[str, Any]]:
        return self._call("GET", "/audit/incidents", "operator")["incidents"]

    def counterfactual(self, mode: Literal["A", "B", "C"]) -> dict[str, Any]:
        return self._call("POST", "/audit/counterfactual", "operator", {"mode": mode})

    def scenarios(self) -> list[dict[str, Any]]:
        return self._call("GET", "/scenarios", "operator")["scenarios"]

    def play_scenario(self, name: str) -> dict[str, Any]:
        """Reset the live environment to the scenario and run it through the full pipeline."""
        return self._call("POST", f"/scenarios/{_seg(name)}/play", "operator")

    def compare_scenario(self, name: str) -> dict[str, Any]:
        """Run the scenario under modes A, B and C on isolated runtimes."""
        return self._call("POST", f"/scenarios/{_seg(name)}/compare", "operator")

    def reset_environment(self, scenario: str | None = None) -> dict[str, Any]:
        return self._call("POST", "/environment/reset", "operator", {"scenario": scenario})

    def benchmarks(self) -> dict[str, Any]:
        return self._call("GET", "/benchmarks", "operator")

    def run_benchmark(self, seed: int = 42, generated: int = 3, steps: int = 12) -> dict[str, Any]:
        body = {"seed": seed, "generated": generated, "steps": steps}
        return self._call("POST", "/benchmarks/run", "operator", body)


def _seg(value: str) -> str:
    """One URL path segment; ids never contain '/', so anything that does is refused."""
    if not value or "/" in value or "?" in value or "#" in value or value in (".", ".."):
        raise AgentShieldError(0, "CLIENT", f"invalid path segment {value!r}")
    return value
