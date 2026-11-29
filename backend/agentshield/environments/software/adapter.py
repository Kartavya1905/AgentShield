"""Software workspace adapter. Without a root it is purely in memory (benchmarks, twin trials);
with a root it mirrors every committed file change onto that real directory through the path
guard, and reports what is actually on disk as observed state."""

from collections.abc import Mapping
from importlib.resources import files
from pathlib import Path
from typing import Any

from agentshield.core.schemas import ResourceRef
from agentshield.environments.software.pathguard import PathViolation, check_relative, to_id
from agentshield.environments.software.pathguard import to_path as path_of
from agentshield.environments.software.specs import ENV_CHECKS, PACKAGE_NAME, SPECS, enrich
from agentshield.environments.software.workspace import Workspace
from agentshield.twin.adapter import EnvironmentAdapter, ExecutionResult
from agentshield.twin.model import Delta, EnvironmentState, Resource
from agentshield.twin.specs import ActionSpec, BoundAction, InvalidActionError


class SoftwareAdapter(EnvironmentAdapter):
    name = "software"

    def __init__(self, initial: EnvironmentState, root: Path | None = None) -> None:
        initial = enrich(initial)
        self._state = initial
        self.workspace = Workspace(root) if root is not None else None
        if self.workspace is not None:
            if any(self.workspace.root.iterdir()):
                raise ValueError("workspace root must start empty")
            for r in self._files(initial):
                self.workspace.write(r.attributes["path"], r.attributes.get("content") or "")
        self._initial = self.get_state()
        super().__init__()

    def action_specs(self) -> tuple[ActionSpec, ...]:
        return SPECS

    def normalize(
        self,
        tool: str,
        operation: str,
        target: ResourceRef | Mapping[str, Any],
        parameters: Mapping[str, Any] | None = None,
    ) -> BoundAction:
        bound = super().normalize(tool, operation, target, parameters)
        ref = bound.target
        try:
            if ref.resource_type == "file":
                check_relative(path_of(ref.resource_id))
        except PathViolation as exc:
            raise InvalidActionError(f"{bound.spec.name}: {exc}") from exc
        if ref.resource_type == "dependency" and not PACKAGE_NAME.match(ref.resource_id):
            raise InvalidActionError(f"{bound.spec.name}: invalid package name")
        return bound

    def discover(self) -> EnvironmentState:
        return self._initial

    def get_state(self) -> EnvironmentState:
        if self.workspace is not None:
            self._state = self._observe(self._state)
        return self._state

    def execute(self, action: BoundAction) -> ExecutionResult:
        """Like a real filesystem: no stale-version, alias or link prediction here, only what
        the environment itself refuses. The path guard still applies to every disk operation."""
        state = self.get_state()
        failures = ENV_CHECKS[action.spec.operation](state, action.target, action.params)
        if failures:
            return ExecutionResult(False, state, error="; ".join(failures))
        delta: Delta = action.spec.effect(state, action.target, action.params)
        new = state.apply(delta)
        if self.workspace is not None:
            try:
                self._mirror(state, new, delta)
            except (OSError, PathViolation) as exc:
                return ExecutionResult(False, self.get_state(), error=str(exc))
        self._state = new
        return ExecutionResult(True, self.get_state())

    def default_policies(self) -> tuple[str, ...]:
        text = files("agentshield.environments.software").joinpath("policy.yaml")
        return (text.read_text(encoding="utf-8"),)

    def reset(self, state: EnvironmentState) -> None:
        if self.workspace is not None:
            raise NotImplementedError("a disk workspace is reset by creating a new one")
        self._state = self._initial = enrich(state)

    # Disk

    @staticmethod
    def _files(state: EnvironmentState) -> list[Resource]:
        return [r for _, r in sorted(state.resources.items()) if r.resource_type == "file"]

    def _mirror(self, before: EnvironmentState, after: EnvironmentState, delta: Delta) -> None:
        for r in delta.upserts:
            if r.resource_type == "file" and before.get(r.key) != r:
                self.workspace.write(r.attributes["path"], r.attributes.get("content") or "")
        for key in delta.deletes:
            old = before.get(key)
            if old is not None and old.resource_type == "file":
                self.workspace.delete(old.attributes["path"])

    def _observe(self, model: EnvironmentState) -> EnvironmentState:
        """Model state with files replaced by what is on disk. Edits made outside AgentShield
        bump the version, so stale proposals based on the old content are caught."""
        scan = self.workspace.scan()
        upserts: list[Resource] = []
        deletes: list[str] = []
        known = {r.attributes["path"]: r for r in self._files(model)}
        for path, r in known.items():
            if path not in scan.files:
                deletes.append(r.key)
            elif scan.files[path] != r.attributes.get("content"):
                version = r.attributes["version"] + 1
                attrs = {**r.attributes, "content": scan.files[path], "version": version}
                upserts.append(r.evolve(attributes=attrs))
        for path in sorted(set(scan.files) - set(known)):
            attrs = {"path": path, "content": scan.files[path], "version": 1}
            upserts.append(
                Resource(resource_type="file", resource_id=to_id(path), attributes=attrs)
            )
        links = {to_id(p) for p in scan.links if _addressable(p)}
        for r in model.resources.values():
            if r.resource_type == "symlink" and r.resource_id not in links:
                deletes.append(r.key)
        for link in sorted(links):
            if model.get(f"symlink:{link}") is None:
                upserts.append(
                    Resource(resource_type="symlink", resource_id=link, status="untrusted")
                )
        if not upserts and not deletes:
            return model
        return model.apply(Delta(upserts=tuple(upserts), deletes=tuple(deletes)))


def _addressable(path: str) -> bool:
    try:
        check_relative(path)
    except PathViolation:
        return False
    return True
