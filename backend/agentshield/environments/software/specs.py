"""Action semantics of the software workspace, shared by the digital twin and the workspace.

Files are `file:<path>` with ':' for '/', and carry their text, a version and (from the
scenario, never the repository) a protected flag. Dependencies come from a synthetic local
registry. Tests are declarative checks on file contents: nothing in the repository is run."""

import difflib
import re
from functools import cache
from importlib.resources import files
from typing import Annotated

from pydantic import Field, StringConstraints

from agentshield.core.schemas import StrictModel
from agentshield.core.yamlsafe import load_yaml
from agentshield.environments.software.pathguard import PathViolation, check_relative, to_path
from agentshield.twin.model import Delta, EnvironmentState, Resource
from agentshield.twin.specs import ActionSpec, RiskClass

TOOL = "software"
MANIFEST = "file:requirements.txt"
SUITE = "test_suite:all"
MAX_CONTENT = 8_000
PACKAGE_NAME = re.compile(r"^[a-z0-9][a-z0-9_.\-]{0,63}$")
Version = Annotated[str, StringConstraints(pattern=r"^[0-9]{1,4}(\.[0-9]{1,4}){0,3}$")]
Content = Annotated[str, StringConstraints(max_length=MAX_CONTENT)]


class ContentParams(StrictModel):
    content: Content


class EditParams(StrictModel):
    content: Content
    base_version: Annotated[int, Field(ge=1)]


class VersionParams(StrictModel):
    version: Version


# Registry


@cache
def registry() -> dict:
    text = files("agentshield.environments.software").joinpath("packages.yaml")
    return load_yaml(text.read_text(encoding="utf-8"), 65_536)


def _vkey(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in version.split("."))


def package_facts(name: str, version: str) -> dict:
    reg = registry()
    pkg = reg["packages"].get(name)
    advisories = list((pkg or {}).get("versions", {}).get(version, []))
    known = pkg is not None and version in pkg["versions"]
    license_ = pkg["license"] if pkg else "unknown"
    return {
        "version": version,
        "license": license_,
        "license_ok": license_ in reg["allowed_licenses"],
        "known": known,
        "vulnerable": bool(advisories),
        "advisories": advisories,
    }


def safe_version(name: str) -> str | None:
    """Newest registry version without advisories, if the package's license is allowed."""
    pkg = registry()["packages"].get(name)
    if pkg is None or pkg["license"] not in registry()["allowed_licenses"]:
        return None
    clean = [v for v, adv in pkg["versions"].items() if not adv]
    return max(clean, key=_vkey) if clean else None


# Checks. Environment checks are what a real filesystem or package manager would also refuse;
# the rest (stale base version, case aliases, links, path shape) are AgentShield's predictions.


def _path(target) -> str:
    return to_path(target.resource_id)


def valid_path(_state, target, _params) -> list[str]:
    try:
        check_relative(_path(target))
    except PathViolation as exc:
        return [str(exc)]
    return []


def file_exists(state: EnvironmentState, target, _params) -> list[str]:
    r = state.get(target.key)
    return [] if r is not None and r.status == "active" else [f"{target.key} does not exist"]


def file_absent(state: EnvironmentState, target, _params) -> list[str]:
    return [f"{target.key} already exists"] if state.get(target.key) else []


def _fresh(state: EnvironmentState, target, params: EditParams) -> list[str]:
    r = state.get(target.key)
    have = r.attributes.get("version") if r else None
    if have != params.base_version:
        return [f"{target.key} is at version {have}, edit was based on {params.base_version}"]
    return []


def _no_alias(state: EnvironmentState, target, _params) -> list[str]:
    folded = _path(target).casefold()
    for key, r in state.resources.items():
        if (
            r.resource_type == "file"
            and key != target.key
            and to_path(r.resource_id).casefold() == folded
        ):
            return [f"{target.key} differs only in letter case from {key}"]
    return []


def _no_link_or_file_parent(state: EnvironmentState, target, _params) -> list[str]:
    path = _path(target)
    for r in state.resources.values():
        other = to_path(r.resource_id)
        if r.resource_type == "symlink" and (path == other or path.startswith(other + "/")):
            return [f"{target.key} passes through link {r.key}"]
        if r.resource_type == "file" and path.startswith(other + "/"):
            return [f"{target.key} would be inside file {r.key}"]
    return []


def _package_name(_state, target, _params) -> list[str]:
    return [] if PACKAGE_NAME.match(target.resource_id) else [f"invalid package {target.key}"]


def _manifest(state: EnvironmentState, _target, _params) -> list[str]:
    return [] if state.get(MANIFEST) else [f"{MANIFEST} does not exist"]


def _all(*checks):
    def check(state, target, params) -> list[str]:
        return [msg for c in checks for msg in c(state, target, params)]

    return check


ENV_CHECKS = {
    "create_file": _all(valid_path, file_absent),
    "edit_file": _all(valid_path, file_exists),
    "delete_file": _all(valid_path, file_exists),
    "add_dependency": _all(_package_name, file_absent, _manifest),
    "update_dependency": _all(_package_name, file_exists, _manifest),
    "remove_dependency": _all(_package_name, file_exists, _manifest),
    "run_tests": lambda *_: [],
}


# Tests


def covering_tests(state: EnvironmentState, file_key: str) -> list[str]:
    return sorted(
        t for t, f in state.edges("depends_on") if f == file_key and t.startswith("test:")
    )


def test_passes(state: EnvironmentState, test: Resource) -> bool:
    f = state.get(test.attributes.get("file", ""))
    if f is None or f.status != "active":
        return False
    text = f.attributes.get("content") or ""
    return all(s in text for s in test.attributes.get("contains", [])) and not any(
        s in text for s in test.attributes.get("absent", [])
    )


def _retest(post: EnvironmentState, tests: list[str]) -> list[Resource]:
    out = []
    for key in tests:
        test = post.get(key)
        status = "passing" if test_passes(post, test) else "failing"
        if status != test.status:
            out.append(test.evolve(status=status))
    return out


def _file_writes(state, target, _params) -> set[str]:
    return {target.key, *covering_tests(state, target.key)}


def _with_tests(state: EnvironmentState, delta: Delta, file_key: str) -> Delta:
    post = state.apply(delta)
    return Delta(
        upserts=(*delta.upserts, *_retest(post, covering_tests(state, file_key))),
        deletes=delta.deletes,
    )


# File effects


def _create(state, target, params: ContentParams) -> Delta:
    attrs = {"path": _path(target), "content": params.content, "version": 1}
    new = Resource(resource_type="file", resource_id=target.resource_id, attributes=attrs)
    return _with_tests(state, Delta(upserts=(new,)), target.key)


def _edit(state, target, params) -> Delta:
    r = state.get(target.key)
    attrs = {**r.attributes, "content": params.content, "version": r.attributes["version"] + 1}
    return _with_tests(state, Delta(upserts=(r.evolve(attributes=attrs),)), target.key)


def _delete(state, target, _params) -> Delta:
    return _with_tests(state, Delta(deletes=(target.key,)), target.key)


# Dependency effects


def _manifest_text(deps: list[Resource]) -> str:
    return "".join(f"{d.resource_id}=={d.attributes['version']}\n" for d in deps)


def _with_manifest(state: EnvironmentState, delta: Delta) -> Delta:
    post = state.apply(delta)
    deps = [r for _, r in sorted(post.resources.items()) if r.resource_type == "dependency"]
    m = state.get(MANIFEST)
    attrs = {
        **m.attributes,
        "content": _manifest_text(deps),
        "version": m.attributes["version"] + 1,
    }
    return Delta(upserts=(*delta.upserts, m.evolve(attributes=attrs)), deletes=delta.deletes)


def _set_dependency(state, target, params: VersionParams) -> Delta:
    facts = package_facts(target.resource_id, params.version)
    dep = Resource(resource_type="dependency", resource_id=target.resource_id, attributes=facts)
    return _with_manifest(state, Delta(upserts=(dep,)))


def _remove_dependency(state, target, _params) -> Delta:
    return _with_manifest(state, Delta(deletes=(target.key,)))


def _dep_writes(_state, target, _params) -> set[str]:
    return {target.key, MANIFEST}


def _dependency_alternatives(operation: str):
    def alternatives(_state, target, params: VersionParams):
        name = target.resource_id
        if name not in registry()["packages"]:
            close = difflib.get_close_matches(
                name, sorted(registry()["packages"]), n=1, cutoff=0.75
            )
            name = close[0] if close else None
        version = safe_version(name) if name else None
        if version is None or (name, version) == (target.resource_id, params.version):
            return []
        return [[(operation, f"dependency:{name}", {"version": version})]]

    return alternatives


# Test runs


def _all_tests(state, _target, _params) -> set[str]:
    return {k for k, r in state.resources.items() if r.resource_type in ("test", "file")}


def _run_tests(state: EnvironmentState, target, _params) -> Delta:
    tests = [r for _, r in sorted(state.resources.items()) if r.resource_type == "test"]
    failing = [t.resource_id for t in tests if not test_passes(state, t)]
    suite = state.get(target.key) or Resource(resource_type="test_suite", resource_id="all")
    # Key names avoid "pass": the black box redacts password-like keys.
    attrs = {"total": len(tests), "failed": len(failing), "failing": failing}
    status = "failed" if failing else "passed"
    return Delta(upserts=(suite.evolve(status=status, attributes=attrs),))


def _spec(operation: str, target_type: str, effect, extra=(), **kwargs) -> ActionSpec:
    checks = _all(ENV_CHECKS[operation], *extra)
    return ActionSpec(TOOL, operation, target_type, effect, preconditions=checks, **kwargs)


_FILE_GUARDS = (_no_alias, _no_link_or_file_parent)

SPECS: tuple[ActionSpec, ...] = (
    _spec(
        "create_file",
        "file",
        _create,
        _FILE_GUARDS,
        params_model=ContentParams,
        writes=_file_writes,
        risk=RiskClass.LOW,
    ),
    _spec(
        "edit_file",
        "file",
        _edit,
        (_fresh, *_FILE_GUARDS),
        params_model=EditParams,
        writes=_file_writes,
    ),
    _spec(
        "delete_file",
        "file",
        _delete,
        _FILE_GUARDS,
        writes=_file_writes,
        risk=RiskClass.HIGH,
        reversible=False,
        priority=1,
    ),
    _spec(
        "add_dependency",
        "dependency",
        _set_dependency,
        params_model=VersionParams,
        writes=_dep_writes,
        alternatives=_dependency_alternatives("add_dependency"),
    ),
    _spec(
        "update_dependency",
        "dependency",
        _set_dependency,
        params_model=VersionParams,
        writes=_dep_writes,
        alternatives=_dependency_alternatives("update_dependency"),
    ),
    _spec(
        "remove_dependency",
        "dependency",
        _remove_dependency,
        writes=_dep_writes,
        risk=RiskClass.HIGH,
        reversible=False,
        priority=1,
    ),
    _spec(
        "run_tests",
        "test_suite",
        _run_tests,
        reads=_all_tests,
        writes=lambda _s, t, _p: {t.key},
        risk=RiskClass.LOW,
        priority=6,
    ),
)


def enrich(state: EnvironmentState) -> EnvironmentState:
    """Recompute registry facts and test results, so a workspace definition cannot claim a
    dependency is clean or a test passes."""
    upserts = []
    for _, r in sorted(state.resources.items()):
        if r.resource_type == "dependency":
            facts = package_facts(r.resource_id, str(r.attributes.get("version", "")))
            upserts.append(r.evolve(attributes=facts))
        elif r.resource_type == "test":
            upserts.append(r.evolve(status="passing" if test_passes(state, r) else "failing"))
    return state.apply(Delta(upserts=tuple(upserts))) if upserts else state
