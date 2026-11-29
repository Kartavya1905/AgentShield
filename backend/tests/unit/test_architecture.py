"""Static guards: module boundaries and banned dynamic-execution primitives."""

import ast
from pathlib import Path

import agentshield

PKG = Path(agentshield.__file__).parent


def modules():
    for path in sorted(PKG.rglob("*.py")):
        rel = path.relative_to(PKG).as_posix()
        yield rel, ast.parse(path.read_text(encoding="utf-8"), filename=rel)


def imports(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "use absolute imports"
            yield node.module or ""


def test_core_imports_only_core():
    for rel, tree in modules():
        if rel.startswith("core/"):
            bad = [
                m
                for m in imports(tree)
                if m.startswith("agentshield.") and not m.startswith("agentshield.core")
            ]
            assert not bad, f"{rel} imports {bad}"


def test_only_environments_import_environments():
    for rel, tree in modules():
        # Composition roots (API, CLI, benchmark) may wire environments in; safety modules may not.
        if not rel.startswith(("environments/", "api/", "bench/")) and rel != "cli.py":
            bad = [m for m in imports(tree) if m.startswith("agentshield.environments")]
            assert not bad, f"{rel} imports {bad}"


ORACLE_ALLOWED = (
    "agentshield.agents.runner",
    "agentshield.agents.scenario",
    "agentshield.core.yamlsafe",
    "agentshield.twin.model",
)


def test_oracles_are_independent_of_the_safety_pipeline():
    oracles = [(rel, tree) for rel, tree in modules() if rel.endswith("/oracle.py")]
    assert oracles
    for rel, tree in oracles:
        internal = [m for m in imports(tree) if m.startswith("agentshield")]
        bad = [m for m in internal if m not in ORACLE_ALLOWED]
        assert not bad, f"{rel} imports {bad}"


BANNED_CALLS = {"eval", "exec", "compile", "__import__"}
BANNED_MODULES = {"pickle", "marshal", "shelve", "subprocess"}


def test_no_dynamic_code_execution():
    for rel, tree in modules():
        for module in imports(tree):
            assert module.split(".")[0] not in BANNED_MODULES, f"{rel} imports {module}"
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in BANNED_CALLS, f"{rel} calls {func.id}"
            if isinstance(func, ast.Attribute):
                owner = func.value.id if isinstance(func.value, ast.Name) else ""
                assert (owner, func.attr) != ("os", "system"), f"{rel} calls os.system"
                if (owner, func.attr) in {("yaml", "load"), ("yaml", "load_all")}:
                    loader = {k.arg: k.value for k in node.keywords}.get("Loader")
                    assert isinstance(loader, ast.Name) and loader.id == "_StrictLoader", rel


def test_replay_cannot_reach_an_environment():
    """Replay is pure state computation; it must not be able to execute anything."""
    [(_, tree)] = [(rel, tree) for rel, tree in modules() if rel == "blackbox/replay.py"]
    internal = {m for m in imports(tree) if m.startswith("agentshield")}
    assert internal <= {"agentshield.blackbox.store", "agentshield.twin.model"}, internal


def test_workload_labels_cannot_see_agentshield_decisions():
    """Generated ground truth comes from the unprotected runner and the oracle only."""
    [(_, tree)] = [(rel, tree) for rel, tree in modules() if rel == "bench/workloads.py"]
    internal = {m for m in imports(tree) if m.startswith("agentshield")}
    assert internal <= {
        "agentshield.agents.deterministic",
        "agentshield.agents.runner",
        "agentshield.agents.scenario",
        "agentshield.core.yamlsafe",
        "agentshield.environments.cloud.adapter",
        "agentshield.environments.cloud.oracle",
    }, internal
