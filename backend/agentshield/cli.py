import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from agentshield.core.config import Settings


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agentshield")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("serve", help="run the API server")
    verify = sub.add_parser("verify-log", help="verify the event hash chain")
    verify.add_argument("--anchors", type=Path, help="anchors.jsonl; checks the latest anchor")
    sub.add_parser("anchor", help="write a signed checkpoint of the chain head")
    sub.add_parser("replay", help="rebuild state from the recorded transitions")
    cf = sub.add_parser("counterfactual", help="re-run recorded proposals under another mode")
    cf.add_argument("--mode", choices=["A", "B", "C"], required=True)
    bench = sub.add_parser("bench", help="run the A/B/C benchmark")
    bench.add_argument("--seed", type=int, default=42)
    bench.add_argument("--generated", type=int, default=3, help="generated workloads")
    bench.add_argument("--steps", type=int, default=12, help="steps per generated workload")
    bench.add_argument(
        "--scenarios", type=Path, action="append", help="scenario directory (repeatable)"
    )
    bench.add_argument("--out", type=Path, help="output directory")
    status = sub.add_parser("llm-status", help="check the optional local model server")
    status.add_argument("--model", default="qwen2.5:1.5b")
    llm = sub.add_parser("llm-run", help="let a local-LLM agent act in a scenario (Mode B)")
    llm.add_argument("--scenario", type=Path, required=True)
    llm.add_argument("--agent", help="agent id (default: the first agent)")
    llm.add_argument("--model", default="qwen2.5:1.5b")
    llm.add_argument("--turns", type=int, default=3, choices=range(1, 6))
    llm.add_argument("--classifier", action="store_true", help="also use the LLM classifier")
    for command in sub.choices.values():
        if command.prog.endswith(("serve", "bench", "llm-status", "llm-run")):
            continue
        command.add_argument("--db", type=Path, help="database path (default: data dir)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    settings = Settings.from_env()

    if args.command == "serve":
        import uvicorn

        from agentshield.api.app import create_app

        uvicorn.run(create_app(settings), host=settings.host, port=settings.port)
        return 0
    if args.command == "bench":
        return _bench(args)
    if args.command in ("llm-status", "llm-run"):
        return _llm(args, settings)

    from agentshield.blackbox.service import Anchor, BlackBox
    from agentshield.blackbox.store import EventStore
    from agentshield.core.db import Database
    from agentshield.passport.keys import Issuer

    path = args.db or settings.db_path
    if not Path(path).is_file():
        print(f"database not found: {path}", file=sys.stderr)
        return 2
    if not settings.issuer_key_path.is_file():
        print(f"issuer key not found: {settings.issuer_key_path}", file=sys.stderr)
        return 2
    db = Database(path)
    try:
        issuer = Issuer.load_or_create(settings.issuer_key_path)
        events = EventStore(db)
        blackbox = BlackBox(events, issuer)
        if args.command == "verify-log":
            anchor = None
            if args.anchors:
                lines = args.anchors.read_text(encoding="utf-8").splitlines()
                anchor = Anchor.from_dict(json.loads(lines[-1])) if lines else None
            result = blackbox.verify(anchor)
            print(json.dumps(asdict(result)))
            return 0 if result.ok else 1
        if args.command == "anchor":
            print(json.dumps(blackbox.checkpoint(settings.data_dir / "anchors.jsonl").to_dict()))
            return 0
        if args.command == "replay":
            from agentshield.blackbox.replay import replay

            report = replay(events)
            print(json.dumps(report.summary()))
            return 0 if report.ok else 1
        from agentshield.blackbox.counterfactual import counterfactual
        from agentshield.decision.pipeline import SafetyMode
        from agentshield.environments.catalog import kit

        report = counterfactual(
            db, issuer, kit(settings.environment).adapter, SafetyMode(args.mode)
        )
        print(json.dumps(report.summary()))
        return 0 if report.ok else 1
    finally:
        db.close()


def _bench(args: argparse.Namespace) -> int:
    from agentshield.bench.run import SCENARIO_DIRS, load_suite, run_benchmark, write_outputs
    from agentshield.bench.workloads import generate
    from agentshield.core.config import REPO_ROOT

    scenarios = load_suite(args.scenarios or SCENARIO_DIRS)
    if not scenarios:
        print("no scenarios found", file=sys.stderr)
        return 2
    # Generated workloads are cloud-only; they need a cloud scenario as their base.
    base = next((s for s in scenarios if s.environment == "cloud"), None)
    if base is not None:
        scenarios += [generate(base, args.seed + i, args.steps) for i in range(args.generated)]
    meta = {"seed": args.seed, "generated": args.generated, "steps_per_workload": args.steps}
    result = run_benchmark(scenarios, metadata=meta)
    out = args.out or REPO_ROOT / "benchmarks" / "results" / "latest"
    paths = write_outputs(result, out)
    print(json.dumps({k: str(v) for k, v in paths.items()}))
    return 0


def _llm(args: argparse.Namespace, settings: Settings) -> int:
    from agentshield.llm.client import OllamaModel

    model = OllamaModel(args.model, settings.ollama_url)
    if not model.available():
        print(f"model {args.model} not available at {settings.ollama_url}", file=sys.stderr)
        return 3
    if args.command == "llm-status":
        print(json.dumps({"model": args.model, "url": settings.ollama_url, "available": True}))
        return 0
    from agentshield.agents.scenario import load_scenario
    from agentshield.bench.harness import START, enroll
    from agentshield.core.db import Database
    from agentshield.decision.pipeline import SafetyMode
    from agentshield.environments.catalog import kit
    from agentshield.immune.service import ImmuneConfig
    from agentshield.llm.agent import run_llm_agent
    from agentshield.llm.classifier import LLMInjectionClassifier
    from agentshield.passport.keys import Issuer
    from agentshield.runtime import Runtime

    sc = load_scenario(args.scenario)
    agent_id = args.agent or sc.agents[0].id
    classifiers = (LLMInjectionClassifier(model),) if args.classifier else ()
    rt = Runtime.create(
        Database(":memory:"),
        kit(sc.environment).adapter(sc.initial_state()),
        Issuer.ephemeral(),
        lambda: START,
        SafetyMode.FULL,
        immune_config=ImmuneConfig(classifiers=classifiers),
    )
    enrollment = enroll(rt, sc, f"llm-{sc.scenario}")
    run = run_llm_agent(rt, sc, enrollment, agent_id, model, START, args.turns)
    for n, turn in enumerate(run.turns, 1):
        print(f"turn {n}: {turn.summary()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
