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
    for command in sub.choices.values():
        if command.prog.endswith(("serve", "bench")):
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
        from agentshield.environments.cloud.adapter import CloudAdapter

        report = counterfactual(db, issuer, CloudAdapter, SafetyMode(args.mode))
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


if __name__ == "__main__":
    raise SystemExit(main())
