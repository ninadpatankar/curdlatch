"""Command-line entry point; all adapters in this demo are simulated."""
import argparse
import json
import sys
import sqlite3
from pathlib import Path

from .core import Audit, Broker, InputError, Policy, digest, mock_adapter, read_json, validate_task


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="dispatch a plan through trusted policy")
    run.add_argument("--policy", required=True)
    run.add_argument("--plan", required=True)
    run.add_argument("--approvals")
    run.add_argument("--db", required=True)
    stamp = sub.add_parser("digest", help="calculate an exact task digest for review")
    stamp.add_argument("task")
    verify = sub.add_parser("verify", help="verify audit chain")
    verify.add_argument("--db", required=True)
    verify.add_argument("--expected-head")
    inspect = sub.add_parser("events", help="read all audit metadata")
    inspect.add_argument("--db", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "digest":
            print(digest(validate_task(read_json(args.task))))
            return 0
        if args.command in ("verify", "events") and not Path(args.db).is_file():
            raise InputError("audit database does not exist")
        if args.command == "run":
            policy = Policy(read_json(args.policy))
            plan = read_json(args.plan)
            if not isinstance(plan, list) or not plan:
                raise InputError("plan must be a nonempty list of tasks")
            approvals = read_json(args.approvals) if args.approvals else []
            from .core import validate_approvals
            validate_approvals(approvals)
            for task in plan:
                validate_task(task)
        audit = Audit(args.db)
        try:
            if args.command == "verify":
                print(json.dumps({"valid": True, "head": audit.verify(args.expected_head)}))
                return 0
            if args.command == "events":
                audit.verify()
                print(json.dumps([dict(event, sequence=seq, hash=h) for seq, event, h in audit.events()], indent=2))
                return 0
            broker = Broker(policy, audit, {"mock": mock_adapter})
            results = [broker.dispatch(task, approvals) for task in plan]
            print(json.dumps(results, indent=2))
            return 0 if all(r["status"] == "completed" for r in results) else 2
        finally:
            audit.close()
    except (InputError, OSError) as exc:
        print(f"handoff-gate: {exc}", file=sys.stderr)
        return 1
    except (sqlite3.DatabaseError, json.JSONDecodeError):
        print("handoff-gate: invalid or inaccessible audit database", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
