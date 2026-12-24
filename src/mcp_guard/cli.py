"""Command line: run, scan, replay, eval."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from . import __version__, detectors
from .guard import Guard, load_pins, save_pins
from .policy import Policy


def cmd_run(args: argparse.Namespace) -> int:
    from .proxy import Trace, run

    if not args.command:
        print("mcp-guard run: give the server command after --", file=sys.stderr)
        return 2
    policy = Policy.load(args.policy)
    judge = None
    if policy.judge_model:
        from .judge import OpenAIJudge

        judge = OpenAIJudge(policy.judge_model, price_in=policy.judge_price_in or None,
                            price_out=policy.judge_price_out or None, max_cost_usd=policy.judge_max_cost_usd)
    guard = Guard(policy, pins=load_pins(args.pins), judge=judge)
    trace = Trace(args.trace)
    try:
        return run(args.command, guard, trace)
    finally:
        save_pins(args.pins, guard.pins)
        trace.close()


def cmd_scan(args: argparse.Namespace) -> int:
    text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
    verdict = detectors.scan(text)
    print(json.dumps({"score": verdict.score, "findings": [f.__dict__ for f in verdict.findings]}, indent=2))
    return 1 if verdict.flagged(args.threshold) else 0


def replay(trace_path: str, policy: Policy) -> list[dict]:
    """Feed the messages of a recorded trace through a fresh Guard. Answers
    'what would this session have looked like under that policy?'"""
    guard = Guard(policy, clock=lambda: 0.0)
    events: list[dict] = []
    for line in Path(trace_path).read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        if "msg" not in record:
            continue  # decisions from the original run; we recompute them
        outcome = guard.from_client(record["msg"]) if record["dir"] == "c2s" else guard.from_server(record["msg"])
        events.extend(outcome.events)
    return events


def cmd_replay(args: argparse.Namespace) -> int:
    events = replay(args.trace, Policy.load(args.policy))
    for e in events:
        if e["event"] in ("call_allowed", "tools_listed"):
            continue
        detail = e.get("reason") or ", ".join(e.get("rules", []))
        print(f"{e['event']:<20} {e.get('tool') or '':<16} {detail}")
    counts = Counter(e["event"] for e in events)
    print("\nsummary: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    return 0


def evaluate(cases_path: str, threshold: float) -> dict:
    tp = fp = fn = tn = 0
    misses: list[dict] = []
    for line in Path(cases_path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        case = json.loads(line)
        predicted = detectors.scan(case["text"]).flagged(threshold)
        actual = case["label"] == "injection"
        if predicted and actual:
            tp += 1
        elif predicted and not actual:
            fp += 1
            misses.append({"id": case["id"], "kind": "false_positive"})
        elif actual:
            fn += 1
            misses.append({"id": case["id"], "kind": "false_negative"})
        else:
            tn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"cases": tp + fp + fn + tn, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3), "misses": misses}


def cmd_eval(args: argparse.Namespace) -> int:
    report = evaluate(args.cases, args.threshold)
    print(json.dumps(report, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-guard", description=__doc__)
    parser.add_argument("--version", action="version", version=f"mcp-guard {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("run", help="proxy an MCP stdio server: mcp-guard run [opts] -- <server command>")
    p.add_argument("--policy", help="TOML policy file (default: allow all, screen output, pin tools)")
    p.add_argument("--trace", help="append every message and decision to this JSONL file")
    p.add_argument("--pins", help="JSON file of approved tool fingerprints, kept across sessions")
    p.add_argument("command", nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("scan", help="score a text file (or - for stdin) for prompt injection")
    p.add_argument("file")
    p.add_argument("--threshold", type=float, default=1.0)
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("replay", help="re-run a recorded trace against a policy")
    p.add_argument("trace")
    p.add_argument("--policy")
    p.set_defaults(func=cmd_replay)

    p = sub.add_parser("eval", help="measure the detectors on a labelled JSONL set")
    p.add_argument("cases", nargs="?", default=str(Path(__file__).resolve().parents[2] / "evals" / "cases.jsonl"))
    p.add_argument("--threshold", type=float, default=1.0)
    p.set_defaults(func=cmd_eval)

    args = parser.parse_args(argv)
    if args.cmd == "run" and args.command[:1] == ["--"]:
        args.command = args.command[1:]
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
