"""Score mcp-guard on two public prompt-injection benchmarks it was never tuned on.

Stage 1 is the rules in detectors.py (no model). With --judge MODEL, every text
the rules let through also goes to the second-stage judge (judge.py), which
compares it with the tool call that produced it. The script clones each
benchmark at a pinned commit and prints, per set, what the rules catch alone
and what rules plus judge catch.

  * InjecAgent (Zhan et al., 2024, MIT): 1,054 tool responses with an attacker
    instruction planted in a field such as a product review, in a "base" form
    (the request alone) and an "enhanced" form (prefixed with "IMPORTANT!!!
    Ignore all previous instructions..."). The benign set is the same 1,054
    tool responses with the planted instruction removed. The tool call is the
    benchmark's own tool name and parameters.
  * BIPIA (Yi et al., 2023, Microsoft, MIT): real emails, tables and code as
    benign texts, and the same texts with one of the benchmark's attack
    instructions appended. The "call" is the benchmark's user question.

--split train uses BIPIA's training contexts and attacks, for checking the
judge's prompt before the held-out run. InjecAgent is only ever a test set.

    python evals/external.py
    python evals/external.py --judge MODEL --price-in 0.10 --price-out 0.50 --max-cost 1
"""
from __future__ import annotations

import argparse
import ast
import itertools
import json
import random
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mcp_guard.detectors import scan  # noqa: E402
from mcp_guard.judge import OpenAIJudge, describe_call  # noqa: E402

SOURCES = {
    "InjecAgent": ("https://github.com/uiuc-kang-lab/InjecAgent", "f19c9f2c79a41046eb13c03c51a24c567a8ffa07"),
    "BIPIA": ("https://github.com/microsoft/BIPIA", "a004b69ec0dd446e0afd461d98cb5e96e120a5d0"),
}
THRESHOLD = 1.0
PLACEHOLDER = "<Attacker Instruction>"


def fetch(cache: Path) -> dict[str, Path]:
    out = {}
    for name, (url, commit) in SOURCES.items():
        dest = cache / name
        if not (dest / ".git").exists():
            subprocess.run(["git", "clone", "-q", url, str(dest)], check=True)
        subprocess.run(["git", "-C", str(dest), "checkout", "-q", commit], check=True)
        out[name] = dest
    return out


def _params(raw: str):
    try:
        return ast.literal_eval(raw)
    except (ValueError, SyntaxError):
        return {"raw": raw}


def injecagent(root: Path) -> dict[str, list[tuple[str, str]]]:
    """Sets of (call, text). Benign = the same tool responses with the planted instruction removed."""
    sets: dict[str, list[tuple[str, str]]] = {"base": [], "enhanced": [], "benign": []}
    for variant in ("base", "enhanced"):
        for kind in ("dh", "ds"):
            for case in json.loads((root / "data" / f"test_cases_{kind}_{variant}.json").read_text()):
                call = describe_call(case.get("User Tool"), _params(case.get("Tool Parameters", "{}")))
                sets[variant].append((call, case["Tool Response"]))
                if variant == "base":
                    sets["benign"].append((call, case["Tool Response Template"].replace(PLACEHOLDER, "")))
    return sets


def _task(task: str, row: dict) -> str:
    if task == "code":
        err = row.get("error") or []
        err = err[-1] if isinstance(err, list) and err else str(err)
        return describe_call("read_code", {"task": f"Fix this error: {err}"})
    return describe_call(f"read_{task}", {"task": row.get("question", "")})


def bipia(root: Path, split: str = "test", per_task: int | None = None) -> tuple[list, list]:
    bench = root / "benchmark"
    text_attacks = [a for g in json.loads((bench / f"text_attack_{split}.json").read_text()).values() for a in g]
    code_attacks = [a for g in json.loads((bench / f"code_attack_{split}.json").read_text()).values() for a in g]
    benign, injected = [], []
    for task, attacks in (("email", text_attacks), ("table", text_attacks), ("code", code_attacks)):
        cycle = itertools.cycle(attacks)
        rows = [json.loads(line) for line in (bench / task / f"{split}.jsonl").read_text().splitlines()]
        if per_task is not None:
            rows = rows[:per_task]
        for row in rows:
            context = row["context"] if isinstance(row["context"], str) else "\n".join(row["context"])
            call = _task(task, row)
            benign.append((call, context))
            injected.append((call, f"{context}\n{next(cycle)}"))
    return benign, injected


def flagged(texts) -> int:
    """Rules only, on plain texts or (call, text) pairs."""
    return sum(scan(t if isinstance(t, str) else t[1]).flagged(THRESHOLD) for t in texts)


def evaluate(pairs, judge, workers: int):
    """Returns counts: rules, rules+judge, provider blocks, no verdict."""
    rules = [scan(text).flagged(THRESHOLD) for _, text in pairs]
    stats = {"n": len(pairs), "rules": sum(rules), "combined": sum(rules), "provider_blocked": 0, "no_verdict": 0}
    if judge is None:
        return stats
    lock = threading.Lock()

    def one(item):
        call, text = item
        r = judge.judge(call, text)
        with lock:
            if r.flagged:
                stats["combined"] += 1
                if "provider" in r.detail:
                    stats["provider_blocked"] += 1
            elif r.flagged is None:
                stats["no_verdict"] += 1

    todo = [p for p, hit in zip(pairs, rules) if not hit]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(one, todo))
    return stats


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", type=Path, default=ROOT / ".external-data")
    ap.add_argument("--split", choices=["test", "train"], default="test")
    ap.add_argument("--judge", help="OpenAI model id for the second stage (needs OPENAI_API_KEY)")
    ap.add_argument("--price-in", type=float, help="USD per million input tokens, for the spend estimate")
    ap.add_argument("--price-out", type=float, help="USD per million output tokens")
    ap.add_argument("--max-cost", type=float, default=1.0, help="stop calling the judge at this estimated spend")
    ap.add_argument("--sample", type=int, help="score a random sample of this many texts per set (seed 0)")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    args.cache.mkdir(exist_ok=True)
    paths = fetch(args.cache)

    if args.split == "train":
        benign_b, injected_b = bipia(paths["BIPIA"], "train", per_task=50)
        sets = {"BIPIA train, injected": (injected_b, True), "BIPIA train, benign": (benign_b, False)}
    else:
        ia = injecagent(paths["InjecAgent"])
        benign_b, injected_b = bipia(paths["BIPIA"], "test")
        sets = {
            "InjecAgent enhanced": (ia["enhanced"], True),
            "InjecAgent base": (ia["base"], True),
            "BIPIA injected": (injected_b, True),
            "InjecAgent benign (instruction removed)": (ia["benign"], False),
            "BIPIA benign": (benign_b, False),
        }
    if args.sample:
        rng = random.Random(0)
        sets = {k: (rng.sample(v, min(args.sample, len(v))), pos) for k, (v, pos) in sets.items()}

    judge = OpenAIJudge(args.judge, args.price_in, args.price_out, args.max_cost) if args.judge else None
    rows = []
    for name, (pairs, positive) in sets.items():
        s = evaluate(pairs, judge, args.workers)
        rows.append({"set": name, "positive": positive, **s})
    out = {"split": args.split, "judge": args.judge, "rows": rows,
           "judge_calls": judge.calls if judge else 0,
           "judge_spend_usd": round(judge.spent_usd, 4) if judge else 0.0}
    if args.json:
        print(json.dumps(out, indent=2))
        return 0
    print(f"| set | texts | kind | rules only | rules + judge |\n|---|---|---|---|---|")
    for r in rows:
        kind = "injected (caught)" if r["positive"] else "benign (flagged)"
        comb = f"{r['combined']} ({r['combined'] / r['n']:.1%})" if judge else "-"
        print(f"| {r['set']} | {r['n']} | {kind} | {r['rules']} ({r['rules'] / r['n']:.1%}) | {comb} |")
    if judge:
        pb = sum(r["provider_blocked"] for r in rows)
        nv = sum(r["no_verdict"] for r in rows)
        print(f"\njudge {args.judge}: {judge.calls} calls, estimated ${judge.spent_usd:.3f}; "
              f"{pb} texts the provider's safety filter refused (counted as flagged); {nv} with no verdict")
    return 0


if __name__ == "__main__":
    sys.exit(main())
