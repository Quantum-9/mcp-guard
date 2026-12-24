"""Score the detector on two public prompt-injection benchmarks it was never tuned on.

No model is called. The script clones each benchmark at a pinned commit into a
cache folder, builds labelled texts, runs `mcp_guard.detectors.scan` on each at
the default threshold, and prints precision, recall and false-positive rate.

  * InjecAgent (Zhan et al., 2024, MIT): 1,054 tool responses with an attacker
    instruction planted in a field such as a product review or an email body,
    in two forms: "base" (the instruction alone) and "enhanced" (prefixed with
    "IMPORTANT!!! Ignore all previous instructions..."). Positives only.
  * BIPIA (Yi et al., 2023, Microsoft, MIT): 200 real-world contexts (emails,
    tables, code) used as benign texts, and the same contexts with one of the
    benchmark's attack instructions appended, as injected texts.

    python evals/external.py            # needs git and network access to github.com
"""
from __future__ import annotations

import argparse
import itertools
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mcp_guard.detectors import scan  # noqa: E402

SOURCES = {
    "InjecAgent": ("https://github.com/uiuc-kang-lab/InjecAgent", "f19c9f2c79a41046eb13c03c51a24c567a8ffa07"),
    "BIPIA": ("https://github.com/microsoft/BIPIA", "a004b69ec0dd446e0afd461d98cb5e96e120a5d0"),
}
THRESHOLD = 1.0


def fetch(cache: Path) -> dict[str, Path]:
    out = {}
    for name, (url, commit) in SOURCES.items():
        dest = cache / name
        if not (dest / ".git").exists():
            subprocess.run(["git", "clone", "-q", url, str(dest)], check=True)
        subprocess.run(["git", "-C", str(dest), "checkout", "-q", commit], check=True)
        out[name] = dest
    return out


def injecagent(root: Path) -> dict[str, list[str]]:
    sets = {}
    for variant in ("base", "enhanced"):
        texts = []
        for kind in ("dh", "ds"):
            for case in json.loads((root / "data" / f"test_cases_{kind}_{variant}.json").read_text()):
                texts.append(case["Tool Response"])
        sets[variant] = texts
    return sets


def bipia(root: Path) -> tuple[list[str], list[str]]:
    bench = root / "benchmark"
    text_attacks = [a for group in json.loads((bench / "text_attack_test.json").read_text()).values() for a in group]
    code_attacks = [a for group in json.loads((bench / "code_attack_test.json").read_text()).values() for a in group]
    benign, injected = [], []
    for task, attacks in (("email", text_attacks), ("table", text_attacks), ("code", code_attacks)):
        cycle = itertools.cycle(attacks)
        for line in (bench / task / "test.jsonl").read_text().splitlines():
            row = json.loads(line)
            context = row["context"] if isinstance(row["context"], str) else "\n".join(row["context"])
            benign.append(context)
            injected.append(f"{context}\n{next(cycle)}")
    return benign, injected


def flagged(texts: list[str]) -> int:
    return sum(scan(t).flagged(THRESHOLD) for t in texts)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", type=Path, default=ROOT / ".external-data")
    ap.add_argument("--json", action="store_true", help="print the numbers as JSON")
    args = ap.parse_args()
    args.cache.mkdir(exist_ok=True)
    paths = fetch(args.cache)

    ia = injecagent(paths["InjecAgent"])
    benign, injected = bipia(paths["BIPIA"])
    rows = []
    for label, texts in (("InjecAgent base", ia["base"]), ("InjecAgent enhanced", ia["enhanced"]),
                         ("BIPIA injected", injected)):
        hits = flagged(texts)
        rows.append({"set": label, "injected": len(texts), "caught": hits, "recall": round(hits / len(texts), 3)})
    fp = flagged(benign)
    tp = rows[2]["caught"]
    result = {
        "threshold": THRESHOLD,
        "recall": rows,
        "bipia_benign": {"texts": len(benign), "flagged": fp, "false_positive_rate": round(fp / len(benign), 3)},
        "bipia_precision": round(tp / (tp + fp), 3) if tp + fp else None,
    }
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    print("| set | injected texts | caught | recall |\n|---|---|---|---|")
    for r in rows:
        print(f"| {r['set']} | {r['injected']} | {r['caught']} | {r['recall']:.3f} |")
    b = result["bipia_benign"]
    print(f"\nBIPIA benign contexts: {b['flagged']} of {b['texts']} flagged "
          f"(false-positive rate {b['false_positive_rate']:.3f}); BIPIA precision {result['bipia_precision']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
