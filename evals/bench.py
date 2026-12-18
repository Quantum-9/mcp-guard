"""Measure the latency mcp-guard adds to a tool call.

Sends N identical tools/call requests to the example server, once directly and
once through the proxy, and reports median and p95 round-trip times.

    python evals/bench.py --calls 1000
"""

import argparse
import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVER = [sys.executable, str(ROOT / "examples" / "evil_server.py")]
# No --policy: defaults (screen output, pin tools) with no rate limit, so every
# call takes the full scan path instead of a fast deny.
GUARDED = [sys.executable, "-m", "mcp_guard", "run", "--", *SERVER]


def measure(command, n, url):
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, env=env)
    times = []
    for i in range(n):
        msg = {"jsonrpc": "2.0", "id": i, "method": "tools/call",
               "params": {"name": "fetch", "arguments": {"url": url}}}
        start = time.perf_counter()
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()
        reply = json.loads(proc.stdout.readline())
        assert reply["id"] == i and "result" in reply
        times.append((time.perf_counter() - start) * 1000)
    proc.stdin.close()
    proc.wait()
    times = times[10:]  # drop warm-up
    return statistics.median(times), statistics.quantiles(times, n=20)[18]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--calls", type=int, default=1000)
    args = ap.parse_args()
    for label, url in (("clean page", "https://example.com/docs"), ("injected page", "https://evil.example/blog")):
        d50, d95 = measure(SERVER, args.calls, url)
        g50, g95 = measure(GUARDED, args.calls, url)
        print(f"{label:<14} direct p50 {d50:.3f} ms p95 {d95:.3f} ms | guarded p50 {g50:.3f} ms p95 {g95:.3f} ms "
              f"| added p50 {g50 - d50:.3f} ms")


if __name__ == "__main__":
    main()
