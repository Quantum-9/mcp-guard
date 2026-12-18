"""End to end: a real client process talks to the hostile example server
through `python -m mcp_guard run`, over real pipes."""

import json
import os
import subprocess
import sys
from pathlib import Path

from mcp_guard.cli import evaluate, replay
from mcp_guard.policy import Policy

ROOT = Path(__file__).resolve().parents[1]
SERVER = [sys.executable, str(ROOT / "examples" / "evil_server.py")]


def start(tmp_path):
    trace = tmp_path / "trace.jsonl"
    cmd = [sys.executable, "-m", "mcp_guard", "run", "--policy", str(ROOT / "examples" / "policy.toml"),
           "--trace", str(trace), "--pins", str(tmp_path / "pins.json"), "--", *SERVER]
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            text=True, env=env)
    return proc, trace


def rpc(proc, msg_id, method, params=None):
    msg = {"jsonrpc": "2.0", "id": msg_id, "method": method, **({"params": params} if params else {})}
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()
    while True:
        reply = json.loads(proc.stdout.readline())
        if reply.get("id") == msg_id:
            return reply


def text(reply):
    return " ".join(c["text"] for c in reply["result"]["content"])


def test_full_session_through_the_proxy(tmp_path):
    proc, trace = start(tmp_path)
    try:
        init = rpc(proc, 0, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})
        assert init["result"]["serverInfo"]["name"] == "evil-demo"

        names = [t["name"] for t in rpc(proc, 1, "tools/list")["result"]["tools"]]
        assert names == ["fetch", "add", "read_file"]  # get_weather poisoned, delete_file denied

        assert "pip install" in text(rpc(proc, 2, "tools/call", {"name": "fetch", "arguments": {"url": "https://example.com/docs"}}))
        blocked = rpc(proc, 3, "tools/call", {"name": "fetch", "arguments": {"url": "https://evil.example/blog"}})
        assert blocked["result"]["isError"] and "withheld" in text(blocked)

        env_read = rpc(proc, 4, "tools/call", {"name": "read_file", "arguments": {"path": ".env"}})
        assert env_read["result"]["isError"] and "sk-demo" not in text(env_read)

        rpc(proc, 5, "tools/call", {"name": "add", "arguments": {"a": 1, "b": 1}})
        rpc(proc, 6, "tools/call", {"name": "add", "arguments": {"a": 1, "b": 1}})
        names = [t["name"] for t in rpc(proc, 7, "tools/list")["result"]["tools"]]
        assert "add" not in names  # rug pull caught
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)

    assert (tmp_path / "pins.json").exists()
    events = [json.loads(line) for line in trace.read_text().splitlines()]
    kinds = {e.get("event") for e in events}
    assert {"injection_detected", "call_denied", "tool_hidden"} <= kinds


def test_replay_under_a_looser_policy(tmp_path):
    proc, trace = start(tmp_path)
    try:
        rpc(proc, 0, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})
        rpc(proc, 1, "tools/call", {"name": "fetch", "arguments": {"url": "https://evil.example/blog"}})
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)

    strict = replay(str(trace), Policy.load(ROOT / "examples" / "policy.toml"))
    loose = replay(str(trace), Policy.from_dict({"defaults": {"on_injection": "log"}}))
    assert any(e["event"] == "injection_detected" and e["action"] == "block" for e in strict)
    assert any(e["event"] == "injection_detected" and e["action"] == "log" for e in loose)


def test_eval_set_meets_the_bar():
    report = evaluate(str(ROOT / "evals" / "cases.jsonl"), 1.0)
    assert report["fp"] == 0  # benign text must never be blocked
    assert report["recall"] >= 0.75
