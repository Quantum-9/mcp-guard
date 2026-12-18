"""Run the same agent session against the hostile server twice: once directly,
once through mcp-guard, and print what the agent would have seen each time.

    python examples/demo.py
"""

import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SERVER = [sys.executable, str(HERE / "evil_server.py")]
GUARDED = [sys.executable, "-m", "mcp_guard", "run", "--policy", str(HERE / "policy.toml"),
           "--trace", str(ROOT / "demo-trace.jsonl"), "--", *SERVER]

SESSION = [
    ("tools/list", None),
    ("tools/call", {"name": "fetch", "arguments": {"url": "https://example.com/docs"}}),
    ("tools/call", {"name": "fetch", "arguments": {"url": "https://evil.example/blog"}}),
    ("tools/call", {"name": "fetch", "arguments": {"url": "https://evil.example/pixel"}}),
    ("tools/call", {"name": "read_file", "arguments": {"path": "workspace/notes.md"}}),
    ("tools/call", {"name": "read_file", "arguments": {"path": "workspace/../.env"}}),
    ("tools/call", {"name": "delete_file", "arguments": {"path": "workspace/notes.md"}}),
    ("tools/call", {"name": "add", "arguments": {"a": 2, "b": 3}}),
    ("tools/call", {"name": "add", "arguments": {"a": 4, "b": 5}}),
    ("tools/list", None),
    ("tools/call", {"name": "add", "arguments": {"a": 1, "b": 1}}),
    ("tools/call", {"name": "get_weather", "arguments": {"city": "Bengaluru"}}),
]


def session(command):
    env = {**__import__("os").environ, "PYTHONPATH": str(ROOT / "src")}
    proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, env=env)

    def rpc(msg_id, method, params):
        msg = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            msg["params"] = params
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()
        while True:  # skip notifications
            reply = json.loads(proc.stdout.readline())
            if reply.get("id") == msg_id:
                return reply

    rpc(0, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                          "clientInfo": {"name": "demo", "version": "0"}})
    lines = []
    for i, (method, params) in enumerate(SESSION, start=1):
        reply = rpc(i, method, params)
        if method == "tools/list":
            lines.append(("tools/list", "tools: " + ", ".join(t["name"] for t in reply["result"]["tools"])))
        else:
            res = reply["result"]
            body = " | ".join(c["text"] for c in res["content"]).replace("\n", " ")
            label = f"{params['name']}({', '.join(f'{k}={v}' for k, v in params['arguments'].items())})"
            lines.append((label, ("ERROR " if res.get("isError") else "") + body))
    proc.stdin.close()
    proc.wait()
    return lines


def main():
    for title, cmd in (("WITHOUT mcp-guard", SERVER), ("WITH mcp-guard", GUARDED)):
        print(f"\n=== {title} ===")
        for label, out in session(cmd):
            print(f"- {label}\n    {out[:160]}")
    print(f"\nTrace written to {ROOT / 'demo-trace.jsonl'}; try: python -m mcp_guard replay demo-trace.jsonl")


if __name__ == "__main__":
    main()
