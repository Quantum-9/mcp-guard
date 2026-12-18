"""The stdio proxy.

MCP's stdio transport is newline-delimited JSON-RPC. The agent's client starts
mcp-guard as if it were the tool server; mcp-guard starts the real server as a
child process and pumps messages both ways through a Guard:

    agent client  <-- stdin/stdout -->  mcp-guard  <-- pipes -->  real server

Two threads, one per direction. A lock serialises Guard state and writes to the
client, because the client-side thread can answer the client directly (when it
blocks a call) while the server-side thread is also writing to it.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from typing import IO, Any

from .guard import Guard, Outcome


class Trace:
    """Append-only JSONL record of every message and decision. A trace can be
    replayed later against a different policy with `mcp-guard replay`."""

    def __init__(self, path: str | None) -> None:
        self._fh = open(path, "a", encoding="utf-8") if path else None
        self._lock = threading.Lock()

    def write(self, record: dict[str, Any]) -> None:
        if not self._fh:
            return
        with self._lock:
            self._fh.write(json.dumps(record, separators=(",", ":")) + "\n")
            self._fh.flush()

    def close(self) -> None:
        if self._fh:
            self._fh.close()


def _send(stream: IO[bytes], msg: Any) -> None:
    stream.write((json.dumps(msg, separators=(",", ":")) + "\n").encode())
    stream.flush()


def _parse(line: bytes) -> Any | None:
    try:
        return json.loads(line)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None


def run(
    command: list[str],
    guard: Guard,
    trace: Trace,
    client_in: IO[bytes] | None = None,
    client_out: IO[bytes] | None = None,
) -> int:
    client_in = client_in or sys.stdin.buffer
    client_out = client_out or sys.stdout.buffer
    server = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None)
    assert server.stdin and server.stdout
    lock = threading.Lock()

    def log(outcome: Outcome) -> None:
        for event in outcome.events:
            trace.write(event)
            print(f"mcp-guard: {event['event']} {event.get('tool') or ''} {event.get('rule') or event.get('rules') or ''}",
                  file=sys.stderr)

    def client_to_server() -> None:
        for line in client_in:
            if not line.strip():
                continue
            msg = _parse(line)
            if msg is None or not isinstance(msg, dict):
                # Not something we can inspect; MCP doesn't use batches, so drop it.
                print("mcp-guard: dropped unparseable client line", file=sys.stderr)
                continue
            trace.write({"ts": round(time.time(), 3), "dir": "c2s", "msg": msg})
            with lock:
                outcome = guard.from_client(msg)
                log(outcome)
                if outcome.reply is not None:
                    _send(client_out, outcome.reply)
            if outcome.forward is not None:
                try:
                    _send(server.stdin, outcome.forward)
                except BrokenPipeError:
                    break
        try:
            server.stdin.close()
        except BrokenPipeError:
            pass

    def server_to_client() -> None:
        for line in server.stdout:
            if not line.strip():
                continue
            msg = _parse(line)
            if msg is None or not isinstance(msg, dict):
                print("mcp-guard: dropped unparseable server line", file=sys.stderr)
                continue
            trace.write({"ts": round(time.time(), 3), "dir": "s2c", "msg": msg})
            with lock:
                outcome = guard.from_server(msg)
                log(outcome)
                if outcome.forward is not None:
                    _send(client_out, outcome.forward)

    reader = threading.Thread(target=client_to_server, daemon=True)
    writer = threading.Thread(target=server_to_client, daemon=True)
    reader.start()
    writer.start()
    writer.join()  # ends when the server closes stdout
    code = server.wait()
    return code
