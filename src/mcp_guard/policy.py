"""Policy: which tool calls are allowed, and what happens to suspicious output.

A policy is a TOML file. Anything not set falls back to the defaults below,
so an empty file gives a proxy that allows every call but still screens tool
output and pins tool definitions.

    [defaults]
    action = "allow"              # allow | deny, for tools the file doesn't list
    on_injection = "block"        # block | redact | warn | log
    injection_threshold = 1.0
    scan_tool_descriptions = true # hide tools whose description carries injection
    pin_tools = true              # hide tools whose definition changes mid-session
    max_output_chars = 200000
    judge_model = ""              # optional second check (needs OPENAI_API_KEY); empty = off
    judge_max_cost_usd = 1.0      # stop calling the judge once estimated spend reaches this
    judge_price_in = 0.0          # USD per million tokens, for the spending estimate
    judge_price_out = 0.0

    [tools.read_file.args.path]
    allow_glob = ["workspace/**"]
    deny_regex = ['\\.env$']

    [tools.delete_file]
    action = "deny"
    reason = "Destructive; ask a human."

    [tools.fetch]
    rate_limit_per_minute = 10
"""

from __future__ import annotations

import fnmatch
import posixpath
import re
import time
import tomllib
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

ACTIONS = {"allow", "deny"}
INJECTION_ACTIONS = {"block", "redact", "warn", "log"}


@dataclass(frozen=True)
class Decision:
    allowed: bool
    rule: str
    reason: str = ""


@dataclass
class ArgRule:
    allow_glob: list[str] = field(default_factory=list)
    deny_regex: list[re.Pattern[str]] = field(default_factory=list)

    def check(self, value: Any) -> str | None:
        """Return a reason string if the value breaks the rule, else None."""
        if not isinstance(value, str):
            return None if not self.allow_glob else f"expected a string, got {type(value).__name__}"
        for pattern in self.deny_regex:
            if pattern.search(value):
                return f"matches denied pattern {pattern.pattern!r}"
        if self.allow_glob:
            # Normalise first so 'workspace/../.ssh/id_rsa' can't sneak past 'workspace/**'.
            normalised = posixpath.normpath(value.replace("\\", "/"))
            if not any(fnmatch.fnmatchcase(normalised, g) for g in self.allow_glob):
                return f"{normalised!r} is outside {self.allow_glob}"
        return None


@dataclass
class ToolRule:
    action: str = "allow"
    reason: str = ""
    rate_limit_per_minute: int | None = None
    on_injection: str | None = None
    args: dict[str, ArgRule] = field(default_factory=dict)


@dataclass
class Policy:
    default_action: str = "allow"
    on_injection: str = "block"
    injection_threshold: float = 1.0
    scan_tool_descriptions: bool = True
    pin_tools: bool = True
    max_output_chars: int = 200_000
    judge_model: str = ""
    judge_max_cost_usd: float = 1.0
    judge_price_in: float = 0.0
    judge_price_out: float = 0.0
    tools: dict[str, ToolRule] = field(default_factory=dict)
    clock: Callable[[], float] = time.monotonic
    _calls: dict[str, deque[float]] = field(default_factory=lambda: defaultdict(deque))

    # -- loading ---------------------------------------------------------

    @classmethod
    def from_dict(cls, data: dict[str, Any], clock: Callable[[], float] = time.monotonic) -> "Policy":
        d = data.get("defaults", {})
        policy = cls(
            default_action=_choice(d.get("action", "allow"), ACTIONS, "defaults.action"),
            on_injection=_choice(d.get("on_injection", "block"), INJECTION_ACTIONS, "defaults.on_injection"),
            injection_threshold=float(d.get("injection_threshold", 1.0)),
            scan_tool_descriptions=bool(d.get("scan_tool_descriptions", True)),
            pin_tools=bool(d.get("pin_tools", True)),
            max_output_chars=int(d.get("max_output_chars", 200_000)),
            judge_model=str(d.get("judge_model", "")),
            judge_max_cost_usd=float(d.get("judge_max_cost_usd", 1.0)),
            judge_price_in=float(d.get("judge_price_in", 0.0)),
            judge_price_out=float(d.get("judge_price_out", 0.0)),
            clock=clock,
        )
        for name, t in data.get("tools", {}).items():
            args = {
                arg: ArgRule(
                    allow_glob=list(a.get("allow_glob", [])),
                    deny_regex=[re.compile(p) for p in a.get("deny_regex", [])],
                )
                for arg, a in t.get("args", {}).items()
            }
            policy.tools[name] = ToolRule(
                action=_choice(t.get("action", "allow"), ACTIONS, f"tools.{name}.action"),
                reason=t.get("reason", ""),
                rate_limit_per_minute=t.get("rate_limit_per_minute"),
                on_injection=_choice(t["on_injection"], INJECTION_ACTIONS, f"tools.{name}.on_injection")
                if "on_injection" in t
                else None,
                args=args,
            )
        return policy

    @classmethod
    def load(cls, path: str | Path | None) -> "Policy":
        if path is None:
            return cls()
        with open(path, "rb") as fh:
            return cls.from_dict(tomllib.load(fh))

    # -- decisions -------------------------------------------------------

    def check_call(self, tool: str, arguments: dict[str, Any] | None) -> Decision:
        rule = self.tools.get(tool)
        if rule is None:
            if self.default_action == "deny":
                return Decision(False, "default_deny", f"'{tool}' is not on the allow list")
            return Decision(True, "default_allow")
        if rule.action == "deny":
            return Decision(False, "tool_denied", rule.reason or f"'{tool}' is denied by policy")

        arguments = arguments or {}
        for arg, arg_rule in rule.args.items():
            if arg in arguments:
                problem = arg_rule.check(arguments[arg])
                if problem:
                    return Decision(False, "arg_rule", f"argument '{arg}' {problem}")
            elif arg_rule.allow_glob:
                return Decision(False, "arg_rule", f"argument '{arg}' is required by policy")

        if rule.rate_limit_per_minute is not None:
            now = self.clock()
            window = self._calls[tool]
            while window and now - window[0] >= 60:
                window.popleft()
            if len(window) >= rule.rate_limit_per_minute:
                return Decision(False, "rate_limit", f"more than {rule.rate_limit_per_minute} calls a minute")
            window.append(now)

        return Decision(True, "tool_allowed")

    def injection_action(self, tool: str | None) -> str:
        rule = self.tools.get(tool or "")
        return (rule.on_injection if rule and rule.on_injection else None) or self.on_injection


def _choice(value: str, allowed: set[str], where: str) -> str:
    if value not in allowed:
        raise ValueError(f"{where} must be one of {sorted(allowed)}, got {value!r}")
    return value
