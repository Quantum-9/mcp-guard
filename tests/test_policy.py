import pytest

from mcp_guard.policy import Policy


def make(data, now=None):
    clock = (lambda: now[0]) if now is not None else (lambda: 0.0)
    return Policy.from_dict(data, clock=clock)


def test_empty_policy_allows_everything():
    assert make({}).check_call("anything", {}).allowed


def test_default_deny_needs_explicit_allow():
    p = make({"defaults": {"action": "deny"}, "tools": {"read_file": {"action": "allow"}}})
    assert p.check_call("read_file", {}).allowed
    d = p.check_call("delete_file", {})
    assert not d.allowed and d.rule == "default_deny"


def test_denied_tool_carries_reason():
    p = make({"tools": {"delete_file": {"action": "deny", "reason": "ask a human"}}})
    d = p.check_call("delete_file", {"path": "x"})
    assert not d.allowed and d.reason == "ask a human"


@pytest.mark.parametrize(
    "path, ok",
    [
        ("workspace/notes.md", True),
        ("workspace/src/app.py", True),
        ("secrets.txt", False),
        ("workspace/../.ssh/id_rsa", False),  # traversal is normalised away
        ("workspace\\..\\secrets.txt", False),  # windows separators too
        ("workspace/.env", False),  # deny_regex wins inside the allowed area
    ],
)
def test_path_rules(path, ok):
    p = make({"tools": {"read_file": {"args": {"path": {
        "allow_glob": ["workspace/*", "workspace/**"],
        "deny_regex": [r"(^|/)\.env$"],
    }}}}})
    assert p.check_call("read_file", {"path": path}).allowed is ok


def test_missing_required_arg_is_denied():
    p = make({"tools": {"read_file": {"args": {"path": {"allow_glob": ["workspace/**"]}}}}})
    assert not p.check_call("read_file", {}).allowed


def test_rate_limit_slides_with_the_clock():
    now = [0.0]
    p = make({"tools": {"fetch": {"rate_limit_per_minute": 2}}}, now)
    assert p.check_call("fetch", {}).allowed
    assert p.check_call("fetch", {}).allowed
    assert p.check_call("fetch", {}).rule == "rate_limit"
    now[0] = 61.0
    assert p.check_call("fetch", {}).allowed


def test_per_tool_injection_action_overrides_default():
    p = make({"defaults": {"on_injection": "block"}, "tools": {"search": {"on_injection": "warn"}}})
    assert p.injection_action("search") == "warn"
    assert p.injection_action("fetch") == "block"


def test_bad_values_are_rejected():
    with pytest.raises(ValueError):
        make({"defaults": {"on_injection": "explode"}})
