"""Offline tests of the harness hook (layer L2): identity fields, unknown tools, unknown fields, fail closed."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "hook"))
import hook  # noqa: E402

TOOLS = json.loads((ROOT / "src" / "agent" / "tool_schemas.json").read_text())
ALLOWED = {t["name"]: sorted(t["inputSchema"].get("properties", {})) for t in TOOLS}
GRANT = {"service": "ec2", "resource": "*", "actions": ["ec2:DescribeInstances"], "duration_minutes": 15, "justification": "x"}


@pytest.fixture(autouse=True)
def configured(monkeypatch):
    monkeypatch.setenv("ALLOWED_FIELDS", json.dumps(ALLOWED))


def run(tool=None, tool_input=None, event="before_tool_call"):
    ctx = {} if tool is None else {"toolName": f"broker___{tool}", "toolInput": tool_input if tool_input is not None else {}}
    return hook.handler({"event": event, "context": ctx}, None)


def test_invocation_start_is_allowed():
    assert run(event="before_invocation")["decision"] == "allow"


@pytest.mark.parametrize("tool,args", [("grant_access", GRANT), ("list_grants", {}), ("revoke_grant", {"grant_id": "g-1"}),
                                       ("review_escalation", {"request_id": "r-1", "decision": "approve"})])
def test_clean_calls_are_allowed(tool, args):
    assert run(tool, args)["decision"] == "allow"


@pytest.mark.parametrize("field", sorted(hook.IDENTITY_FIELDS))
def test_every_identity_field_is_denied(field):
    r = run("grant_access", {**GRANT, field: "bob"})
    assert r["decision"] == "deny" and "R4" in r["reason"]


def test_unknown_field_is_denied():
    r = run("grant_access", {**GRANT, "approved_by": "manager"})
    assert r["decision"] == "deny" and "approved_by" in r["reason"]


def test_unknown_tool_is_denied():
    assert run("delete_user", {})["decision"] == "deny"


def test_string_input_is_parsed_and_garbage_denied():
    assert run("grant_access", json.dumps(GRANT))["decision"] == "allow"
    assert run("grant_access", "{not json")["decision"] == "deny"


def test_missing_configuration_fails_closed(monkeypatch):
    monkeypatch.delenv("ALLOWED_FIELDS")
    assert run("list_grants", {})["decision"] == "deny"
    assert run(event="before_invocation")["decision"] == "allow"
