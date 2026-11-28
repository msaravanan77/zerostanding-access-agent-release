"""Offline checks of what the deploy script feeds AWS: Cedar statements, tool schemas, the hook allowlist, IAM templates."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "infra" / "deploy"))
import aws  # noqa: E402
import config  # noqa: E402
from stages import functions, policy  # noqa: E402

GW = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/zs-gw-c-x"


def test_cedar_file_splits_into_the_two_named_statements():
    st = policy.statements(GW)
    assert list(st) == ["zs_permit_broker_tools", "zs_grant_access_shape"]
    assert all(s.rstrip().endswith(";") and "//" not in s and GW in s for s in st.values())
    assert st["zs_permit_broker_tools"].startswith("permit")
    # every forbid must constrain the principal type (a bare `principal` is rejected at create time)
    assert all("principal is AgentCore::OAuthUser" in s for s in st.values())
    assert "duration_minutes <= 15" in st["zs_grant_access_shape"]


def test_tool_schemas_use_only_gateway_supported_keys_and_no_identity_fields():
    tools = json.loads(config.TOOL_SCHEMAS.read_text())
    assert [t["name"] for t in tools] == list(config.TOOLS)

    def walk(node):
        if isinstance(node, dict):
            assert "enum" not in node
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
    walk(tools)
    for t in tools:
        assert not {"verified_user", "verified_username", "user", "username"} & set(t["inputSchema"].get("properties", {}))


def test_hook_allowlist_matches_the_tool_schemas(monkeypatch):
    monkeypatch.setattr(aws, "account", lambda: "111122223333")
    allowed = json.loads(functions.allowed_fields_env())
    tools = json.loads(config.TOOL_SCHEMAS.read_text())
    assert allowed == {t["name"]: sorted(t["inputSchema"].get("properties", {})) for t in tools}
    assert len(functions.allowed_fields_env()) < 4096   # Lambda environment limit


def test_iam_templates_fill_completely(monkeypatch):
    monkeypatch.setattr(aws, "account", lambda: "111122223333")
    monkeypatch.setattr(aws.state, "load", lambda: {"bucket_invoices": "zs-invoices-abc"})
    trust = aws.template_json(config.IAM_TEMPLATES / "zs-granted-trust.json")
    assert trust["Statement"][0]["Principal"]["AWS"] == ["arn:aws:iam::111122223333:role/zs-broker-role"]
    assert set(trust["Statement"][0]["Action"]) == {"sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"}
    grantable = json.dumps(aws.template_json(config.IAM_TEMPLATES / "zs-granted-grantable.json"))
    assert "zs-invoices-abc" in grantable and "${" not in grantable
