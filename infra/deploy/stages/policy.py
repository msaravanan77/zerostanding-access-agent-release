"""policy: AgentCore Policy engine with the Cedar shape rules, attached to design C's gateway only (LOG_ONLY, then ENFORCE).

Validated: every forbid needs `principal is AgentCore::OAuthUser`; the gateway role needs AuthorizeAction / PartiallyAuthorizeActions /
GetPolicyEngine on the engine AND the gateway; UpdateGateway must re-send the full gateway configuration; policy deletion is asynchronous.
"""
import hashlib
import json
import re
import time

import aws
import config
import state
import zs_client

NAMES = ("permit_broker_tools", "grant_access_shape")


def statements(gateway_arn):
    """Split the .cedar file into single statements (comments removed) and fill in the gateway ARN."""
    text = re.sub(r"//[^\n]*", "", config.CEDAR.read_text()).replace("<gateway-arn>", gateway_arn)
    parts = [p.strip() + ";" for p in text.split(";") if p.strip()]
    if len(parts) != len(NAMES):
        raise ValueError(f"expected {len(NAMES)} Cedar statements in {config.CEDAR.name}, found {len(parts)}")
    return {f"{config.U}_{n}": p for n, p in zip(NAMES, parts)}


def gw_update(cp, gid, engine_arn, mode):
    g = cp.get_gateway(gatewayIdentifier=gid)
    kw = {k: g[k] for k in ("name", "roleArn", "authorizerType", "protocolType", "authorizerConfiguration", "interceptorConfigurations",
                            "exceptionLevel") if g.get(k) is not None}
    kw["policyEngineConfiguration"] = {"arn": engine_arn, "mode": mode}
    cp.update_gateway(gatewayIdentifier=gid, **kw)
    aws.wait(lambda: cp.get_gateway(gatewayIdentifier=gid)["status"], {"READY"}, {"FAILED", "UPDATE_UNSUCCESSFUL"}, "gateway update", 300, 3)
    return cp.get_gateway(gatewayIdentifier=gid)


def run(st):
    cp, iam, s = aws.client("bedrock-agentcore-control"), aws.client("iam"), state.load()
    gw = s["gateways"]["c"]
    found = [x for x in cp.list_policy_engines().get("policyEngines", []) if x.get("name") == config.POLICY_ENGINE]
    if found:
        peid = found[0]["policyEngineId"]
    else:
        peid = cp.create_policy_engine(name=config.POLICY_ENGINE, clientToken=aws.ctok("pe"),
                                       description="ZeroStanding design C shape rules", tags=config.TAGS)["policyEngineId"]
        st.created("agentcore policy engine", f"{config.POLICY_ENGINE} {peid}")
    aws.wait(lambda: cp.get_policy_engine(policyEngineId=peid)["status"], {"ACTIVE"}, {"CREATE_FAILED"}, "policy engine", 300, 3)
    engine_arn = cp.get_policy_engine(policyEngineId=peid)["policyEngineArn"]
    state.update(policy_engine={"id": peid, "arn": engine_arn})

    iam.put_role_policy(RoleName=config.ROLE_GATEWAY, PolicyName="cedar", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": [
            "bedrock-agentcore:AuthorizeAction", "bedrock-agentcore:PartiallyAuthorizeActions", "bedrock-agentcore:GetPolicyEngine"],
            "Resource": [engine_arn, gw["arn"]]}]}))
    time.sleep(10)   # IAM propagation for the gateway role
    current = cp.get_gateway(gatewayIdentifier=gw["id"]).get("policyEngineConfiguration") or {}
    if current.get("arn") != engine_arn:
        gw_update(cp, gw["id"], engine_arn, "LOG_ONLY")

    existing = {x["name"]: x for x in cp.list_policies(policyEngineId=peid).get("policies", [])}
    for name, stmt in statements(gw["arn"]).items():
        if name in existing and existing[name].get("status") in ("CREATE_FAILED", "UPDATE_FAILED"):
            cp.delete_policy(policyEngineId=peid, policyId=existing[name]["policyId"])
            aws.wait(lambda name=name: name in {x["name"] for x in cp.list_policies(policyEngineId=peid).get("policies", [])},
                     {False}, (), f"delete failed {name}", 120, 3)
            existing.pop(name)
        if name in existing:
            pid = existing[name]["policyId"]
            if (existing[name].get("definition") or {}).get("cedar", {}).get("statement", stmt).strip() != stmt.strip():
                aws.log(f"  note: policy {name} exists with a different statement; delete it (or tear down) to change it")
        else:
            token = aws.ctok(f"pol-{name}-{hashlib.sha256(stmt.encode()).hexdigest()[:12]}")
            pid = cp.create_policy(policyEngineId=peid, name=name, clientToken=token, definition={"cedar": {"statement": stmt}},
                                   validationMode="FAIL_ON_ANY_FINDINGS", enforcementMode="ACTIVE")["policyId"]
            st.created("cedar policy", name)
        aws.wait(lambda pid=pid: cp.get_policy(policyEngineId=peid, policyId=pid)["status"], {"ACTIVE"},
                 {"CREATE_FAILED", "UPDATE_FAILED"}, name, 300, 3)
    if (cp.get_gateway(gatewayIdentifier=gw["id"]).get("policyEngineConfiguration") or {}).get("mode") != "ENFORCE":
        gw_update(cp, gw["id"], engine_arn, "ENFORCE")

    # ---- verify (ENFORCE takes a few seconds to apply)
    x = aws.exchanged_token(aws.user_tokens("alice")["access"])
    base = {"service": "s3", "resource": s["bucket_invoices"], "actions": ["s3:GetObject"], "duration_minutes": 15}
    cases = {"480 minutes": ({**base, "duration_minutes": 480}, "denied"), "service iam": ({**base, "service": "iam"}, "denied"),
             "s3 for 15 minutes": (base, "reaches broker")}

    def outcome(args):
        r = zs_client.mcp_call(gw["url"], x, "tools/call", {"name": f"{config.TARGET}___grant_access", "arguments": args})
        e = r.get("error") or {}
        if e.get("code") == -32002 or "policy" in str(e.get("message", "")).lower():
            return "denied", e
        if (r.get("tool_result") or {}).get("design") == "C":
            return "reaches broker", r.get("tool_result")
        return "other", r
    got = {}
    for _ in range(12):
        got = {k: outcome(a) for k, (a, _) in cases.items()}
        if all(got[k][0] == want for k, (_, want) in cases.items()):
            break
        time.sleep(5)
    st.check("Cedar on gateway C: 480 min denied, service iam denied, 15-min s3 reaches the broker",
             all(got[k][0] == want for k, (_, want) in cases.items()), {k: v[0] for k, v in got.items()}, {k: w for k, (_, w) in cases.items()})
    st.R["deny_example"] = got["480 minutes"][1]
    others = {d: (cp.get_gateway(gatewayIdentifier=s["gateways"][d]["id"]).get("policyEngineConfiguration") or {}).get("arn") for d in ("a", "b")}
    st.check("gateways A and B have no policy engine", not any(others.values()), others, {"a": None, "b": None})
