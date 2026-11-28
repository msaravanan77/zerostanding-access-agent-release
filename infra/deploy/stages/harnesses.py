"""harnesses: one AgentCore managed harness per design. All three are created first, then awaited (~4 min each, in parallel).

Validated settings: inbound customJWTAuthorizer with the USER client; the gateway tool uses outboundAuth.oauth with grantType
TOKEN_EXCHANGE, scopes [] and customParameters {subject_token_type: access_token (Cognito rejects AgentCore's default jwt type), audience};
allowedTools must name tools as @gw/<target>___<tool>; hooks fail closed (failureMode deny, 5 s).
An existing harness is reused as is; to change a harness's configuration, delete that harness (teardown) and run this stage again.
"""
import aws
import config
import state


def harness_config(d, s):
    hook = {"lambda": {"arn": s["functions"]["hook"], "timeoutSeconds": 5, "failureMode": "deny"}}
    cfg = dict(
        harnessName=config.HARNESS[d], clientToken=aws.ctok(f"harness-{d}"), executionRoleArn=s["roles"]["harness"][d],
        authorizerConfiguration={"customJWTAuthorizer": {"discoveryUrl": s["discovery"], "allowedClients": [s["user_client_id"]]}},
        model={"bedrockModelConfig": {"modelId": config.MODEL, "maxTokens": 1024, "temperature": 0.0}},
        systemPrompt=[{"text": config.PROMPT[d].read_text().strip()}],
        tools=[{"type": "agentcore_gateway", "name": "gw", "config": {"agentCoreGateway": {
            "gatewayArn": s["gateways"][d]["arn"],
            "outboundAuth": {"oauth": {"providerArn": s["provider_arn"], "scopes": [], "grantType": "TOKEN_EXCHANGE",
                                       "customParameters": {"subject_token_type": config.ACCESS_TOKEN_TYPE, "audience": config.RESOURCE_SERVER}}}}}}],
        allowedTools=[f"@gw/{config.TARGET}___{t}" for t in config.TOOLS],
        memory={"disabled": {}}, maxIterations=4, tags=config.TAGS)
    if d == "c":   # L2 call hygiene only in the guarded design
        cfg["hooks"] = [{"beforeToolCall": {"name": f"{config.U}_hook", "target": hook}},
                        {"beforeInvocation": {"name": f"{config.U}_inv_hook", "target": hook}}]
    return cfg


def switch_role(cp, d, hid, role_arn, wait=True):
    """Move an existing harness to its own execution role in place (UpdateHarness accepts executionRoleArn). AgentCore redeploys the
    harness runtime for this (~4 min, like a create), so callers start all switches first and wait for them together."""
    cp.update_harness(harnessId=hid, executionRoleArn=role_arn, clientToken=aws.ctok(f"harness-role-{d}-{role_arn.rsplit('/', 1)[-1]}"))
    aws.log(f"switching harness {config.HARNESS[d]} to role {role_arn.rsplit('/', 1)[-1]} (AgentCore redeploys its runtime, ~4 min)")
    if wait:
        return aws.wait(lambda: cp.get_harness(harnessId=hid).get("harness", {}).get("status"), {"READY"},
                        {"UPDATE_FAILED", "CREATE_FAILED"}, f"{config.HARNESS[d]} role switch", timeout=900, every=10)


def drop_legacy_roles(cp, st):
    """Delete the earlier shared harness role once no harness uses it."""
    iam = aws.client("iam")
    in_use = {cp.get_harness(harnessId=h["harnessId"]).get("harness", {}).get("executionRoleArn", "").rsplit("/", 1)[-1]
              for h in cp.list_harnesses().get("harnesses", [])}
    for name in config.LEGACY_ROLES:
        if name in in_use:
            aws.log(f"  legacy role {name} still used by a harness; kept")
            continue
        try:
            for pn in iam.list_role_policies(RoleName=name)["PolicyNames"]:
                iam.delete_role_policy(RoleName=name, PolicyName=pn)
            iam.delete_role(RoleName=name)
            st.R.setdefault("deleted", []).append(name)
            aws.log(f"deleted legacy role {name}")
        except iam.exceptions.NoSuchEntityException:
            pass


def run(st):
    cp, s = aws.client("bedrock-agentcore-control"), state.load()
    existing = {h["harnessName"]: h for h in cp.list_harnesses().get("harnesses", [])}
    ids = {}
    for d in config.DESIGNS:
        name = config.HARNESS[d]
        if name in existing:
            ids[d] = existing[name]["harnessId"]
            current = cp.get_harness(harnessId=ids[d]).get("harness", {}).get("executionRoleArn")
            if current != s["roles"]["harness"][d]:
                switch_role(cp, d, ids[d], s["roles"]["harness"][d], wait=False)   # all switches run in parallel; awaited below
                st.created("harness role switched", f"{name} -> {s['roles']['harness'][d].rsplit('/', 1)[-1]}")
            else:
                aws.log(f"reusing harness {name} ({ids[d]})")
        else:
            h = cp.create_harness(**harness_config(d, s))
            h = h.get("harness", h)
            ids[d] = h["harnessId"]
            st.created("agentcore harness", f"{name} {ids[d]}")
            aws.log(f"creating harness {name} ({ids[d]})")
    state.update(harnesses={d: {"id": i, "name": config.HARNESS[d]} for d, i in ids.items()})
    out = {}
    for d, hid in ids.items():
        status = aws.wait(lambda hid=hid: cp.get_harness(harnessId=hid).get("harness", {}).get("status"), {"READY"},
                          {"CREATE_FAILED", "UPDATE_FAILED", "DELETING"}, config.HARNESS[d], timeout=900, every=15)
        h = cp.get_harness(harnessId=hid).get("harness", {})
        out[d] = {"id": hid, "name": config.HARNESS[d], "arn": h["arn"], "status": status}
    state.update(harnesses=out)
    drop_legacy_roles(cp, st)

    # ---- verify
    st.check("all three harnesses READY", all(v["status"] == "READY" for v in out.values()), {d: v["status"] for d, v in out.items()}, "READY")
    got = {}
    for d, v in out.items():
        h = cp.get_harness(harnessId=v["id"]).get("harness", {})
        auth = ((h.get("authorizerConfiguration") or {}).get("customJWTAuthorizer") or {}).get("allowedClients")
        got[d] = {"user_client_only": auth == [s["user_client_id"]], "hooks": bool(h.get("hooks")),
                  "gateway": s["gateways"][d]["arn"] in str(h.get("tools")), "own_role": h.get("executionRoleArn") == s["roles"]["harness"][d]}
    want = {d: {"user_client_only": True, "hooks": d == "c", "gateway": True, "own_role": True} for d in config.DESIGNS}
    st.check("each harness: user-client JWT inbound, its own gateway and own least-privilege role, hooks only on C", got == want, got, want)
