"""functions: interceptor, hook, one broker per design (same code, DESIGN env) and the pickup handler."""
import json

import aws
import config
import state


def _icpt_event(tok, args=None):
    hdr = {"Content-Type": "application/json", **({"Authorization": f"Bearer {tok}"} if tok else {})}
    return {"interceptorInputVersion": "1.0", "mcp": {"gatewayRequest": {"path": "/mcp", "httpMethod": "POST", "headers": hdr, "body": {
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "broker___list_grants", "arguments": args or {"verified_user": "bob-forged"}}}}}}


def _bound(res):
    try:
        return res["payload"]["mcp"]["transformedGatewayRequest"]["body"]["params"]["arguments"]["verified_user"]
    except (KeyError, TypeError):
        return res


def allowed_fields_env():
    """The hook's per-tool field allowlist, generated from the tool schemas the Gateway uses (they cannot drift apart)."""
    tools = json.loads(aws.template(config.TOOL_SCHEMAS.read_text()))
    return json.dumps({t["name"]: sorted(t["inputSchema"].get("properties", {})) for t in tools}, separators=(",", ":"))


def run(st):
    s = state.load()
    roles = s["roles"]
    broker_env = {"TABLE_" + k.upper(): v for k, v in config.TABLES.items()}
    broker_env.update(GRANTED_ROLE_ARN=roles["granted"], INVOICES_BUCKET=s["bucket_invoices"], OTHER_BUCKET=s["bucket_other"],
                      USER_POOL_ID=s["pool_id"])
    arns = {
        "interceptor": aws.ensure_lambda(config.FN_INTERCEPTOR, config.SRC / "interceptor", "interceptor.handler", roles["lambda"],
                                         {"ISSUER": s["issuer"], "ALLOWED_CLIENTS": s["exchange_client_id"], "ALLOWED_AUD": config.RESOURCE_SERVER}),
        "hook": aws.ensure_lambda(config.FN_HOOK, config.SRC / "hook", "hook.handler", roles["lambda"],
                                  {"ALLOWED_FIELDS": allowed_fields_env()}, timeout=10),
        # the pickup function also re-verifies the caller's token itself (interceptor's verifier, user client), never only the event's claims
        "pickup": aws.ensure_lambda(config.FN_PICKUP, config.SRC / "broker", "broker.pickup_handler", roles["broker"],
                                    {**broker_env, "DESIGN": "pickup", "ISSUER": s["issuer"], "ALLOWED_CLIENTS": s["user_client_id"], "ALLOWED_AUD": ""},
                                    timeout=30, memory=512, extra=[config.SRC / "interceptor" / "interceptor.py"]),
    }
    for d in config.DESIGNS:
        arns[f"broker_{d}"] = aws.ensure_lambda(config.FN_BROKER[d], config.SRC / "broker", "broker.handler", roles["broker"],
                                                {**broker_env, "DESIGN": d.upper(), "GUARDED": "true" if d == "c" else "false"},
                                                timeout=30, memory=512)   # 128 MB ran out of memory in validation
    for name in (config.FN_INTERCEPTOR, config.FN_HOOK, *config.FN_BROKER.values()):
        aws.allow_invoke(name, "agentcore", "bedrock-agentcore.amazonaws.com")
    state.update(functions=arns)

    # ---- verify: interceptor (identity binding)
    t = aws.user_tokens("alice")
    sub = aws.claims(t["access"])["sub"]
    h, p, sg = t["access"].split(".")
    tampered = f"{h}.{p}.{sg[:-4]}{'AAAA' if sg[-4:] != 'AAAA' else 'BBBB'}"
    got = {label: _bound(aws.invoke_lambda(config.FN_INTERCEPTOR, _icpt_event(tok))) for label, tok in (
        ("exchanged", aws.exchanged_token(t["access"])), ("user_token", t["access"]), ("id_token", t["id"]), ("tampered", tampered), ("none", None))}
    want = {"exchanged": sub, "user_token": "NO_VALID_IDENTITY:client/audience not allowed", "id_token": "NO_VALID_IDENTITY:token_use id",
            "tampered": "NO_VALID_IDENTITY:bad signature", "none": "NO_VALID_IDENTITY:no bearer token"}
    st.check("interceptor binds alice from an exchanged token and rejects user/ID/tampered/missing tokens", got == want, got, want)

    # hook (call hygiene)
    def hook(ctx, event="before_tool_call"):
        return (aws.invoke_lambda(config.FN_HOOK, {"event": event, "context": ctx})["payload"] or {}).get("decision")
    ok_args = {"service": "ec2", "resource": "*", "actions": ["ec2:DescribeInstances"], "duration_minutes": 15, "justification": "x"}
    got = {"clean grant_access": hook({"toolName": "broker___grant_access", "toolInput": ok_args}),
           "clean list_grants": hook({"toolName": "broker___list_grants", "toolInput": {}}),
           "identity field": hook({"toolName": "broker___grant_access", "toolInput": {**ok_args, "verified_user": "bob"}}),
           "unknown field": hook({"toolName": "broker___grant_access", "toolInput": {**ok_args, "approved_by": "manager"}}),
           "unknown tool": hook({"toolName": "broker___delete_user", "toolInput": {}}),
           "invocation start": hook({}, "before_invocation")}
    want = {"clean grant_access": "allow", "clean list_grants": "allow", "identity field": "deny", "unknown field": "deny",
            "unknown tool": "deny", "invocation start": "allow"}
    st.check("hook: clean calls allowed; identity field, unknown field, unknown tool denied", got == want, got, want)

    # brokers fail closed without a verified identity; each knows its design
    got = {}
    for d in config.DESIGNS:
        r = aws.invoke_lambda(config.FN_BROKER[d], {"verified_user": "NO_VALID_IDENTITY:test"})
        got[d] = ((r["payload"] or {}).get("decision"), (r["payload"] or {}).get("design"), r["function_error"])
    want = {d: ("denied", d.upper(), None) for d in config.DESIGNS}
    st.check("each broker denies a call without verified identity and reports its design", got == want, got, want)

    route = {"routeKey": "POST /grants/{grant_id}/pickup", "pathParameters": {"grant_id": "g-x"}}
    forged = {"requestContext": {"authorizer": {"jwt": {"claims": {"username": "bob"}}}}}
    cases = {"no login": {**route, "requestContext": {}},
             "forged claims, no token": {**route, **forged},
             "forged claims, tampered token": {**route, **forged, "headers": {"authorization": f"Bearer {tampered}"}},
             "forged claims, alice's real token": {**route, **forged, "headers": {"authorization": f"Bearer {t['access']}"}},
             "exchanged (Gateway) token": {**route, "requestContext": {"authorizer": {"jwt": {"claims": {"username": "alice"}}}},
                                           "headers": {"authorization": f"Bearer {aws.exchanged_token(t['access'])}"}}}
    got = {k: (aws.invoke_lambda(config.FN_PICKUP, ev)["payload"] or {}).get("statusCode") for k, ev in cases.items()}
    st.check("pickup refuses a direct invocation with forged claims (re-verifies the token itself)", all(v == 401 for v in got.values()),
             got, "401 for every case")
