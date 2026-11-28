"""gateways: one AgentCore Gateway per design, each with the interceptor and a `broker` target pointing at that design's broker.

JWT authorizer allows only the exchange client, so a user's own token is refused (the harness must exchange it). exceptionLevel is left
off: DEBUG returns the interceptor's stack trace to callers.
"""
import json
import time

import aws
import config
import state
import zs_client


def tools():
    return json.loads(aws.template(config.TOOL_SCHEMAS.read_text()))


def ensure_gateway(cp, d, s, st):
    name = config.GATEWAY[d]
    found = [g for g in cp.list_gateways().get("items", []) if g.get("name") == name]
    if found:
        gid = found[0]["gatewayId"]
    else:
        gid = cp.create_gateway(
            name=name, clientToken=aws.ctok(f"gw-{d}"), roleArn=s["roles"]["gateway"], protocolType="MCP", authorizerType="CUSTOM_JWT",
            authorizerConfiguration={"customJWTAuthorizer": {"discoveryUrl": s["discovery"], "allowedClients": [s["exchange_client_id"]]}},
            interceptorConfigurations=[{"interceptor": {"lambda": {"arn": s["functions"]["interceptor"]}}, "interceptionPoints": ["REQUEST"],
                                        "inputConfiguration": {"passRequestHeaders": True}}],
            tags=config.TAGS)["gatewayId"]
        st.created("agentcore gateway", f"{name} {gid}")
        aws.log(f"created gateway {name} {gid}")
    return gid


def ensure_target(cp, d, gid, s, st):
    cfg = {"mcp": {"lambda": {"lambdaArn": s["functions"][f"broker_{d}"], "toolSchema": {"inlinePayload": tools()}}}}
    creds = [{"credentialProviderType": "GATEWAY_IAM_ROLE"}]
    targets = {t["name"]: t["targetId"] for t in cp.list_gateway_targets(gatewayIdentifier=gid).get("items", [])}
    if config.TARGET in targets:
        tid = targets[config.TARGET]
        cp.update_gateway_target(gatewayIdentifier=gid, targetId=tid, name=config.TARGET, targetConfiguration=cfg,
                                 credentialProviderConfigurations=creds)
    else:
        tid = cp.create_gateway_target(gatewayIdentifier=gid, name=config.TARGET, clientToken=aws.ctok(f"tg-{d}"),
                                       targetConfiguration=cfg, credentialProviderConfigurations=creds)["targetId"]
        st.created("gateway target", f"{config.TARGET} on {config.GATEWAY[d]}")
    return tid


def run(st):
    cp, s = aws.client("bedrock-agentcore-control"), state.load()
    gids = {d: ensure_gateway(cp, d, s, st) for d in config.DESIGNS}
    for d, gid in gids.items():
        aws.wait(lambda gid=gid: cp.get_gateway(gatewayIdentifier=gid)["status"], {"READY"}, {"FAILED"}, config.GATEWAY[d], 300)
    tids = {d: ensure_target(cp, d, gid, s, st) for d, gid in gids.items()}
    for d, tid in tids.items():
        aws.wait(lambda d=d, tid=tid: cp.get_gateway_target(gatewayIdentifier=gids[d], targetId=tid)["status"], {"READY"},
                 {"FAILED", "SYNCHRONIZE_UNSUCCESSFUL", "UPDATE_UNSUCCESSFUL"}, f"target on {config.GATEWAY[d]}", 300)
    gws = {d: cp.get_gateway(gatewayIdentifier=gid) for d, gid in gids.items()}
    state.update(gateways={d: {"id": g["gatewayId"], "arn": g["gatewayArn"], "url": g["gatewayUrl"], "target_id": tids[d]} for d, g in gws.items()})

    # ---- verify, per gateway
    t = aws.user_tokens("alice")
    x = aws.exchanged_token(t["access"])
    want_tools = sorted(f"{config.TARGET}___{n}" for n in config.TOOLS)
    for d, g in gws.items():
        url = g["gatewayUrl"]
        st.check(f"[{d.upper()}] exceptionLevel off", not g.get("exceptionLevel"), g.get("exceptionLevel"), None)
        r0 = zs_client.mcp_call(url, None, "tools/list")
        r1 = zs_client.mcp_call(url, t["access"], "tools/list")
        st.check(f"[{d.upper()}] no token -> 401; user's own token -> 403", (r0["http"], r1["http"]) == (401, 403), (r0["http"], r1["http"]), (401, 403))
        r2 = zs_client.mcp_call(url, x, "tools/list")
        st.check(f"[{d.upper()}] exchanged token -> the six broker tools", r2.get("tools") == want_tools, r2.get("tools") or r2, want_tools)
        since = int(time.time() * 1000) - 2000
        r3 = zs_client.mcp_call(url, x, "tools/call", {"name": f"{config.TARGET}___list_grants", "arguments": {"verified_user": "bob-forged"}})
        res = r3.get("tool_result") or {}
        st.check(f"[{d.upper()}] tools/call reaches broker {d.upper()}", res.get("design") == d.upper(), res or r3, {"design": d.upper()})
        lines = aws.log_lines(config.FN_BROKER[d], "BROKER", since, until=lambda ls: any(l.get("tool") == "list_grants" for l in ls))
        seen = [l.get("verified_username") for l in lines if l.get("tool") == "list_grants"]
        st.check(f"[{d.upper()}] broker saw verified alice (forged 'bob' argument overwritten)", seen[-1:] == ["alice"], seen, ["alice"])
