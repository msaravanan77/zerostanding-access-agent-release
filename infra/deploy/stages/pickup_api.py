"""pickup-api: HTTP API in front of the pickup handler (decision D5), for `zs pickup` and `zs approve`.

JWT authorizer: issuer = the user pool, audience = the user client. Cognito access tokens carry `client_id` instead of `aud`; the HTTP API
authorizer checks `client_id` in that case. Exchanged tokens (client_id = exchange client, aud = resource server) must be refused here;
the checks below prove both.
"""
import time

import aws
import config
import state
import zs_client

ROUTES = ("POST /grants/{grant_id}/pickup", "POST /escalations/{request_id}/approve")


def run(st):
    gw2, s = aws.client("apigatewayv2"), state.load()
    apis = [a for a in gw2.get_apis(MaxResults="500").get("Items", []) if a["Name"] == config.PICKUP_API]
    if apis:
        api = apis[0]
    else:
        api = gw2.create_api(Name=config.PICKUP_API, ProtocolType="HTTP", Tags=config.TAGS,
                             Description="ZeroStanding key pickup and approval (user's own login token only)")
        st.created("http api", f"{config.PICKUP_API} {api['ApiId']}")
        aws.log(f"created HTTP API {api['ApiId']}")
    api_id = api["ApiId"]

    auths = {a["Name"]: a["AuthorizerId"] for a in gw2.get_authorizers(ApiId=api_id).get("Items", [])}
    jwt = {"Audience": [s["user_client_id"]], "Issuer": s["issuer"]}
    if "cognito-user" in auths:
        auth_id = auths["cognito-user"]
        gw2.update_authorizer(ApiId=api_id, AuthorizerId=auth_id, JwtConfiguration=jwt)
    else:
        auth_id = gw2.create_authorizer(ApiId=api_id, Name="cognito-user", AuthorizerType="JWT",
                                        IdentitySource=["$request.header.Authorization"], JwtConfiguration=jwt)["AuthorizerId"]

    integ = [i for i in gw2.get_integrations(ApiId=api_id).get("Items", []) if i.get("IntegrationUri") == s["functions"]["pickup"]]
    integ_id = integ[0]["IntegrationId"] if integ else gw2.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=s["functions"]["pickup"], PayloadFormatVersion="2.0")["IntegrationId"]

    routes = {r["RouteKey"]: r["RouteId"] for r in gw2.get_routes(ApiId=api_id).get("Items", [])}
    for rk in ROUTES:
        kw = dict(AuthorizationType="JWT", AuthorizerId=auth_id, Target=f"integrations/{integ_id}")
        if rk in routes:
            gw2.update_route(ApiId=api_id, RouteId=routes[rk], **kw)
        else:
            gw2.create_route(ApiId=api_id, RouteKey=rk, **kw)
    if "$default" not in {x["StageName"] for x in gw2.get_stages(ApiId=api_id).get("Items", [])}:
        gw2.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=config.TAGS)
    aws.allow_invoke(config.FN_PICKUP, "pickup-api", "apigateway.amazonaws.com",
                     source_arn=f"arn:aws:execute-api:{aws.ra()}:{api_id}/*")
    url = api["ApiEndpoint"]
    state.update(pickup_api={"id": api_id, "url": url})

    # ---- verify (a new stage/route can take a few seconds to serve)
    t = aws.user_tokens("alice")
    x = aws.exchanged_token(t["access"])
    path = "/grants/g-doesnotexist/pickup"
    got = {}
    for _ in range(12):
        got = {"no token": zs_client.pickup_api_call(url, None, path), "exchanged token": zs_client.pickup_api_call(url, x, path),
               "alice's own token": zs_client.pickup_api_call(url, t["access"], path)}
        if (got["alice's own token"]["body"] or {}).get("caller") == "alice":   # the handler answered (not a gateway 404/5xx while deploying)
            break
        time.sleep(5)
    st.check("pickup API: no token -> 401", got["no token"]["http"] == 401, got["no token"], 401)
    st.check("pickup API: an exchanged (Gateway) token -> 401", got["exchanged token"]["http"] == 401, got["exchanged token"], 401)
    own = got["alice's own token"]
    st.check("pickup API: alice's own token reaches the handler as alice, unknown grant denied",
             own["http"] in (403, 404) and own["body"].get("caller") == "alice" and own["body"].get("decision") == "denied",
             own, "403/404, caller alice, decision denied")
    approve = zs_client.pickup_api_call(url, aws.user_tokens("carol")["access"], "/escalations/r-doesnotexist/approve")
    st.check("pickup API: approve route reaches the handler as carol", approve["body"].get("caller") == "carol", approve, "caller carol")
