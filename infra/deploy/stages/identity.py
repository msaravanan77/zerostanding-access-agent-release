"""identity: Cognito user pool (Essentials), managed-login-v2 domain, resource server, user + exchange clients, approvers group, demo users.

Settings that matter (validated): Essentials tier and a managed login v2 domain are required for token exchange; the exchange client is
confidential and allowed ALLOW_TOKEN_EXCHANGE_*; exchanged tokens keep sub/username and lose cognito:groups.
"""
import secrets
import string
import time

import requests

import aws
import config
import state


def _find_pool(cog):
    for page in cog.get_paginator("list_user_pools").paginate(MaxResults=60):
        for p in page["UserPools"]:
            if p["Name"] == config.POOL:
                return p["Id"]
    return None


def _password():
    return "Zs-" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(20)) + "!9"


def run(st):
    cog = aws.client("cognito-idp")
    state.deploy_id()
    pool_id = _find_pool(cog)
    if not pool_id:
        pool_id = cog.create_user_pool(PoolName=config.POOL, UserPoolTier="ESSENTIALS", UserPoolTags=config.TAGS,
                                       Policies={"PasswordPolicy": {"MinimumLength": 12}},
                                       AdminCreateUserConfig={"AllowAdminCreateUserOnly": True})["UserPool"]["Id"]
        st.created("cognito user pool", pool_id)
        aws.log(f"created user pool {pool_id}")
    issuer = f"https://cognito-idp.{config.REGION}.amazonaws.com/{pool_id}"
    state.update(pool_id=pool_id, issuer=issuer, discovery=f"{issuer}/.well-known/openid-configuration",
                 pool_arn=f"arn:aws:cognito-idp:{aws.ra()}:userpool/{pool_id}")

    pool = cog.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    domain = pool.get("Domain")
    if not domain:
        domain = f"{config.PREFIX}-{secrets.token_hex(4)}"
        cog.create_user_pool_domain(Domain=domain, UserPoolId=pool_id, ManagedLoginVersion=2)
        st.created("cognito domain (managed login v2)", domain)
        aws.log(f"created domain {domain}")
    aws.wait(lambda: cog.describe_user_pool_domain(Domain=domain)["DomainDescription"].get("Status"), {"ACTIVE"}, {"FAILED"},
             "cognito domain", 300, 10)
    state.update(domain=domain)

    try:
        cog.describe_resource_server(UserPoolId=pool_id, Identifier=config.RESOURCE_SERVER)
    except cog.exceptions.ResourceNotFoundException:
        cog.create_resource_server(UserPoolId=pool_id, Identifier=config.RESOURCE_SERVER, Name=f"{config.PREFIX}-tools",
                                   Scopes=[{"ScopeName": "invoke", "ScopeDescription": "call ZeroStanding tools"}])
        st.created("cognito resource server", config.RESOURCE_SERVER)

    clients = {c["ClientName"]: c["ClientId"] for page in cog.get_paginator("list_user_pool_clients").paginate(UserPoolId=pool_id)
               for c in page["UserPoolClients"]}
    sec = state.load_secrets()
    if config.USER_CLIENT not in clients:
        clients[config.USER_CLIENT] = cog.create_user_pool_client(
            UserPoolId=pool_id, ClientName=config.USER_CLIENT, GenerateSecret=False,
            ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"])["UserPoolClient"]["ClientId"]
        st.created("cognito user client", clients[config.USER_CLIENT])
    if config.EXCHANGE_CLIENT not in clients:
        c = cog.create_user_pool_client(
            UserPoolId=pool_id, ClientName=config.EXCHANGE_CLIENT, GenerateSecret=True,
            ExplicitAuthFlows=["ALLOW_TOKEN_EXCHANGE_IMPERSONATION", "ALLOW_TOKEN_EXCHANGE_DELEGATION", "ALLOW_REFRESH_TOKEN_AUTH"],
            AllowedOAuthFlows=["client_credentials"], AllowedOAuthScopes=[config.RS_SCOPE], AllowedOAuthFlowsUserPoolClient=True,
            SupportedIdentityProviders=["COGNITO"])["UserPoolClient"]
        clients[config.EXCHANGE_CLIENT] = c["ClientId"]
        st.created("cognito exchange client", c["ClientId"])
    # the secret is always re-read from Cognito, so a lost local secrets file is recoverable
    sec["exchange_client_secret"] = cog.describe_user_pool_client(UserPoolId=pool_id, ClientId=clients[config.EXCHANGE_CLIENT])[
        "UserPoolClient"]["ClientSecret"]
    state.save_secrets(sec)
    state.update(user_client_id=clients[config.USER_CLIENT], exchange_client_id=clients[config.EXCHANGE_CLIENT])

    try:
        cog.create_group(GroupName=config.APPROVERS_GROUP, UserPoolId=pool_id)
    except cog.exceptions.GroupExistsException:
        pass
    sec.setdefault("users", {})
    for u in config.USERS:
        sec["users"].setdefault(u, _password())
        try:
            cog.admin_create_user(UserPoolId=pool_id, Username=u, MessageAction="SUPPRESS")
            st.created("cognito user", u)
        except cog.exceptions.UsernameExistsException:
            pass
        cog.admin_set_user_password(UserPoolId=pool_id, Username=u, Password=sec["users"][u], Permanent=True)
    for u in config.APPROVERS:
        cog.admin_add_user_to_group(UserPoolId=pool_id, Username=u, GroupName=config.APPROVERS_GROUP)
    state.save_secrets(sec)

    # ---- verify
    s = state.load()
    toks = {u: aws.user_tokens(u) for u in config.USERS}
    cl = {u: aws.claims(t["access"]) for u, t in toks.items()}
    st.check("alice, bob, carol sign in with the user client",
             all(c.get("username") == u and c.get("client_id") == s["user_client_id"] for u, c in cl.items()),
             {u: (c.get("username"), c.get("client_id")) for u, c in cl.items()}, "username = user, client_id = user client")
    st.check("carol's own token carries the approvers group", config.APPROVERS_GROUP in (cl["carol"].get("cognito:groups") or []),
             cl["carol"].get("cognito:groups"), [config.APPROVERS_GROUP])
    x = aws.claims(aws.exchanged_token(toks["alice"]["access"]))
    st.check("token exchange (SDK) keeps alice's identity",
             x.get("sub") == cl["alice"]["sub"] and x.get("username") == "alice" and x.get("client_id") == s["exchange_client_id"],
             {k: x.get(k) for k in ("sub", "username", "client_id", "aud")}, "same sub/username, client_id = exchange client")
    st.R["exchanged_claims_alice"] = sorted(x)

    ep = None
    for _ in range(12):   # a domain created on managed login v2 normally works at once; allow for propagation
        r = requests.post(f"https://{domain}.auth.{config.REGION}.amazoncognito.com/oauth2/token",
                          data={"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token": toks["alice"]["access"],
                                "subject_token_type": config.ACCESS_TOKEN_TYPE, "audience": config.RESOURCE_SERVER},
                          auth=(s["exchange_client_id"], sec["exchange_client_secret"]), timeout=30)
        ep = {"http": r.status_code}
        if r.status_code == 200:
            ep["username"] = aws.claims(r.json()["access_token"]).get("username")
            break
        ep["body"] = r.text[:200]
        aws.log(f"  token endpoint not ready ({ep['body'][:80]}); retry in 15s")
        time.sleep(15)
    st.check("token exchange (OAuth endpoint, what AgentCore Identity calls) works for alice",
             ep["http"] == 200 and ep.get("username") == "alice", ep, "http 200, username alice")
