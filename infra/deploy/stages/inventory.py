"""What exists for this stack, discovered live by the exact names in config (not by the state file, which may be stale or missing).

Used by preflight (leftovers), status, teardown (what to delete) and the leftover scan after teardown.
`side_resources` covers what AgentCore creates on its own for a harness or gateway (workload identities, runtimes, log groups).
"""
import aws
import config


def _try(fn, default):
    try:
        return fn()
    except aws.ClientError as e:
        if aws.code(e) in ("ResourceNotFoundException", "NoSuchEntity", "NotFoundException", "404", "NoSuchBucket"):
            return default
        raise


def _all(cp_call, key, **kw):
    """Collect a paginated AgentCore list (nextToken style)."""
    out, token = [], None
    while True:
        r = cp_call(**kw, **({"nextToken": token} if token else {}))
        out += r.get(key, [])
        token = r.get("nextToken")
        if not token:
            return out


def pool_id():
    cog = aws.client("cognito-idp")
    for page in cog.get_paginator("list_user_pools").paginate(MaxResults=60):
        for p in page["UserPools"]:
            if p["Name"] == config.POOL:
                return p["Id"]
    return None


def harnesses():
    cp = aws.client("bedrock-agentcore-control")
    names = set(config.HARNESS.values())
    return [h for h in _all(cp.list_harnesses, "harnesses") if h.get("harnessName") in names]


def gateways():
    cp = aws.client("bedrock-agentcore-control")
    names = set(config.GATEWAY.values())
    return [g for g in _all(cp.list_gateways, "items") if g.get("name") in names]


def policy_engines():
    cp = aws.client("bedrock-agentcore-control")
    return [p for p in _all(cp.list_policy_engines, "policyEngines") if p.get("name") == config.POLICY_ENGINE]


def providers():
    cp = aws.client("bedrock-agentcore-control")
    return [c for c in _all(cp.list_oauth2_credential_providers, "credentialProviders") if c.get("name") == config.PROVIDER]


def http_apis():
    return [a for a in aws.client("apigatewayv2").get_apis(MaxResults="500").get("Items", []) if a["Name"] == config.PICKUP_API]


def functions():
    lam = aws.client("lambda")
    return [f for f in config.FUNCTIONS if _try(lambda f=f: lam.get_function(FunctionName=f), None)]


def roles():
    iam = aws.client("iam")
    return [r for r in (*config.ROLES, *config.LEGACY_ROLES) if _try(lambda r=r: iam.get_role(RoleName=r), None)]


def buckets():
    s3 = aws.client("s3")
    mine = {b["Name"] for b in s3.list_buckets()["Buckets"]}
    return [b for b in config.bucket_names(aws.account()) if b in mine]


def tables():
    ddb = aws.client("dynamodb")
    existing = set()
    for page in ddb.get_paginator("list_tables").paginate():
        existing |= set(page["TableNames"])
    return [t for t in config.TABLES.values() if t in existing]


def side_resources(gateway_ids=()):
    """AgentCore side resources tied to our harnesses or gateways. Observed naming (first deploy):
    each harness creates runtime `harness_<harness name>` (id `harness_<harness name>-<suffix>`), a workload identity with that id and
    log group `/aws/bedrock-agentcore/runtimes/harness_<harness name>-<suffix>-DEFAULT`; each gateway creates a workload identity
    named after its gateway id (`<gateway name>-<suffix>`)."""
    cp, logs = aws.client("bedrock-agentcore-control"), aws.client("logs")
    hnames = tuple(config.HARNESS.values())
    runtime_prefixes = tuple(f"harness_{h}-" for h in hnames)
    wl_prefixes = runtime_prefixes + tuple(f"{g}-" for g in config.GATEWAY.values())
    wl = [w["name"] for w in _all(cp.list_workload_identities, "workloadIdentities") if w.get("name", "").startswith(wl_prefixes)]
    rt = [(r.get("agentRuntimeName"), r.get("agentRuntimeId")) for r in _all(cp.list_agent_runtimes, "agentRuntimes")
          if (r.get("agentRuntimeId") or "").startswith(runtime_prefixes)]
    groups = []
    for prefix in ("/aws/bedrock-agentcore/", "/aws/vendedlogs/bedrock-agentcore/"):
        for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix):
            for g in page["logGroups"]:
                n = g["logGroupName"]
                if any(f"harness_{h}-" in n for h in hnames) or any(gid and gid in n for gid in gateway_ids):
                    groups.append(n)
    lambda_groups = []
    for f in config.FUNCTIONS:
        for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=f"/aws/lambda/{f}"):
            lambda_groups += [g["logGroupName"] for g in page["logGroups"] if g["logGroupName"] == f"/aws/lambda/{f}"]
    return {"workload_identities": wl, "agent_runtimes": rt, "agentcore_log_groups": groups, "lambda_log_groups": lambda_groups}


def existing():
    """Short summary of every top-level resource of this stack that exists now."""
    gws = gateways()
    side = side_resources([g["gatewayId"] for g in gws])
    return {
        "cognito_pool": [config.POOL] if pool_id() else [],
        "credential_provider": [c["name"] for c in providers()],
        "buckets": buckets(), "tables": tables(), "roles": roles(), "functions": functions(),
        "gateways": [g["name"] for g in gws], "policy_engine": [p["name"] for p in policy_engines()],
        "http_api": [a["Name"] for a in http_apis()], "harnesses": [h["harnessName"] for h in harnesses()],
        **side,
    }
