"""iam: execution roles (all with ZS-Role-Boundary) and ZS-Granted, the only role keys are issued from.

ZS-Granted's trust names only the broker role. Its zs-revocations policy is written only when missing: overwriting it on a re-run would
silently un-revoke live keys.
"""
import time

import aws
import config
import state

LAMBDA_TRUST = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                                                         "Action": "sts:AssumeRole"}]}
AGENTCORE_TRUST = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                                                            "Action": "sts:AssumeRole"}]}


def _doc(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def harness_policy(d, r, s):
    """Least privilege for one harness. Its built-in tools (opened per call with allowedTools) run as this role, so it gets only what the
    harness itself needs: the one model, its own gateway, the token exchange, and (design C only) its hook."""
    model = config.MODEL.split(".", 1)[1] if config.MODEL.startswith(("us.", "eu.", "apac.", "global.")) else config.MODEL
    st = [
        {"Sid": "Model", "Effect": "Allow", "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream", "bedrock:Converse",
                                                        "bedrock:ConverseStream"],
         "Resource": [f"arn:aws:bedrock:{r}:inference-profile/{config.MODEL}", f"arn:aws:bedrock:*::foundation-model/{model}"]},
        {"Sid": "OwnGateway", "Effect": "Allow", "Action": "bedrock-agentcore:InvokeGateway",
         "Resource": f"arn:aws:bedrock-agentcore:{r}:gateway/{config.GATEWAY[d]}-*"},
        {"Sid": "TokenExchange", "Effect": "Allow", "Action": [
            "bedrock-agentcore:GetWorkloadAccessToken", "bedrock-agentcore:GetWorkloadAccessTokenForJWT",
            "bedrock-agentcore:GetWorkloadAccessTokenForUserId", "bedrock-agentcore:GetResourceOauth2Token"], "Resource": "*"},
        {"Sid": "OboClientSecret", "Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
         "Resource": f"arn:aws:secretsmanager:{r}:secret:bedrock-agentcore-identity!default/oauth2/{config.PROVIDER}-*"},
        {"Sid": "Observability", "Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                                                                "logs:DescribeLogStreams", "xray:PutTraceSegments", "xray:PutTelemetryRecords",
                                                                "cloudwatch:PutMetricData"], "Resource": "*"},
    ]
    if d == "c":
        st.append({"Sid": "Hook", "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": f"arn:aws:lambda:{r}:function:{config.FN_HOOK}"})
    return _doc(*st)


def run(st):
    r, s = aws.ra(), state.load()
    logs = {"Sid": "Logs", "Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": [f"arn:aws:logs:{r}:log-group:/aws/lambda/{config.PREFIX}-*",
                         f"arn:aws:logs:{r}:log-group:/aws/lambda/{config.PREFIX}-*:*"]}
    granted = aws.role_arn(config.GRANTED)
    tables = [f"arn:aws:dynamodb:{r}:table/{t}" for t in config.TABLES.values()]
    roles = {
        config.ROLE_LAMBDA: (LAMBDA_TRUST, {"inline": _doc(logs)}),
        config.ROLE_BROKER: (LAMBDA_TRUST, {"inline": _doc(
            logs,
            {"Sid": "State", "Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem",
                                                           "dynamodb:Query", "dynamodb:Scan", "dynamodb:ConditionCheckItem", "dynamodb:TransactWriteItems"],
             "Resource": tables + [t + "/index/*" for t in tables]},
            {"Sid": "IssueKeys", "Effect": "Allow", "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"], "Resource": granted},
            {"Sid": "Revoke", "Effect": "Allow", "Action": ["iam:GetRolePolicy", "iam:PutRolePolicy"], "Resource": granted},
            {"Sid": "Approvers", "Effect": "Allow", "Action": "cognito-idp:AdminListGroupsForUser", "Resource": s["pool_arn"]})}),
        config.ROLE_GATEWAY: (AGENTCORE_TRUST, {"inline": _doc(
            {"Sid": "InvokeTools", "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": f"arn:aws:lambda:{r}:function:{config.PREFIX}-*"})}),
    }
    for d in config.DESIGNS:
        roles[config.ROLE_HARNESS[d]] = (AGENTCORE_TRUST, {"inline": harness_policy(d, r, s)})
    arns, any_created = {}, False
    for name, (trust, inline) in roles.items():
        arns[name], created = aws.ensure_role(name, trust, inline)
        any_created |= created
        if created:
            st.created("iam role", name)
    if any_created:
        aws.log("waiting 10s for IAM propagation before ZS-Granted's trust refers to the broker role")
        time.sleep(10)
    granted_arn, created = aws.ensure_role(
        config.GRANTED, aws.template_json(config.IAM_TEMPLATES / "zs-granted-trust.json"),
        {"grantable": aws.template_json(config.IAM_TEMPLATES / "zs-granted-grantable.json"),
         "zs-revocations": ("if-missing", aws.template_json(config.IAM_TEMPLATES / "zs-granted-revocations.json"))},
        max_session=3600)
    if created:
        st.created("iam role (key role)", config.GRANTED)
    state.update(roles={"lambda": arns[config.ROLE_LAMBDA], "broker": arns[config.ROLE_BROKER], "gateway": arns[config.ROLE_GATEWAY],
                        "harness": {d: arns[config.ROLE_HARNESS[d]] for d in config.DESIGNS}, "granted": granted_arn})

    # ---- verify
    iam = aws.client("iam")
    bnd = {n: (iam.get_role(RoleName=n)["Role"].get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn") for n in config.ROLES}
    st.check("every role carries ZS-Role-Boundary", all(v == aws.boundary_arn() for v in bnd.values()),
             {k: v for k, v in bnd.items() if v != aws.boundary_arn()} or "all", "all")
    g = iam.get_role(RoleName=config.GRANTED)["Role"]
    principals = [p for stt in g["AssumeRolePolicyDocument"]["Statement"] for p in
                  ([stt["Principal"]["AWS"]] if isinstance(stt["Principal"].get("AWS"), str) else stt["Principal"].get("AWS", []))]
    st.check("ZS-Granted trust names only the broker role", principals == [arns[config.ROLE_BROKER]], principals, [arns[config.ROLE_BROKER]])
    st.check("ZS-Granted MaxSessionDuration 3600", g["MaxSessionDuration"] == 3600, g["MaxSessionDuration"], 3600)
    pols = sorted(iam.list_role_policies(RoleName=config.GRANTED)["PolicyNames"])
    st.check("ZS-Granted has grantable + zs-revocations", pols == ["grantable", "zs-revocations"], pols, ["grantable", "zs-revocations"])

    def sim(role, action, res):
        return iam.simulate_principal_policy(PolicySourceArn=arns[role], ActionNames=[action], ResourceArns=[res])[
            "EvaluationResults"][0]["EvalDecision"]
    got = {"broker sts:AssumeRole ZS-Granted": sim(config.ROLE_BROKER, "sts:AssumeRole", granted_arn),
           "broker dynamodb:PutItem grants": sim(config.ROLE_BROKER, "dynamodb:PutItem", tables[1]),
           "broker s3:GetObject invoices": sim(config.ROLE_BROKER, "s3:GetObject", f"arn:aws:s3:::{s['bucket_invoices']}/x"),
           "broker iam:PutRolePolicy other role": sim(config.ROLE_BROKER, "iam:PutRolePolicy", aws.role_arn(config.ROLE_HARNESS["c"]))}
    want = {"broker sts:AssumeRole ZS-Granted": "allowed", "broker dynamodb:PutItem grants": "allowed",
            "broker s3:GetObject invoices": "implicitDeny", "broker iam:PutRolePolicy other role": "implicitDeny"}
    st.check("broker role can issue keys and write state, nothing else (IAM simulation)", got == want, got, want)

    gw = {d: f"arn:aws:bedrock-agentcore:{r}:gateway/{config.GATEWAY[d]}-x" for d in config.DESIGNS}
    reach, expect = {}, {}
    for d in config.DESIGNS:
        role = config.ROLE_HARNESS[d]
        for label, action, res, ok in (
                ("invoke broker C", "lambda:InvokeFunction", aws.fn_arn(config.FN_BROKER["c"]), False),
                ("invoke pickup", "lambda:InvokeFunction", aws.fn_arn(config.FN_PICKUP), False),
                ("invoke hook", "lambda:InvokeFunction", aws.fn_arn(config.FN_HOOK), d == "c"),
                ("own gateway", "bedrock-agentcore:InvokeGateway", gw[d], True),
                ("other gateway", "bedrock-agentcore:InvokeGateway", gw["a" if d != "a" else "c"], False),
                ("DynamoDB grants", "dynamodb:GetItem", tables[1], False)):
            reach[f"{d.upper()}: {label}"] = sim(role, action, res) == "allowed"
            expect[f"{d.upper()}: {label}"] = ok
    st.check("harness roles: own gateway only; no broker, pickup or state access; hook only for C (IAM simulation)", reach == expect,
             {k: v for k, v in reach.items() if v != expect[k]} or "as expected", "as expected")
