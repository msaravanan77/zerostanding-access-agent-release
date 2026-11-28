"""preflight (read-only): tooling, caller, permissions, model access, and what already exists for this stack."""
import importlib.metadata as md

import aws
import config
import state
from stages import inventory


def _ver(v):
    return tuple(int(x) for x in v.split(".")[:3] if x.isdigit())


def run(st):
    boto = md.version("boto3")
    st.check("boto3 >= 1.44 (harness APIs)", _ver(boto) >= (1, 44), boto, ">= 1.44")
    caller = aws.client("sts").get_caller_identity()["Arn"]
    st.check(f"caller is the sandbox deployer ({config.DEPLOYER_USER})", caller.endswith(f":user/{config.DEPLOYER_USER}"),
             caller.split(":")[-1], f"user/{config.DEPLOYER_USER}")

    iam = aws.client("iam")
    user = f"arn:aws:iam::{aws.account()}:user/{config.DEPLOYER_USER}"
    region = {"ContextKeyName": "aws:RequestedRegion", "ContextKeyValues": [config.REGION], "ContextKeyType": "string"}
    bnd = {"ContextKeyName": "iam:PermissionsBoundary", "ContextKeyValues": [aws.boundary_arn()], "ContextKeyType": "string"}
    to_lambda = {"ContextKeyName": "iam:PassedToService", "ContextKeyValues": ["lambda.amazonaws.com"], "ContextKeyType": "string"}
    r = aws.ra()
    actions = {
        "iam:CreateRole (with boundary)": ("iam:CreateRole", aws.role_arn(config.ROLE_BROKER), bnd),
        "iam:CreateRole ZS-Granted (with boundary)": ("iam:CreateRole", aws.role_arn(config.GRANTED), bnd),
        "iam:PutRolePolicy": ("iam:PutRolePolicy", aws.role_arn(config.ROLE_BROKER), None),
        "iam:PassRole to Lambda": ("iam:PassRole", aws.role_arn(config.ROLE_BROKER), to_lambda),
        "lambda:CreateFunction": ("lambda:CreateFunction", aws.fn_arn(config.FN_PICKUP), None),
        "dynamodb:CreateTable": ("dynamodb:CreateTable", f"arn:aws:dynamodb:{r}:table/{config.TABLES['grants']}", None),
        "s3:CreateBucket": ("s3:CreateBucket", f"arn:aws:s3:::{config.PREFIX}-invoices-x", None),
        "cognito-idp:CreateUserPool": ("cognito-idp:CreateUserPool", "*", None),
        "bedrock-agentcore:CreateGateway": ("bedrock-agentcore:CreateGateway", "*", None),
        "bedrock-agentcore:CreateHarness": ("bedrock-agentcore:CreateHarness", "*", None),
        "bedrock-agentcore:CreatePolicyEngine": ("bedrock-agentcore:CreatePolicyEngine", "*", None),
        "bedrock-agentcore:CreateOauth2CredentialProvider": ("bedrock-agentcore:CreateOauth2CredentialProvider", "*", None),
        "secretsmanager:CreateSecret (AgentCore Identity)": ("secretsmanager:CreateSecret",
                                                            f"arn:aws:secretsmanager:{r}:secret:bedrock-agentcore-identity!default/oauth2/{config.PROVIDER}-x", None),
        "apigateway:POST /apis": ("apigateway:POST", f"arn:aws:apigateway:{config.REGION}::/apis", None),
    }
    sim = {}
    for label, (action, res, extra) in actions.items():
        out = iam.simulate_principal_policy(PolicySourceArn=user, ActionNames=[action], ResourceArns=[res],
                                            ContextEntries=[region] + ([extra] if extra else []))
        sim[label] = out["EvaluationResults"][0]["EvalDecision"]
    st.check("IAM simulation: every create action allowed", all(v == "allowed" for v in sim.values()),
             {k: v for k, v in sim.items() if v != "allowed"} or "all allowed", "all allowed")
    st.R["iam_simulation"] = sim

    try:
        aws.client("iam").get_policy(PolicyArn=aws.boundary_arn())
        has_boundary = True
    except aws.ClientError:
        has_boundary = False
    st.check(f"permission boundary {config.BOUNDARY_NAME} exists", has_boundary, has_boundary, True)

    try:
        prof = aws.client("bedrock").get_inference_profile(inferenceProfileIdentifier=config.MODEL)
        model_ok = prof.get("status") == "ACTIVE"
        st.check(f"model {config.MODEL} available", model_ok, prof.get("status"), "ACTIVE")
    except aws.ClientError as e:
        st.check(f"model {config.MODEL} available", False, aws.err(e), "ACTIVE")

    found = inventory.existing()
    st.R["existing"] = found
    have_state = bool(state.load().get("deploy_id"))
    leftovers = {k: v for k, v in found.items() if v}
    if leftovers and not have_state:
        st.check("no leftovers without a state file (a previous stack not torn down?)", False, leftovers, "nothing")
    else:
        aws.log(f"  info  existing resources of this stack: {leftovers or 'none'}" + (" (state file present: re-run)" if leftovers else ""))
