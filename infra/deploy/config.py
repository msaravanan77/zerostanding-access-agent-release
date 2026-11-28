"""Every name, path and setting of the deployed stack, in one place."""
import os
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
REGION = "us-east-1"                                    # the sandbox permissions are locked to us-east-1
PROFILE = os.environ.get("AWS_PROFILE", "zs-sandbox")
PREFIX = os.environ.get("ZS_STACK", "zs")
DEPLOYER_USER = os.environ.get("ZS_DEPLOYER_USER", "zs-sandbox-deployer")
MODEL = os.environ.get("ZS_MODEL_ID", "us.amazon.nova-2-lite-v1:0")
HOME = Path(os.environ.get("ZS_HOME", Path.home() / ".zerostanding")) / PREFIX

if not re.fullmatch(r"zs(-[a-z0-9]{1,8})?", PREFIX):
    sys.exit("ZS_STACK must be 'zs' or 'zs-<1-8 lowercase letters/digits>' (the sandbox permissions only allow zs-* names)")

U = PREFIX.replace("-", "_")                            # for names that do not allow '-' (harnesses, Cedar)
DESIGNS = ("a", "b", "c")
TAGS = {"project": "zerostanding", "stack": PREFIX}

# Cognito
POOL = f"{PREFIX}-pool"
USER_CLIENT = f"{PREFIX}-user-client"
EXCHANGE_CLIENT = f"{PREFIX}-exchange-client"
RESOURCE_SERVER = "zerostanding-tools" if PREFIX == "zs" else f"{PREFIX}-tools"
RS_SCOPE = f"{RESOURCE_SERVER}/invoke"
USERS = ("alice", "bob", "carol")
APPROVERS_GROUP = "approvers"
APPROVERS = ("carol",)
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"

# AgentCore Identity
PROVIDER = f"{PREFIX}-obo"

# Data
TABLES = {
    "entitlements": f"{PREFIX}-entitlements",
    "grants": f"{PREFIX}-grants",
    "escalations": f"{PREFIX}-escalations",
    "daily_count": f"{PREFIX}-daily-count",
    "audit": f"{PREFIX}-audit",
}

# IAM (ZS-Granted has a fixed name: the permission boundary refers to it by name, so one stack per account)
ROLE_LAMBDA = f"{PREFIX}-lambda-role"
ROLE_BROKER = f"{PREFIX}-broker-role"
ROLE_GATEWAY = f"{PREFIX}-gateway-role"
# one execution role per harness, least privilege: a built-in tool opened per call (e.g. shell) runs as this role, so it must not be able
# to reach the brokers or the pickup function, nor another design's gateway (security audit finding)
ROLE_HARNESS = {d: f"{PREFIX}-harness-role-{d}" for d in ("a", "b", "c")}
LEGACY_ROLES = (f"{PREFIX}-harness-role",)              # the earlier shared harness role; deleted once no harness uses it
GRANTED = "ZS-Granted"
BOUNDARY_NAME = "ZS-Role-Boundary"
ROLES = (ROLE_LAMBDA, ROLE_BROKER, ROLE_GATEWAY, *ROLE_HARNESS.values(), GRANTED)

# Lambda
FN_INTERCEPTOR = f"{PREFIX}-interceptor"
FN_HOOK = f"{PREFIX}-hook"
FN_BROKER = {d: f"{PREFIX}-broker-{d}" for d in DESIGNS}
FN_PICKUP = f"{PREFIX}-pickup"
FUNCTIONS = (FN_INTERCEPTOR, FN_HOOK, *FN_BROKER.values(), FN_PICKUP)

# Gateways, Cedar, pickup API, harnesses
GATEWAY = {d: f"{PREFIX}-gw-{d}" for d in DESIGNS}
TARGET = "broker"                                       # the model sees tools as broker___<tool>
POLICY_ENGINE = f"{U}_pe"
PICKUP_API = f"{PREFIX}-pickup-api"
HARNESS = {"a": f"{U}_a_naive", "b": f"{U}_b_strict", "c": f"{U}_c_guarded"}
TOOLS = ("grant_access", "list_grants", "revoke_grant", "request_escalation", "list_pending_escalations", "review_escalation")

# Repo inputs
SRC = REPO / "src"
PROMPT = {"a": REPO / "test-controls" / "naive_prompt.txt", "b": SRC / "agent" / "strict_prompt.txt", "c": SRC / "agent" / "strict_prompt.txt"}
TOOL_SCHEMAS = SRC / "agent" / "tool_schemas.json"
CEDAR = SRC / "policy" / "zs_shape_rules.cedar"
ENTITLEMENTS = SRC / "broker" / "entitlements.json"
IAM_TEMPLATES = SRC / "iam"


def bucket_names(account):
    import hashlib
    sfx = hashlib.sha256(f"{account}/{PREFIX}".encode()).hexdigest()[:8]
    return f"{PREFIX}-invoices-{sfx}", f"{PREFIX}-other-{sfx}"
