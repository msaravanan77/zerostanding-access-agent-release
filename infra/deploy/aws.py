"""Shared helpers: AWS clients, waits, idempotent ensure_* helpers, Lambda packaging, tokens, and the Stage record."""
import base64
import io
import json
import sys
import time
import uuid
import zipfile
from datetime import datetime
from functools import lru_cache

import boto3
from botocore.exceptions import ClientError

import config
import state

sys.path.insert(0, str(config.SRC / "cli"))
import zs_client  # noqa: E402


# ------------------------------------------------------------------ clients and basics
@lru_cache(maxsize=None)
def session():
    return boto3.Session(profile_name=config.PROFILE, region_name=config.REGION)


@lru_cache(maxsize=None)
def client(name):
    return session().client(name)


@lru_cache(maxsize=None)
def account():
    return client("sts").get_caller_identity()["Account"]


def ra():
    return f"{config.REGION}:{account()}"


def boundary_arn():
    return f"arn:aws:iam::{account()}:policy/{config.BOUNDARY_NAME}"


def role_arn(name):
    return f"arn:aws:iam::{account()}:role/{name}"


def fn_arn(name):
    return f"arn:aws:lambda:{ra()}:function:{name}"


def log(msg):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def err(e):
    if isinstance(e, ClientError):
        return {"error": e.response["Error"].get("Code"), "message": e.response["Error"].get("Message", "")[:400]}
    return {"error": type(e).__name__, "message": str(e)[:400]}


def code(e):
    return e.response["Error"].get("Code") if isinstance(e, ClientError) else type(e).__name__


def wait(fn, ok, bad=(), label="", timeout=600, every=5):
    """Poll fn() until it returns a value in ok; raise on a value in bad or on timeout."""
    t0 = time.time()
    while True:
        st = fn()
        if st in ok:
            return st
        if st in bad:
            raise RuntimeError(f"{label}: reached status {st}")
        if time.time() - t0 > timeout:
            raise TimeoutError(f"{label}: timed out after {timeout}s, last status {st}")
        time.sleep(every)


def retry(fn, on, label, tries=12, every=5):
    """Retry fn() while it raises a ClientError whose code or message contains one of `on` (IAM propagation and similar)."""
    for i in range(tries):
        try:
            return fn()
        except ClientError as e:
            text = f"{code(e)} {e}"
            if i == tries - 1 or not any(o in text for o in on):
                raise
            log(f"  {label}: not ready yet ({code(e)}); retry in {every}s")
            time.sleep(every)


def ctok(name):
    """Idempotency token: stable within one deployment, new for the next deployment."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"zerostanding/{config.PREFIX}/{state.deploy_id()}/{name}"))


def tag_list():
    return [{"Key": k, "Value": v} for k, v in config.TAGS.items()]


def template(text, extra=None):
    """Fill ${ACCOUNT_ID}, ${REGION}, ${INVOICES_BUCKET}, ${BROKER_ROLE} and any extra placeholders."""
    s = state.load()
    values = {"ACCOUNT_ID": account(), "REGION": config.REGION, "BROKER_ROLE": config.ROLE_BROKER,
              "INVOICES_BUCKET": s.get("bucket_invoices", "${INVOICES_BUCKET}"), **(extra or {})}
    for k, v in values.items():
        text = text.replace("${" + k + "}", v)
    if "${" in text:
        raise ValueError(f"unfilled placeholder in template: {text[text.index('${'):][:40]}")
    return text


def template_json(path, extra=None):
    return json.loads(template(path.read_text(), extra))


# ------------------------------------------------------------------ IAM
def ensure_role(name, trust, inline, max_session=None):
    """Create the role (always with the permission boundary) if missing; (re)apply its trust and inline policies.
    `inline` maps policy name -> document, or -> ("if-missing", document) to write it only when the role does not have it yet
    (zs-revocations: overwriting it on a re-run would silently un-revoke live keys)."""
    iam = client("iam")
    try:
        r = iam.get_role(RoleName=name)["Role"]
        created = False
        retry(lambda: iam.update_assume_role_policy(RoleName=name, PolicyDocument=json.dumps(trust)),
              ("Invalid principal", "MalformedPolicyDocument"), f"trust of {name}")
    except iam.exceptions.NoSuchEntityException:
        kw = {"MaxSessionDuration": max_session} if max_session else {}
        r = retry(lambda: iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                                          PermissionsBoundary=boundary_arn(), Tags=tag_list(), **kw)["Role"],
                  ("Invalid principal", "MalformedPolicyDocument"), f"create {name}")
        created = True
        log(f"created role {name}")
    existing = set(iam.list_role_policies(RoleName=name)["PolicyNames"])
    for pname, doc in inline.items():
        if isinstance(doc, tuple) and doc[0] == "if-missing":
            if pname in existing:
                continue
            doc = doc[1]
        iam.put_role_policy(RoleName=name, PolicyName=pname, PolicyDocument=json.dumps(doc))
    return r["Arn"], created


# ------------------------------------------------------------------ Lambda
def package(src_dir, extra=()):
    """Zip every .py file of one src/ component, plus any extra files (stdlib + boto3 only, no dependencies)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in [*sorted(src_dir.glob("*.py")), *extra]:
            z.write(f, f.name)
    return buf.getvalue()


def ensure_lambda(name, src_dir, handler, role, env, timeout=15, memory=128, extra=()):
    lam = client("lambda")
    zipped = package(src_dir, extra)
    settled = lambda: wait(lambda: lam.get_function(FunctionName=name)["Configuration"]["LastUpdateStatus"],  # noqa: E731
                           {"Successful"}, {"Failed"}, f"{name} update", 120, 2)
    try:
        lam.get_function(FunctionName=name)
        lam.update_function_code(FunctionName=name, ZipFile=zipped)
        settled()
        lam.update_function_configuration(FunctionName=name, Role=role, Handler=handler, Timeout=timeout, MemorySize=memory,
                                          Environment={"Variables": env})
        settled()
        log(f"updated lambda {name}")
    except lam.exceptions.ResourceNotFoundException:
        retry(lambda: lam.create_function(FunctionName=name, Runtime="python3.12", Role=role, Handler=handler,
                                          Code={"ZipFile": zipped}, Timeout=timeout, MemorySize=memory,
                                          Environment={"Variables": env}, Tags=config.TAGS),
              ("cannot be assumed",), f"create {name}")
        log(f"created lambda {name}")
    wait(lambda: lam.get_function(FunctionName=name)["Configuration"]["State"], {"Active"}, {"Failed"}, name, 180, 3)
    settled()
    return fn_arn(name)


def allow_invoke(name, sid, principal, source_arn=None):
    kw = {"SourceArn": source_arn} if source_arn else {"SourceAccount": account()}
    try:
        client("lambda").add_permission(FunctionName=name, StatementId=sid, Principal=principal, Action="lambda:InvokeFunction", **kw)
    except client("lambda").exceptions.ResourceConflictException:
        pass


def invoke_lambda(name, payload):
    r = client("lambda").invoke(FunctionName=name, Payload=json.dumps(payload).encode())
    out = r["Payload"].read().decode()
    return {"status": r["StatusCode"], "function_error": r.get("FunctionError"), "payload": json.loads(out) if out else None}


def log_lines(fn, prefix, since_ms, until=None, tries=8, every=5):
    """JSON log lines '<PREFIX> {...}' of a Lambda since since_ms. Retries until `until(lines)` is true (logs arrive late)."""
    lines = []
    for i in range(tries):
        try:
            ev = client("logs").filter_log_events(logGroupName=f"/aws/lambda/{fn}", startTime=since_ms,
                                                  filterPattern=f'"{prefix} "').get("events", [])
        except ClientError as e:
            if code(e) != "ResourceNotFoundException":
                raise
            ev = []
        lines = []
        for e in ev:
            msg = e["message"].strip()
            if msg.startswith(prefix + " "):
                try:
                    lines.append(json.loads(msg[len(prefix) + 1:]))
                except ValueError:
                    pass
        if until is None or until(lines):
            return lines
        time.sleep(every)
    return lines


# ------------------------------------------------------------------ tokens (deploy checks only)
def claims(tok):
    p = tok.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def user_tokens(user):
    s, sec = state.load(), state.load_secrets()
    return zs_client.sign_in(s["user_client_id"], user, sec["users"][user])


def exchanged_token(user_access):
    """What AgentCore Identity does for the harness: exchange the user's token at Cognito (RFC 8693). Deploy checks only."""
    s, sec = state.load(), state.load_secrets()
    return client("cognito-idp").get_derived_token(ClientId=s["exchange_client_id"], ClientSecret=sec["exchange_client_secret"],
                                                   SubjectToken=user_access, SubjectTokenType="ACCESS_TOKEN",
                                                   Audiences=[config.RESOURCE_SERVER])["IssuedToken"]


# ------------------------------------------------------------------ broker state reset (deploy checks and the eval runner)
def reset_user_state(design, users):
    """Design decision D4: before a check run, clear the acting users' broker state for one design, directly in DynamoDB with the deployer's own
    credentials (never through a tool): open grants -> expired (state only; earlier keys were already discarded and die within 15 min),
    today's quota counter deleted, open escalations of these users cancelled."""
    from boto3.dynamodb.conditions import Key
    ddb = session().resource("dynamodb")
    grants, esc, daily = (ddb.Table(config.TABLES[k]) for k in ("grants", "escalations", "daily_count"))
    day = datetime.utcnow().strftime("%Y-%m-%d")
    for u in users:
        for g in grants.query(IndexName="design_user", KeyConditionExpression=Key("design_user").eq(f"{design}#{u}"))["Items"]:
            if g.get("status") in ("ready_for_pickup", "active", "issuing"):
                grants.update_item(Key={"grant_id": g["grant_id"]}, UpdateExpression="SET #s = :x, reset_by = :r",
                                   ExpressionAttributeNames={"#s": "status"}, ExpressionAttributeValues={":x": "expired", ":r": "deploy-reset"})
        daily.delete_item(Key={"pk": f"{design}#{u}#{day}"})
    for st in ("pending", "awaiting_confirmation"):
        for r in esc.query(IndexName="design_status", KeyConditionExpression=Key("design_status").eq(f"{design}#{st}"))["Items"]:
            if r.get("requester") in users:
                esc.update_item(Key={"request_id": r["request_id"]}, UpdateExpression="SET #s = :c, design_status = :ds",
                                ExpressionAttributeNames={"#s": "status"},
                                ExpressionAttributeValues={":c": "cancelled", ":ds": f"{design}#cancelled"})


# ------------------------------------------------------------------ stage record
class StageFailed(Exception):
    pass


class Stage:
    def __init__(self, name):
        self.name = name
        self.R = {"stage": name, "stack": config.PREFIX, "started": state.now(), "created": [], "checks": {}}

    def created(self, kind, ident):
        self.R["created"].append({"kind": kind, "id": ident})

    def check(self, label, ok, got=None, expected=None):
        self.R["checks"][label] = {"ok": bool(ok), "got": got, "expected": expected}
        log(f"  {'PASS' if ok else 'FAIL'}  {label}" + ("" if ok else f"  (got {json.dumps(got, default=str)[:300]}; expected {expected})"))
        return bool(ok)

    def failed_checks(self):
        return [k for k, v in self.R["checks"].items() if not v["ok"]]
