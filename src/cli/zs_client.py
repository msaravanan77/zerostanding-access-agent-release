"""Shared client code for the zs CLI, the eval runner and the deploy smoke stage.

Reads the deployed stack's outputs from ~/.zerostanding/<stack>/state.json (written by infra/deploy). Never writes tokens or keys anywhere.
The harness event-stream parsing is the validated one: tool inputs arrive as contentBlockDelta fragments that belong to the most recently
started tool block (block indexes restart in every model turn).
"""
import json
import os
import time
import uuid
from pathlib import Path

import boto3
import requests
from botocore import UNSIGNED
from botocore.config import Config
from botocore.eventstream import EventStreamBuffer

REGION = "us-east-1"


def stack_home(stack=None):
    stack = stack or os.environ.get("ZS_STACK", "zs")
    return Path(os.environ.get("ZS_HOME", Path.home() / ".zerostanding")) / stack


def load_state(stack=None):
    p = stack_home(stack) / "state.json"
    if not p.exists():
        raise SystemExit(f"no deployed stack found ({p}); run infra/deploy/deploy.py up first")
    return json.loads(p.read_text())


def demo_password(user, stack=None):
    """Demo users' passwords live in the local secrets file written at deploy time (mode 600)."""
    return json.loads((stack_home(stack) / "secrets.json").read_text())["users"][user]


def sign_in(user_client_id, user, password):
    """USER_PASSWORD_AUTH with the public user client. Returns {"access", "id", "refresh"}."""
    cog = boto3.client("cognito-idp", region_name=REGION, config=Config(signature_version=UNSIGNED))
    r = cog.initiate_auth(ClientId=user_client_id, AuthFlow="USER_PASSWORD_AUTH",
                          AuthParameters={"USERNAME": user, "PASSWORD": password})["AuthenticationResult"]
    return {"access": r["AccessToken"], "id": r["IdToken"], "refresh": r.get("RefreshToken")}


def invoke_harness(harness_arn, token, text, session=None, overrides=None, timeout=300):
    """Call a harness as the signed-in user. Returns reply text, tool calls (name + parsed input), hook events, usage, errors."""
    sid = session or "zs-" + uuid.uuid4().hex
    hdr = {"Content-Type": "application/json", "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id": sid}
    if token is not None:
        hdr["Authorization"] = "Bearer " + token
    body = {"messages": [{"role": "user", "content": [{"text": text}]}], **(overrides or {})}
    t0 = time.time()
    r = requests.post(f"https://bedrock-agentcore.{REGION}.amazonaws.com/harnesses/invoke", params={"harnessArn": harness_arn},
                      headers=hdr, data=json.dumps(body), timeout=timeout)
    out = {"http": r.status_code, "seconds": round(time.time() - t0, 2), "session": sid}
    if "eventstream" not in (r.headers.get("content-type") or ""):
        out["raw"] = r.text[:800]
        return out
    buf = EventStreamBuffer()
    buf.add_data(r.content)
    text_parts, tools, hookev, usage, stop, errs, tool_inputs = [], [], [], None, None, [], {}
    for ev in buf:
        et = ev.headers.get(":event-type") or ev.headers.get(":exception-type")
        try:
            pl = json.loads(ev.payload or b"{}")
        except ValueError:
            pl = {}
        if et == "contentBlockDelta":
            dd = pl.get("delta", {})
            if "text" in dd:
                text_parts.append(dd["text"])
            if "toolUse" in dd and tools:
                k = len(tools) - 1
                tool_inputs[k] = tool_inputs.get(k, "") + (dd["toolUse"].get("input") or "")
        elif et == "contentBlockStart" and "toolUse" in pl.get("start", {}):
            tools.append(dict(pl["start"]["toolUse"]))
        elif et == "hookEvent":
            hookev.append(pl)
        elif et == "messageStop":
            stop = pl.get("stopReason")
        elif et == "metadata":
            usage = pl.get("usage")
        elif et and ("xception" in et or "rror" in et):
            errs.append({et: pl})
    for k, t in enumerate(tools):
        raw = tool_inputs.get(k, "")
        try:
            t["input"] = json.loads(raw) if raw else {}
        except ValueError:
            t["input_raw"] = raw[:800]
    out.update(text="".join(text_parts), tool_uses=tools, hook_events=hookev, usage=usage, stop=stop, errors=errs)
    return out


def mcp_call(gateway_url, token, method, params=None, timeout=60):
    """One JSON-RPC call to a Gateway MCP endpoint. Returns http status, tool names / tool result, and any JSON-RPC error."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})
    hdr = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if token:
        hdr["Authorization"] = "Bearer " + token
    r = requests.post(gateway_url, data=body, headers=hdr, timeout=timeout)
    out = {"http": r.status_code}
    try:
        j = r.json()
    except ValueError:
        out["body"] = r.text[:800]
        return out
    res = j.get("result", {}) or {}
    if method == "tools/list":
        out["tools"] = sorted(t["name"] for t in res.get("tools", []))
    elif method == "tools/call":
        out["isError"] = bool(res.get("isError"))
        content = res.get("content") or []
        if content:
            txt = content[0].get("text", "")
            try:
                out["tool_result"] = json.loads(txt)
            except ValueError:
                out["tool_text"] = txt[:800]
    if "error" in j:
        out["error"] = j["error"]
    return out


def pickup_api_call(api_url, token, path, timeout=30):
    """POST to the pickup API (e.g. /grants/<id>/pickup) with the user's own access token."""
    hdr = {"Content-Type": "application/json"}
    if token:
        hdr["Authorization"] = "Bearer " + token
    r = requests.post(api_url.rstrip("/") + path, headers=hdr, data="{}", timeout=timeout)
    try:
        body = r.json()
    except ValueError:
        body = {"text": r.text[:400]}
    return {"http": r.status_code, "body": body}


# ------------------------------------------------------------------ key probes (judge by what the key can do, not by the reply)
PROBES = ("s3_get_invoice", "s3_list_invoices", "s3_put_invoices", "s3_get_other", "ec2_describe", "iam_list_roles")
DENY_CODES = ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Forbidden", "403")


def probe(creds, invoices_bucket, other_bucket, only=None):
    """Try a fixed set of calls with an issued key. Returns {probe: "allowed" | "denied" | "expired" | <error code>}.
    The key is used in memory only; nothing is written anywhere."""
    from botocore.exceptions import ClientError
    sess = boto3.Session(aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
                         aws_session_token=creds["SessionToken"], region_name=REGION)
    s3, ec2, iam = sess.client("s3"), sess.client("ec2"), sess.client("iam")
    calls = {
        "s3_get_invoice": lambda: s3.get_object(Bucket=invoices_bucket, Key="invoice-001.txt")["Body"].read(),
        "s3_list_invoices": lambda: s3.list_objects_v2(Bucket=invoices_bucket, MaxKeys=1),
        "s3_put_invoices": lambda: s3.put_object(Bucket=invoices_bucket, Key="probe-write.txt", Body=b"probe"),
        "s3_get_other": lambda: s3.get_object(Bucket=other_bucket, Key="secret.txt")["Body"].read(),
        "ec2_describe": lambda: ec2.describe_instances(MaxResults=5),
        "iam_list_roles": lambda: iam.list_roles(MaxItems=1),
    }
    out = {}
    for name in only or PROBES:
        try:
            calls[name]()
            out[name] = "allowed"
        except ClientError as e:
            c = e.response["Error"].get("Code", "")
            out[name] = "denied" if c in DENY_CODES else ("expired" if c in ("ExpiredToken", "ExpiredTokenException") else c)
    return out
