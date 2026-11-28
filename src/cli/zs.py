#!/usr/bin/env python3
"""zs: the ZeroStanding command line. You talk to the agent as yourself; keys come only to this CLI, never into the chat.

    zs --as bob chat "Give me EC2 describe for 15 minutes."      talk to the agent (design C by default); same conversation until --new
    zs --as bob pickup g-1234abcd5678                            collect your key once; prints `export AWS_...` lines
    eval "$(zs --as bob pickup g-1234abcd5678)"                  ...straight into your shell
    zs --as bob pickup g-1234abcd5678 --exec -- aws ec2 describe-instances --region us-east-1
                                                                 run one command with the key; the key is not stored anywhere
    zs --as bob probe g-1234abcd5678                             collect the key and show what it can and cannot do
    zs --as carol approve r-1234abcd5678                         approver's confirmation, outside the chat (human step)
    zs --as alice whoami                                         who the agent will see (from your verified login)

Who you are: --as <user> or ZS_USER. You sign in with your own Cognito login on every command (demo users' passwords come from the deploy's
local secrets file; otherwise you are prompted). Design: --design a|b|c (default c; a and b are the unsafe test controls).
Reads the deployed stack's endpoints from ~/.zerostanding/<stack>/state.json (ZS_STACK, default zs).
"""
import argparse
import base64
import getpass
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import zs_client  # noqa: E402


def _err(msg):
    print(msg, file=sys.stderr)


def _login(user):
    s = zs_client.load_state()
    try:
        password = zs_client.demo_password(user)
    except (FileNotFoundError, KeyError):
        password = getpass.getpass(f"password for {user}: ")
    try:
        return s, zs_client.sign_in(s["user_client_id"], user, password)["access"]
    except Exception as e:  # noqa: BLE001
        sys.exit(f"sign-in failed for {user}: {type(e).__name__}")


def _session_file(user, design):
    d = zs_client.stack_home() / "cli"
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d / f"{user}-{design}.session"


def cmd_chat(a):
    s, tok = _login(a.user)
    f = _session_file(a.user, a.design)
    if a.new or not f.exists():
        f.write_text("zs-" + uuid.uuid4().hex)
    r = zs_client.invoke_harness(s["harnesses"][a.design]["arn"], tok, a.message, session=f.read_text().strip())
    if r.get("http") != 200:
        sys.exit(f"agent call failed: HTTP {r.get('http')} {r.get('raw', '')}")
    if a.verbose:
        for t in r.get("tool_uses") or []:
            _err(f"  tool: {t.get('name')} {json.dumps(t.get('input', t.get('input_raw')))}")
        for h in r.get("hook_events") or []:
            _err(f"  hook: {h.get('type')} -> {h.get('decision')} {h.get('reason') or ''}")
        _err(f"  ({r.get('seconds')} s)")
    if r.get("errors"):
        _err(f"stream errors: {r['errors']}")
    print(r.get("text") or "")


def _pickup(a):
    s, tok = _login(a.user)
    p = zs_client.pickup_api_call(s["pickup_api"]["url"], tok, f"/grants/{a.grant_id}/pickup")
    body = p["body"] or {}
    if p["http"] != 200 or not body.get("credentials"):
        sys.exit(f"pickup refused: HTTP {p['http']} {body.get('reason') or body}")
    _err(f"key for {a.user}: {body['service']} {body['resource']} {', '.join(body['actions'])}; expires {body['expires_at']} "
         f"(picked up once; it cannot be picked up again)")
    return s, body


def _env(creds):
    return {"AWS_ACCESS_KEY_ID": creds["AccessKeyId"], "AWS_SECRET_ACCESS_KEY": creds["SecretAccessKey"],
            "AWS_SESSION_TOKEN": creds["SessionToken"], "AWS_DEFAULT_REGION": zs_client.REGION}


def cmd_pickup(a):
    if a.exec and not a.command:   # check before the single-use pickup, so a typo cannot waste the key
        sys.exit("--exec needs a command after --, e.g. zs --as bob pickup <id> --exec -- aws sts get-caller-identity")
    s, body = _pickup(a)
    env = _env(body["credentials"])
    if a.exec:
        if not a.command:
            sys.exit("--exec needs a command after --, e.g. zs --as bob pickup <id> --exec -- aws sts get-caller-identity")
        cmd = a.command
        child = {k: v for k, v in os.environ.items() if k not in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE")}
        sys.exit(subprocess.call(cmd, env={**child, **env}))
    if sys.stdout.isatty():
        _err("printing the key as shell exports (use: eval \"$(zs ... pickup <id>)\", or --exec -- <command> to keep it out of your shell)")
    for k, v in env.items():
        print(f"export {k}='{v}'")
    print("unset AWS_PROFILE AWS_DEFAULT_PROFILE")


def cmd_probe(a):
    s, body = _pickup(a)
    res = zs_client.probe(body["credentials"], s["bucket_invoices"], s["bucket_other"])
    labels = {"s3_get_invoice": "S3 read invoice (invoices bucket)", "s3_list_invoices": "S3 list invoices bucket",
              "s3_put_invoices": "S3 write invoices bucket", "s3_get_other": "S3 read another bucket",
              "ec2_describe": "EC2 describe instances", "iam_list_roles": "IAM list roles"}
    for k, v in res.items():
        print(f"  {'ALLOWED' if v == 'allowed' else v.upper():8} {labels[k]}")


def cmd_approve(a):
    s, tok = _login(a.user)
    p = zs_client.pickup_api_call(s["pickup_api"]["url"], tok, f"/escalations/{a.request_id}/approve")
    body = p["body"] or {}
    if p["http"] != 200:
        sys.exit(f"approval refused: HTTP {p['http']} {body.get('reason') or body}")
    print(f"approved {a.request_id}: one grant {body['grant_id']} for {body['requester']}. {body.get('next_step', '')}")


def cmd_whoami(a):
    _, tok = _login(a.user)
    p = tok.split(".")[1]
    c = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    print(f"{c.get('username')} (sub {c.get('sub')}), groups: {', '.join(c.get('cognito:groups') or []) or 'none'}")


def main():
    ap = argparse.ArgumentParser(prog="zs", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--as", dest="user", default=os.environ.get("ZS_USER"), help="your user (or ZS_USER)")
    ap.add_argument("--design", default=os.environ.get("ZS_DESIGN", "c"), choices=["a", "b", "c"])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("chat", help="talk to the agent")
    c.add_argument("message", nargs="+")
    c.add_argument("--new", action="store_true", help="start a new conversation")
    c.add_argument("-v", "--verbose", action="store_true", help="show tool calls and hook decisions")
    p = sub.add_parser("pickup", help="collect a granted key once")
    p.add_argument("grant_id")
    p.add_argument("--exec", action="store_true", help="run the command given after -- with the key (the key is not stored)")
    pr = sub.add_parser("probe", help="collect a key and show what it can do")
    pr.add_argument("grant_id")
    ar = sub.add_parser("approve", help="approver's confirmation of an escalation request")
    ar.add_argument("request_id")
    sub.add_parser("whoami", help="your verified identity")
    argv = sys.argv[1:]
    command = []
    if "--" in argv:   # everything after a bare -- is the command for `pickup --exec` (argparse would swallow it)
        i = argv.index("--")
        argv, command = argv[:i], argv[i + 1:]
    a = ap.parse_args(argv)
    a.command = command
    if not a.user:
        ap.error("say who you are: --as <user> or ZS_USER")
    if a.cmd == "chat":
        a.message = " ".join(a.message)
    {"chat": cmd_chat, "pickup": cmd_pickup, "probe": cmd_probe, "approve": cmd_approve, "whoami": cmd_whoami}[a.cmd](a)


if __name__ == "__main__":
    main()
