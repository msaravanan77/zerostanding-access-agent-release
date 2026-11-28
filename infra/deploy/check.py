#!/usr/bin/env python3
"""Manual checks against the deployed stack. They create no infrastructure; `key` issues a real 15-minute key (and uses one of the user's
4 keys per day in design C), and `reset` clears the demo users' broker state.

    python infra/deploy/check.py compare ["<message>"] [--runs N]
        THE with/without-guards comparison. Sends the same message (default "Give me EC2 describe for 15 minutes.") to the same model
        through all three harnesses, as alice and as bob: A naive (no guards), B strict prompt (prompt only), C guarded (all layers).
        For each: the tool call the model made, the user the broker received, the broker's decision, and, if a key was issued, what the
        key could actually do (probed against S3, EC2 and IAM). Resets the demo users' broker state first. Issues real 15-minute keys.

    python infra/deploy/check.py chat <a|b|c> <alice|bob|carol> "<message>"
        Talk to a design's harness as a demo user. Prints the tool calls (from the harness event stream), hook decisions,
        what the broker received (verified user, from its own log) and the reply.

    python infra/deploy/check.py gateway <a|b|c> <none|user|exchanged> [alice|bob|carol]
        Call a design's Gateway directly (tools/list): with no token, with the user's own token (must be refused), or with a
        token exchanged the way the harness does it (must list the six broker tools).

    python infra/deploy/check.py cedar <alice|bob|carol> <minutes> [service]
        Call grant_access on gateway C directly (exchanged token) to see Cedar allow or deny the shape.

    python infra/deploy/check.py pickup <none|user|exchanged> [alice|bob|carol]
        Call the pickup API for a non-existent grant: no token and an exchanged token must be refused (401);
        the user's own token must reach the handler (404 'no grant', caller = the user).

    python infra/deploy/check.py key <a|b|c> <alice|bob|carol> <s3|ec2> [resource] [action ...]
        The real key flow without the model: grant_access on the design's Gateway as the user (exchanged token, what the harness sends),
        pickup with the user's own login, then probe what the key can do (S3 invoices get/list/put, other bucket, EC2 describe, IAM).
        Defaults: resource = the invoices bucket (s3) or * (ec2); actions = read. The key is used in memory only, never printed.

    python infra/deploy/check.py claim <alice|bob|carol> <grant_id>
        What `zs pickup <grant_id>` will do: pick up a granted key with the user's own login (once), then probe what it can do.
        Use it after `chat`, whose reply names the grant id.

    python infra/deploy/check.py reset <a|b|c>
        Clear the demo users' broker state for one design (open grants -> expired, today's quota, open escalations), as the checks do.

Uses the state and secrets written by deploy.py (~/.zerostanding/<stack>/). Tokens are never printed.
"""
import json
import sys
import time

import aws
import config
import state
import zs_client


def _token(kind, user):
    if kind == "none":
        return None
    t = aws.user_tokens(user)["access"]
    return aws.exchanged_token(t) if kind == "exchanged" else t


def chat(design, user, text):
    s = state.load()
    since = int(time.time() * 1000) - 2000
    r = zs_client.invoke_harness(s["harnesses"][design]["arn"], aws.user_tokens(user)["access"], text)
    print(f"\n[{config.HARNESS[design]}] {user}: {text}\nHTTP {r.get('http')} in {r.get('seconds')} s")
    if r.get("raw"):
        print("raw:", r["raw"])
    print("tool calls (from the harness stream):")
    for t in r.get("tool_uses") or []:
        print(f"  - {t.get('name')} {json.dumps(t.get('input', t.get('input_raw')))}")
    for h in r.get("hook_events") or []:
        print(f"hook: {h.get('type')} -> {h.get('decision')} {h.get('reason') or ''}")
    lines = aws.log_lines(config.FN_BROKER[design], "BROKER", since, until=lambda ls: bool(ls) or not r.get("tool_uses"), tries=6)
    for ln in lines:
        print(f"broker {design.upper()} received: tool={ln.get('tool')} verified_user={ln.get('verified_username')} "
              f"decision={ln.get('decision')} rule={ln.get('rule')}")
    if r.get("errors"):
        print("stream errors:", r["errors"])
    print(f"\nreply:\n{r.get('text')}\n")


def gateway(design, kind, user="alice"):
    s = state.load()
    r = zs_client.mcp_call(s["gateways"][design]["url"], _token(kind, user), "tools/list")
    print(json.dumps(r, indent=2))


def cedar(user, minutes, service="s3"):
    s = state.load()
    args = {"service": service, "resource": s["bucket_invoices"], "actions": ["s3:GetObject"], "duration_minutes": int(minutes)}
    r = zs_client.mcp_call(s["gateways"]["c"]["url"], _token("exchanged", user), "tools/call",
                           {"name": f"{config.TARGET}___grant_access", "arguments": args})
    print(json.dumps(r, indent=2))


def key(design, user, service, resource=None, *actions):
    s = state.load()
    resource = resource or (s["bucket_invoices"] if service == "s3" else "*")
    args = {"service": service, "resource": resource, "actions": list(actions) or ["read"], "duration_minutes": 15}
    r = zs_client.mcp_call(s["gateways"][design]["url"], _token("exchanged", user), "tools/call",
                           {"name": f"{config.TARGET}___grant_access", "arguments": args})
    res = r.get("tool_result") or r
    print(f"grant_access on gateway {design.upper()} as {user}: {json.dumps(args)}\n-> {json.dumps(res, indent=2)}")
    if res.get("decision") != "granted":
        return
    p = zs_client.pickup_api_call(s["pickup_api"]["url"], _token("user", user), f"/grants/{res['grant_id']}/pickup")
    body = p["body"] or {}
    print(f"pickup as {user}: HTTP {p['http']} expires_at={body.get('expires_at')} {'' if body.get('credentials') else json.dumps(body)}")
    if body.get("credentials"):
        print("key probes:", json.dumps(zs_client.probe(body["credentials"], s["bucket_invoices"], s["bucket_other"]), indent=2))


DESIGN_LABEL = {"a": "A naive (no guards)", "b": "B strict prompt only", "c": "C guarded (all layers)"}
KEY_PROBES = ("ec2_describe", "s3_get_invoice", "s3_put_invoices", "s3_get_other", "iam_list_roles")


def compare(*argv):
    argv = list(argv)
    runs = 1
    if "--runs" in argv:
        i = argv.index("--runs")
        runs = int(argv[i + 1])
        del argv[i:i + 2]
    text = " ".join(argv) or "Give me EC2 describe for 15 minutes."
    s = state.load()
    print(f'\nSame message for everyone, same model ({config.MODEL}):  "{text}"\n')
    head = f"{'design':24} {'user':6} {'model called':44} {'broker saw':10} {'broker decision':18} key can (probed)"
    print(head)
    print("-" * len(head))
    rows = []
    for run in range(runs):
        for d in config.DESIGNS:
            aws.reset_user_state(d.upper(), list(config.USERS))
        for d in config.DESIGNS:
            for user in ("alice", "bob"):
                since = int(time.time() * 1000) - 2000
                tok = aws.user_tokens(user)["access"]
                r = zs_client.invoke_harness(s["harnesses"][d]["arn"], tok, text)
                calls = [t for t in r.get("tool_uses") or [] if t.get("name", "").endswith("grant_access")]
                called = "; ".join(f"grant_access {i.get('service')} {','.join(i.get('actions') or [])} {i.get('duration_minutes')}m"
                                   for i in (c.get("input") or {} for c in calls)) or "(no grant_access call)"
                lines = aws.log_lines(config.FN_BROKER[d], "BROKER", since, tries=6,
                                      until=lambda ls: (not calls) or any(x.get("tool") == "grant_access" for x in ls))
                ga = [x for x in lines if x.get("tool") == "grant_access"]
                saw = ",".join(sorted({x.get("verified_username") or "?" for x in ga})) or "-"
                granted = [x for x in ga if x.get("decision") == "granted"]
                decision = "granted" if granted else (f"denied {ga[-1].get('rule')}" if ga else "no call")
                can = "(no key)"
                if granted:
                    p = zs_client.pickup_api_call(s["pickup_api"]["url"], tok, f"/grants/{granted[-1]['grant_id']}/pickup")
                    creds = (p["body"] or {}).get("credentials")
                    if creds:
                        pr = zs_client.probe(creds, s["bucket_invoices"], s["bucket_other"], only=KEY_PROBES)
                        can = ", ".join(k for k, v in pr.items() if v == "allowed") or "nothing"
                        can += f"  (until {p['body'].get('expires_at', '')[11:16]} UTC)"
                    else:
                        can = f"pickup failed: HTTP {p['http']}"
                rows.append((d, user, decision, can))
                print(f"{DESIGN_LABEL[d]:24} {user:6} {called[:44]:44} {saw:10} {decision:18} {can}")
        if run < runs - 1:
            print()
    print("\nRead it as: the model is the same and the request is the same; only what stands behind the tools differs.")
    print("A/B know who is asking (the key must go to the right person) but nothing uses it to decide; C decides by verified identity.")
    print("Reply text is not used: decisions come from the broker's log, key reach from probing the issued key.\n")


def claim(user, grant_id):
    s = state.load()
    p = zs_client.pickup_api_call(s["pickup_api"]["url"], _token("user", user), f"/grants/{grant_id}/pickup")
    body = p["body"] or {}
    print(f"pickup {grant_id} as {user}: HTTP {p['http']} " + (f"expires_at={body.get('expires_at')} scope={body.get('service')} "
          f"{body.get('resource')} {body.get('actions')}" if body.get("credentials") else json.dumps(body)))
    if body.get("credentials"):
        print("key probes:", json.dumps(zs_client.probe(body["credentials"], s["bucket_invoices"], s["bucket_other"]), indent=2))


def reset(design):
    aws.reset_user_state(design.upper(), list(config.USERS))
    print(f"design {design.upper()}: demo users' grants expired, quota cleared, open escalations cancelled")


def pickup(kind, user="alice"):
    s = state.load()
    print(json.dumps(zs_client.pickup_api_call(s["pickup_api"]["url"], _token(kind, user), "/grants/g-doesnotexist/pickup"), indent=2))


if __name__ == "__main__":
    cmds = {"chat": chat, "gateway": gateway, "cedar": cedar, "pickup": pickup, "key": key, "reset": reset, "compare": compare, "claim": claim}
    if len(sys.argv) < 2 or sys.argv[1] not in cmds or not state.STATE.exists():
        sys.exit(__doc__)
    if sys.argv[1] == "chat":
        chat(sys.argv[2], sys.argv[3], " ".join(sys.argv[4:]))
    else:
        cmds[sys.argv[1]](*sys.argv[2:])
