"""teardown [--dry-run]: delete the stack in reverse dependency order, then prove nothing is left.

What is deleted is discovered live by the exact names in config (inventory.py), so a partial deploy or a lost state file is handled.
A name-prefix match is never used as a deletion list. Asynchronous deletes (harnesses, gateway targets, gateways, Cedar policies, the
policy engine, tables) are awaited before the next step that depends on them.
Order: harnesses -> gateway targets -> gateways -> Cedar policies -> policy engine -> credential provider (and its managed secret) ->
AgentCore side resources -> HTTP API -> Lambdas + log groups -> roles (inline policies first) -> buckets (emptied) -> tables ->
Cognito domain -> user pool -> leftover scan. Secrets are removed only when the scan is clean.
"""
import time
from datetime import datetime

import aws
import config
import state
from stages import inventory


class Plan:
    def __init__(self, dry):
        self.dry, self.steps, self.errors = dry, [], []

    def do(self, label, fn):
        self.steps.append(label)
        if self.dry:
            aws.log(f"  [dry-run] would {label}")
            return True
        try:
            fn()
            aws.log(f"  {label}")
            return True
        except aws.ClientError as e:
            if aws.code(e) in ("ResourceNotFoundException", "NoSuchEntity", "NotFoundException", "NoSuchBucket"):
                aws.log(f"  {label}: already gone")
                return True
            self.errors.append({"step": label, **aws.err(e)})
            aws.log(f"  FAILED {label}: {aws.err(e)}")
            return False

    def wait(self, label, fn, ok, timeout=600, every=10):
        if self.dry:
            return
        try:
            aws.wait(fn, ok, (), label, timeout, every)
        except (TimeoutError, RuntimeError) as e:
            self.errors.append({"step": f"wait: {label}", "error": str(e)})
            aws.log(f"  FAILED waiting for {label}: {e}")


def run(st, dry=False):
    cp = aws.client("bedrock-agentcore-control")
    P = Plan(dry)
    st.R["dry_run"] = dry

    # 1. harnesses (they reference gateways, the provider and the hook)
    hs = inventory.harnesses()
    for h in hs:
        P.do(f"delete harness {h['harnessName']} ({h['harnessId']})", lambda h=h: cp.delete_harness(harnessId=h["harnessId"]))
    if hs:
        P.wait("harnesses deleted", lambda: len(inventory.harnesses()), {0}, timeout=900, every=15)

    # 2-3. gateway targets, then gateways (remember ids for their log groups)
    gws = inventory.gateways()
    gateway_ids = [g["gatewayId"] for g in gws]
    for g in gws:
        gid = g["gatewayId"]
        targets = cp.list_gateway_targets(gatewayIdentifier=gid).get("items", [])
        for t in targets:
            P.do(f"delete target {t.get('name')} on {g['name']}", lambda t=t, gid=gid: cp.delete_gateway_target(gatewayIdentifier=gid, targetId=t["targetId"]))
        if targets:
            P.wait(f"targets of {g['name']} deleted", lambda gid=gid: len(cp.list_gateway_targets(gatewayIdentifier=gid).get("items", [])), {0}, 300, 5)
        P.do(f"delete gateway {g['name']} ({gid})", lambda gid=gid: cp.delete_gateway(gatewayIdentifier=gid))
    if gws:
        P.wait("gateways deleted", lambda: len(inventory.gateways()), {0}, 300, 5)

    # 4-5. Cedar policies (deletion is asynchronous; the engine refuses deletion while policies remain), then the engine
    for pe in inventory.policy_engines():
        peid = pe["policyEngineId"]
        pols = cp.list_policies(policyEngineId=peid).get("policies", [])
        for pol in pols:
            P.do(f"delete Cedar policy {pol.get('name')}", lambda pol=pol, peid=peid: cp.delete_policy(policyEngineId=peid, policyId=pol["policyId"]))
        if pols:
            P.wait("Cedar policies deleted", lambda peid=peid: len(cp.list_policies(policyEngineId=peid).get("policies", [])), {0}, 300, 5)
        P.do(f"delete policy engine {pe['name']} ({peid})", lambda peid=peid: cp.delete_policy_engine(policyEngineId=peid))
    if not dry and inventory.policy_engines():
        P.wait("policy engine deleted", lambda: len(inventory.policy_engines()), {0}, 300, 5)

    # 6. credential provider (deletes the client secret it stored in Secrets Manager)
    for c in inventory.providers():
        P.do(f"delete credential provider {c['name']} (and its managed secret)", lambda c=c: cp.delete_oauth2_credential_provider(name=c["name"]))

    # 7. AgentCore side resources that outlive their harness or gateway. AgentCore may still be removing them on its own after the
    #    harness/gateway delete; give it up to 5 minutes (a soft wait, not an error), then delete only what is left.
    if not dry and (hs or gws):
        t0 = time.time()
        while time.time() - t0 < 300:
            side = inventory.side_resources(gateway_ids)
            if not side["agent_runtimes"] and not side["workload_identities"]:
                break
            time.sleep(15)
    side = inventory.side_resources(gateway_ids)
    for w in side["workload_identities"]:
        P.do(f"delete workload identity {w}", lambda w=w: cp.delete_workload_identity(name=w))
    for name, rid in side["agent_runtimes"]:
        P.do(f"delete agent runtime {name} ({rid})", lambda rid=rid: cp.delete_agent_runtime(agentRuntimeId=rid))
    if side["agent_runtimes"] or side["workload_identities"]:
        P.wait("AgentCore side resources deleted",
               lambda: sum(len(inventory.side_resources(gateway_ids)[k]) for k in ("agent_runtimes", "workload_identities")), {0}, 600, 15)

    # 8. pickup HTTP API (routes, integration, authorizer and stage go with it)
    gw2 = aws.client("apigatewayv2")
    for a in inventory.http_apis():
        P.do(f"delete HTTP API {a['Name']} ({a['ApiId']})", lambda a=a: gw2.delete_api(ApiId=a["ApiId"]))

    # 9. Lambdas and every log group of ours
    lam, logs = aws.client("lambda"), aws.client("logs")
    for f in inventory.functions():
        P.do(f"delete lambda {f}", lambda f=f: lam.delete_function(FunctionName=f))
    side = inventory.side_resources(gateway_ids)
    for g in side["lambda_log_groups"] + side["agentcore_log_groups"]:
        P.do(f"delete log group {g}", lambda g=g: logs.delete_log_group(logGroupName=g))

    # 10. roles (inline policies first, then any attached policies)
    iam = aws.client("iam")
    for r in inventory.roles():
        def drop(r=r):
            for pn in iam.list_role_policies(RoleName=r)["PolicyNames"]:
                iam.delete_role_policy(RoleName=r, PolicyName=pn)
            for ap in iam.list_attached_role_policies(RoleName=r)["AttachedPolicies"]:
                iam.detach_role_policy(RoleName=r, PolicyArn=ap["PolicyArn"])
            iam.delete_role(RoleName=r)
        P.do(f"delete role {r} (inline policies first)", drop)

    # 11. buckets (emptied first; not versioned)
    s3 = aws.client("s3")
    for b in inventory.buckets():
        def empty_and_delete(b=b):
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=b):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    s3.delete_objects(Bucket=b, Delete={"Objects": keys, "Quiet": True})
            s3.delete_bucket(Bucket=b)
        P.do(f"empty and delete bucket {b}", empty_and_delete)

    # 12. tables
    ddb = aws.client("dynamodb")
    tabs = inventory.tables()
    for t in tabs:
        P.do(f"delete table {t}", lambda t=t: ddb.delete_table(TableName=t))
    if tabs:
        P.wait("tables deleted", lambda: len(inventory.tables()), {0}, 300, 5)

    # 13-14. Cognito domain, then the pool
    cog = aws.client("cognito-idp")
    pid = inventory.pool_id()
    if pid:
        dom = cog.describe_user_pool(UserPoolId=pid)["UserPool"].get("Domain")
        if dom:
            P.do(f"delete Cognito domain {dom}", lambda: cog.delete_user_pool_domain(Domain=dom, UserPoolId=pid))
        P.do(f"delete user pool {config.POOL} ({pid})", lambda: cog.delete_user_pool(UserPoolId=pid))

    st.R["plan"] = P.steps
    st.R["errors"] = P.errors
    st.check("every delete step succeeded" if not dry else "dry run listed the plan", not P.errors, P.errors, [])
    if dry:
        aws.log(f"  DRY RUN: {len(P.steps)} actions listed, nothing deleted")
        return

    # 15. leftover scan: nothing of this stack may remain
    left = {k: v for k, v in inventory.existing().items() if v}
    st.R["leftovers"] = left
    st.check("leftover scan is empty", not left, left, {})
    if not left:
        if state.SECRETS.exists():
            state.SECRETS.unlink()
        if state.STATE.exists():
            state.STATE.rename(state.STATE.with_name(f"state.torn-down-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"))
        aws.log("  stack removed; local secrets deleted; state archived")
