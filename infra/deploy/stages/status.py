"""status (read-only): what exists for this stack right now, and the endpoints a user or the eval runner needs."""
import aws
import config
import state
from stages import inventory


def run(st):
    found = inventory.existing()
    s = state.load()
    expected = {"cognito_pool": 1, "credential_provider": 1, "buckets": 2, "tables": len(config.TABLES), "roles": len(config.ROLES),
                "functions": len(config.FUNCTIONS), "gateways": 3, "policy_engine": 1, "http_api": 1, "harnesses": 3}
    for k, n in expected.items():
        aws.log(f"  {k:22s} {len(found[k])}/{n}  {', '.join(map(str, found[k]))}")
    for k in ("workload_identities", "agent_runtimes", "agentcore_log_groups", "lambda_log_groups"):
        aws.log(f"  {k:22s} {len(found[k])}  {', '.join(map(str, found[k]))[:300]}")
    st.R["existing"] = found
    st.R["complete"] = all(len(found[k]) == n for k, n in expected.items())
    aws.log(f"  stack {'COMPLETE' if st.R['complete'] else 'INCOMPLETE'}")
    if s.get("harnesses"):
        for d, h in s["harnesses"].items():
            aws.log(f"  harness {d.upper()}: {h.get('arn', h.get('id'))}")
    if s.get("pickup_api"):
        aws.log(f"  pickup API: {s['pickup_api']['url']}")
    aws.log(f"  state: {state.STATE}   secrets: {state.SECRETS} (mode 600)")
