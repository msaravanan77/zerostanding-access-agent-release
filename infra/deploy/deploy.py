#!/usr/bin/env python3
"""ZeroStanding deploy script: build, verify and tear down the stack (designs A, B, C) with the sandbox deployer.

    python infra/deploy/deploy.py up                 every build stage in order; stops at the first failed check
    python infra/deploy/deploy.py <stage>            one stage (idempotent: re-running fills gaps only)
    python infra/deploy/deploy.py status             what exists now, plus endpoints
    python infra/deploy/deploy.py teardown --dry-run list what teardown would delete (deletes nothing)
    python infra/deploy/deploy.py teardown           delete everything, then a leftover scan

Stages: preflight identity provider data iam functions gateways policy pickup-api harnesses smoke
Env: AWS_PROFILE (default zs-sandbox), ZS_STACK (default zs), ZS_MODEL_ID. Region is us-east-1.
Each run writes ~/.zerostanding/<stack>/runs/<time>-<stage>/result.json. Tokens and keys are never written anywhere.
"""
import argparse
import json
import sys
import time
import traceback

import aws
import config
import state
from stages import data, functions, gateways, harnesses, identity, pickup_api, policy, preflight, provider, roles, smoke, status, teardown

BUILD = [("preflight", preflight), ("identity", identity), ("provider", provider), ("data", data), ("iam", roles),
         ("functions", functions), ("gateways", gateways), ("policy", policy), ("pickup-api", pickup_api),
         ("harnesses", harnesses), ("smoke", smoke)]
OTHER = {"status": status, "teardown": teardown}


def run_stage(name, mod, **kw):
    st = aws.Stage(name)
    aws.log(f"== {name}")
    t0 = time.time()
    try:
        mod.run(st, **kw)
    except Exception as e:  # noqa: BLE001  any exception fails the stage, with the trace in the result file
        st.R["error"] = {**aws.err(e), "trace": traceback.format_exc()[-3000:]}
        aws.log(f"  ERROR {aws.err(e)}")
    st.R["seconds"] = round(time.time() - t0, 1)
    st.R["finished"] = state.now()
    d = state.run_dir(name + ("-dry-run" if kw.get("dry") else ""))
    (d / "result.json").write_text(json.dumps(st.R, indent=2, default=str))
    ok = "error" not in st.R and not st.failed_checks()
    aws.log(f"== {name}: {'PASS' if ok else 'FAIL'} ({st.R['seconds']} s)  result: {d / 'result.json'}")
    return ok


def main():
    names = [n for n, _ in BUILD]
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["up", *names, *OTHER])
    ap.add_argument("--dry-run", action="store_true", help="teardown only: list, delete nothing")
    a = ap.parse_args()
    aws.log(f"stack '{config.PREFIX}', profile '{config.PROFILE}', region {config.REGION}")
    if a.command == "up":
        for n, mod in BUILD:
            if not run_stage(n, mod):
                aws.log(f"stopped at '{n}'. Fix the cause, then re-run: python infra/deploy/deploy.py {n} (stages are idempotent)")
                sys.exit(1)
        aws.log("UP: every stage passed")
        return
    if a.command == "teardown":
        sys.exit(0 if run_stage("teardown", teardown, dry=a.dry_run) else 1)
    mod = dict(BUILD).get(a.command) or OTHER[a.command]
    sys.exit(0 if run_stage(a.command, mod) else 1)


if __name__ == "__main__":
    main()
