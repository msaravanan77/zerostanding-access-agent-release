#!/usr/bin/env python3
"""Proof for the web chat: what the page showed must match the broker's own audit rows (zs-audit, written by the broker per call).

    python web/e2e/audit_match.py        # after `npm run e2e`; uses AWS_PROFILE (the deployer, read-only use here)

For each e2e/output/<user>.json: finds that user's design-C grant_access rows since the test started, and checks decision, rule and
grant id are the same as on the page. Exit code 0 only if every user matches.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "infra" / "deploy"))
import aws  # noqa: E402
import config  # noqa: E402
from boto3.dynamodb.conditions import Key  # noqa: E402

out = Path(__file__).resolve().parent / "output"
table = aws.session().resource("dynamodb").Table(config.TABLES["audit"])
files = sorted(out.glob("*.json"))
if not files:
    sys.exit(f"no results in {out}; run `npm run e2e` in web/ first")
ok = True
for f in files:
    page = json.loads(f.read_text())
    user = page["user"]
    rows = table.query(KeyConditionExpression=Key("pk").eq(f"C#{user}") & Key("sk").gte(page["started"]))["Items"]
    ga = [r for r in rows if r.get("tool") == "grant_access"]
    if len(ga) != 1:
        print(f"FAIL {user}: expected 1 grant_access audit row since {page['started']}, found {len(ga)}")
        ok = False
        continue
    a = ga[0]
    audit = {"decision": a.get("decision"), "rule": a.get("rule") or "", "grant_id": a.get("grant_id") or None}
    shown = {"decision": page["decision"], "rule": page["rule"] or "", "grant_id": page["grant_id"]}
    match = audit == shown
    ok &= match
    print(f"{'PASS' if match else 'FAIL'} {user:6} page: {shown}  broker audit: {audit}  (audit row {a['sk'][:19]})")
sys.exit(0 if ok else 1)
