# IAM (L5: what the key can touch)

Templates for `ZS-Granted`, the only role keys are issued from. `${ACCOUNT_ID}`, `${BROKER_ROLE}` and `${INVOICES_BUCKET}` are filled in by
`infra/deploy` (stage `iam`), which also attaches `ZS-Role-Boundary` as the permissions boundary and sets `MaxSessionDuration` to 3600 s.

| File | Role policy | Notes |
|---|---|---|
| [`zs-granted-trust.json`](zs-granted-trust.json) | trust | only the broker role; `AssumeRole` + `TagSession` + `SetSourceIdentity` (all three are required) |
| [`zs-granted-grantable.json`](zs-granted-grantable.json) | inline `grantable` | the **maximum** anyone can be granted; each key is narrowed further by its session policy |
| [`zs-granted-revocations.json`](zs-granted-revocations.json) | inline `zs-revocations` | starts as a placeholder; the broker rewrites it with one `Deny *` statement per 5-minute expiry window listing the revoked `zs_grant_id`s. Written only when missing, so a re-deploy never un-revokes a live key |

All three designs issue keys from this one role (decision D1): the boundary lets broker roles assume only `ZS-Granted`. Design C narrows each key
to the exact granted scope and 900 s; the open broker of designs A/B uses whatever the model asked for and 15 to 60 minutes, so `grantable` is the
ceiling for A/B.

Verified behaviour (validation run, and on every deploy where a check covers it):
- Key = `AssumeRole(RoleArn=ZS-Granted, Policy=<session policy for exactly the granted scope>, DurationSeconds=900, SourceIdentity=<username>, Tags=[zs_grant_id])`.
  Lifetime 900 s (899 is rejected by the SDK; more than `MaxSessionDuration` by AWS). A session policy uses about a quarter of the packed limit.
- The session policy narrows the key below `grantable` (S3 write denied although `grantable` allows it).
- The key cannot edit or read `ZS-Granted`'s policies, re-mint itself (denied on `sts:SetSourceIdentity`), change its `SourceIdentity`
  ("already set"), or assume the broker role.
- Revocation: a deny on the key's `zs_grant_id` tag stops exactly that key (7-15 s on the deployed stack, about 60 s in the validation run; no
  flapping); other keys are untouched. About 470 revoked keys fit in the role's 10,240-byte inline-policy budget.
- CloudTrail event history: `AssumeRole` and the key's management calls carry `sourceIdentity` = the user and the `zs_grant_id` tag (about 3-5 min delay).

The harness execution roles (`zs-harness-role-a|b|c`, one per design, least privilege) and the other execution roles are defined in code:
[`infra/deploy/stages/roles.py`](../../infra/deploy/stages/roles.py).
