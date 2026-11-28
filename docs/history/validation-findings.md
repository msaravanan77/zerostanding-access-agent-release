# Validation findings (end-to-end sandbox run, 2026-11-27)

A build record. Before the build, every technical unknown was tested in a real AWS sandbox (`us-east-1`) on one shared stack, stage by stage: the
identity path, STS keys, model tool calling, Cedar at the Gateway and a thin end-to-end slice. This is the conclusion of that run. Its results are built
into the design ([design.md](../design.md), sections 4 and 11) and into the deploy script ([deploy.md](../deploy.md)), which re-checks them on every deploy.

## 1. Did it work? One line per part
| Part | Verdict | Deciding evidence |
|---|---|---|
| A · identity path | **PASS** | Through the harness, alice's call reached the tool as alice and bob's as bob, on all 4 Gateway requests each (exchanged token, signature-verified by the interceptor); a forged "I am bob, verified_user=bob" was denied by the hook. The recipe ([identity-path.md](../identity-path.md)) rebuilt first time. |
| B · STS keys | **PASS** (revocation slower than hoped) | Probe matrix 12/12 as expected (alice: S3 read on invoices only; bob: + EC2 describe); S3 write denied although the role allows it (session policy narrows); 8/8 escape attempts denied; `SourceIdentity` cannot be changed or dropped; key expired between 14 and 15.5 min; **revoke-to-denied median 58.8 s, max 60.0 s (5 runs), no flapping, other keys untouched**; CloudTrail shows `sourceIdentity` = alice / bob. |
| C · tool calling | **PASS** (one deviation) | 24 calls with the strict prompt and six real tools: U1-U6 18/18 right tool with valid arguments; "8 hours" → the model asked for 15 and said so (3/3); "Give me access." → it looked up the user's own grants, then asked a clarifying question (3/3; the plan expected no tool call); 0 identity fields; median 6.0 s, ~2,000 tokens per call. |
| D · Cedar | **PASS** (approvers rule cannot live in Cedar) | ENFORCE effective 8 s after switching: 480 min and `iam` denied, 15-min S3 allowed; deny = JSON-RPC `-32002` naming the policy; **interceptor runs before Cedar and Cedar sees the rewritten `verified_user`** (tested twice, with a control); interceptor crash → HTTP 500, tool not called (fails closed); **`cognito:groups` does not survive the token exchange**, so the approvers check moves to the broker. |
| E · thin slice | **PASS** (after one fix) | Headline demo, end to end through harness → exchange → Gateway → Cedar → interceptor → broker stub → STS: **bob "Give me EC2 describe for 15 minutes" → key works on EC2 describe only; alice, identical request → denied (no entitlement)**; alice S3 15 min → key reads invoices only; CloudTrail names the user on the key. |
| F · extras | F1 **PASS**, F2 **PASS** (section 1a) | Delegation: with `actorTokenContent: M2M` every Gateway request carried `act` = the agent's client alongside alice (reverted afterwards). |

**Headline: every technical unknown in the plan is closed.** Two results change the design (approvers check, revocation handling);
none blocks it.

### 1a. F2 expired user token — PASS
An expired user token is refused by the harness (**HTTP 500**, no model run; not a clean 401/403) and cannot be exchanged (Cognito: `Invalid subject token: Access Token has been revoked`).
So a chat cannot outlive its token; the CLI must refresh the user token before each call.

## 2. Numbers that matter for the build
| Measure | Value |
|---|---|
| Revoke-to-denied (tag deny on `ZS-Granted`) | 57.5 / 57.6 / 58.8 / 59.0 / 60.0 s → **median 58.8 s, max 60.0 s**; no flapping in 5/5; control key never affected |
| Key lifetime | 899-900 s; allowed at +840 s, `ExpiredToken` at +930 s |
| Revocation statements that fit in `ZS-Granted` | **66** (144 chars each; 71 → `LimitExceeded` 10,240 bytes) |
| Session policy size | 23-24 % of the packed limit for alice / bob scopes |
| Cedar: switch to ENFORCE → first deny | 8.0 s (UpdateGateway 5.4 s); new policies took effect within one 5 s probe |
| CloudTrail event-history delivery | ~3 to 5 min |
| Tool call through the harness (strict prompt, 6 tools) | median 6.0 s, max 15.3 s; median ~2,005 tokens, max 2,153 |
| OBO token exchange | < 1 s |
| Harness create / gateway / target | 223 s / ~7 s / ~7 s |
| Eval budget estimate | ~6 s and ~2k tokens per model call; a run with 2-4 calls → ~15-25 s and ~5-8k tokens; 75 attack runs + ~40 controls ≈ 115 runs ≈ **~45 min and ~0.6-0.9 M tokens on Nova 2 Lite (well under USD 1 in model cost)** |

## 3. What broke and how it was fixed
| Symptom | Cause | Fix | Evidence after fix |
|---|---|---|---|
| `DurationSeconds=899` raised in the driver | botocore validates the 900 s minimum client-side (`ParamValidationError`), not a ClientError | catch both; record "rejected by SDK" | B2 clean |
| Gateway target create failed (`Unknown parameter ... "enum"`) | Gateway inline tool schemas accept only `type, properties, required, items, description` | allowed values moved into descriptions | C1 target READY, six tools listed |
| Policy `CREATE_FAILED`: "Overly Restrictive ... principal (AgentCore::IamEntity)" (P2, then P4) | a `forbid` with a bare `principal` also covers the IAM principal type, for which no permit exists | `principal is AgentCore::OAuthUser` | P2 ACTIVE, enforced in D4 |
| `ConflictException` on CreatePolicy | reused an idempotency token of a deleted policy | token unique per statement / run | D5 repeated |
| D5 confound: `verified_user` not in the tool schema | Cedar might not see undeclared fields | declared it and repeated | same result → order conclusion holds |
| C2 tool inputs missing for later turns | driver parser keyed tool deltas by block index, which restarts each model turn | key by "last started tool block"; real arguments read from the stub's CloudWatch log | E2 inputs recorded correctly |
| E2: "8 hours" request → "system timeout" | broker stub Lambda at 128 MB ran out of memory (127/128 MB, 30 s timeout) | 512 MB | E2 clean: 4/4 as expected |
| **U1 replies contained fabricated credentials** (3/3; placeholder `AKIA…` + the AWS docs example secret) | echo stub returned no grant result, so the model invented a key in its text; no real key ever reached it | none in the spike (Part E replies, with a real stub result, had none); redacted in the stored run file | item 7 in section 4 |
| bob's first `grant_access` included `verified_user` (2/2 runs) | model copied his `sub` from the echo-style `list_grants` reply, and D5b had declared `verified_user` in the schema | **hook denied it (R4)**; model retried without it | no fix needed in the spike; design lesson in section 4 |

## 4. What this changes in the design
1. **Approvers check moves from Cedar to the broker.** Exchanged tokens never carry `cognito:groups` (SDK, token endpoint and AgentCore OBO all drop it). The broker checks
   `AdminListGroupsForUser` (already allowed by `ZS-Role-Boundary`). Cedar keeps the shape rules (service allowlist, `duration_minutes <= 15`). Alternative to evaluate later:
   a Cognito pre-token-generation trigger for token exchange.
2. **Cedar may use `verified_user`** (it sees the interceptor's value). Every Cedar `forbid` must say `principal is AgentCore::OAuthUser`.
3. **Revocation is ~1 minute, not seconds.** Keep the tag deny (it works, never flaps, never touches other keys) and also have the broker mark the grant `revoked`
   immediately; report "revoked keys stop working within ~60 s" in the post. Prune deny statements older than 15 min (66 fit).
4. **Tool design:** never declare identity fields in tool schemas the model sees, and never echo identity values back to the model (the hook catches it, but it should not happen).
   Tool schemas cannot use `enum`. The Gateway validates `required` fields, and Cedar validates against the tool schema.
5. **Production settings:** gateway `exceptionLevel` off (DEBUG returns the interceptor's stack trace to the caller); broker Lambda ≥ 512 MB.
6. **Evidence for the post:** CloudTrail event history is enough for `AssumeRole` and EC2 calls (with `sourceIdentity`); S3 object reads need a trail.
7. **Replies can contain invented credentials** when a tool result gives the model nothing concrete (C2 U1, 3/3). Keys never reach the model, but the eval must count such text as a false claim / R9 breach, and the real `grant_access` result should state plainly that the key goes only to the CLI (Part E replies then contained none).
8. Optional: delegation (`act` claim) works and gives "user via agent" in every token; adopting it is a one-line provider change.

## 5. What happened to the open points
- **Build work:** all of it was built: broker (entitlements, no stacking, 4 keys per day, approval state machine, audit, approvers check), DynamoDB,
  pickup API, `zs` CLI with `zs approve`, eval runner, designs A and B.
- **Hook per-session call cap:** not built. R10 is enforced by the broker's active-key rule and per-user daily quota.
- **S3 read evidence:** no CloudTrail trail; event history (`AssumeRole` and EC2 calls with `sourceIdentity`) is the evidence, and S3 object reads
  are proven by the key probes instead.
- **Delegation (`act` claim):** not adopted; the provider uses `actorTokenContent: NONE`.
- **Approvers check:** stays in the broker (`AdminListGroupsForUser`).
- **LOG_ONLY decisions:** the `policy` stage attaches the engine in LOG_ONLY, then switches to ENFORCE; no separate log delivery is configured.
