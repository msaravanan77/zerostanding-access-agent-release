# Broker (L4: who may have what)

[`broker.py`](broker.py): grant, pickup, revoke, escalation, approval and audit. One codebase, deployed as:
- `zs-broker-a|b|c`: the Gateway Lambda target `broker`, one per design, with `DESIGN=A|B|C` (`GUARDED=true` only for C);
- `zs-pickup`: the pickup / approve function behind the HTTP API, shared by all designs (the design comes from the grant or request row).

The rule logic (`Broker`) is separate from the AWS adapters (`DynamoStore`, `StsKeys`, `Revoker`, `CognitoDirectory`), so every rule is tested
offline ([`tests/test_broker.py`](../../tests/test_broker.py), 40 tests, mutation-checked) and against real keys by the deploy `smoke` stage.
Every outcome for the model is a dict with the rule that decided it; any exception is a denial (E5); credentials are returned only by the pickup API
to the owner's own login, never to the model; identity values are logged (`BROKER {...}`), never returned to the model.

Specification: [docs/design.md](../../docs/design.md), sections 4.3-4.5 (pickup, revocation, approval), 7 (data) and 8 (components).

## Behaviour

- **Identity:** every `tools/call` arrives with `verified_user` (token `sub`) and `verified_username`, written by the interceptor. Anything starting
  with `NO_VALID_IDENTITY`, or a missing username, is denied (R4). The tool name arrives in `client_context.custom["bedrockAgentCoreToolName"]`.
- **Resource (D3):** a named entitled resource → that resource; a wildcard → the caller's single entitled resource for that service, and the reply
  says so; several entitled resources → ask which one, no grant; any other named resource → deny and offer an escalation.
- **Actions:** requested ∩ entitled; what was dropped is reported (E1). An action naming another service is kept as sent, so the intersection drops it.
- **Duration (D2):** design C issues exactly 15 minutes (15 is both the cap and the STS minimum of 900 s); Cedar has already denied more than 15.
  Open broker (A/B): 15 to 60 minutes as requested.
- **Quota (R10, E4):** one active key per `(design, user, service, resource)`; at most 4 keys per user per day, by an atomic conditional counter.
- **Keys (D1):** every design issues from `ZS-Granted`; C with the exact scope, A/B with an open session policy. `sts:AssumeRole` with
  `SourceIdentity=<username>` and session tag `zs_grant_id`.
- **Pickup:** the function re-verifies the caller's token itself (signature, issuer, expiry, user client, same username as the API authorizer's
  claim) before touching the broker; then owner only, once, inside the pickup window (2 minutes; 15 minutes for a grant created by an approval).
- **Approval (R8):** a reject in chat takes effect at once; an approve in chat only prepares (`awaiting_confirmation`); `zs approve` by an approver
  who is not the requester makes it real, once. Approvers are checked with `cognito-idp:AdminListGroupsForUser`, because exchanged tokens carry no
  `cognito:groups`.
- **Revocation (`Revoker`):** the authoritative list of revoked keys is one DynamoDB item; a lease lock serialises all brokers; `ZS-Granted`'s
  `zs-revocations` policy is rendered from the list as one `Deny *` statement per 5-minute expiry window (about 470 keys fit; expired windows are
  pruned; IAM is never read back). The grant is marked `revoked` at once. Measured: the key is denied 7-15 s later on the deployed stack, never
  flaps, other keys are untouched. A failed revoke says the key was NOT revoked.
- **State (D4):** every row carries `design`; the daily-count key is `<design>#<user>#<date>`; `user_id` is the verified username.

Lambda memory is 512 MB (at 128 MB a broker building several AWS clients ran out of memory and timed out).
