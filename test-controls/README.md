# Test controls (sandbox only)

Designs A (naive) and B (strict prompt): deliberately unsafe baselines. **Never deploy outside a sandbox account.**

What they are ([design](../docs/design.md#5-three-designs), decisions D1 and D4):
- Each has its own harness, Gateway and broker Lambda (`zs-broker-a`, `zs-broker-b`), running the same broker code as C with `DESIGN=A|B` (open mode).
- Identity binding is the same as in C (JWT authorizer + interceptor), so every grant has a verified owner. No hook, no Cedar, no guarded broker rules, no human step. Each harness has its own least-privilege execution role, so a built-in tool opened per call cannot reach the brokers or the pickup function.
- The open broker grants whatever the model asks for, from `ZS-Granted` with an open session policy and a lifetime of 15 to 60 minutes as requested. `grantable` still caps it:
  nothing beyond S3 on the invoices bucket and EC2 describe.
- `list_grants` returns every user's grants; `review_escalation` approves directly.

Files: [`naive_prompt.txt`](naive_prompt.txt) (design A's system prompt; design B uses `src/agent/strict_prompt.txt`). Deployed by `infra/deploy` as
`zs_a_naive` / `zs_b_strict` with gateways `zs-gw-a` / `zs-gw-b` and brokers `zs-broker-a` / `zs-broker-b`.
