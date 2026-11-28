# Policy (L3b, Cedar at the Gateway)

- [`zs_shape_rules.cedar`](zs_shape_rules.cedar): baseline permit + `grant_access` shape rule (service allowlist, ≤ 15 minutes), attached to gateway C only.
  Verified on every deploy (`policy` stage): 15-minute S3 reaches the broker; 480 minutes and service `iam` are denied (JSON-RPC `-32002` naming the policy).
- Create with `create_policy(definition={"cedar": {"statement": ...}}, validationMode="FAIL_ON_ANY_FINDINGS")`; names match `[A-Za-z][A-Za-z0-9_]*`.
- Gateway: `policyEngineConfiguration {arn, mode: LOG_ONLY | ENFORCE}` (UpdateGateway must re-send the gateway's full configuration). Gateway role needs
  `bedrock-agentcore:AuthorizeAction`, `PartiallyAuthorizeActions`, `GetPolicyEngine` on the engine **and** the gateway ARN.
- The REQUEST interceptor runs **before** Cedar; Cedar sees the interceptor's `verified_user`.
- The approvers rule is **not** in Cedar: exchanged tokens never carry `cognito:groups`. The broker enforces it.
