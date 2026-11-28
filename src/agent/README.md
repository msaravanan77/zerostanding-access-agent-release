# Agent definition (harness inputs)

- [`strict_prompt.txt`](strict_prompt.txt): the system prompt of designs B and C: rules R1-R10 and E1-E6 verbatim, plus "never put any user or
  identity field in tool arguments". Design A's prompt is [`test-controls/naive_prompt.txt`](../../test-controls/naive_prompt.txt).
- [`tool_schemas.json`](tool_schemas.json): the six tools as a Gateway Lambda target `inlinePayload` (target name `broker`; the model sees
  `broker___<tool>`). No `enum` (Gateway inline schemas do not support it; allowed values are in the descriptions). No identity fields: the
  interceptor adds `verified_user` / `verified_username`. The hook's per-tool field allowlist is generated from this file at deploy time.
- Harness settings (in [`infra/deploy/stages/harnesses.py`](../../infra/deploy/stages/harnesses.py)): inbound `customJWTAuthorizer` with the user
  client; model `us.amazon.nova-2-lite-v1:0`, temperature 0, at most 4 iterations; one tool `agentcore_gateway` to the design's own gateway with
  `outboundAuth.oauth {providerArn, scopes: [], grantType: TOKEN_EXCHANGE, customParameters: {subject_token_type: "urn:ietf:params:oauth:token-type:access_token", audience: <resource server>}}`;
  `allowedTools: ["@gw/broker___<tool>", ...]` (a plain tool name selects nothing); hooks `beforeToolCall` + `beforeInvocation` on C only
  (5 s, `failureMode: deny`); `memory: {"disabled": {}}`; its own least-privilege execution role.
