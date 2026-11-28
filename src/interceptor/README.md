# Interceptor (L3a: identity binding)

[`interceptor.py`](interceptor.py) is the Gateway REQUEST interceptor Lambda (no dependencies, Python 3.12 runtime), attached to all three gateways.
On every Gateway request it verifies the bearer token and, on `tools/call`, overwrites `verified_user` (the token's `sub`) and `verified_username`
in the tool arguments. A forged `verified_user` from the model is always overwritten.

- Verification: RS256 signature against the pool's JWKS (keys cached per Lambda instance, re-fetched for an unseen `kid`), `iss`, `exp`,
  `token_use = access`, and `client_id` in `ALLOWED_CLIENTS` or `aud` in `ALLOWED_AUD`.
- An invalid token is not rejected here: the interceptor writes `NO_VALID_IDENTITY:<reason>` and the broker denies (R4). An interceptor **error**
  fails closed: the Gateway answers HTTP 500 and the tool is not called.
- Env: `ISSUER`, `ALLOWED_CLIENTS` (the exchange client), `ALLOWED_AUD` (the resource server id).
- Gateway: `interceptionPoints: ["REQUEST"]`, `inputConfiguration: {"passRequestHeaders": true}`; the Lambda needs a resource policy for
  `bedrock-agentcore.amazonaws.com`. The interceptor runs before Cedar, and Cedar sees the rewritten `verified_user`.
- The same verifier is packaged into the pickup function, which re-verifies the caller's own token (with `ALLOWED_CLIENTS` = the user client).
- Never logs a token: `INTERCEPTOR_INFO {...}` holds header names, the verification result and a few claims.

Verified on every deploy (`functions` stage): an exchanged token binds the user; the user's own token, an ID token, a tampered token and no token
give `NO_VALID_IDENTITY:<reason>`. Offline tests with locally signed tokens: [`tests/test_interceptor.py`](../../tests/test_interceptor.py).
How the exchanged token is produced: [docs/identity-path.md](../../docs/identity-path.md).
