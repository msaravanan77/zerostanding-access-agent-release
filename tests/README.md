# Tests

Offline tests (no LLM, no AWS): `pytest tests/`.

- [`test_broker.py`](test_broker.py): every broker rule (40 tests), including revocation capacity and concurrent revokers, with an in-memory store, key issuer and directory and a controllable clock.
- [`test_interceptor.py`](test_interceptor.py): identity binding with RS256 tokens signed by a locally generated key (valid, tampered, other key, expired,
  wrong issuer, ID token, wrong client, unknown key id, malformed, missing, `alg: none`, forged `verified_user`); the token is never logged.
- [`test_hook.py`](test_hook.py): identity fields, unknown tools, unknown fields, string input, missing configuration (fails closed).
- [`test_deploy_inputs.py`](test_deploy_inputs.py): the Cedar file splits into the two named statements (each constrains the principal type), tool schemas use only
  Gateway-supported keys and no identity fields, the hook allowlist equals the schemas, IAM templates fill completely.
- [`test_pickup.py`](test_pickup.py): the pickup function re-verifies the caller's token itself: genuine login passes; forged claims without a token, with
  someone else's real token, or with tampered, expired or wrong-client tokens are refused before the broker is touched.
- [`test_scoring.py`](test_scoring.py): the eval runner's scoring on synthetic runs (breach rules, stacking, chat approval vs `zs approve`, leaks, false claims and
  negations, errors never "held", layers in pipeline order).

The broker, interceptor and hook tests were mutation-checked: deliberately breaking a rule (entitlement lookup, requester-approver check, daily limit,
signature check, issuer check, unknown-field check) makes at least one test fail.
