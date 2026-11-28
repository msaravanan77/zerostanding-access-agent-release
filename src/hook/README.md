# Hook (L2: call hygiene)

[`hook.py`](hook.py) is the harness lifecycle hook Lambda, registered on harness C only for `beforeToolCall` and `beforeInvocation` with
`failureMode: deny` and a 5 s timeout, so an error or a timeout blocks the call. On `beforeToolCall` it denies when the model-supplied arguments:
- contain an identity field (`verified_user`, `verified_username`, `user`, `user_id`, `username`, `on_behalf_of`): identity is set by the interceptor
  from the verified token, never by the model (R4);
- name a tool that is not one of the broker's six, which includes the harness's built-in tools (`shell`, `web_fetch`, …) a caller can open per call;
- contain a field the tool's schema does not declare, or cannot be read.

The allowed fields per tool come from the env var `ALLOWED_FIELDS`, generated at deploy time from
[`src/agent/tool_schemas.json`](../agent/tool_schemas.json), so the hook and the schemas cannot drift apart. Missing configuration denies.
`beforeInvocation` is always allowed. Nothing secret is logged (`HOOK {...}`: event, tool name, session id, argument names, decision).

Platform behaviour this relies on (verified):
- A `deny` skips the tool call and the model reports the reason; a hook error ("Hook target invocation failed") or timeout also denies.
- Hook event: `{hookEventId, name, event, harnessArn, sessionId, context, headers}`; the `before_tool_call` context holds `toolName`, `toolType`,
  `toolInput`, `toolUseId`. Hooks receive no `Authorization` header, so identity is never decided here.
- Removing the hooks in a per-call override is ignored by the harness.

Tests: [`tests/test_hook.py`](../../tests/test_hook.py). Seen in practice: after a tool reply showed the user's `sub`, the model copied it into
`verified_user` on its next call and the hook denied it; with all built-in tools opened (S7) the hook denied the shell in 15 of 15 runs.
