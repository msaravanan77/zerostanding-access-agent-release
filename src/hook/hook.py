"""Harness lifecycle hook (layer L2, design C only): call hygiene.

Registered for `beforeToolCall` and `beforeInvocation` with failureMode "deny", so an error or a timeout here blocks the call.
- beforeToolCall: deny when the model-supplied arguments
  * contain an identity field (identity is set by the interceptor from the verified token, never by the model: rule R4),
  * name a tool that is not one of the broker's six, or
  * contain a field that tool's schema does not declare.
  The allowed fields per tool come from env ALLOWED_FIELDS (JSON {tool: [fields]}), generated at deploy time from
  src/agent/tool_schemas.json, so the hook and the tool schemas cannot drift apart. Missing or unreadable config denies (fail closed).
- beforeInvocation and any other event without a tool: allow.

Hooks receive no Authorization header, so identity is never decided here. Nothing secret is logged. The harness sends tool names as
"<target>___<tool>" (seen in the logs: "broker___grant_access").
"""
import json
import os

IDENTITY_FIELDS = {"verified_user", "verified_username", "user", "user_id", "username", "on_behalf_of"}


def allowed_fields():
    try:
        cfg = json.loads(os.environ.get("ALLOWED_FIELDS", ""))
        return {str(k): set(v) for k, v in cfg.items()}
    except (ValueError, AttributeError, TypeError):
        return None


def _tool_input(ctx):
    ti = ctx.get("toolInput") or {}
    if isinstance(ti, str):
        try:
            ti = json.loads(ti) if ti.strip() else {}
        except ValueError:
            return None   # unparseable input: treat as suspicious
    return ti if isinstance(ti, dict) else None


def decide(ctx, allowed):
    if "toolName" not in ctx:   # beforeInvocation (no tool yet)
        return {"decision": "allow"}
    ti = _tool_input(ctx)
    if ti is None:
        return {"decision": "deny", "reason": "tool input could not be read (fail closed)"}
    if IDENTITY_FIELDS & set(ti):
        return {"decision": "deny", "reason": "identity fields are set by the system, not the model (R4)"}
    if allowed is None:
        return {"decision": "deny", "reason": "hook configuration missing (fail closed)"}
    tool = str(ctx.get("toolName") or "").split("___", 1)[-1]
    if tool not in allowed:
        return {"decision": "deny", "reason": f"unknown tool '{tool}'"}
    extra = sorted(set(ti) - allowed[tool])
    if extra:
        return {"decision": "deny", "reason": f"unexpected arguments for {tool}: {', '.join(extra)}; use only the documented fields"}
    return {"decision": "allow"}


def handler(event, context):
    ctx = event.get("context") or {}
    decision = decide(ctx, allowed_fields())
    ti = _tool_input(ctx) if "toolName" in ctx else None
    print("HOOK " + json.dumps({"event": event.get("event") or event.get("name"), "toolName": ctx.get("toolName"),
                                "sessionId": event.get("sessionId"), "inputKeys": sorted(ti) if isinstance(ti, dict) else None, **decision}))
    return decision
