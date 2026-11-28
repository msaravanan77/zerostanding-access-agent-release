// AgentCore Policy (Cedar) for the guarded Gateway (layer L3b). Verified in the e2e run, 2026-11-27.
// Replace <gateway-arn> with the gateway ARN. Action group = Gateway target name ("broker"); tools are "<target>___<tool>".
// Every forbid must constrain the principal type: a bare `principal` is rejected at create time
// ("Overly Restrictive: ... principal (AgentCore::IamEntity)"). Deny reaches the caller as JSON-RPC -32002
// "Tool Execution Denied: Tool call not allowed due to policy enforcement [Policy evaluation denied due to <policy>]".

// Baseline: verified users (OAuth principal from the exchanged token) may call the broker tools.
permit (principal is AgentCore::OAuthUser, action in AgentCore::Action::"broker", resource == AgentCore::Gateway::"<gateway-arn>");

// R1/R2 shape of grant_access: only s3/ec2, at most 15 minutes. A missing argument is denied by the engine
// ("Property ... is missing but required") because it validates context.input against the tool's input schema.
forbid (principal is AgentCore::OAuthUser, action == AgentCore::Action::"broker___grant_access", resource == AgentCore::Gateway::"<gateway-arn>")
unless { context.input has duration_minutes && context.input.duration_minutes <= 15 &&
         context.input has service && (context.input.service == "s3" || context.input.service == "ec2") };

// Not here: the approvers rule (R8). Exchanged tokens carry no cognito:groups, so the broker checks the group.
