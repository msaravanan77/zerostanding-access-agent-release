# Sandbox bootstrap

`scripts/bootstrap_sandbox_user.sh` creates a least-privilege IAM user, `zs-sandbox-deployer`, used to build
and demo the project instead of an admin identity. It is idempotent and never prints the secret key; the key
is written to the `zs-sandbox` profile in `~/.aws/credentials`.

## What gets created

| Object | Type | Purpose |
|---|---|---|
| `zs-sandbox-deployer` | IAM user | Build/deploy identity (CLI keys only, no console login) |
| `ZS-Deployer-Services` | Managed policy | Allow: DynamoDB/Lambda/S3/Secrets/Logs/SNS/alarms on `zs-*` names; Cognito, Bedrock, AgentCore, API Gateway; read-only discovery; write-only Secrets Manager on `bedrock-agentcore-identity!*` (AgentCore credential providers) |
| `ZS-Deployer-IAM` | Managed policy | Allow: create/manage **only** `zs-*`/`ZS-*` roles and `ZS-*` policies, and **only with** the `ZS-Role-Boundary` attached; `PassRole` only to Lambda, Bedrock, AgentCore, API Gateway |
| `ZS-Deployer-Guardrails` | Managed policy | Explicit deny: any region except `us-east-1`; tampering with the boundary or these policies; removing boundaries; IAM users, groups and access keys; changes to non-`zs` roles; Organizations and billing writes |
| `ZS-Role-Boundary` | Managed policy (permissions boundary) | Ceiling for every role the deployer creates (including `ZS-Granted`): `zs-*` tables/buckets/Lambdas, model invocation, EC2 describe, broker STS + `ZS-Granted` inline-policy edits |

## Why these limits

- A role the deployer creates can never exceed `ZS-Role-Boundary`, so the deployer cannot escalate to admin.
- Demo S3 buckets must be named `zs-*`, so the sandbox user cannot read or write the account's other buckets.
- Region lock keeps accidental spend and resources in `us-east-1`.

## Policy changes after the first bootstrap

Re-running the bootstrap script applies the JSON files here as a new default policy version (it keeps at most 5 versions).

| Date | Policy | Change | Why |
|---|---|---|---|
| 2026-11-25 | `ZS-Deployer-IAM` | `iam:CreateServiceLinkedRole` allowed for `bedrock.amazonaws.com`, `*.bedrock.amazonaws.com`, `bedrock-agentcore.amazonaws.com`, `*.bedrock-agentcore.amazonaws.com` | Creating the first AgentCore harness creates a service-linked role; the old `bedrock*` pattern did not match |
| 2026-11-27 | `ZS-Deployer-Services` (v4) | New statement `AgentCoreIdentityManagedSecrets`: `secretsmanager:CreateSecret, PutSecretValue, UpdateSecret, DescribeSecret, DeleteSecret, TagResource` on `secret:bedrock-agentcore-identity!*` | `CreateOauth2CredentialProvider` stores the OAuth client secret in Secrets Manager **with the caller's permissions** (identity path, [docs/identity-path.md](../../docs/identity-path.md)). Deliberately **no** `GetSecretValue`: the deployer cannot read client secrets; the harness execution role reads them at run time. |

## Known, accepted residual access

`cognito-idp:*`, `bedrock*:*` and AgentCore APIs are `Resource: "*"` because the resource names do not exist
before creation and several of these APIs lack resource-level scoping. In this account that means the user
could touch other Cognito pools or Bedrock resources if any existed. Review before using in a shared account.

`ZS-Deployer-IAM` also lets the deployer assume `ZS-*` roles (statement `AssumeZsRolesForTesting`, used during validation). It does not reach
`ZS-Granted`: that role's trust policy names only the broker role, and both sides must allow an `AssumeRole`.

## Teardown

As an admin, after the stack's own `teardown`: delete the user's access keys, detach and delete the three deployer policies, delete the user, then
delete `ZS-Role-Boundary`. The exact commands: [docs/deploy.md, "Removing the deployer user"](../../docs/deploy.md#removing-the-deployer-user).
