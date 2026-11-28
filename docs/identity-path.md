# Identity path: how the verified user reaches the tools

Verified on 2026-11-27 in `us-east-1` with boto3 1.44.10, before the build ([validation findings](history/validation-findings.md)), and re-checked on
every deploy by the `identity`, `gateways` and `smoke` stages ([deploy.md](deploy.md)). All three designs use this configuration ([design](design.md#42-identity-path)).

## The problem
The user talks to the AgentCore harness with their Cognito JWT. When the model picks a Gateway tool, the **harness** opens a new request to the
Gateway. That request needs a credential, and the Gateway (and our interceptor, Cedar and broker) must learn **which user** is behind it. The model
must not be able to choose that identity.

| Harness tool `outboundAuth` | What the Gateway receives | Result |
|---|---|---|
| `awsIam` | SigV4 from the harness execution role | No user identity |
| `none` | Nothing | 401 from a JWT Gateway |
| **`oauth` + `grantType: TOKEN_EXCHANGE`** | A Cognito token **exchanged from the caller's JWT** by AgentCore Identity | **User identity arrives, verifiable** |

## The flow
```
zs CLI ── Bearer <user JWT, user client> ──► Harness (JWT authorizer: user client)
                                               │ model calls a Gateway tool
                                               ▼
                    AgentCore Identity (CustomOauth2 provider, on-behalf-of TOKEN_EXCHANGE)
                         │ POST /oauth2/token  grant_type=urn:ietf:params:oauth:grant-type:token-exchange
                         │   subject_token=<user JWT>  subject_token_type=...:access_token  audience=<resource server>
                         ▼
                    Cognito (Essentials, managed login v2) ── exchanged JWT:
                         sub = user, username = user, client_id = exchange client, aud = resource server, no refresh token
                                               │
Harness ── Bearer <exchanged JWT> on every MCP request ──► Gateway (JWT authorizer: exchange client only)
                                               ▼
                    Interceptor: verify RS256 + iss + exp + token_use + client/aud; verified_user := sub
                                               ▼
                    Tool (broker) receives the verified user
```

## Configuration (all of it is required)

**1. Cognito user pool**
- Feature plan **Essentials** (or Plus): token exchange is not available on Lite.
- A domain with **managed login version 2** (`ManagedLoginVersion=2`). On the classic hosted UI the token endpoint answers
  `400 invalid_request: token_exchange_requires_managed_login`. After switching, allow about 1.5 minutes before it works.
- A **resource server** (for example identifier `zerostanding-tools`); its identifier is the audience of exchanged tokens.
- **User client** (public, `ALLOW_USER_PASSWORD_AUTH` or your login flow): what the `zs` CLI signs in with.
- **Exchange client** (confidential, with a secret): `ExplicitAuthFlows` includes `ALLOW_TOKEN_EXCHANGE_IMPERSONATION` (and
  `ALLOW_TOKEN_EXCHANGE_DELEGATION` if you want an `act` claim). It may exchange tokens issued to the user client.

**2. AgentCore Identity credential provider**
```python
cp.create_oauth2_credential_provider(
    name="zs-obo", credentialProviderVendor="CustomOauth2",
    oauth2ProviderConfigInput={"customOauth2ProviderConfig": {
        "oauthDiscovery": {"discoveryUrl": f"https://cognito-idp.{region}.amazonaws.com/{pool_id}/.well-known/openid-configuration"},
        "clientId": exchange_client_id, "clientSecret": exchange_client_secret,
        "clientAuthenticationMethod": "CLIENT_SECRET_BASIC",
        "onBehalfOfTokenExchangeConfig": {"grantType": "TOKEN_EXCHANGE",
                                          "tokenExchangeGrantTypeConfig": {"actorTokenContent": "NONE"}}}})
```
The provider stores the client secret in Secrets Manager (`bedrock-agentcore-identity!default/oauth2/<name>-...`) **using the caller's
permissions**, so the deployer needs `secretsmanager:CreateSecret` (and delete) on `bedrock-agentcore-identity!*` (`ZS-Deployer-Services` v4).

**3. Harness tool**
```python
{"type": "agentcore_gateway", "name": "gw", "config": {"agentCoreGateway": {
    "gatewayArn": gateway_arn,
    "outboundAuth": {"oauth": {
        "providerArn": provider_arn, "scopes": [], "grantType": "TOKEN_EXCHANGE",
        "customParameters": {"subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
                             "audience": "zerostanding-tools"}}}}}}
```
- **`subject_token_type` must be overridden.** AgentCore sends `urn:ietf:params:oauth:token-type:jwt` by default; Cognito answers
  `400 Unsupported token type` and the tool fails to load.
- `scopes: []`: exchanged tokens cannot gain custom scopes (Cognito intersects them with the subject token's, and a password login only has
  `aws.cognito.signin.user.admin`).
- The harness has no `audiences` field; pass the audience in `customParameters`.
- Harness inbound: `customJWTAuthorizer` with the pool discovery URL and `allowedClients` = the **user** client.

**4. Harness execution role** (inside `ZS-Role-Boundary`)
- `bedrock-agentcore:GetWorkloadAccessTokenForJWT`, `bedrock-agentcore:GetResourceOauth2Token`, `bedrock-agentcore:InvokeGateway`.
- `secretsmanager:GetSecretValue` on `arn:aws:secretsmanager:<region>:<account>:secret:bedrock-agentcore-identity!*`: the token call reads the
  client secret **with the caller's permissions**.

**5. Gateway**
- `CUSTOM_JWT` authorizer, same discovery URL, `allowedClients` = the **exchange** client (or `allowedAudience` = the resource server). A user's
  own token is refused (`403 insufficient_scope`), so a user cannot skip the harness and call tools directly.
- Do not authorize by scope (exchanged tokens have none).
- Request interceptor with `interceptionPoints: ["REQUEST"]` and `inputConfiguration.passRequestHeaders: true`: [src/interceptor](../src/interceptor/).

## What was observed
| Check | Result |
|---|---|
| alice through the harness | every Gateway request (`initialize`, `tools/list`, `tools/call`) carried an exchanged token with alice's `sub`; tool got `verified_user` = alice |
| bob through the harness | bob's `sub` (no reuse of alice's token) |
| forged `verified_user` in tool arguments | hook denied it; the interceptor overwrites it anyway |
| bob reusing alice's session id | 403 "Access denied." from the harness |
| tampered / ID / missing token at the interceptor | rejected (`bad signature`, `token_use id`, `no bearer token`) |
| latency | OBO exchange under 1 s; tool call through the harness 5.5 to 13.4 s on Nova 2 Lite (~1.1k to 1.4k tokens) |

## Settled by the end-to-end run (2026-11-27)
- **Exchanged tokens never carry `cognito:groups`** (carol, in `approvers`: absent via the SDK, the token endpoint and AgentCore Identity). Approver checks belong in the broker.
- **Delegation works**: with `actorTokenContent: M2M` (+ `actorTokenScopes` = a scope the exchange client may use for `client_credentials`) every Gateway request carries
  `act: {sub, client_id: <exchange client>, iss, token_type}` next to the user's `sub`. A one-line provider change; optional.
- **The interceptor runs before Cedar**, and Cedar evaluates the rewritten `verified_user`.
- **Interceptor error → HTTP 500, tool not called** (fails closed). With gateway `exceptionLevel: DEBUG` the 500 body includes the interceptor's stack trace: turn it off in production.
- A domain **created** on managed login v2 accepts token exchange immediately; *switching* an existing domain takes ~1-1.5 min.
- The exchanged token lives only as long as the user token has left (a 5-minute user token gives a ~5-minute exchanged token).

## Expired tokens
An expired user token is refused by the harness (HTTP 500, no model run) and Cognito will not exchange it, so the `zs` CLI and the web page
sign in again before each call.
