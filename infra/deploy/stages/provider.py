"""provider: AgentCore Identity OAuth2 credential provider that performs the on-behalf-of token exchange for the harnesses.

Creating it stores the exchange client's secret in Secrets Manager (bedrock-agentcore-identity!...) with the caller's permissions.
On a re-run the provider is updated with the current Cognito client, so it never points at a client from an older pool.
"""
import aws
import config
import state


def _config(s, sec):
    return {"customOauth2ProviderConfig": {
        "oauthDiscovery": {"discoveryUrl": s["discovery"]}, "clientId": s["exchange_client_id"],
        "clientSecret": sec["exchange_client_secret"], "clientAuthenticationMethod": "CLIENT_SECRET_BASIC",
        "onBehalfOfTokenExchangeConfig": {"grantType": "TOKEN_EXCHANGE", "tokenExchangeGrantTypeConfig": {"actorTokenContent": "NONE"}}}}


def run(st):
    cp = aws.client("bedrock-agentcore-control")
    s, sec = state.load(), state.load_secrets()
    names = {c["name"] for c in cp.list_oauth2_credential_providers().get("credentialProviders", [])}
    if config.PROVIDER in names:
        cp.update_oauth2_credential_provider(name=config.PROVIDER, credentialProviderVendor="CustomOauth2",
                                             oauth2ProviderConfigInput=_config(s, sec))
        aws.log(f"updated credential provider {config.PROVIDER}")
    else:
        cp.create_oauth2_credential_provider(name=config.PROVIDER, credentialProviderVendor="CustomOauth2",
                                             oauth2ProviderConfigInput=_config(s, sec), tags=config.TAGS)
        st.created("agentcore oauth2 credential provider", config.PROVIDER)
        aws.log(f"created credential provider {config.PROVIDER}")
    p = cp.get_oauth2_credential_provider(name=config.PROVIDER)
    state.update(provider_arn=p["credentialProviderArn"])
    out = p.get("oauth2ProviderConfigOutput", {}).get("customOauth2ProviderConfig", {})
    st.check("credential provider exists", bool(p.get("credentialProviderArn")), p.get("credentialProviderArn"), "an ARN")
    st.check("provider uses the current exchange client", out.get("clientId") in (None, s["exchange_client_id"]),
             out.get("clientId"), s["exchange_client_id"])
    secret = p.get("clientSecretArn") or p.get("clientSecretSource")
    st.check("client secret is held by AgentCore Identity", bool(secret),
             {"clientSecretArn": bool(p.get("clientSecretArn")), "clientSecretSource": p.get("clientSecretSource")},
             "clientSecretArn or clientSecretSource present")
    st.R["provider_keys"] = sorted(p)
