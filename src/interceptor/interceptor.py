"""Gateway REQUEST interceptor (layer L3a): verify the caller's JWT, then bind verified_user.

Verified against tokens exchanged by AgentCore Identity at Cognito (docs/identity-path.md), and on every deploy:
  - verifies the RS256 signature against the pool's JWKS (pure Python, no dependencies),
  - checks iss, exp, token_use=access, and client_id in ALLOWED_CLIENTS or aud in ALLOWED_AUD,
  - always overwrites arguments.verified_user: the token's sub if valid, else "NO_VALID_IDENTITY:<reason>"
    (the broker must treat any NO_VALID_IDENTITY value as deny).
Never logs a token; logs header names, verification result and a few claims.
Env: ISSUER (https://cognito-idp.<region>.amazonaws.com/<pool id>),
     ALLOWED_CLIENTS (comma list; on the gateways the exchange client, in zs-pickup the user client), ALLOWED_AUD (comma list; the resource server id).
Gateway config: interceptionPoints ["REQUEST"], inputConfiguration.passRequestHeaders = true.
"""
import base64
import hashlib
import hmac
import json
import os
import time
import urllib.request

ISSUER = os.environ.get("ISSUER", "")
ALLOWED_CLIENTS = {c for c in os.environ.get("ALLOWED_CLIENTS", "").split(",") if c}
ALLOWED_AUD = {a for a in os.environ.get("ALLOWED_AUD", "").split(",") if a}
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")
LOG_CLAIMS = ("sub", "username", "cognito:groups", "client_id", "aud", "act", "token_use", "iss", "exp")
_jwks = {}


def _b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _key(kid):
    if kid not in _jwks:
        with urllib.request.urlopen(f"{ISSUER}/.well-known/jwks.json", timeout=5) as r:
            for k in json.loads(r.read())["keys"]:
                _jwks[k["kid"]] = k
    return _jwks.get(kid)


def _rs256_ok(signing_input, sig, jwk):
    n = int.from_bytes(_b64d(jwk["n"]), "big")
    e = int.from_bytes(_b64d(jwk["e"]), "big")
    k = (n.bit_length() + 7) // 8
    em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")
    t = SHA256_DIGEST_INFO + hashlib.sha256(signing_input).digest()
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(em, expected)


def verify(token):
    """Return (claims, None) if valid, else (claims_or_None, reason)."""
    try:
        h64, p64, s64 = token.split(".")
        header, claims = json.loads(_b64d(h64)), json.loads(_b64d(p64))
    except Exception:  # noqa: BLE001
        return None, "malformed"
    if header.get("alg") != "RS256":
        return claims, f"alg {header.get('alg')}"
    jwk = _key(header.get("kid"))
    if not jwk:
        return claims, "unknown kid"
    if not _rs256_ok(f"{h64}.{p64}".encode(), _b64d(s64), jwk):
        return claims, "bad signature"
    if claims.get("iss") != ISSUER:
        return claims, "wrong issuer"
    if claims.get("exp", 0) < time.time():
        return claims, "expired"
    if claims.get("token_use") != "access":
        return claims, f"token_use {claims.get('token_use')}"
    if claims.get("client_id") not in ALLOWED_CLIENTS and claims.get("aud") not in ALLOWED_AUD:
        return claims, "client/audience not allowed"
    return claims, None


def handler(event, context):
    mcp = event.get("mcp", {}) or {}
    gr = mcp.get("gatewayRequest", {}) or {}
    headers = gr.get("headers", {}) or {}
    low = {k.lower(): v for k, v in headers.items()}
    auth = low.get("authorization", "") or ""
    if auth.lower().startswith("bearer "):
        claims, reason = verify(auth[7:])
    else:
        claims, reason = None, "no bearer token"
    body = gr.get("body") or {}
    safe_hdrs = {k: v for k, v in headers.items()
                 if k.lower() in ("baggage", "traceparent", "tracestate", "user-agent") or k.lower().startswith("x-amzn-bedrock")}
    print("INTERCEPTOR_INFO " + json.dumps({
        "header_names": sorted(headers), "has_authorization": bool(auth),
        "auth_scheme": auth.split(" ")[0] if auth else None,
        "verified": reason is None, "reject_reason": reason,
        "claims": {k: claims.get(k) for k in LOG_CLAIMS if k in claims} if claims else None,
        "method": body.get("method") if isinstance(body, dict) else None,
        "safe_header_values": safe_hdrs, "gatewayRequest_context": gr.get("context"),
    }, default=str)[:8000])
    if isinstance(body, dict) and body.get("method") == "tools/call":
        args = body.setdefault("params", {}).setdefault("arguments", {})
        args["verified_user"] = claims["sub"] if reason is None else f"NO_VALID_IDENTITY:{reason}"  # always overwrite
        args["verified_username"] = claims.get("username") if reason is None else None
    return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayRequest": {"body": body}}}
