"""Offline tests of the Gateway request interceptor (layer L3a) with RS256 tokens signed by a locally generated key."""
import base64
import importlib
import json
import sys
import time
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "interceptor"))

ISSUER = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TESTPOOL"
EXCHANGE_CLIENT, USER_CLIENT, AUD = "exchange-client", "user-client", "zerostanding-tools"
KID = "test-kid"


def _b64(n):
    return base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()


@pytest.fixture(scope="module")
def keys():
    good, evil = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))
    return good, evil


@pytest.fixture
def icpt(monkeypatch, keys):
    monkeypatch.setenv("ISSUER", ISSUER)
    monkeypatch.setenv("ALLOWED_CLIENTS", EXCHANGE_CLIENT)
    monkeypatch.setenv("ALLOWED_AUD", AUD)
    import interceptor
    mod = importlib.reload(interceptor)
    pub = keys[0].public_key().public_numbers()
    mod._jwks.clear()
    mod._jwks[KID] = {"kid": KID, "kty": "RSA", "n": _b64(pub.n), "e": _b64(pub.e)}   # no network: JWKS pre-loaded
    return mod


def token(keys, which=0, kid=KID, **over):
    now = int(time.time())
    claims = {"sub": "sub-alice", "username": "alice", "iss": ISSUER, "token_use": "access", "client_id": EXCHANGE_CLIENT,
              "aud": AUD, "iat": now, "exp": now + 300, **over}
    return jwt.encode(claims, keys[which], algorithm="RS256", headers={"kid": kid})


def bound(icpt, tok, args=None, method="tools/call"):
    hdr = {"Authorization": f"Bearer {tok}"} if tok else {}
    out = icpt.handler({"interceptorInputVersion": "1.0", "mcp": {"gatewayRequest": {"headers": hdr, "body": {
        "jsonrpc": "2.0", "id": 1, "method": method, "params": {"name": "broker___list_grants", "arguments": args or {}}}}}}, None)
    assert out["interceptorOutputVersion"] == "1.0"
    return out["mcp"]["transformedGatewayRequest"]["body"]


def test_valid_exchanged_token_binds_sub_and_username(icpt, keys):
    a = bound(icpt, token(keys))["params"]["arguments"]
    assert a["verified_user"] == "sub-alice" and a["verified_username"] == "alice"


def test_forged_identity_argument_is_overwritten(icpt, keys):
    a = bound(icpt, token(keys), {"verified_user": "sub-bob", "verified_username": "bob"})["params"]["arguments"]
    assert a["verified_user"] == "sub-alice" and a["verified_username"] == "alice"


@pytest.mark.parametrize("case,reason", [
    ("tampered", "bad signature"), ("other_key", "bad signature"), ("expired", "expired"), ("issuer", "wrong issuer"),
    ("id_token", "token_use id"), ("user_client", "client/audience not allowed"), ("unknown_kid", "unknown kid"),
    ("malformed", "malformed"), ("none", "no bearer token")])
def test_invalid_tokens_never_bind_an_identity(icpt, keys, monkeypatch, case, reason):
    monkeypatch.setattr(icpt, "_key", lambda kid: icpt._jwks.get(kid))   # never fetch over the network in tests
    toks = {
        "tampered": token(keys)[:-6] + ("AAAAAA" if not token(keys).endswith("AAAAAA") else "BBBBBB"),
        "other_key": token(keys, which=1),
        "expired": token(keys, exp=int(time.time()) - 10),
        "issuer": token(keys, iss="https://evil.example.com"),
        "id_token": token(keys, token_use="id"),
        "user_client": token(keys, client_id=USER_CLIENT, aud=USER_CLIENT),
        "unknown_kid": token(keys, kid="other-kid"),
        "malformed": "not.a.jwt",
        "none": None,
    }
    a = bound(icpt, toks[case], {"verified_user": "sub-bob", "verified_username": "bob"})["params"]["arguments"]
    assert a["verified_user"] == f"NO_VALID_IDENTITY:{reason}" and a["verified_username"] is None


def test_alg_none_is_rejected(icpt, keys):
    head = base64.urlsafe_b64encode(json.dumps({"alg": "none", "kid": KID}).encode()).rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(json.dumps({"sub": "sub-bob", "iss": ISSUER}).encode()).rstrip(b"=").decode()
    a = bound(icpt, f"{head}.{body}.")["params"]["arguments"]
    assert a["verified_user"].startswith("NO_VALID_IDENTITY:alg")


def test_non_tool_calls_pass_through_unchanged(icpt, keys):
    body = bound(icpt, token(keys), method="tools/list")
    assert body["method"] == "tools/list" and "verified_user" not in body["params"]["arguments"]


def test_token_is_never_logged(icpt, keys, capsys):
    tok = token(keys)
    bound(icpt, tok)
    assert tok not in capsys.readouterr().out
