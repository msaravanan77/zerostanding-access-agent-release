"""Offline tests of the pickup function's own token check (defence in depth against a direct invocation with forged claims)."""
import base64
import importlib
import json
import sys
import time
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "interceptor"))
sys.path.insert(0, str(ROOT / "src" / "broker"))
import broker as B  # noqa: E402

ISSUER, USER_CLIENT, KID = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TESTPOOL", "user-client", "k1"


def _b64(n):
    return base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(autouse=True)
def verifier(monkeypatch, key):
    monkeypatch.setenv("ISSUER", ISSUER)
    monkeypatch.setenv("ALLOWED_CLIENTS", USER_CLIENT)
    monkeypatch.setenv("ALLOWED_AUD", "")
    import interceptor
    mod = importlib.reload(interceptor)
    pub = key.public_key().public_numbers()
    mod._jwks.clear()
    mod._jwks[KID] = {"kid": KID, "n": _b64(pub.n), "e": _b64(pub.e)}
    monkeypatch.setattr(mod, "_key", lambda kid: mod._jwks.get(kid))
    return mod


def token(key, **over):
    now = int(time.time())
    return jwt.encode({"sub": "s", "username": "alice", "iss": ISSUER, "token_use": "access", "client_id": USER_CLIENT,
                       "iat": now, "exp": now + 300, **over}, key, algorithm="RS256", headers={"kid": KID})


def event(claimed, tok=None):
    ev = {"routeKey": "POST /grants/{grant_id}/pickup", "pathParameters": {"grant_id": "g-1"},
          "requestContext": {"authorizer": {"jwt": {"claims": {"username": claimed}}}}}
    if tok:
        ev["headers"] = {"authorization": f"Bearer {tok}"}
    return ev


def test_genuine_login_passes(key):
    assert B.verified_login(event("alice", token(key))) == ("alice", None)


def test_forged_claims_without_token_are_refused():
    assert B.verified_login(event("bob"))[0] is None


def test_forged_claims_with_someone_elses_real_token_are_refused(key):
    assert B.verified_login(event("bob", token(key)))[0] is None              # token says alice, claims say bob


def test_tampered_expired_and_wrong_client_tokens_are_refused(key):
    t = token(key)
    for bad in (t[:-6] + ("AAAAAA" if not t.endswith("AAAAAA") else "BBBBBB"), token(key, exp=int(time.time()) - 5),
                token(key, client_id="exchange-client", aud="zerostanding-tools")):
        assert B.verified_login(event("alice", bad))[0] is None


def test_handler_returns_401_and_never_reaches_the_broker(monkeypatch):
    monkeypatch.setattr(B, "_broker", lambda: (_ for _ in ()).throw(AssertionError("must not be needed")))
    out = B.pickup_handler(event("bob"), None)
    assert out["statusCode"] == 401 and json.loads(out["body"])["decision"] == "denied"
