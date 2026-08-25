"""
Formalizes the crypto checks that were run ad hoc while common/jose_keys.py
was first written: an Ed25519 sign/verify round-trip, cross-audience
rejection (the property that makes cross-SP token replay impossible), and
revoked-kid rejection (a key absent from the JWKS handed to the verifier
simply fails, no separate revocation check needed).
"""

from __future__ import annotations

import time

import pytest

from common.jose_keys import (
    ALG,
    build_jwks,
    decode_and_validate,
    generate_signing_key,
    sign_jwt,
)


def _claims(iss: str, aud: str) -> dict:
    now = int(time.time())
    return {"iss": iss, "aud": aud, "sub": "u1", "iat": now, "exp": now + 60}


def test_alg_is_fully_specified_ed25519_not_eddsa():
    # RFC 9864: the polymorphic "EdDSA" identifier is deprecated; we pin the
    # fully-specified "Ed25519". This guards against a regression to "EdDSA".
    assert ALG == "Ed25519"


def test_sign_verify_roundtrip():
    key = generate_signing_key("k1")
    token = sign_jwt(_claims("https://idp", "client-a"), key.private_jwk, "k1")
    claims = decode_and_validate(
        token, [key.public_jwk], expected_issuer="https://idp", expected_audience="client-a"
    )
    assert claims["sub"] == "u1"


def test_cross_audience_is_rejected():
    key = generate_signing_key("k1")
    token = sign_jwt(_claims("https://idp", "client-a"), key.private_jwk, "k1")
    # A token minted for client-a must never validate for client-b.
    with pytest.raises(Exception):
        decode_and_validate(
            token, [key.public_jwk], expected_issuer="https://idp", expected_audience="client-b"
        )


def test_wrong_issuer_is_rejected():
    key = generate_signing_key("k1")
    token = sign_jwt(_claims("https://idp", "client-a"), key.private_jwk, "k1")
    with pytest.raises(Exception):
        decode_and_validate(
            token, [key.public_jwk], expected_issuer="https://evil", expected_audience="client-a"
        )


def test_revoked_kid_is_rejected_because_absent_from_jwks():
    signing = generate_signing_key("k-signing")
    other = generate_signing_key("k-other")
    token = sign_jwt(_claims("https://idp", "client-a"), signing.private_jwk, "k-signing")
    # Simulate revocation: the signing key is simply not in the JWKS handed
    # to the verifier. Verification fails with no special-case revocation code.
    with pytest.raises(Exception):
        decode_and_validate(
            token, [other.public_jwk], expected_issuer="https://idp", expected_audience="client-a"
        )


def test_expired_token_is_rejected():
    key = generate_signing_key("k1")
    now = int(time.time())
    claims = {"iss": "https://idp", "aud": "client-a", "iat": now - 1000, "exp": now - 500}
    token = sign_jwt(claims, key.private_jwk, "k1")
    with pytest.raises(Exception):
        decode_and_validate(
            token, [key.public_jwk], expected_issuer="https://idp", expected_audience="client-a"
        )


def test_build_jwks_shape():
    a = generate_signing_key("k1")
    b = generate_signing_key("k2")
    doc = build_jwks([a.public_jwk, b.public_jwk])
    assert set(k["kid"] for k in doc["keys"]) == {"k1", "k2"}
    for k in doc["keys"]:
        assert k["kty"] == "OKP"
        assert k["crv"] == "Ed25519"
        assert "d" not in k  # never leak private scalar
