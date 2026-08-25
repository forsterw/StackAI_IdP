"""
Shared JOSE key management for the IDP and every SP.

Everything here is a thin wrapper over `joserfc` (the maintained successor
to authlib's `jose` module). We make exactly one opinionated choice and
enforce it everywhere: the fully-specified "Ed25519" JWS algorithm
(RFC 9864), never the deprecated polymorphic "EdDSA" identifier, and never
an algorithm read from the token itself.

Security-critical invariant, deliberately centralized here rather than
left to each call site: `decode_and_validate()` is the *only* sanctioned
way to consume a token anywhere in this system. It always does two things
together, never one without the other:
  1. Signature verification against a known key set (joserfc's job).
  2. Claims validation of iss/aud/exp (this module's job, via
     JWTClaimsRegistry).
A caller cannot "verify the signature" and forget to check the audience --
there is no lower-level function exposed that would let that happen. This
is what makes cross-SP token replay structurally impossible rather than
"prevented by convention."
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from joserfc import jwt
from joserfc.jwk import KeySet, OKPKey
from joserfc.jwt import JWTClaimsRegistry

ALG = "Ed25519"  # RFC 9864 fully-specified identifier. Never "EdDSA" (deprecated, ambiguous).


@dataclass(frozen=True)
class GeneratedKey:
    kid: str
    private_jwk: dict[str, Any]
    public_jwk: dict[str, Any]
    created_at: float


def generate_signing_key(kid: str) -> GeneratedKey:
    """Generate a new Ed25519 keypair for JWT signing, as a JWK pair."""
    key = OKPKey.generate_key("Ed25519", parameters={"kid": kid}, private=True)
    return GeneratedKey(
        kid=kid,
        private_jwk=key.as_dict(private=True),
        public_jwk=key.as_dict(private=False),
        created_at=time.time(),
    )


def build_jwks(public_jwks: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a standard JWKS document (RFC 7517) from a list of public JWKs."""
    keyset = KeySet([OKPKey.import_key(jwk) for jwk in public_jwks])
    return keyset.as_dict()


def sign_jwt(claims: dict[str, Any], private_jwk: dict[str, Any], kid: str) -> str:
    key = OKPKey.import_key(private_jwk)
    header = {"alg": ALG, "kid": kid, "typ": "JWT"}
    return jwt.encode(header, claims, key, algorithms=[ALG])


def decode_and_validate(
    token: str,
    public_jwks: list[dict[str, Any]],
    *,
    expected_issuer: str,
    expected_audience: str,
    leeway_seconds: int = 30,
) -> dict[str, Any]:
    """The single sanctioned entry point for consuming any JWT in this system.

    Verifies the signature against the given public JWKs (matched by the
    token's `kid` header -- an unknown or revoked kid fails closed, since a
    revoked key is simply absent from the JWKS handed in here), then
    enforces iss/aud/exp as essential claims. Raises on any failure; never
    returns partially-validated claims.
    """
    if not public_jwks:
        raise ValueError("No public keys available to verify against")
    keyset = KeySet([OKPKey.import_key(jwk) for jwk in public_jwks])
    token_obj = jwt.decode(token, keyset, algorithms=[ALG])

    registry = JWTClaimsRegistry(
        iss={"essential": True, "value": expected_issuer},
        aud={"essential": True, "value": expected_audience},
        exp={"essential": True},
        leeway=leeway_seconds,
    )
    registry.validate(token_obj.claims)
    return dict(token_obj.claims)
