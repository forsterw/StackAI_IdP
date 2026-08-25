"""
Verifies that a request claiming to be from a given SP really is that SP --
the SP-side half of mutual authentication (the IDP-side half is just the
IDP's normal token signing, which every SP already verifies via JWKS).

Implements RFC 7523 `private_key_jwt`: the SP signs a short-lived assertion
with its own Ed25519 key (registered as a public JWK at onboarding, see
client_service.py). No shared secret exists anywhere in this path.

Two defenses stacked on top of "the signature verifies," both load-bearing:
  - `aud` pinning to the *specific endpoint URL* being called, so an
    assertion crafted for /token cannot be replayed at /introspect.
  - Single-use `jti` enforcement via an atomic DB insert (see
    UsedClientAssertionRepository) -- an assertion is proof of possession
    at signing time, not a bearer credential.
A revoked client fails here even with a perfectly valid signature, because
`client.status` is checked before the signature is even examined.
"""

from __future__ import annotations

import time

from common.jose_keys import decode_and_validate
from idp.app.persistence.models import Client
from idp.app.persistence.repositories import ClientRepository, UsedClientAssertionRepository

MAX_ASSERTION_AGE_SECONDS = 60


class ClientAuthError(Exception):
    """Deliberately generic message for anything in this module -- callers
    must not surface *why* client authentication failed (unknown client vs.
    revoked vs. bad signature vs. replay all look identical externally)."""


class ClientAuthService:
    def __init__(self, client_repo: ClientRepository, assertion_repo: UsedClientAssertionRepository) -> None:
        self._clients = client_repo
        self._assertions = assertion_repo

    async def authenticate(self, client_id: str, client_assertion: str, expected_audience: str) -> Client:
        client = await self._clients.get(client_id)
        if client is None or not client.is_active:
            raise ClientAuthError("Client authentication failed")

        try:
            claims = decode_and_validate(
                client_assertion,
                [client.public_jwk],
                expected_issuer=client_id,
                expected_audience=expected_audience,
            )
        except Exception as exc:  # noqa: BLE001 - intentionally broad, mapped to one generic error
            raise ClientAuthError("Client authentication failed") from exc

        if claims.get("sub") != client_id:
            raise ClientAuthError("Client authentication failed")

        iat = claims.get("iat")
        jti = claims.get("jti")
        if not isinstance(iat, (int, float)) or not isinstance(jti, str) or not jti:
            raise ClientAuthError("Client authentication failed")
        if time.time() - iat > MAX_ASSERTION_AGE_SECONDS:
            raise ClientAuthError("Client authentication failed")

        first_use = await self._assertions.try_record(client_id, jti, expires_at=iat + MAX_ASSERTION_AGE_SECONDS)
        if not first_use:
            raise ClientAuthError("Client authentication failed")  # replay

        return client
