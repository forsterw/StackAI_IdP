"""
Signing-key lifecycle for the IDP.

The one asymmetry that matters, restated from the design discussion:
  - `rotate()` is the *planned* path: the current key moves to "retiring"
    and keeps being served in the JWKS for a grace window, so tokens it
    already signed keep verifying until they naturally expire. No downtime,
    nobody's logged out.
  - `revoke()` is the *emergency* path: the key is stripped from the JWKS
    immediately and unconditionally, no grace period. A login mid-flight
    with that key fails -- that is accepted collateral, not a bug, because
    a stolen key is worse than a failed login.
"""

from __future__ import annotations

import json
import time
import uuid

from common.crypto import SecretBox
from common.jose_keys import build_jwks, generate_signing_key
from idp.app.persistence.models import SigningKey
from idp.app.persistence.repositories import AuditLogRepository, SigningKeyRepository


class KeyService:
    def __init__(
        self,
        repo: SigningKeyRepository,
        secret_box: SecretBox,
        audit: AuditLogRepository,
        grace_seconds: int,
    ) -> None:
        self._repo = repo
        self._box = secret_box
        self._audit = audit
        self._grace_seconds = grace_seconds

    async def ensure_active_key(self) -> SigningKey:
        """Bootstrap: called at startup. If persistence already has an
        active key (e.g. this is a restart), reuse it -- this is what
        makes key persistence across restarts real rather than aspirational."""
        existing = await self._repo.get_active()
        if existing is not None:
            return existing
        return await self._generate_new_active_key()

    async def _generate_new_active_key(self) -> SigningKey:
        # kid must be unique even when a key is generated and then rotated in
        # the same wall-clock second (bootstrap immediately followed by
        # rotate, or two rapid rotations). A bare second-resolution timestamp
        # collided on the signing_keys PK -- the random suffix removes that.
        kid = f"k-{int(time.time())}-{uuid.uuid4().hex[:8]}"
        generated = generate_signing_key(kid)
        encrypted = self._box.encrypt_str(_jwk_to_json(generated.private_jwk))
        key = SigningKey(
            kid=kid,
            private_jwk_encrypted=encrypted,
            public_jwk=generated.public_jwk,
            status="active",
            created_at=generated.created_at,
        )
        await self._repo.create(key)
        return key

    async def get_active_signing_material(self) -> tuple[str, dict]:
        """Returns (kid, decrypted private jwk) for signing a new token.
        Decryption happens here, on demand, in memory -- the plaintext
        private key is never written to disk."""
        active = await self._repo.get_active()
        if active is None:
            active = await self._generate_new_active_key()
        private_jwk_json = self._box.decrypt_str(active.private_jwk_encrypted)
        return active.kid, _json_to_jwk(private_jwk_json)

    async def list_all(self) -> list[SigningKey]:
        """Every signing key with its lifecycle status -- for the admin
        GET /admin/keys view. Delegates to the repository's list_all."""
        return await self._repo.list_all()

    async def get_jwks_public_keys(self) -> list[dict]:
        """Public JWKs currently trusted for verification -- active + retiring, never revoked."""
        keys = await self._repo.list_for_jwks()
        return [k.public_jwk for k in keys]

    async def get_jwks_document(self) -> dict:
        return build_jwks(await self.get_jwks_public_keys())

    async def rotate(self) -> SigningKey:
        """Planned rotation: current active key(s) become retiring with a
        grace window; a new active key is generated to sign from now on."""
        now = time.time()
        await self._repo.mark_all_active_as_retiring(
            retiring_since=now, prune_after=now + self._grace_seconds
        )
        new_key = await self._generate_new_active_key()
        await self._audit.log(
            action="key_rotate",
            target_type="signing_key",
            target_id=new_key.kid,
            detail={"grace_seconds": self._grace_seconds},
            created_at=now,
        )
        return new_key

    async def revoke(self, kid: str) -> None:
        """Emergency revocation: immediate, unconditional removal from the
        trusted key set. No grace period -- this is the point."""
        now = time.time()
        await self._repo.mark_revoked(kid, revoked_at=now)
        await self._audit.log(
            action="key_revoke",
            target_type="signing_key",
            target_id=kid,
            detail={"immediate": True},
            created_at=now,
        )

    async def prune_expired_retiring_keys(self) -> list[str]:
        """Background maintenance: delete retiring keys whose grace window
        has fully elapsed. Safe to call on a timer; a no-op most of the time."""
        now = time.time()
        pruned = await self._repo.delete_pruned(now)
        for kid in pruned:
            await self._audit.log(
                action="key_prune",
                target_type="signing_key",
                target_id=kid,
                detail={"reason": "grace_window_elapsed"},
                created_at=now,
            )
        return pruned


def _jwk_to_json(jwk: dict) -> str:
    return json.dumps(jwk)


def _json_to_jwk(s: str) -> dict:
    return json.loads(s)
