"""
Caches the IDP's public JWKS locally and keeps it fresh.

Why a cache at all: every ID-token and push-notification verification needs
the IDP's public keys, and fetching them fresh on every verification would
be both slow and a self-inflicted DoS vector. So we cache, and refresh on
two triggers:
  - periodically (a key rotated *in* at the IDP is picked up within one
    refresh interval), and
  - on demand when a token presents a kid we've never seen -- but that
    on-demand path is rate-limited, so a flood of tokens bearing garbage
    kids cannot be turned into a flood of fetches against the IDP.

A full refetch REPLACES the cache rather than merging, so a key that has
left the IDP's JWKS (revoked or pruned) also stops being a trusted verifier
here -- the cache can never be more permissive than the live JWKS.
"""

from __future__ import annotations

import time

from sp.app import httpclient
from sp.app.persistence.models import CachedKey
from sp.app.persistence.repositories import JwksCacheRepository

_PERIODIC_REFRESH_SECONDS = 300      # re-pull at least this often
_MIN_REFETCH_INTERVAL_SECONDS = 10   # rate-limit on-demand (unknown-kid) refetches


class JwksService:
    def __init__(self, cache: JwksCacheRepository, idp_issuer: str, timeout: float = 3.0) -> None:
        self._cache = cache
        self._issuer = idp_issuer
        self._timeout = timeout
        self._last_refetch: float = 0.0

    async def _refetch(self) -> None:
        url = f"{self._issuer}/jwks.json"
        async with httpclient.build_async_client(self._timeout) as http:
            resp = await http.get(url)
            resp.raise_for_status()
            doc = resp.json()
        now = time.time()
        keys = [CachedKey(kid=k["kid"], public_jwk=k, cached_at=now) for k in doc.get("keys", [])]
        await self._cache.replace_all(keys)
        self._last_refetch = now

    async def _maybe_refetch(self, force: bool) -> None:
        now = time.time()
        if force:
            if now - self._last_refetch < _MIN_REFETCH_INTERVAL_SECONDS:
                return  # rate-limited: refuse to hammer the IDP on garbage kids
            await self._refetch()
            return
        newest = await self._cache.newest_cached_at()
        if newest is None or now - newest > _PERIODIC_REFRESH_SECONDS:
            await self._refetch()

    async def public_jwks_for(self, kid: str | None) -> list[dict]:
        """Return the public JWKs to verify against. If `kid` is given and is
        not currently cached, force a (rate-limited) refetch first."""
        await self._maybe_refetch(force=False)
        if kid is not None and await self._cache.get(kid) is None:
            await self._maybe_refetch(force=True)
        return [k.public_jwk for k in await self._cache.list_all()]

    async def refresh_now(self) -> None:
        """Unconditional refresh, used at startup to warm the cache."""
        await self._refetch()
