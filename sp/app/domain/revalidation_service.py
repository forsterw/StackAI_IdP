"""
Pull-based liveness revalidation -- the guaranteed backstop that bounds
worst-case exposure of an established session to a revoked key or revoked
client at one interval (5 min), independent of whether any push arrived.

The tick is deliberately a plain method (`revalidate_once`) that the
background loop calls on a timer AND that a test can call directly -- proving
a session dies on key revocation must not require sleeping five real minutes.

This loop only ever KILLS sessions. It never touches idle/absolute expiry;
extending a session is a separate concern driven by real authenticated
activity (session_service.touch_idle).
"""

from __future__ import annotations

import asyncio

import httpx

from sp.app import httpclient
from sp.app.domain.oidc_client import OidcClient
from sp.app.domain.session_service import SpSessionService


class RevalidationService:
    def __init__(
        self,
        sessions: SpSessionService,
        oidc: OidcClient,
        client_id: str,
        idp_issuer: str,
        interval_seconds: int,
        timeout: float = 3.0,
    ) -> None:
        self._sessions = sessions
        self._oidc = oidc
        self._client_id = client_id
        self._issuer = idp_issuer
        self._interval = interval_seconds
        self._timeout = timeout

    async def revalidate_once(self) -> None:
        live = await self._sessions.list_live()
        if not live:
            return
        kids = sorted({s.signing_kid for s in live})

        assertion = self._oidc.make_client_assertion(f"{self._issuer}/introspect")
        try:
            async with httpclient.build_async_client(self._timeout) as http:
                resp = await http.post(
                    f"{self._issuer}/introspect",
                    json={
                        "client_id": self._client_id,
                        "client_assertion": assertion,
                        "kids": kids,
                    },
                )
        except httpx.HTTPError:
            # The IDP is unreachable this cycle. We do NOT kill sessions on a
            # transient network failure -- the NEXT cycle (or a push) covers
            # it, and revocation is still bounded by the token TTL anyway.
            # Killing here would turn an IDP blip into a mass logout.
            return

        if resp.status_code != 200:
            return
        body = resp.json()

        if not body.get("client_active", False):
            # This whole client is revoked (or its auth is broken -- the IDP
            # fails closed and reports inactive either way). Drop everything.
            await self._sessions.revoke_all()
            return

        valid = set(body.get("valid_kids", []))
        for kid in kids:
            if kid not in valid:
                await self._sessions.revoke_by_kid(kid)

    async def run_forever(self) -> None:
        while True:
            await asyncio.sleep(self._interval)
            try:
                await self.revalidate_once()
            except Exception:  # noqa: BLE001 - one bad cycle must not kill the loop
                pass
