"""
Best-effort push notifications to SPs.

Design invariants, carried over directly from the design discussion:
  - The source-of-truth mutation (JWKS strip, client disable) always
    happens synchronously and is NEVER conditioned on push delivery
    succeeding. This module is only ever called *after* that mutation has
    already committed.
  - One retry, no persistent queue. The 5-minute periodic revalidation
    each SP performs against the IDP (see the SP's session_service) is the
    guaranteed backstop regardless of whether push succeeds -- push only
    shrinks the *common-case* exposure window, it is not what bounds the
    worst case.
  - Every notification is a signed JWT using the IDP's own active signing
    key. There is no separate webhook secret to provision or leak: an SP
    verifies a push exactly the way it verifies an ID token, against the
    same JWKS. Forging a push is exactly as hard as forging an ID token.
  - The operations a push triggers (kill sessions for a kid, kill sessions
    for a client, end one session) are all idempotent, so no
    replay/dedup bookkeeping is needed if a retry duplicates a delivery.
  - Callers (the admin API routes) schedule these as FastAPI
    BackgroundTasks so the admin's request returns immediately regardless
    of how slow or unreachable an SP is.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any, Literal

import httpx

from common.jose_keys import sign_jwt
from idp.app import httpclient
from idp.app.domain.key_service import KeyService
from idp.app.persistence.repositories import AuditLogRepository, ClientRepository

EventType = Literal["key_revoked", "client_revoked", "session_ended"]


class PushNotifier:
    def __init__(
        self,
        client_repo: ClientRepository,
        key_service: KeyService,
        audit: AuditLogRepository,
        issuer: str,
        timeout_seconds: float,
        retry_timeout_seconds: float,
    ) -> None:
        self._clients = client_repo
        self._keys = key_service
        self._audit = audit
        self._issuer = issuer
        self._timeout = timeout_seconds
        self._retry_timeout = retry_timeout_seconds

    async def push_key_revoked(self, kid: str) -> None:
        """Broadcast to every active SP. The IDP deliberately does not track
        which SP has live sessions signed by which key -- that state lives
        at each SP, not centrally -- so this fans out to all of them and
        each SP checks its own sessions for a match."""
        clients = [c for c in await self._clients.list_all() if c.is_active and c.webhook_url]
        await asyncio.gather(
            *[self._deliver(c.client_id, c.webhook_url, "key_revoked", {"kid": kid}) for c in clients]
        )

    async def push_client_revoked(self, client_id: str) -> None:
        """Targeted: only the revoked client's own SP needs to hear about this."""
        client = await self._clients.get(client_id)
        if client and client.webhook_url:
            await self._deliver(client.client_id, client.webhook_url, "client_revoked", {"client_id": client_id})

    async def push_session_ended(self, client_ids: list[str], idp_sid: str) -> None:
        """Single logout: fan out to every SP that established a session under
        this IDP session (see idp_session_clients), excluding the SP that
        originated the logout (it already knows)."""
        clients = [await self._clients.get(cid) for cid in client_ids]
        await asyncio.gather(
            *[
                self._deliver(c.client_id, c.webhook_url, "session_ended", {"idp_sid": idp_sid})
                for c in clients
                if c and c.webhook_url
            ]
        )

    async def _deliver(self, client_id: str, webhook_url: str, event: EventType, data: dict[str, Any]) -> None:
        now = time.time()
        kid, private_jwk = await self._keys.get_active_signing_material()
        token = sign_jwt(
            {
                "iss": self._issuer,
                "aud": client_id,
                "event": event,
                "jti": str(uuid.uuid4()),
                "iat": int(now),
                "exp": int(now) + 60,
                **data,
            },
            private_jwk,
            kid,
        )
        outcome = await self._attempt(webhook_url, token, self._timeout)
        if not outcome:
            outcome = await self._attempt(webhook_url, token, self._retry_timeout)
        await self._audit.log(
            action="push_notification",
            target_type="client",
            target_id=client_id,
            detail={"event": event, "delivered": outcome},
            created_at=time.time(),
        )

    @staticmethod
    async def _attempt(url: str, token: str, timeout: float) -> bool:
        try:
            async with httpclient.build_async_client(timeout) as http:
                resp = await http.post(url, json={"notification": token})
                return resp.status_code < 300
        except httpx.HTTPError:
            return False
