"""
SP (relying party) onboarding and revocation.

Onboarding is admin-gated by construction: the only way a row lands in the
`clients` table is through this service, which is only ever invoked from
the authenticated /admin/clients route. There is no self-service or
unauthenticated registration path anywhere in this codebase.

Note what is *not* stored here: a client secret. The SP already generated
its own Ed25519 keypair before onboarding and hands us only the public
half (RFC 7523 private_key_jwt). A compromise of this database yields
public keys and non-secret metadata -- zero capability to impersonate any SP.
"""

from __future__ import annotations

import time
import uuid

from idp.app.persistence.models import Client
from idp.app.persistence.repositories import AuditLogRepository, ClientRepository


class ClientService:
    def __init__(self, repo: ClientRepository, audit: AuditLogRepository) -> None:
        self._repo = repo
        self._audit = audit

    async def register(
        self,
        client_name: str,
        redirect_uris: list[str],
        public_jwk: dict,
        webhook_url: str | None,
    ) -> Client:
        client_id = f"sp-{uuid.uuid4().hex[:12]}"
        client = Client(
            client_id=client_id,
            client_name=client_name,
            redirect_uris=redirect_uris,
            public_jwk=public_jwk,
            webhook_url=webhook_url,
            status="active",
            created_at=time.time(),
        )
        await self._repo.create(client)
        await self._audit.log(
            action="client_register",
            target_type="client",
            target_id=client_id,
            detail={"client_name": client_name, "redirect_uris": redirect_uris},
            created_at=client.created_at,
        )
        return client

    async def get(self, client_id: str) -> Client | None:
        return await self._repo.get(client_id)

    async def list_all(self) -> list[Client]:
        return await self._repo.list_all()

    async def revoke(self, client_id: str) -> Client:
        client = await self._repo.get(client_id)
        if client is None:
            raise ValueError(f"Unknown client_id: {client_id}")
        now = time.time()
        await self._repo.revoke(client_id, revoked_at=now)
        await self._audit.log(
            action="client_revoke",
            target_type="client",
            target_id=client_id,
            detail={"immediate": True},
            created_at=now,
        )
        return await self._repo.get(client_id)  # re-fetch to return the post-revoke state
