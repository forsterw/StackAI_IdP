"""
SP-side local session lifecycle -- entirely separate from the IDP's own
session. Same 30-min-idle / 12-hr-absolute policy as the IDP.

The several distinct revoke_* methods each correspond to exactly one
compromise-containment signal:
  - revoke_by_idp_sid  <- a single-logout `session_ended` push
  - revoke_by_kid      <- a `key_revoked` push OR a revalidation cycle that
                          found a signing kid no longer in the IDP's JWKS
  - revoke_all         <- a `client_revoked` push OR a revalidation cycle
                          where the IDP reported this whole client inactive
All are idempotent (they no-op on already-revoked rows), so a duplicated
push or an overlapping revalidation tick needs no dedup bookkeeping.
"""

from __future__ import annotations

import time

from common.crypto import new_opaque_token
from sp.app.persistence.models import SpSession
from sp.app.persistence.repositories import SessionRepository


class SpSessionService:
    def __init__(self, repo: SessionRepository, idle_seconds: int, absolute_seconds: int) -> None:
        self._repo = repo
        self._idle = idle_seconds
        self._absolute = absolute_seconds

    async def create_session(
        self,
        user_sub: str,
        user_name: str,
        user_email: str,
        idp_sid: str,
        signing_kid: str,
    ) -> SpSession:
        now = time.time()
        session = SpSession(
            session_id=new_opaque_token(32),
            user_sub=user_sub,
            user_name=user_name,
            user_email=user_email,
            idp_sid=idp_sid,
            signing_kid=signing_kid,
            created_at=now,
            idle_expires_at=now + self._idle,
            absolute_expires_at=now + self._absolute,
            last_revalidated_at=now,
        )
        await self._repo.create(session)
        return session

    async def get_live_session(self, session_id: str) -> SpSession | None:
        session = await self._repo.get(session_id)
        if session is None or not session.is_live(time.time()):
            return None
        return session

    async def touch_idle(self, session_id: str) -> None:
        """Slide the idle window forward on normal authenticated activity.
        This is the ONLY thing that extends a session; revalidation never
        extends, it only kills."""
        await self._repo.touch_idle(session_id, new_idle_expires_at=time.time() + self._idle)

    async def list_live(self) -> list[SpSession]:
        return await self._repo.list_live(time.time())

    async def revoke(self, session_id: str) -> None:
        await self._repo.revoke(session_id, at=time.time())

    async def revoke_by_idp_sid(self, idp_sid: str) -> None:
        await self._repo.revoke_by_idp_sid(idp_sid, at=time.time())

    async def revoke_by_kid(self, kid: str) -> None:
        await self._repo.revoke_by_kid(kid, at=time.time())

    async def revoke_all(self) -> None:
        await self._repo.revoke_all(at=time.time())
