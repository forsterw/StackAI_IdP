"""
The IDP's own browser session -- separate from, and much shorter-lived
than, any SP's local session. This is what makes SSO work: a second
/authorize for a different SP, presented with a live sid cookie, skips the
login form entirely (see api/authorize.py).

Idle/absolute timeouts (30 min / 12 hr) are the NIST SP 800-63B AAL2-shaped
defaults settled in the design discussion, not arbitrary numbers.
"""

from __future__ import annotations

import time

from common.crypto import new_opaque_token
from idp.app.persistence.models import IdpSession
from idp.app.persistence.repositories import IdpSessionRepository


class IdpSessionService:
    def __init__(self, repo: IdpSessionRepository, idle_seconds: int, absolute_seconds: int) -> None:
        self._repo = repo
        self._idle_seconds = idle_seconds
        self._absolute_seconds = absolute_seconds

    async def create_session(self, user_id: str) -> IdpSession:
        now = time.time()
        session = IdpSession(
            sid=new_opaque_token(32),
            user_id=user_id,
            created_at=now,
            absolute_expires_at=now + self._absolute_seconds,
            idle_expires_at=now + self._idle_seconds,
        )
        await self._repo.create(session)
        return session

    async def get_live_session(self, sid: str) -> IdpSession | None:
        session = await self._repo.get(sid)
        if session is None or not session.is_live(time.time()):
            return None
        return session

    async def touch(self, sid: str) -> None:
        """Sliding idle window: called whenever a live session is used
        (e.g. a second /authorize for another SP)."""
        await self._repo.touch_idle(sid, new_idle_expires_at=time.time() + self._idle_seconds)

    async def revoke(self, sid: str) -> None:
        await self._repo.revoke(sid, revoked_at=time.time())

    async def record_client_established(self, sid: str, client_id: str) -> None:
        """Called at successful /token exchange -- this is the only signal
        the IDP keeps about which SPs are using a given IDP session, and it
        is what single logout uses to know who to notify."""
        await self._repo.link_client(sid, client_id, established_at=time.time())

    async def linked_clients(self, sid: str) -> list[str]:
        return await self._repo.list_linked_clients(sid)
