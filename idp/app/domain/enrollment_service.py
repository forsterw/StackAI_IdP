"""
Mints and redeems the one-time links used to enroll a seeded user's first
WebAuthn credential. Deliberately not self-service: only the admin CLI
script (scripts/create_enrollment_link.py) can mint one, and each link is
single-use and short-lived. This binds "whose credential is being
registered" to the token server-side, so the registration endpoints never
trust a client-supplied username for identity.
"""

from __future__ import annotations

import time

from common.crypto import new_opaque_token
from idp.app.persistence.models import EnrollmentToken
from idp.app.persistence.repositories import EnrollmentTokenRepository, UserRepository

ENROLLMENT_TOKEN_TTL_SECONDS = 900  # 15 minutes to complete enrollment


class EnrollmentError(Exception):
    pass


class EnrollmentService:
    def __init__(self, repo: EnrollmentTokenRepository, users: UserRepository) -> None:
        self._repo = repo
        self._users = users

    async def create_link(self, username: str) -> str:
        user = await self._users.get_by_username(username)
        if user is None:
            raise EnrollmentError(f"No such user: {username}")
        now = time.time()
        token = EnrollmentToken(
            token=new_opaque_token(24),
            user_id=user.user_id,
            created_at=now,
            expires_at=now + ENROLLMENT_TOKEN_TTL_SECONDS,
        )
        await self._repo.create(token)
        return token.token

    async def peek(self, token: str) -> str:
        """Validates the token WITHOUT consuming it; returns the user_id it
        was issued for. Used by GET /enroll and the register/start endpoint
        so a mere page load (or refresh) does not burn a single-use link --
        only a successful register/finish calls redeem() to consume it."""
        record = await self._repo.get(token)
        if record is None or record.used_at is not None or record.expires_at < time.time():
            raise EnrollmentError("Invalid or expired enrollment link")
        return record.user_id

    async def redeem(self, token: str) -> str:
        """Validates and consumes the token; returns the user_id it was
        issued for. Raises on anything not a clean, unused, unexpired token."""
        record = await self._repo.get(token)
        if record is None or record.used_at is not None or record.expires_at < time.time():
            raise EnrollmentError("Invalid or expired enrollment link")
        await self._repo.mark_used(token, used_at=time.time())
        return record.user_id
