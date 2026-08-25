"""Typed domain models for the SP's persistence layer."""

from __future__ import annotations

from pydantic import BaseModel


class SpSession(BaseModel):
    session_id: str
    user_sub: str
    user_name: str
    user_email: str
    idp_sid: str
    signing_kid: str
    created_at: float
    idle_expires_at: float
    absolute_expires_at: float
    last_revalidated_at: float
    revoked_at: float | None = None

    def is_live(self, now: float) -> bool:
        return (
            self.revoked_at is None
            and now < self.absolute_expires_at
            and now < self.idle_expires_at
        )


class OAuthState(BaseModel):
    state: str
    code_verifier: str
    nonce: str
    created_at: float
    expires_at: float


class CachedKey(BaseModel):
    kid: str
    public_jwk: dict
    cached_at: float


class Note(BaseModel):
    id: int
    user_sub: str
    body: str
    created_at: float
