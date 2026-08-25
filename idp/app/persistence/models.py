"""
Typed domain models for everything persisted by the IDP.

These are the shapes the repository layer returns -- distinct from the SQL
row layer (aiosqlite.Row) below it and from the API request/response
schemas above it (idp/app/api/schemas.py). Keeping the three separate means
a change to the wire format (API schema) or the storage format (SQL) can't
silently change the other.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel

ClientStatus = Literal["active", "revoked"]
KeyStatus = Literal["active", "retiring", "revoked"]
AuthorizationStatus = Literal["pending", "completed"]


class User(BaseModel):
    user_id: str
    username: str
    display_name: str
    email: str
    created_at: float


class WebAuthnCredential(BaseModel):
    credential_id: str
    user_id: str
    public_key_cose: bytes
    sign_count: int
    transports: list[str]
    created_at: float


class WebAuthnChallenge(BaseModel):
    challenge_id: str
    kind: Literal["registration", "authentication"]
    user_id: str
    challenge_b64: str
    created_at: float
    expires_at: float


class EnrollmentToken(BaseModel):
    token: str
    user_id: str
    created_at: float
    expires_at: float
    used_at: float | None = None


class Client(BaseModel):
    client_id: str
    client_name: str
    redirect_uris: list[str]
    public_jwk: dict
    webhook_url: str | None
    status: ClientStatus
    created_at: float
    revoked_at: float | None = None

    @property
    def is_active(self) -> bool:
        return self.status == "active"


class SigningKey(BaseModel):
    kid: str
    private_jwk_encrypted: str
    public_jwk: dict
    status: KeyStatus
    created_at: float
    retiring_since: float | None = None
    revoked_at: float | None = None
    prune_after: float | None = None


class PendingAuthorization(BaseModel):
    request_id: str
    client_id: str
    redirect_uri: str
    scope: str
    state: str
    nonce: str
    code_challenge: str
    code_challenge_method: str
    created_at: float
    expires_at: float
    status: AuthorizationStatus


class AuthCode(BaseModel):
    code: str
    client_id: str
    user_id: str
    redirect_uri: str
    scope: str
    nonce: str
    code_challenge: str
    code_challenge_method: str
    idp_session_id: str
    created_at: float
    expires_at: float
    used_at: float | None = None


class IdpSession(BaseModel):
    sid: str
    user_id: str
    created_at: float
    absolute_expires_at: float
    idle_expires_at: float
    revoked_at: float | None = None

    def is_live(self, now: float) -> bool:
        return self.revoked_at is None and now < self.absolute_expires_at and now < self.idle_expires_at
