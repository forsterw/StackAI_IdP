"""
Repository layer for the IDP: the only place in the codebase that writes
raw SQL. Every method returns a typed Pydantic model (idp/app/persistence/
models.py), never a bare aiosqlite.Row -- callers above this layer never
see column names or JSON-encoded columns directly.
"""

from __future__ import annotations

import json
from typing import Any

import aiosqlite

from idp.app.persistence.db import Database
from idp.app.persistence.models import (
    AuthCode,
    Client,
    EnrollmentToken,
    IdpSession,
    PendingAuthorization,
    SigningKey,
    User,
    WebAuthnChallenge,
    WebAuthnCredential,
)


def _row(row: aiosqlite.Row) -> dict[str, Any]:
    return dict(row)


class UserRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def create(self, user: User) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "INSERT INTO users (user_id, username, display_name, email, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (user.user_id, user.username, user.display_name, user.email, user.created_at),
            )

    async def get_by_username(self, username: str) -> User | None:
        cur = await self._db.conn.execute("SELECT * FROM users WHERE username = ?", (username,))
        row = await cur.fetchone()
        return User(**_row(row)) if row else None

    async def get_by_id(self, user_id: str) -> User | None:
        cur = await self._db.conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,))
        row = await cur.fetchone()
        return User(**_row(row)) if row else None

    async def list_all(self) -> list[User]:
        cur = await self._db.conn.execute("SELECT * FROM users ORDER BY username")
        rows = await cur.fetchall()
        return [User(**_row(r)) for r in rows]


class WebAuthnCredentialRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def create(self, cred: WebAuthnCredential) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "INSERT INTO webauthn_credentials "
                "(credential_id, user_id, public_key_cose, sign_count, transports, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    cred.credential_id,
                    cred.user_id,
                    cred.public_key_cose,
                    cred.sign_count,
                    json.dumps(cred.transports),
                    cred.created_at,
                ),
            )

    async def get_by_credential_id(self, credential_id: str) -> WebAuthnCredential | None:
        cur = await self._db.conn.execute(
            "SELECT * FROM webauthn_credentials WHERE credential_id = ?", (credential_id,)
        )
        row = await cur.fetchone()
        if not row:
            return None
        d = _row(row)
        d["transports"] = json.loads(d["transports"])
        return WebAuthnCredential(**d)

    async def list_for_user(self, user_id: str) -> list[WebAuthnCredential]:
        cur = await self._db.conn.execute(
            "SELECT * FROM webauthn_credentials WHERE user_id = ?", (user_id,)
        )
        rows = await cur.fetchall()
        out = []
        for r in rows:
            d = _row(r)
            d["transports"] = json.loads(d["transports"])
            out.append(WebAuthnCredential(**d))
        return out

    async def update_sign_count(self, credential_id: str, sign_count: int) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "UPDATE webauthn_credentials SET sign_count = ? WHERE credential_id = ?",
                (sign_count, credential_id),
            )


class WebAuthnChallengeRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def create(self, challenge: WebAuthnChallenge) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "INSERT INTO webauthn_challenges "
                "(challenge_id, kind, user_id, challenge_b64, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    challenge.challenge_id,
                    challenge.kind,
                    challenge.user_id,
                    challenge.challenge_b64,
                    challenge.created_at,
                    challenge.expires_at,
                ),
            )

    async def get(self, challenge_id: str) -> WebAuthnChallenge | None:
        cur = await self._db.conn.execute(
            "SELECT * FROM webauthn_challenges WHERE challenge_id = ?", (challenge_id,)
        )
        row = await cur.fetchone()
        return WebAuthnChallenge(**_row(row)) if row else None

    async def delete(self, challenge_id: str) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "DELETE FROM webauthn_challenges WHERE challenge_id = ?", (challenge_id,)
            )

    async def delete_expired(self, now: float) -> None:
        async with self._db.write() as conn:
            await conn.execute("DELETE FROM webauthn_challenges WHERE expires_at < ?", (now,))


class EnrollmentTokenRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def create(self, token: EnrollmentToken) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "INSERT INTO enrollment_tokens (token, user_id, created_at, expires_at, used_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (token.token, token.user_id, token.created_at, token.expires_at, token.used_at),
            )

    async def get(self, token: str) -> EnrollmentToken | None:
        cur = await self._db.conn.execute("SELECT * FROM enrollment_tokens WHERE token = ?", (token,))
        row = await cur.fetchone()
        return EnrollmentToken(**_row(row)) if row else None

    async def mark_used(self, token: str, used_at: float) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "UPDATE enrollment_tokens SET used_at = ? WHERE token = ?", (used_at, token)
            )


class ClientRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def create(self, client: Client) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "INSERT INTO clients "
                "(client_id, client_name, redirect_uris, public_jwk, webhook_url, status, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    client.client_id,
                    client.client_name,
                    json.dumps(client.redirect_uris),
                    json.dumps(client.public_jwk),
                    client.webhook_url,
                    client.status,
                    client.created_at,
                ),
            )

    @staticmethod
    def _to_model(row: aiosqlite.Row) -> Client:
        d = _row(row)
        d["redirect_uris"] = json.loads(d["redirect_uris"])
        d["public_jwk"] = json.loads(d["public_jwk"])
        return Client(**d)

    async def get(self, client_id: str) -> Client | None:
        cur = await self._db.conn.execute("SELECT * FROM clients WHERE client_id = ?", (client_id,))
        row = await cur.fetchone()
        return self._to_model(row) if row else None

    async def list_all(self) -> list[Client]:
        cur = await self._db.conn.execute("SELECT * FROM clients ORDER BY created_at")
        rows = await cur.fetchall()
        return [self._to_model(r) for r in rows]

    async def revoke(self, client_id: str, revoked_at: float) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "UPDATE clients SET status = 'revoked', revoked_at = ? WHERE client_id = ?",
                (revoked_at, client_id),
            )


class SigningKeyRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def create(self, key: SigningKey) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "INSERT INTO signing_keys "
                "(kid, private_jwk_encrypted, public_jwk, status, created_at, "
                " retiring_since, revoked_at, prune_after) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    key.kid,
                    key.private_jwk_encrypted,
                    json.dumps(key.public_jwk),
                    key.status,
                    key.created_at,
                    key.retiring_since,
                    key.revoked_at,
                    key.prune_after,
                ),
            )

    @staticmethod
    def _to_model(row: aiosqlite.Row) -> SigningKey:
        d = _row(row)
        d["public_jwk"] = json.loads(d["public_jwk"])
        return SigningKey(**d)

    async def get(self, kid: str) -> SigningKey | None:
        cur = await self._db.conn.execute("SELECT * FROM signing_keys WHERE kid = ?", (kid,))
        row = await cur.fetchone()
        return self._to_model(row) if row else None

    async def get_active(self) -> SigningKey | None:
        """The single key currently used to sign new tokens."""
        cur = await self._db.conn.execute(
            "SELECT * FROM signing_keys WHERE status = 'active' ORDER BY created_at DESC LIMIT 1"
        )
        row = await cur.fetchone()
        return self._to_model(row) if row else None

    async def list_for_jwks(self) -> list[SigningKey]:
        """Every key that should currently be served in the public JWKS:
        active (signs new tokens) and retiring (graceful rotation grace
        window) -- never revoked."""
        cur = await self._db.conn.execute(
            "SELECT * FROM signing_keys WHERE status IN ('active', 'retiring') ORDER BY created_at"
        )
        rows = await cur.fetchall()
        return [self._to_model(r) for r in rows]

    async def list_all(self) -> list[SigningKey]:
        cur = await self._db.conn.execute("SELECT * FROM signing_keys ORDER BY created_at")
        rows = await cur.fetchall()
        return [self._to_model(r) for r in rows]

    async def mark_all_active_as_retiring(self, retiring_since: float, prune_after: float) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "UPDATE signing_keys SET status = 'retiring', retiring_since = ?, prune_after = ? "
                "WHERE status = 'active'",
                (retiring_since, prune_after),
            )

    async def mark_revoked(self, kid: str, revoked_at: float) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "UPDATE signing_keys SET status = 'revoked', revoked_at = ? WHERE kid = ?",
                (revoked_at, kid),
            )

    async def delete_pruned(self, now: float) -> list[str]:
        """Delete retiring keys whose grace window has elapsed. Returns the
        kids deleted, for audit logging."""
        cur = await self._db.conn.execute(
            "SELECT kid FROM signing_keys WHERE status = 'retiring' AND prune_after IS NOT NULL AND prune_after < ?",
            (now,),
        )
        rows = await cur.fetchall()
        kids = [r["kid"] for r in rows]
        if kids:
            async with self._db.write() as conn:
                await conn.executemany(
                    "DELETE FROM signing_keys WHERE kid = ?", [(k,) for k in kids]
                )
        return kids


class PendingAuthorizationRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def create(self, req: PendingAuthorization) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "INSERT INTO pending_authorizations "
                "(request_id, client_id, redirect_uri, scope, state, nonce, code_challenge, "
                " code_challenge_method, created_at, expires_at, status) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    req.request_id,
                    req.client_id,
                    req.redirect_uri,
                    req.scope,
                    req.state,
                    req.nonce,
                    req.code_challenge,
                    req.code_challenge_method,
                    req.created_at,
                    req.expires_at,
                    req.status,
                ),
            )

    async def get(self, request_id: str) -> PendingAuthorization | None:
        cur = await self._db.conn.execute(
            "SELECT * FROM pending_authorizations WHERE request_id = ?", (request_id,)
        )
        row = await cur.fetchone()
        return PendingAuthorization(**_row(row)) if row else None

    async def mark_completed(self, request_id: str) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "UPDATE pending_authorizations SET status = 'completed' WHERE request_id = ?",
                (request_id,),
            )

    async def delete_expired(self, now: float) -> None:
        async with self._db.write() as conn:
            await conn.execute("DELETE FROM pending_authorizations WHERE expires_at < ?", (now,))


class AuthCodeRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def create(self, code: AuthCode) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "INSERT INTO auth_codes "
                "(code, client_id, user_id, redirect_uri, scope, nonce, code_challenge, "
                " code_challenge_method, idp_session_id, created_at, expires_at, used_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    code.code,
                    code.client_id,
                    code.user_id,
                    code.redirect_uri,
                    code.scope,
                    code.nonce,
                    code.code_challenge,
                    code.code_challenge_method,
                    code.idp_session_id,
                    code.created_at,
                    code.expires_at,
                    code.used_at,
                ),
            )

    async def get(self, code: str) -> AuthCode | None:
        cur = await self._db.conn.execute("SELECT * FROM auth_codes WHERE code = ?", (code,))
        row = await cur.fetchone()
        return AuthCode(**_row(row)) if row else None

    async def mark_used(self, code: str, used_at: float) -> None:
        async with self._db.write() as conn:
            await conn.execute("UPDATE auth_codes SET used_at = ? WHERE code = ?", (used_at, code))


class IdpSessionRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def create(self, session: IdpSession) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "INSERT INTO idp_sessions "
                "(sid, user_id, created_at, absolute_expires_at, idle_expires_at, revoked_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    session.sid,
                    session.user_id,
                    session.created_at,
                    session.absolute_expires_at,
                    session.idle_expires_at,
                    session.revoked_at,
                ),
            )

    async def get(self, sid: str) -> IdpSession | None:
        cur = await self._db.conn.execute("SELECT * FROM idp_sessions WHERE sid = ?", (sid,))
        row = await cur.fetchone()
        return IdpSession(**_row(row)) if row else None

    async def touch_idle(self, sid: str, new_idle_expires_at: float) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "UPDATE idp_sessions SET idle_expires_at = ? WHERE sid = ?",
                (new_idle_expires_at, sid),
            )

    async def revoke(self, sid: str, revoked_at: float) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "UPDATE idp_sessions SET revoked_at = ? WHERE sid = ?", (revoked_at, sid)
            )

    async def link_client(self, sid: str, client_id: str, established_at: float) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "INSERT OR IGNORE INTO idp_session_clients (sid, client_id, established_at) "
                "VALUES (?, ?, ?)",
                (sid, client_id, established_at),
            )

    async def list_linked_clients(self, sid: str) -> list[str]:
        cur = await self._db.conn.execute(
            "SELECT client_id FROM idp_session_clients WHERE sid = ?", (sid,)
        )
        rows = await cur.fetchall()
        return [r["client_id"] for r in rows]


class UsedClientAssertionRepository:
    """Tracks (client_id, jti) pairs already consumed. INSERT with a
    primary-key conflict is how replay is detected -- atomic at the SQLite
    level, not a check-then-write race in application code."""

    def __init__(self, db: Database) -> None:
        self._db = db

    async def try_record(self, client_id: str, jti: str, expires_at: float) -> bool:
        """Returns True if this is the first use (recorded successfully),
        False if (client_id, jti) was already used -- i.e. a replay."""
        try:
            async with self._db.write() as conn:
                await conn.execute(
                    "INSERT INTO used_client_assertions (client_id, jti, expires_at) VALUES (?, ?, ?)",
                    (client_id, jti, expires_at),
                )
            return True
        except aiosqlite.IntegrityError:
            return False

    async def delete_expired(self, now: float) -> None:
        async with self._db.write() as conn:
            await conn.execute("DELETE FROM used_client_assertions WHERE expires_at < ?", (now,))


class AuditLogRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def log(self, action: str, target_type: str, target_id: str, detail: dict, created_at: float) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "INSERT INTO admin_audit_log (action, target_type, target_id, detail_json, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (action, target_type, target_id, json.dumps(detail), created_at),
            )

    async def list_recent(self, limit: int = 100) -> list[dict]:
        cur = await self._db.conn.execute(
            "SELECT * FROM admin_audit_log ORDER BY id DESC LIMIT ?", (limit,)
        )
        rows = await cur.fetchall()
        out = []
        for r in rows:
            d = _row(r)
            d["detail"] = json.loads(d.pop("detail_json"))
            out.append(d)
        return out
