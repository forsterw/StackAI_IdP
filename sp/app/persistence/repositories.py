"""
SP repository layer: the only place raw SQL lives on the SP side. Every
method returns a typed model, never a bare Row.
"""

from __future__ import annotations

import json
from typing import Any

import aiosqlite

from sp.app.persistence.db import Database
from sp.app.persistence.models import CachedKey, Note, OAuthState, SpSession


def _row(row: aiosqlite.Row) -> dict[str, Any]:
    return dict(row)


class SessionRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def create(self, s: SpSession) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "INSERT INTO sessions (session_id, user_sub, user_name, user_email, idp_sid, "
                "signing_kid, created_at, idle_expires_at, absolute_expires_at, "
                "last_revalidated_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    s.session_id, s.user_sub, s.user_name, s.user_email, s.idp_sid,
                    s.signing_kid, s.created_at, s.idle_expires_at, s.absolute_expires_at,
                    s.last_revalidated_at, s.revoked_at,
                ),
            )

    async def get(self, session_id: str) -> SpSession | None:
        cur = await self._db.conn.execute(
            "SELECT * FROM sessions WHERE session_id = ?", (session_id,)
        )
        row = await cur.fetchone()
        return SpSession(**_row(row)) if row else None

    async def list_live(self, now: float) -> list[SpSession]:
        cur = await self._db.conn.execute(
            "SELECT * FROM sessions WHERE revoked_at IS NULL AND idle_expires_at > ? "
            "AND absolute_expires_at > ?",
            (now, now),
        )
        rows = await cur.fetchall()
        return [SpSession(**_row(r)) for r in rows]

    async def touch_idle(self, session_id: str, new_idle_expires_at: float) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "UPDATE sessions SET idle_expires_at = ? WHERE session_id = ?",
                (new_idle_expires_at, session_id),
            )

    async def mark_revalidated(self, session_id: str, at: float) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "UPDATE sessions SET last_revalidated_at = ? WHERE session_id = ?",
                (at, session_id),
            )

    async def revoke(self, session_id: str, at: float) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE session_id = ? AND revoked_at IS NULL",
                (at, session_id),
            )

    async def revoke_by_idp_sid(self, idp_sid: str, at: float) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE idp_sid = ? AND revoked_at IS NULL",
                (at, idp_sid),
            )

    async def revoke_by_kid(self, kid: str, at: float) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE signing_kid = ? AND revoked_at IS NULL",
                (at, kid),
            )

    async def revoke_all(self, at: float) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE revoked_at IS NULL", (at,)
            )

    async def delete_expired(self, now: float) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "DELETE FROM sessions WHERE absolute_expires_at < ? OR "
                "(revoked_at IS NOT NULL AND revoked_at < ?)",
                (now, now - 86400),
            )


class OAuthStateRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def create(self, s: OAuthState) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "INSERT INTO oauth_state (state, code_verifier, nonce, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (s.state, s.code_verifier, s.nonce, s.created_at, s.expires_at),
            )

    async def take(self, state: str) -> OAuthState | None:
        """Single-use: fetch and delete atomically under the write lock."""
        async with self._db.write() as conn:
            cur = await conn.execute("SELECT * FROM oauth_state WHERE state = ?", (state,))
            row = await cur.fetchone()
            if row is None:
                return None
            await conn.execute("DELETE FROM oauth_state WHERE state = ?", (state,))
            return OAuthState(**_row(row))

    async def delete_expired(self, now: float) -> None:
        async with self._db.write() as conn:
            await conn.execute("DELETE FROM oauth_state WHERE expires_at < ?", (now,))


class JwksCacheRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def upsert_many(self, keys: list[CachedKey]) -> None:
        async with self._db.write() as conn:
            for k in keys:
                await conn.execute(
                    "INSERT INTO jwks_cache (kid, public_jwk, cached_at) VALUES (?, ?, ?) "
                    "ON CONFLICT(kid) DO UPDATE SET public_jwk = excluded.public_jwk, "
                    "cached_at = excluded.cached_at",
                    (k.kid, json.dumps(k.public_jwk), k.cached_at),
                )

    async def replace_all(self, keys: list[CachedKey]) -> None:
        """Replace the whole cache with a freshly fetched JWKS -- so a key
        that has left the IDP's JWKS (revoked/pruned) also leaves the cache,
        rather than lingering as a still-trusted verifier."""
        async with self._db.write() as conn:
            await conn.execute("DELETE FROM jwks_cache")
            for k in keys:
                await conn.execute(
                    "INSERT INTO jwks_cache (kid, public_jwk, cached_at) VALUES (?, ?, ?)",
                    (k.kid, json.dumps(k.public_jwk), k.cached_at),
                )

    async def get(self, kid: str) -> CachedKey | None:
        cur = await self._db.conn.execute("SELECT * FROM jwks_cache WHERE kid = ?", (kid,))
        row = await cur.fetchone()
        if row is None:
            return None
        d = _row(row)
        d["public_jwk"] = json.loads(d["public_jwk"])
        return CachedKey(**d)

    async def list_all(self) -> list[CachedKey]:
        cur = await self._db.conn.execute("SELECT * FROM jwks_cache")
        rows = await cur.fetchall()
        out = []
        for r in rows:
            d = _row(r)
            d["public_jwk"] = json.loads(d["public_jwk"])
            out.append(CachedKey(**d))
        return out

    async def newest_cached_at(self) -> float | None:
        cur = await self._db.conn.execute("SELECT MAX(cached_at) AS m FROM jwks_cache")
        row = await cur.fetchone()
        return row["m"] if row and row["m"] is not None else None


class NoteRepository:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def add(self, user_sub: str, body: str, created_at: float) -> None:
        async with self._db.write() as conn:
            await conn.execute(
                "INSERT INTO notes (user_sub, body, created_at) VALUES (?, ?, ?)",
                (user_sub, body, created_at),
            )

    async def list_for_user(self, user_sub: str) -> list[Note]:
        cur = await self._db.conn.execute(
            "SELECT * FROM notes WHERE user_sub = ? ORDER BY id DESC", (user_sub,)
        )
        rows = await cur.fetchall()
        return [Note(**_row(r)) for r in rows]
