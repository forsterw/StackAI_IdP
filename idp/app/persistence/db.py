"""
Database connection management for the IDP.

SQLite is single-writer; we make that constraint explicit rather than
pretend it isn't there. One long-lived connection in WAL mode is shared
across the process, guarded by an asyncio.Lock for write operations, so
concurrent requests serialize safely instead of hitting "database is
locked" errors under load. This is an explicit, named scope decision (see
README) -- it is a correctness/security demonstration on a laptop-scale
workload, not something designed to survive production traffic.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

import aiosqlite

_SCHEMA_PATH = Path(__file__).parent / "schema.sql"


class Database:
    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        self._conn: aiosqlite.Connection | None = None
        self._write_lock = asyncio.Lock()

    async def connect(self) -> None:
        Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(self._db_path)
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA journal_mode=WAL;")
        await self._conn.execute("PRAGMA foreign_keys=ON;")
        await self._conn.commit()
        schema_sql = _SCHEMA_PATH.read_text()
        await self._conn.executescript(schema_sql)
        await self._conn.commit()

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database not connected -- call connect() during app startup")
        return self._conn

    @asynccontextmanager
    async def write(self) -> AsyncIterator[aiosqlite.Connection]:
        """Serialize all write transactions through a single lock.

        Every INSERT/UPDATE/DELETE in the repository layer goes through
        this context manager. Reads do not need the lock -- SQLite's WAL
        mode allows readers to proceed concurrently with a writer.
        """
        async with self._write_lock:
            yield self.conn
            await self.conn.commit()
