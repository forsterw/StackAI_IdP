#!/usr/bin/env python3
"""
Seed a small, fixed set of users directly into the IDP database.

Seeding is an explicit one-time action, never magic-on-boot -- that keeps
"these are the seeded users" honest. Users have NO password (WebAuthn only);
each still needs a one-time enrollment link (scripts/create_enrollment_link)
opened in a real browser to register a passkey before they can sign in.

    python -m scripts.seed_users

Reads IDP_DB_PATH from the environment (default idp/data/idp.db).
"""

from __future__ import annotations

import asyncio
import time
import uuid

from idp.app.config import IdpSettings
from idp.app.persistence.db import Database
from idp.app.persistence.models import User
from idp.app.persistence.repositories import UserRepository

_SEED = [
    ("alice", "Alice Anders", "alice@example.com"),
    ("bob", "Bob Bennett", "bob@example.com"),
]


async def main() -> None:
    # admin token / KEK aren't needed for seeding, but IdpSettings requires
    # them; allow running with whatever is already in the environment/.env.
    settings = IdpSettings()
    db = Database(settings.db_path)
    await db.connect()
    users = UserRepository(db)
    try:
        for username, display, email in _SEED:
            if await users.get_by_username(username) is not None:
                print(f"= {username} already exists, skipping")
                continue
            await users.create(
                User(
                    user_id=f"u-{uuid.uuid4().hex[:12]}",
                    username=username,
                    display_name=display,
                    email=email,
                    created_at=time.time(),
                )
            )
            print(f"+ seeded {username} ({email})")
    finally:
        await db.close()


if __name__ == "__main__":
    asyncio.run(main())
