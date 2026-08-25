"""
IDP application assembly. This is the file that makes the IDP runnable:
lifespan wiring, background maintenance loops, and router registration.

No CORS is configured: the login and enrollment pages are served by the IDP
itself, so their fetch() calls to /webauthn/* are same-origin. No user
seeding happens here either -- that is an explicit one-time script
(scripts/seed_users.py), to keep "seeded" honest rather than magic-on-boot.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI

from idp.app.api import admin, authorize, discovery, enrollment, introspect, logout, token
from idp.app.config import IdpSettings
from idp.app.deps import build_services
from idp.app.persistence.db import Database

_MAINTENANCE_INTERVAL_SECONDS = 60


async def _maintenance_loop(services) -> None:
    """Periodic pruning of expired ephemeral rows and elapsed retiring keys.

    Each sweep is wrapped so one failure never kills the loop -- a transient
    DB hiccup should not silently stop maintenance for the process lifetime.
    """
    while True:
        try:
            now = time.time()
            await services.pending_authz.delete_expired(now)
            await services.webauthn_challenges.delete_expired(now)
            await services.used_assertions.delete_expired(now)
            await services.key_service.prune_expired_retiring_keys()
        except Exception:  # noqa: BLE001 - keep the loop alive across any single failure
            pass
        await asyncio.sleep(_MAINTENANCE_INTERVAL_SECONDS)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # A test may inject explicit settings (three apps run in one process, so
    # env-var config alone can't distinguish them); production reads the env.
    settings = getattr(app.state, "settings_override", None) or IdpSettings()
    db = Database(settings.db_path)
    await db.connect()
    services = build_services(settings, db)
    app.state.services = services

    # Bootstrap signing key: generated on a fresh DB, reused on restart.
    await services.key_service.ensure_active_key()

    tasks = [asyncio.create_task(_maintenance_loop(services))]
    try:
        yield
    finally:
        for t in tasks:
            t.cancel()
        for t in tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await t
        await db.close()


def create_app(settings: IdpSettings | None = None) -> FastAPI:
    app = FastAPI(title="Acme Identity (IDP)", lifespan=lifespan)
    app.state.settings_override = settings
    app.include_router(discovery.router)
    app.include_router(authorize.router)
    app.include_router(enrollment.router)
    app.include_router(token.router)
    app.include_router(admin.router)
    app.include_router(introspect.router)
    app.include_router(logout.router)
    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    settings = IdpSettings()
    uvicorn.run(app, host=settings.host, port=settings.port)
