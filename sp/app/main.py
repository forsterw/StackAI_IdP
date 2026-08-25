"""
SP application assembly. Built once, run as two instances (Acme Notes /
Acme Metrics) differing only by environment.

At startup the SP decrypts its OWN Ed25519 private key exactly once, with
its OWN KEK, and holds the plaintext JWK in process memory for the lifetime
of the process -- it is never re-read or re-decrypted per request, and never
written back to disk in the clear.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI

from common.crypto import SecretBox
from sp.app.api import auth, pages, webhook
from sp.app.config import SpSettings
from sp.app.deps import build_sp_services
from sp.app.persistence.db import Database

_PRUNE_INTERVAL_SECONDS = 60


def _load_private_jwk(settings: SpSettings) -> dict:
    box = SecretBox(settings.key_encryption_key)
    ciphertext = Path(settings.private_jwk_encrypted_path).read_text()
    return json.loads(box.decrypt_str(ciphertext))


async def _prune_loop(services) -> None:
    while True:
        try:
            now = time.time()
            await services.oauth_state_repo.delete_expired(now)
            await services.sessions_repo.delete_expired(now)
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(_PRUNE_INTERVAL_SECONDS)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # A test may inject explicit settings (two SP instances share the SP_ env
    # prefix, so env-var config alone can't distinguish them); production
    # reads the env.
    settings = getattr(app.state, "settings_override", None) or SpSettings()
    private_jwk = _load_private_jwk(settings)

    db = Database(settings.db_path)
    await db.connect()
    services = build_sp_services(settings, db, private_jwk)
    app.state.services = services

    # Warm the JWKS cache so the first token verification doesn't pay a fetch.
    with contextlib.suppress(Exception):
        await services.jwks_service.refresh_now()

    tasks = [
        asyncio.create_task(services.revalidation_service.run_forever()),
        asyncio.create_task(_prune_loop(services)),
    ]
    try:
        yield
    finally:
        for t in tasks:
            t.cancel()
        for t in tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await t
        await db.close()


def create_app(settings: SpSettings | None = None) -> FastAPI:
    app = FastAPI(title="Acme SP", lifespan=lifespan)
    app.state.settings_override = settings
    app.include_router(pages.router)
    app.include_router(auth.router)
    app.include_router(webhook.router)
    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    settings = SpSettings()
    uvicorn.run(app, host=settings.host, port=settings.port)
