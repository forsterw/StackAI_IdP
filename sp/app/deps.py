"""
Dependency wiring for the SP, mirroring the IDP's approach: everything is
constructed once at startup and handed to routes via Depends. The SP's own
decrypted private JWK is loaded once here (in build) and lives only in
process memory -- never re-read or re-decrypted per request.
"""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Request

from sp.app.config import SpSettings
from sp.app.domain.jwks_service import JwksService
from sp.app.domain.oidc_client import OidcClient
from sp.app.domain.revalidation_service import RevalidationService
from sp.app.domain.session_service import SpSessionService
from sp.app.persistence.db import Database
from sp.app.persistence.repositories import (
    JwksCacheRepository,
    NoteRepository,
    OAuthStateRepository,
    SessionRepository,
)


@dataclass
class SpServices:
    settings: SpSettings
    db: Database

    sessions_repo: SessionRepository
    oauth_state_repo: OAuthStateRepository
    jwks_cache_repo: JwksCacheRepository
    notes_repo: NoteRepository

    jwks_service: JwksService
    session_service: SpSessionService
    oidc_client: OidcClient
    revalidation_service: RevalidationService


def build_sp_services(settings: SpSettings, db: Database, private_jwk: dict) -> SpServices:
    sessions_repo = SessionRepository(db)
    oauth_state_repo = OAuthStateRepository(db)
    jwks_cache_repo = JwksCacheRepository(db)
    notes_repo = NoteRepository(db)

    jwks_service = JwksService(jwks_cache_repo, settings.idp_issuer)
    session_service = SpSessionService(
        sessions_repo, settings.session_idle_seconds, settings.session_absolute_seconds
    )
    oidc_client = OidcClient(
        oauth_state_repo,
        session_service,
        jwks_service,
        client_id=settings.client_id,
        private_jwk=private_jwk,
        idp_issuer=settings.idp_issuer,
        redirect_uri=settings.redirect_uri,
    )
    revalidation_service = RevalidationService(
        session_service,
        oidc_client,
        client_id=settings.client_id,
        idp_issuer=settings.idp_issuer,
        interval_seconds=settings.revalidation_interval_seconds,
    )

    return SpServices(
        settings=settings,
        db=db,
        sessions_repo=sessions_repo,
        oauth_state_repo=oauth_state_repo,
        jwks_cache_repo=jwks_cache_repo,
        notes_repo=notes_repo,
        jwks_service=jwks_service,
        session_service=session_service,
        oidc_client=oidc_client,
        revalidation_service=revalidation_service,
    )


def get_sp_services(request: Request) -> SpServices:
    return request.app.state.services
