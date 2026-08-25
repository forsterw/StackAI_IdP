"""
Dependency wiring for the IDP.

Everything is constructed once, at application startup (see main.py's
lifespan handler), and handed to route functions via FastAPI's `Depends`.
Route handlers never construct a repository or domain service themselves --
this is what keeps the API layer, domain layer, and persistence layer
actually separate rather than separate-in-name-only.
"""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Request

from common.crypto import SecretBox, SecretHasher
from idp.app.config import IdpSettings
from idp.app.domain.auth_service import AuthService
from idp.app.domain.client_auth_service import ClientAuthService
from idp.app.domain.client_service import ClientService
from idp.app.domain.enrollment_service import EnrollmentService
from idp.app.domain.key_service import KeyService
from idp.app.domain.logout_service import LogoutService
from idp.app.domain.notification_service import PushNotifier
from idp.app.domain.session_service import IdpSessionService
from idp.app.domain.webauthn_service import WebAuthnService
from idp.app.persistence.db import Database
from idp.app.persistence.repositories import (
    AuditLogRepository,
    AuthCodeRepository,
    ClientRepository,
    EnrollmentTokenRepository,
    IdpSessionRepository,
    PendingAuthorizationRepository,
    SigningKeyRepository,
    UsedClientAssertionRepository,
    UserRepository,
    WebAuthnChallengeRepository,
    WebAuthnCredentialRepository,
)


@dataclass
class Services:
    settings: IdpSettings
    db: Database
    secret_hasher: SecretHasher

    users: UserRepository
    webauthn_creds: WebAuthnCredentialRepository
    webauthn_challenges: WebAuthnChallengeRepository
    clients: ClientRepository
    signing_keys: SigningKeyRepository
    pending_authz: PendingAuthorizationRepository
    auth_codes: AuthCodeRepository
    idp_sessions: IdpSessionRepository
    used_assertions: UsedClientAssertionRepository
    enrollment_tokens: EnrollmentTokenRepository
    audit: AuditLogRepository

    key_service: KeyService
    client_service: ClientService
    webauthn_service: WebAuthnService
    session_service: IdpSessionService
    auth_service: AuthService
    client_auth_service: ClientAuthService
    notifier: PushNotifier
    logout_service: LogoutService
    enrollment_service: EnrollmentService


def build_services(settings: IdpSettings, db: Database) -> Services:
    secret_box = SecretBox(settings.key_encryption_key)
    secret_hasher = SecretHasher()

    users = UserRepository(db)
    webauthn_creds = WebAuthnCredentialRepository(db)
    webauthn_challenges = WebAuthnChallengeRepository(db)
    clients = ClientRepository(db)
    signing_keys = SigningKeyRepository(db)
    pending_authz = PendingAuthorizationRepository(db)
    auth_codes = AuthCodeRepository(db)
    idp_sessions = IdpSessionRepository(db)
    used_assertions = UsedClientAssertionRepository(db)
    enrollment_tokens = EnrollmentTokenRepository(db)
    audit = AuditLogRepository(db)

    key_service = KeyService(signing_keys, secret_box, audit, settings.key_rotation_grace_seconds)
    client_service = ClientService(clients, audit)
    webauthn_service = WebAuthnService(
        webauthn_creds,
        webauthn_challenges,
        users,
        rp_id=settings.webauthn_rp_id,
        rp_name=settings.webauthn_rp_name,
        origin=settings.webauthn_origin,
        challenge_ttl_seconds=settings.webauthn_challenge_ttl_seconds,
    )
    session_service = IdpSessionService(
        idp_sessions, settings.idp_session_idle_seconds, settings.idp_session_absolute_seconds
    )
    auth_service = AuthService(
        pending_authz,
        auth_codes,
        clients,
        users,
        key_service,
        session_service,
        issuer=settings.issuer,
        pending_ttl_seconds=settings.pending_authz_ttl_seconds,
        code_ttl_seconds=settings.auth_code_ttl_seconds,
        id_token_ttl_seconds=settings.id_token_ttl_seconds,
    )
    client_auth_service = ClientAuthService(clients, used_assertions)
    notifier = PushNotifier(
        clients,
        key_service,
        audit,
        issuer=settings.issuer,
        timeout_seconds=settings.push_timeout_seconds,
        retry_timeout_seconds=settings.push_retry_timeout_seconds,
    )
    logout_service = LogoutService(session_service, notifier)
    enrollment_service = EnrollmentService(enrollment_tokens, users)

    return Services(
        settings=settings,
        db=db,
        secret_hasher=secret_hasher,
        users=users,
        webauthn_creds=webauthn_creds,
        webauthn_challenges=webauthn_challenges,
        clients=clients,
        signing_keys=signing_keys,
        pending_authz=pending_authz,
        auth_codes=auth_codes,
        idp_sessions=idp_sessions,
        used_assertions=used_assertions,
        enrollment_tokens=enrollment_tokens,
        audit=audit,
        key_service=key_service,
        client_service=client_service,
        webauthn_service=webauthn_service,
        session_service=session_service,
        auth_service=auth_service,
        client_auth_service=client_auth_service,
        notifier=notifier,
        logout_service=logout_service,
        enrollment_service=enrollment_service,
    )


def get_services(request: Request) -> Services:
    return request.app.state.services
