"""
The core OIDC Authorization Code + PKCE flow.

Security-critical properties this module is responsible for, restated
plainly because they're the whole point of the system:
  - The login form only ever handles an opaque `request_id`
    (PendingAuthorization) -- the actual client_id/redirect_uri/PKCE
    parameters are re-read from the server-side record at every step, so a
    tampered hidden field cannot redirect a code to the wrong place.
  - Authorization codes are single-use, short-lived, and bound to the
    original redirect_uri + PKCE challenge. Reuse of a code is treated as a
    possible interception signal and revokes the whole IDP session it came
    from, not just the code -- defense in depth beyond what the spec
    strictly requires.
  - The `sid` (IDP session id) is embedded directly in the ID token as a
    standard OIDC claim, which is what lets an SP correlate a later
    "session_ended" push to the right local session without the IDP ever
    knowing anything about that SP's internal session representation.
"""

from __future__ import annotations

import time

from common.crypto import new_opaque_token
from common.jose_keys import sign_jwt
from common.pkce import verify_pkce
from idp.app.domain.key_service import KeyService
from idp.app.domain.session_service import IdpSessionService
from idp.app.persistence.models import AuthCode, Client, PendingAuthorization, User
from idp.app.persistence.repositories import (
    AuthCodeRepository,
    ClientRepository,
    PendingAuthorizationRepository,
    UserRepository,
)

ONLY_SUPPORTED_PKCE_METHOD = "S256"


class AuthorizationError(Exception):
    def __init__(self, error: str, description: str) -> None:
        self.error = error
        self.description = description
        super().__init__(f"{error}: {description}")


class AuthService:
    def __init__(
        self,
        pending_repo: PendingAuthorizationRepository,
        code_repo: AuthCodeRepository,
        client_repo: ClientRepository,
        user_repo: UserRepository,
        key_service: KeyService,
        session_service: IdpSessionService,
        issuer: str,
        pending_ttl_seconds: int,
        code_ttl_seconds: int,
        id_token_ttl_seconds: int,
    ) -> None:
        self._pending = pending_repo
        self._codes = code_repo
        self._clients = client_repo
        self._users = user_repo
        self._keys = key_service
        self._sessions = session_service
        self._issuer = issuer
        self._pending_ttl = pending_ttl_seconds
        self._code_ttl = code_ttl_seconds
        self._id_token_ttl = id_token_ttl_seconds

    async def start_authorization(
        self,
        client_id: str,
        redirect_uri: str,
        scope: str,
        state: str,
        nonce: str,
        code_challenge: str,
        code_challenge_method: str,
    ) -> PendingAuthorization:
        client = await self._clients.get(client_id)
        if client is None or not client.is_active:
            raise AuthorizationError("unauthorized_client", "unknown or inactive client_id")
        if redirect_uri not in client.redirect_uris:
            # Exact match only -- no prefix/substring matching, ever.
            raise AuthorizationError("invalid_request", "redirect_uri is not registered for this client")
        if code_challenge_method != ONLY_SUPPORTED_PKCE_METHOD:
            raise AuthorizationError("invalid_request", "only S256 PKCE is supported")
        if not code_challenge or not nonce or not state:
            raise AuthorizationError("invalid_request", "code_challenge, nonce, and state are required")

        now = time.time()
        pending = PendingAuthorization(
            request_id=new_opaque_token(24),
            client_id=client_id,
            redirect_uri=redirect_uri,
            scope=scope,
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            created_at=now,
            expires_at=now + self._pending_ttl,
            status="pending",
        )
        await self._pending.create(pending)
        return pending

    async def get_pending(self, request_id: str) -> PendingAuthorization:
        pending = await self._pending.get(request_id)
        if pending is None or pending.status != "pending" or pending.expires_at < time.time():
            raise AuthorizationError("invalid_request", "unknown, expired, or already-used authorization request")
        return pending

    async def issue_code(self, request_id: str, user_id: str, idp_session_id: str) -> str:
        """Completes a pending authorization for an authenticated user;
        returns the full redirect URL back to the SP, including the code
        and the original (untouched) state parameter."""
        pending = await self.get_pending(request_id)
        now = time.time()
        code = AuthCode(
            code=new_opaque_token(32),
            client_id=pending.client_id,
            user_id=user_id,
            redirect_uri=pending.redirect_uri,
            scope=pending.scope,
            nonce=pending.nonce,
            code_challenge=pending.code_challenge,
            code_challenge_method=pending.code_challenge_method,
            idp_session_id=idp_session_id,
            created_at=now,
            expires_at=now + self._code_ttl,
        )
        await self._codes.create(code)
        await self._pending.mark_completed(request_id)

        separator = "&" if "?" in pending.redirect_uri else "?"
        return f"{pending.redirect_uri}{separator}code={code.code}&state={pending.state}"

    async def exchange_code_for_id_token(
        self, code: str, code_verifier: str, redirect_uri: str, client: Client
    ) -> tuple[str, int]:
        """Returns (signed_id_token, expires_in). Raises AuthorizationError
        on any validation failure -- every branch below is load-bearing."""
        auth_code = await self._codes.get(code)
        if auth_code is None:
            raise AuthorizationError("invalid_grant", "unknown authorization code")

        if auth_code.used_at is not None:
            # Reuse of a single-use code is a strong signal of interception,
            # not just a client bug -- kill the whole IDP session it came
            # from, not merely this code. Defense in depth beyond spec.
            await self._sessions.revoke(auth_code.idp_session_id)
            raise AuthorizationError("invalid_grant", "authorization code already used")

        if auth_code.client_id != client.client_id:
            raise AuthorizationError("invalid_grant", "code was not issued to this client")
        if auth_code.redirect_uri != redirect_uri:
            raise AuthorizationError("invalid_grant", "redirect_uri does not match the original request")
        if auth_code.expires_at < time.time():
            raise AuthorizationError("invalid_grant", "authorization code expired")
        if not verify_pkce(code_verifier, auth_code.code_challenge):
            raise AuthorizationError("invalid_grant", "PKCE verification failed")

        await self._codes.mark_used(code, used_at=time.time())

        user = await self._users.get_by_id(auth_code.user_id)
        if user is None:
            raise AuthorizationError("invalid_grant", "user no longer exists")

        await self._sessions.record_client_established(auth_code.idp_session_id, client.client_id)

        now = time.time()
        kid, private_jwk = await self._keys.get_active_signing_material()
        claims = {
            "iss": self._issuer,
            "aud": client.client_id,
            "sub": user.user_id,
            "sid": auth_code.idp_session_id,
            "name": user.display_name,
            "email": user.email,
            "nonce": auth_code.nonce,
            "iat": int(now),
            "exp": int(now) + self._id_token_ttl,
            "auth_time": int(auth_code.created_at),
        }
        token = sign_jwt(claims, private_jwk, kid)
        return token, self._id_token_ttl
