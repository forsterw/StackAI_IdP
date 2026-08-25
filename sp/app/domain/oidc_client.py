"""
The SP's OIDC client: Authorization Code + PKCE, with private_key_jwt client
authentication. This is the SP-side counterpart to the IDP's auth_service.

The single most important line in this whole system lives in
handle_callback(): the returned ID token is verified with
`decode_and_validate(..., expected_audience=own_client_id)`. That audience
check is the cross-SP integrity boundary -- it is what stops an ID token the
IDP minted for Acme Notes from ever being accepted by Acme Metrics. It is
never skipped, weakened, or made configurable.

Every credential the SP presents to the IDP (the /token assertion here, the
/introspect and /logout assertions elsewhere) is signed with the SP's OWN
Ed25519 key -- never the IDP's. The IDP verifies them against the public JWK
the SP handed over at onboarding.
"""

from __future__ import annotations

import base64
import binascii
import json
import time
import uuid
from urllib.parse import urlencode

import httpx

from common.jose_keys import decode_and_validate, sign_jwt
from common.pkce import code_challenge_s256, generate_code_verifier
from sp.app import httpclient
from sp.app.domain.jwks_service import JwksService
from sp.app.domain.session_service import SpSessionService
from sp.app.persistence.models import OAuthState, SpSession
from sp.app.persistence.repositories import OAuthStateRepository

_CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
_OAUTH_STATE_TTL_SECONDS = 300


class OidcError(Exception):
    """Generic front-door error -- callers surface a generic message to the
    user, never a reason (consistent with the whole system's posture)."""


def _unverified_kid(token: str) -> str | None:
    """Read the `kid` from a JWT header WITHOUT verifying anything. Used only
    to decide which cached key to verify *against* -- the actual trust
    decision is still made entirely by decode_and_validate below."""
    try:
        header_b64 = token.split(".", 1)[0]
        header_b64 += "=" * (-len(header_b64) % 4)
        header = json.loads(base64.urlsafe_b64decode(header_b64))
        kid = header.get("kid")
        return kid if isinstance(kid, str) else None
    except (ValueError, binascii.Error, json.JSONDecodeError):
        return None


class OidcClient:
    def __init__(
        self,
        oauth_state_repo: OAuthStateRepository,
        sessions: SpSessionService,
        jwks: JwksService,
        client_id: str,
        private_jwk: dict,
        idp_issuer: str,
        redirect_uri: str,
        timeout: float = 5.0,
    ) -> None:
        self._state_repo = oauth_state_repo
        self._sessions = sessions
        self._jwks = jwks
        self._client_id = client_id
        self._private_jwk = private_jwk
        self._kid = private_jwk["kid"]
        self._issuer = idp_issuer
        self._redirect_uri = redirect_uri
        self._timeout = timeout

    def make_client_assertion(self, audience: str) -> str:
        """A fresh single-use private_key_jwt assertion, audience-pinned to
        the exact endpoint URL it will be presented to. Reused (with
        different audiences) by the /introspect and /logout callers too."""
        now = int(time.time())
        return sign_jwt(
            {
                "iss": self._client_id,
                "sub": self._client_id,
                "aud": audience,
                "jti": uuid.uuid4().hex,
                "iat": now,
                "exp": now + 60,
            },
            self._private_jwk,
            self._kid,
        )

    async def build_authorization_url(self) -> str:
        verifier = generate_code_verifier()
        challenge = code_challenge_s256(verifier)
        state = uuid.uuid4().hex
        nonce = uuid.uuid4().hex
        now = time.time()
        await self._state_repo.create(
            OAuthState(
                state=state,
                code_verifier=verifier,
                nonce=nonce,
                created_at=now,
                expires_at=now + _OAUTH_STATE_TTL_SECONDS,
            )
        )
        query = urlencode(
            {
                "response_type": "code",
                "client_id": self._client_id,
                "redirect_uri": self._redirect_uri,
                "scope": "openid profile email",
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        return f"{self._issuer}/authorize?{query}"

    async def handle_callback(self, code: str, state: str) -> SpSession:
        stored = await self._state_repo.take(state)  # single-use: taken and deleted
        if stored is None or stored.expires_at < time.time():
            raise OidcError("invalid or expired oauth state")

        assertion = self.make_client_assertion(f"{self._issuer}/token")
        try:
            async with httpclient.build_async_client(self._timeout) as http:
                resp = await http.post(
                    f"{self._issuer}/token",
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "redirect_uri": self._redirect_uri,
                        "client_id": self._client_id,
                        "client_assertion_type": _CLIENT_ASSERTION_TYPE,
                        "client_assertion": assertion,
                        "code_verifier": stored.code_verifier,
                    },
                )
        except httpx.HTTPError as exc:
            raise OidcError("token endpoint unreachable") from exc

        if resp.status_code != 200:
            raise OidcError("token exchange failed")

        id_token = resp.json().get("id_token")
        if not id_token:
            raise OidcError("no id_token in token response")

        kid = _unverified_kid(id_token)
        jwks = await self._jwks.public_jwks_for(kid)
        try:
            # The audience pin below is the cross-SP integrity boundary.
            claims = decode_and_validate(
                id_token,
                jwks,
                expected_issuer=self._issuer,
                expected_audience=self._client_id,
            )
        except Exception as exc:  # noqa: BLE001 - any verification failure is one generic error
            raise OidcError("id_token verification failed") from exc

        if claims.get("nonce") != stored.nonce:
            raise OidcError("nonce mismatch")

        return await self._sessions.create_session(
            user_sub=claims["sub"],
            user_name=claims.get("name", ""),
            user_email=claims.get("email", ""),
            idp_sid=claims["sid"],
            signing_kid=kid or "",
        )
