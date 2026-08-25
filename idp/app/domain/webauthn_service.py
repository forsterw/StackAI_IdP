"""
WebAuthn (FIDO2) login for the IDP -- replaces password-based auth entirely.

This is the standards-based version of "Duo push": a device-bound private
key, unlocked by a local biometric/PIN gesture, signs a challenge. Unlike
push-approval MFA, there is no "approve" button an attacker can spam
(MFA fatigue / push-bombing) and the ceremony is cryptographically bound to
the origin, so a phishing site cannot obtain a replayable assertion --
verified directly against the wrong-origin negative test in this project's
test suite.

Enrollment is deliberately NOT self-service in this build: seeded users get
a credential registered via a one-time CLI script (scripts/enroll_user.py).
That is a named scope cut, not an oversight -- see README.

Known accepted residual risk, named rather than hidden: the authentication
options endpoint necessarily differs in shape for a registered vs.
unregistered username, which is a (low-severity, since usernames here are
not secret) enumeration signal. A fully enumeration-resistant design would
use discoverable/resident credentials; out of scope for this build.
"""

from __future__ import annotations

import base64
import time

import webauthn
from webauthn.helpers.exceptions import InvalidAuthenticationResponse, InvalidRegistrationResponse
from webauthn.helpers.structs import PublicKeyCredentialDescriptor

from common.crypto import new_opaque_token
from idp.app.persistence.models import User, WebAuthnChallenge, WebAuthnCredential
from idp.app.persistence.repositories import (
    UserRepository,
    WebAuthnChallengeRepository,
    WebAuthnCredentialRepository,
)


class WebAuthnError(Exception):
    """Raised on any ceremony failure. Callers should map this to a generic,
    non-specific error for the end user -- never surface *why* a ceremony
    failed (wrong origin vs. bad signature vs. unknown credential all look
    the same to the person on the other end)."""


class WebAuthnService:
    def __init__(
        self,
        cred_repo: WebAuthnCredentialRepository,
        challenge_repo: WebAuthnChallengeRepository,
        user_repo: UserRepository,
        rp_id: str,
        rp_name: str,
        origin: str,
        challenge_ttl_seconds: int,
    ) -> None:
        self._creds = cred_repo
        self._challenges = challenge_repo
        self._users = user_repo
        self._rp_id = rp_id
        self._rp_name = rp_name
        self._origin = origin
        self._ttl = challenge_ttl_seconds

    # ---- Enrollment (registration ceremony) ----

    async def start_registration(self, user: User) -> tuple[str, dict]:
        existing = await self._creds.list_for_user(user.user_id)
        options = webauthn.generate_registration_options(
            rp_id=self._rp_id,
            rp_name=self._rp_name,
            user_name=user.username,
            user_id=user.user_id.encode("utf-8"),
            user_display_name=user.display_name,
            exclude_credentials=[
                # credential_id is stored base64url-encoded; a descriptor id
                # must be the RAW bytes (options_to_json re-encodes it for the
                # browser). Encoding the string directly would double-encode it
                # and no real authenticator would match.
                PublicKeyCredentialDescriptor(id=_b64url_decode(c.credential_id)) for c in existing
            ],
        )
        challenge_id = await self._store_challenge("registration", user.user_id, options.challenge)
        return challenge_id, webauthn.helpers.options_to_json(options)

    async def finish_registration(
        self, challenge_id: str, credential_json: str, expected_user_id: str | None = None
    ) -> WebAuthnCredential:
        challenge = await self._consume_challenge(challenge_id, kind="registration")
        # Defense in depth: the enrollment route passes the user_id bound to
        # the single-use token, and we refuse to register a credential if the
        # challenge wasn't the one minted for that same user -- so a valid
        # token for user A can't be paired with user B's ceremony.
        if expected_user_id is not None and challenge.user_id != expected_user_id:
            raise WebAuthnError("Registration ceremony failed")
        try:
            verified = webauthn.verify_registration_response(
                credential=credential_json,
                expected_challenge=_b64url_decode(challenge.challenge_b64),
                expected_rp_id=self._rp_id,
                expected_origin=self._origin,
            )
        except InvalidRegistrationResponse as exc:
            raise WebAuthnError("Registration ceremony failed") from exc

        cred = WebAuthnCredential(
            credential_id=_b64url_encode(verified.credential_id),
            user_id=challenge.user_id,
            public_key_cose=verified.credential_public_key,
            sign_count=verified.sign_count,
            transports=[],
            created_at=time.time(),
        )
        await self._creds.create(cred)
        return cred

    # ---- Login (authentication ceremony) ----

    async def start_authentication(self, username: str) -> tuple[str, dict]:
        user = await self._users.get_by_username(username)
        if user is None:
            # Same response shape either way -- see module docstring for the
            # residual enumeration risk this doesn't fully close.
            options = webauthn.generate_authentication_options(rp_id=self._rp_id, allow_credentials=[])
            challenge_id = await self._store_challenge("authentication", "unknown", options.challenge)
            return challenge_id, webauthn.helpers.options_to_json(options)

        creds = await self._creds.list_for_user(user.user_id)
        options = webauthn.generate_authentication_options(
            rp_id=self._rp_id,
            allow_credentials=[
                # Raw bytes, not the base64url string -- see start_registration.
                PublicKeyCredentialDescriptor(id=_b64url_decode(c.credential_id)) for c in creds
            ],
        )
        challenge_id = await self._store_challenge("authentication", user.user_id, options.challenge)
        return challenge_id, webauthn.helpers.options_to_json(options)

    async def finish_authentication(self, challenge_id: str, credential_json: str, raw_credential_id: str) -> User:
        challenge = await self._consume_challenge(challenge_id, kind="authentication")
        cred = await self._creds.get_by_credential_id(raw_credential_id)
        if cred is None or cred.user_id != challenge.user_id:
            # Generic failure -- never distinguish "no such credential" from
            # "bad signature" for the caller.
            raise WebAuthnError("Authentication ceremony failed")

        try:
            verified = webauthn.verify_authentication_response(
                credential=credential_json,
                expected_challenge=_b64url_decode(challenge.challenge_b64),
                expected_rp_id=self._rp_id,
                expected_origin=self._origin,
                credential_public_key=cred.public_key_cose,
                credential_current_sign_count=cred.sign_count,
            )
        except InvalidAuthenticationResponse as exc:
            raise WebAuthnError("Authentication ceremony failed") from exc

        # Sign-count monotonicity check happens inside verify_authentication_response
        # (it raises if the count didn't increase) -- persist the new count so a
        # cloned authenticator is detectable on its next use.
        await self._creds.update_sign_count(cred.credential_id, verified.new_sign_count)

        user = await self._users.get_by_id(cred.user_id)
        if user is None:
            raise WebAuthnError("Authentication ceremony failed")
        return user

    # ---- shared challenge bookkeeping ----

    async def _store_challenge(self, kind: str, user_id: str, challenge_bytes: bytes) -> str:
        now = time.time()
        challenge_id = new_opaque_token(16)
        await self._challenges.create(
            WebAuthnChallenge(
                challenge_id=challenge_id,
                kind=kind,  # type: ignore[arg-type]
                user_id=user_id,
                challenge_b64=_b64url_encode(challenge_bytes),
                created_at=now,
                expires_at=now + self._ttl,
            )
        )
        return challenge_id

    async def _consume_challenge(self, challenge_id: str, kind: str) -> WebAuthnChallenge:
        challenge = await self._challenges.get(challenge_id)
        if challenge is None or challenge.kind != kind:
            raise WebAuthnError("Unknown or expired ceremony")
        await self._challenges.delete(challenge_id)  # single-use, regardless of outcome
        if challenge.expires_at < time.time():
            raise WebAuthnError("Ceremony expired")
        return challenge


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)
