"""
PKCE (RFC 7636) helpers.

This is *not* a custom crypto primitive: PKCE's S256 method is defined
entirely in terms of a standard hash (SHA-256, from the stdlib `hashlib`,
itself backed by OpenSSL) and base64url encoding. We only implement the
call-shape the RFC specifies; the actual cryptography is delegated.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

_VERIFIER_BYTES = 64  # -> ~86 base64url chars, well within RFC 7636's 43-128 char range


def generate_code_verifier() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(_VERIFIER_BYTES)).decode("ascii").rstrip("=")


def code_challenge_s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def verify_pkce(verifier: str, expected_challenge: str) -> bool:
    """Constant-time comparison of a presented verifier against the stored challenge."""
    computed = code_challenge_s256(verifier)
    return hmac.compare_digest(computed, expected_challenge)
