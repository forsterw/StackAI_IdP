"""
Shared cryptographic helpers used by both the IDP and every SP.

Design intent (see README "Key decisions"):
  - We never implement our own signing or encryption primitives. Everything
    here is a thin, typed wrapper around `cryptography` (Fernet) and
    `argon2-cffi` (Argon2id), both vetted libraries.
  - Two distinct concerns are kept separate on purpose:
      1. `SecretBox`   -> symmetric encryption of *our own* secrets at rest
                          (e.g. an IDP signing private key, an SP's own
                          private key) using a locally-held Key Encryption
                          Key (KEK).
      2. `SecretHasher`-> one-way hashing of secrets *we must recognize but
                          never need to recover* (admin bearer tokens,
                          WebAuthn user handles if ever needed). Argon2id is
                          used, not bcrypt/sha, per current OWASP guidance.
"""

from __future__ import annotations

import secrets

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken


class SecretBox:
    """Symmetric encryption of secrets at rest, backed by Fernet (AES-128-CBC + HMAC-SHA256).

    The Key Encryption Key (KEK) is never generated implicitly and never
    hardcoded: it must be supplied by the caller (in practice, from an
    environment variable). Losing the KEK means losing the ability to
    decrypt anything it protected -- that is intentional; the KEK itself is
    the thing an operator is responsible for rotating/backing up out of
    band, the same way a KMS master key would be.
    """

    def __init__(self, kek_b64: str) -> None:
        if not kek_b64:
            raise ValueError(
                "A key-encryption-key (KEK) is required. Generate one with "
                "SecretBox.generate_kek() and set it via an environment variable; "
                "never hardcode it."
            )
        self._fernet = Fernet(kek_b64.encode("ascii"))

    @staticmethod
    def generate_kek() -> str:
        """Generate a new base64-encoded 32-byte key suitable for use as a KEK."""
        return Fernet.generate_key().decode("ascii")

    def encrypt(self, plaintext: bytes) -> bytes:
        return self._fernet.encrypt(plaintext)

    def decrypt(self, ciphertext: bytes) -> bytes:
        try:
            return self._fernet.decrypt(ciphertext)
        except InvalidToken as exc:
            raise ValueError("Ciphertext could not be decrypted with the configured KEK") from exc

    def encrypt_str(self, plaintext: str) -> str:
        return self.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt_str(self, ciphertext: str) -> str:
        return self.decrypt(ciphertext.encode("ascii")).decode("utf-8")


class SecretHasher:
    """One-way hashing for secrets we must verify but should never be able to recover.

    Used for: admin bearer tokens. Argon2id via argon2-cffi, OWASP-recommended
    defaults (the library's defaults already target ~19 MiB / a few ms which
    is in line with current OWASP Password Storage Cheat Sheet guidance).
    """

    def __init__(self) -> None:
        self._hasher = PasswordHasher()

    def hash(self, secret: str) -> str:
        return self._hasher.hash(secret)

    def verify(self, secret: str, hashed: str) -> bool:
        try:
            return self._hasher.verify(hashed, secret)
        except VerifyMismatchError:
            return False
        except Exception:
            # Any malformed-hash / unknown-format error is treated as "does not verify"
            # rather than propagated, so callers can't be tricked into a 500 that
            # leaks information about *why* verification failed.
            return False

    def needs_rehash(self, hashed: str) -> bool:
        return self._hasher.check_needs_rehash(hashed)


def new_opaque_token(entropy_bytes: int = 32) -> str:
    """A cryptographically random, URL-safe opaque token.

    Used for session IDs, authorization codes, and any other bearer-style
    identifier that must be unguessable but carries no structure of its own
    (unlike a JWT). Delegates directly to `secrets`, the stdlib's
    CSPRNG-backed module for exactly this purpose.
    """
    return secrets.token_urlsafe(entropy_bytes)
