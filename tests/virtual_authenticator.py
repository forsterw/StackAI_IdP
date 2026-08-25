"""
A virtual Ed25519 WebAuthn authenticator.

It constructs valid CBOR/COSE attestation (registration) and assertion
(authentication) objects entirely in software, so the server-side ceremony
logic can be exercised end to end against the REAL `webauthn` library with
no browser and no hardware key.

Why this is a legitimate test tool and not a bypass: a server genuinely
cannot distinguish a well-formed virtual assertion from a real one -- that
is the whole point of public-key auth. What actually stops a phishing site
is its inability to *produce* a valid assertion bound to the real origin,
and that property is proven by the wrong-origin negative test
(`register(...)`/`authenticate(..., origin=phishing_origin)` fails
verification against the real expected origin), not by anything the server
could detect about "realness".

COSE note: the credential public key here uses COSE alg -8 (EdDSA / OKP
Ed25519), which is the correct value in the COSE registry for Ed25519. That
is a different namespace from the JWS `alg` header the rest of this system
pins to the fully-specified "Ed25519" string (RFC 9864); the two do not
interact.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets

import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from webauthn.helpers import bytes_to_base64url

# authenticatorData flag bits
_FLAG_UP = 0x01  # user present
_FLAG_UV = 0x04  # user verified
_FLAG_AT = 0x40  # attested credential data included

_AAGUID = b"\x00" * 16  # a self-attesting software authenticator has a zero AAGUID


class VirtualAuthenticator:
    def __init__(self) -> None:
        self._private_key = Ed25519PrivateKey.generate()
        self.credential_id = secrets.token_bytes(32)
        self._sign_count = 0

    @property
    def credential_id_b64(self) -> str:
        return bytes_to_base64url(self.credential_id)

    def _public_key_raw(self) -> bytes:
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def _cose_public_key(self) -> bytes:
        # COSE_Key for OKP Ed25519: kty=OKP(1), alg=EdDSA(-8), crv=Ed25519(6), x=<pub>
        return cbor2.dumps(
            {
                1: 1,       # kty: OKP
                3: -8,      # alg: EdDSA
                -1: 6,      # crv: Ed25519
                -2: self._public_key_raw(),  # x-coordinate (public key)
            }
        )

    def _authenticator_data(self, rp_id: str, flags: int, include_attested: bool) -> bytes:
        rp_id_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
        data = rp_id_hash + bytes([flags]) + self._sign_count.to_bytes(4, "big")
        if include_attested:
            cose = self._cose_public_key()
            data += (
                _AAGUID
                + len(self.credential_id).to_bytes(2, "big")
                + self.credential_id
                + cose
            )
        return data

    @staticmethod
    def _client_data_json(ceremony_type: str, challenge: bytes, origin: str) -> bytes:
        return json.dumps(
            {
                "type": ceremony_type,
                "challenge": bytes_to_base64url(challenge),
                "origin": origin,
                "crossOrigin": False,
            },
            separators=(",", ":"),
        ).encode("utf-8")

    def register(self, rp_id: str, origin: str, challenge: bytes) -> dict:
        """Produce a navigator.credentials.create()-shaped response."""
        client_data = self._client_data_json("webauthn.create", challenge, origin)
        auth_data = self._authenticator_data(
            rp_id, _FLAG_UP | _FLAG_UV | _FLAG_AT, include_attested=True
        )
        attestation_object = cbor2.dumps(
            {"fmt": "none", "attStmt": {}, "authData": auth_data}
        )
        return {
            "id": self.credential_id_b64,
            "rawId": self.credential_id_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": bytes_to_base64url(client_data),
                "attestationObject": bytes_to_base64url(attestation_object),
                "transports": ["internal"],
            },
            "clientExtensionResults": {},
        }

    def authenticate(self, rp_id: str, origin: str, challenge: bytes) -> dict:
        """Produce a navigator.credentials.get()-shaped response.

        Increments the signature counter, so the server's monotonicity check
        (a cloned-authenticator detector) sees a strictly increasing value.
        """
        self._sign_count += 1
        client_data = self._client_data_json("webauthn.get", challenge, origin)
        auth_data = self._authenticator_data(
            rp_id, _FLAG_UP | _FLAG_UV, include_attested=False
        )
        signature = self._private_key.sign(
            auth_data + hashlib.sha256(client_data).digest()
        )
        return {
            "id": self.credential_id_b64,
            "rawId": self.credential_id_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": bytes_to_base64url(client_data),
                "authenticatorData": bytes_to_base64url(auth_data),
                "signature": bytes_to_base64url(signature),
                "userHandle": bytes_to_base64url(os.urandom(8)),
            },
            "clientExtensionResults": {},
        }
