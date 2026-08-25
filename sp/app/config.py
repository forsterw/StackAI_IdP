"""
SP (relying party) configuration. Built once, run as two instances (Acme
Notes / Acme Metrics) that differ only by env: their client_id, their own
KEK-encrypted private key, their port, and their app_flavor.

Each SP keeps its OWN KEK for its OWN private key. It is never the IDP's
KEK -- workloads do not share key-encryption keys, that would defeat the
point of private_key_jwt.
"""

from __future__ import annotations

from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

# Brand accents, keyed by flavor. Shared neutrals live in the templates.
_ACCENTS = {"notes": "#0F766E", "metrics": "#B45309"}
_NAMES = {"notes": "Acme Notes", "metrics": "Acme Metrics"}


class SpSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SP_", env_file=".env", extra="ignore")

    # Identity of this SP, assigned by the IDP admin at onboarding.
    client_id: str = ""
    client_name: str = "Acme Notes"

    # This SP's own workload key: an encrypted Ed25519 private JWK on disk,
    # decrypted once at startup with this SP's own KEK (never the IDP's).
    private_jwk_encrypted_path: str = "sp/data/sp_private_jwk.enc"
    key_encryption_key: str

    # Trust anchor: the IDP we federate to.
    idp_issuer: str = "http://localhost:8000"

    # This SP's own callback URL, registered with the IDP at onboarding.
    redirect_uri: str = "http://localhost:8100/callback"

    # Bind loopback by default; a container/deployment opts into 0.0.0.0 via
    # SP_HOST. Not hardcoded to all-interfaces.
    host: str = "127.0.0.1"
    port: int = 8100
    db_path: str = "sp/data/sp.db"

    # Local session policy -- mirrors the IDP's exact AAL2-shaped numbers.
    session_idle_seconds: int = 1800       # 30 min
    session_absolute_seconds: int = 43200  # 12 hr

    # Pull-based liveness revalidation against the IDP's /introspect.
    revalidation_interval_seconds: int = 300  # 5 min

    # True behind TLS; False for the plain-HTTP local demo.
    cookie_secure: bool = False

    app_flavor: Literal["notes", "metrics"] = "notes"

    @property
    def accent_color(self) -> str:
        return _ACCENTS[self.app_flavor]

    @property
    def brand_name(self) -> str:
        return _NAMES[self.app_flavor]
