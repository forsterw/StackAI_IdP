"""
IDP configuration. Every value here is either a non-secret operational
parameter (timeouts, ports) or is explicitly documented as coming from the
environment. Nothing secret is ever given a hardcoded default -- the app
refuses to start rather than silently run with a dev-only secret in a real
deployment.
"""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class IdpSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="IDP_", env_file=".env", extra="ignore")

    # Identity of this issuer. Must match exactly what SPs validate against.
    issuer: str = "http://localhost:8000"
    # Bind loopback by default (safe local default); a container/deployment
    # opts into 0.0.0.0 explicitly via IDP_HOST. Not hardcoded to all-interfaces.
    host: str = "127.0.0.1"
    port: int = 8000

    # Storage
    db_path: str = "idp/data/idp.db"

    # Secrets -- required, no default. Generate with:
    #   python -c "from common.crypto import SecretBox; print(SecretBox.generate_kek())"
    key_encryption_key: str
    admin_bearer_token: str

    # WebAuthn (RFC/W3C parameters -- must match the browser's actual origin)
    webauthn_rp_id: str = "localhost"
    webauthn_rp_name: str = "StackAI Identity"
    webauthn_origin: str = "http://localhost:8000"

    # Token / artifact lifetimes (seconds)
    pending_authz_ttl_seconds: int = 300
    webauthn_challenge_ttl_seconds: int = 120
    auth_code_ttl_seconds: int = 60
    id_token_ttl_seconds: int = 300

    # IDP browser session (drives SSO across SPs)
    idp_session_idle_seconds: int = 1800      # 30 min, NIST 800-63B AAL2-shaped default
    idp_session_absolute_seconds: int = 43200  # 12 hr
    # Set True behind TLS in a real deployment; False for the local plain-HTTP
    # demo. Nothing hardcodes http vs https -- this is the one cookie flag that
    # has to follow the transport, and it comes from config, not code.
    cookie_secure: bool = False

    # Key rotation: grace window a "retiring" key stays in the JWKS after
    # rotation, comfortably longer than the longest-lived artifact it could
    # have signed (id_token_ttl_seconds).
    key_rotation_grace_seconds: int = 900  # 15 min

    # Push notifications to SPs on revocation/logout
    push_timeout_seconds: float = 2.0
    push_retry_timeout_seconds: float = 3.0
