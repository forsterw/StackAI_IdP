-- StackAI IdP -- schema. SQLite, WAL mode (set at connection time).
-- Every table that stores a secret documents, in a comment, exactly what
-- protects it at rest -- nothing here is "just a column."

PRAGMA foreign_keys = ON;

-- Seeded users. No password column: authentication is WebAuthn-only.
CREATE TABLE IF NOT EXISTS users (
    user_id       TEXT PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL,
    email         TEXT NOT NULL,
    created_at    REAL NOT NULL
);

-- One row per registered authenticator (a user may enroll more than one).
-- public_key is a COSE key (opaque bytes to us) -- there is nothing secret
-- here; the private key never leaves the user's authenticator.
CREATE TABLE IF NOT EXISTS webauthn_credentials (
    credential_id   TEXT PRIMARY KEY,   -- base64url, as returned by the authenticator
    user_id         TEXT NOT NULL REFERENCES users(user_id),
    public_key_cose BLOB NOT NULL,
    sign_count      INTEGER NOT NULL DEFAULT 0,
    transports      TEXT NOT NULL DEFAULT '[]',  -- JSON list
    created_at      REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_user ON webauthn_credentials(user_id);

-- Short-lived WebAuthn ceremony state (registration or authentication).
-- Rows are deleted once consumed; a background sweep also prunes anything
-- past expires_at so a crash mid-ceremony can't leak a live challenge.
CREATE TABLE IF NOT EXISTS webauthn_challenges (
    challenge_id    TEXT PRIMARY KEY,
    kind            TEXT NOT NULL CHECK(kind IN ('registration', 'authentication')),
    user_id         TEXT NOT NULL REFERENCES users(user_id),
    challenge_b64   TEXT NOT NULL,
    created_at      REAL NOT NULL,
    expires_at      REAL NOT NULL
);

-- Single-use, admin-minted links that let a seeded user complete WebAuthn
-- registration in their own real browser (this cannot be scripted -- a
-- valid assertion requires an actual authenticator). The token binds the
-- ceremony to a specific user_id server-side, so the registration
-- endpoints never trust a client-supplied username for *whose* credential
-- is being created.
CREATE TABLE IF NOT EXISTS enrollment_tokens (
    token       TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(user_id),
    created_at  REAL NOT NULL,
    expires_at  REAL NOT NULL,
    used_at     REAL
);

-- Relying parties (SPs). Onboarding is admin-gated: rows are only ever
-- inserted via the authenticated /admin/clients endpoint, never
-- self-service. public_jwk is the SP's own key for private_key_jwt client
-- authentication (RFC 7523) -- note there is no client secret anywhere in
-- this table. Compromise of this database yields zero capability to
-- impersonate any SP, only public keys.
CREATE TABLE IF NOT EXISTS clients (
    client_id       TEXT PRIMARY KEY,
    client_name     TEXT NOT NULL,
    redirect_uris   TEXT NOT NULL,      -- JSON list, exact-match only
    public_jwk      TEXT NOT NULL,      -- JSON
    webhook_url     TEXT,               -- push-notification target for revocation/logout
    status          TEXT NOT NULL CHECK(status IN ('active', 'revoked')) DEFAULT 'active',
    created_at      REAL NOT NULL,
    revoked_at      REAL
);

-- IDP signing keys. private_jwk_encrypted is the JSON-serialized private
-- JWK encrypted with the deployment's KEK (see common/crypto.py::SecretBox)
-- before it ever touches disk -- the plaintext private key exists only in
-- process memory. status drives both rotation and emergency revocation:
--   active    -> used to sign new tokens, served in JWKS
--   retiring  -> no longer used to sign, still served in JWKS (graceful
--                rotation: old tokens keep verifying until they expire)
--   revoked   -> removed from JWKS immediately and unconditionally
--                (emergency path: no grace period, by design)
CREATE TABLE IF NOT EXISTS signing_keys (
    kid                     TEXT PRIMARY KEY,
    private_jwk_encrypted   TEXT NOT NULL,
    public_jwk              TEXT NOT NULL,
    status                  TEXT NOT NULL CHECK(status IN ('active', 'retiring', 'revoked')),
    created_at              REAL NOT NULL,
    retiring_since           REAL,
    revoked_at              REAL,
    prune_after             REAL   -- retiring keys become eligible for deletion from JWKS after this
);

-- A pinned, server-side record of an in-flight /authorize request. The
-- login form only ever carries this opaque id, never the raw OIDC
-- parameters -- so a tampered hidden field can't redirect a code to the
-- wrong client_id or redirect_uri; everything is re-read from this row.
CREATE TABLE IF NOT EXISTS pending_authorizations (
    request_id            TEXT PRIMARY KEY,
    client_id             TEXT NOT NULL REFERENCES clients(client_id),
    redirect_uri          TEXT NOT NULL,
    scope                 TEXT NOT NULL,
    state                 TEXT NOT NULL,
    nonce                 TEXT NOT NULL,
    code_challenge        TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL,
    created_at            REAL NOT NULL,
    expires_at            REAL NOT NULL,
    status                TEXT NOT NULL CHECK(status IN ('pending', 'completed')) DEFAULT 'pending'
);

-- Single-use authorization codes. TTL is short (60s) by policy in the
-- domain layer; `used_at` enforces single-use at the data layer too, so a
-- replay is rejected even if a caller's logic had a bug.
CREATE TABLE IF NOT EXISTS auth_codes (
    code                   TEXT PRIMARY KEY,
    client_id              TEXT NOT NULL REFERENCES clients(client_id),
    user_id                TEXT NOT NULL REFERENCES users(user_id),
    redirect_uri           TEXT NOT NULL,
    scope                  TEXT NOT NULL,
    nonce                  TEXT NOT NULL,
    code_challenge         TEXT NOT NULL,
    code_challenge_method  TEXT NOT NULL,
    idp_session_id         TEXT NOT NULL REFERENCES idp_sessions(sid),
    created_at             REAL NOT NULL,
    expires_at             REAL NOT NULL,
    used_at                REAL
);

-- The IDP's own browser session (what makes SSO across SPs possible: a
-- second /authorize for a different client, with a live sid cookie, skips
-- the login form entirely).
CREATE TABLE IF NOT EXISTS idp_sessions (
    sid                TEXT PRIMARY KEY,
    user_id            TEXT NOT NULL REFERENCES users(user_id),
    created_at         REAL NOT NULL,
    absolute_expires_at REAL NOT NULL,
    idle_expires_at    REAL NOT NULL,
    revoked_at         REAL
);

-- Which SPs actually established a session under a given IDP session --
-- populated at successful /token exchange, never guessed. This is what
-- back-channel single logout uses to know who to push to; the IDP still
-- never sees or stores any SP's local session identifier.
CREATE TABLE IF NOT EXISTS idp_session_clients (
    sid          TEXT NOT NULL REFERENCES idp_sessions(sid),
    client_id    TEXT NOT NULL REFERENCES clients(client_id),
    established_at REAL NOT NULL,
    PRIMARY KEY (sid, client_id)
);

-- Replay protection for SP client assertions (private_key_jwt, RFC 7523).
-- Each assertion carries a jti; a second use of the same (client_id, jti)
-- is rejected even though the signature would still verify -- an
-- assertion is proof of possession of the SP's key *at signing time*, not
-- a bearer credential to be reused. Rows past their own expiry are inert
-- and periodically swept.
CREATE TABLE IF NOT EXISTS used_client_assertions (
    client_id   TEXT NOT NULL,
    jti         TEXT NOT NULL,
    expires_at  REAL NOT NULL,
    PRIMARY KEY (client_id, jti)
);

-- Append-only. Every admin action (onboarding, revocation, rotation)
-- writes exactly one row here; rows are never updated or deleted by the
-- application.
CREATE TABLE IF NOT EXISTS admin_audit_log (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    action       TEXT NOT NULL,
    target_type  TEXT NOT NULL,
    target_id    TEXT NOT NULL,
    detail_json  TEXT NOT NULL,
    created_at   REAL NOT NULL
);
