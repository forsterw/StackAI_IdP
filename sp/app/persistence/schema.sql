-- Acme SP -- local schema. SQLite, WAL mode (set at connection time).
-- This is a relying party's own bookkeeping; it stores no secrets belonging
-- to the IDP or to any other SP. The one sensitive artifact an SP holds --
-- its own private key -- lives KEK-encrypted on disk, never in this DB.

PRAGMA foreign_keys = ON;

-- The SP's local session, established after a verified ID token. The
-- session_id is a high-entropy opaque token and is fine to store directly
-- (unlike a password, there is nothing to slow-hash). idp_sid and
-- signing_kid are copied from the verified ID token: idp_sid lets an
-- incoming session_ended push match the right local session; signing_kid
-- lets revalidation and key_revoked pushes kill exactly the sessions whose
-- ID token was signed by a now-untrusted key.
CREATE TABLE IF NOT EXISTS sessions (
    session_id          TEXT PRIMARY KEY,
    user_sub            TEXT NOT NULL,
    user_name           TEXT NOT NULL,
    user_email          TEXT NOT NULL,
    idp_sid             TEXT NOT NULL,
    signing_kid         TEXT NOT NULL,
    created_at          REAL NOT NULL,
    idle_expires_at     REAL NOT NULL,
    absolute_expires_at REAL NOT NULL,
    last_revalidated_at REAL NOT NULL,
    revoked_at          REAL
);
CREATE INDEX IF NOT EXISTS idx_sessions_idp_sid ON sessions(idp_sid);
CREATE INDEX IF NOT EXISTS idx_sessions_kid ON sessions(signing_kid);

-- Per-request OIDC bookkeeping while the browser round-trips to the IDP.
-- Single-use: deleted the moment the callback consumes it. Holds the PKCE
-- verifier and the nonce so the callback can prove the code is the one this
-- SP started and bind the ID token to this exact request.
CREATE TABLE IF NOT EXISTS oauth_state (
    state         TEXT PRIMARY KEY,
    code_verifier TEXT NOT NULL,
    nonce         TEXT NOT NULL,
    created_at    REAL NOT NULL,
    expires_at    REAL NOT NULL
);

-- Cache of the IDP's public JWKS, keyed by kid. Refreshed on an unknown kid
-- (rate-limited) and periodically -- so the SP does not fetch fresh on every
-- single token verification, but a rotated-in key is still picked up quickly.
CREATE TABLE IF NOT EXISTS jwks_cache (
    kid        TEXT PRIMARY KEY,
    public_jwk TEXT NOT NULL,
    cached_at  REAL NOT NULL
);

-- The "sliver of real content" for the notes flavor: a trivial per-user
-- note list, scoped by the user's sub. The metrics flavor stores nothing --
-- its dashboard number is derived deterministically from the sub.
CREATE TABLE IF NOT EXISTS notes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_sub   TEXT NOT NULL,
    body       TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notes_user ON notes(user_sub);
