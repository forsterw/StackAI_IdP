# Acme Identity — an OIDC IdP + two relying parties, built for a security review

One **Identity Provider** (Acme Identity) and two **Service Providers** (Acme
Notes, Acme Metrics) that authenticate each other over the network using
OpenID Connect. It is built to a standard that would survive a security
review rather than to be a minimal OAuth demo: every trust boundary is
explicit, every credential is asymmetric, and the compromise-containment
story (rotation, revocation, single logout, continuous revalidation) is the
point rather than an afterthought.

- **Login is passwordless** — WebAuthn / passkeys only, phishing-resistant.
- **SP ⇄ IDP trust uses no shared secrets** — each SP authenticates with
  `private_key_jwt` (RFC 7523); the IDP only ever holds SP *public* keys.
- **Trust is continuously re-verified**, never granted once and held: short
  sessions, no refresh tokens, a 5-minute pull-based liveness check, and
  signed push notifications on revocation/logout.

---

## 1. What was built, and what was deliberately cut

### Built
- **OIDC Authorization Code + PKCE (S256 only)**, Ed25519 signatures
  everywhere, JWKS with graceful rotation and emergency revocation.
- **WebAuthn enrollment + login** against the real `webauthn` library,
  verified end-to-end (including a phishing-origin negative test) with a
  virtual Ed25519 authenticator checked into `tests/`.
- **`private_key_jwt` client authentication** with per-endpoint audience
  pinning and single-use `jti` replay protection.
- **Admin plane** (bearer-token, constant-time compared) for SP onboarding,
  key rotation/revocation, client revocation, enrollment-link minting, and an
  append-only audit log.
- **The full SP application**, run as two instances, with local sessions,
  JWKS caching, a 5-minute revalidation loop, and a signed-push webhook
  receiver.
- **Single logout** propagated back-channel to every other SP under the same
  IDP session.
- **An end-to-end test** (`tests/test_full_flow.py`) that drives all three
  services in-process and exercises enrollment → login → SSO → rotation →
  revocation → single logout → client revocation.
- **A CI security gate** (`bandit -ll`, `pip-audit`, `pytest`) that actually
  fails on real findings.

### Explicitly cut (named, not overlooked)
- **Billing** — a *consumer* of this identity layer, not part of it.
- **Production scale / HA** — SQLite-per-service and single-process
  revalidation are correctness/security demonstrations. A real deployment
  needs a shared session/revocation store (Redis, a DB cluster). Named in
  `persistence/db.py`.
- **Multi-tenant business-account/data isolation** — a different axis than the
  SP isolation this system solves.
- **TLS** — the local demo runs plain HTTP. Nothing hardcodes `http` vs
  `https`; it all derives from `settings.issuer` / origin config, so enabling
  TLS is a config change, not a rewrite. `cookie_secure` is the one flag that
  must follow the transport, and it comes from config.
- **Self-service SP onboarding / Dynamic Client Registration** — onboarding is
  admin-gated only. No self-request-then-approve flow.
- **Self-service user enrollment** — enrollment is via a one-time,
  admin-minted link a human opens in a real browser (a WebAuthn ceremony
  can't be scripted).
- **Refresh tokens** — omitted by design (see §2).
- **Rate-limiting / brute-force protection on login** — out of scope; noted.
- **mTLS on the admin plane** — bearer token instead; accepted trade-off.
- **Enumeration-resistant login** — the auth-options endpoint differs slightly
  for a known vs. unknown username (usernames here are not secrets). A fully
  resistant design would use discoverable credentials; out of scope. Named in
  `webauthn_service.py`.

---

## 2. Key decisions

### Protocol: OIDC over SAML
OIDC Authorization Code + PKCE was chosen because JWT/JWKS gives key rotation
and audience restriction almost for free, and its failure modes (alg
confusion, code interception, mix-up) are well-documented and checklist-able —
unlike SAML's XML-signature-wrapping class of bugs. **S256 PKCE only**;
`plain` is rejected. **`response_type=code` only.**

### Crypto: Ed25519, and the `"Ed25519"` JWS `alg` (not `"EdDSA"`)
Every key in the system is Ed25519. The JWS algorithm identifier is the
fully-specified string **`"Ed25519"`**, never the polymorphic `"EdDSA"`, which
**RFC 9864 (Oct 2025) deprecated** as ambiguous between Ed25519/Ed448.
`common/jose_keys.py` centralizes this as `ALG = "Ed25519"` and is the *only*
sanctioned way to verify a JWT anywhere: `decode_and_validate()` couples
signature verification with `iss`/`aud`/`exp` validation so a caller
structurally cannot verify a signature and forget to check the audience. The
`alg` allow-list is always passed explicitly; the token's own header is never
trusted to choose the verification algorithm.

### Trust model: `private_key_jwt`, no shared secrets
Each SP generates its own Ed25519 keypair **before** onboarding and hands the
IDP only the public half. A full compromise of the IDP database yields public
keys and non-secret metadata — **zero** ability to impersonate any SP. Client
assertions are:
- **audience-pinned to the specific endpoint URL** — `{issuer}/token`,
  `{issuer}/introspect`, `{issuer}/logout` are three different `aud` values, so
  an assertion minted for one endpoint can't be replayed at another; and
- **single-use** via an atomic `(client_id, jti)` insert, max age 60s.

Each SP holds its **own** KEK for its **own** private key; no KEK is shared
between services.

### The cross-SP integrity boundary
The single most important line in the system is in `sp/app/domain/oidc_client.py`:
the returned ID token is verified with `expected_audience = own_client_id`.
That is what stops an ID token minted for Acme Notes from ever being accepted
by Acme Metrics. It is never skipped, weakened, or made configurable, and it's
covered directly by `tests/test_jose_keys.py::test_cross_audience_is_rejected`.

### Key lifecycle: rotation vs. revocation asymmetry
- **Rotation (planned):** the active key moves to `retiring` and stays in the
  JWKS for a **15-minute grace window** (`key_rotation_grace_seconds=900`),
  comfortably longer than the 5-minute ID-token TTL, then a background task
  prunes it. No downtime, nobody logged out.
- **Revocation (emergency):** the key is stripped from the JWKS **immediately
  and unconditionally**, no grace period. A mid-flight login with that key
  fails — accepted collateral, because a stolen key is worse than a failed
  login.

Because `decode_and_validate` verifies only against the keys currently in the
JWKS, revocation needs no special-case code: the revoked key is simply absent.

### Session lifecycle: short, no refresh tokens, continuously revalidated
Both the IDP browser session and each SP's local session use
**30-min idle / 12-hr absolute** timeouts — NIST SP 800-63B AAL2-shaped
defaults (grounded via research during design, not picked arbitrarily).

**No refresh tokens**, by design: a refresh token is a standing credential
that extends trust without re-verification — the opposite of the goal. When a
session lapses, full WebAuthn re-authentication happens.

Trust is re-verified two ways:
- **Pull (guaranteed):** every SP calls `POST /introspect` every **5 minutes**
  for its live sessions. This bounds worst-case exposure of an established
  session to a revoked key/client at **5 minutes**, with or without push.
- **Push (best-effort, fast):** the IDP sends signed JWT notifications
  (`key_revoked` broadcast, `client_revoked`/`session_ended` targeted) on a
  single attempt + one retry, no persistent queue, always via `BackgroundTasks`
  scheduled *after* the DB mutation commits. Push is **not** the safety
  guarantee — the pull cycle is. Notifications are verified exactly like ID
  tokens (same JWKS), so there is no separate webhook secret to leak, and every
  triggered operation is idempotent, so a duplicated retry needs no dedup.

### Auth-code reuse as an interception signal
Beyond the spec minimum of rejecting a replayed code,
`exchange_code_for_id_token` **revokes the entire IDP session** the reused code
came from — treating reuse as possible interception rather than a mere client
bug.

### The two calls I'm least sure about
1. **Fail-closed introspection conflating "revoked" with "broken client."**
   `POST /introspect` returns `client_active=False` for *any* client-auth
   failure — revoked, unknown, bad signature, replay, or a genuinely buggy SP.
   A broken SP therefore logs all its users out. I judge fail-closed correct
   for a security-critical revalidation check (a broken client shouldn't get
   the benefit of the doubt), but it does turn an SP implementation bug into a
   mass logout. The alternative (distinguishing the cases) leaks information
   and invites fail-open mistakes. I kept fail-closed; it's the call I'd most
   want a second reviewer on.
2. **Single-attempt-plus-one-retry push with no queue.** If an SP is down for
   both attempts, it hears about a revocation only on its next 5-minute pull.
   That's within the stated worst-case bound, so I'm comfortable — but a
   deployment that wanted a tighter *common-case* bound during SP restarts
   would add a short persistent retry queue. I deliberately did not, to keep
   the pull cycle as the single source of the guarantee.

---

## 3. Threat model

### Data flow

```mermaid
flowchart LR
    B[User's browser<br/>+ authenticator]
    IDP[Acme Identity - IDP<br/>signing keys, sessions, clients]
    SPA[Acme Notes - SP-A]
    SPB[Acme Metrics - SP-B]
    Admin[Operator / admin CLI]

    B -- "WebAuthn ceremony (front channel)" --> IDP
    B -- "1. Sign in / redirect" --> SPA
    SPA -- "2. /authorize (PKCE)" --> IDP
    IDP -- "3. code (redirect)" --> B
    B -- "4. code" --> SPA
    SPA -- "5. /token (private_key_jwt)" --> IDP
    IDP -- "6. signed ID token (Ed25519)" --> SPA
    SPA -- "every 5 min: /introspect" --> IDP
    IDP -- "push: key_revoked / client_revoked / session_ended (signed JWT)" --> SPA
    IDP -- "push (single logout)" --> SPB
    B -. "SSO: live idp_session cookie skips login" .-> IDP
    Admin -- "Bearer token: onboard / rotate / revoke" --> IDP
```

### Adversaries considered

| Adversary | What they can attempt | Why it fails here |
|---|---|---|
| **Network attacker** | Intercept an auth code, replay tokens/assertions | PKCE S256 binds the code to the client; codes are single-use (reuse kills the IDP session); assertions are single-use and audience-pinned; ID tokens are short-lived and audience-bound. (TLS is the transport defense, out of scope for the local demo but a config flip.) |
| **Malicious end user** | Phish another user, replay a WebAuthn assertion | WebAuthn assertions are origin-bound — a phishing site cannot produce a valid one (proven by the wrong-origin negative test). Sign-count monotonicity detects cloned authenticators. |
| **Malicious / compromised SP (confused deputy)** | Use an ID token minted for it to act as another SP; end a session it didn't establish | `aud` pinning: SP-B rejects any token whose `aud` isn't SP-B. Logout requires the caller to be *linked* to the `sid` it's ending. |
| **SP database compromise** | Extract secrets to impersonate the SP or forge IDP tokens | The SP's only secret is its own private key, KEK-encrypted at rest and held in memory. Its DB holds sessions and cached *public* keys — nothing that forges an IDP token. |
| **IDP signing-key compromise** (worst case) | Forge ID tokens / pushes for any SP | This is the highest-impact row. Containment: emergency `revoke()` strips the key from the JWKS immediately; every SP drops affected sessions within 5 minutes via pull (faster via push). Rotation limits how long any one key is exposed. It does not *prevent* forgery during the window before revocation — key custody (HSM/KMS in a real deployment) is the real mitigation. |
| **Full IDP RCE** | Read the KEK from memory, mint arbitrary tokens | **Not fully contained by this design, and named as such.** Session/key design cannot defend against arbitrary code execution on the issuer; the answer is infrastructure hardening (isolation, HSM-backed keys, least privilege), which is out of scope here. |
| **Rogue admin action** | Onboard a malicious SP, revoke a legitimate key | Every admin mutation is written to an **append-only** audit log the application never updates or deletes. Detection and non-repudiation, not prevention — the honest posture for an insider with legitimate credentials. |

---

## 4. AI usage

This project was built with heavy, specific AI involvement. Concrete
examples, in the same honest register throughout:

- **The RFC 9864 `"EdDSA"` deprecation, caught mid-build.** `joserfc` warned on
  the polymorphic `"EdDSA"` algorithm identifier. Rather than suppress the
  warning, it was looked up, traced to RFC 9864 (Oct 2025) via web search, and
  fixed by switching to the fully-specified `"Ed25519"` identifier — now
  pinned as a module constant and guarded by a regression test
  (`test_alg_is_fully_specified_ed25519_not_eddsa`).
- **The WebAuthn virtual authenticator.** A software Ed25519 authenticator
  (`tests/virtual_authenticator.py`) constructs valid CBOR/COSE attestation and
  assertion objects by hand, exercised against the *real* `webauthn` library —
  including a deliberate **wrong-origin/phishing negative test** — so the
  server-side ceremony logic was proven correct before it was ever wired into
  the app, with no browser or hardware key. (COSE uses alg `-8` for Ed25519,
  a different namespace from the JWS `"Ed25519"` string — noted so the two are
  never conflated.)
- **An up-front design-review conversation before any code.** Protocol choice
  (OIDC over SAML), the zero-trust reframing that moved SP⇄IDP auth from a
  classic `client_secret` to `private_key_jwt`, and session TTLs grounded in
  NIST SP 800-63B + OWASP guidance found via search — all settled before
  implementation. One explicit human correction mattered: an initial attempt to
  jump straight into building was redirected into a proper scoping conversation
  first, which shaped every decision after it.

Mistakes and discrepancies caught while finishing the build (logged here in
the same spirit rather than papered over):

- **A real `kid`-collision bug in the pre-existing `KeyService`.** `kid` was
  `f"k-{int(time.time())}"` — second-resolution — which collided on the
  `signing_keys` primary key when a key was bootstrapped and then rotated (or
  rotated twice) inside the same wall-clock second. This surfaced immediately
  in a route smoke test (`UNIQUE constraint failed: signing_keys.kid`) and was
  fixed by appending a random suffix (`k-<epoch>-<8 hex>`). Fixed in code with
  a comment, not worked around in the caller.
- **`bandit` vs. Python 3.14.** The build ran on Python 3.14, where `bandit`
  1.8.0 crashed on every file (`'Constant' object has no attribute 's'` —
  `ast.Constant.s` was removed in 3.14). Upgrading to `bandit` 1.9.4 fixed the
  local scan; CI is nonetheless pinned to Python 3.12 so the whole security
  toolchain agrees on a version. Called out in `security.yml`.
- **`bandit` found a real medium finding, and it was fixed rather than
  silenced.** `B104` flagged `host="0.0.0.0"` in both configs. The default was
  changed to `127.0.0.1` (safer local default; containers opt into `0.0.0.0`
  via env) — keeping the CI gate genuinely able to fail.
- **A rotation-vs-anti-flood tension in the SP JWKS cache.** The SP rate-limits
  on-demand JWKS refetches (to stop a flood of garbage `kid`s in webhook
  notifications from hammering the IDP). That same limit means, in the
  sub-second end-to-end test, a brand-new active key isn't fetched in time. The
  honest resolution: the test triggers the SP's *periodic* refresh
  deterministically (that refresh is a real mechanism that, in production, runs
  every 5 minutes — well within the 15-minute rotation grace window) instead of
  sleeping. Documented at the call site and in the test.
- **A real WebAuthn interop bug the whole test suite missed.** In
  `idp/app/domain/webauthn_service.py`, both `start_registration` and
  `start_authentication` built their `PublicKeyCredentialDescriptor(id=...)`
  from `c.credential_id.encode("utf-8")`. But `credential_id` is *already* a
  base64url string; encoding it as UTF-8 bytes and then letting
  `options_to_json` base64url-encode it again produced a double-encoded,
  garbled credential ID in `allowCredentials`/`excludeCredentials`. This shipped
  through the entire original build, all 7 unit tests, and the full-flow
  integration test without being caught — because the virtual-authenticator
  harness ignores `allowCredentials`/`excludeCredentials` entirely and just
  signs with whatever key it holds, so it never exercised the one field a real
  browser depends on to locate a passkey. It surfaced only when a human ran the
  real enrollment-then-login ceremony in an actual browser: registration
  succeeded (registration doesn't use that field), but login failed with "no
  matching passkeys" in the iCloud Keychain picker even though the passkey was
  genuinely present. Root cause was confirmed by tracing the actual bytes end to
  end — comparing what the server put in `allowCredentials` against the virtual
  authenticator's own credential ID — before writing the fix, not guessed. Fix:
  decode the stored base64url string back to raw bytes before constructing the
  descriptor, at both call sites. The lesson is worth stating as a named
  limitation of the verification strategy, not just a bug that slipped through:
  unit and even full-flow integration tests built around a synthetic
  authenticator can prove the server-side verification logic is correct while
  still missing a real interoperability bug in exactly the field that only
  matters to a genuine browser/authenticator pair. That gap is inherent to
  testing WebAuthn without a real authenticator in the loop — it is not a flaw
  in how these particular tests were written.
- **A test-hermeticity bug in `tests/test_full_flow.py`, found while chasing an
  unrelated failure in this same session.** The in-process HTTP monkeypatch —
  which routes SP→IDP calls through the ASGI transport instead of the real
  network — was installed *after* the SP apps' lifespans started. SP startup
  performs an initial JWKS fetch, so on a machine with something already bound to
  port 8000 (which is exactly what happened during manual verification), that
  startup fetch escaped to the real network and poisoned the test's JWKS cache
  with the wrong issuer's keys. The result was a false failure with a misleading
  symptom — it looked like an SP `/token` bug but was actually fixture ordering.
  Fix: install the monkeypatch *before* the SP lifespans start. Confirmed by
  re-running the full suite with a real server still bound to port 8000 and
  watching it pass regardless.

---

## 5. Setup and demo

Requires Python 3.12–3.14. All commands run from the repo root.

### 5.1 Environment
```bash
python -m venv venv && . venv/bin/activate
pip install -r requirements.txt          # or requirements-dev.txt to run tests
```

### 5.2 Generate secrets
```bash
# One KEK per service (three total) + an admin token:
python -m scripts.generate_kek           # -> IDP_KEY_ENCRYPTION_KEY
python -m scripts.generate_kek           # -> SP_A_KEY_ENCRYPTION_KEY
python -m scripts.generate_kek           # -> SP_B_KEY_ENCRYPTION_KEY
python -c "import secrets; print(secrets.token_urlsafe(32))"   # -> IDP_ADMIN_BEARER_TOKEN
```
Put these in a `.env` (see `.env.example`), or export them per-shell.

### 5.3 Generate each SP's own keypair (BEFORE onboarding)
```bash
SP_KEY_ENCRYPTION_KEY=<sp_a_kek> python -m scripts.generate_sp_keypair \
    --out sp/data/sp_a_private_jwk.enc --kid sp-a-key
# prints SP-A's PUBLIC JWK — copy it for the next step

SP_KEY_ENCRYPTION_KEY=<sp_b_kek> python -m scripts.generate_sp_keypair \
    --out sp/data/sp_b_private_jwk.enc --kid sp-b-key
```

### 5.4 Start the IDP and seed users
```bash
IDP_KEY_ENCRYPTION_KEY=<idp_kek> IDP_ADMIN_BEARER_TOKEN=<admin_token> \
    python -m idp.app.main            # serves http://localhost:8000

# in a second shell (same IDP env):
IDP_KEY_ENCRYPTION_KEY=<idp_kek> IDP_ADMIN_BEARER_TOKEN=<admin_token> \
    python -m scripts.seed_users      # seeds alice, bob
```

### 5.5 Onboard both SPs (capture the returned client_ids)
```bash
python -m scripts.onboard_sp --idp-issuer http://localhost:8000 \
    --admin-token <admin_token> --client-name "Acme Notes" \
    --redirect-uri http://localhost:8100/callback \
    --webhook-url http://localhost:8100/webhooks/idp-notification \
    --public-jwk '<SP-A public JWK from 5.3>'      # prints SP_A_CLIENT_ID

python -m scripts.onboard_sp --idp-issuer http://localhost:8000 \
    --admin-token <admin_token> --client-name "Acme Metrics" \
    --redirect-uri http://localhost:8101/callback \
    --webhook-url http://localhost:8101/webhooks/idp-notification \
    --public-jwk '<SP-B public JWK from 5.3>'      # prints SP_B_CLIENT_ID
```

### 5.6 Start both SPs
```bash
SP_CLIENT_ID=<SP_A_CLIENT_ID> SP_APP_FLAVOR=notes SP_PORT=8100 \
    SP_CLIENT_NAME="Acme Notes" SP_REDIRECT_URI=http://localhost:8100/callback \
    SP_DB_PATH=sp/data/sp_a.db SP_PRIVATE_JWK_ENCRYPTED_PATH=sp/data/sp_a_private_jwk.enc \
    SP_KEY_ENCRYPTION_KEY=<sp_a_kek> python -m sp.app.main

SP_CLIENT_ID=<SP_B_CLIENT_ID> SP_APP_FLAVOR=metrics SP_PORT=8101 \
    SP_CLIENT_NAME="Acme Metrics" SP_REDIRECT_URI=http://localhost:8101/callback \
    SP_DB_PATH=sp/data/sp_b.db SP_PRIVATE_JWK_ENCRYPTED_PATH=sp/data/sp_b_private_jwk.enc \
    SP_KEY_ENCRYPTION_KEY=<sp_b_kek> python -m sp.app.main
```

### 5.7 Enroll a passkey, then demo
```bash
python -m scripts.create_enrollment_link --idp-issuer http://localhost:8000 \
    --admin-token <admin_token> --username alice        # prints an /enroll URL
```
Open that URL in a real browser and register a passkey. Then:

1. **Login** — visit `http://localhost:8100` (Acme Notes), click *Sign in*,
   complete the passkey ceremony, land on the dashboard.
2. **SSO** — visit `http://localhost:8101` (Acme Metrics), click *Sign in* — no
   passkey prompt, you're straight in (the live IDP session cookie is reused).
3. **Key rotation** — `curl -XPOST -H "Authorization: Bearer <admin_token>"
   http://localhost:8000/admin/keys/rotate`; both dashboards keep working.
4. **Key revocation** — rotate again, then `POST
   /admin/keys/<old_kid>/revoke`; within 5 minutes (or immediately via push)
   the affected sessions end and return to the landing page.
5. **Client revocation** — `POST /admin/clients/<SP_B_CLIENT_ID>/revoke`; Acme
   Metrics logs out; Acme Notes is unaffected.
6. **Single logout** — log out at one SP; any other SP under the same IDP
   session is signed out too.

Admin actions are visible at `GET /admin/audit` (Bearer-token gated).

### 5.8 Tests and the security gate
```bash
pip install -r requirements-dev.txt
pytest tests/ -q                       # unit + full end-to-end flow
bandit -r idp sp common -ll            # fails on medium+ findings
pip-audit -r requirements.txt          # fails on known CVEs
```

### 5.9 Docker (best-effort, UNVERIFIED)
`docker-compose.yml` builds all three services. It was **not** smoke-tested in
the build sandbox (no Docker there) — see the networking caveat at the top of
that file about making the issuer/origin resolve identically from the browser
and from inside the containers. Verify locally before relying on it.
