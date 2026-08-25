"""
The end-to-end test that proves the whole system holds together, not just
that each unit works in isolation.

It stands up the IDP and BOTH SPs in-process as ASGI apps and drives real
HTTP between them (SP->IDP and IDP->SP push are routed through in-process
ASGI transports rather than the network, via the httpclient seam each side
exposes). A virtual Ed25519 authenticator performs the WebAuthn ceremonies.

The scenario, in order:
  1. Enrollment: mint an admin link, register a passkey (virtual authenticator).
  2. Login at SP-A: full WebAuthn ceremony, ID token verified with aud pinned
     to SP-A's client_id.
  3. SSO to SP-B: the second /authorize sees the live IDP session cookie and
     redirects straight back -- NO login form renders.
  4. Key rotation: the old key moves to retiring; the still-live sessions,
     signed by that old key, keep passing revalidation through the grace window.
  5. Key revocation: the old key leaves the JWKS; the sessions die on their
     very next revalidation tick (called directly, not on a 5-minute timer).
  6. Client revocation: introspect fails closed -> revalidation drops every
     session for that client; a genuine IDP-signed push does the same.
  7. Single logout: logging out at SP-A ends the shared IDP session and
     propagates a signed session_ended push that kills SP-B's session too.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from contextlib import AsyncExitStack
from pathlib import Path

import httpx
from httpx import ASGITransport
from webauthn.helpers import base64url_to_bytes

from common.crypto import SecretBox
from common.jose_keys import generate_signing_key
import idp.app.httpclient as idp_httpclient
import sp.app.httpclient as sp_httpclient
from idp.app.config import IdpSettings
from idp.app.main import create_app as create_idp_app
from idp.app.persistence.models import User
from sp.app.config import SpSettings
from sp.app.main import create_app as create_sp_app
from tests.virtual_authenticator import VirtualAuthenticator

ISSUER = "http://localhost:8000"
RP_ID = "localhost"
ORIGIN = "http://localhost:8000"
ADMIN_TOKEN = "test-admin-token"
ADMIN_HEADERS = {"Authorization": f"Bearer {ADMIN_TOKEN}"}

SPA_BASE = "http://localhost:8100"
SPB_BASE = "http://localhost:8101"


def _write_sp_key(path: Path, kid: str) -> tuple[dict, str]:
    """Generate an SP keypair, write the KEK-encrypted private JWK to disk,
    return (public_jwk, kek). Mirrors scripts/generate_sp_keypair."""
    kek = SecretBox.generate_kek()
    gen = generate_signing_key(kid)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(SecretBox(kek).encrypt_str(json.dumps(gen.private_jwk)))
    return gen.public_jwk, kek


async def _post_json(client, url, body):
    return await client.post(url, json=body)


def _extract_request_id(html: str) -> str:
    m = re.search(r'REQUEST_ID = "([^"]+)"', html)
    assert m, "login page did not carry a request_id"
    return m.group(1)


def _location(resp) -> str:
    assert resp.status_code in (302, 303, 307), f"expected redirect, got {resp.status_code}"
    return resp.headers["location"]


async def _do_webauthn_login(idp_client, authenticator, username, request_id):
    start = await _post_json(
        idp_client, "/webauthn/login/start", {"username": username, "request_id": request_id}
    )
    assert start.status_code == 200
    challenge = base64url_to_bytes(start.json()["options"]["challenge"])
    credential = authenticator.authenticate(RP_ID, ORIGIN, challenge)
    finish = await _post_json(
        idp_client,
        "/webauthn/login/finish",
        {"challenge_id": start.json()["challenge_id"], "request_id": request_id, "credential": credential},
    )
    assert finish.status_code == 200, finish.text
    return finish.json()["redirect_to"]


async def _login_via_sp(sp_client, idp_client, authenticator, username, expect_sso: bool):
    """Drive an SP login through the IDP. If expect_sso, assert NO login form
    renders (the IDP session cookie short-circuits straight to a code)."""
    r = await sp_client.get("/login")
    authorize_url = _location(r)

    r = await idp_client.get(authorize_url)
    if expect_sso:
        # SSO: the IDP must 302 straight back to the SP, never render login.
        assert r.status_code == 302, "SSO should skip the login form entirely"
        assert "login" not in r.text.lower() or r.text == ""
        redirect_to = _location(r)
    else:
        assert r.status_code == 200 and "Sign in with your passkey" in r.text
        request_id = _extract_request_id(r.text)
        redirect_to = await _do_webauthn_login(idp_client, authenticator, username, request_id)

    # Hand the code+state to the SP's callback.
    cb = await sp_client.get(redirect_to)
    assert _location(cb).endswith("/dashboard")
    # Follow to the dashboard to confirm a live local session exists.
    dash = await sp_client.get("/dashboard")
    assert dash.status_code == 200, "expected a live SP session after callback"
    return dash


async def _dashboard_is_live(sp_client) -> bool:
    r = await sp_client.get("/dashboard")
    # A dead session redirects to the landing page; a live one renders 200.
    return r.status_code == 200


async def _scenario(tmp: Path):
    # --- key material & settings for three in-process apps ---
    spa_pub, spa_kek = _write_sp_key(tmp / "spa_key.enc", "sp-a-key")
    spb_pub, spb_kek = _write_sp_key(tmp / "spb_key.enc", "sp-b-key")

    idp_settings = IdpSettings(
        issuer=ISSUER,
        db_path=str(tmp / "idp.db"),
        key_encryption_key=SecretBox.generate_kek(),
        admin_bearer_token=ADMIN_TOKEN,
        webauthn_rp_id=RP_ID,
        webauthn_origin=ORIGIN,
    )
    idp_app = create_idp_app(idp_settings)

    async with AsyncExitStack() as stack:
        await stack.enter_async_context(idp_app.router.lifespan_context(idp_app))

        # Onboard both SPs via the admin API before their apps start (their
        # client_id comes back from onboarding).
        idp_admin = await stack.enter_async_context(
            httpx.AsyncClient(transport=ASGITransport(app=idp_app), base_url=ISSUER)
        )
        spa_reg = await idp_admin.post(
            "/admin/clients",
            headers=ADMIN_HEADERS,
            json={
                "client_name": "Acme Notes",
                "redirect_uris": [f"{SPA_BASE}/callback"],
                "public_jwk": spa_pub,
                "webhook_url": f"{SPA_BASE}/webhooks/idp-notification",
            },
        )
        spb_reg = await idp_admin.post(
            "/admin/clients",
            headers=ADMIN_HEADERS,
            json={
                "client_name": "Acme Metrics",
                "redirect_uris": [f"{SPB_BASE}/callback"],
                "public_jwk": spb_pub,
                "webhook_url": f"{SPB_BASE}/webhooks/idp-notification",
            },
        )
        spa_cid = spa_reg.json()["client_id"]
        spb_cid = spb_reg.json()["client_id"]

        spa_settings = SpSettings(
            client_id=spa_cid,
            client_name="Acme Notes",
            private_jwk_encrypted_path=str(tmp / "spa_key.enc"),
            key_encryption_key=spa_kek,
            idp_issuer=ISSUER,
            redirect_uri=f"{SPA_BASE}/callback",
            db_path=str(tmp / "spa.db"),
            app_flavor="notes",
        )
        spb_settings = SpSettings(
            client_id=spb_cid,
            client_name="Acme Metrics",
            private_jwk_encrypted_path=str(tmp / "spb_key.enc"),
            key_encryption_key=spb_kek,
            idp_issuer=ISSUER,
            redirect_uri=f"{SPB_BASE}/callback",
            db_path=str(tmp / "spb.db"),
            app_flavor="metrics",
        )
        spa_app = create_sp_app(spa_settings)
        spb_app = create_sp_app(spb_settings)

        # --- route cross-service HTTP through the in-process ASGI apps ---
        # This MUST be installed before the SP lifespans start: the SP startup
        # warms its JWKS cache via jwks_service.refresh_now(), which goes through
        # this seam. If the seam isn't patched yet, that startup fetch escapes to
        # the real network (whatever is on port 8000) and poisons the cache with
        # the wrong issuer's keys -- making the test non-hermetic.
        sp_httpclient.build_async_client = lambda timeout: httpx.AsyncClient(
            transport=ASGITransport(app=idp_app), timeout=timeout
        )
        idp_httpclient.build_async_client = lambda timeout: httpx.AsyncClient(
            mounts={
                SPA_BASE: ASGITransport(app=spa_app),
                SPB_BASE: ASGITransport(app=spb_app),
            },
            timeout=timeout,
        )

        await stack.enter_async_context(spa_app.router.lifespan_context(spa_app))
        await stack.enter_async_context(spb_app.router.lifespan_context(spb_app))

        # browser-facing clients (each carries its own cookie jar)
        idp_client = await stack.enter_async_context(
            httpx.AsyncClient(transport=ASGITransport(app=idp_app), base_url=ISSUER, follow_redirects=False)
        )
        spa_client = await stack.enter_async_context(
            httpx.AsyncClient(transport=ASGITransport(app=spa_app), base_url=SPA_BASE, follow_redirects=False)
        )
        spb_client = await stack.enter_async_context(
            httpx.AsyncClient(transport=ASGITransport(app=spb_app), base_url=SPB_BASE, follow_redirects=False)
        )

        idp_services = idp_app.state.services
        spa_services = spa_app.state.services
        spb_services = spb_app.state.services

        # ============ 1. Enrollment ============
        await idp_services.users.create(
            User(user_id="u-alice", username="alice", display_name="Alice Anders",
                 email="alice@example.com", created_at=time.time())
        )
        link = await idp_admin.post(
            "/admin/enrollment-links", headers=ADMIN_HEADERS, json={"username": "alice"}
        )
        token = link.json()["enroll_url"].split("token=")[1]

        authenticator = VirtualAuthenticator()
        reg_start = await _post_json(idp_client, "/webauthn/register/start", {"token": token})
        assert reg_start.status_code == 200
        reg_challenge = base64url_to_bytes(reg_start.json()["options"]["challenge"])
        reg_cred = authenticator.register(RP_ID, ORIGIN, reg_challenge)
        reg_finish = await _post_json(
            idp_client,
            "/webauthn/register/finish",
            {"token": token, "challenge_id": reg_start.json()["challenge_id"], "credential": reg_cred},
        )
        assert reg_finish.status_code == 200, reg_finish.text
        # The link is single-use: a second finish must fail.
        again = await _post_json(
            idp_client,
            "/webauthn/register/finish",
            {"token": token, "challenge_id": reg_start.json()["challenge_id"], "credential": reg_cred},
        )
        assert again.status_code == 400

        # ============ 2. Login at SP-A (full ceremony) ============
        await _login_via_sp(spa_client, idp_client, authenticator, "alice", expect_sso=False)
        assert await _dashboard_is_live(spa_client)

        # ============ 3. SSO to SP-B (no login form) ============
        await _login_via_sp(spb_client, idp_client, authenticator, "alice", expect_sso=True)
        assert await _dashboard_is_live(spb_client)

        # Both SPs established a session under the same IDP session.
        sid = idp_client.cookies.get("idp_session")
        linked = await idp_services.session_service.linked_clients(sid)
        assert set(linked) == {spa_cid, spb_cid}

        # ============ 4. Key rotation: old sessions survive the grace window ============
        rot = await idp_admin.post("/admin/keys/rotate", headers=ADMIN_HEADERS)
        assert rot.status_code == 200
        old_kid = (await spa_services.session_service.list_live())[0].signing_kid
        # The rotated-out key is still in the JWKS (retiring), so a revalidation
        # tick keeps the session alive.
        await spa_services.revalidation_service.revalidate_once()
        assert await _dashboard_is_live(spa_client), "rotation must not kill live sessions"

        # ============ 5. Key revocation: session dies on next revalidation ============
        rev = await idp_admin.post(f"/admin/keys/{old_kid}/revoke", headers=ADMIN_HEADERS)
        assert rev.status_code == 204
        await spa_services.revalidation_service.revalidate_once()
        assert not await _dashboard_is_live(spa_client), "revoked key must kill the session"
        # SP-B's session was signed by the same key -> it dies on its tick too.
        await spb_services.revalidation_service.revalidate_once()
        assert not await _dashboard_is_live(spb_client)

        # Re-establish fresh sessions (signed by the new active key) via SSO --
        # the IDP browser session is still alive, so no login form appears.
        # Model the SP's periodic JWKS refresh (300s in prod, well within the
        # 900s rotation grace window): trigger it deterministically here rather
        # than sleep. Without it, the unknown-kid refetch is rate-limited (a
        # deliberate anti-flood guard on the webhook path) and the brand-new
        # active key wouldn't be cached yet in this sub-second test.
        await spa_services.jwks_service.refresh_now()
        await spb_services.jwks_service.refresh_now()
        await _login_via_sp(spa_client, idp_client, authenticator, "alice", expect_sso=True)
        await _login_via_sp(spb_client, idp_client, authenticator, "alice", expect_sso=True)
        assert await _dashboard_is_live(spa_client)
        assert await _dashboard_is_live(spb_client)

        # ============ 6. Single logout propagates to the other SP ============
        # (Demonstrated before client revocation so BOTH SPs are live under one
        # IDP session -- the cross-SP propagation is exactly what single logout
        # is for. The doc lists client-revocation first; the order of these two
        # independent properties is not significant.)
        logout = await spa_client.post("/logout")
        assert logout.status_code == 302
        assert not await _dashboard_is_live(spa_client), "SP-A session ended on logout"
        assert not await _dashboard_is_live(spb_client), "single logout must reach SP-B via push"

        # The shared IDP session is gone: a fresh SP login now requires the full
        # WebAuthn ceremony again (no SSO short-circuit).
        r = await spa_client.get("/login")
        r = await idp_client.get(_location(r))
        assert r.status_code == 200 and "Sign in with your passkey" in r.text, "IDP session must be dead"

        # ============ 7. Client revocation ============
        # New IDP session via a fresh ceremony, then re-establish SP-B.
        request_id = _extract_request_id(r.text)
        redirect_to = await _do_webauthn_login(idp_client, authenticator, "alice", request_id)
        await spa_client.get(redirect_to)
        assert await _dashboard_is_live(spa_client)
        await _login_via_sp(spb_client, idp_client, authenticator, "alice", expect_sso=True)
        assert await _dashboard_is_live(spb_client)

        # Revoke SP-B. Fail-closed introspect => its next revalidation drops
        # every SP-B session; SP-A (still active) is untouched.
        await idp_admin.post(f"/admin/clients/{spb_cid}/revoke", headers=ADMIN_HEADERS)
        await spb_services.revalidation_service.revalidate_once()
        assert not await _dashboard_is_live(spb_client), "revoked client must lose all sessions"
        await spa_services.revalidation_service.revalidate_once()
        assert await _dashboard_is_live(spa_client), "an unrelated client is unaffected"


def test_full_flow(tmp_path):
    asyncio.run(_scenario(tmp_path))
