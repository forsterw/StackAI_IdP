"""
The /authorize endpoint (front channel) and the WebAuthn login ceremony
endpoints that complete it.

Two security properties are load-bearing here and easy to get wrong:

  1. If client_id/redirect_uri themselves fail validation, we render a
     generic error PAGE -- we never redirect the error anywhere, because the
     redirect target is exactly what we haven't validated yet. Redirecting
     an error to an unvalidated redirect_uri is the classic open-redirect
     foot-gun. Only after start_authorization() confirms the redirect_uri is
     registered is it ever safe to send anything back to it.

  2. The SSO skip: if a live idp_session cookie is present, we issue a code
     and 302 straight back to the SP without ever rendering the login form.
     The login page must never render in that path.
"""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from idp.app.api.schemas import (
    WebAuthnAuthenticationFinishRequest,
    WebAuthnAuthenticationFinishResponse,
    WebAuthnAuthenticationStartRequest,
    WebAuthnCeremonyStartResponse,
)
from idp.app.api.templating import render_error, templates
from idp.app.deps import Services, get_services
from idp.app.domain.auth_service import AuthorizationError
from idp.app.domain.webauthn_service import WebAuthnError

router = APIRouter(tags=["oidc"])

IDP_SESSION_COOKIE = "idp_session"


def _set_session_cookie(response, sid: str, services: Services) -> None:
    response.set_cookie(
        key=IDP_SESSION_COOKIE,
        value=sid,
        httponly=True,
        samesite="lax",
        secure=services.settings.cookie_secure,
        max_age=services.settings.idp_session_absolute_seconds,
        path="/",
    )


@router.get("/authorize")
async def authorize(
    request: Request,
    response_type: str = "",
    client_id: str = "",
    redirect_uri: str = "",
    scope: str = "openid",
    state: str = "",
    nonce: str = "",
    code_challenge: str = "",
    code_challenge_method: str = "",
    services: Services = Depends(get_services),
):
    if response_type != "code":
        # response_type is not the redirect target -- but we still cannot
        # safely bounce an error to an unvalidated redirect_uri, so render a page.
        return render_error(request)

    try:
        pending = await services.auth_service.start_authorization(
            client_id=client_id,
            redirect_uri=redirect_uri,
            scope=scope,
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
        )
    except AuthorizationError:
        # client_id / redirect_uri unvalidated -> generic page, never a redirect.
        return render_error(request)

    # redirect_uri is now confirmed registered. Check for an existing live
    # IDP session -- if one exists, this is the SSO moment: skip login entirely.
    sid = request.cookies.get(IDP_SESSION_COOKIE)
    if sid:
        session = await services.session_service.get_live_session(sid)
        if session is not None:
            await services.session_service.touch(sid)
            redirect_url = await services.auth_service.issue_code(
                pending.request_id, session.user_id, session.sid
            )
            return RedirectResponse(redirect_url, status_code=status.HTTP_302_FOUND)

    # No live session -> render the login form. It only ever carries the
    # opaque request_id; the OIDC params live server-side on the pending row.
    return templates.TemplateResponse(
        request, "login.html", {"request_id": pending.request_id}
    )


@router.post("/webauthn/login/start")
async def login_start(
    body: WebAuthnAuthenticationStartRequest,
    services: Services = Depends(get_services),
):
    # Confirm the pending authorization is still valid before starting a
    # ceremony against it -- a stale/forged request_id gets a generic error.
    try:
        await services.auth_service.get_pending(body.request_id)
    except AuthorizationError:
        return JSONResponse(
            {"error": "invalid_request"}, status_code=status.HTTP_400_BAD_REQUEST
        )

    challenge_id, options_json = await services.webauthn_service.start_authentication(
        body.username
    )
    return WebAuthnCeremonyStartResponse(
        challenge_id=challenge_id, options=json.loads(options_json)
    )


@router.post("/webauthn/login/finish")
async def login_finish(
    body: WebAuthnAuthenticationFinishRequest,
    services: Services = Depends(get_services),
):
    try:
        user = await services.webauthn_service.finish_authentication(
            challenge_id=body.challenge_id,
            credential_json=json.dumps(body.credential),
            raw_credential_id=body.credential["id"],
        )
        session = await services.session_service.create_session(user.user_id)
        redirect_url = await services.auth_service.issue_code(
            body.request_id, user.user_id, session.sid
        )
    except (WebAuthnError, AuthorizationError, KeyError):
        # One generic failure for every cause -- never distinguish bad
        # signature from unknown credential from expired request.
        return JSONResponse(
            {"error": "authentication_failed"},
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    payload = WebAuthnAuthenticationFinishResponse(redirect_to=redirect_url)
    response = JSONResponse(payload.model_dump())
    _set_session_cookie(response, session.sid, services)
    return response
