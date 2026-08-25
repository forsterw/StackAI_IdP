"""
SP auth routes: kick off login, handle the OIDC callback, and log out.

Logout is careful: it revokes the LOCAL session regardless of whether the
back-channel call to the IDP's /logout succeeded. The user's intent to end
their session here is honored locally no matter what; the IDP call is what
propagates single logout to the *other* SPs, and its failure is not allowed
to strand the user in a still-logged-in state on this SP.
"""

from __future__ import annotations

import httpx
from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import RedirectResponse

from sp.app.api.templating import SP_SESSION_COOKIE
from sp.app import httpclient
from sp.app.deps import SpServices, get_sp_services
from sp.app.domain.oidc_client import OidcError

router = APIRouter(tags=["auth"])


def _set_session_cookie(response, session_id: str, services: SpServices) -> None:
    response.set_cookie(
        key=SP_SESSION_COOKIE,
        value=session_id,
        httponly=True,
        samesite="lax",
        secure=services.settings.cookie_secure,
        max_age=services.settings.session_absolute_seconds,
        path="/",
    )


@router.get("/login")
async def login(services: SpServices = Depends(get_sp_services)):
    url = await services.oidc_client.build_authorization_url()
    return RedirectResponse(url, status_code=status.HTTP_302_FOUND)


@router.get("/callback")
async def callback(
    code: str = "",
    state: str = "",
    services: SpServices = Depends(get_sp_services),
):
    try:
        session = await services.oidc_client.handle_callback(code, state)
    except OidcError:
        # Generic: back to the landing page with a neutral message.
        return RedirectResponse("/?msg=signin_failed", status_code=status.HTTP_302_FOUND)

    response = RedirectResponse("/dashboard", status_code=status.HTTP_302_FOUND)
    _set_session_cookie(response, session.session_id, services)
    return response


@router.post("/logout")
async def logout(
    request: Request,
    services: SpServices = Depends(get_sp_services),
):
    session_id = request.cookies.get(SP_SESSION_COOKIE)
    session = None
    if session_id:
        session = await services.session_service.get_live_session(session_id)

    # Best-effort back-channel logout at the IDP -- propagates single logout
    # to the other SPs. Never blocks the local logout below.
    if session is not None:
        issuer = services.settings.idp_issuer
        assertion = services.oidc_client.make_client_assertion(f"{issuer}/logout")
        try:
            async with httpclient.build_async_client(3.0) as http:
                await http.post(
                    f"{issuer}/logout",
                    json={
                        "sid": session.idp_sid,
                        "client_id": services.settings.client_id,
                        "client_assertion": assertion,
                    },
                )
        except httpx.HTTPError:
            pass  # local revocation still happens below

    if session_id:
        await services.session_service.revoke(session_id)

    response = RedirectResponse("/?msg=signed_out", status_code=status.HTTP_302_FOUND)
    response.delete_cookie(SP_SESSION_COOKIE, path="/")
    return response
