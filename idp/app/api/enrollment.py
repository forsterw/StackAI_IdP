"""
Enrollment: the one-time, admin-minted link a human opens in a real browser
to register their first passkey. A real WebAuthn registration cannot be
scripted (it needs a real authenticator), so this is the only path a
credential is ever created -- see enrollment_service.py.

The token is single-use but validated non-destructively on GET / register-
start (peek) so a page refresh doesn't burn it; only a *successful*
register/finish consumes it (redeem).
"""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import JSONResponse

from idp.app.api.schemas import (
    WebAuthnCeremonyStartResponse,
    WebAuthnRegistrationFinishRequest,
    WebAuthnRegistrationFinishResponse,
    WebAuthnRegistrationStartRequest,
)
from idp.app.api.templating import render_error, templates
from idp.app.deps import Services, get_services
from idp.app.domain.enrollment_service import EnrollmentError
from idp.app.domain.webauthn_service import WebAuthnError

router = APIRouter(tags=["enrollment"])


@router.get("/enroll")
async def enroll_page(
    request: Request,
    token: str = "",
    services: Services = Depends(get_services),
):
    try:
        await services.enrollment_service.peek(token)  # validate only, don't consume
    except EnrollmentError:
        return render_error(request)
    return templates.TemplateResponse(request, "enroll.html", {"token": token})


@router.post("/webauthn/register/start")
async def register_start(
    body: WebAuthnRegistrationStartRequest,
    services: Services = Depends(get_services),
):
    try:
        user_id = await services.enrollment_service.peek(body.token)
    except EnrollmentError:
        return JSONResponse({"error": "invalid_token"}, status_code=status.HTTP_400_BAD_REQUEST)

    user = await services.users.get_by_id(user_id)
    if user is None:
        return JSONResponse({"error": "invalid_token"}, status_code=status.HTTP_400_BAD_REQUEST)

    challenge_id, options_json = await services.webauthn_service.start_registration(user)
    return WebAuthnCeremonyStartResponse(
        challenge_id=challenge_id, options=json.loads(options_json)
    )


@router.post("/webauthn/register/finish")
async def register_finish(
    body: WebAuthnRegistrationFinishRequest,
    services: Services = Depends(get_services),
):
    try:
        # Consume the token here -- success or failure of the ceremony below
        # both burn it, which is correct: a link is one attempt.
        user_id = await services.enrollment_service.redeem(body.token)
        await services.webauthn_service.finish_registration(
            challenge_id=body.challenge_id,
            credential_json=json.dumps(body.credential),
            expected_user_id=user_id,
        )
    except (EnrollmentError, WebAuthnError):
        return JSONResponse(
            {"error": "registration_failed"}, status_code=status.HTTP_400_BAD_REQUEST
        )

    return WebAuthnRegistrationFinishResponse()
