"""
/logout -- back-channel single logout, initiated by an SP. Ends the shared
IDP session and pushes a signed session_ended event to every *other* SP
that established a session under it.

Two checks, both load-bearing:
  1. private_key_jwt authentication, audience-pinned to this endpoint URL, so
     a logout call can't be forged or replayed from a /token assertion.
  2. Defense in depth: the calling client must actually be linked to the sid
     it's trying to end. Otherwise any authenticated SP could end a session
     it never established, just by having observed the sid via SSO to the
     same IDP session. A non-linked caller gets the same generic error --
     we never leak which case it was.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response, status
from fastapi.responses import JSONResponse

from idp.app.api.schemas import LogoutRequest
from idp.app.deps import Services, get_services
from idp.app.domain.client_auth_service import ClientAuthError

router = APIRouter(tags=["oidc"])


@router.post("/logout")
async def logout(
    body: LogoutRequest,
    services: Services = Depends(get_services),
):
    issuer = services.settings.issuer
    try:
        client = await services.client_auth_service.authenticate(
            body.client_id, body.client_assertion, expected_audience=f"{issuer}/logout"
        )
    except ClientAuthError:
        return JSONResponse({"error": "invalid_client"}, status_code=status.HTTP_401_UNAUTHORIZED)

    linked = await services.session_service.linked_clients(body.sid)
    if client.client_id not in linked:
        # Generic error -- same shape whether the sid is unknown, already
        # ended, or simply not this client's to end.
        return JSONResponse({"error": "invalid_request"}, status_code=status.HTTP_400_BAD_REQUEST)

    await services.logout_service.logout(body.sid, originating_client_id=client.client_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
