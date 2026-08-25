"""
The /token endpoint (back channel). Form-encoded per OAuth convention.

Two independent authentications happen here, in order:
  1. The SP proves it is itself, via private_key_jwt (RFC 7523) -- a signed
     assertion audience-pinned to this exact endpoint URL. Failure is a
     generic 401 invalid_client; we never say *why*.
  2. The authorization code is exchanged for an ID token, which re-checks
     PKCE, single-use, redirect_uri binding, and client ownership. Failure
     is a 400 with the OAuth error/description from the domain layer.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, status
from fastapi.responses import JSONResponse

from idp.app.api.schemas import TokenResponse
from idp.app.deps import Services, get_services
from idp.app.domain.auth_service import AuthorizationError
from idp.app.domain.client_auth_service import ClientAuthError

router = APIRouter(tags=["oidc"])

_CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


@router.post("/token")
async def token(
    grant_type: str = Form(...),
    code: str = Form(...),
    redirect_uri: str = Form(...),
    client_id: str = Form(...),
    client_assertion_type: str = Form(...),
    client_assertion: str = Form(...),
    code_verifier: str = Form(...),
    services: Services = Depends(get_services),
):
    if grant_type != "authorization_code" or client_assertion_type != _CLIENT_ASSERTION_TYPE:
        return JSONResponse(
            {"error": "unsupported_grant_type"}, status_code=status.HTTP_400_BAD_REQUEST
        )

    issuer = services.settings.issuer
    try:
        client = await services.client_auth_service.authenticate(
            client_id, client_assertion, expected_audience=f"{issuer}/token"
        )
    except ClientAuthError:
        return JSONResponse(
            {"error": "invalid_client"}, status_code=status.HTTP_401_UNAUTHORIZED
        )

    try:
        id_token, expires_in = await services.auth_service.exchange_code_for_id_token(
            code, code_verifier, redirect_uri, client
        )
    except AuthorizationError as exc:
        return JSONResponse(
            {"error": exc.error, "error_description": exc.description},
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    return TokenResponse(id_token=id_token, expires_in=expires_in)
