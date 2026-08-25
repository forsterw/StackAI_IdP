"""
Back-channel receiver for the IDP's signed push notifications.

A push is verified EXACTLY like an ID token -- same decode_and_validate,
same JWKS, same audience pin to this SP's client_id. There is no separate
webhook secret to provision or leak; forging a push is exactly as hard as
forging an ID token. This is never circular even for a key_revoked event:
the push is always signed with the IDP's currently-active key, while the
event may concern some other, now-inactive key.

Every handler is idempotent and we always return 204 -- a duplicated
delivery (the one push retry) needs no dedup bookkeeping.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response, status

from common.jose_keys import decode_and_validate
from sp.app.deps import SpServices, get_sp_services
from sp.app.domain.oidc_client import _unverified_kid

router = APIRouter(tags=["webhook"])


@router.post("/webhooks/idp-notification")
async def idp_notification(
    request: Request,
    services: SpServices = Depends(get_sp_services),
):
    body = await request.json()
    token = body.get("notification")
    if not isinstance(token, str):
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    kid = _unverified_kid(token)
    jwks = await services.jwks_service.public_jwks_for(kid)
    try:
        claims = decode_and_validate(
            token,
            jwks,
            expected_issuer=services.settings.idp_issuer,
            expected_audience=services.settings.client_id,
        )
    except Exception:  # noqa: BLE001 - an unverifiable push is simply ignored
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    event = claims.get("event")
    if event == "key_revoked":
        await services.session_service.revoke_by_kid(claims.get("kid", ""))
    elif event == "client_revoked":
        await services.session_service.revoke_all()
    elif event == "session_ended":
        await services.session_service.revoke_by_idp_sid(claims.get("idp_sid", ""))
    # Unknown event types are ignored -- still 204, still idempotent.

    return Response(status_code=status.HTTP_204_NO_CONTENT)
