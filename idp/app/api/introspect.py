"""
/introspect -- the pull-based liveness backstop each SP calls every 5
minutes for its live sessions. Backs the zero-trust "continuously
re-verify, never grant-once-and-hold" property: this endpoint is what
bounds worst-case exposure of an established session to a revoked key or
revoked client at 5 minutes, independent of whether any push was delivered.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from idp.app.api.schemas import IntrospectRequest, IntrospectResponse
from idp.app.deps import Services, get_services
from idp.app.domain.client_auth_service import ClientAuthError

router = APIRouter(tags=["oidc"])


@router.post("/introspect", response_model=IntrospectResponse)
async def introspect(
    body: IntrospectRequest,
    services: Services = Depends(get_services),
) -> IntrospectResponse:
    issuer = services.settings.issuer
    try:
        await services.client_auth_service.authenticate(
            body.client_id, body.client_assertion, expected_audience=f"{issuer}/introspect"
        )
    except ClientAuthError:
        # DELIBERATE fail-closed: ANY authentication failure -- revoked
        # client, unknown client, bad signature, replayed assertion, or even
        # a broken SP implementation -- yields client_active=False rather
        # than an HTTP error. The ambiguity between "you're revoked" and
        # "your own client is broken" must both cause the SP to stop
        # trusting its sessions. A broken client does not get the benefit of
        # the doubt on a security-critical revalidation check.
        return IntrospectResponse(client_active=False, valid_kids=[])

    live_kids = {jwk["kid"] for jwk in await services.key_service.get_jwks_public_keys()}
    valid_kids = [k for k in body.kids if k in live_kids]
    return IntrospectResponse(client_active=True, valid_kids=valid_kids)
