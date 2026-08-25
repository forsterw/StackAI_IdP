"""
Admin plane. Every route here is gated by a bearer token compared with
hmac.compare_digest (never ==, to avoid a timing side channel). Named scope
cut vs. mTLS -- accepted, documented in the README, not an oversight.

Every mutating domain call already writes to the append-only audit log
inside the domain layer, so routes never double-log. Revocation routes
schedule a best-effort push to affected SPs via BackgroundTasks, strictly
AFTER the source-of-truth DB mutation has already committed -- the admin
action is never blocked on or conditioned by push delivery. The SP's
5-minute /introspect cycle is the guaranteed backstop regardless.
"""

from __future__ import annotations

import hmac

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, status

from idp.app.api.schemas import (
    AuditEntryResponse,
    ClientRegisterRequest,
    ClientResponse,
    EnrollmentLinkRequest,
    EnrollmentLinkResponse,
    KeyResponse,
)
from idp.app.deps import Services, get_services
from idp.app.domain.enrollment_service import EnrollmentError
from idp.app.persistence.models import Client, SigningKey

router = APIRouter(prefix="/admin", tags=["admin"])


def require_admin(
    authorization: str = Header(default=""),
    services: Services = Depends(get_services),
) -> None:
    prefix = "Bearer "
    token = authorization[len(prefix):] if authorization.startswith(prefix) else ""
    if not hmac.compare_digest(token, services.settings.admin_bearer_token):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="unauthorized")


def _client_response(client: Client) -> ClientResponse:
    return ClientResponse(
        client_id=client.client_id,
        client_name=client.client_name,
        redirect_uris=client.redirect_uris,
        webhook_url=client.webhook_url,
        status=client.status,
        created_at=client.created_at,
    )


def _key_response(key: SigningKey) -> KeyResponse:
    return KeyResponse(
        kid=key.kid, status=key.status, created_at=key.created_at, prune_after=key.prune_after
    )


@router.post("/clients", response_model=ClientResponse, dependencies=[Depends(require_admin)])
async def register_client(
    body: ClientRegisterRequest,
    services: Services = Depends(get_services),
) -> ClientResponse:
    client = await services.client_service.register(
        client_name=body.client_name,
        redirect_uris=body.redirect_uris,
        public_jwk=body.public_jwk,
        webhook_url=body.webhook_url,
    )
    return _client_response(client)


@router.get("/clients", response_model=list[ClientResponse], dependencies=[Depends(require_admin)])
async def list_clients(services: Services = Depends(get_services)) -> list[ClientResponse]:
    return [_client_response(c) for c in await services.client_service.list_all()]


@router.post(
    "/clients/{client_id}/revoke",
    response_model=ClientResponse,
    dependencies=[Depends(require_admin)],
)
async def revoke_client(
    client_id: str,
    background_tasks: BackgroundTasks,
    services: Services = Depends(get_services),
) -> ClientResponse:
    client = await services.client_service.revoke(client_id)
    # Scheduled AFTER revoke() has committed. Delivery is best-effort; the
    # revocation is already durable regardless of whether the push lands.
    background_tasks.add_task(services.notifier.push_client_revoked, client_id)
    return _client_response(client)


@router.post("/keys/rotate", response_model=KeyResponse, dependencies=[Depends(require_admin)])
async def rotate_key(services: Services = Depends(get_services)) -> KeyResponse:
    return _key_response(await services.key_service.rotate())


@router.post(
    "/keys/{kid}/revoke",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_admin)],
)
async def revoke_key(
    kid: str,
    background_tasks: BackgroundTasks,
    services: Services = Depends(get_services),
) -> None:
    await services.key_service.revoke(kid)
    background_tasks.add_task(services.notifier.push_key_revoked, kid)


@router.get("/keys", response_model=list[KeyResponse], dependencies=[Depends(require_admin)])
async def list_keys(services: Services = Depends(get_services)) -> list[KeyResponse]:
    return [_key_response(k) for k in await services.key_service.list_all()]


@router.get("/audit", response_model=list[AuditEntryResponse], dependencies=[Depends(require_admin)])
async def list_audit(
    limit: int = 100, services: Services = Depends(get_services)
) -> list[AuditEntryResponse]:
    entries = await services.audit.list_recent(limit)
    return [AuditEntryResponse(**e) for e in entries]


@router.post(
    "/enrollment-links",
    response_model=EnrollmentLinkResponse,
    dependencies=[Depends(require_admin)],
)
async def create_enrollment_link(
    body: EnrollmentLinkRequest,
    services: Services = Depends(get_services),
) -> EnrollmentLinkResponse:
    try:
        token = await services.enrollment_service.create_link(body.username)
    except EnrollmentError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="unknown user"
        )
    issuer = services.settings.issuer
    return EnrollmentLinkResponse(enroll_url=f"{issuer}/enroll?token={token}")
