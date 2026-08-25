from __future__ import annotations

from pydantic import BaseModel, Field


class TokenResponse(BaseModel):
    id_token: str
    token_type: str = "Bearer"
    expires_in: int


class OAuthErrorResponse(BaseModel):
    error: str
    error_description: str


# ---- Admin: SP onboarding ----


class ClientRegisterRequest(BaseModel):
    client_name: str
    redirect_uris: list[str] = Field(min_length=1)
    public_jwk: dict
    webhook_url: str | None = None


class ClientResponse(BaseModel):
    client_id: str
    client_name: str
    redirect_uris: list[str]
    webhook_url: str | None
    status: str
    created_at: float


# ---- Admin: keys ----


class KeyResponse(BaseModel):
    kid: str
    status: str
    created_at: float
    prune_after: float | None = None


# ---- Admin: audit ----


class AuditEntryResponse(BaseModel):
    id: int
    action: str
    target_type: str
    target_id: str
    detail: dict
    created_at: float


# ---- Admin: enrollment links ----


class EnrollmentLinkRequest(BaseModel):
    username: str


class EnrollmentLinkResponse(BaseModel):
    enroll_url: str


# ---- WebAuthn: enrollment (registration ceremony) ----
# The registration flow is bound to a single-use enrollment token, never to
# a client-supplied username -- whose credential is being created is decided
# server-side from the token (see enrollment_service.py).


class WebAuthnRegistrationStartRequest(BaseModel):
    token: str


class WebAuthnCeremonyStartResponse(BaseModel):
    challenge_id: str
    options: dict


class WebAuthnRegistrationFinishRequest(BaseModel):
    token: str
    challenge_id: str
    credential: dict


class WebAuthnRegistrationFinishResponse(BaseModel):
    ok: bool = True


class WebAuthnAuthenticationStartRequest(BaseModel):
    username: str
    request_id: str  # the pending OIDC authorization this login is completing


class WebAuthnAuthenticationFinishRequest(BaseModel):
    challenge_id: str
    request_id: str
    credential: dict


class WebAuthnAuthenticationFinishResponse(BaseModel):
    redirect_to: str


# ---- Introspection (SP -> IDP liveness check, backs the pull revalidation cycle) ----


class IntrospectRequest(BaseModel):
    client_id: str
    client_assertion: str
    kids: list[str]


class IntrospectResponse(BaseModel):
    client_active: bool
    valid_kids: list[str]


# ---- Logout ----


class LogoutRequest(BaseModel):
    sid: str
    client_id: str
    client_assertion: str
