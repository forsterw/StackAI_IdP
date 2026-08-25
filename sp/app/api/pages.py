"""
The SP's user-facing pages: a plain landing page and the post-login
dashboard with its per-flavor "sliver of real content".

There are no dead-end error pages. Any session-kill event (logout,
revocation, single logout) simply lands the user back on the landing page
with a neutral "session ended, please sign in again" message -- never a
reason.
"""

from __future__ import annotations

import hashlib
import time

from fastapi import APIRouter, Depends, Form, Request, status
from fastapi.responses import RedirectResponse

from sp.app.api.templating import SP_SESSION_COOKIE, templates
from sp.app.deps import SpServices, get_sp_services
from sp.app.persistence.models import SpSession

_MESSAGES = {
    "signed_out": "You've been signed out.",
    "signin_failed": "Session ended. Please sign in again.",
    "session_ended": "Session ended. Please sign in again.",
}


async def _current_session(request: Request, services: SpServices) -> SpSession | None:
    session_id = request.cookies.get(SP_SESSION_COOKIE)
    if not session_id:
        return None
    return await services.session_service.get_live_session(session_id)


def _base_context(services: SpServices) -> dict:
    return {
        "brand_name": services.settings.brand_name,
        "accent": services.settings.accent_color,
        "flavor": services.settings.app_flavor,
    }


router = APIRouter(tags=["pages"])


@router.get("/")
async def landing(
    request: Request,
    msg: str = "",
    services: SpServices = Depends(get_sp_services),
):
    session = await _current_session(request, services)
    if session is not None:
        return RedirectResponse("/dashboard", status_code=status.HTTP_302_FOUND)
    ctx = _base_context(services)
    ctx["message"] = _MESSAGES.get(msg, "")
    return templates.TemplateResponse(request, "landing.html", ctx)


@router.get("/dashboard")
async def dashboard(
    request: Request,
    services: SpServices = Depends(get_sp_services),
):
    session = await _current_session(request, services)
    if session is None:
        return RedirectResponse("/?msg=session_ended", status_code=status.HTTP_302_FOUND)

    # Normal authenticated activity slides the idle window forward.
    await services.session_service.touch_idle(session.session_id)

    ctx = _base_context(services)
    ctx.update(
        {
            "user_name": session.user_name or session.user_sub,
            "user_email": session.user_email,
            "absolute_expires_at": int(session.absolute_expires_at),
            "idle_expires_at": int(session.idle_expires_at),
        }
    )

    if services.settings.app_flavor == "notes":
        notes = await services.notes_repo.list_for_user(session.user_sub)
        ctx["notes"] = notes
    else:
        # Deterministic dummy metric derived from the user's sub -- no real
        # data, but stable per user so the demo looks alive.
        digest = hashlib.sha256(session.user_sub.encode("utf-8")).hexdigest()
        ctx["metric_value"] = int(digest[:8], 16) % 10000

    return templates.TemplateResponse(request, "dashboard.html", ctx)


@router.post("/notes")
async def add_note(
    request: Request,
    body: str = Form(...),
    services: SpServices = Depends(get_sp_services),
):
    session = await _current_session(request, services)
    if session is None:
        return RedirectResponse("/?msg=session_ended", status_code=status.HTTP_302_FOUND)
    text = body.strip()
    if text:
        await services.notes_repo.add(session.user_sub, text[:500], time.time())
    return RedirectResponse("/dashboard", status_code=status.HTTP_302_FOUND)
