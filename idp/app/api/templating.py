"""
Shared Jinja2 templates instance for the IDP's two HTML pages (login,
enrollment) plus a generic error page.

The directory is resolved relative to this file rather than the process CWD,
so the app renders correctly regardless of where uvicorn is launched from.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import Request, status
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

_TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates"

templates = Jinja2Templates(directory=str(_TEMPLATE_DIR))


def render_error(
    request: Request, status_code: int = status.HTTP_400_BAD_REQUEST
) -> HTMLResponse:
    """Render the single, deliberately generic error page.

    No route ever renders a *specific* reason a request failed -- consistent
    with the system-wide decision not to leak why anything failed (bad
    client_id vs. bad redirect_uri vs. expired request all look identical).
    """
    return templates.TemplateResponse(
        request, "error.html", {}, status_code=status_code
    )
