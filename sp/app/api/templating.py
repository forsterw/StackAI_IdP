"""Shared Jinja2 templates for the SP, resolved relative to this file."""

from __future__ import annotations

from pathlib import Path

from fastapi.templating import Jinja2Templates

_TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates"

templates = Jinja2Templates(directory=str(_TEMPLATE_DIR))

SP_SESSION_COOKIE = "sp_session"
