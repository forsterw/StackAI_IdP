"""
Single factory for every outbound HTTP client the SP creates (all of them
target the IDP: /token, /introspect, /logout, /jwks.json). Centralizing it
gives one place for timeouts/TLS trust in production, and one clean seam for
tests to route SP -> IDP traffic through the in-process IDP ASGI app.
"""

from __future__ import annotations

import httpx


def build_async_client(timeout: float) -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=timeout)
