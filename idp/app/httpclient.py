"""
Single factory for every outbound HTTP client the IDP creates (only the
push notifier, today). Centralizing it gives one place to set timeouts,
proxies, or TLS trust in a real deployment -- and one clean seam for tests
to route IDP -> SP push traffic through in-process ASGI apps instead of the
network.
"""

from __future__ import annotations

import httpx


def build_async_client(timeout: float) -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=timeout)
