"""
Single logout: logging out at one SP ends the IDP session, and every
*other* SP that established a session under it gets a push telling it to
end that session too (best-effort, same push/backstop model as
revocation -- see notification_service.py's module docstring).

This is deliberately a thin orchestrator over IdpSessionService and
PushNotifier rather than folding logout into either one -- session
lifecycle and notification delivery are each independently useful and
independently testable; this is just where they meet.
"""

from __future__ import annotations

from idp.app.domain.notification_service import PushNotifier
from idp.app.domain.session_service import IdpSessionService


class LogoutService:
    def __init__(self, sessions: IdpSessionService, notifier: PushNotifier) -> None:
        self._sessions = sessions
        self._notifier = notifier

    async def logout(self, sid: str, originating_client_id: str | None) -> None:
        linked = await self._sessions.linked_clients(sid)
        await self._sessions.revoke(sid)
        others = [c for c in linked if c != originating_client_id]
        if others:
            await self._notifier.push_session_ended(others, idp_sid=sid)
