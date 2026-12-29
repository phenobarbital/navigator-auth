"""Anonymous single-use invitation password page.

The raw token travels only in the request path: it is never logged, stored, put in a response body
or echoed in the form action.
"""

import logging
import secrets
from typing import Any, Optional

from aiohttp import web
from asyncdb.exceptions import NoDataFound
from navigator.views import BaseView

from navigator_auth.conf import (
    AUTH_DB_SCHEMA,
    AUTH_FAILED_REDIRECT_URI,
    AUTH_RECOVERY_PWD_MIN_LENGTH,
    AUTH_RECOVERY_PWD_REQUIRE_DIGIT,
    AUTH_RECOVERY_PWD_REQUIRE_LETTER,
    AUTH_USERS_TABLE,
)
from navigator_auth.handlers.recovery.handler import PasswordRecoveryHandler
from navigator_auth.handlers.recovery.policy import PasswordPolicy
from navigator_auth.handlers.recovery.types import PolicyViolation
from navigator_auth.handlers.users.passwd import set_basic_password
from navigator_auth.libs.passwords import run_password_work
from navigator_auth.invitations.mail import template_parser
from navigator_auth.invitations.store import consume_invitation, invitation_user
from navigator_auth.models import User
from navigator_auth.mfa.events import TransitionAborted, security_transition
from navigator_auth.security_state.impersonation import publish_ended
from navigator_auth.security_state.store import increment_generation

logger = logging.getLogger("navigator.invitations")

ROUTE_NAME = "auth_welcome"
TEMPLATE = "welcome/set_password.html"
SAFE_HEADERS = {"Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}
_UNAVAILABLE = "The service is temporarily unavailable. Please try again later."
_CHANGED = "Your account changed while setting the password. Please try again."
_USERS = f"{AUTH_DB_SCHEMA}.{AUTH_USERS_TABLE}"


async def apply_invitation_headers(request: web.Request, response: web.StreamResponse) -> None:
    """Enforce the invitation headers on every response of the welcome route.

    Registered on ``app.on_response_prepare`` so it runs after ``security_middleware``, which would
    otherwise replace ``Referrer-Policy`` with the site-wide value.

    Args:
        request: Current request.
        response: Response about to be sent.
    """
    if getattr(request.match_info.route, "name", None) == ROUTE_NAME:
        response.headers.update(SAFE_HEADERS)


def _field(record: Any, name: str) -> Any:
    """Read ``name`` from a user record that may be a mapping or a datamodel object."""
    if isinstance(record, dict):
        return record.get(name)
    return getattr(record, name, None)


class InvitationHandler(BaseView):
    """Render and complete an anonymous invitation without logging the token."""

    async def get(self) -> web.Response:
        """Peek at the invitation and render a form or the uniform 410 page. Consumes nothing."""
        token = self.request.match_info["token"]
        try:
            async with await self.request.app["authdb"].acquire() as conn:
                user_id = await invitation_user(conn, token)
        except Exception as err:  # pylint: disable=W0703
            # Type name only: exception text may carry request details.
            logger.error("Invitation lookup failed: %s", type(err).__name__)
            return await self._page(503, message=_UNAVAILABLE)
        if user_id is None:
            return await self._page(410)
        return await self._page(200, valid=True)

    async def post(self) -> web.Response:
        """Validate the password, then consume the token inside a credential transition.

        Returns:
            410 for an invalid token, 422 for a rejected password (token kept), 409 when the
            credential changed concurrently (token kept) and 503 after a rolled back failure.

        Raises:
            web.HTTPSeeOther: When the password was set.
        """
        try:
            return await self._complete(self.request.match_info["token"])
        except web.HTTPSeeOther:
            raise
        except Exception as err:  # pylint: disable=W0703
            # MfaUnavailable, MfaStorageError, RevocationError, SecurityStateError and any other
            # failure: the transaction already rolled back, so the token stays valid.
            logger.error("Invitation completion failed: %s", type(err).__name__)
            return await self._page(503, message=_UNAVAILABLE)

    async def _complete(self, token: str) -> web.Response:
        """Run both phases of the invitation completion for ``token``."""
        try:
            data = await self.request.post()
        except Exception:  # pylint: disable=W0703
            data = {}
        password = data.get("password")
        confirm_password = data.get("confirm_password")

        # Phase 1 (pooled, released before the lock): nothing is consumed here.
        async with await self.request.app["authdb"].acquire() as conn:
            user_id = await invitation_user(conn, token)
            if user_id is None:
                return await self._page(410)
            User.Meta.connection = conn
            try:
                user = await User.get(user_id=user_id)
            except NoDataFound:
                return await self._page(410)
            captured_hash = _field(user, "password")

        violations = await run_password_work(self._validate, password, confirm_password, captured_hash)
        if violations:
            return await self._page(422, valid=True, violations=violations)

        new_hash = await run_password_work(set_basic_password, password)
        revoker = PasswordRecoveryHandler.session_revoker()
        pending: list = []

        # Phase 2: ONE connection, ONE transaction, per-user advisory lock.
        try:
            async with security_transition(
                self.request.app, user_id, "invitation_completion", actor_user_id=user_id
            ) as conn:
                current = await conn.fetchval(
                    f"SELECT COALESCE(password, '') FROM {_USERS} WHERE user_id = $1 FOR UPDATE", user_id
                )
                if current is None or not secrets.compare_digest(str(current), str(captured_hash or "")):
                    # A duplicate submit that lost the race sees a used token: 410, not 409.
                    if await invitation_user(conn, token) is None:
                        raise TransitionAborted("invalid_invitation")
                    raise TransitionAborted("credentials_changed")
                if await consume_invitation(conn, token) != user_id:
                    raise TransitionAborted("invalid_invitation")
                updated = await conn.fetchval(
                    f"UPDATE {_USERS} SET password = $2, is_new = false WHERE user_id = $1 RETURNING user_id",
                    user_id,
                    new_hash,
                )
                if updated is None:
                    raise TransitionAborted("credentials_changed")
                await increment_generation(conn, user_id)
                await revoker.revoke_user(
                    self.request, user, strict=True, conn=conn, ended_by=user_id, pending_ends=pending
                )
        except TransitionAborted as aborted:
            if aborted.reason == "credentials_changed":
                return await self._page(409, valid=True, message=_CHANGED)
            return await self._page(410)

        publish_ended(self.request.app, pending)
        # No auto-login: a plain redirect without session or token.
        raise web.HTTPSeeOther(location=AUTH_FAILED_REDIRECT_URI, headers=SAFE_HEADERS)

    def _validate(self, password: Any, confirm_password: Any, current_hash: Optional[str]) -> list[PolicyViolation]:
        """Return the violations of a submitted password; an empty list means valid."""
        if not isinstance(password, str) or not password:
            return [PolicyViolation(rule="required", message="A password is required.")]
        if password != confirm_password:
            return [PolicyViolation(rule="mismatch", message="Passwords do not match.")]
        policy = PasswordPolicy(
            min_length=AUTH_RECOVERY_PWD_MIN_LENGTH,
            require_letter=AUTH_RECOVERY_PWD_REQUIRE_LETTER,
            require_digit=AUTH_RECOVERY_PWD_REQUIRE_DIGIT,
        )
        return policy.validate(password, current_hash=current_hash)

    async def _page(
        self,
        status: int,
        *,
        valid: bool = False,
        violations: Optional[list[PolicyViolation]] = None,
        message: Optional[str] = None,
    ) -> web.Response:
        """Render the invitation page with the required headers, falling back to plain text."""
        params = {"valid": valid, "violations": violations or [], "message": message}
        try:
            response = await template_parser().view(TEMPLATE, params, status=status)
        except Exception as err:  # pylint: disable=W0703
            logger.error("Invitation page could not be rendered: %s", type(err).__name__)
            response = web.Response(status=503, text=_UNAVAILABLE)
        response.headers.update(SAFE_HEADERS)
        return response
