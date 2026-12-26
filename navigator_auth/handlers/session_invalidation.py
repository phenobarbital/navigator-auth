"""Administrative invalidation of every credential of a list of users (FEAT-127)."""

import asyncio
from typing import Any, Literal

from aiohttp import web
from aiohttp_cors import CorsViewMixin
from navconfig.logging import logging
from pydantic import BaseModel, Field, StrictInt, ValidationError, field_validator

from .. import conf as auth_conf
from ..decorators import first_party_only, user_session
from ..events.types import user_fields
from ..exceptions import UserNotFound
from ..mfa.events import security_transition
from ..responses import JSONResponse, json_error
from ..security_state.invalidation import record_invalidation, revoke_api_keys
from ..security_state.store import increment_generation
from .recovery.handler import PasswordRecoveryHandler

logger = logging.getLogger("navigator.auth.invalidation")


class InvalidationRequest(BaseModel):
    """Body of POST /api/v1/users/sessions/revoke."""

    user_ids: list[StrictInt] = Field(min_length=1)
    reason: str | None = Field(default=None, max_length=500)

    @field_validator("user_ids")
    @classmethod
    def _unique_and_bounded(cls, value: list[int]) -> list[int]:
        """Drop duplicates, keep the order and enforce the configured maximum."""
        unique = list(dict.fromkeys(value))
        if len(unique) > auth_conf.AUTH_SESSION_REVOKE_MAX_USERS:
            raise ValueError(f"at most {auth_conf.AUTH_SESSION_REVOKE_MAX_USERS} users per call")
        return unique


class UserInvalidationResult(BaseModel):
    """Outcome for one user."""

    user_id: int
    status: Literal["revoked", "partial", "not_found"] = "revoked"
    counts: dict[str, int] = Field(default_factory=dict)
    failed: list[str] = Field(default_factory=list)
    notified: bool = False


@first_party_only()
@user_session()
class SessionInvalidationHandler(web.View, CorsViewMixin):
    """Superuser endpoint that revokes all credentials of the listed users."""

    def _require_superuser(self) -> int:
        """Return the acting superuser's id, or refuse the request."""
        user = getattr(self, "user", None)
        if user is None:
            json_error(401, "Authentication required.")
        if isinstance(user, dict):
            is_superuser = user.get("superuser") is True or user.get("is_superuser") is True
            user_id = user.get("user_id")
        else:
            is_superuser = getattr(user, "superuser", None) is True or getattr(user, "is_superuser", None) is True
            user_id = getattr(user, "user_id", None)
        if user_id is None:
            session = getattr(self, "session", None)
            session_data = {}
            if session is not None:
                try:
                    session_data = session[auth_conf.AUTH_SESSION_OBJECT]
                except (KeyError, TypeError):
                    pass
            if isinstance(session_data, dict):
                user_id = session_data.get("user_id")
        if user_id is None:
            json_error(401, "Authentication required.")
        if not is_superuser:
            json_error(403, "Session invalidation requires superuser privileges.")
        return user_id

    async def post(self) -> web.Response:
        """Revoke all credentials of the listed users.

        401 unauthenticated, 403 not superuser, 400 bad body or too many ids,
        200 complete, 503 when any user is partial.

        ``counts["jti"]`` is the number returned by ``SessionRevoker.revoke_user``;
        it also counts the deleted ``user:{username}`` index entry and its session.
        """
        actor = self._require_superuser()
        try:
            body = InvalidationRequest.model_validate(await self.request.json())
        except ValidationError as err:
            json_error(400, f"Invalid request: {err.errors()[0]['msg']}")
        except ValueError:
            json_error(400, "A JSON body is required.")
        results = await self._invalidate(actor, body)
        status = 503 if any(result.status == "partial" for result in results) else 200
        return JSONResponse({"results": [result.model_dump() for result in results]}, status=status)

    async def _invalidate(self, actor: int, body: InvalidationRequest) -> list[UserInvalidationResult]:
        """Run every step for every user; a failure never stops the others."""
        results = [UserInvalidationResult(user_id=uid) for uid in body.user_ids]
        users: dict[int, Any] = {}
        idp = self.request.app["auth"]._idp
        for result in results:
            try:
                users[result.user_id] = await idp.user_from_id(result.user_id)
            except UserNotFound:
                result.status = "not_found"
            except Exception as err:  # pylint: disable=W0703
                self._failed(result, "user_lookup", err)
        # A failed lookup is not proof that the user is missing: run every step that needs only the id.
        found = [result for result in results if result.status != "not_found"]
        for result in found:
            await self._revoke_credentials(actor, result, users.get(result.user_id))
        if found:
            # After every token is void: a live JWT would rebuild a deleted session.
            failures: list[str] = []
            purged: dict[int, dict[str, int]] = {}
            try:
                revoker = PasswordRecoveryHandler.session_revoker()
                purged = await revoker.purge_user_sessions(self.request, [r.user_id for r in found], failures)
            except Exception as err:  # pylint: disable=W0703
                if "session_scan" not in failures:
                    failures.append("session_scan")
                logger.error(
                    "Session invalidation: session_scan failed for user_ids=%s: %s",
                    [result.user_id for result in found],
                    type(err).__name__,
                )
            for result in found:
                result.counts.update(purged.get(result.user_id, {}))
                result.failed.extend(dict.fromkeys(failures))
        for result in found:
            await self._audit(actor, result, body.reason)
        await self._notify([(result, users[result.user_id]) for result in found if not result.failed])
        for result in results:
            if result.failed:
                result.status = "partial"
        return results

    def _failed(self, result: UserInvalidationResult, step: str, err: Exception) -> None:
        """Record a failed step; only its name and the exception type are kept."""
        result.failed.append(step)
        logger.error(
            "Session invalidation: %s failed for user_id=%s: %s",
            step,
            result.user_id,
            type(err).__name__,
        )

    async def _revoke_credentials(self, actor: int, result: UserInvalidationResult, user: Any) -> None:
        """Void OAuth2 tokens and API keys, then indexed JWTs, then OAuth2 consents.

        ``user`` is None when its lookup failed; the indexed JWTs are still revoked, and "tokens" is
        reported because the username session index cannot be found.
        """
        uid, app = result.user_id, self.request.app
        try:
            async with security_transition(
                app, uid, "global_logout", actor_user_id=actor, revoke_devices=False
            ) as conn:
                await increment_generation(conn, uid)
                keys = await revoke_api_keys(conn, uid)
            result.counts["api_key"] = keys  # only after the commit
        except Exception as err:  # pylint: disable=W0703
            self._failed(result, "credentials", err)
        try:
            revoker = PasswordRecoveryHandler.session_revoker()
            # The indexed tokens are keyed by id; only the username session index needs the record.
            target = user if user is not None else {"user_id": uid}
            result.counts["jti"] = await revoker.revoke_user(self.request, target, strict=True)
        except Exception as err:  # pylint: disable=W0703
            self._failed(result, "tokens", err)
        result.counts["oauth2_grant"] = 0
        try:
            auth = self.request.app["auth"]
            for backend in getattr(auth, "backends", {}).values():
                grant_storage = getattr(backend, "grant_storage", None)
                if grant_storage is None:
                    continue
                for grant in await grant_storage.list_grants(uid):
                    if getattr(grant, "revoked", False):
                        continue
                    if await grant_storage.revoke_grant(uid, grant.client_id):
                        result.counts["oauth2_grant"] += 1
        except Exception as err:  # pylint: disable=W0703
            self._failed(result, "oauth2_grants", err)

    async def _audit(self, actor: int, result: UserInvalidationResult, reason: str | None) -> None:
        """Write the audit row of one user."""
        outcome = "partial" if result.failed else "revoked"
        detail = {"counts": dict(result.counts), "failed": list(result.failed)}
        try:
            async with await self.request.app["authdb"].acquire() as conn:
                await record_invalidation(
                    conn,
                    actor_user_id=actor,
                    target_user_id=result.user_id,
                    reason=reason,
                    outcome=outcome,
                    detail=detail,
                )
        except Exception as err:  # pylint: disable=W0703
            self._failed(result, "audit", err)

    async def _notify(self, targets: list[tuple[UserInvalidationResult, Any]]) -> None:
        """Mail each fully revoked user; a failure only leaves `notified` false."""
        # Local import: invitations.store imports handlers.recovery.store (cycle).
        from ..invitations.mail import MAX_CONCURRENT_MAIL, send_sessions_revoked

        slots = asyncio.Semaphore(MAX_CONCURRENT_MAIL)

        async def deliver(result: UserInvalidationResult, user: Any) -> None:
            try:
                fields = user_fields(user)
                if fields is None or not fields.get("email"):
                    return
                async with slots:
                    await asyncio.wait_for(send_sessions_revoked(fields), timeout=10)
            except Exception as err:  # pylint: disable=W0703
                logger.error(
                    "Session invalidation: notice failed for user_id=%s: %s",
                    result.user_id,
                    type(err).__name__,
                )
                return
            result.notified = True

        await asyncio.gather(*(deliver(result, user) for result, user in targets))
