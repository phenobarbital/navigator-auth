import secrets
from collections.abc import Mapping
from datetime import datetime, timezone
from urllib.parse import urlparse
from aiohttp import hdrs, web
from asyncdb.exceptions import NoDataFound
from datamodel.exceptions import ValidationError
from navigator_session import (
    AUTH_SESSION_OBJECT,
    SESSION_ID,
    SESSION_KEY,
    SESSION_OBJECT,
    SESSION_USER_PROPERTY,
    get_session,
)
from navigator.views import BaseHandler
from ... import conf
from ...decorators import allowed_groups, first_party_only
from ...backends.abstract import user_is_active
from ...backends.api import APIKeyAuth
from ...backends.basic import BasicAuth
from ...events.types import user_fields
from ...security_state.active import is_stored_member
from ...exceptions import AuthException, IdentityStoreUnavailable, UserNotFound
from ...libs.login_attempts import is_credential_text
from ...libs.expiry import expiry_fields
from ...libs.troc_keys import _strict_json
from ...libs.troctoken import _DEFAULT_DURATION, _MAX_DURATION, _MAX_USER_ID, _MIN_DURATION, _SUBJECT
from ...models import User
from ...conf import (
    AUTH_DB_SCHEMA,
    AUTH_INVITATION_TTL,
    AUTH_MECHANISM_BEARER,
    AUTH_MECHANISM_COOKIE,
    AUTH_MECHANISM_KEY,
    AUTH_USERS_TABLE,
    IMPERSONATION_ISSUER,
    PREFERRED_AUTH_SCHEME,
    TROCTOKEN_MAX_AGE,
)
from .passwd import check_password, set_basic_password
from navigator_auth.libs.passwords import run_password_work
from ...mfa.events import TransitionAborted, security_transition
from ...mfa.exceptions import MfaStorageError
from ...security_state.impersonation import (
    JWT_DEFAULT_DURATION,
    JWT_MAX_DURATION,
    JWT_MIN_DURATION,
    Impersonation,
    end_impersonations,
    get_impersonation,
    impersonation_allowed,
    open_impersonation,
    publish_ended,
    start_impersonation,
)
from ...security_state.store import SecurityStateError, increment_generation
from ..recovery.handler import PasswordRecoveryHandler
from ..recovery.revoke import RevocationError

_USERS = f"{AUTH_DB_SCHEMA}.{AUTH_USERS_TABLE}"
_BLANK_PASSWORD = "Password must be a non-empty text"
#: Session keys the server trusts, refused even when allow-listed. Keys starting with "_" are reserved too.
_RESERVED_SESSION_KEYS = frozenset(
    {
        AUTH_SESSION_OBJECT,
        SESSION_KEY,
        SESSION_ID,
        SESSION_USER_PROPERTY,
        "id",
        "session_id",
        "user",
        "user_id",
        "username",
        "groups",
        "superuser",
        "is_superuser",
        "tenant",
        "partner",
        "impersonator",
        "impersonation_id",
        "impersonated_by",
        "act",
        "auth_method",
        "login_generation",
        "renewal_expires_at",
        "saml",
        "auth_token",
        "id_token",
        "token_type",
        "has_refresh_token",
        "grants",
        "external_issued_at",
        "external_expires_at",
        "external_provider_user_id",
        "created",
        "last_visit",
        "roles",
        "programs",
        "permissions",
        "scopes",
        "org_id",
        "client_id",
    }
) | frozenset(BasicAuth._JWT_EXTRA_KEYS)


def _is_usable_password(value: object) -> bool:
    """Tell whether a new password is a string that is not blank and can be encoded."""
    return is_credential_text(value) and bool(value.strip())


class UserSession(BaseHandler):
    async def session(self, request):
        session = None
        try:
            session = await get_session(request)
        except (ValueError, RuntimeError) as err:
            return self.critical(reason="Error Decoding Session", request=request, exception=err)
        if not session:
            headers = {
                "x-status": "Empty",
                "x-message": "Invalid or Empty User Session",
            }
            return self.error(reason="Unauthorized", headers=headers, status=403)
        else:
            try:
                _id = session[SESSION_KEY]
            except KeyError:
                headers = {
                    "x-status": "Bad Session",
                    "x-message": "Invalid User Session",
                }
                return self.error(
                    reason="Invalid Session, missing User Session Key",
                    headers=headers,
                    status=403,
                )
            return session

    @first_party_only()
    async def in_session(self, request: web.Request):
        """Adding (put) information (persistence) to User Session.

        Only the keys of ``AUTH_SESSION_WRITABLE_KEYS`` can be written, never one
        that carries identity or authorization. OAuth2 clients and impersonated
        requests are refused.
        """
        session = await self.session(request)
        data = await self.json_data(request)
        if not isinstance(data, dict) or not data:
            return self.error(reason="Invalid or Empty Session Data", status=406)
        writable = conf.AUTH_SESSION_WRITABLE_KEYS - _RESERVED_SESSION_KEYS
        if any(k not in writable or k.startswith("_") for k in data):
            return self.error(reason="Session key cannot be written", status=403)
        for k, value in data.items():
            session[k] = value
        headers = {"x-status": "OK", "x-message": "Session Saved"}
        return self.json_response(response=data, headers=headers)

    def get_domain(self, request: web.Request) -> str:
        uri = urlparse(str(request.url))
        domain_url = f"{PREFERRED_AUTH_SCHEME}://{uri.netloc}"
        self.logger.debug(f"DOMAIN: {domain_url}")
        return domain_url

    @first_party_only()
    async def gen_token(self, request: web.Request):
        """Issue an impersonation token of the requested kind.

        Require the active issuer before reading input. Parse the body, validate target and rule,
        then commit open_impersonation. Mint a ticket or sign and start a JWT. Return a JWT only
        after a successful start. On failure withhold the result and attempt issue_failed only
        for this operation's row. Never overwrite another ending. Report outages as 503.
        Log only ids, kind and duration, never the credential or decoded claims.
        """
        headers = {"Cache-Control": "no-store"}
        record = None
        try:
            actor_id = await self._impersonation_issuer(request)
            kind, duration = await self._impersonation_request(request)
            userid = self._ticket_subject(self.match_parameters(request).get("userid"))
            auth = request.app["auth"]
            mapper = auth._impersonation_mapper()
            try:
                actor = await auth._idp.user_from_id(actor_id)
                target = await auth._idp.user_from_id(userid)
            except UserNotFound:
                raise web.HTTPForbidden(reason="Access Denied") from None
            if not (user_is_active(actor) and user_is_active(target)):
                raise web.HTTPForbidden(reason="Access Denied")
            if int(target[mapper.userid_attribute]) != userid:
                raise web.HTTPForbidden(reason="Access Denied")
            target_info = mapper.get_userdata(target)[AUTH_SESSION_OBJECT]
            if await impersonation_allowed(request.app, actor_id, userid, target_info) is not True:
                raise web.HTTPForbidden(reason="Access Denied")
            if kind == "troctoken":
                backend = auth.get_token_backend()
                if backend is None or getattr(backend, "codec", None) is None:
                    raise web.HTTPServiceUnavailable(reason="TrocToken issuance unavailable")
            record = await open_impersonation(
                request.app,
                kind=kind,
                actor_id=actor_id,
                target_id=userid,
                ttl=TROCTOKEN_MAX_AGE if kind == "troctoken" else duration,
            )
            if kind == "troctoken":
                token, expires_at = backend.codec.issue_impersonation(userid, actor_id, duration, str(record.id))
                token_type = "TrocToken"
            else:
                claims = auth._impersonation_claims(mapper, record, target)
                token, _, exp, token_type = auth._idp.create_token(
                    data=claims, issuer=IMPERSONATION_ISSUER, expiration=duration
                )
                started = await start_impersonation(
                    request.app, record, deadline=datetime.fromtimestamp(exp, tz=timezone.utc), user=target
                )
                if started is None:
                    raise RuntimeError("impersonation not started")
                expires_at = expiry_fields(min(exp, started.expires_at.timestamp()))["expires_at"]
            attribute = mapper.username_attribute
            response = {
                "impersonation_id": str(record.id),
                "token": token,
                "token_type": token_type,
                "expires_at": expires_at,
                "duration": duration,
                "actor": {"user_id": actor_id, "username": self._record_field(actor, attribute)},
                "subject": {"user_id": userid, "username": self._record_field(target, attribute)},
            }
        except web.HTTPException as err:
            err.headers["Cache-Control"] = "no-store"
            if record is not None:
                await self._abandon_impersonation(request, record)
            raise
        except Exception as err:  # pylint: disable=W0703
            record_id = None if record is None else record.id
            self.logger.error(f"Impersonation issuance failed: id={record_id}: {type(err).__name__}")
            if record is not None:
                await self._abandon_impersonation(request, record)
            raise web.HTTPServiceUnavailable(reason="Impersonation issuance unavailable", headers=headers) from None
        self.logger.info(
            f"Impersonation issued: id={record.id} kind={kind} actor={actor_id} target={userid} duration={duration}"
        )
        return self.json_response(response=response, headers=headers)

    async def _abandon_impersonation(self, request: web.Request, record: Impersonation) -> None:
        """End the row of a failed issuance as ``issue_failed``. Try once; a failure is only logged."""
        try:
            async with await request.app["authdb"].acquire() as conn:
                ended = await end_impersonations(
                    conn, reason="issue_failed", ended_by=None, impersonation_id=str(record.id)
                )
            publish_ended(request.app, ended)
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"Impersonation cleanup failed: id={record.id}: {type(err).__name__}")

    async def _impersonation_issuer(self, request: web.Request) -> int:
        """Return the id of the eligible first-party caller, or refuse before any input is read.

        Raises:
            web.HTTPUnauthorized: No live session proves the caller.
            web.HTTPForbidden: The credential or the identity may not issue.
            web.HTTPServiceUnavailable: The session or identity store could not be read.
        """
        claims = request.get("userdata")
        if not isinstance(claims, Mapping):
            claims = {}
        mechanism = request.get(AUTH_MECHANISM_KEY)
        if (
            mechanism not in (AUTH_MECHANISM_BEARER, AUTH_MECHANISM_COOKIE)
            or APIKeyAuth._explicit_key(request) != (None, None)
            or len(request.headers.getall(hdrs.AUTHORIZATION, [])) > 1
            or any(key in claims for key in ("client_id", "scope", "act", "impersonation_id"))
        ):
            raise web.HTTPForbidden(reason="Access Denied")
        session = await self.session(request)
        bearer = mechanism == AUTH_MECHANISM_BEARER
        # The middleware synthesizes a replacement for a bearer whose session is gone: no proof.
        proof = request.get(SESSION_OBJECT) if bearer else session
        if proof is None or getattr(proof, "new", False):
            if bearer:
                await request.app["auth"]._require_session_store()
            raise web.HTTPUnauthorized(reason="Invalid or expired session")
        userinfo = session.get(AUTH_SESSION_OBJECT) or {}
        actor_id = self._ticket_subject(str(userinfo.get("user_id")))
        user = getattr(request, "user", None)
        if str(self._record_field(user, "user_id") or self._record_field(user, "id")) != str(actor_id):
            raise web.HTTPForbidden(reason="Access Denied")
        if bearer:
            expected = {
                "user_id": str(actor_id),
                SESSION_ID: str(getattr(proof, "session_id", None)),
                "login_generation": str(proof.get("login_generation")),
            }
            if any(claims.get(key) is not None and str(claims[key]) != value for key, value in expected.items()):
                raise web.HTTPForbidden(reason="Access Denied")
        try:
            member = await is_stored_member(request.app, actor_id, conf.AUTH_IMPERSONATION_GROUPS)
        except IdentityStoreUnavailable:
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from None
        if member is not True:
            raise web.HTTPForbidden(reason="Access Denied")
        return actor_id

    @staticmethod
    def _record_field(record, name: str):
        """Read one field of a user record (mapping or model)."""
        return record.get(name) if isinstance(record, Mapping) else getattr(record, name, None)

    @staticmethod
    async def _impersonation_request(request: web.Request) -> tuple[str, int]:
        """Return (kind, duration) from the cached request bytes. Empty or whitespace means the defaults.

        Accept only ``kind`` and ``duration``. Require an exact kind string and an integer in its
        bounds, excluding bool. Only omitted fields default. Refuse malformed, duplicate,
        non-object, unknown or null inputs with 400.
        """
        bounds = {
            "troctoken": (_DEFAULT_DURATION, _MIN_DURATION, _MAX_DURATION),
            "jwt": (JWT_DEFAULT_DURATION, JWT_MIN_DURATION, JWT_MAX_DURATION),
        }
        raw = await request.read() if request.can_read_body else b""
        try:
            data = _strict_json(raw) if raw.strip() else {}
        except (ValueError, LookupError, RecursionError):
            raise web.HTTPBadRequest(reason="Invalid request") from None
        kind = data.get("kind", "troctoken")
        if data.keys() - {"kind", "duration"} or not isinstance(kind, str) or kind not in bounds:
            raise web.HTTPBadRequest(reason="Invalid kind")
        default, low, high = bounds[kind]
        duration = data.get("duration", default)
        if type(duration) is not int or not low <= duration <= high:
            raise web.HTTPBadRequest(reason="Invalid duration")
        return kind, duration

    @first_party_only()
    async def end_token(self, request: web.Request):
        """Check the same issuer gate before UUID parsing or lookup. Any eligible issuer may end.

        Call M7 with just the id and the actual caller as ended_by. Map unknown ids to 404,
        incomplete cleanup to 503 and completed or already terminal rows to 200.
        """
        headers = {"Cache-Control": "no-store"}
        try:
            caller = await self._impersonation_issuer(request)
            impersonation_id = self.match_parameters(request).get("impersonation_id")
            record = await get_impersonation(request.app, impersonation_id)
            if record is None:
                raise web.HTTPNotFound(reason="Not Found")
            failures: list[str] = []
            await PasswordRecoveryHandler.session_revoker().revoke_impersonations(
                request, None, failures, impersonation_id=impersonation_id, reason="deleted", ended_by=caller
            )
            if failures:
                raise web.HTTPServiceUnavailable(reason="Impersonation could not be ended")
        except web.HTTPException as err:
            err.headers["Cache-Control"] = "no-store"
            raise
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"Impersonation end failed: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Impersonation could not be ended", headers=headers) from None
        self.logger.info(f"Impersonation ended: id={impersonation_id} by={caller}")
        return self.json_response(response={"impersonation_id": impersonation_id, "status": "ended"}, headers=headers)

    @staticmethod
    def _ticket_subject(value) -> int:
        """Return a canonical positive user id or refuse with 403."""
        if not isinstance(value, str) or not _SUBJECT.fullmatch(value) or int(value) > _MAX_USER_ID:
            raise web.HTTPForbidden(reason="Access Denied")
        return int(value)

    @first_party_only()
    async def password_change(self, request: web.Request):
        """Change the password while preserving existing sessions and tokens.

        The security transition still invalidates trusted devices and updates
        MFA bookkeeping. Session revocation is reserved for reset and recovery.
        """
        session = await self.session(request)
        params = self.match_parameters(request)
        try:
            userid = params["userid"]
        except KeyError:
            userid = None
        try:
            data = await self.get_json(request)
            new_password = data["password"]
            old_password = data["old_password"]
        except (TypeError, ValueError, AuthException):
            return self.error(reason="Invalid User Data", status=406)
        if not _is_usable_password(new_password):
            return self.error(reason=_BLANK_PASSWORD, status=400)
        try:
            userinfo = session[AUTH_SESSION_OBJECT]
            user_id = userinfo["user_id"]
        except KeyError:
            return self.error(reason="Invalid Session, missing Session ID", status=406)
        ## validating user Id:
        if userid is not None and userid != user_id:
            return self.error(
                reason="Forbidden: User ID from session and URL doesn't match.",
                status=403,
            )
        db = request.app["authdb"]
        try:
            # Phase 1: capture the row, release the connection, then verify.
            async with await db.acquire() as conn:
                User.Meta.connection = conn
                user = await User.get(user_id=user_id)
                target_id = user.user_id
                captured = user.password
            if not await run_password_work(check_password, captured, old_password):
                return self.error(reason="Forbidden: Current Password doesn't match.", status=403)
            new_hash = await run_password_work(set_basic_password, new_password)
            # Phase 2: one transaction containing the password and MFA bookkeeping.
            async with security_transition(request.app, target_id, "password_change", actor_user_id=target_id) as conn:
                current = await conn.fetchval(f"SELECT password FROM {_USERS} WHERE user_id = $1 FOR UPDATE", target_id)
                if current is None or not secrets.compare_digest(str(current), str(captured or "")):
                    raise TransitionAborted("credentials_changed")
                updated = await conn.fetchval(
                    f"UPDATE {_USERS} SET password = $2 WHERE user_id = $1 RETURNING user_id", target_id, new_hash
                )
                if updated is None:
                    raise TransitionAborted("credentials_changed")
            headers = {"x-status": "OK", "x-message": "Session OK"}
            response = {"action": "Password Changed", "status": "OK"}
            return self.json_response(response=response, headers=headers, status=202)
        except web.HTTPException:
            # self.error() raises: let the 403 above reach the client instead
            # of being re-reported as a 500 by the generic handler below.
            raise
        except TransitionAborted as aborted:
            return self.json_response(response={"error": aborted.reason}, status=409)
        except MfaStorageError:
            return self.json_response(response={"error": "mfa_unavailable"}, status=503)
        except ValidationError as ex:
            self.error(reason="User info has errors", exception=ex.payload, status=412)
        except Exception as err:  # pylint: disable=W0703
            return self.critical(reason=f"Error getting User: {err}", exception=err)

    @first_party_only()
    async def password_reset(self, request: web.Request):
        """Reset a user password directly or send a password-reset link."""
        session = await self.session(request)
        params = self.match_parameters(request)
        try:
            userid = params["userid"]
        except KeyError:
            userid = None
        try:
            data = await self.json_data(request)
            if not isinstance(data, dict):
                # "password" not in [] would select link mode and invalidate the password.
                raise TypeError("password_reset body must be a JSON object")
            link_mode = "password" not in data
            new_password = None if link_mode else data["password"]
        except (TypeError, ValueError, AuthException):
            return self.error(reason="Invalid User", status=406)
        ### TODO: check if user is superuser:
        userinfo = session[AUTH_SESSION_OBJECT]
        if userinfo.get("superuser") is not True:
            return self.error(reason="Forbidden: only a superuser can reset a password.", status=403)
        if not link_mode and not _is_usable_password(new_password):
            return self.error(reason=_BLANK_PASSWORD, status=400)
        db = request.app["authdb"]
        try:
            # Phase 1: existence check only, on a connection released before the lock.
            async with await db.acquire() as conn:
                User.Meta.connection = conn
                try:
                    user = await User.get(user_id=userid)
                except NoDataFound:
                    user = None
                if not user:
                    return self.error(reason="User not found", status=404)
                captured = user.password
            mailer = None
            mail_user = None
            if link_mode:
                if not user.email:
                    return self.json_response(response={"error": "user_has_no_email"}, status=409)
                mailer = request.app["auth"].invitations
                if mailer is None:
                    return self.json_response(response={"error": "mail_unavailable"}, status=503)
                mail_user = user_fields(user)
            else:
                new_hash = await run_password_work(set_basic_password, new_password)
            pending: list = []
            revoker = PasswordRecoveryHandler.session_revoker()
            async with security_transition(
                request.app, user.user_id, "password_reset", actor_user_id=userinfo.get("user_id")
            ) as conn:
                # coalesce: a never-set (NULL) password is a valid captured state — users
                # created by PUT /api/v1/users have none until this reset — while a missing
                # row still reads as None and aborts.
                current = await conn.fetchval(
                    f"SELECT coalesce(password, '') FROM {_USERS} WHERE user_id = $1 FOR UPDATE", user.user_id
                )
                if current is None or not secrets.compare_digest(str(current), str(captured or "")):
                    raise TransitionAborted("credentials_changed")
                if link_mode:
                    updated = await conn.fetchval(
                        f"UPDATE {_USERS} SET password = NULL WHERE user_id = $1 RETURNING user_id",
                        user.user_id,
                    )
                    if updated is None:
                        raise TransitionAborted("credentials_changed")
                    # Local import avoids invitations.store -> recovery.store package initialization cycles.
                    from ...invitations.store import issue_invitation

                    token = await issue_invitation(
                        conn,
                        user.user_id,
                        created_by=userinfo.get("user_id"),
                        ttl=AUTH_INVITATION_TTL,
                    )
                else:
                    await conn.fetchval(
                        f"UPDATE {_USERS} SET password = $2, is_new = true WHERE user_id = $1 RETURNING user_id",
                        user.user_id,
                        new_hash,
                    )
                await increment_generation(conn, user.user_id)
                await revoker.revoke_user(
                    request, user, strict=True, conn=conn, ended_by=userinfo.get("user_id"), pending_ends=pending
                )
            publish_ended(request.app, pending)
            if link_mode:
                request.app["auth"].events.spawn(
                    mailer.send(mail_user, kind="reset", token=token),
                    name=f"auth.invitations.password_reset.{user.user_id}",
                )
                return self.json_response(
                    response={"status": "link_sent", "user": user.user_id},
                    status=202,
                )
            headers = {"x-status": "OK", "x-message": "Session OK"}
            response = {
                "action": "Password was changed successfully",
                "user": user.user_id,
                "username": user.username,
                "status": "OK",
            }
            return self.json_response(response=response, headers=headers, status=202)
        except web.HTTPException:
            # self.error() raises: let the 404 above reach the client instead
            # of being re-reported as a 500 by the generic handler below.
            raise
        except TransitionAborted as aborted:
            return self.json_response(response={"error": aborted.reason}, status=409)
        except MfaStorageError:
            error = "temporarily_unavailable" if link_mode else "mfa_unavailable"
            return self.json_response(response={"error": error}, status=503)
        except (RevocationError, SecurityStateError) as err:
            self.logger.error(f"password_reset rolled back for user {user.user_id}: {type(err).__name__}")
            return self.json_response(response={"error": "temporarily_unavailable"}, status=503)
        except ValidationError as ex:
            self.error(reason="User data has errors", exception=ex.payload, status=412)
        except Exception as err:  # pylint: disable=W0703
            if link_mode:
                self.logger.error(f"password_reset link mode rolled back for user {userid}: {type(err).__name__}")
                return self.json_response(response={"error": "temporarily_unavailable"}, status=503)
            return self.critical(reason=f"Error getting User: {err}", exception=err)

    @first_party_only()
    @allowed_groups(groups=["superuser"])
    async def invitation_resend(self, request: web.Request) -> web.Response:
        """Send a new first-access link without changing credentials or sessions."""
        session = await self.session(request)
        userinfo = session[AUTH_SESSION_OBJECT]
        userid = self.match_parameters(request).get("userid")
        db = request.app["authdb"]
        try:
            async with await db.acquire() as conn:
                User.Meta.connection = conn
                try:
                    user = await User.get(user_id=userid)
                except NoDataFound:
                    user = None
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"invitation resend lookup failed for user {userid}: {type(err).__name__}")
            return self.json_response(response={"error": "temporarily_unavailable"}, status=503)
        if not user:
            return self.error(reason="User not found", status=404)
        if user.password is not None:
            return self.json_response(response={"error": "user_has_password"}, status=409)
        if not user.email:
            return self.json_response(response={"error": "user_has_no_email"}, status=409)
        mailer = request.app["auth"].invitations
        if mailer is None:
            return self.json_response(response={"error": "mail_unavailable"}, status=503)
        try:
            token = await mailer.issue(user.user_id, created_by=userinfo.get("user_id"))
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"invitation resend unavailable for user {userid}: {type(err).__name__}")
            return self.json_response(response={"error": "temporarily_unavailable"}, status=503)
        request.app["auth"].events.spawn(
            mailer.send(user_fields(user), kind="resend", token=token),
            name=f"auth.invitations.resend.{user.user_id}",
        )
        return self.json_response(
            response={"status": "invitation_sent", "user": user.user_id},
            status=202,
        )

    async def user_session(self, request: web.Request):
        """Getting User Session information."""
        session = await self.session(request)
        ## get session Data:
        headers = {"x-status": "OK", "x-message": "Session OK"}
        userdata = session.session_data()
        _id = session[SESSION_KEY]
        data = {"session_id": _id, **userdata}
        if data:
            return self.json_response(response=data, headers=headers)
        else:
            return self.error(reason="Empty Session", status=406)

    async def user_profile(self, request: web.Request):
        """Getting User Profile."""
        session = await self.session(request)
        try:
            userinfo = session[AUTH_SESSION_OBJECT]
            user_id = userinfo["user_id"]
        except KeyError:
            return self.error(reason="Invalid Session, missing Session ID", status=406)
        try:
            db = request.app["authdb"]
            async with await db.acquire() as conn:
                User.Meta.connection = conn
                user = await User.get(user_id=user_id)
                user.password = None
                return self.json_response(response=user, status=200)
        except ValidationError as ex:
            self.error(reason="User info has errors", exception=ex.payload, status=412)
        except Exception as err:  # pylint: disable=W0703
            return self.critical(reason=f"Error getting User Profile: {err}", exception=err)

    async def logout(self, request: web.Request):
        """Route impersonations through M6 before ordinary invalidation or redirect."""
        router = request.app.router
        # keep an application's named "login" route; fall back to the registered "api_login"
        login = router.named_resources().get("login") or router["api_login"]
        response = web.Response(status=302, headers={"Location": str(login.url_for())})
        auth = request.app.get("auth")
        try:
            if auth is not None and await auth._logout_impersonation(request, response):
                return response  # only after the end is confirmed; carries the expired ticket cookie
        except AuthException as err:
            # An unusable credential never falls back to the cookie session.
            self.logger.warning(f"Logout refused: {type(err).__name__}")
            raise web.HTTPUnauthorized(reason="Invalid or expired credential") from None
        session = await self.session(request)
        app = request.app
        try:
            session.invalidate()
            app["session"] = None
        except (ValueError, RuntimeError) as err:
            return self.critical(exception=err, status=501)
        # redirect to LOGIN
        return response
