import secrets
from urllib.parse import urlparse
from aiohttp import web
from asyncdb.exceptions import NoDataFound
from datamodel.exceptions import ValidationError
from navigator_session import get_session, SESSION_ID, SESSION_KEY, SESSION_USER_PROPERTY, AUTH_SESSION_OBJECT
from navigator.views import BaseHandler
from ... import conf
from ...decorators import _check_superuser, allowed_groups, first_party_only
from ...backends.abstract import user_is_active
from ...backends.basic import BasicAuth
from ...events.types import user_fields
from ...security_state.active import is_stored_superuser
from ...exceptions import AuthException, UserNotFound
from ...libs.login_attempts import is_credential_text
from ...libs.troctoken import _DEFAULT_DURATION, _MAX_DURATION, _MIN_DURATION
from ...models import User
from ...conf import (
    AUTH_DB_SCHEMA,
    AUTH_INVITATION_TTL,
    AUTH_USERS_TABLE,
    PREFERRED_AUTH_SCHEME,
)
from .passwd import check_password, set_basic_password
from navigator_auth.libs.passwords import run_password_work
from ...mfa.events import TransitionAborted, security_transition
from ...mfa.exceptions import MfaStorageError
from ...security_state.impersonation import publish_ended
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
        """Issue an impersonation login ticket to a superuser.

        The target must be an active user who is not a superuser. The optional
        ``duration`` of the JSON body is the session lifetime in seconds.
        """
        headers = {"Cache-Control": "no-store"}
        try:
            session = await self.session(request)
            userinfo = session.get(AUTH_SESSION_OBJECT) or {}
            if userinfo.get("superuser") is not True:
                raise web.HTTPForbidden(reason="Access Denied")
            actor_id = self._ticket_subject(str(userinfo.get("user_id")))
            duration = await self._impersonation_duration(request)
            auth = request.app.get("auth")
            backend = auth.get_token_backend() if auth is not None else None
            if backend is None or getattr(backend, "codec", None) is None:
                raise web.HTTPServiceUnavailable(reason="TrocToken issuance unavailable")
            userid = self._ticket_subject(self.match_parameters(request).get("userid"))
            try:
                user = await backend.validate_user(userid=userid)
                if int(user[backend.userid_attribute]) != userid or not user_is_active(user):
                    raise web.HTTPForbidden(reason="Access Denied")
                if _check_superuser(backend.get_userdata(user)[AUTH_SESSION_OBJECT]):
                    raise web.HTTPForbidden(reason="Access Denied")
                if await is_stored_superuser(request.app, userid):
                    raise web.HTTPForbidden(reason="Access Denied")
            except UserNotFound:
                raise web.HTTPForbidden(reason="Access Denied") from None
            token, expires_at = backend.codec.issue_impersonation(userid, actor_id, duration)
        except web.HTTPException as err:
            err.headers["Cache-Control"] = "no-store"
            raise
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"TrocToken issuance failed: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="TrocToken issuance unavailable", headers=headers) from None
        self.logger.info(f"TrocToken impersonation ticket issued: actor={actor_id} target={userid} duration={duration}")
        return self.json_response(
            response={"token": token, "expires_at": expires_at, "duration": duration}, headers=headers
        )

    @staticmethod
    async def _impersonation_duration(request: web.Request) -> int:
        """Return the requested session duration in seconds, or refuse with 400."""
        if not request.can_read_body:
            return _DEFAULT_DURATION
        try:
            if not (await request.text()).strip():
                return _DEFAULT_DURATION
            data = await request.json()
        except (ValueError, LookupError, RecursionError):
            raise web.HTTPBadRequest(reason="Invalid duration") from None
        if not isinstance(data, dict):
            raise web.HTTPBadRequest(reason="Invalid duration")
        duration = data.get("duration", _DEFAULT_DURATION)
        if type(duration) is not int or not _MIN_DURATION <= duration <= _MAX_DURATION:
            raise web.HTTPBadRequest(reason="Invalid duration")
        return duration

    @staticmethod
    def _ticket_subject(value) -> int:
        """Return a canonical positive user id or refuse with 403."""
        if not isinstance(value, str) or not value.isascii() or not value.isdigit() or value[0] == "0":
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
        """Logout: Close and Delete User Session."""
        session = await self.session(request)
        app = request.app
        router = app.router
        try:
            session.invalidate()
            app["session"] = None
        except (ValueError, RuntimeError) as err:
            return self.critical(exception=err, status=501)
        # return a redirect to LOGIN
        return self.redirect(router["login"].url_for())
