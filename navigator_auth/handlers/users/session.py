import time
import secrets
from urllib.parse import urlparse
from aiohttp import web
from asyncdb.exceptions import NoDataFound
from datamodel.exceptions import ValidationError
from navigator_session import get_session, SESSION_KEY, AUTH_SESSION_OBJECT
from navigator.views import BaseHandler
from ...decorators import allowed_groups
from ...events.types import user_fields
from ...exceptions import AuthException
from ...libs.cipher import Cipher
from ...models import User
from ...conf import (
    AUTH_DB_SCHEMA,
    AUTH_INVITATION_TTL,
    AUTH_USERS_TABLE,
    PARTNER_KEY,
    PREFERRED_AUTH_SCHEME,
    TROCTOKEN_REDIRECT_URI,
)
from .passwd import check_password, set_basic_password
from ...mfa.events import TransitionAborted, security_transition
from ...mfa.exceptions import MfaStorageError, MfaUnavailable
from ...security_state.store import SecurityStateError, increment_generation
from ..recovery.handler import PasswordRecoveryHandler
from ..recovery.revoke import RevocationError

_USERS = f"{AUTH_DB_SCHEMA}.{AUTH_USERS_TABLE}"


class UserSession(BaseHandler):
    async def session(self, request):
        session = None
        try:
            session = await get_session(request)
        except (ValueError, RuntimeError) as err:
            return self.critical(reason="Error Decoding Session", request=self.request, exception=err)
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

    async def in_session(self, request: web.Request):
        """Adding (put) information (persistence) to User Session."""
        session = await self.session(request)
        try:
            data = await self.json_data()
        except (TypeError, ValueError, AuthException):
            return self.error(reason="Invalid or Empty Session Data", status=406)
        for k, value in data.items():
            session[k] = value
        headers = {"x-status": "OK", "x-message": "Session Saved"}
        return self.json_response(response=data, headers=headers)

    def get_domain(self, request: web.Request) -> str:
        uri = urlparse(str(request.url))
        domain_url = f"{PREFERRED_AUTH_SCHEME}://{uri.netloc}"
        self.logger.debug(f"DOMAIN: {domain_url}")
        return domain_url

    async def gen_token(self, request: web.Request):
        """Generate a RCCRYPT TOKEN from Email account."""
        session = await self.session(request)
        params = self.match_parameters(request)
        try:
            userid = params["userid"]
        except KeyError:
            userid = None
        ### TODO: check if user is superuser:
        userinfo = session[AUTH_SESSION_OBJECT]
        if userinfo.get("superuser") is not True:
            return self.error(reason="Access Denied", status=406)
        try:
            db = request.app["authdb"]
            async with await db.acquire() as conn:
                User.Meta.connection = conn
                user = await User.get(user_id=userid)
                now = time.time()
                data = {
                    "magic": "Navigator",
                    "iat": int(now),
                    "jti": secrets.token_urlsafe(16),
                    "firstName": user.first_name,
                    "lastName": user.last_name,
                    "email": user.email,
                    "username": user.username,
                    "timestamp": str(now),
                }
                cipher = Cipher(PARTNER_KEY, type="RNC")
                rnc = cipher.encode(self._json.dumps(data))
                headers = {"x-status": "OK", "x-message": "Token Generated"}
                token = rnc.upper()
                api_url = self.get_domain(request)
                red = TROCTOKEN_REDIRECT_URI
                response = {"token": token, "uri": f"{api_url}/api/v1/login?auth={token}&redirect_uri={red}"}
                return self.json_response(response=response, headers=headers)
        except ValidationError as ex:
            self.error(reason="User info has errors", exception=ex.payload, status=412)
        except Exception as err:  # pylint: disable=W0703
            return self.critical(reason=f"Error getting User: {err}", exception=err)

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
            # Phase 1: read + validate on a pooled connection, released before the lock.
            async with await db.acquire() as conn:
                User.Meta.connection = conn
                user = await User.get(user_id=user_id)
                if not check_password(user.password, old_password):
                    return self.error(reason="Forbidden: Current Password doesn't match.", status=403)
                target_id = user.user_id
                captured = user.password
            new_hash = set_basic_password(new_password)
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
                new_hash = set_basic_password(new_password)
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
                await revoker.revoke_user(request, user, strict=True)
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
        except MfaUnavailable as err:
            if link_mode:
                self.logger.error(f"password_reset link mode unavailable for user {userid}: {type(err).__name__}")
                return self.json_response(response={"error": "temporarily_unavailable"}, status=503)
            return self.critical(reason=f"Error getting User: {err}", exception=err)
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
