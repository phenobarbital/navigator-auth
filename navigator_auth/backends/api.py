"""Token Auth Backend.

Navigator Authentication using an API Token.
description: Single API Token Authentication
"""

from aiohttp import hdrs
from collections.abc import Callable, Awaitable
import orjson
from aiohttp import web
from navigator_session import get_session
from ..libs.cipher import Cipher
from ..exceptions import AuthException, InvalidAuth, FailedAuth, AuthExpired, UserNotFound
from ..conf import (
    AUTH_MECHANISM_KEY,
    AUTH_MECHANISM_APIKEY,
    AUTH_USERID_ATTRIBUTE,
    AUTH_SESSION_OBJECT,
)
from ..libs.hmac_keys import _independent_secret

# Authenticated Entity
from ..identities import AuthUser
from .abstract import BaseAuthBackend, user_is_active

#: FEAT-095 TASK-044 — request key marking a bearer (resource-server) request.
#: The auth middleware reads it to decide whether a 401 should carry the
#: RFC 9728 ``WWW-Authenticate: Bearer resource_metadata=...`` challenge, so
#: session/cookie 401s are not given a bearer challenge they cannot act on.
BEARER_CHALLENGE_KEY: str = "_oauth2_bearer_challenge"


class APIKeyUser(AuthUser):
    token: str
    api_key: str


class APIKeyAuth(BaseAuthBackend):
    """API Token Authentication Handler."""

    _pool = None
    _ident: AuthUser = APIKeyUser
    _description: str = "API Key authentication"
    # APIKey delivers its credential via the ``apikey`` query param.
    BACKEND_QUERY_PARAMS: frozenset = frozenset({"apikey"})

    async def on_startup(self, app: web.Application):
        """Used to initialize Backend requirements."""
        self.cipher = Cipher(_independent_secret("AUTH_DEVICE_API_KEY"), type="AES")

    async def on_cleanup(self, app: web.Application):
        """Used to cleanup and shutdown any db connection."""

    async def get_payload(self, request):
        token = None
        mech = None
        try:
            if "X-API-KEY" in request.headers:
                token = request.headers.get("X-API-KEY")
                mech = "api"
            elif "apikey" in request.rel_url.query:
                token = request.rel_url.query["apikey"]
                mech = "api"
            elif "Authorization" in request.headers:
                # Bearer Token (jwt)
                try:
                    scheme, token = request.headers.get("Authorization").strip().split(" ", 1)
                    mech = "bearer"
                except ValueError as ex:
                    raise AuthException("Invalid authorization Header", status=400) from ex
                if scheme != self.scheme:
                    raise AuthException("Invalid Authorization Scheme", status=400)
                if ":" in token:
                    # is an Partner Token, not API
                    return [None, None]
            else:
                return [None, None]
        except Exception as err:  # pylint: disable=W0703
            self.logger.exception(f"API Key Auth: Error getting payload: {err}")
            self.logger.exception(f"API Key Auth: Error getting payload: {err}")
            # Return the (mech, token) pair shape even on error: callers do
            # `mech, token = await self.get_payload(request)`, so returning a
            # bare `None` raises "cannot unpack non-iterable NoneType object",
            # which surfaces as a misleading 500/"API Auth Error" instead of
            # cleanly deferring to the next auth backend.
            return [None, None]
        return [mech, token]

    async def reconnect(self):
        if not self.connection or not self.connection.is_connected():
            await self.connection.connection()

    async def get_token_info(self, request: web.Request, mech: str, token: str) -> dict:
        """Decode and validate a token; populate OAuth2 bearer claims.

        TASK-029: for bearer (JWT) tokens, copy scopes, client_id, token_type
        (aud) into the payload so downstream ABAC can gate on them.
        Also enforces per-request jti revocation via AccessTokenStorage.
        """
        payload = None
        if mech == "bearer":
            # FEAT-095 TASK-044: mark this as a bearer request so any 401 the
            # middleware raises from here on carries the resource_metadata
            # challenge — including the revoked-jti rejection below.  The
            # marker leaks nothing about *why* a token failed.
            try:
                request[BEARER_CHALLENGE_KEY] = True
            except TypeError:  # pragma: no cover — non-mapping request stub
                pass
            try:
                _, payload = self._idp.decode_token(token)
            except (FailedAuth, AuthExpired, InvalidAuth):
                raise

            if payload:
                # TASK-029: Propagate OAuth2 bearer claims into userinfo.
                scopes_str = payload.get("scope", "")
                payload["scopes"] = scopes_str.split() if scopes_str else []
                # client_id here is the public client_uid string (not the int PK).
                payload["client_id"] = payload.get("client_id", None)
                payload["token_type"] = payload.get("aud", "user")

                # TASK-029: Per-request jti revocation check.
                jti = payload.get("jti")
                if jti:
                    access_token_storage = getattr(
                        request.app.get("auth", None), "_access_token_storage", None
                    ) or request.app.get("oauth2_access_token_storage", None)
                    if access_token_storage:
                        if await access_token_storage.is_revoked(jti):
                            raise InvalidAuth("Token has been revoked", status=401)

        elif mech == "api":
            try:
                payload = orjson.loads(self.cipher.decode(token))
            except (TypeError, ValueError):
                raise InvalidAuth("Invalid Token", status=401)
        # getting user information
        return await self.check_token_info(request, payload)

    async def authenticate(self, request):
        """Authenticate, refresh or return the user credentials."""
        try:
            mech, token = await self.get_payload(request)
        except Exception as err:
            raise AuthException(str(err), status=400) from err
        if not token or not mech:
            return None
        else:
            data = await self.get_token_info(request, mech, token)
            if not data:
                # Not an API key (e.g. an OAuth2 JWT without device_id): decline so the
                # next backend can try it, exactly as check_credentials does.
                return None
            try:
                device_id = str(data["device_id"])
                user_id = data["user_id"]
            except KeyError as err:
                raise InvalidAuth(f"Missing attributes for API Key: {err!s}", status=401) from err
            try:
                user = await self.validate_user(userid=user_id)
            except UserNotFound:
                raise
            except Exception as err:  # pylint: disable=W0703
                self.logger.exception(err)
                raise AuthException("Error on User Validation", status=401) from err
            if not user_is_active(user):
                raise FailedAuth("User account is disabled", status=403)
            userdata = self.get_userdata(user)
            # merging both session objects
            userdata[AUTH_SESSION_OBJECT] = {
                **userdata[AUTH_SESSION_OBJECT],
                **data,
            }
            try:
                userdata[AUTH_USERID_ATTRIBUTE] = user_id
                userdata[self.session_key_property] = device_id
                userdata[self.username_attribute] = data.get("name", user_id)
                userdata["auth_method"] = "apikey"
                userdata["token"] = token
                usr = await self.create_user(userdata)
                # saving user-data into request:
                await self.remember(request, device_id, userdata, usr)
                return {"token": token, **userdata}
            except Exception as err:  # pylint: disable=W0703
                self.logger.exception(f"API Key Auth: Authentication Error: {err}")
                return False

    async def check_token_info(self, request, payload):
        if not payload:
            # An empty/absent payload is "no API key", not a malformed one.
            return False
        try:
            user_id = payload["user_id"]
            device_id = payload["device_id"]
        except KeyError:
            return False
            ##
        sql = """
         SELECT user_id, name, device_id, token FROM auth.api_keys
         WHERE user_id=$1 AND device_id=$2
         AND revoked = FALSE
        """
        app = request.app
        pool = app["authdb"]
        try:
            result = None
            async with await pool.acquire() as conn:
                result, error = await conn.queryrow(sql, user_id, device_id)
                if error or not result:
                    return False
                else:
                    return result
        except Exception as err:  # pylint: disable=W0703
            self.logger.exception(err)
            return False

    async def check_credentials(self, request: web.Request):
        """Check if Current credentials are valid."""
        mech, token = await self.get_payload(request)
        if not token or not mech:
            return False
        try:
            data = await self.get_token_info(request, mech, token)
            if not data:
                return False
            userid = data.get(AUTH_USERID_ATTRIBUTE, None)
            user = await self.validate_user(userid=userid)
        except AuthExpired:
            raise
        except UserNotFound:
            return False
        except Exception as err:
            raise AuthException(err, status=500) from err
        if not user_is_active(user):
            raise FailedAuth("User account is disabled", status=403)
        userdata = self.get_userdata(user)
        try:
            # merging both session objects
            userdata[AUTH_SESSION_OBJECT] = {
                **userdata[AUTH_SESSION_OBJECT],
                **data,
            }
            userdata[AUTH_USERID_ATTRIBUTE] = userid
            userdata[self.session_key_property] = str(data["device_id"])
            return userdata
        except Exception as err:  # pylint: disable=W0703
            self.logger.exception(err)
            return False

    @web.middleware
    async def auth_middleware(
        self,
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        request.user = None
        # avoid check system routes
        # avoid authorization backend on OPTION method:
        if request.method == hdrs.METH_OPTIONS:
            return await handler(request)
        if await self.verify_exceptions(request):
            return await handler(request)
        try:
            if request.get("authenticated", False) is True:
                # already authenticated
                return await handler(request)
        except KeyError:
            pass
        try:
            if userdata := await self.check_credentials(request):
                try:
                    userid = userdata.get("user_id")
                    request[self.session_key_property] = userdata.get(self.session_key_property, userid)
                    session = await get_session(request, userdata, new=True, ignore_cookie=True)
                    request.user = await self.get_session_user(session)
                    request["authenticated"] = True
                    request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_APIKEY
                except Exception as ex:  # pylint: disable=W0703
                    self.logger.error(f"Missing User Object from Session: {ex}")
        except web.HTTPError:
            raise
        except (FailedAuth, InvalidAuth) as err:
            raise self.Unauthorized(reason=f"API Key: {err.message!s}", exception=err) from err
        except AuthExpired as err:
            raise self.Unauthorized(reason=f"API Key Expired: {err.message!s}", exception=err) from err
        except AuthException as err:
            self.logger.error(f"Invalid authorization token: {err!r}")
            raise self.Unauthorized(reason=f"API Key: Invalid authorization Key: {err!r}", exception=err) from err
        except Exception as err:
            self.logger.exception(f"Error on API Key Middleware: {err}")
            raise self.auth_error(reason="API Auth Error", exception=err) from err
        return await handler(self.sanitize(request))
