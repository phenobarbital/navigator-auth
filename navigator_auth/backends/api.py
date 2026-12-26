"""Token Auth Backend.

Navigator Authentication using an API Token.
description: Single API Token Authentication
"""

from aiohttp import hdrs
from collections.abc import Callable, Awaitable
from typing import Optional
from uuid import UUID
import orjson
from aiohttp import web
from ..libs.cipher import Cipher
from ..libs.json import json_encoder
from ..exceptions import AuthException, InvalidAuth, FailedAuth, AuthExpired, UserNotFound
from ..conf import (
    AUTH_MECHANISM_APIKEY,
    AUTH_USERID_ATTRIBUTE,
    AUTH_TOKEN_SECRET,
    AUTH_SESSION_OBJECT,
)

# Authenticated Entity
from ..identities import AuthUser
from .abstract import BaseAuthBackend, user_is_active

#: FEAT-095 TASK-044 — request key marking a bearer (resource-server) request.
#: The auth middleware reads it to decide whether a 401 should carry the
#: RFC 9728 ``WWW-Authenticate: Bearer resource_metadata=...`` challenge, so
#: session/cookie 401s are not given a bearer challenge they cannot act on.
BEARER_CHALLENGE_KEY: str = "_oauth2_bearer_challenge"


#: Request key with what is known about the presented key: user_id, device_id, name. Read by the usage record.
APIKEY_ROW: str = "_apikey_row"


def _coded(err: AuthException, code: str) -> AuthException:
    """Attach a machine-readable code to an exception instance."""
    err.code = code
    return err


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
        self.cipher = Cipher(AUTH_TOKEN_SECRET, type="AES")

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
        row = await self.check_token_info(request, payload)
        if mech == "bearer" and row and not payload.get("jti"):
            raise _coded(InvalidAuth("Device tokens are no longer accepted", status=401), "device_token_disabled")
        return False if mech == "bearer" else row

    @staticmethod
    def _refusal(status: int, code: str, message: str) -> web.HTTPException:
        """Build the JSON refusal of a presented credential."""
        errors = {401: web.HTTPUnauthorized, 403: web.HTTPForbidden, 503: web.HTTPServiceUnavailable}
        return errors.get(status, web.HTTPUnauthorized)(
            text=json_encoder({"reason": message, "code": code}),
            content_type="application/json",
            headers={"X-AUTH": message},
        )

    def _decode_key(self, token: str) -> Optional[dict]:
        """Return {"user_id", "device_id"} from an API key, or None when it is not one."""
        try:
            payload = orjson.loads(self.cipher.decode(token))
            return {"user_id": int(payload["user_id"]), "device_id": str(UUID(str(payload["device_id"])))}
        except Exception:  # pylint: disable=W0703  # attacker-supplied text: any failure means "not a key"
            return None

    async def _load_key_row(self, request: web.Request, payload: dict) -> Optional[dict]:
        """Return the live (not revoked) row of a key, or None. Raises when the database cannot be read."""
        sql = """
         SELECT user_id, name, device_id, duration_days, expires_at, (expires_at <= now()) AS expired
         FROM auth.api_keys WHERE user_id = $1 AND device_id = $2 AND revoked = FALSE
        """
        async with await request.app["authdb"].acquire() as conn:
            row = await conn.fetch_one(sql, payload["user_id"], payload["device_id"])
        return dict(row) if row else None

    async def authorize(self, request: web.Request) -> Optional[dict]:
        """Validate the API key of one request. Writes nothing to the session store.

        Args:
            request: The request that may present an API key.

        Returns:
            None when the request carries no API key; otherwise the userdata of the key owner.

        Raises:
            InvalidAuth: 401 ``apikey_invalid`` — undecodable, unknown or revoked key.
            AuthExpired: 401 ``apikey_expired``.
            FailedAuth: 403 ``user_disabled`` — user missing or not active.
            web.HTTPServiceUnavailable: the key or its user could not be read.
        """
        mech, token = await self.get_payload(request)
        if mech != "api" or not token:
            return None
        payload = self._decode_key(token)
        if payload is None:
            raise _coded(InvalidAuth("API Key: Invalid Token", status=401), "apikey_invalid")
        request[APIKEY_ROW] = {**payload, "name": None}
        try:
            row = await self._load_key_row(request, payload)
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"API Key Auth: key lookup failed: {type(err).__name__}")
            raise self._refusal(503, "unavailable", "Authentication temporarily unavailable") from err
        if row is None:
            raise _coded(InvalidAuth("API Key: Invalid Token", status=401), "apikey_invalid")
        request[APIKEY_ROW]["name"] = row["name"]
        if row["expired"]:
            raise _coded(AuthExpired("API Key expired", status=401), "apikey_expired")
        try:
            user = await self.validate_user(userid=row["user_id"])
        except UserNotFound:
            user = None
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"API Key Auth: user lookup failed: {type(err).__name__}")
            raise self._refusal(503, "unavailable", "Authentication temporarily unavailable") from err
        if not user or not user_is_active(user):
            raise _coded(FailedAuth("User account is disabled", status=403), "user_disabled")
        userdata = self.get_userdata(user)
        device_id = str(row["device_id"])
        userdata[AUTH_SESSION_OBJECT] = {
            **userdata[AUTH_SESSION_OBJECT],
            "user_id": row["user_id"],
            "device_id": device_id,
            "duration_days": row["duration_days"],
            "expires_at": row["expires_at"],
            "apikey_name": row["name"],
        }
        userdata[AUTH_USERID_ATTRIBUTE] = row["user_id"]
        userdata[self.session_key_property] = device_id
        userdata["auth_method"] = "apikey"
        return userdata

    async def authenticate(self, request):
        """Login entry point: an API key is never exchanged for a session or a token (FEAT-138)."""
        try:
            mech, token = await self.get_payload(request)
        except Exception as err:
            raise AuthException(str(err), status=400) from err
        if not token or not mech:
            return None
        if mech == "api":
            raise _coded(InvalidAuth("API Keys cannot be used to log in", status=403), "apikey_login_disabled")
        await self.get_token_info(request, mech, token)  # raises for a device JWT
        return None  # any other bearer: the next backend may try it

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
        try:
            return await self._load_key_row(request, {"user_id": user_id, "device_id": device_id}) or False
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"API Key Auth: key lookup failed: {type(err).__name__}")
            return False

    async def check_credentials(self, request: web.Request):
        """Refuse a device JWT or an invalid bearer; decline (False) every other request."""
        mech, token = await self.get_payload(request)
        if not token or mech != "bearer":
            return False
        try:
            await self.get_token_info(request, mech, token)
        except AuthException:
            raise
        except Exception as err:
            raise AuthException(str(err), status=500) from err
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
        mech, token = await self.get_payload(request)
        if mech == "api" and token:
            return await self._apikey_request(request, handler, token)
        try:
            await self.check_credentials(request)
        except web.HTTPError:
            raise
        except (FailedAuth, InvalidAuth) as err:
            if err.code == "device_token_disabled":
                raise self._refusal(401, err.code, err.message) from err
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

    async def _apikey_request(
        self,
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
        token: str,
    ) -> web.StreamResponse:
        """Serve one request that presents an API key: opt-in, authorization, request-scoped identity."""
        request[APIKEY_ROW] = {"name": None, **(self._decode_key(token) or {})}
        if not getattr(request.match_info.handler, "__allow_apikeys__", False):
            raise self._refusal(403, "apikey_not_allowed", "API Key: not allowed on this resource")
        try:
            userdata = await self.authorize(request)
            user = await self.create_user(dict(userdata[AUTH_SESSION_OBJECT]))
        except AuthException as err:
            raise self._refusal(err.status, err.code or "apikey_invalid", err.message) from err
        self._set_user_request(request, user, AUTH_MECHANISM_APIKEY)
        request["userdata"] = userdata
        request[self.session_key_property] = userdata[self.session_key_property]
        return await handler(self.sanitize(request))
