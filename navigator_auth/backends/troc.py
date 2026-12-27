"""TROC backend using the closed TrocToken v2 profile."""

import json
from collections.abc import Awaitable, Callable
from typing import Optional

from aiohttp import hdrs
from aiohttp import web
import redis.asyncio as aioredis
from navigator_session import AUTH_SESSION_OBJECT

from ..exceptions import (
    AuthException,
    FailedAuth,
    InvalidAuth,
    MfaSignal,
    TooManyAttempts,
    UserNotFound,
)
from ..conf import (
    AUTH_MECHANISM_PARTNER,
    AUTH_SUCCESSFUL_CALLBACKS,
    REDIS_AUTH_URL,
    TROCTOKEN_ALLOWED_CLAIMS,
    TROCTOKEN_MAX_AGE,
    TROCTOKEN_REDIRECT_URI,
)
from ..libs.expiry import expiry_fields
from ..libs.token_replay import claim_jti
from ..libs.troc_keys import ACCESS, LOGIN, TrocKeyRing
from ..libs.troctoken import TrocTokenCodec
from .abstract import BaseAuthBackend, user_is_active
from .basic import BasicUser

#: Claims read by the backend itself or already known from the user record;
#: leaving them out of the session is expected and not worth a log line.
_EXPECTED_CLAIMS: frozenset = frozenset({"iss", "aud", "purpose", "sub", "iat", "exp", "jti"})

_SCHEME = "troctoken"
_LOGIN_PATH = "/api/v1/login"
_LOGIN_METHODS = (hdrs.METH_GET, hdrs.METH_POST)


def extract_troc_v2(request: web.Request) -> str | None:
    """Return the one TrocToken of a request, or reject an ambiguous Troc attempt.

    The token travels in the ``auth`` query parameter or in one
    ``Authorization: TrocToken <token>`` header, never in both. The query
    parameter is read only when the request has no ``Authorization`` header,
    so a request that authenticates with another scheme is not a Troc attempt.

    Returns:
        The token, or None when the request is not a Troc attempt.

    Raises:
        web.HTTPForbidden: A Troc attempt has conflicting or malformed
            credentials.
    """
    values = request.headers.getall(hdrs.AUTHORIZATION, [])
    selectors = request.headers.getall("X-Auth-Method", [])
    queried = request.query.getall("auth", [])
    is_troc = any(value.strip().split(" ", 1)[0].lower() == _SCHEME for value in values)
    selected = any(value.strip().lower() == _SCHEME for value in selectors)
    in_query = bool(queried) and (not values or is_troc or selected)
    if not is_troc and not selected and not in_query:
        return None

    if len(selectors) > 1 or any(value.strip().lower() != _SCHEME for value in selectors):
        raise web.HTTPForbidden(reason="Invalid TrocToken request")
    if request.headers.getall("X-Token", []):
        raise web.HTTPForbidden(reason="Invalid TrocToken request")

    if in_query:
        # One credential, one transport.
        if values or len(queried) != 1:
            raise web.HTTPForbidden(reason="Invalid TrocToken request")
        token = queried[0]
    else:
        if len(values) != 1:
            raise web.HTTPForbidden(reason="Invalid TrocToken request")
        parts = values[0].strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != _SCHEME:
            raise web.HTTPForbidden(reason="Invalid TrocToken request")
        token = parts[1]
    if not token or any(char.isspace() for char in token):
        raise web.HTTPForbidden(reason="Invalid TrocToken request")
    return token


class TrocToken(BaseAuthBackend):
    """TROC authentication Header."""

    user_attribute: str = "user"
    username_attribute: str = "email"
    _ident: BasicUser = BasicUser
    _description: str = "Partnership Token authentication"
    _service_name: str = "troctoken"
    _success_callbacks: Optional[list[str]] = AUTH_SUCCESSFUL_CALLBACKS
    _callbacks: Optional[list[Callable]] = None
    # TrocToken delivers its credential via the ``auth`` query param.
    BACKEND_QUERY_PARAMS: frozenset = frozenset({"auth"})

    def __init__(
        self,
        user_attribute: str = None,
        userid_attribute: str = None,
        password_attribute: str = None,
        **kwargs,
    ):
        super().__init__(
            user_attribute,
            userid_attribute,
            password_attribute,
            **kwargs,
        )
        # forcing to use Email as Username Attribute
        self.username_attribute = "email"
        self.codec: Optional[TrocTokenCodec] = None
        self._pool: Optional[aioredis.ConnectionPool] = None

    async def on_startup(self, app: web.Application):
        """Load the v2 codec and replay pool, failing closed on bad config."""
        self.codec = TrocTokenCodec(TrocKeyRing.from_config(), TROCTOKEN_MAX_AGE)
        self._pool = aioredis.ConnectionPool.from_url(REDIS_AUTH_URL, decode_responses=True, encoding="utf-8")
        ## Using Startup for detecting and loading functions.
        if self._success_callbacks:
            self._user_model = self._idp.user_model
            self.get_successful_callbacks()

    async def on_cleanup(self, app: web.Application):
        """Used to cleanup and shutdown any db connection."""
        if self._pool is not None:
            try:
                await self._pool.disconnect(inuse_connections=True)
            except Exception as err:  # pylint: disable=W0703
                self.logger.warning(f"TrocToken: error closing Redis pool: {type(err).__name__}")

    async def get_payload(self, request: web.Request):
        """Extract the v2 token and enforce login transport on login requests.

        At login the token is sent as ``?auth=`` by GET or POST, or in the
        header by POST. ``redirect_uri`` belongs to the link form only.
        """
        token = extract_troc_v2(request)
        if token is not None and request.path == _LOGIN_PATH:
            linked = "auth" in request.query
            methods = _LOGIN_METHODS if linked else (hdrs.METH_POST,)
            if request.method not in methods or ("redirect_uri" in request.query and not linked):
                raise web.HTTPForbidden(reason="Invalid TrocToken request")
        return token

    async def get_token(self, token: str, *, purpose: str) -> tuple[dict, int]:
        """Return validated claims and the subject ID without plaintext errors."""
        claims = self.codec.open(token, purpose=purpose)
        return claims, int(claims["sub"])

    async def _authorized_user(self, request: web.Request, userid: int):
        """Return the active stored user or a generic rejection."""
        try:
            user = await self.validate_user(userid=userid)
            if int(user[self.userid_attribute]) != userid or not user_is_active(user):
                raise InvalidAuth("Invalid Token")
            await self._reject_disabled(request, {"user_id": userid}, user)
            return user
        except (UserNotFound, FailedAuth, InvalidAuth):
            raise InvalidAuth("Invalid Token") from None
        except Exception as err:
            self.logger.error(f"TrocToken: identity unavailable: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from err

    def _merge_claims(self, userinfo: dict, claims: dict) -> dict:
        """Add the allowed token claims to the session data of the user.

        The token states who the user is; what the user may do comes from the
        user store. A claim outside ``TROCTOKEN_ALLOWED_CLAIMS`` is dropped, and
        an allowed one never replaces a value of the user record.
        A protocol field (``_EXPECTED_CLAIMS``) is never merged, even when the
        allow-list names it.

        Args:
            userinfo: Session data built from the user record.
            claims: The decrypted token payload.

        Returns:
            A new dict with both.
        """
        allowed = {
            key: value
            for key, value in claims.items()
            if key in TROCTOKEN_ALLOWED_CLAIMS and key not in _EXPECTED_CLAIMS
        }
        ignored = claims.keys() - allowed.keys() - _EXPECTED_CLAIMS
        if ignored:
            self.logger.info(f"TrocToken: ignored claims not in TROCTOKEN_ALLOWED_CLAIMS: {sorted(ignored)}")
        return {**allowed, **userinfo}

    async def _consume_token(self, data: dict) -> None:
        """Require and atomically spend a scoped login JTI."""
        scope = json.dumps(["troctoken-v2", data["iss"], data["purpose"], data["jti"]], separators=(",", ":"))
        try:
            first_use = await claim_jti(self._pool, scope, float(data["iat"]), TROCTOKEN_MAX_AGE)
        except Exception as err:
            self.logger.error(f"TrocToken: cannot record token use: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Token storage unavailable") from err
        if not first_use:
            self.logger.warning("TrocToken: rejected an already used token")
            raise InvalidAuth("Invalid Token")

    async def authenticate(self, request):
        """Resolve and authorize a login subject before consumption and session issue.

        Returns:
            The login data, or a redirect response when the request carries
            ``redirect_uri``.
        """
        token = await self.get_payload(request)
        # A login ticket is spent only at the login endpoint.
        if not token or request.method not in _LOGIN_METHODS or request.path != _LOGIN_PATH:
            raise InvalidAuth("Invalid Token")
        data, userid = await self.get_token(token, purpose=LOGIN)
        user = await self._authorized_user(request, userid)
        await self._consume_token(data)
        try:
            userdata = self.get_userdata(user)
            try:
                userdata[AUTH_SESSION_OBJECT] = self._merge_claims(userdata[AUTH_SESSION_OBJECT], data)
            except Exception as err:  # pylint: disable=W0703
                self.logger.error(f"TrocToken: claim merge failed: {type(err).__name__}")
            uid = user[self.userid_attribute]
            username = user[self.username_attribute]
            userdata[self.session_key_property] = username
            usr = await self.create_user(userdata[AUTH_SESSION_OBJECT])
            usr.id = uid
            usr.set(self.username_attribute, username)
            session = await self.remember(request, username, userdata, usr)
            payload = {
                self.user_property: user[self.userid_attribute],
                self.username_attribute: username,
                "user_id": uid,
                self.session_key_property: username,
                self.session_id_property: session.session_id,
            }
            token, refresh_token, exp, scheme = self._idp.create_token(data=payload)
            await self._idp.index_token(token, user[self.userid_attribute])
            _expiry = expiry_fields(exp)
            usr.access_token = token
            usr.token_type = scheme
            usr.expires_in = _expiry["expires_in"]
            usr.expires_at = _expiry["expires_at"]
            userdata["refresh_token"] = refresh_token
            userdata.update(_expiry)
            userdata["token_type"] = scheme
            try:
                if user and self._callbacks:
                    args = {
                        "username_attribute": self.username_attribute,
                        "userid_attribute": self.userid_attribute,
                        "userdata": userdata,
                    }
                    await self.auth_successful_callback(request, user, **args)
            except Exception as err:
                self.logger.error(f"TrocToken: callback failed: {type(err).__name__}")
            if "redirect_uri" in request.query:
                # Link login: an untrusted target falls back inside uri_redirect.
                redirect = request.query.get("redirect_uri") or TROCTOKEN_REDIRECT_URI
                return self.uri_redirect(request, token=token, uri=redirect)
            return {"token": token, **userdata}
        except (MfaSignal, TooManyAttempts, web.HTTPException):
            raise
        except Exception as err:  # pylint: disable=W0703
            # The ticket is already spent: a failing session or token store is an outage.
            self.logger.error(f"TrocToken: authentication failed: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from None

    async def check_credentials(self, request: web.Request, userid: int, data: dict):
        """Require the active matching user from storage."""
        user = await self._authorized_user(request, userid)
        userdata = self.get_userdata(user)
        userdata[AUTH_SESSION_OBJECT] = self._merge_claims(userdata[AUTH_SESSION_OBJECT], data)
        return user, userdata

    @web.middleware
    async def auth_middleware(
        self,
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        """
        Partner Auth Middleware.
        Description: Basic Authentication for Partner Token Auth.
        """
        if request.path == _LOGIN_PATH or await self.verify_exceptions(request):
            return await handler(request)
        token = await self.get_payload(request)
        if token is None:
            return await handler(request)
        try:
            data, userid = await self.get_token(token, purpose=ACCESS)
            user, userdata = await self.check_credentials(request, userid, data)
            usr = await self.create_user(userdata[AUTH_SESSION_OBJECT])
            usr.id = user[self.userid_attribute]
            usr.set(self.username_attribute, user[self.username_attribute])
        except AuthException:
            self.logger.warning("TrocToken: rejected an access credential")
            raise self.Unauthorized(reason="Invalid Token") from None
        self._set_user_request(request, usr, mechanism=AUTH_MECHANISM_PARTNER)
        return await handler(self.sanitize(request))
