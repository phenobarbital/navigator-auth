"""TROC Backend.

Troc Authentication using RNC algorithm.
"""

from aiohttp import hdrs
from typing import Optional
from collections.abc import Awaitable, Callable
from aiohttp import web
import orjson
import redis.asyncio as aioredis
from navigator_session import get_session, AUTH_SESSION_OBJECT
from ..libs.cipher import Cipher
from ..exceptions import (
    AuthException,
    AuthExpired,
    FailedAuth,
    Forbidden,
    IdentityStoreUnavailable,
    InvalidAuth,
    UserNotFound,
)
from ..conf import (
    AUTH_MECHANISM_KEY,
    AUTH_MECHANISM_PARTNER,
    PARTNER_KEY,
    CYPHER_TYPE,
    AUTH_SUCCESSFUL_CALLBACKS,
    REDIS_AUTH_URL,
    TROCTOKEN_ALLOWED_CLAIMS,
    TROCTOKEN_MAX_AGE,
    TROCTOKEN_REDIRECT_URI,
    TROCTOKEN_REQUIRE_JTI,
)
from ..libs.expiry import expiry_fields
from ..libs.token_age import check_issued_at
from ..libs.token_replay import claim_jti, get_jti
from .abstract import BaseAuthBackend
from .basic import BasicUser

#: Claims read by the backend itself or already known from the user record;
#: leaving them out of the session is expected and not worth a log line.
_EXPECTED_CLAIMS: frozenset = frozenset({"email", "iat", "jti", "magic", "username"})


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
        self.cypher: Cipher = None
        self._pool: Optional[aioredis.ConnectionPool] = None

    async def on_startup(self, app: web.Application):
        """Used to initialize Backend requirements."""
        self.cypher = Cipher(PARTNER_KEY, type=CYPHER_TYPE)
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
                self.logger.warning(f"TrocToken: error closing Redis pool: {err}")

    async def get_payload(self, request: web.Request):
        try:
            try:
                token = request.query.get("auth", None)
            except Exception as e:  # pylint: disable=W0703
                print(e)
                return None
        except Exception as err:  # pylint: disable=W0703
            self.logger.exception(f"TrocAuth: Error getting payload: {err}")
            raise
        return token

    async def get_token(self, token: str):
        """Decrypt a TrocToken and return its payload and username.

        Args:
            token: The encrypted token, as received in the ``auth`` param.

        Returns:
            A ``(payload, username)`` tuple.

        Raises:
            AuthExpired: The payload has no ``iat`` claim, or it is older
                than ``TROCTOKEN_MAX_AGE`` seconds.
            InvalidAuth: The token cannot be decrypted or its payload is
                malformed.
        """
        try:
            data = orjson.loads(self.cypher.decode(token))
            check_issued_at(data, TROCTOKEN_MAX_AGE)
            # making validation
            try:
                username = data[self.username_attribute]
            except KeyError as err:
                raise InvalidAuth(f"Missing Username: {err!s}", status=412) from err
            return data, username
        except AuthExpired:
            raise
        except Exception as err:
            raise InvalidAuth(f"Invalid Token: {err!s}", status=401) from err

    def _merge_claims(self, userinfo: dict, claims: dict) -> dict:
        """Add the allowed token claims to the session data of the user.

        The token states who the user is; what the user may do comes from the
        user store. A claim outside ``TROCTOKEN_ALLOWED_CLAIMS`` is dropped, and
        an allowed one never replaces a value of the user record.

        Args:
            userinfo: Session data built from the user record.
            claims: The decrypted token payload.

        Returns:
            A new dict with both.
        """
        allowed = {key: value for key, value in claims.items() if key in TROCTOKEN_ALLOWED_CLAIMS}
        ignored = claims.keys() - allowed.keys() - _EXPECTED_CLAIMS
        if ignored:
            self.logger.info(f"TrocToken: ignored claims not in TROCTOKEN_ALLOWED_CLAIMS: {sorted(ignored)}")
        return {**allowed, **userinfo}

    async def _consume_token(self, data: dict) -> None:
        """Spend the token's ``jti``, so it cannot open a second session.

        Only the login calls this: the middlewares accept the same token on
        every request. The claim is removed from ``data`` because the payload is
        merged into the user session.

        Args:
            data: The payload returned by :meth:`get_token`.

        Raises:
            InvalidAuth: ``jti`` is malformed, already used, or missing while
                ``TROCTOKEN_REQUIRE_JTI`` is on.
            web.HTTPServiceUnavailable: The use could not be recorded.
        """
        jti = get_jti(data, required=TROCTOKEN_REQUIRE_JTI)
        if jti is None:
            return
        try:
            first_use = await claim_jti(self._pool, jti, float(data["iat"]), TROCTOKEN_MAX_AGE)
        except Exception as err:
            self.logger.error(f"TrocToken: cannot record token use: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Token storage unavailable") from err
        if not first_use:
            self.logger.warning("TrocToken: rejected an already used token")
            raise InvalidAuth("Invalid Token: already used", status=401)
        del data["jti"]

    async def authenticate(self, request):
        """Authenticate, refresh or return the user credentials."""
        qs = dict(request.query.items())
        try:
            token = await self.get_payload(request)
        except Exception as err:
            raise AuthException(str(err), status=400) from err
        if not token:
            raise InvalidAuth("Token: Missing Token", status=401)
        else:
            # getting user information
            try:
                data, username = await self.get_token(token)
            except InvalidAuth:
                raise
            try:
                user = await self.validate_user(login=username)
            except UserNotFound:
                raise
            except IdentityStoreUnavailable as err:
                raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from err
            except Exception as err:
                raise AuthException(err, status=500) from err
            await self._consume_token(data)
            try:
                userdata = self.get_userdata(user)
                try:
                    # merging both session objects
                    userdata[AUTH_SESSION_OBJECT] = self._merge_claims(userdata[AUTH_SESSION_OBJECT], data)
                except Exception as err:  # pylint: disable=W0703
                    self.logger.exception(err)
                uid = user[self.username_attribute]
                username = user[self.username_attribute]
                userdata[self.session_key_property] = uid
                usr = await self.create_user(userdata[AUTH_SESSION_OBJECT])
                usr.id = uid
                usr.set(self.username_attribute, username)
                # saving user-data into request:
                session = await self.remember(request, uid, userdata, usr)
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
                ### check if any callbacks exists:
                try:
                    if user and self._callbacks:
                        # construir e invocar callbacks para actualizar data de usuario
                        args = {
                            "username_attribute": self.username_attribute,
                            "userid_attribute": self.userid_attribute,
                            "userdata": userdata,
                        }
                        await self.auth_successful_callback(request, user, **args)
                except Exception as err:
                    self.logger.error(str(err))
                # If redirect_uri is set:
                if "redirect_uri" in qs:
                    # redirect:
                    redirect = qs.pop("redirect_uri", TROCTOKEN_REDIRECT_URI)
                    return self.uri_redirect(request, token=token, uri=redirect)
                return {"token": token, **userdata}
            except web.HTTPServiceUnavailable:
                raise
            except Exception as err:  # pylint: disable=W0703
                self.logger.exception(f"TROC Auth: Authentication Error: {err}")
                return False

    async def check_credentials(self, request: web.Request, username: str, data: dict):
        """Authentication and create a session."""
        try:
            user = await self.validate_user(login=username)
        except UserNotFound:
            return False
        except IdentityStoreUnavailable as err:
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from err
        except Exception as err:
            raise AuthException(err, status=500) from err
        userdata = self.get_userdata(user)
        try:
            # merging both session objects
            userdata[AUTH_SESSION_OBJECT] = self._merge_claims(userdata[AUTH_SESSION_OBJECT], data)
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
        """
        Partner Auth Middleware.
        Description: Basic Authentication for Partner Token Auth.
        """
        # avoid authorization backend on OPTION method:
        if request.method == hdrs.METH_OPTIONS:
            return await handler(request)
        # avoid check system routes
        if await self.verify_exceptions(request):
            return await handler(request)
        self.logger.debug(f"MIDDLEWARE: {self.__class__.__name__}")
        try:
            payload = None
            token = await self.get_payload(request)
            if not token:
                return await handler(request)
            try:
                data, username = await self.get_token(token)
                magic = data.pop("magic", None)
                # not consumed here: this token is sent on every request
                data.pop("jti", None)
                # TODO: evaluate the Magic attribute in payload
                if userdata := await self.check_credentials(request, username, data):
                    usr = await self.create_user(userdata[AUTH_SESSION_OBJECT])
                    usr.id = username
                    usr.set(self.username_attribute, username)
                    self._set_user_request(request, usr, mechanism=AUTH_MECHANISM_PARTNER)
                    return await handler(self.sanitize(request))
            except InvalidAuth:
                _, payload = self._idp.decode_token(code=token)
            if not payload:
                raise self.Unauthorized(
                    reason="There is no Session or Authentication is missing"
                )
            ## check if user has a session:
            # load session information
            session = await get_session(
                request, payload, new=False, ignore_cookie=True
            )
            if not session:
                raise self.Unauthorized(
                    reason="There is no Session or Authentication is missing"
                )
            try:
                request.user = await self.get_session_user(session)
                request["authenticated"] = True
                request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_PARTNER
            except UnboundLocalError:
                pass
            except Exception as ex:  # pylint: disable=W0703
                self.logger.error(f"Missing User Object from Session: {ex}")
        except web.HTTPError:
            raise
        except Forbidden as err:
            self.logger.error("TROC Auth: Access Denied")
            raise self.ForbiddenAccess(reason=err.message) from err
        except AuthExpired as err:
            self.logger.error("TROC Auth: Credentials expired")
            raise self.Unauthorized(reason=err.message) from err
        except FailedAuth as err:
            raise self.ForbiddenAccess(reason=err.message) from err
        except AuthException as err:
            self.logger.error("Invalid Signature or Authentication Failed")
            raise self.ForbiddenAccess(
                reason=err.message
            ) from err
        return await handler(self.sanitize(request))
