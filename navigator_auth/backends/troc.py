"""TROC backend using the closed TrocToken v2 profile."""

import json
import time
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from typing import Optional
from uuid import uuid4

from aiohttp import hdrs
from aiohttp import web
import redis.asyncio as aioredis
from navigator_session import AUTH_SESSION_OBJECT, SESSION_STORAGE

from ..exceptions import (
    AuthException,
    FailedAuth,
    IdentityStoreUnavailable,
    InvalidAuth,
    MfaSignal,
    TooManyAttempts,
    UserNotFound,
)
from ..security_state.impersonation import (
    end_impersonations,
    get_impersonation,
    impersonation_allowed,
    publish_ended,
    start_impersonation,
)
from ..security_state.store import SecurityStateError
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
from ..libs.troctoken import _IMPERSONATION_PREFIX, _MAX_DURATION, TrocTokenCodec
from .abstract import BaseAuthBackend, user_is_active
from .basic import BasicUser

#: Claims read by the backend itself or already known from the user record;
#: leaving them out of the session is expected and not worth a log line.
_EXPECTED_CLAIMS: frozenset = frozenset({"iss", "aud", "purpose", "sub", "iat", "exp", "jti", "act", "dur", "imp"})

_SCHEME = "troctoken"
#: request key: (target id, actor id) of the impersonation being opened, for its cleanup.
_OWNERS_KEY = "troctoken_impersonation_owners"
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

    @staticmethod
    def _stamp_token(userdata: dict, usr, token: str, scheme: str, exp: float) -> None:
        """Record the issued token and its expiry on the identity and the login data."""
        expiry = expiry_fields(exp)
        usr.access_token = token
        usr.token_type = scheme
        usr.expires_in = expiry["expires_in"]
        usr.expires_at = expiry["expires_at"]
        userdata.update(expiry)
        userdata["token_type"] = scheme

    async def authenticate(self, request):
        """Resolve and authorize a login subject before consumption and session issue.

        An impersonation ticket (``act`` claim) is handled by :meth:`_impersonate`.

        Returns:
            The login data, or a redirect response when the request carries
            ``redirect_uri``.
        """
        token = await self.get_payload(request)
        # A login ticket is spent only at the login endpoint.
        if not token or request.method not in _LOGIN_METHODS or request.path != _LOGIN_PATH:
            raise InvalidAuth("Invalid Token")
        data, userid = await self.get_token(token, purpose=LOGIN)
        if "act" in data:
            return await self._impersonate(request, data, userid)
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
            userdata["refresh_token"] = refresh_token
            self._stamp_token(userdata, usr, token, scheme, exp)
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

    async def _impersonate(self, request: web.Request, claims: dict, userid: int):
        """Open the capped session of an actor who may impersonate the target.

        Reuse _authorized_user for each principal. Check the common rule, then match the open
        ticket row by imp, kind, act and sub. Reuse _consume_token for single-use enforcement.
        Start conditionally at a fixed deadline bounded by dur and storage.max_age. A mismatch,
        replay or lost start is InvalidAuth. An outage is 503. Never end the winning request's row.

        Preserve FEAT-146's random sid, remember, _cap_session, both owner indexes and both
        index_token calls. Put impersonation_id in the session and ordinary-issuer JWT.
        Limit both to the returned deadline, including time spent opening the session.
        Re-read and verify the live row after indexing, before returning a cookie or token.
        On failure after winning start, invalidate and drop the session, prune both indexes
        and attempt login_failed independently. Preserve prior endings and propagate cancellation.
        No refresh binding, ordinary login event or login callback.

        Returns:
            The login data without refresh token, or a redirect response.

        Raises:
            InvalidAuth: The rule or the ticket row refuses the request.
            web.HTTPServiceUnavailable: The session could not be completed; nothing is left behind.
        """
        actor_id = int(claims["act"])
        try:
            actor = await self._authorized_user(request, actor_id)
            user = await self._authorized_user(request, userid)
        except InvalidAuth:
            self.logger.warning(f"TrocToken: impersonation refused: actor={actor_id} target={userid}")
            raise
        userdata = self.get_userdata(user)
        storage = request.get(SESSION_STORAGE)
        try:
            allowed = await impersonation_allowed(request.app, actor_id, userid, userdata[AUTH_SESSION_OBJECT])
            record = await get_impersonation(request.app, claims["imp"]) if allowed else None
        except (IdentityStoreUnavailable, SecurityStateError):
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from None
        matches = (
            record is not None
            and record.kind == _SCHEME
            and record.started_at is None
            and record.ended_at is None
            and (record.actor_user_id, record.target_user_id) == (actor_id, userid)
        )
        if not matches:
            self.logger.warning(f"TrocToken: impersonation refused: actor={actor_id} target={userid}")
            raise InvalidAuth("Invalid Token")
        await self._consume_token(claims)
        if storage is None:
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable")
        deadline = datetime.fromtimestamp(time.time() + min(claims["dur"], int(storage.max_age)), tz=timezone.utc)
        try:
            started = await start_impersonation(request.app, record, deadline=deadline, user=user)
        except SecurityStateError:
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from None
        if started is None:
            # Lost the start: this request owns nothing to clean up.
            self.logger.warning(f"TrocToken: impersonation refused: actor={actor_id} target={userid}")
            raise InvalidAuth("Invalid Token")
        session, sid = None, uuid4().hex
        identity = f"impersonation:{sid}"
        userdata[self.session_key_property] = identity
        userdata[self.session_id_property] = sid
        userdata["impersonation_id"] = str(started.id)
        request[_OWNERS_KEY] = (userid, actor_id)
        try:
            username = user[self.username_attribute]
            userdata["impersonator"] = {"user_id": actor_id, "username": actor[self.username_attribute]}
            userdata["auth_method"] = "impersonation"
            usr = await self.create_user(userdata[AUTH_SESSION_OBJECT])
            usr.id = userid
            usr.set(self.username_attribute, username)
            session = await self.remember(request, identity, userdata, usr)
            if session is None:
                raise RuntimeError("session not created")
            payload = {
                self.user_property: userid,
                self.username_attribute: username,
                "user_id": userid,
                self.session_key_property: identity,
                self.session_id_property: sid,
                "act": {"sub": str(actor_id)},
                "impersonation_id": str(started.id),
            }
            expires_at = started.expires_at.timestamp()
            ttl = int(expires_at - time.time())
            if ttl <= 0:
                raise RuntimeError("deadline passed")
            token, _, exp, scheme = self._idp.create_token(data=payload, expiration=ttl)
            await self._cap_session(storage, request, session, identity, min(exp, expires_at), (userid, actor_id))
            # The last call owns the jti record, so the target goes last.
            await self._idp.index_token(token, actor_id)
            await self._idp.index_token(token, userid)
            # An ending that ran while the session was opened wins.
            current = await get_impersonation(request.app, str(started.id))
            if current is None or not current.live:
                raise RuntimeError("impersonation ended")
            self._stamp_token(userdata, usr, token, scheme, exp)
            self.logger.info(f"TrocToken: impersonation opened: actor={actor_id} target={userid} duration={ttl}")
            if "redirect_uri" in request.query:
                redirect = request.query.get("redirect_uri") or TROCTOKEN_REDIRECT_URI
                response = self.uri_redirect(request, token=token, uri=redirect)
                # Loads the capped row, so the cookie gets the remaining time and nothing re-saves the old snapshot.
                if await storage.load_session(request, userdata, response=response) is None:
                    raise RuntimeError("session not loaded")
                return response
            return {"token": token, **userdata}
        except Exception as err:  # pylint: disable=W0703  # CancelledError is not an Exception: it propagates
            self.logger.error(f"TrocToken: impersonation failed: {type(err).__name__}")
            await self._abort_impersonation(request, userdata, session)
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from None

    async def _abort_impersonation(self, request: web.Request, userdata: dict, session) -> None:
        """Undo a started impersonation whose login failed; each step runs even when another one fails.

        Args:
            request: The login request, carrying the owner ids of the impersonation.
            userdata: The login data, naming the session and the record.
            session: The session object of this login, or None when none was opened.
        """
        storage = request.get(SESSION_STORAGE)
        sid = userdata[self.session_id_property]
        record_id = userdata["impersonation_id"]

        def failed(step: str, err: Exception) -> None:
            self.logger.error(f"TrocToken: cleanup failed: id={record_id} step={step}: {type(err).__name__}")

        if session is not None:
            try:
                await storage.invalidate(request, session)
            except Exception as err:  # pylint: disable=W0703
                failed("invalidate", err)
        await self._drop_session(storage, sid, userdata[self.session_key_property])
        for owner in request.get(_OWNERS_KEY, ()):
            try:
                async with aioredis.Redis(connection_pool=storage._redis) as redis:
                    await redis.srem(f"{_IMPERSONATION_PREFIX}{owner}", sid)
            except Exception as err:  # pylint: disable=W0703
                failed("index", err)
        try:
            async with await request.app["authdb"].acquire() as conn:
                rows = await end_impersonations(conn, reason="login_failed", ended_by=None, impersonation_id=record_id)
            publish_ended(request.app, rows)
        except Exception as err:  # pylint: disable=W0703
            failed("record", err)

    async def _drop_session(self, storage, sid: str, identity: str) -> None:
        """Delete the session and its index, also when a failed ``remember`` returned no session."""
        try:
            async with aioredis.Redis(connection_pool=storage._redis) as redis:
                await redis.delete(f"session:{sid}", f"user:{identity}")
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"TrocToken: cannot delete a failed session: {type(err).__name__}")

    async def _cap_session(self, storage, request, session, identity: str, deadline: float, owners: tuple) -> None:
        """Save the session, end it at the deadline and register it for revocation."""

        async def no_writes(pipe, row):
            return lambda pipe: None

        if await storage.save_session(request, None, session) is False:
            raise RuntimeError("session not saved")
        session.is_changed = False  # the renewed row is newer than this snapshot
        if not await storage.renew_session(session.session_id, identity, deadline=deadline, prepare=no_writes):
            raise RuntimeError("session not capped")
        async with aioredis.Redis(connection_pool=storage._redis) as redis:
            for owner in owners:
                await redis.sadd(f"{_IMPERSONATION_PREFIX}{owner}", session.session_id)
                await redis.expire(f"{_IMPERSONATION_PREFIX}{owner}", _MAX_DURATION)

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
