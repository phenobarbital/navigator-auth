"""ExternalAuth Backend.

Abstract Model to any Oauth2 or external Auth Support.
"""

import asyncio
from contextvars import ContextVar
import hashlib
import hmac
import re
import secrets
from typing import Any, Optional
from datetime import datetime
from collections.abc import Callable
import importlib
from abc import abstractmethod
from contextlib import asynccontextmanager
from urllib.parse import urlparse, parse_qs, quote
from requests.models import PreparedRequest
import aiohttp
import jwt
from aiohttp import web, hdrs
from ..responses import RedirectResponse
from aiohttp.client import ClientTimeout, ClientSession
import redis.asyncio as aioredis
from datamodel.exceptions import ValidationError
from navconfig.logging import logging
from navigator_session import AUTH_SESSION_OBJECT, SESSION_OBJECT, SESSION_STORAGE, SessionData
from ..identities import AuthUser, strip_local_identity
from ..libs.json import json_decoder
from ..libs.redirect import safe_redirect_url
from ..libs.sanitize import header_safe
from ..exceptions import UserNotFound, AuthException, InvalidAuth
from ..identity.flow_store import IdentityFlowStore
from ..identity.types import TokenResponse
from ..events import ExternalUserCreated, publish
from ..events.dispatcher import new_trace
from ..events.types import user_fields
from ..conf import (
    AUTH_LOGIN_FAILED_URI,
    AUTH_REDIRECT_URI,
    AUTH_FAILED_REDIRECT_URI,
    AUTH_MISSING_ACCOUNT,
    AUTH_SUCCESSFUL_CALLBACKS,
    PREFERRED_AUTH_SCHEME,
    AUTH_OAUTH2_REDIRECT_URL,
    AUTH_EXCLUDE_LIST_KEY,
    USER_MAPPING,
    REDIS_AUTH_URL,
)
from .abstract import BaseAuthBackend, mark_verified_login
from ..libs.expiry import expiry_fields
from . import jwksutils

#: FEAT-096 TASK-048 — reason codes surfaced in InvalidAuth messages/logs
#: for token-exchange verification failures. Shared by the abstract
#: `_verify_jwt`/`_require_verified_email` helpers below and by the
#: per-provider verifiers (Azure/Google/GitHub) and the exchange backend.
EXCHANGE_REASONS = frozenset(
    {
        "bad_signature",
        "wrong_audience",
        "wrong_issuer",
        "expired",
        "email_unverified",
        "invalid_token",
        "user_not_found",
    }
)

#: FEAT-095 TASK-041 — upstream IdP proxy login for the OAuth2 AS.
#: Short-lived, HttpOnly cookie carrying the opaque id of the parked
#: authorize request across the provider round-trip.  Only the handle
#: travels in the browser; the request itself stays in IdentityFlowStore.
OAUTH2_RESUME_COOKIE: str = "nav_oauth2_flow"
#: FEAT-103 Module 2 — set on the request once a login grant has been vaulted,
#: so the OAuth2-AS resume does not re-save a partial TokenResponse over it.
CAPTURED_LOGIN_GRANT = "_nav_captured_login_grant"


async def write_session_cookie(request: web.Request, response: web.StreamResponse) -> None:
    """Write the cookie of the session created on this request onto ``response``.

    ``remember()`` ends with ``save_encoded_data()``, which stores the session and
    clears its changed flag, so the session middleware does not write the cookie.
    A redirect back into a cookie-authenticated page must therefore carry it itself.
    """
    storage = request.get(SESSION_STORAGE)
    session = request.get(SESSION_OBJECT)
    if storage is None or not isinstance(session, SessionData):
        return
    await storage.save_session(request, response, session)


#: IdentityFlowStore key holding the parked authorize request.
OAUTH2_PENDING_FLOW_KEY: str = "oauth2_pending_{flow_id}"
OAUTH2_DEVICE_RESUME_KEY: str = "oauth2_device_resume_{handle}"
OAUTH2_DEVICE_RESUME_COOKIE: str = "nav_oauth2_device_{handle}"
#: Per-flow cookie binding a provider login to the browser that started it.
LOGIN_BINDING_COOKIE: str = "nav_login_{handle}"
#: Flow-record field holding the digest of that cookie's value.
LOGIN_BINDING_FIELD: str = "_nav_browser_digest"
#: Allowed characters for opaque device-resume cookie handles.
_DEVICE_RESUME_HANDLE_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
#: Task-local storage for in-flight login cookie bindings (avoids reading back from request).
_pending_login: ContextVar[Optional[tuple[int, str, str, int]]] = ContextVar("_nav_pending_login", default=None)
#: Task-local storage for validated device-resume cookie handles.
_pending_device_resume: ContextVar[Optional[tuple[int, str]]] = ContextVar("_nav_pending_device_resume", default=None)

#: Set on the request by ``_start_login``: (state, cookie value, ttl).
LOGIN_STARTED = "_nav_login_started"
#: Set on the request by ``_claim_login``: the state whose cookie is spent.
LOGIN_CLAIMED = "_nav_login_claimed"


class OauthUser(AuthUser):
    token: str
    given_name: str
    family_name: str

    def __post_init__(self, data):
        super(OauthUser, self).__post_init__(data)
        self.first_name = self.given_name
        self.last_name = self.family_name


class _RefreshGuard:
    """One refresh lock, plus how many coroutines hold or await it."""

    __slots__ = ("lock", "users")

    def __init__(self) -> None:
        self.lock = asyncio.Lock()
        self.users = 0


class ExternalAuth(BaseAuthBackend):
    """ExternalAuth.

    is an abstract base to any External Auth backend, as Oauth2 or OpenId.
    """

    user_attribute: str = "user"
    username_attribute: str = "username"
    pwd_atrribute: str = "password"
    _service_name: str = "service"
    _ident: AuthUser = OauthUser
    _success_callbacks: Optional[list[str]] = AUTH_SUCCESSFUL_CALLBACKS
    _callbacks: Optional[list[Callable]] = None
    _external_auth: bool = True

    def __init__(
        self,
        user_attribute: str = None,
        userid_attribute: str = None,
        password_attribute: str = None,
        **kwargs,
    ):
        super().__init__(user_attribute, userid_attribute, password_attribute, **kwargs)
        self.base_url: str = ""
        self.authorize_uri: str = ""
        self.userinfo_uri: str = ""
        self._token_uri: str = ""
        self.login_failed_uri = AUTH_LOGIN_FAILED_URI
        self.redirect_uri = "{domain}/auth/{service}/callback/"
        self.finish_redirect_url = None
        self._issuer: str = None
        self.users_info: str = None
        self.authority: str = None
        # Per-(user, external account) refresh guards — see _refresh_guard.
        self._refresh_guards: dict = {}

    def configure(self, app):
        # add the callback url
        router = app.router
        # TODO: know the host we already are running
        # start login
        router.add_route(
            "*",
            f"/api/v1/auth/{self._service_name}/",
            self.authenticate,
            name=f"{self._service_name}_api_login",
        )
        self._info.uri = f"/api/v1/auth/{self._service_name}/"
        ## added to excluded list:
        app[AUTH_EXCLUDE_LIST_KEY].append(f"/api/v1/auth/{self._service_name}/")
        self.finish_redirect_url: str = None
        self.failed_redirect_url: str = AUTH_FAILED_REDIRECT_URI
        ## alt login
        router.add_route(
            "GET",
            f"/auth/{self._service_name}/login",
            self.authenticate,
            name=f"{self._service_name}_alt_login",
        )
        app[AUTH_EXCLUDE_LIST_KEY].append(f"/auth/{self._service_name}/login")
        # finish login (callback); dispatches identity-link flows first
        router.add_route(
            "GET",
            f"/auth/{self._service_name}/callback/",
            self._auth_callback_dispatch,
            name=f"{self._service_name}_complete_login",
        )
        app[AUTH_EXCLUDE_LIST_KEY].append(f"/auth/{self._service_name}/callback/")
        # logout process
        router.add_route(
            "GET",
            f"/api/v1/auth/{self._service_name}/logout",
            self.logout,
            name=f"{self._service_name}_api_logout",
        )
        router.add_route(
            "GET",
            f"/auth/{self._service_name}/logout",
            self.finish_logout,
            name=f"{self._service_name}_complete_logout",
        )
        # Check Credentials:
        check_credentials = f"/auth/{self._service_name}/check_credentials"
        router.add_route(
            "GET",
            check_credentials,
            self.check_credentials,
            name=f"{self._service_name}_check_credentials",
        )
        app[AUTH_EXCLUDE_LIST_KEY].append(check_credentials)
        super(ExternalAuth, self).configure(app)

    async def on_startup(self, app: web.Application):
        """Used to initialize Backend requirements."""
        ## geting User Model for saving users:
        ## TODO: Migrate Code to IdP
        if AUTH_MISSING_ACCOUNT == "create":
            self._user_model = self._idp.user_model
        else:
            self._user_model = None
        ## Using Startup for detecting and loading functions.
        if self._success_callbacks:
            self.get_successful_callbacks()
        # Redis pool for per-request OAuth2 flow state (login and
        # identity-link); backends are singletons, so per-flow data
        # must live here instead of on the instance.
        self._pool = aioredis.ConnectionPool.from_url(REDIS_AUTH_URL, decode_responses=True, encoding="utf-8")
        self._flow_store = IdentityFlowStore(self._pool)

    async def on_cleanup(self, app: web.Application):
        try:
            await self._pool.disconnect(inuse_connections=True)
        except Exception as err:  # pylint: disable=W0703
            self.logger.warning(err)

    def get_successful_callbacks(self) -> list[Callable]:
        fns = []
        for fn in self._success_callbacks:
            try:
                pkg, module = fn.rsplit(".", 1)
                mod = importlib.import_module(pkg)
                obj = getattr(mod, module)
                fns.append(obj)
            except ImportError as e:
                raise RuntimeError(f"Auth Callback: Error getting Callback Function: {fn}, {e!s}") from e
        self._callbacks = fns

    async def get_payload(self, request):
        """Return no credentials: a redirect backend never reads a username or a password."""
        return [None, None]

    def get_domain(self, request: web.Request) -> str:
        uri = urlparse(str(request.url))
        domain_url = f"{PREFERRED_AUTH_SCHEME}://{uri.netloc}"
        logging.debug(f"DOMAIN: {domain_url}")
        return domain_url

    def get_redirect_uri(self, request: web.Request) -> str:
        """Compute this backend's callback URL for the current host.

        Unlike the legacy ``self.redirect_uri`` template mutation, this is
        a pure function: safe under concurrency and multi-host deployments.
        """
        domain_url = self.get_domain(request)
        return f"{domain_url}/auth/{self._service_name}/callback/"

    def get_finish_redirect_url(self, request: web.Request) -> str:
        """Resolve where to send the browser once authentication finishes.

        ``?redirect_uri=`` is frontend-supplied and therefore untrusted: it
        is passed through :func:`safe_redirect_url`, which only honours
        relative paths, hosts under ``AUTH_TRUSTED_DOMAINS`` and mobile
        deep-link schemes, falling back to ``AUTH_REDIRECT_URI`` otherwise.
        """
        domain_url = self.get_domain(request)
        fallback = AUTH_REDIRECT_URI if AUTH_REDIRECT_URI else "/"
        try:
            redirect_url = request.query["redirect_uri"]
        except (TypeError, KeyError):
            redirect_url = fallback
        redirect_url = safe_redirect_url(request, redirect_url, fallback=fallback, domain_url=domain_url)
        self.logger.notice(f"Redirect URL: {redirect_url}")
        self.finish_redirect_url = redirect_url
        return redirect_url

    def redirect(self, uri: str):
        """redirect.
        Making the redirection to External Auth Page.
        """
        logging.debug(f"{self.__class__.__name__} URI: {uri}")
        return RedirectResponse(uri)

    def prepare_url(self, url: str, params: dict = None):
        """Construct a URL with query parameters.

        Note: PreparedRequest doesn't handle custom URL schemes (navigator://, myapp://, etc.)
        so we manually construct URLs for non-HTTP schemes to support mobile deep links.
        """
        parsed = urlparse(url)
        if parsed.scheme and parsed.scheme not in ("http", "https", ""):
            # Custom scheme - manually append params
            if params:
                from urllib.parse import urlencode

                query_string = urlencode(params)
                separator = "&" if "?" in url else "?"
                return f"{url}{separator}{query_string}"
            return url
        # Standard HTTP(S) URL - use PreparedRequest
        req = PreparedRequest()
        req.prepare_url(url, params)
        return req.url

    def home_redirect(
        self,
        request: web.Request,
        token: str = None,
        token_type: str = "Bearer",
        uri: str = None,
        queryparams: Optional[dict] = None,
    ):
        headers = {"x-authenticated": "true"}
        self.get_finish_redirect_url(request)
        params = {}
        if queryparams:
            params = queryparams
        if token:
            headers["x-auth-token-type"] = token_type
            _auth = {"token": token, "type": token_type}
            params = {**params, **_auth}
        if uri:
            self.logger.notice(f"Redirect to: {uri}")
            # ``uri`` comes from the client (RelayState, internal_redirect,
            # ?redirect_uri=) and must pass the trusted-domain gate.
            redirect_url = safe_redirect_url(
                request,
                uri,
                fallback=self.finish_redirect_url,
                domain_url=self.get_domain(request),
            )
        elif AUTH_OAUTH2_REDIRECT_URL is not None:
            # TODO: relative URL and calculate based on Domain
            redirect_url = AUTH_OAUTH2_REDIRECT_URL
        else:
            redirect_url = self.finish_redirect_url
        # Never log the values: ``params`` carries the session token.
        self.logger.notice(f"Redirect URL: {redirect_url}, Params: {sorted(params)}")
        url = self.prepare_url(redirect_url, params)
        return RedirectResponse(url, headers=headers)

    def get_failed_redirect_url(self, request: web.Request) -> str:
        domain_url = self.get_domain(request)
        redirect_url = AUTH_FAILED_REDIRECT_URI if AUTH_FAILED_REDIRECT_URI else "/"
        if not bool(urlparse(redirect_url).netloc):
            # if redirect is not an absolute resource
            redirect_url = f"{domain_url}{redirect_url}"
        self.logger.warning(f"Failed Redirect URI: {redirect_url}")
        return redirect_url

    def failed_redirect(self, request: web.Request, error: str = "ERROR_UNKNOWN", message: str = "ERROR_UNKNOWN"):
        """Redirect the browser to the failed-redirect URL.

        Both ``error`` and ``message`` may originate from a provider
        response, a query parameter or an exception string, so both are
        passed through :func:`header_safe` before reaching a header.
        """
        url = self.get_failed_redirect_url(request)
        safe_error = header_safe(error)
        safe_message = header_safe(message)
        headers = {"x-message": safe_message, "x-error": safe_error}
        params = {"error": safe_error, "message": safe_message}
        url = self.prepare_url(url, params)
        return RedirectResponse(url, headers=headers)

    @abstractmethod
    async def authenticate(self, request: web.Request):
        """Authenticate, refresh or return the user credentials."""

    @abstractmethod
    async def auth_callback(self, request: web.Request):
        """auth_callback, Finish method for authentication."""

    async def get_callback_state(self, request: web.Request) -> Optional[str]:
        """Return the OAuth2 ``state`` (or SAML ``RelayState``) identifying
        an in-flight identity-link flow for this callback request.

        Default: the query ``state`` param, unchanged for every OIDC/OAuth2
        backend. FEAT-097's `AbstractSAMLBackend` overrides this — its ACS
        callback is a POST and the flow key (``RelayState``) arrives in the
        form body instead of the query string.
        """
        return request.rel_url.query.get("state")

    async def _auth_callback_dispatch(self, request: web.Request):
        """Route the provider callback to the right flow.

        The identity-link flow shares the provider's registered callback
        URL with the login flow; a single-use Redis record keyed by the
        OAuth2 ``state`` (or SAML ``RelayState``, via `get_callback_state`)
        distinguishes them.

        FEAT-095 TASK-041 adds a third outcome: when this login was a detour
        taken on behalf of the OAuth2 authorization server, the browser is
        sent back to ``/oauth2/authorize`` to resume the parked request
        instead of to ``home_redirect``.
        """
        state = await self.get_callback_state(request)
        if state:
            try:
                flow = await self._flow_store.consume_link(state)
            except Exception as err:
                self.logger.error(f"{self._service_name}: cannot read the link flow: {type(err).__name__}")
                raise web.HTTPServiceUnavailable(reason="Login temporarily unavailable.") from err
            if flow:
                return await self._finish_bound_link(request, state, flow)
        # Read the AS marker BEFORE auth_callback: the backend consumes its
        # own state-keyed record in there, and the marker must not depend on
        # any particular backend's flow-record shape.
        resume_flow_id = self._pending_oauth2_flow(request)
        response = await self.auth_callback(request)
        claimed = request.get(LOGIN_CLAIMED)
        if claimed:
            self._clear_login_cookie(response, claimed)
        if resume_flow_id:
            return await self._resume_oauth2_authorize(request, resume_flow_id, response)
        return response

    # ------------------------------------------------------------------
    # Login flow <-> browser binding (login CSRF protection)
    # ------------------------------------------------------------------
    @staticmethod
    def _login_cookie_name(state: str) -> str:
        """Return the binding cookie name for ``state``.

        ``state`` comes from the query string on the callback, so it is hashed
        rather than embedded in the cookie name.
        """
        handle = hashlib.sha256(state.encode("utf-8")).hexdigest()[:32]
        return LOGIN_BINDING_COOKIE.format(handle=handle)

    @staticmethod
    def _new_login_binding() -> tuple[str, str]:
        """Return ``(binding, digest)``: the cookie value and what to store."""
        binding = secrets.token_urlsafe(32)
        return binding, hashlib.sha256(binding.encode("utf-8")).hexdigest()

    def _set_login_cookie(self, response: web.StreamResponse, state: str, binding: str, ttl: int) -> None:
        """Hand the binding to the browser that is starting this login."""
        response.set_cookie(
            self._login_cookie_name(state),
            binding,
            max_age=ttl,
            httponly=True,
            samesite="Lax",
            secure=(PREFERRED_AUTH_SCHEME == "https"),
            path="/",
        )

    def _clear_login_cookie(self, response: web.StreamResponse, state: str) -> None:
        """Drop the single-use binding cookie once the login has finished."""
        response.del_cookie(self._login_cookie_name(state), path="/")

    def _is_login_browser(self, request: web.Request, state: str, flow: dict) -> bool:
        """Tell whether this browser is the one that started the login.

        A ``state`` found in the flow store only proves that *someone* started a
        login here; without this check an attacker can start one and have a
        victim finish it, signing the victim into the attacker's account.
        """
        expected = flow.get(LOGIN_BINDING_FIELD)
        binding = request.cookies.get(self._login_cookie_name(state))
        if not expected or not binding:
            return False
        digest = hashlib.sha256(binding.encode("utf-8")).hexdigest()
        return hmac.compare_digest(expected, digest)

    async def _start_login(self, request: web.Request, key: str, state: str, payload: dict, ttl: int) -> None:
        """Store a login flow bound to the browser making this request.

        The response that sends the browser to the provider must then go
        through :meth:`_bind_login_browser`, or the callback will be refused.

        Args:
            request: The request starting the login.
            key: Flow-store key of this flow.
            state: OAuth2 ``state`` of this flow.
            payload: Provider-specific flow record.
            ttl: Seconds the user has to complete the login.
        """
        binding, digest = self._new_login_binding()
        await self._flow_store.set(key, {**payload, LOGIN_BINDING_FIELD: digest}, ttl=ttl)
        _pending_login.set((id(request), state, binding, ttl))

    def _bind_login_browser(self, request: web.Request, response: web.StreamResponse) -> web.StreamResponse:
        """Set the cookie of the flow started on this request; return the response."""
        pending = _pending_login.get()
        if pending is None or pending[0] != id(request):
            raise KeyError(LOGIN_STARTED)
        _pending_login.set(None)
        _, state, binding, ttl = pending
        self._set_login_cookie(response, state, binding, ttl)
        return response

    async def _claim_login(self, request: web.Request, key: str, state: Optional[str]) -> Optional[dict]:
        """Consume a login flow, only for the browser that started it.

        GETDEL makes the flow single-use: it cannot be replayed, nor read by a
        second callback racing within the TTL window.

        Args:
            request: The provider callback request.
            key: Flow-store key of the flow.
            state: The ``state`` received from the provider.

        Returns:
            The flow record, or None when it is unknown, expired, already used
            or was started by another browser. The login must not continue then.

        Raises:
            web.HTTPServiceUnavailable: The flow store cannot be read.
        """
        if not state:
            return None
        try:
            flow = await self._flow_store.getdel(key)
        except Exception as err:
            self.logger.error(f"{self._service_name}: cannot read the login flow: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Login temporarily unavailable.") from err
        if not flow or not self._is_login_browser(request, state, flow):
            self.logger.warning(
                f"{self._service_name}: rejected callback: unknown, expired or foreign authentication state"
            )
            return None
        del flow[LOGIN_BINDING_FIELD]
        request[LOGIN_CLAIMED] = state
        return flow

    async def _start_identity_link(
        self, request: web.Request, state: str, payload: dict, provider_url: str
    ) -> web.StreamResponse:
        """Store an identity-link flow bound to this browser and go to the provider.

        Every ``authorize_identity`` must end here: the callback refuses a link
        flow that was stored without a browser binding.

        Args:
            request: The request starting the link.
            state: OAuth2 ``state`` of this flow.
            payload: Link-flow record.
            provider_url: Authorization URL of the provider.

        Returns:
            The redirect to the provider, carrying the binding cookie.
        """
        from ..conf import IDENTITY_LINK_TTL

        binding, digest = self._new_login_binding()
        await self._flow_store.start_link(state, {**payload, LOGIN_BINDING_FIELD: digest}, ttl=IDENTITY_LINK_TTL)
        response = self.redirect(provider_url)
        self._set_login_cookie(response, state, binding, IDENTITY_LINK_TTL)
        return response

    async def _finish_bound_link(self, request: web.Request, state: str, flow: dict) -> web.StreamResponse:
        """Finish an identity link, only for the browser that started it.

        The credential is stored for the user who *started* the flow. Without
        this check, that user could send the provider URL to someone else and
        receive the other person's provider tokens in their own vault.

        Args:
            request: The provider callback request.
            state: The ``state`` received from the provider.
            flow: The link-flow record, already consumed.

        Returns:
            The response of ``finish_identity_link``, or a 403.
        """
        if not self._is_login_browser(request, state, flow):
            self.logger.warning(f"{self._service_name}: rejected identity link: not the browser that started it")
            return web.json_response(
                {
                    "message": "This link was not started in this browser. Start it again.",
                    "error": "Identity Link Error",
                },
                status=403,
            )
        flow = {key: value for key, value in flow.items() if key != LOGIN_BINDING_FIELD}
        response = await self.finish_identity_link(request, flow)
        self._clear_login_cookie(response, state)
        return response

    @staticmethod
    def _set_device_resume(request: web.Request, record: dict, handle: str) -> None:
        """Attach a validated device-resume continuation to the current request."""
        if not isinstance(handle, str) or not _DEVICE_RESUME_HANDLE_RE.fullmatch(handle):
            raise web.HTTPBadRequest(reason="Invalid device login continuation.")
        request["_nav_device_resume"] = record
        _pending_device_resume.set((id(request), handle))

    async def _bind_device_resume(self, request: web.Request, flow: dict) -> None:
        """Claim and validate a device continuation before creating a session.

        ``device_resume`` is only an opaque correlation handle.  The browser
        binding itself remains in a per-flow HttpOnly cookie and its digest is
        stored server-side, so a copied callback URL cannot approve a device.
        """
        handle = flow.get("_nav_device_resume")
        if not handle:
            return
        if not isinstance(handle, str) or not _DEVICE_RESUME_HANDLE_RE.fullmatch(handle):
            raise web.HTTPBadRequest(reason="Invalid device login continuation.")
        cookie_name = OAUTH2_DEVICE_RESUME_COOKIE.format(handle=handle)
        binding = request.cookies.get(cookie_name)
        if not binding:
            raise web.HTTPBadRequest(reason="Missing device login binding.")
        try:
            record = await self._flow_store.getdel(OAUTH2_DEVICE_RESUME_KEY.format(handle=handle))
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"{self._service_name}: cannot read device continuation: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Device login temporarily unavailable.") from err
        digest = hashlib.sha256(binding.encode("utf-8")).hexdigest()
        if not record or record.get("purpose") != "device_resume":
            raise web.HTTPBadRequest(reason="Invalid device login continuation.")
        if record.get("provider") != self._service_name or not hmac.compare_digest(
            record.get("browser_digest", ""), digest
        ):
            raise web.HTTPBadRequest(reason="Invalid device login continuation.")
        ExternalAuth._set_device_resume(request, record, handle)

    async def _finish_device_resume(self, request: web.Request, flow: dict):
        """Return a successful provider login to the original device review."""
        record = request.get("_nav_device_resume")
        if not record:
            return None
        if record.get("provider") != self._service_name:
            raise web.HTTPBadRequest(reason="Invalid device login continuation.")
        location = request.app.router["nav_oauth2_device"].url_for()
        # 303 as a plain response: aiohttp deprecates returning an HTTPException.
        location = location.with_query(user_code=record["user_code"])
        response = web.Response(status=303, headers={hdrs.LOCATION: str(location)})
        pending = _pending_device_resume.get()
        _pending_device_resume.set(None)
        if pending is not None and pending[0] == id(request):
            _, handle = pending
            if _DEVICE_RESUME_HANDLE_RE.fullmatch(handle):
                response.del_cookie(OAUTH2_DEVICE_RESUME_COOKIE.format(handle=handle), path="/")
        # The device review page authenticates by session cookie.
        await write_session_cookie(request, response)
        return response

    # ------------------------------------------------------------------
    # OAuth2 AS proxy login (FEAT-095 TASK-041, decision D2)
    # ------------------------------------------------------------------

    def _pending_oauth2_flow(self, request: web.Request) -> Optional[str]:
        """Return the parked authorize-flow id, if this login is an AS detour.

        The id travels in a short-lived, HttpOnly cookie set by
        ``Oauth2Provider.auth_login`` when it hands the browser to an upstream
        provider.  It is an opaque handle only — the authorize request itself
        (state, PKCE challenge, scope, redirect_uri) never leaves the server;
        it lives in ``IdentityFlowStore`` under ``oauth2_pending_{flow_id}``.

        A backend that carries ``oauth2_flow`` in its own state-keyed record
        may set ``request['oauth2_flow']``; that takes precedence.
        """
        try:
            carried = request.get("oauth2_flow")
        except (AttributeError, TypeError):
            carried = None
        return carried or request.cookies.get(OAUTH2_RESUME_COOKIE) or None

    async def _resume_oauth2_authorize(self, request: web.Request, flow_id: str, response):
        """Send a freshly authenticated browser back into ``/oauth2/authorize``.

        ``remember()`` created the session during ``auth_callback``; its cookie is
        written here because ``/oauth2/authorize`` reads it. The response object is
        edited in place rather than rebuilt — rebuilding it would drop whatever
        cookies/headers the backend attached.
        """
        # A failed login must keep the backend's own error response.
        status = getattr(response, "status", 500)
        if status not in (301, 302, 303, 307, 308):
            self.logger.warning(
                f"{self._service_name}: upstream login failed; " "not resuming the OAuth2 authorize request."
            )
            return response

        # Best-effort: persist the upstream credential in the Identity Vault,
        # exactly as the identity-link flow does — UNLESS the login already
        # captured the full grant (FEAT-103 Module 2). Re-saving the partial,
        # session-rebuilt TokenResponse here would drop the captured expiry and
        # scopes, or create a second row under a different account id.
        if not request.get(CAPTURED_LOGIN_GRANT, False):
            await self._vault_upstream_token(request)

        domain_url = self.get_domain(request)
        resume_url = f"{domain_url}/oauth2/authorize?flow={quote(flow_id)}"
        try:
            response.headers["Location"] = resume_url
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"{self._service_name}: cannot resume OAuth2: {err}")
            return response
        # The marker is single-use.
        response.del_cookie(OAUTH2_RESUME_COOKIE)
        await write_session_cookie(request, response)
        self.logger.notice(f"OAuth2 AS: resuming authorize flow {flow_id}")
        return response

    async def _vault_upstream_token(
        self,
        request: web.Request,
        *,
        token: Optional["TokenResponse"] = None,
    ) -> bool:
        """Cipher the upstream provider credential into ``auth.user_identities``.

        The AS-initiated login is the same kind of event as an explicit
        identity link — the user has just authorised this deployment against
        Google/Microsoft — so the credential is ciphered into the vault
        through the same ``IdentityStore`` path.

        Args:
            request: The in-flight request; carries the session and ``authdb``.
            token: The full grant captured during the login negotiation. When
                ``None`` the legacy behaviour is kept: a PARTIAL TokenResponse
                carrying only the access token is rebuilt from the session.

        Returns:
            ``True`` when a credential was written to the vault, ``False``
            when it was skipped (no session, no local user, no verified
            external account) or the write failed.

        Note:
            Best-effort — a vault failure logs a warning and must never break
            the login or the authorize resume (unchanged contract).
        """
        try:
            from navigator_session import get_session
            from ..identity.store import IdentityStore
            from ..identity.types import TokenResponse

            session = await get_session(request, new=False)
            if not session:
                return False
            user_id = session.get("user_id")
            if user_id is None:
                session_obj = session.get(AUTH_SESSION_OBJECT) or {}
                user_id = session_obj.get("user_id")
            if user_id is None:
                return False
            if token is None:
                access_token = session.get("auth_token")
                if not access_token:
                    return False
                token = TokenResponse(
                    access_token=access_token,
                    token_type=session.get("token_type") or self.scheme,
                    provider_user_id=str(session.get(self.userid_attribute) or ""),
                )
            if not token.provider_user_id:
                # FEAT-103 Module 2: never persist an unbound login grant — a
                # row without provider_user_id cannot be matched by
                # get_for_provider_account and would disable refresh.
                self.logger.warning(
                    f"{self._service_name}: no verified external account id; " "skipping credential capture."
                )
                return False
            store = IdentityStore(request.app["authdb"])
            await store.save_linked_identity(user_id, self._service_name, token, {})
            return True
        except Exception as err:  # pylint: disable=W0703
            self.logger.warning(f"{self._service_name}: could not vault the upstream token: {err}")
            return False

    async def ensure_fresh_login_grant(
        self,
        token: Optional["TokenResponse"],
        *,
        leeway: Optional[int] = None,
    ) -> Optional["TokenResponse"]:
        """Return a login grant that is not already inside the refresh leeway.

        A login does not always yield a NEWLY ISSUED provider token. When the
        IdP's own SSO session is still alive — Navigator's ``logout`` ends
        only the Navigator session — the authorization-code round-trip is
        silent and the provider may serve the access token it already holds:
        same ``iat``, same ``exp``, with ``expires_in`` reporting only what is
        LEFT of its lifetime. A brand-new session can therefore start out
        holding a credential that is seconds from expiry
        (issue:3fd80396c685). Backends call this on the login path, BEFORE
        publishing the grant, so the session copy honours the same freshness
        contract ``get_live_provider_token`` enforces afterwards.

        Args:
            token: The grant captured during the login negotiation.
            leeway: Refresh when the grant expires within this many seconds.
                Defaults to ``IDENTITY_REFRESH_LEEWAY`` — the same threshold
                ``get_live_provider_token`` uses.

        Returns:
            The rotated credential when a refresh was needed and succeeded;
            otherwise *token* itself, unchanged. NEVER ``None`` for a non-None
            input: a login must not fail because the provider handed back an
            aged credential, and an aged token still beats no token.
        """
        from ..conf import IDENTITY_REFRESH_LEEWAY

        if token is None:
            return None
        if leeway is None:
            leeway = IDENTITY_REFRESH_LEEWAY
        if not token.is_expiring(leeway):
            return token
        age = token.age_seconds()
        aged = f" (issued {int(age)}s ago)" if age is not None else ""
        self.logger.warning(
            f"{self._service_name}: the login grant is already within the "
            f"{leeway}s refresh leeway{aged} — the provider served a cached "
            "token; refreshing it before it reaches the session."
        )
        try:
            refreshed = await self.refresh_provider_tokens(token)
        except Exception as err:  # pylint: disable=W0703
            self.logger.warning(f"{self._service_name}: login-grant refresh failed: {err}")
            refreshed = None
        if refreshed is None:
            # Best-effort, exactly like the vaulting below it: publish what
            # the provider gave us and let get_live_provider_token deal with
            # the expiry on the first call that needs the credential.
            self.logger.warning(
                f"{self._service_name}: could not refresh the login grant; "
                "publishing the provider credential as received."
            )
            return token
        # The refresh describes the CREDENTIAL, not the account: whatever the
        # rotation omitted stays as the login established it.
        if not refreshed.provider_user_id:
            refreshed.provider_user_id = token.provider_user_id
        if not refreshed.id_token:
            refreshed.id_token = token.id_token
        if not refreshed.scopes:
            refreshed.scopes = list(token.scopes or [])
        if refreshed.is_expiring(leeway):
            self.logger.warning(
                f"{self._service_name}: the refreshed login grant is STILL "
                f"within the {leeway}s leeway; the provider is reusing a "
                "cached token for this account."
            )
        return refreshed

    async def capture_login_credential(
        self,
        request: web.Request,
        token: "TokenResponse",
    ) -> None:
        """Vault a credential captured during the login negotiation.

        Called by a backend's ``auth_callback``/``authenticate`` AFTER
        ``validate_user_info`` has created the session — ``save_linked_identity``
        keys on the local ``user_id``, which only exists once the session does.

        Marks the request so ``_resume_oauth2_authorize`` skips its partial
        re-save (which would otherwise overwrite this grant's expiry and
        scopes, or create a second row under a different account id) — but
        ONLY once the credential is actually in the vault. A grant that could
        not be bound to a verified external account writes nothing, and
        suppressing the legacy re-save in that case would lose a credential
        the session-rebuilt path can still bind (issue:74b9b67e52df).
        """
        if await self._vault_upstream_token(request, token=token):
            request[CAPTURED_LOGIN_GRANT] = True

    # ------------------------------------------------------------------
    # Identity-link flow: a logged-in user authorizes this backend's
    # provider once more, purely to capture a credential (bearer +
    # refresh token) that is stored ciphered in auth.user_identities.
    # ------------------------------------------------------------------

    def identity_scopes(self) -> list:
        """Scopes requested when linking an identity. Per-backend."""
        return []

    def identity_authorize_params(self) -> dict:
        """Extra authorize-endpoint params for the identity flow
        (e.g. Google's access_type=offline&prompt=consent)."""
        return {}

    def get_identity_client(self) -> tuple:
        """(client_id, client_secret) used by the generic identity flow."""
        raise AuthException(f"{self._service_name}: identity flow is not supported")

    def get_identity_userid(self, userinfo: dict) -> Optional[str]:
        """Stable external account id from the provider's userinfo."""
        for key in (self.userid_attribute, "sub", "id"):
            value = userinfo.get(key)
            if value is not None:
                return str(value)
        return None

    async def authorize_identity(self, request: web.Request, user_id: Any, finish_redirect: str):
        """Start the identity-link authorization flow (302 to provider)."""
        state = secrets.token_urlsafe(32)
        redirect_uri = self.get_redirect_uri(request)
        client_id, _ = self.get_identity_client()
        scopes = self.identity_scopes()
        payload = {
            "user_id": user_id,
            "provider": self._service_name,
            "flow": "identity_link",
            "finish_redirect": finish_redirect,
            "redirect_uri": redirect_uri,
            "extra": {},
        }
        params = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(scopes),
            "state": state,
            "response_type": "code",
            **self.identity_authorize_params(),
        }
        return await self._start_identity_link(request, state, payload, self.prepare_url(self.authorize_uri, params))

    async def exchange_code_for_tokens(self, request: web.Request, flow: dict) -> "TokenResponse":
        """Generic authorization_code exchange for the identity flow."""
        from ..oauth2 import OAuth2ClientError, _normalize_token, _token_form  # lazy: avoids an import cycle

        code = request.rel_url.query.get("code")
        if not code:
            raise AuthException(f"{self._service_name}: no authorization code in callback")
        client_id, client_secret = self.get_identity_client()
        payload = await self.token_request(
            self._token_uri,
            data=_token_form(
                "authorization_code",
                client_id=client_id,
                client_secret=client_secret,
                code=code,
                redirect_uri=flow["redirect_uri"],
            ),
        )
        try:
            return _normalize_token(payload, scopes=self.identity_scopes(), require_bearer=False)
        except OAuth2ClientError as err:
            raise AuthException(f"{self._service_name}: unusable token response ({err.code})") from None

    async def refresh_identity_tokens(self, refresh_token: str) -> "TokenResponse":
        """Generic refresh_token grant; providers may rotate the token."""
        from ..oauth2 import OAuth2ClientError, _normalize_token, _token_form  # lazy: avoids an import cycle

        client_id, client_secret = self.get_identity_client()
        payload = await self.token_request(
            self._token_uri,
            data=_token_form(
                "refresh_token", client_id=client_id, client_secret=client_secret, refresh_token=refresh_token
            ),
        )
        try:
            return _normalize_token(payload, previous_refresh_token=refresh_token, require_bearer=False)
        except OAuth2ClientError as err:
            raise AuthException(f"{self._service_name}: unusable token response ({err.code})") from None

    async def refresh_provider_tokens(self, token: "TokenResponse") -> Optional["TokenResponse"]:
        """Refresh a LOGIN grant, preserving what that grant was issued for.

        Distinct from :meth:`refresh_identity_tokens`, which refreshes an
        identity-LINK credential and is free to use ``identity_scopes()``. A
        login grant may hold scopes the identity flow never asks for, and
        silently downgrading them breaks the consumer that needed them.

        The default implementation delegates to ``refresh_identity_tokens``,
        which keeps every backend that has not been adapted working exactly as
        before. Backends whose refresh is scope-sensitive override this
        (``AzureAuth``).

        Args:
            token: The decrypted stored credential, including ``scopes``.

        Returns:
            The rotated credential, or ``None`` when the refresh cannot be
            completed or its result must not replace the stored grant.
        """
        if not token.refresh_token:
            return None
        return await self.refresh_identity_tokens(token.refresh_token)

    @asynccontextmanager
    async def _refresh_guard(self, user_id: Any, provider_user_id: str, store: Any = None):
        """Serialize the refresh of ONE (user, external account) credential.

        Two coroutines that find the same credential expiring must not both
        call the provider: a provider that ROTATES refresh tokens makes the
        old one single-use, so the second call fails and — worse — can
        invalidate the rotation the first one just stored.

        Two locks, taken in this order:

        1. an in-process ``asyncio.Lock``, created on first use and dropped
           once nobody holds or awaits it, so the map never outgrows the
           accounts being refreshed;
        2. with ``store``, that store's cross-process ``refresh_lock`` (a
           Postgres advisory lock), so other workers sharing the database
           take turns too. Taking it second means coroutines of one worker
           queue on the cheap lock instead of each holding a connection.

        The caller still re-reads the credential INSIDE the guard: the one
        that waited sees the winner's rotated credential and returns it
        instead of refreshing a token the provider has already retired.

        Args:
            user_id: Local Navigator user id.
            provider_user_id: Verified external account id.
            store: ``IdentityStore`` the refresh reads and writes through.
                Without it the guard is in-process only.

        Raises:
            IdentityRefreshBusy: Another worker kept the credential locked
                past ``IDENTITY_REFRESH_LOCK_TIMEOUT``.
        """
        # Lazily initialized: a subclass that does not call super().__init__
        # must still be serialized, not silently left racing.
        guards = getattr(self, "_refresh_guards", None)
        if guards is None:
            guards = self._refresh_guards = {}
        key = (str(user_id), str(provider_user_id))
        guard = guards.get(key)
        if guard is None:
            guard = guards[key] = _RefreshGuard()
        guard.users += 1
        try:
            async with guard.lock:
                if store is None:
                    yield
                else:
                    async with store.refresh_lock(self._service_name, *key):
                        yield
        finally:
            guard.users -= 1
            if guard.users <= 0:
                guards.pop(key, None)

    # Public name for refreshes started outside the backend
    # (identity.refresh.refresh_linked_identity): every refresh of one
    # account's stored credential must take this same guard.
    refresh_guard = _refresh_guard

    async def _live_token_binding(self, request: web.Request, user_id: Any) -> Optional[tuple]:
        """Resolve the session a live provider token may be served to.

        Args:
            request: The authenticated request.
            user_id: Local Navigator user id the caller claims.

        Returns:
            ``(session, session_user, provider_user_id)``, or ``None`` when
            the session was not created by this backend, does not belong to
            *user_id*, or carries no external account binding. Every ``None``
            is logged — the caller only has to propagate it.
        """
        from navigator_session import get_session

        session = await get_session(request, new=False)
        if not session:
            return None
        if session.get("auth_method") != self._service_name:
            self.logger.warning(
                f"{self._service_name}: get_live_provider_token called on a "
                f"session authenticated by {session.get('auth_method')!r}."
            )
            return None
        session_user = session.get("user_id")
        if session_user is None:
            session_obj = session.get(AUTH_SESSION_OBJECT) or {}
            session_user = session_obj.get("user_id")
        if session_user is None or str(session_user) != str(user_id):
            self.logger.warning(f"{self._service_name}: user_id does not match the session.")
            return None
        provider_user_id = session.get("external_provider_user_id")
        if not provider_user_id:
            # A legacy session predating FEAT-103 carries no binding.
            # Guessing an account is worse than requiring a re-login.
            self.logger.warning(f"{self._service_name}: session has no external account binding; re-login required.")
            return None
        return session, session_user, provider_user_id

    def _publish_refreshed(self, session: Any, refreshed: "TokenResponse") -> None:
        """Publish a rotated credential's non-secret markers into the session.

        The vault is the system of record, so the caller persists the rotation
        BEFORE calling this — a failed write must never leave the session
        advertising a credential the vault does not hold.
        """
        session["auth_token"] = refreshed.access_token
        if refreshed.expires_at is not None:
            session["external_expires_at"] = refreshed.expires_at.isoformat()
        if refreshed.issued_at is not None:
            session["external_issued_at"] = refreshed.issued_at.isoformat()
        if refreshed.id_token:
            # build_user_info published the login id_token under this key;
            # leaving it in place would advertise an OIDC token older than
            # the access token beside it (issue:d73106586c38).
            session["id_token"] = refreshed.id_token
        session["has_refresh_token"] = bool(refreshed.refresh_token)

    async def get_live_provider_token(
        self,
        request: web.Request,
        user_id: Any,
        *,
        leeway: Optional[int] = None,
    ) -> Optional["TokenResponse"]:
        """Return a non-expired provider credential, refreshing if needed.

        The session's provider access token (``session["auth_token"]``) can
        outlive its usefulness by a factor of hundreds — a measured 7-minute
        Entra token inside a 100-hour session. A consumer that needs to call
        the provider calls this instead of reading the session key.

        Args:
            request: The authenticated request.
            user_id: Local Navigator user id. MUST match the session's own
                local user; a mismatch returns ``None``.
            leeway: Refresh when the credential expires within this many
                seconds. Defaults to ``IDENTITY_REFRESH_LEEWAY``.

        Returns:
            A live ``TokenResponse``, or ``None`` when the account binding is
            missing or mismatched, no credential is stored, or a required
            refresh cannot complete.

        Note:
            Never falls back to another linked account, however recently it was
            linked or refreshed — ``get_by_provider``'s newest-wins selection
            is deliberately NOT used here.
        """
        from ..identity.refresh import _run_to_completion
        from ..identity.store import IdentityStore, is_delegated_grant
        from ..conf import IDENTITY_REFRESH_LEEWAY

        if leeway is None:
            leeway = IDENTITY_REFRESH_LEEWAY
        try:
            binding = await self._live_token_binding(request, user_id)
            if binding is None:
                return None
            session, session_user, provider_user_id = binding
            store = IdentityStore(request.app["authdb"])
            identity = await store.get_for_provider_account(session_user, self._service_name, provider_user_id)
            if identity is None or is_delegated_grant(identity):
                return None
            token = store.decrypt_credential(identity)
            if not token.is_expiring(leeway):
                return token
            async with self._refresh_guard(session_user, provider_user_id, store=store):
                # Re-read under the guard. A concurrent caller may have
                # rotated this very credential while we waited, and a rotated
                # refresh token is single-use — spending the stale copy fails
                # at the provider (issue:9f45626c2eb4).
                identity = await store.get_for_provider_account(session_user, self._service_name, provider_user_id)
                if identity is None or is_delegated_grant(identity):
                    # Unlinked while we waited: nothing left to refresh.
                    return None
                token = store.decrypt_credential(identity)
                if not token.is_expiring(leeway):
                    return token
                async def rotate() -> Optional["TokenResponse"]:
                    try:
                        refreshed = await self.refresh_provider_tokens(token)
                    except Exception as err:  # pylint: disable=W0703
                        self.logger.warning(f"{self._service_name}: provider token refresh " f"failed: {err}")
                        refreshed = None
                    if refreshed is None:
                        # "Expiring" (within leeway) is not "expired": a
                        # credential that is still valid right now remains usable
                        # when no refresh is possible. Only a truly expired one
                        # yields None.
                        if not token.is_expiring(0):
                            return token
                        return None
                    # The vault is the system of record: persist BEFORE publishing
                    # to the session, so a failed write never leaves the session
                    # advertising a credential the vault does not hold.
                    await store.update_tokens(identity, refreshed)
                    self._publish_refreshed(session, refreshed)
                    return refreshed

                return await _run_to_completion(rotate())
        except Exception as err:  # pylint: disable=W0703
            self.logger.warning(f"{self._service_name}: cannot obtain a live provider token: {err}")
            return None

    async def get_identity_userinfo(self, token: "TokenResponse") -> dict:
        """Provider userinfo for the linked account (best-effort)."""
        try:
            data = await self.get(
                self.userinfo_uri,
                token=token.access_token,
                token_type=token.token_type or "Bearer",
            )
            return data or {}
        except Exception as err:  # pylint: disable=W0703
            self.logger.warning(f"{self._service_name}: cannot fetch identity userinfo: {err}")
            return {}

    async def finish_identity_link(self, request: web.Request, flow: dict):
        """Provider callback for an identity-link flow: exchange the code,
        cipher and store the credential, cache it in the Session Vault."""
        from ..identity.store import IdentityStore, cache_credential

        if error := request.rel_url.query.get("error"):
            desc = request.rel_url.query.get("error_description", "")
            self.logger.warning(
                "%s: identity link denied by provider: error=%r description=%r",
                self._service_name,
                error,
                desc,
            )
            return self.failed_redirect(
                request,
                error="IDENTITY_LINK_DENIED",
                message="Identity link was denied by the provider.",
            )
        try:
            token = await self.exchange_code_for_tokens(request, flow)
            userinfo = token.userinfo or await self.get_identity_userinfo(token)
            if not token.provider_user_id:
                token.provider_user_id = self.get_identity_userid(userinfo)
            store = IdentityStore(request.app["authdb"])
            await store.save_linked_identity(flow["user_id"], self._service_name, token, userinfo)
        except Exception as err:  # pylint: disable=W0703
            self.logger.exception(f"{self._service_name}: identity link failed: {err}")
            return self.failed_redirect(
                request,
                error="IDENTITY_LINK_FAILED",
                message="Identity link failed.",
            )
        # best-effort: cache the decrypted credential in the session vault
        try:
            from navigator_session import get_session

            session = await get_session(request, new=False)
            if session:
                await cache_credential(session, self._service_name, token.credential())
        except Exception:  # pylint: disable=W0703
            pass
        # ``finish_redirect`` was captured from the query string when the
        # link flow started: untrusted, so it goes through the same gate.
        redirect_to = safe_redirect_url(
            request,
            flow.get("finish_redirect") or "/",
            fallback="/",
            domain_url=self.get_domain(request),
        )
        return RedirectResponse(redirect_to)

    @abstractmethod
    async def logout(self, request: web.Request):
        """logout, forgot credentials and remove the user session."""

    @abstractmethod
    async def finish_logout(self, request: web.Request):
        """finish_logout, Finish Logout Method."""

    def build_user_info(
        self,
        userdata: dict,
        token: str,
        mapping: dict,
        *,
        id_token: Optional[str] = None,
        refresh_token: Optional[str] = None,
        expires_at: Optional[datetime] = None,
        issued_at: Optional[datetime] = None,
        provider_user_id: Optional[str] = None,
    ) -> tuple:
        """build_user_info.
            Get user or validate user from User Model.
        Args:
            userdata (Dict): User data gets from Auth Backend.
            token (str): User token gets from Auth Backend.
            mapping (dict): User mapping gets from Auth Backend.
            id_token (str, optional): Provider OIDC ID token, published in the
                session as ``id_token``. Keyword-only.
            refresh_token (str, optional): Provider refresh token. Used ONLY to
                set ``has_refresh_token``; the secret itself is NEVER written
                into ``userdata`` — it goes to the ciphered vault instead
                (FEAT-103 Module 2). Keyword-only.
            expires_at (datetime, optional): Real expiry of ``token``, published
                as the ISO-8601 string ``external_expires_at``. Keyword-only.
            issued_at (datetime, optional): When the provider ISSUED ``token``
                (its ``iat``), published as the ISO-8601 string
                ``external_issued_at``. Makes a reused provider token
                observable: an ``issued_at`` well before this login means the
                provider served a cached credential (issue:3fd80396c685).
                Keyword-only.
            provider_user_id (str, optional): Verified external account id,
                published as ``external_provider_user_id`` and used by
                ``get_live_provider_token`` to bind a session to exactly one
                linked account. Keyword-only.
        Returns:
            Tuple: user_id and user_data.
        Raises:
            UserNotFound: when user doesn't exists on Backend.
            ValueError: User doesn't have username attributes.

        Note:
            All five capture arguments default to ``None`` and each new key is
            written only when its argument was supplied, so the existing
            3-argument call sites produce byte-identical output.
        """
        # Get data for user mapping:
        userdata = self.get_user_mapping(user=userdata, mapping=mapping)
        # User ID:
        try:
            userid = userdata[self.userid_attribute]
            userdata["id"] = userid
        except KeyError:
            try:
                userid = userdata[self.username_attribute]
                userdata["id"] = userid
            except (TypeError, KeyError) as exc:
                raise ValueError(f"User cannot have username attribute: {self.userid_attribute}") from exc
        userdata[self.session_key_property] = userid
        userdata["auth_method"] = self._service_name
        # set original token in userdata
        userdata["auth_token"] = token
        userdata["token_type"] = self.scheme
        # FEAT-103 Module 1 — additive provider-credential capture.
        # NOTE: the provider refresh token is deliberately NOT stored here.
        # `refresh_token` in this dict is NAVIGATOR's own refresh token
        # (validate_user_info) and auth.py indexes it in Redis for 90 days;
        # writing the provider's secret there would corrupt Navigator's flow.
        if id_token is not None:
            userdata["id_token"] = id_token
        if expires_at is not None:
            userdata["external_expires_at"] = expires_at.isoformat()
        if issued_at is not None:
            userdata["external_issued_at"] = issued_at.isoformat()
        if refresh_token is not None:
            userdata["has_refresh_token"] = bool(refresh_token)
        if provider_user_id is not None:
            userdata["external_provider_user_id"] = str(provider_user_id)
        return (userdata, userid)

    async def validate_user_info(self, request: web.Request, user_id: Any, userdata: Any, token: str) -> dict:
        user = None
        # then, if everything is ok with user data, can we validate from model:
        try:
            login = userdata[self.username_attribute]
        except KeyError:
            try:
                login = userdata[self.user_attribute]
            except KeyError:
                login = userdata[self.userid_attribute]
        try:
            user = await self._idp.get_user(login)
        except UserNotFound as err:
            if AUTH_MISSING_ACCOUNT == "raise":
                raise UserNotFound(f"Invalid Credentials for {login}") from err
            elif AUTH_MISSING_ACCOUNT == "create":
                # can create an user using userdata:
                await self.create_external_user(userdata)
                self.logger.info(f"Created new User: {login}")
                try:
                    user = await self._idp.get_user(login)
                except UserNotFound as ex:
                    raise UserNotFound(f"Invalid Credentials for {login}") from ex
            else:
                raise RuntimeError(f"Auth: Invalid config for AUTH_MISSING_ACCOUNT: \
                    {AUTH_MISSING_ACCOUNT}") from err
        if user and self._callbacks:
            try:
                # construir e invocar callbacks para actualizar data de usuario
                args = {
                    "username_attribute": self.username_attribute,
                    "userid_attribute": self.userid_attribute,
                    "userdata": userdata,
                }
                await self.auth_successful_callback(request, user, **args)
            except Exception as exc:
                self.logger.warning(exc)
        try:
            userinfo = self.get_userdata(user=user, mapping=USER_MAPPING)
            # The LOCAL auth.users.user_id, captured from the resolved record
            # BEFORE the merge: `userdata` comes from the provider, so its ids
            # are the provider's account ids and must never stand in for it.
            local = dict(userinfo[AUTH_SESSION_OBJECT])
            local.pop("local_user_resolved", None)
            uid = local.get("user_id")
            trusted = {} if uid is None else {"user_id": uid}
            if type(uid) is int and uid > 0:
                trusted["local_user_resolved"] = True
            ### merging userdata and userinfo:
            # Provider data never sets the local identity fields nor replaces
            # the nested account record.
            userdata = strip_local_identity(userdata)
            userdata.pop(AUTH_SESSION_OBJECT, None)
            userinfo = {**strip_local_identity(userinfo), **userdata, **trusted}
            userinfo[AUTH_SESSION_OBJECT] = {**local, **trusted}
            local_user = user
            user = await self.create_user(userinfo)
            mark_verified_login(userinfo, user_id, local_user)
            try:
                user.username = userdata[self.username_attribute]
            except KeyError:
                user.username = user_id
            user.token = token  # issued token:
            username = userdata.get("username")
            # saving Auth data.
            session = await self.remember(request, user_id, userinfo, user)
            payload = {
                "user_id": uid,
                self.user_property: uid,
                self.username_attribute: username,
                "email": userdata.get("email", username),
                self.session_key_property: user_id,
                self.session_id_property: session.session_id,
                "auth_method": userdata.get("auth_method", self._service_name),
                "token_type": userdata.get("token_type", self.scheme),
            }
            # Create the User Token.
            token, refresh_token, exp, scheme = self._idp.create_token(data=payload)
            await self._idp.index_token(token, uid)
            return {
                "token": token,
                "refresh_token": refresh_token,
                "type": scheme,
                **expiry_fields(exp),
                **userdata,
            }
        except Exception as err:
            logging.exception(str(err))
            raise

    @abstractmethod
    async def check_credentials(self, request: web.Request):
        """Check the validity of the current issued credentials."""

    # ------------------------------------------------------------------
    # FEAT-096: Token-exchange verification contract.
    #
    # A client that already holds a provider bearer token (mobile app,
    # desktop tool, partner front-end that ran the provider login itself)
    # can exchange it for a Navigator session through
    # `backends/exchange.py::TokenExchangeAuth`, without replaying the
    # browser redirect flow. That backend calls `verify_external_token` on
    # the matching provider backend (Azure/Google/GitHub); backends that
    # don't participate simply inherit the default below.
    # ------------------------------------------------------------------

    async def verify_external_token(
        self,
        token: str,
        token_type: str = "Bearer",
        id_token: Optional[str] = None,
    ) -> tuple[dict, TokenResponse]:
        """Verify a provider-issued token was minted for THIS client and is
        live; return (raw userinfo, normalized TokenResponse with
        provider_user_id, expires_at, id_token).

        Args:
            token: the provider access token (or, for id_token-only
                clients, the id_token itself).
            token_type: bearer scheme reported by the caller (informational
                only; verification always requires a live/valid token).
            id_token: optional provider id_token (OIDC JWT), when the
                client separately holds one alongside the access token.

        Returns:
            ``(userinfo, TokenResponse)`` — ``userinfo`` is the raw
            provider profile/claims used to resolve the internal user (by
            verified e-mail) and audit logging; ``TokenResponse`` carries
            ``provider_user_id``, ``expires_at`` and ``id_token`` for
            vaulting.

        Raises:
            InvalidAuth: the token is invalid — bad signature, wrong
                audience/issuer, expired, or the identity's e-mail is not
                verified. The message carries a reason code from
                ``EXCHANGE_REASONS`` for logging; the HTTP response never
                reveals it (mapped to a generic 401 by the caller).
            NotImplementedError: this backend does not support token
                exchange (the default for every ``ExternalAuth`` subclass
                that doesn't override this method) — callers map this to a
                400 "unsupported provider" rather than a 401.
        """
        raise NotImplementedError(f"{self._service_name}: token exchange not supported")

    async def _verify_jwt(
        self,
        token: str,
        *,
        audience: Any,
        issuer: Any,
        jwks_url: Optional[str] = None,
        tenant_id: Optional[str] = None,
        leeway: int = 30,
    ) -> dict:
        """Decode and verify a provider JWT (id_token or JWT-shaped access
        token) against its JWKS, enforcing signature, ``exp`` and ``aud``.

        ``audience``/``issuer`` each accept a single value or a list of
        accepted values. The signing key is resolved via
        ``jwksutils.get_public_key`` — a static ``jwks_url`` (e.g. Google's
        published certs) when given, otherwise tenant/discovery-based
        resolution (Azure/ADFS) — off the event loop via this backend's
        executor, and cached per-process by ``jwksutils``.

        Raises ``InvalidAuth`` with a reason code from ``EXCHANGE_REASONS``
        in the message on any failure (``bad_signature``,
        ``wrong_audience``, ``wrong_issuer``, ``expired``). Never logs the
        token; only ``kid``, ``iss`` and ``aud`` are logged on failure.
        """
        loop = asyncio.get_running_loop()
        try:
            public_key = await loop.run_in_executor(
                self.executor,
                jwksutils.get_public_key,
                token,
                tenant_id,
                None,
                jwks_url,
            )
        except Exception as err:  # pylint: disable=W0703
            self.logger.warning(f"{self._service_name}: JWKS/public-key lookup failed: {err}")
            raise InvalidAuth("bad_signature") from err
        issuers = issuer if isinstance(issuer, (list, tuple, set, frozenset)) else [issuer]
        try:
            claims = jwt.decode(
                token,
                key=public_key,
                algorithms=["RS256", "RS384", "RS512"],
                audience=audience,
                # `iss` is verified manually right below: PyJWT's built-in
                # `issuer=` check only accepts a single value, but Azure
                # tokens may be valid under either of two issuer forms.
                options={"verify_iss": False},
                leeway=leeway,
            )
        except jwt.ExpiredSignatureError as err:
            raise InvalidAuth("expired") from err
        except jwt.InvalidAudienceError as err:
            self.logger.warning(f"{self._service_name}: JWT wrong audience (expected {audience})")
            raise InvalidAuth("wrong_audience") from err
        except jwt.PyJWTError as err:
            self.logger.warning(f"{self._service_name}: JWT rejected: {err}")
            raise InvalidAuth("bad_signature") from err
        token_iss = claims.get("iss")
        if token_iss not in issuers:
            self.logger.warning(
                f"{self._service_name}: JWT wrong issuer iss={token_iss!r} " f"expected={list(issuers)!r}"
            )
            raise InvalidAuth("wrong_issuer")
        return claims

    def _require_verified_email(
        self,
        userinfo: dict,
        *,
        key: str = "email",
        verified_key: str = "email_verified",
    ) -> str:
        """Return ``userinfo[key]`` when ``userinfo[verified_key]`` is
        truthy; raise ``InvalidAuth("email_unverified")`` otherwise
        (missing e-mail, missing verification flag, or explicitly false).
        Accepts both boolean and string ("true"/"false") verified flags,
        as providers are inconsistent about this.
        """
        email = userinfo.get(key)
        verified = userinfo.get(verified_key)
        if isinstance(verified, str):
            verified = verified.strip().lower() == "true"
        if not email or not verified:
            raise InvalidAuth("email_unverified")
        return email

    def get(self, url, **kwargs) -> web.Response:
        """Perform an HTTP GET request."""
        return self.request(url, method=hdrs.METH_GET, **kwargs)

    def post(self, url, **kwargs) -> web.Response:
        """Perform an HTTP POST request."""
        return self.request(url, method=hdrs.METH_POST, **kwargs)

    async def request(
        self,
        url: str,
        method: str = "get",
        token: str = None,
        token_type: str = "Bearer",
        **kwargs,
    ) -> web.Response:
        """
        request.
            connect to an http source using aiohttp
        """
        timeout = ClientTimeout(total=120)
        if "headers" in kwargs:
            headers = kwargs["headers"].copy()
            del kwargs["headers"]
        else:
            headers = {}
        if token:
            headers["Authorization"] = f"{token_type} {token}"
        if "content-type" not in headers:
            headers["content-type"] = "application/json"
            headers["Accept"] = "application/json"
        response = None
        async with ClientSession(trust_env=True) as client:
            async with client.request(
                method,
                url,
                headers=headers,
                timeout=timeout,
                allow_redirects=True,
                **kwargs,
            ) as response:
                logging.debug(f"{url} with response: {response.status}, {response!s}")
                if response.status == 200:
                    try:
                        return await response.json()
                    except aiohttp.client_exceptions.ContentTypeError:
                        resp = await response.read()
                        return parse_qs(resp.decode("utf-8"))
                else:
                    resp = await response.read()
                    try:
                        response = json_decoder(resp)
                    except ValueError:
                        response = resp
                    raise AuthException(f"{response}")

    async def token_request(
        self,
        url: str,
        data: dict,
        headers: Optional[dict] = None,
        auth: Optional[aiohttp.BasicAuth] = None,
    ) -> dict:
        """POST to an OAuth2 token endpoint and return the parsed response.

        Sends a form-encoded body with ``Accept: application/json`` (GitHub
        replies form-encoded without it) and normalizes a form-encoded reply
        into a flat dict. Raises AuthException with the provider's error
        payload on HTTP errors or an ``error`` key in the body.
        """
        _headers = {
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        if headers:
            _headers.update(headers)
        timeout = ClientTimeout(total=120)
        async with ClientSession(trust_env=True) as client:
            async with client.post(
                url,
                data=data,
                headers=_headers,
                auth=auth,
                timeout=timeout,
            ) as response:
                raw = await response.read()
                try:
                    payload = json_decoder(raw)
                except (ValueError, AuthException):
                    parsed = parse_qs(raw.decode("utf-8"))
                    payload = {k: v[0] if len(v) == 1 else v for k, v in parsed.items()}
                if not isinstance(payload, dict):
                    payload = {"response": payload}
                if response.status >= 400 or "error" in payload:
                    raise AuthException(f"{self._service_name}: Token request failed: {payload}")
                return payload

    async def create_external_user(self, userdata: dict) -> Callable:
        """create_external_user.

        if an user doesn't exists, is created automatically.
        Args:
            userdata (dict): user attributes
        """
        db = self._app["authdb"]
        try:
            login = userdata[self.username_attribute]
        except KeyError:
            login = userdata[self.user_attribute]
        async with await db.acquire() as conn:
            self._user_model.Meta.connection = conn
            # generate userdata:
            data = {}
            columns = self._user_model.columns(self._user_model)
            for col in columns:
                try:
                    data[col] = userdata[col]
                except KeyError:
                    pass
            try:
                user = self._user_model(**data)
                if user:
                    user = await user.insert()
                    try:
                        fields = user_fields(user)
                        if fields:
                            publish(
                                self._app,
                                ExternalUserCreated(  # pylint: disable=E1123
                                    trace_context=new_trace(),
                                    provider=self._service_name,
                                    **fields,
                                ),
                            )
                    except Exception as exc:
                        self.logger.warning("Unable to publish external user event: %s", type(exc).__name__)
                    return user
                else:
                    raise UserNotFound(f"Cannot create User {login}")
            except ValueError:
                self.logger.error(f"Wrong Payload for {login!s}: {data!s}")
            except TypeError:
                self.logger.error(f"Payload error for {login!s}")
            except ValidationError as ex:
                self.logger.error(f"Invalid User Information {login!s}")
                self.logger.warning(f"{ex.payload!r}")
                raise UserNotFound(f"Cannot create User {login}: {ex}") from ex
            except Exception as e:
                self.logger.error(f"Error getting User {login}")
                raise UserNotFound(f"Error getting User {login}: {e!s}") from e
