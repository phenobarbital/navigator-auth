"""Navigator Auth.

Navigator Authentication/Authorization system.

AuthHandler is the Authentication/Authorization system for NAV,
Supporting:
 * multiple authentication backends
 * authorization exceptions via middlewares
 * Session Support (on top of navigator-session)
"""

import asyncio
import contextlib
import hashlib
import json
import random
import time
from datetime import datetime
from typing import Any, Optional, Tuple, Union
from collections.abc import Awaitable, Callable, Iterable, Mapping
import math
from types import SimpleNamespace
from uuid import UUID
from redis.client import NEVER_DECODE
from redis.exceptions import WatchError
import importlib
import jwt
import orjson
from orjson import JSONDecodeError
from aiohttp import hdrs, web
from aiohttp.web_urldispatcher import SystemRoute, StaticResource
from navigator_session import SESSION_KEY, SessionHandler, get_session, SESSION_ID, SESSION_OBJECT, SessionData
from navigator_session.conf import SESSION_REQUEST_KEY
from .authorizations import (
    SubnetAuthzHandler,
    authz_allow_hosts,
    authz_allowed_ips,
    authz_hosts,
    authz_powerbi,
    authz_useragent,
)
from .authorizations._client_ip import get_client_ip
from .vault.integration import (
    load_vault_for_session,
    setup_vault_keyring,
    VAULT_KEYRING_APP_KEY,
    VAULT_SESSION_KEY,
)
from .migrations.startup import warn_pending_migrations
from .security_state import setup_security_state_tables
from .backends.idp import IdentityProvider
from .backends.abstract import user_is_active
from .backends.api import BEARER_CHALLENGE_KEY, RESOURCE_AUTH_DONE, APIKeyAuth, route_marked
from .backends.entra_resource import (
    ENTRA_AUDIT_CLAIMS,
    EntraResourceAuth,
    is_microsoft_issuer,
)
from .backends.jwksutils import InvalidToken, JWKSUnavailable
from .security_state.active import is_user_enabled, setup_active_cache
from .backends.basic import BASIC_HEADER_LOGIN, BasicAuth
from .backends.external import ExternalAuth
from .libs.credential_envelope import ENVELOPE_FIELD
from .backends.troc import extract_troc_v2
from .backends.oauth2 import Oauth2Provider
from .backends.oauth2.models import is_oauth_user_token, OauthAccessTokenRecord
from .scopes import enforce_baseline
from .security_state.impersonation import (
    JWT_MAX_DURATION,
    JWT_MIN_DURATION,
    Impersonation,
    get_impersonation,
    impersonation_allowed,
)
from .security_state.store import SecurityStateError, generation_matches, generation_of
from .exclusions import exclude_methods, is_excluded
from .libs.expiry import expiry_fields
from .libs.hmac_keys import warn_short_hmac_keys
from .libs.sanitize import header_safe
from .identities import AuthUser
from .conf import (
    RESOURCE_ROUTE_AUDIENCES,
    AUTH_MECHANISM_KEY,
    AUTH_MECHANISM_APIKEY,
    AUTH_PASSWORD_ATTRIBUTE,
    AUTH_MECHANISM_BEARER,
    AUTH_BEARER_CONTEXT_KEY,
    AUTH_MECHANISM_COOKIE,
    AUTH_EXCLUDE_LIST_KEY,
    AUTH_EXCLUDE_METHODS_KEY,
    AUTHORIZED_KEY,
    AUTHZ_BACKEND_KEY,
    BASE_DIR,
    AUTH_DB_SCHEMA,
    AUTH_USER_VIEW,
    AUTH_EVENT_SUBSCRIBERS,
    AUTH_INVITATION_TTL,
    AUTH_LOGIN_DEVICE_COOKIE,
    AUTH_LOGIN_MAX_ATTEMPTS,
    AUTH_MAIL_FROM,
    AUTH_WELCOME_MAIL_ENABLED,
    AUTH_WELCOME_URL_TEMPLATE,
    AUTHENTICATION_BACKENDS,
    AUTHORIZATION_BACKENDS,
    AUTHORIZATION_MIDDLEWARES,
    AUTHZ_DEBUG,
    AUTH_SESSION_OBJECT,
    IMPERSONATION_ISSUER,
    AUTH_TOKEN_ISSUER,
    USER_ATTRIBUTES,
    default_dsn,
    REDIS_AUTH_URL,
    ENABLE_AUDIT_LOG,
    AUDIT_BACKEND,
    AUDIT_OTEL_ENABLED,
    AUDIT_OTEL_INCLUDE_CLIENT_IP,
    AUDIT_LOGIN_FAILURES,
    AUDIT_LOGIN_SUCCESSES,
    logging,
    exclude_list,
)
from .decorators import first_party_only
from .exceptions import (
    AuthException,
    ConfigError,
    FailedAuth,
    Forbidden,
    InvalidAuth,
    UserNotFound,
    MfaSignal,
    MFARequired,
    MFARefused,
    IdentityStoreUnavailable,
    InvalidIssuer,
    LoginChallengeRequired,
    TooManyAttempts,
)
from .handlers import setup_handlers
from .handlers.recovery.revoke import REFRESH_EPOCH_PREFIX, SessionRevoker

## Responses
from .libs.json import JSONContent
from .libs.login_device import LOGIN_DEVICE_KEY, set_device_cookie
from .responses import JSONResponse
from .mfa.policy import check_minimum_mode
from .mfa.types import MFA_DEVICE_TOKEN_KEY, TRUSTED_COOKIE, trusted_cookie_kwargs
from .storages.postgres import PostgresStorage
from .storages.redis import RedisStorage
from .templates import TEMPLATES_DIR, TemplateParser
from .events import AuthEvents, ImpersonationEvent, ImpersonationStarted, UserCreated
from .invitations.mail import InvitationMailer, valid_url_template
from .middlewares.security import security_middleware
from .middlewares.csrf import csrf_middleware
from .middlewares.version import version_middleware
from .middlewares.protected_paths import install_protected_paths
from .abac.middleware import abac_middleware
from .abac.context import bearer_context_from_claims
from .abac.audit import AuditLog, login_outcomes

url = logging.getLogger("urllib3.connectionpool")
url.setLevel(logging.WARNING)

# FEAT-144: request flag set by resource_middleware for an explicit Navigator Bearer.
_RESOURCE_BEARER = "navigator_auth.resource_bearer"

# Lifetime of a refresh binding: 90 days.
REFRESH_BINDING_TTL = 7776000


class AuthHandler:
    """Authentication Backend for Navigator."""

    name: str = "auth"
    app: web.Application = None
    secure_cookies: bool = True

    def __init__(
        self,
        app_name: str = "auth",
        secure_cookies: bool = True,
        enable_authdb: bool = True,
        backends: Iterable[str] = None,
        authz_backends: Iterable[str] = None,
        **kwargs,
    ) -> None:
        """AuthHandler.

        Args:
            app_name: key under which this handler is registered on the app.
            secure_cookies: enable secure session cookies.
            enable_authdb: when False, the PostgreSQL ``authdb`` pool is not
                configured on the application. Useful for deployments (and for
                the bundled examples) that only use storage-less backends
                — in-memory / Redis OAuth2 client storage plus a custom
                IdentityProvider — and therefore have no auth database.
                Backends that do need ``app["authdb"]`` will fail at request
                time, exactly as they do today when the pool is missing.
            backends: explicit list of dotted paths to the authentication
                backends to enable, overriding ``AUTHENTICATION_BACKENDS``.
                Use it when the enabled backends are a property of the
                application itself (the bundled examples do) and must not
                depend on the ``settings.settings`` module that
                ``navigator_auth.conf`` imports last.
            authz_backends: explicit list of *authorization* backends,
                overriding ``AUTHORIZATION_BACKENDS``. Pass an empty list to
                require authentication for every request: an inherited
                ``allow_hosts`` / ``allowed_ips`` backend authorizes requests
                (skipping authentication entirely) by Host or client IP alone.
        """
        self.name: str = app_name
        self.backends: dict = {}
        self._session = None
        self.secure_cookies = secure_cookies
        self.enable_authdb = enable_authdb
        self._backend_list: tuple = tuple(backends) if backends is not None else AUTHENTICATION_BACKENDS
        if "scheme" in kwargs:
            self.auth_scheme = kwargs["scheme"]
        else:
            self.auth_scheme = "Bearer"
        ## template parser: the project's own templates win over the packaged ones
        self._parser = TemplateParser(directory=BASE_DIR.joinpath("templates"), search_path=[TEMPLATES_DIR])
        self.events = AuthEvents()
        ## Identity Provider
        self._idp = IdentityProvider()
        # Get User Model:
        try:
            user_model = self.get_usermodel(AUTH_USER_VIEW)
        except Exception as ex:
            raise ConfigError(f"Error Getting Auth User Model: {ex}") from ex
        args = {
            "scheme": self.auth_scheme,
            "user_model": user_model,
            "user_attributes": self.get_user_attributes(USER_ATTRIBUTES),
            "identity": self._idp,
            "template_parser": self._parser,
            **kwargs,
        }
        # get the authentication backends (all of the list)
        self.backends = self.get_backends(**args)
        self._entra_resource = EntraResourceAuth(**args)
        self._middlewares = self.get_authorization_middlewares(AUTHORIZATION_MIDDLEWARES)
        self._authz_backends: list = self.get_authorization_backends(
            AUTHORIZATION_BACKENDS if authz_backends is None else authz_backends
        )
        # TODO: Session Support with parametrization (other backends):
        # `secure_cookies` also drives the session cookie's `Secure` attribute
        # (previously dropped silently — see CHANGELOG).
        self._session = SessionHandler(
            storage="redis", use_cookies=self.secure_cookies, secure=self.secure_cookies
        )  # pylint: disable=E1123
        ### JSON encoder
        self._json = JSONContent()
        # Logger Backend
        self.logger = logging.getLogger(name="Nav.Auth")
        self._auditlog = None
        self._owns_auditlog = False
        # Exclude-provider registry for restart re-hydration (FEAT-241 M2)
        self._exclude_providers: list[Callable[[], Awaitable[Iterable[str]]]] = []

    @property
    def session(self):
        return self._session

    async def auth_startup(self, app):
        """
        Some Authentication backends need to call an Startup.
        """
        for name, backend in self.backends.items():
            try:
                await backend.on_startup(app)
            except Exception as err:
                logging.exception(f"Error on Startup Auth Backend {name} init: {err.message}")
                raise AuthException(f"Error on Startup Auth Backend {name} init: {err.message}") from err
        # Load the vault keyring (non-blocking).
        setup_vault_keyring(app)
        # Schema changes are applied by `navauth self upgrade` (FEAT-110); startup only checks.
        if "authdb" in app:
            await warn_pending_migrations(app["authdb"], self._backend_list)
            # security_state (FEAT-106 review fixes) is not in the migration
            # catalog yet, so its DDL still runs here until it joins it.
            await setup_security_state_tables(app["authdb"])
        # Re-hydrate exclude-provider paths after each startup (FEAT-241 M2):
        for provider in self._exclude_providers:
            try:
                paths = await provider()
                self.register_exclusions(paths)
            except Exception as exc:
                self.logger.warning("AuthHandler: exclude provider %r failed: %s", provider, exc)
        # Load provider service-tag ranges (e.g. PowerBI) into their subnet
        # backends. No-op unless such a backend is installed in
        # AUTHORIZATION_BACKENDS.
        await self._load_subnet_service_tags()

        login_failures, login_successes = login_outcomes(
            ENABLE_AUDIT_LOG,
            AUDIT_BACKEND,
            AUDIT_OTEL_ENABLED,
            AUDIT_LOGIN_FAILURES,
            AUDIT_LOGIN_SUCCESSES,
        )
        if login_failures or login_successes or ENABLE_AUDIT_LOG:
            auditlog = getattr(app.get("abac"), "_auditlog", None)
            if auditlog is None:
                auditlog = AuditLog()
                self._owns_auditlog = True
            self._auditlog = auditlog

    async def _load_subnet_service_tags(self):
        """Populate subnet backends that declare ``service_tags`` with live ranges.

        Runs for every installed :class:`SubnetAuthzHandler` backend (e.g.
        ``authz_powerbi``) that declares Azure Service-Tag names; otherwise it
        is a no-op. A backend's presence in AUTHORIZATION_BACKENDS is the
        opt-in switch for its startup fetch.
        """
        for backend in self._authz_backends:
            if not isinstance(backend, SubnetAuthzHandler):
                continue
            if not backend.service_tags:
                continue
            name = type(backend).__name__
            try:
                added = await backend.load_service_tags()
                self.logger.info(
                    "%s: loaded %s service-tag IP range(s) at startup",
                    name,
                    added,
                )
            except Exception as exc:
                self.logger.error(f"{name}: failed to load service tags: {exc}")

    async def drain_events(self, app):
        """Finish pending event work while the database pool is still open."""
        await self.events.drain()

    async def on_cleanup(self, app):
        """
        Cleanup the processes
        """
        try:
            await self.events.drain()
            for name, backend in self.backends.items():
                try:
                    await backend.on_cleanup(app)
                except Exception as err:
                    logging.exception(f"Error on Cleanup Auth Backend {name} init: {err.message}")
                    raise AuthException(f"Error on Cleanup Auth Backend {name} init: {err.message}") from err
        finally:
            auditlog = getattr(self, "_auditlog", None)
            if getattr(self, "_owns_auditlog", False) and auditlog is not None:
                try:
                    await auditlog.aclose()
                except Exception as err:
                    self.logger.warning("Login audit cleanup failed: %s", type(err).__name__)

    def get_backends(self, **kwargs):
        backends = {}
        for backend in self._backend_list:
            try:
                parts = backend.split(".")
                bkname = parts[-1]
                classpath = ".".join(parts[:-1])
                module = importlib.import_module(classpath, package=bkname)
                obj = getattr(module, bkname)
                logging.debug(f"Auth: Loading Backend {bkname}")
                backends[bkname] = obj(**kwargs)
            except ImportError as ex:
                raise ConfigError(f"Error loading Auth Backend {backend}: {ex}") from ex
        return backends

    def get_usermodel(self, model: str):
        try:
            parts = model.split(".")
            name = parts[-1]
            classpath = ".".join(parts[:-1])
            module = importlib.import_module(classpath, package=name)
            obj = getattr(module, name)
            return obj
        except ImportError as ex:
            raise ConfigError(f"Auth: Error loading Auth User Model {model}: {ex}") from ex

    def get_authorization_backends(self, backends: Iterable) -> tuple:
        b = []
        for backend in backends:
            # TODO: more automagic logic
            if backend == "hosts":
                b.append(authz_hosts())
            elif backend == "allow_hosts":
                b.append(authz_allow_hosts())
            elif backend == "authz_allow_hosts":
                b.append(authz_allow_hosts())
            elif backend == "authz_hosts":
                b.append(authz_hosts())
            elif backend == "allowed_ips":
                b.append(authz_allowed_ips())
            elif backend == "authz_allowed_ips":
                b.append(authz_allowed_ips())
            elif backend == "powerbi":
                b.append(authz_powerbi())
            elif backend == "authz_powerbi":
                b.append(authz_powerbi())
            elif backend == "useragent":
                b.append(authz_useragent())
            elif backend == "authz_useragent":
                b.append(authz_useragent())
            else:
                try:
                    parts = backend.split(".")
                    bkname = parts[-1]
                    classpath = ".".join(parts[:-1])
                    module = importlib.import_module(classpath, package=bkname)
                    obj = getattr(module, bkname)
                    b.append(obj)
                except ImportError as ex:
                    raise ConfigError(f"Error loading Authz Backend {backend}: {ex}") from ex
        return b

    def get_user_attributes(self, attributes: Iterable) -> tuple:
        b = []
        for attribute in attributes:
            try:
                parts = attribute.split(".")
                bkname = parts[-1]
                classpath = ".".join(parts[:-1])
                module = importlib.import_module(classpath, package=bkname)
                obj = getattr(module, bkname)
                b.append(obj)
            except ImportError as ex:
                raise RuntimeError(f"Error loading Authz User Attribute {attribute}: {ex}") from ex
        return b

    def get_authorization_middlewares(self, backends: Iterable) -> tuple:
        b = tuple()
        for backend in backends:
            try:
                parts = backend.split(".")
                bkname = parts[-1]
                classpath = ".".join(parts[:-1])
                module = importlib.import_module(classpath, package=bkname)
                obj = getattr(module, bkname)
                b.append(obj)
            except ImportError as ex:
                raise RuntimeError(f"Error loading Authz Middleware {backend}: {ex}") from ex
        return b

    async def api_logout(self, request: web.Request) -> web.Response:
        """Log out the caller.

        A credential of an impersonation (ticket bearer, dedicated JWT or ticket
        session cookie) ends that impersonation only, see
        ``_logout_impersonation``. A presented bearer that cannot be used gets the
        same 202, and nothing is forgotten or revoked.

        With a valid bearer JWT that carries a jti: revoke that jti until the token
        expires, delete the refresh binding issued with it, and leave the session and
        every other token of the user untouched. Otherwise (cookie only, or a token
        without jti): delete the body refresh token of the session's user, then
        forget the session.

        A bearer caller may ask for its session to be deleted as well with
        ``end_session``: ``?end_session=true`` on either method, or
        ``{"end_session": true}`` in a POST body. Other access tokens of the user
        are not revoked by it.

        Raises:
            web.HTTPServiceUnavailable: the revocation marker, a binding delete,
                the requested session delete or the end of an impersonation failed.
        """
        response = web.json_response({"message": "Logout successful", "state": 202}, status=202)
        try:
            if await self._logout_impersonation(request, response):
                return response
        except web.HTTPException:
            raise
        except Exception:  # pylint: disable=W0703
            return response  # a presented bearer that is not usable: nothing forgotten or revoked
        claims = None
        try:
            # No Authorization header gives no token and no error: the cookie path below.
            token = await self._idp.get_payload(request)
            if token:
                _, claims = self._idp.decode_token(code=token)
        except Exception:  # pylint: disable=W0703
            return response  # this route never answers 401, nor falls back to the cookie
        jti = claims.get("jti") if claims else None
        if not jti:
            owner = None
            session = None
            try:
                session = await get_session(request, None, new=False, ignore_cookie=False)
            except Exception as err:  # pylint: disable=W0703
                self.logger.warning(f"Logout: session could not be read: {type(err).__name__}")
            if session:
                # Try to get user_id from decoded user first; fall back to stored session data
                try:
                    user = await self.get_session_user(session)
                    owner = user.get("user_id") if isinstance(user, dict) else getattr(user, "user_id", None)
                except Exception as err:  # pylint: disable=W0703
                    self.logger.warning(f"Logout: session user could not be read: {type(err).__name__}")
                if owner is None:
                    # Recover ownership from the stored session row when user decoding fails
                    try:
                        session_data = session.session_data()
                        if isinstance(session_data, dict):
                            owner = session_data.get("user_id")
                    except Exception:  # pylint: disable=W0703
                        pass
            # Drop before forgetting: the session is what proves ownership on a retry.
            if owner is not None:
                try:
                    await self._drop_refresh_bindings(request, {"user_id": owner})
                except Exception as err:
                    self.logger.error(f"Logout: refresh binding could not be deleted: {type(err).__name__}")
                    raise web.HTTPServiceUnavailable(reason="Logout temporarily unavailable") from err
            try:
                await self._session.storage.forgot(request, response)
            except Exception as err:
                self.logger.error(f"Logout: session could not be forgotten: {type(err).__name__}")
                raise web.HTTPUnauthorized(reason="Logout Error") from err
            return response
        try:
            ttl = int(claims.get("exp", 0) - time.time()) + 60
            await self._idp.access_token_storage.revoke(jti, ttl=ttl)
            await self._drop_refresh_bindings(request, claims)
            # A browser may hold the session cookie next to the bearer: expire the
            # caller's cookie, but keep the shared session other devices still use.
            await self._expire_caller_cookie(request, response)
            if await self._wants_session_end(request):
                await self._end_token_session(claims)
        except Exception as err:
            self.logger.error(f"Logout: token could not be revoked: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Logout temporarily unavailable") from err
        return response

    async def _logout_impersonation(self, request: web.Request, response: Optional[web.StreamResponse]) -> bool:
        """End the impersonation the caller's credential belongs to. Return False when it is not one.

        A presented bearer is judged alone; the session cookie is read only without
        one. No still privileged actor is required, and a terminal record only
        gets the idempotent cleanup.

        Args:
            request: The logout request.
            response: The logout response; it carries the expired ticket cookie.

        Raises:
            web.HTTPServiceUnavailable: The record or the cleanup could not be confirmed.
            AuthException: A bearer was presented and is not usable, or a credential
                disagrees with its record (the caller decides what that means).
        """
        token = await self._idp.get_payload(request)
        if token:
            try:
                kind, (_, claims) = "troctoken", self._idp.decode_token(code=token)
            except InvalidIssuer:
                kind, (_, claims) = "jwt", self._idp.decode_token(code=token, issuer=IMPERSONATION_ISSUER)
            if not claims:
                raise InvalidAuth("Invalid token")
            if kind == "troctoken" and not ("act" in claims and "impersonation_id" in claims):
                return False
            impersonation_id = claims.get("impersonation_id")
        else:
            try:
                session = await get_session(request, None, new=False, ignore_cookie=False)
            except Exception as err:  # pylint: disable=W0703
                self.logger.warning(f"Logout: session could not be read: {type(err).__name__}")
                session = None
            if session is None:
                await self._confirm_no_cookie_session(request)
                return False
            impersonation_id = session.get("impersonation_id") if session else None
            if not impersonation_id:
                return False
            kind = "troctoken"

        try:
            record = await get_impersonation(request.app, impersonation_id)
        except SecurityStateError as err:
            self.logger.error(f"Logout: impersonation record could not be read: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Logout temporarily unavailable") from err
        if record is None:
            if token:
                raise InvalidAuth("Invalid token")
            return False

        if token:
            sid = str(record.id) if kind == "jwt" else claims.get(SESSION_ID)
            bound = bool(sid) and (claims.get("act"), claims.get("user_id"), claims.get(SESSION_KEY)) == (
                {"sub": str(record.actor_user_id)},
                record.target_user_id,
                f"impersonation:{sid}",
            )
        else:
            sid = session.session_id
            actor, userinfo = session.get("impersonator"), session.get(AUTH_SESSION_OBJECT)
            target = userinfo.get("user_id") if isinstance(userinfo, Mapping) else session.get("user_id")
            bound = (
                isinstance(actor, Mapping)
                and str(actor.get("user_id")) == str(record.actor_user_id)
                and str(target) == str(record.target_user_id)
                and session.get(SESSION_KEY) == f"impersonation:{sid}"
            )
        if not bound or record.kind != kind:
            self.logger.warning(f"Logout: impersonation credential does not match: id={record.id}")
            raise InvalidAuth("Invalid token")

        try:
            failures: list[str] = []
            revoker = SessionRevoker(getattr(self._session.storage, "_redis", None))
            await revoker.revoke_impersonations(
                request,
                None,
                failures,
                impersonation_id=str(record.id),
                reason="logout",
                ended_by=record.actor_user_id,
            )
            if failures:
                raise RuntimeError(", ".join(failures))
            # A dedicated JWT owns no session; a ticket expires only the cookie of its own session.
            if kind == "troctoken" and response is not None and self._cookie_session_id(request) == sid:
                await self._expire_caller_cookie(request, response)
        except Exception as err:
            self.logger.error(f"Logout: impersonation could not be ended: id={record.id}: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Logout temporarily unavailable") from err
        self.logger.info(f"Logout: impersonation ended: id={record.id}")
        return True

    async def _confirm_no_cookie_session(self, request: web.Request) -> None:
        """Make sure a session cookie whose session did not load names no stored session.

        The session storage reports a Redis read error as "no session", so that
        answer is not proof for a logout. The row is read directly; an absent or
        undecodable one keeps the ordinary logout.

        Args:
            request: The logout request.

        Raises:
            web.HTTPServiceUnavailable: The row could not be read, or it is readable
                and the normal load missed it.
        """
        sid = self._cookie_session_id(request)
        if not sid:
            return
        try:
            raw = await self._session_redis_client().execute_command("GET", f"session:{sid}", **{NEVER_DECODE: True})
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"Logout: session row could not be read: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Logout temporarily unavailable") from err
        if raw is None:
            return
        try:
            row = self._session.storage._decoder(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
        except Exception:  # pylint: disable=W0703
            return  # each decoder has its own error type: not a usable session
        if isinstance(row, Mapping):
            self.logger.error("Logout: a stored session could not be loaded")
            raise web.HTTPServiceUnavailable(reason="Logout temporarily unavailable")

    def _cookie_session_id(self, request: web.Request) -> Optional[str]:
        """Return the session id named by the caller's session cookie, or None."""
        load_cookie = getattr(self._session.storage, "load_cookie", None)
        if not callable(load_cookie):
            return None
        try:
            return load_cookie(request)["session_id"]
        except Exception:  # pylint: disable=W0703
            return None  # no cookie, or one the storage cannot decode

    async def _expire_caller_cookie(self, request: web.Request, response: web.StreamResponse) -> None:
        """Expire the caller's session cookie and keep the stored session.

        The session middleware runs after the handler and writes the cookie again
        for every session marked as changed, which would undo the deletion. Changes
        pending on the request's session are therefore saved to the store here,
        without a response, and the mark is cleared before the cookie is expired.

        Args:
            request: The logout request.
            response: The logout response that carries the expired cookie.
        """
        storage = self._session.storage
        forgot_cookie = getattr(storage, "forgot_cookie", None)
        if not callable(forgot_cookie):
            return
        session = request.get(SESSION_OBJECT)
        if session is not None and getattr(session, "is_changed", False):
            await storage.save_session(request, None, session)
            session.is_changed = False
        forgot_cookie(response)

    @staticmethod
    async def _wants_session_end(request: web.Request) -> bool:
        """Tell whether a logout asked for its session to be deleted too.

        Args:
            request: The logout request.

        Returns:
            True for ``?end_session=`` set to 1/true/yes/on, or a POST JSON body
            with ``"end_session": true``.
        """
        if request.query.get("end_session", "").strip().lower() in ("1", "true", "yes", "on"):
            return True
        # body_exists, not can_read_body: the refresh-binding cleanup has already
        # consumed the stream, and aiohttp serves the cached bytes again.
        if request.method == "POST" and request.body_exists:
            try:
                body = await request.json()
            except Exception:  # pylint: disable=W0703
                return False  # an unreadable body never fails the logout
            return isinstance(body, dict) and body.get("end_session") is True
        return False

    async def _end_token_session(self, claims: dict) -> bool:
        """Delete the session an access token belongs to, and its user index.

        The session is the one named by the token (``session_id``), or the current
        session of the token's identity when the token names none. It is deleted
        only when its stored row belongs to the token's user; the ``user:`` index
        is deleted only while it still points to that session, so a later login is
        left alone.

        Args:
            claims: The verified claims of the bearer that is logging out.

        Returns:
            True when a session was deleted.

        Raises:
            RuntimeError: the session storage has no Redis pool.
        """

        def text(value: Any) -> Any:
            return value.decode("utf-8") if isinstance(value, bytes) else value

        conn = self._session_redis_client()
        storage = self._session.storage
        sid = claims.get(SESSION_ID)
        identity = claims.get(SESSION_KEY)
        if not sid and identity is not None:
            sid = text(await conn.get(f"user:{identity}"))
        if not sid:
            return False
        key = f"session:{sid}"
        async with conn.pipeline() as pipe:
            for _ in range(3):
                try:
                    await pipe.watch(key)
                    raw = text(await pipe.get(key))
                    if raw is None:
                        return False
                    try:
                        row = storage._decoder(raw)
                    except Exception:  # pylint: disable=W0703
                        row = None  # each decoder has its own error type
                    if not isinstance(row, dict):
                        return False
                    owner = claims.get("user_id")
                    same_user = owner is not None and str(row.get("user_id")) == str(owner)
                    same_identity = identity is not None and row.get(SESSION_KEY) == identity
                    if not (same_user or same_identity):
                        return False
                    index = f"user:{row.get(SESSION_KEY)}"
                    await pipe.watch(index)
                    points_here = text(await pipe.get(index)) == sid
                    pipe.multi()
                    pipe.delete(key)
                    if points_here:
                        pipe.delete(index)
                    await pipe.execute()
                    return True
                except WatchError:
                    continue
        raise RuntimeError("session is busy")

    def _session_redis_client(self) -> Any:
        """Return a Redis client backed by the session storage pool.

        The import stays local so importing :mod:`navigator_auth.auth` does
        not require the Redis client package. The caller owns the returned
        client's lifecycle, exactly as before this helper was extracted.

        Raises:
            RuntimeError: the session storage has no Redis pool.
        """
        pool = getattr(self._session.storage, "_redis", None)
        if pool is None:
            raise RuntimeError("session storage has no Redis connection pool")
        import redis.asyncio as aioredis

        return aioredis.Redis(connection_pool=pool)

    async def _drop_refresh_bindings(self, request: web.Request, claims: dict) -> None:
        """Delete the refresh binding issued with a token, and one sent in the body.

        Args:
            request: The logout request; a POST may carry {"refresh_token": "..."}.
            claims: Needs user_id. jti is optional; without it only the body
                refresh token is considered.

        Raises:
            RuntimeError: the session storage has no Redis pool.
        """
        conn = self._session_redis_client()
        keys = []
        if jti := claims.get("jti"):
            index_key = f"auth:refresh_by_jti:{jti}"
            keys.append(index_key)
            digest = await conn.get(index_key)
            if isinstance(digest, bytes):
                digest = digest.decode("utf-8")
            if digest:
                keys.append(f"auth:refresh_binding:{digest}")
        refresh_token = None
        if request.method == "POST" and request.can_read_body:
            try:
                body = await request.json()
            except Exception:  # pylint: disable=W0703
                body = None  # an unreadable body never fails the logout
            if isinstance(body, dict):
                refresh_token = body.get("refresh_token")
        if isinstance(refresh_token, str) and refresh_token:
            body_key = "auth:refresh_binding:" + hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
            raw = await conn.get(body_key)
            try:
                binding = json.loads(raw) if raw else None
            except (TypeError, ValueError):
                binding = None
            # The route is public: only the owner's refresh token may be deleted.
            owner = claims.get("user_id")
            if isinstance(binding, dict) and owner is not None and str(binding.get("user_id")) == str(owner):
                if body_key not in keys:
                    keys.append(body_key)
        if keys:
            await conn.delete(*keys)

    def _refresh_index(self, token: Optional[str]) -> Optional[tuple[str, int]]:
        """Return the reverse-index key and lifetime for an access token.

        The key is auth:refresh_by_jti:{jti}; its value is the digest of the refresh
        binding issued with the token. It outlives the token by 60 s, so a logout
        inside the decoding leeway still finds it. Returns None for a token without jti.

        Args:
            token: The access JWT issued together with a refresh token.

        Returns:
            The index key and its lifetime in seconds, or None.
        """
        if not token:
            return None
        try:
            _, claims = self._idp.decode_token(code=token)
        except Exception:  # pylint: disable=W0703
            return None
        jti = claims.get("jti") if claims else None
        if not jti:
            return None
        # 60 s past exp, like the revocation marker: decoding accepts a token 30 s late.
        return f"auth:refresh_by_jti:{jti}", max(int(claims.get("exp", 0) - time.time()) + 60, 1)

    def get_auth_backend(self, request: web.Request):
        if method := request.headers.get("X-Auth-Method", None):
            try:
                return self.backends[method]
            except (TypeError, KeyError) as ex:
                raise self.Unauthorized(reason=f"Unacceptable Auth Method: {method}") from ex
        return False

    def get_token_backend(self):
        # None when the backend is not enabled: ``?auth=`` must not answer 500.
        return self.backends.get("TrocToken")

    def get_external_backend(self, service: str):
        """Resolve an enabled external (OAuth2/OpenID) backend by its
        service slug (e.g. 'azure', 'google', 'github', 'okta', 'odoo')."""
        for backend in self.backends.values():
            if getattr(backend, "_external_auth", False) and getattr(backend, "_service_name", None) == service:
                return backend
        return None

    def external_backends(self) -> list:
        """All enabled external backends (for the identities UI)."""
        return [backend for backend in self.backends.values() if getattr(backend, "_external_auth", False)]

    async def _login_token(self, request: web.Request):
        """Map rejection to 401 and preserve MFA, throttling and 503 without leaking causes."""
        backend = self.get_token_backend()
        if backend is None:
            return None
        try:
            userdata = await backend.authenticate(request)
        except (MfaSignal, TooManyAttempts, web.HTTPException):
            # Terminal outcomes: api_login alone turns the first two into responses.
            raise
        except IdentityStoreUnavailable:
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from None
        except AuthException:
            raise self.Unauthorized(reason="Invalid credentials") from None
        except Exception as err:
            self.logger.error(f"TrocToken login failed: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from None
        if not userdata:
            raise self.ForbiddenAccess(reason="User was not authenticated")
        return userdata

    async def _backend_auth(self, request: web.Request, backend):
        try:
            userdata = await backend.authenticate(request)
            if not userdata:
                raise self.ForbiddenAccess(reason="User was not Authenticated")
            return userdata
        except MfaSignal:
            # FEAT-106 R2: MUST precede `except AuthException` below, which would
            # turn the challenge into a 403 with no envelope (AC32).
            raise
        except (TooManyAttempts, LoginChallengeRequired):
            # Like MfaSignal, api_login alone maps terminal login policy outcomes.
            raise
        except UserNotFound as err:
            raise self.Unauthorized(reason="Invalid Credentials", exception=err)
        except web.HTTPServiceUnavailable:
            raise
        except (InvalidAuth, Forbidden, FailedAuth) as err:
            self.logger.error(str(err))
            raise self.ForbiddenAccess(reason=f"{err.message}", status=err.status)
        except AuthException as err:
            logging.exception(err)
            raise self.ForbiddenAccess(reason=f"{err.message}", exception=err, status=err.status)
        except Exception as err:
            raise self._login_error(err)

    async def api_refresh_token(self, request: web.Request) -> web.Response:
        """Exchange a refresh_token for a new bearer token.

        FEAT-126 TASK-267: the exchange is bound to the original live Basic
        session. The digest-indexed binding written by ``finalize_login`` is
        watched inside the ``RedisStorage.renew_session`` transaction, which
        atomically consumes the old credential, binds its successor and
        advances the session deadline and both Redis TTLs. A scalar-only
        legacy record (``auth:refresh_token:<raw>``) cannot identify an
        issuing SID or generation, so it answers 401 and requires a fresh
        login — even when the request also carries a live Basic cookie — and
        never changes session state. Tagged non-Basic records keep their
        existing unbound exchange. Exactly one contender wins a rotation;
        losers see the spent credential and cannot extend either TTL.
        """
        try:
            data = await request.json(loads=orjson.loads)
        except Exception:
            raise web.HTTPBadRequest(reason="Invalid JSON Payload")
        if not isinstance(data, dict):
            raise web.HTTPBadRequest(reason="Invalid JSON Payload: expected an object")

        refresh_token = data.get("refresh_token")
        if not isinstance(refresh_token, str) or not refresh_token.strip():
            raise web.HTTPBadRequest(reason="Missing 'refresh_token' parameter")

        storage = self._session.storage
        try:
            conn = self._session_redis_client()
        except RuntimeError as err:
            raise web.HTTPServiceUnavailable(reason="Session storage unavailable") from err
        digest = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
        binding_key = f"auth:refresh_binding:{digest}"
        try:
            raw_binding = await conn.get(binding_key)
        except Exception as err:
            raise web.HTTPServiceUnavailable(reason="Refresh binding storage unavailable") from err

        binding = None
        if raw_binding:
            try:
                binding = json.loads(raw_binding)
            except (ValueError, TypeError):
                binding = None
            if not isinstance(binding, dict):
                raise self.Unauthorized(reason="Invalid or expired refresh token")

        if binding is None:
            # No trusted binding: a legacy scalar-only record can never
            # identify an issuing SID or generation, so it requires a fresh
            # login. Never use the scalar as a user ID, issue credentials or
            # change session state on this path.
            raise self.Unauthorized(reason="Invalid or expired credential; please log in again")

        if binding.get("kind") != "basic":
            # Tagged non-Basic record: preserve the existing unbound exchange.
            return await self._unbound_refresh_exchange(conn, binding_key, binding)

        # --- Bound Basic exchange -------------------------------------------
        sid = binding.get("sid")
        generation = binding.get("generation")
        bound_user_id = binding.get("user_id")
        if not sid or not generation or not bound_user_id:
            raise self.Unauthorized(reason="Invalid or expired refresh token")

        user = await self._refresh_user(bound_user_id)
        identity, username_attribute = self._session_identity(user)
        now = time.time()
        deadline = now + storage.max_age
        access_ttl = max(1, min(int(self._idp.session_timeout), int(deadline - now)))
        new_binding = json.dumps(
            {"v": 1, "kind": "basic", "user_id": str(bound_user_id), "sid": sid, "generation": generation}
        )
        # Minted once, inside the transaction, so it can carry the session's claims.
        issued: dict = {}

        async def prepare(pipe, snapshot):
            """Verify the live SID/user/generation and queue the rotation."""
            if snapshot.get(SESSION_ID) != sid or snapshot.get(SESSION_KEY) != identity:
                return None
            if snapshot.get("login_generation") != generation:
                return None
            await pipe.watch(binding_key)
            current = await pipe.get(binding_key)
            if current != raw_binding:
                return None

            if not issued:
                payload = self._basic_session_claims(user, identity, username_attribute, sid, generation, snapshot)
                token, successor, exp, scheme = self._idp.create_token(data=payload, expiration=access_ttl)
                # Recorded before the commit: a failure aborts the exchange, and
                # a password reset racing the commit already sees this jti.
                await self._record_refresh_jti(token, user.user_id, exp)
                issued.update(token=token, refresh_token=successor, exp=exp, scheme=scheme)

            def queue(pipe):
                pipe.delete(binding_key)
                new_digest = hashlib.sha256(issued["refresh_token"].encode("utf-8")).hexdigest()
                pipe.setex(f"auth:refresh_binding:{new_digest}", REFRESH_BINDING_TTL, new_binding)
                index = self._refresh_index(issued["token"])
                if index:
                    pipe.setex(index[0], index[1], new_digest)

            return queue

        try:
            renewed = await self._renew_session(storage, sid, identity, deadline, prepare)
        except web.HTTPException:
            raise
        except Exception as err:
            self.logger.error(f"Refresh exchange storage failure: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Session storage unavailable") from err
        if not renewed:
            # Lost race, spent credential, reset/logout or expired session:
            # the failed attempt extended nothing and sets no cookie.
            raise self.Unauthorized(reason="Invalid or expired refresh token")

        response = self._refresh_response(issued["token"], issued["refresh_token"], issued["exp"], issued["scheme"])
        # A cookie client gets its own session cookie back with the remaining
        # session lifetime; a headless exchange never sets a browser cookie.
        # The rotation is committed: an unreadable cookie must not lose the response.
        self._reissue_session_cookie(request, response, storage, sid, deadline)
        return response

    def _basic_session_claims(
        self, account: Any, identity: Any, username_attribute: str, sid: str, generation: Any, snapshot: dict
    ) -> dict:
        """Build the JWT payload of a renewed Basic session.

        Args:
            account: The active user.
            identity: The login stored in the session.
            username_attribute: The claim name BasicAuth indexes sessions by.
            sid: The live session id.
            generation: The login generation of that session.
            snapshot: The stored session; its authentication provenance is copied, never extended.

        Returns:
            The claims both renewals put in the access token.
        """
        payload = {
            "user": account.user_id,
            "username": account.username,
            username_attribute: identity,
            "user_id": account.user_id,
            SESSION_KEY: identity,
            SESSION_ID: sid,
            "login_generation": generation,
        }
        payload.update({k: snapshot[k] for k in BasicAuth._JWT_EXTRA_KEYS if k in snapshot})
        return payload

    def _reissue_session_cookie(
        self, request: web.Request, response: web.Response, storage: Any, sid: str, deadline: float
    ) -> None:
        """Send the session cookie back with the remaining lifetime.

        Only a request that carried the cookie of this session gets one; an
        unreadable cookie is ignored, because the renewal is already committed.
        """
        cookie = None
        with contextlib.suppress(Exception):
            cookie = storage.load_cookie(request)
        if isinstance(cookie, dict) and cookie.get("session_id") == sid:
            cookie_data = storage._encoder({"session_id": sid})
            storage.save_cookie(response, cookie_data=cookie_data, max_age=max(0, int(deadline - time.time())))

    def _refresh_response(self, token: str, refresh_token: str, exp: int, scheme: str) -> web.Response:
        """Build the refresh exchange response body."""
        return JSONResponse(
            {
                "token": token,
                "refresh_token": refresh_token,
                **expiry_fields(exp),
                "token_type": scheme,
            },
            status=200,
        )

    def _session_identity(self, user: Any) -> Tuple[Any, str]:
        """Return the identity login stored in the session, and its attribute.

        ``BasicAuth.open_session`` indexes sessions by its configured
        ``username_attribute``, which need not be ``username``.
        """
        backend = next((b for b in self.backends.values() if isinstance(b, BasicAuth)), None)
        attribute = getattr(backend, "username_attribute", None) or "username"
        identity = getattr(user, attribute, None)
        if identity is None:
            raise self.Unauthorized(reason="Invalid or expired session")
        return identity, attribute

    async def _renew_session(self, storage: Any, sid: str, identity: Any, deadline: float, prepare: Callable) -> bool:
        """Run ``renew_session``, telling contention apart from an invalid proof.

        Returns False when ``prepare`` rejected the session or it is gone.

        Raises:
            web.HTTPServiceUnavailable: The proof was valid but concurrent
                writes to the session kept aborting the commit.
        """
        valid = False

        async def tracked(pipe: Any, snapshot: dict) -> Optional[Callable]:
            nonlocal valid
            queue = await prepare(pipe, snapshot)
            valid = queue is not None
            return queue

        for _ in range(4):
            valid = False
            if await storage.renew_session(sid, identity, deadline=deadline, prepare=tracked):
                return True
            if not valid:
                return False
            await asyncio.sleep(random.uniform(0.005, 0.05))
        raise web.HTTPServiceUnavailable(reason="Session is busy, retry the request")

    async def _refresh_user(self, user_id: str) -> Any:
        """Return the active user of a refresh binding.

        Raises:
            web.HTTPUnauthorized: The user no longer exists.
            web.HTTPForbidden: The account is disabled.
            web.HTTPServiceUnavailable: The identity store could not be read.
        """
        try:
            uid = int(user_id) if str(user_id).isdigit() else user_id
            user = await self._idp.user_from_id(uid)
        except UserNotFound as err:
            raise self.Unauthorized(reason="Invalid user associated with refresh token") from err
        except Exception as err:
            self.logger.error(f"Refresh exchange identity failure: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Identity storage unavailable") from err
        if not user_is_active(user):
            raise self.ForbiddenAccess(reason="User account is disabled", code="user_disabled")
        return user

    async def _record_refresh_jti(self, token: str, user_id: Any, exp: int) -> None:
        """Record a renewed access token for revocation, failing closed.

        Raises:
            RuntimeError: No BasicAuth token storage, or the token has no ``jti``.
        """
        backend = next((b for b in self.backends.values() if isinstance(b, BasicAuth)), None)
        token_storage = getattr(backend, "access_token_storage", None)
        _, decoded = self._idp.decode_token(token)
        jti = decoded.get("jti") if decoded else None
        if token_storage is None or not jti:
            raise RuntimeError("access token revocation metadata cannot be recorded")
        record = OauthAccessTokenRecord(
            jti=jti,
            user_id=user_id,
            client_id="basic",
            expires_at=datetime.fromtimestamp(exp),
        )
        await token_storage.save(record)
        await backend._index_user_jti(user_id, jti, max(int(exp - time.time()), 1))

    async def _refresh_revoked(self, conn: Any, binding: dict) -> bool:
        """Tell whether the user's refresh epoch revokes this binding.

        Args:
            conn: Session Redis client, or a watching pipeline.
            binding: Trusted refresh binding; a missing ``iat`` counts as 0.

        Returns:
            False without an epoch key. True when the binding is not newer than
            the epoch, or either value cannot be parsed (fail closed).

        Raises:
            redis.exceptions.RedisError: The epoch could not be read.
        """
        epoch = await conn.get(f"{REFRESH_EPOCH_PREFIX}{binding.get('user_id')}")
        if epoch is None:
            return False
        try:
            if isinstance(epoch, bytes):
                epoch = epoch.decode("utf-8")
            # Negated ">" so that a NaN on either side also revokes.
            return not float(binding.get("iat") or 0) > float(epoch)
        except (TypeError, ValueError):
            return True

    async def _unbound_refresh_exchange(self, conn: Any, binding_key: str, binding: dict) -> web.Response:
        """Rotate a tagged non-Basic refresh record (FEAT-126).

        The user comes from the trusted binding, and the successor keeps the
        same tag so it can be exchanged again. No session is involved. A
        binding revoked by the user's refresh epoch is deleted and refused.
        """
        try:
            revoked = await self._refresh_revoked(conn, binding)
        except Exception as err:
            self.logger.error(f"Refresh exchange storage failure: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Refresh binding storage unavailable") from err
        if revoked:
            with contextlib.suppress(Exception):
                await conn.delete(binding_key)
            raise self.Unauthorized(reason="Invalid or expired refresh token")
        user = await self._refresh_user(binding.get("user_id"))
        payload = {"user_id": user.user_id, "username": user.username, "user": user.user_id}
        token, successor, exp, scheme = self._idp.create_token(data=payload)
        if any(isinstance(b, BasicAuth) for b in self.backends.values()):
            try:
                await self._record_refresh_jti(token, user.user_id, exp)
            except Exception as err:
                self.logger.error(f"Refresh exchange revocation failure: {type(err).__name__}")
                raise web.HTTPServiceUnavailable(reason="Token storage unavailable") from err
        else:
            await self._idp.index_token(token, user.user_id)
        new_digest = hashlib.sha256(successor.encode("utf-8")).hexdigest()
        try:
            async with conn.pipeline() as pipe:
                # A revocation landing during the rotation aborts the commit.
                await pipe.watch(binding_key, f"{REFRESH_EPOCH_PREFIX}{binding.get('user_id')}")
                if await pipe.get(binding_key) is None:
                    raise self.Unauthorized(reason="Invalid or expired refresh token")
                if await self._refresh_revoked(pipe, binding):
                    raise self.Unauthorized(reason="Invalid or expired refresh token")
                pipe.multi()
                pipe.delete(binding_key)
                pipe.setex(f"auth:refresh_binding:{new_digest}", REFRESH_BINDING_TTL, json.dumps(binding))
                index = self._refresh_index(token)
                if index:
                    pipe.setex(index[0], index[1], new_digest)
                await pipe.execute()
        except WatchError as err:
            raise self.Unauthorized(reason="Invalid or expired refresh token") from err
        except web.HTTPException:
            raise
        except Exception as err:
            self.logger.error(f"Refresh exchange storage failure: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Refresh binding storage unavailable") from err
        return self._refresh_response(token, successor, exp, scheme)

    def _impersonation_mapper(self) -> Any:
        """Return the local backend that maps a stored user (BasicAuth, else TrocToken), or answer 503."""
        mapper = next((b for b in self.backends.values() if isinstance(b, BasicAuth)), None) or self.get_token_backend()
        if mapper is None:
            raise web.HTTPServiceUnavailable(reason="Impersonation is not available")
        return mapper

    @staticmethod
    def _user_field(user: Any, name: str) -> Any:
        """Read one field of a user record (mapping or model)."""
        return user.get(name) if isinstance(user, Mapping) else getattr(user, name, None)

    @staticmethod
    def _impersonation_claims(mapper: Any, record: Impersonation, target: Any) -> dict:
        """Build the dedicated JWT claims from trusted values only (the IdP adds iss, iat, exp and jti)."""
        username = AuthHandler._user_field(target, mapper.username_attribute)
        return {
            mapper.user_property: record.target_user_id,
            mapper.username_attribute: username,
            "user_id": record.target_user_id,
            "impersonated_by": record.actor_user_id,
            "act": {"sub": str(record.actor_user_id)},
            "impersonation_id": str(record.id),
            SESSION_KEY: f"impersonation:{record.id}",
        }

    async def _impersonation_live(
        self, request: web.Request, *, impersonation_id: Any, kind: str, actor_id: Any, target_id: Any
    ) -> tuple[Impersonation, Any, Any, dict]:
        """Return (record, actor, target, target userdata) of a live, still allowed impersonation.

        Raises:
            web.HTTPUnauthorized: code session_ended — unknown, ended, expired or mismatching record, lost eligibility.
            web.HTTPServiceUnavailable: The record or a user could not be read.
        """

        def denied(reason: str) -> web.HTTPError:
            self.logger.warning(f"Impersonation refused: id={header_safe(impersonation_id, 64)} reason={reason}")
            return self.Unauthorized(reason="Impersonation session has ended", code="session_ended")

        try:
            record = await get_impersonation(request.app, impersonation_id)
            if record is None or not record.live or record.kind != kind:
                raise denied("record")
            if type(actor_id) is not int or type(target_id) is not int:
                raise denied("ids")
            if (actor_id, target_id) != (record.actor_user_id, record.target_user_id):
                raise denied("ids")
            # Loaded fresh on every request: the cached liveness check is not proof here.
            actor = await self._idp.user_from_id(actor_id)
            target = await self._idp.user_from_id(target_id)
            if not (user_is_active(actor) and user_is_active(target)):
                raise denied("inactive_user")
            userdata = self._impersonation_mapper().get_userdata(target)
            allowed = await impersonation_allowed(request.app, actor_id, target_id, userdata[AUTH_SESSION_OBJECT])
            if allowed is not True:
                raise denied("not_allowed")
        except UserNotFound as err:
            raise denied("user_not_found") from err
        except (SecurityStateError, IdentityStoreUnavailable) as err:
            self.logger.error(
                f"Impersonation check failed: id={header_safe(impersonation_id, 64)}: {type(err).__name__}"
            )
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from err
        return record, actor, target, userdata

    @staticmethod
    def _detach_impersonation(request: web.Request) -> None:
        """Drop the request-local session so the session middleware has nothing to save."""
        session = request.get(SESSION_OBJECT)
        if session is not None:
            session.is_changed = False
        for key in (SESSION_OBJECT, SESSION_REQUEST_KEY):
            request.pop(key, None)

    def _impersonation_profile_ok(self, mapper: Any, tenant: Any, claims: dict) -> bool:
        """Tell whether verified claims are exactly the dedicated impersonation profile, inside its lifetime."""
        blank = SimpleNamespace(id=None, actor_user_id=None, target_user_id=None)
        expected = set(self._impersonation_claims(mapper, blank, {})) | {"iss", "iat", "exp", "jti"}
        if tenant is not None or set(claims) != expected:
            return False
        ids = (claims["user_id"], claims["impersonated_by"], claims[mapper.user_property])
        if any(type(value) is not int or not 0 < value < 2**63 for value in ids):
            return False
        if claims[mapper.user_property] != claims["user_id"]:
            return False
        if claims["act"] != {"sub": str(claims["impersonated_by"])}:
            return False
        try:
            if any(str(UUID(claims[key])) != claims[key] for key in ("impersonation_id", "jti")):
                return False
        except (AttributeError, TypeError, ValueError):
            return False
        if claims[SESSION_KEY] != f"impersonation:{claims['impersonation_id']}":
            return False
        iat, exp = claims["iat"], claims["exp"]
        if type(iat) is not int or type(exp) not in (int, float) or not math.isfinite(exp):
            return False
        # No decoder leeway: the profile is valid only for iat <= now < exp.
        return JWT_MIN_DURATION <= math.floor(exp) - iat <= JWT_MAX_DURATION and iat <= time.time() < exp

    async def _ticket_request(self, request: web.Request, session: Any, payload: Optional[dict]) -> None:
        """Check a ticket session and its bearer against the record. Return silently for an ordinary request.

        Raises:
            web.HTTPUnauthorized: code session_ended — markers missing, inconsistent, or the record denies.
            web.HTTPServiceUnavailable: The record or a user could not be read.
        """
        # A loaded session is a mapping; anything else carries no marker and can back no ticket.
        data = session if isinstance(session, Mapping) else {}
        stored = data.get("impersonation_id")
        signed = payload.get("impersonation_id") if payload else None
        acting = bool(payload and payload.get("act"))
        identity = data.get(SESSION_KEY)

        def denied(reason: str) -> web.HTTPError:
            self.logger.warning(f"Impersonation request refused: reason={reason}")
            return self.Unauthorized(reason="Impersonation session has ended", code="session_ended")

        if stored is None and signed is None and not acting:
            claimed = payload.get(SESSION_KEY) if payload else None
            marked = any(str(value).startswith("impersonation:") for value in (identity, claimed))
            marked = marked or data.get("impersonator") is not None
            marked = marked or data.get("auth_method") == "impersonation"
            if marked:
                raise denied("stray_marker")
            return

        if not isinstance(stored, str):
            raise denied("session_marker")
        impersonator = data.get("impersonator")
        actor_id = impersonator.get("user_id") if isinstance(impersonator, Mapping) else None
        if actor_id is None or data.get("auth_method") != "impersonation":
            raise denied("session_marker")
        if identity != f"impersonation:{session.session_id}":
            raise denied("session_identity")
        userinfo = data.get(AUTH_SESSION_OBJECT)
        target_id = userinfo.get("user_id") if isinstance(userinfo, Mapping) else data.get("user_id")
        if payload is not None:
            bound = (signed, payload.get("act"), payload.get("user_id")) == (
                stored,
                {"sub": str(actor_id)},
                target_id,
            )
            if not bound or (payload.get(SESSION_ID), payload.get(SESSION_KEY)) != (session.session_id, identity):
                raise denied("token_binding")
        await self._impersonation_live(
            request, impersonation_id=stored, kind="troctoken", actor_id=actor_id, target_id=target_id
        )
        user = await self.get_session_user(session)
        if not user or not self._is_token_user(user, target_id):
            raise denied("session_user")

    async def _impersonated_request(self, request: web.Request, token: str) -> None:
        """Handle only the ordinary decoder's InvalidIssuer case.

        Verify with decode_token(code=token, issuer=IMPERSONATION_ISSUER) and require the
        complete dedicated profile. Reject other issuers, never fall back to cookie auth.
        Validate the live row and fresh users before installing a request-local identity.
        Raise 401 on denial, 503 on an unavailable store.
        """
        tenant, claims = self._idp.decode_token(code=token, issuer=IMPERSONATION_ISSUER)
        mapper = self._impersonation_mapper()
        if not self._impersonation_profile_ok(mapper, tenant, claims):
            raise self.Unauthorized(reason="Invalid token", code="invalid_token")
        record, actor, target, userdata = await self._impersonation_live(
            request,
            impersonation_id=claims["impersonation_id"],
            kind="jwt",
            actor_id=claims["impersonated_by"],
            target_id=claims["user_id"],
        )
        username = self._user_field(target, mapper.username_attribute)
        if username is None or claims[mapper.username_attribute] != username:
            self.logger.warning(f"Impersonation refused: id={record.id} reason=username")
            raise self.Unauthorized(reason="Impersonation session has ended", code="session_ended")
        identity = claims[SESSION_KEY]
        userdata[mapper.session_key_property] = identity
        userdata["impersonator"] = {
            "user_id": record.actor_user_id,
            "username": self._user_field(actor, mapper.username_attribute),
        }
        userdata["impersonation_id"] = str(record.id)
        userdata["auth_method"] = "impersonation"
        usr = await mapper.create_user(userdata[AUTH_SESSION_OBJECT])
        usr.id = record.target_user_id
        usr.set(mapper.username_attribute, username)
        usr.is_authenticated = True
        # Request-local only: its random internal id never leaves this request and nothing stores it.
        session = SessionData(data=userdata, new=False)
        session["user"] = session.encode(usr)
        session.is_changed = False
        request[SESSION_OBJECT] = request[SESSION_REQUEST_KEY] = session
        request[SESSION_KEY] = identity
        request.pop(SESSION_ID, None)
        request.user = usr
        request["userdata"] = claims
        request["authenticated"] = True
        request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_BEARER
        request[AUTH_BEARER_CONTEXT_KEY] = bearer_context_from_claims(claims)

    async def _require_session_store(self) -> None:
        """Check that the session Redis answers.

        Raises:
            web.HTTPServiceUnavailable: The storage has no pool or the ping failed.
        """
        try:
            await self._session_redis_client().ping()
        except Exception as err:
            self.logger.error(f"Session storage probe failed: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Session storage unavailable") from err

    @first_party_only()
    async def api_create_token(self, request: web.Request) -> web.Response:
        """Create an ephemeral token.

        FEAT-126 TASK-268: a request that independently authenticates a live
        Basic session (a Basic bearer carrying its login generation, or the
        Basic session cookie) also slides that same session through
        ``RedisStorage.renew_session`` before the ephemeral JWT is returned.
        The outstanding refresh credential is deliberately left untouched.
        Non-Basic callers keep the existing ephemeral-token behavior.

        A Basic proof whose session was recreated by the authentication
        middleware, expired, deleted, belongs to another identity, or whose
        account is disabled cannot renew and is rejected.
        A storage outage is reported as unavailable before that rejection.
        """
        if not request.get("authenticated", False):
            raise self.Unauthorized(reason="Access Denied")

        user = request.user
        mechanism = request.get(AUTH_MECHANISM_KEY)
        claims = request.get("userdata")
        if not isinstance(claims, dict):
            claims = {}

        # Only the credential that authenticated the request proves a Basic
        # session: a bearer must carry the generation in its own claims, a
        # cookie session carries it server-side. Never let a non-Basic bearer
        # renew an ambient Basic cookie.
        generation = None
        session = None
        basic_proof = False
        if mechanism == AUTH_MECHANISM_BEARER:
            generation = claims.get("login_generation")
            if generation is not None:
                basic_proof = True
                # The middleware may have synthesized a replacement when the
                # stored session was gone/expired; only the original live
                # session is renewable.
                session = request.get(SESSION_OBJECT)
                if session is None or getattr(session, "new", False):
                    await self._require_session_store()
                    raise self.Unauthorized(reason="Invalid or expired session")
        elif mechanism == AUTH_MECHANISM_COOKIE:
            try:
                session = await get_session(request, None, new=False, ignore_cookie=False)
            except Exception as err:
                self.logger.error(f"Ephemeral renewal session load failed: {type(err).__name__}")
                raise web.HTTPServiceUnavailable(reason="Session storage unavailable") from err
            if session is not None:
                generation = session.get("login_generation")
                # Only a session created by a completed Basic login carries a
                # generation. Other backends keep their ephemeral behavior.
                basic_proof = generation is not None

        if not basic_proof:
            # Supported non-Basic caller: preserve the existing ephemeral
            # issuer, payload and response contract.
            try:
                payload = {"user_id": user.user_id, "username": user.username, "user": user.user_id}
                if request_session := getattr(request, "session", None):
                    with contextlib.suppress(AttributeError):
                        payload[SESSION_ID] = request_session.id
                token, _, exp, scheme = self._idp.create_ephemeral_token(data=payload)
                await self._idp.index_token(token, user.user_id)
                return JSONResponse(
                    {"token": token, **expiry_fields(exp), "token_type": scheme},
                    status=200,
                )
            except web.HTTPServiceUnavailable:
                raise
            except Exception as err:
                raise self.auth_error(reason=f"Error Creating Token: {err}", exception=err) from err

        # --- Basic session renewal ------------------------------------------
        if mechanism == AUTH_MECHANISM_BEARER:
            sid = claims.get(SESSION_ID)
            user_id = claims.get("user_id") or getattr(user, "user_id", None)
        else:
            sid = session.session_id
            user_id = getattr(user, "user_id", None)
        if not sid or not user_id:
            # A Basic proof that cannot identify its live session is not
            # renewable; never recreate it from the token.
            raise self.Unauthorized(reason="Invalid or expired session")

        account = await self._refresh_user(user_id)
        identity, username_attribute = self._session_identity(account)
        storage = self._session.storage
        now = time.time()
        deadline = now + storage.max_age
        access_ttl = max(1, min(1800, int(self._idp.session_timeout), int(deadline - now)))
        issued: dict = {}

        async def prepare(pipe, snapshot):
            """Verify the live SID/user/generation, then queue no writes."""
            if snapshot.get(SESSION_ID) != sid or snapshot.get(SESSION_KEY) != identity:
                return None
            if snapshot.get("login_generation") != generation:
                return None
            if not issued:
                payload = self._basic_session_claims(account, identity, username_attribute, sid, generation, snapshot)
                token, _, exp, scheme = self._idp.create_ephemeral_token(data=payload, expiration=access_ttl)
                # Recorded before the response: a password reset must be able
                # to revoke this renewed access token.
                await self._record_refresh_jti(token, account.user_id, exp)
                issued.update(token=token, exp=exp, scheme=scheme)
            return lambda _pipe: None

        try:
            renewed = await self._renew_session(storage, sid, identity, deadline, prepare)
        except web.HTTPException:
            raise
        except Exception as err:
            self.logger.error(f"Ephemeral renewal storage failure: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Session storage unavailable") from err
        if not renewed or not issued:
            # Lost race, recreated/expired/deleted session, changed generation
            # or identity: the failed attempt extended nothing.
            raise self.Unauthorized(reason="Invalid or expired session")

        response = JSONResponse(
            {"token": issued["token"], **expiry_fields(issued["exp"]), "token_type": issued["scheme"]},
            status=200,
        )
        # A browser that presented the same-SID cookie receives it back with
        # the remaining session lifetime. A token-only client gets no cookie.
        self._reissue_session_cookie(request, response, storage, sid, deadline)
        return response

    def _login_error(self, err: Exception) -> web.HTTPError:
        """Wrap a backend failure, marking unexpected ones for the login audit."""
        error = self.auth_error(reason=f"Auth Exception: {err}", exception=err)
        error.login_unexpected = not isinstance(err, (web.HTTPException, AuthException))
        return error

    async def _presents_password(self, request: web.Request) -> bool:
        """Tell whether a login request carries a password, in clear or in the encrypted envelope."""
        fields = (AUTH_PASSWORD_ATTRIBUTE, ENVELOPE_FIELD)
        if any(name in request.query for name in fields):
            return True
        if request.method != hdrs.METH_POST:
            return False
        try:
            # Both readers cache the body, so the backend can read it again.
            data = await (request.json() if request.content_type == "application/json" else request.post())
        except Exception:  # pylint: disable=W0703  # an unreadable body carries no password
            return False
        return hasattr(data, "keys") and any(name in data for name in fields)

    async def _authenticate_login(self, request: web.Request) -> Any:
        """Authenticate with a header, token, selector, or backend-loop path."""

        if BasicAuth._basic_login_scheme(request) is not None:
            # FEAT-145: terminal. One password backend, one try, no fallback to another credential.
            try:
                BasicAuth._basic_login_token(request)
            except InvalidAuth as err:
                raise self.ForbiddenAccess(reason=err.message, status=err.status) from None
            selectors = request.headers.getall("X-Auth-Method", [])
            conflict = (
                selectors not in ([], ["BasicAuth"])
                or "X-Token" in request.headers
                or "X-API-KEY" in request.headers
                or "auth" in request.query
                or "apikey" in request.query
            )
            if conflict:
                raise self.ForbiddenAccess(reason="Conflicting login credentials", status=400)
            backend = self.backends.get("BasicAuth")
            if backend is None or type(backend).authenticate is not BasicAuth.authenticate:
                raise self.Unauthorized(reason="Invalid Credentials")
            # Read here so an oversized body stays 413: the backend's error mapping would rewrite it.
            await request.read()
            request[BASIC_HEADER_LOGIN] = True
            return await self._backend_auth(request, backend)
        if extract_troc_v2(request) is not None:
            return await self._login_token(request)
        password = await self._presents_password(request)
        if backend := self.get_auth_backend(request):
            if password and isinstance(backend, ExternalAuth):
                raise self.ForbiddenAccess(
                    reason="This backend does not accept a username and password; use its redirect login",
                    status=400,
                )
            return await self._backend_auth(request, backend)
        userdata = None
        # second: if no backend declared, will iterate over all backends
        for name, backend in self.backends.items():
            if name == "TrocToken":
                continue
            if password and (isinstance(backend, ExternalAuth) or getattr(backend, "_anonymous_auth", False)):
                # A password goes to a password backend only: never to an external
                # provider, and a refused one never ends in an anonymous session.
                continue
            try:
                # check credentials for all backends
                userdata = await backend.authenticate(request)
                if userdata:
                    break
            except MfaSignal:
                # FEAT-106 R2: BEFORE the tuple below, which would
                # `continue` and let the NEXT backend mint a session
                # with no second factor.
                raise
            except (TooManyAttempts, LoginChallengeRequired):
                # A locked or challenged client must not get a second backend try.
                raise
            except web.HTTPServiceUnavailable:
                raise
            except (AuthException, UserNotFound, InvalidAuth, FailedAuth):
                continue
            except Exception as err:
                raise self._login_error(err)
        return userdata

    async def _audit_login_failure(self, request: web.Request, status_code: int, kind: str) -> None:
        """Forward safe terminal-login fields without changing the outcome."""
        auditlog = getattr(self, "_auditlog", None)
        if auditlog is None:
            return
        try:
            peer_ip = request.remote if AUDIT_OTEL_INCLUDE_CLIENT_IP else None
            await auditlog.log_login_failure(
                method=request.method,
                status_code=status_code,
                kind=kind,
                peer_ip=peer_ip,
            )
        except Exception as err:
            self.logger.warning("Login failure audit failed: %s", type(err).__name__)

    async def api_login(self, request: web.Request) -> web.Response:
        """Route explicit Troc attempts (``?auth=`` or header) terminally. No implicit Troc iteration."""
        try:
            response = await self._dispatch_login(request)
        except web.HTTPException as err:
            err.headers["Cache-Control"] = "no-store"
            raise
        response.headers["Cache-Control"] = "no-store"
        return response

    async def _dispatch_login(self, request: web.Request) -> web.Response:
        """Audit one terminal login failure while preserving its HTTP result."""
        unknown_method = (
            bool(request.headers.get("X-Auth-Method")) and request.headers.get("X-Auth-Method") not in self.backends
        )
        stage = "authentication"

        async def observe_failure(
            status_code: int,
            *,
            mfa_refused: bool = False,
            unexpected: bool = False,
        ) -> None:
            if not 400 <= status_code <= 599:
                return
            if stage == "finalization" or unexpected or status_code >= 500:
                kind = "service_error"
            elif status_code == 429:
                kind = "rate_limited"
            elif mfa_refused:
                kind = "mfa_refused"
            elif unknown_method or status_code not in (401, 403):
                kind = "invalid_request"
            else:
                kind = "rejected"
            await self._audit_login_failure(request, status_code, kind)

        try:
            userdata = await self._authenticate_login(request)
        except MFARequired as err:
            # The ONLY place a second-factor outcome becomes HTTP (AC32): before
            # any userdata serialization, load_session() or vault loading.
            # no-store: the body carries a bearer challenge token.
            return JSONResponse(err.payload(), status=err.status, headers={"Cache-Control": "no-store"})
        except MFARefused as err:
            response = JSONResponse(err.payload(), status=err.status, headers={"Cache-Control": "no-store"})
            await observe_failure(err.status, mfa_refused=True)
            return response
        except MfaSignal as err:
            return JSONResponse(err.payload(), status=err.status, headers={"Cache-Control": "no-store"})
        except LoginChallengeRequired as err:
            response = self.auth_error(
                reason=err.payload(),
                status=401,
                code=err.code,
                headers={"Cache-Control": "no-store"},
            )
            await self._audit_login_failure(request, response.status, "rejected")
            raise response from err
        except TooManyAttempts as err:
            reason = {"reason": err.message, "retry_after": err.retry_after}
            if err.unlock:
                reason["unlock"] = err.unlock
            response = self.auth_error(
                reason=reason,
                status=429,
                code=err.code,
                headers={"Retry-After": str(err.retry_after), "Cache-Control": "no-store"},
            )
            await observe_failure(response.status)
            raise response from err
        except web.HTTPException as err:
            await observe_failure(err.status, unexpected=getattr(err, "login_unexpected", False))
            raise
        except Exception:
            await observe_failure(500)
            raise

        if not userdata:
            response = self.ForbiddenAccess(reason="Access Denied")
            await observe_failure(response.status)
            raise response
        if isinstance(userdata, web.StreamResponse):
            # A backend answered with a response.
            await observe_failure(userdata.status)
            return userdata

        stage = "finalization"
        try:
            response = await self.finalize_login(request, userdata)
        except web.HTTPException as err:
            await observe_failure(err.status)
            raise
        except Exception:
            await observe_failure(500)
            raise
        await observe_failure(response.status)
        return response

    async def _abort_impersonated_login(self, request: web.Request, userdata: dict) -> None:
        """Remove the session and end the record of an impersonated login that could not be finalized."""
        backend = self.get_token_backend()
        await backend._abort_impersonation(request, userdata, request.get(SESSION_OBJECT))

    async def finalize_login(self, request: web.Request, userdata: Any) -> web.Response:
        """Turn an authenticated login result into the HTTP response.

        Extracted unchanged from ``api_login`` (FEAT-106) so a second-factor
        login (``MfaHandler.verify``) completes through the same session,
        refresh-token and vault code. Additionally pops the transient
        trusted-device token (contract D14) BEFORE anything serializes or
        persists ``userdata``, and sets it as a Secure/HttpOnly cookie.

        FEAT-126 TASK-266: for eligible Basic logins (password and completed
        password/MFA) persist a digest-indexed, versioned binding
        ``(user_id, live SID, login generation)`` in the session Redis pool
        before returning credentials. The raw refresh secret never enters
        session storage or logs. Non-Basic records are tagged with a
        distinct format so their existing exchange stays distinguishable.
        A storage failure on a Basic binding answers 503 with no credential;
        a failed non-Basic tag is only logged, as that exchange does not
        depend on it.

        An impersonated login (``userdata["impersonator"]``) loads no vault
        and, carrying no refresh token, gets no binding.

        Args:
            request: The login request.
            userdata: The dict returned by a backend's ``authenticate()`` /
                ``open_session()``.

        Returns:
            The JSON login response with the session loaded.
        """
        login_owner = userdata.pop(LOGIN_DEVICE_KEY, None) if isinstance(userdata, dict) else None
        device = userdata.pop(MFA_DEVICE_TOKEN_KEY, None) if isinstance(userdata, dict) else None
        impersonated = isinstance(userdata, dict) and bool(userdata.get("impersonator"))
        # at now: create the user-session
        try:
            response = JSONResponse(userdata, status=200)
            loaded = await self._session.storage.load_session(request, userdata, response=response)
            if loaded is None and impersonated:
                # The credential is already issued: it must not leave without its session.
                raise web.HTTPServiceUnavailable(reason="Session storage unavailable")
        except AuthException as err:
            if impersonated:
                await self._abort_impersonated_login(request, userdata)
            raise self.Unauthorized(reason=f"Error Creating User Session: {err.message}", exception=err) from err
        except Exception as err:
            # Not an AuthException (no ``.message``): the session store failed.
            if impersonated:
                self.logger.error(f"Login: session could not be created: {type(err).__name__}")
                await self._abort_impersonated_login(request, userdata)
            else:
                self.logger.error(f"Login: session could not be created: {type(err).__name__}: {err}")
            raise web.HTTPServiceUnavailable(reason="Session storage unavailable") from err
        if device:
            response.set_cookie(TRUSTED_COOKIE, device["token"], **trusted_cookie_kwargs(device["max_age"]))
        if login_owner:
            set_device_cookie(response, login_owner)
        # Load vault for the authenticated session (non-blocking)
        try:
            session = await get_session(request, new=False)
            user_id = userdata.get("user_id") if isinstance(userdata, dict) else getattr(userdata, "user_id", None)
            if session and user_id and not impersonated:
                db_pool = request.app.get("authdb")
                redis = request.app.get("redis")

                if db_pool:
                    vault = await load_vault_for_session(
                        session,
                        user_id=user_id,
                        db_pool=db_pool,
                        redis=redis,
                        keyring=request.app.get(VAULT_KEYRING_APP_KEY),
                    )
                    if vault:
                        session[VAULT_SESSION_KEY] = vault
        except Exception:
            pass  # Vault failure must not block login
        # FEAT-126 TASK-266 — persist the digest-indexed versioned binding
        # in the session pool before returning credentials. Only completed
        # eligible Basic logins (those that initialized a login generation
        # in ``BasicAuth.open_session``) receive a usable Basic binding.
        # Non-Basic records are tagged with a distinct format. Only a failed
        # Basic binding aborts the login.
        refresh_token = (
            userdata.get("refresh_token") if isinstance(userdata, dict) else getattr(userdata, "refresh_token", None)
        )
        external = isinstance(userdata, dict) and (userdata.get("auth_origin") or userdata.get("external_expires_at"))
        # An exchange could not honour an external provider's cap, so those
        # logins get no binding and their refresh token is not exchangeable.
        if refresh_token and not external:
            generation = (
                userdata.get("login_generation")
                if isinstance(userdata, dict)
                else getattr(userdata, "login_generation", None)
            )
            user_id = userdata.get("user_id") if isinstance(userdata, dict) else getattr(userdata, "user_id", None)
            session_id = request.get(SESSION_ID) or (
                userdata.get(SESSION_ID) if isinstance(userdata, dict) else getattr(userdata, SESSION_ID, None)
            )
            digest = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
            binding_key = f"auth:refresh_binding:{digest}"
            if generation:
                binding = {
                    "v": 1,
                    "kind": "basic",
                    "user_id": str(user_id),
                    "sid": session_id,
                    "generation": generation,
                    "iat": time.time(),
                }
            else:
                binding = {
                    "v": 1,
                    "kind": "non-basic",
                    "user_id": str(user_id),
                    "iat": time.time(),
                }
            try:
                conn = self._session_redis_client()
                index = self._refresh_index(
                    userdata.get("token") if isinstance(userdata, dict) else getattr(userdata, "token", None)
                )
                # Index first: if it cannot be written no binding is stored, so a
                # binding never stays exchangeable after its owner logged out. An
                # index without a binding is harmless and expires with the token.
                if index:
                    await conn.setex(index[0], index[1], digest)
                # 3 months = 90 days = REFRESH_BINDING_TTL seconds
                await conn.setex(binding_key, REFRESH_BINDING_TTL, json.dumps(binding))
            except Exception as err:
                self.logger.error(f"Failed to persist refresh binding: {type(err).__name__}")
                if generation:
                    raise web.HTTPServiceUnavailable(
                        reason="Error Creating User Session: unable to persist refresh binding"
                    ) from err
        route_name = getattr(getattr(getattr(request, "match_info", None), "route", None), "name", None)
        if route_name in ("api_login", "api_login_post"):
            route = "/api/v1/login"
        elif route_name == "mfa_verify":
            route = "/auth/mfa/verify"
        else:
            route = None
        auditlog = getattr(self, "_auditlog", None)
        if route is not None and auditlog is not None:
            try:
                peer_ip = request.remote if AUDIT_OTEL_INCLUDE_CLIENT_IP else None
                await auditlog.log_login_success(method=request.method, route=route, peer_ip=peer_ip)
            except Exception as err:
                self.logger.warning("Login success audit failed: %s", type(err).__name__)
        return response

    ### Auth Methods:
    async def auth_methods(self, request: web.Request) -> web.Response:
        """auth_methods.

        Return information about enabled auth backends.
        Args:
            request (web.Request): _description_

        Returns:
            web.Response: _description_
        """
        response = {}
        if request.method == "GET":
            # get info about all enable backends
            for name, backend in self.backends.items():
                # FEAT-097: backends that never authenticate anyone (e.g.
                # AbstractSAMLIdentityProvider) opt out of this listing.
                if getattr(backend, "hidden", False):
                    continue
                response[name] = backend.get_backend_info()
        else:
            try:
                backends = await request.json(loads=orjson.loads)
                for name, backend in self.backends.items():
                    if getattr(backend, "hidden", False):
                        continue
                    bk = backend.get_backend_info()
                    if bk.name in backends:
                        response[name] = backend.get_backend_info()
            except JSONDecodeError as err:
                raise web.HTTPClientError(reason=f"Invalid POST DATA: {err!s}") from err
        return JSONResponse(response, status=200)

    # Session Methods:
    async def forgot_session(self, request: web.Request):
        await self._session.storage.forgot(request)

    async def create_session(self, request: web.Request, data: Iterable):
        return await self._session.storage.new_session(request, data)

    async def get_session(self, request: web.Request) -> web.Response:
        """Get user data from session."""
        session = None
        try:
            session = await self._session.storage.get_session(request)
        except AuthException as err:
            response = {
                "message": "Session Error",
                "error": err.message,
                "status": err.state,
            }
            return JSONResponse(response, status=err.state)
        except Exception as err:
            raise web.HTTPClientError(reason=err) from err
        if not session:
            try:
                session = await self._session.storage.get_session(request)
            except Exception:  # pylint: disable=W0703
                session = None
            if not session:
                # storage returns None after logout / expired session:
                # always return a null session for user.
                try:
                    session = await self._session.storage.new_session(request, {})
                except Exception:  # pylint: disable=W0703
                    session = None
        if isinstance(session, bool) or session is None:
            # missing User Data:
            if request.get("authenticated", False):
                userdata = dict(request.get("userdata", {}))
                if not userdata and hasattr(request, "user") and request.user:
                    try:
                        userdata = request.user.to_dict() if hasattr(request.user, "to_dict") else dict(request.user)
                    except Exception:
                        userdata = {}
            else:
                userdata = {}
        else:
            # A copy: ``session_data()`` is the live session dict. Deleting "user" from it
            # removed the session user, and the session middleware then saved the session
            # without it, so the next request that reads the session user found none.
            userdata = dict(session.session_data())
        try:
            del userdata["user"]
        except (KeyError, TypeError):
            pass
        return JSONResponse(userdata, status=200)

    async def get_auth(self, request: web.Request) -> str:
        """
        Get the current User ID from Request
        """
        return request.get(SESSION_KEY, None)

    async def get_userdata(self, request: web.Request) -> str:
        """
        Get the current User ID from Request
        """
        if data := request.get(self.user_property, None):
            return data
        else:
            raise web.HTTPForbidden(reason="Auth: User Data is missing on Request.")

    def setup(self, app: web.Application) -> web.Application:
        self.app = app if isinstance(app, web.Application) else app.get_app()
        # Registered before any storage appends its own shutdown hook (pool close).
        self.app.on_shutdown.append(self.drain_events)
        ## load the Session System
        # configuring Session Object
        self._session.setup(self.app)
        ## Identity Provider
        self._idp.setup(self.app)
        ## Manager for Auth Storage and Policy Storage
        ## adding a Redis Connection:
        try:
            redis = RedisStorage(driver="redis", dsn=REDIS_AUTH_URL)
            redis.configure(self.app)  # pylint: disable=E1123
        except RuntimeError as ex:
            raise web.HTTPServerError(reason=f"Error creating Redis connection: {ex}") from ex
        ## getting Database Connection:
        if self.enable_authdb:
            try:
                pool = PostgresStorage(driver="pg", dsn=default_dsn)
                pool.configure(self.app)  # pylint: disable=E1123
            except RuntimeError as ex:
                raise web.HTTPServerError(reason=f"Error creating Database connection: {ex}") from ex
        else:
            logging.warning("Auth: 'authdb' PostgreSQL pool disabled (enable_authdb=False).")
        # startup operations over extension backend
        self.app.on_startup.append(self.auth_startup)
        # cleanup operations over Auth backend
        self.app.on_cleanup.append(self.on_cleanup)
        logging.debug(":::: Auth Handler Loaded ::::")
        # Seed the per-app exclude list from defaults (avoids global mutation)
        self.app[AUTH_EXCLUDE_LIST_KEY] = list(exclude_list)
        # FEAT-109: one security WARNING per configured HMAC key under 32 bytes.
        warn_short_hmac_keys()
        # register the Auth extension into the app
        self.app[self.name] = self
        self.app["auth_events"] = self.events
        setup_active_cache(self.app)
        # FEAT-126 TASK-267: the refresh exchange authenticates by the opaque
        # credential in its JSON body, never by bearer token or cookie. Without
        # this exclusion the authentication middleware would try to recreate a
        # session from an expired access token on this path.
        self.app[AUTH_EXCLUDE_LIST_KEY].append("/api/v1/auth/token")
        self.events.configure(AUTH_EVENT_SUBSCRIBERS)
        if ENABLE_AUDIT_LOG:
            self.events.subscribe(ImpersonationEvent, self._audit_impersonation)
        self.invitations: Optional[InvitationMailer] = None
        missing_invitation_config = [
            key
            for key, value in (
                ("AUTH_MAIL_FROM", AUTH_MAIL_FROM),
                ("AUTH_WELCOME_URL_TEMPLATE", AUTH_WELCOME_URL_TEMPLATE),
            )
            if not value
        ]
        if missing_invitation_config:
            logging.warning(
                "Auth: invitation mail disabled; missing configuration: %s",
                ", ".join(missing_invitation_config),
            )
        elif not valid_url_template(AUTH_WELCOME_URL_TEMPLATE):
            logging.warning(
                "Auth: invitation mail disabled; AUTH_WELCOME_URL_TEMPLATE must use {token} " "and no other placeholder"
            )
        else:
            self.invitations = InvitationMailer(
                self.app,
                url_template=AUTH_WELCOME_URL_TEMPLATE,
                ttl=AUTH_INVITATION_TTL,
            )
            if AUTH_WELCOME_MAIL_ENABLED:
                self.events.subscribe(UserCreated, self.invitations.on_user_created)
        if AUTH_LOGIN_DEVICE_COOKIE and AUTH_LOGIN_MAX_ATTEMPTS > 0 and not AUTH_MAIL_FROM:
            logging.warning(
                "Auth: AUTH_LOGIN_DEVICE_COOKIE is on but AUTH_MAIL_FROM is not set; "
                "locked users cannot receive unlock codes."
            )
        # Only applications that check passwords can break the promise of a global MFA minimum.
        if any(
            type(backend).authenticate is BasicAuth.authenticate or isinstance(backend, Oauth2Provider)
            for backend in self.backends.values()
        ):
            check_minimum_mode()
        ## Configure Routes
        router = self.app.router
        # API Login
        router.add_route("GET", "/api/v1/login", self.api_login, name="api_login")
        router.add_route("POST", "/api/v1/login", self.api_login, name="api_login_post")
        router.add_route("GET", "/api/v1/logout", self.api_logout, name="api_logout")
        router.add_route("POST", "/api/v1/logout", self.api_logout, name="api_logout_post")
        # API Create Token
        router.add_route("POST", "/api/v1/token/create", self.api_create_token, name="api_create_token")
        # API Refresh Token Exchange
        router.add_route("POST", "/api/v1/auth/token", self.api_refresh_token, name="api_refresh_token")
        # get the session information for a program (only)
        # TODO: create a get_session_tenant method
        router.add_route(
            "GET",
            "/api/v1/session/{program}",
            self.get_session,
            name="api_session_tenant",
        )
        # get all user information
        router.add_route("GET", "/api/v1/user/session", self.get_session, name="api_session")

        # User Session Vault
        from .handlers.vault import VaultView

        router.add_route("*", "/api/v1/user/vault", VaultView, name="api_user_vault")
        router.add_route("*", "/api/v1/user/vault/{key}", VaultView, name="api_user_vault_key")

        ### get info about auth methods
        router.add_route(
            "GET",
            "/api/v1/auth/methods",
            self.auth_methods,
            name="api_get_auth_methods",
        )
        router.add_route(
            "POST",
            "/api/v1/auth/methods",
            self.auth_methods,
            name="api_get_auth_methods",
        )
        ### Handler for Auth Objects:
        setup_handlers(self.app, router)
        # the backend add a middleware to the app
        mdl = self.app.middlewares
        # FEAT-144: resource credentials are selected once, before any backend middleware.
        mdl.append(self.resource_middleware)
        # if authentication backend needs initialization
        for name, backend in self.backends.items():
            try:
                backend.configure(self.app)
                if hasattr(backend, "auth_middleware"):
                    # add the middleware for this backend Authentication
                    mdl.append(backend.auth_middleware)
            except Exception as err:
                logging.exception(f"Auth: Error on Backend {name} init: {err!s}")
                raise ConfigError(f"Auth: Error on Backend {name} init: {err!s}") from err
        # last: add the basic jwt middleware (used by basic auth and others)
        mdl.append(self.auth_middleware)
        # CSRF protection: must run after auth_middleware so `authenticated`
        # and the session id are already resolved.
        mdl.append(csrf_middleware)
        # and the security headers on responses.
        mdl.append(security_middleware)
        # version / deployment metadata headers on responses.
        mdl.append(version_middleware)
        # ABAC needs request["authenticated"], so it must run inside the
        # authentication middlewares. If PDP.setup() ran before this handler,
        # abac_middleware is already registered in front of them (outermost):
        # move it after, so the setup call order does not matter.
        if abac_middleware in mdl:
            mdl.remove(abac_middleware)
            mdl.append(abac_middleware)
        # Hard deny for system paths (/.env, /etc/, /logs/...): outermost, so
        # no exclude list, authz backend or ABAC policy can open them.
        install_protected_paths(self.app)
        return self.app

    async def get_session_user(self, session: Iterable, name: str = "user") -> Iterable:
        """Rehydrate the session user; see ``BaseAuthBackend.get_session_user``."""
        try:
            if session:
                user = session.decode(name)
                if user:
                    if isinstance(user, AuthUser):
                        user.normalize_memberships()
                    user.is_authenticated = True
                return user
        except (AttributeError, RuntimeError, ValueError, TypeError) as ex:
            logging.warning(f"NAV: Unable to decode User session: {ex}")

    def default_headers(self, message: str, exception: BaseException = None) -> dict:
        # Error texts can span several lines (database errors): a raw CR/LF in a
        # header value makes aiohttp drop the connection with no response.
        headers = {
            "X-AUTH": header_safe(message),
        }
        if exception:
            headers["X-ERROR"] = header_safe(exception)
        return headers

    def auth_error(
        self,
        reason: dict = None,
        exception: Exception = None,
        status: int = 400,
        headers: dict = None,
        content_type: str = "application/json",
        code: Optional[str] = None,
        **kwargs,
    ) -> web.HTTPError:
        if headers:
            headers = {**self.default_headers(message=str(reason), exception=exception), **headers}
        else:
            headers = self.default_headers(message=str(reason), exception=exception)
        # TODO: process the exception object
        response_obj = {"status": status}
        if exception:
            response_obj["error"] = str(exception)
        # Machine-readable failure id: explicit, else the exception's own.
        code = code or getattr(exception, "code", None)
        if code:
            response_obj["code"] = code
            headers.setdefault("X-AUTH-CODE", code)
        args = {"content_type": content_type, "headers": headers, **kwargs}
        # ``text=``, not ``body=``: aiohttp deprecates ``body`` for HTTP exceptions.
        if isinstance(reason, dict):
            response_obj = {**response_obj, **reason}
            # args["content_type"] = "application/json"
            args["text"] = self._json.dumps(response_obj)
        else:
            response_obj["reason"] = reason
            args["text"] = self._json.dumps(response_obj)
        # defining the error
        if status == 400:  # bad request
            obj = web.HTTPBadRequest(**args)
        elif status == 401:  # unauthorized
            obj = web.HTTPUnauthorized(**args)
        elif status == 403:  # forbidden
            obj = web.HTTPForbidden(**args)
        elif status == 404:  # not found
            obj = web.HTTPNotFound(**args)
        elif status == 406:  # Not acceptable
            obj = web.HTTPNotAcceptable(**args)
        elif status == 412:
            obj = web.HTTPPreconditionFailed(**args)
        elif status == 428:
            obj = web.HTTPPreconditionRequired(**args)
        elif status == 429:
            obj = web.HTTPTooManyRequests(**args)
        elif status == 503:
            obj = web.HTTPServiceUnavailable(**args)
        else:
            obj = web.HTTPBadRequest(**args)
        return obj

    def bearer_challenge(self, request: web.Request = None) -> dict:
        """RFC 9728 §5.1 ``WWW-Authenticate`` challenge for bearer 401s.

        FEAT-095 TASK-044.  Points the client at the protected-resource
        metadata document, which is how Claude's connector infrastructure
        discovers the authorization server after an unauthenticated call.

        Returns an empty dict — never raises — when this is not a bearer
        request or the issuer cannot be resolved: a discovery convenience must
        never turn a 401 into a 500.  The header carries no information about
        *why* the token was rejected.
        """
        if request is not None:
            try:
                from .backends.api import BEARER_CHALLENGE_KEY

                if not request.get(BEARER_CHALLENGE_KEY):
                    return {}
            except Exception:  # pylint: disable=W0703
                return {}
        try:
            from .backends.oauth2.backend import issuer_url
            from .backends.oauth2.metadata import WELL_KNOWN_PRM_PATH

            issuer = issuer_url(request)
        except Exception:  # pylint: disable=W0703
            return {}
        return {"WWW-Authenticate": (f'Bearer resource_metadata="{issuer}{WELL_KNOWN_PRM_PATH}"')}

    def ForbiddenAccess(self, reason: Union[str, dict], status: int = 403, **kwargs) -> web.HTTPError:
        return self.auth_error(reason=reason, **kwargs, status=status)

    def Unauthorized(self, reason: Union[str, dict], **kwargs) -> web.HTTPError:
        return self.auth_error(reason=reason, **kwargs, status=401)

    def add_exclude_list(self, path: str, methods: Optional[Iterable[str]] = None) -> None:
        """Idempotent: append path only if not already present.

        Args:
            path: URL pattern (fnmatch glob) to add to the per-app exclude list.
            methods: When given, exclude ``path`` for these HTTP methods only
                (delegated to :func:`exclude_methods`) instead of every method.
        """
        if methods is not None:
            exclude_methods(self.app, path, methods)
            return
        lst: list[str] = self.app[AUTH_EXCLUDE_LIST_KEY]
        if path not in lst:
            lst.append(path)

    def remove_exclude_list(self, path: str) -> None:
        """Idempotent: remove path from the per-app exclude list if present.

        Args:
            path: URL pattern to remove.  No-op if not in the list.
        """
        lst: list[str] = self.app[AUTH_EXCLUDE_LIST_KEY]
        try:
            lst.remove(path)
        except ValueError:
            pass
        (self.app.get(AUTH_EXCLUDE_METHODS_KEY) or {}).pop(path, None)

    def register_exclusions(self, paths: Iterable[str]) -> None:
        """Bulk idempotent add of multiple paths to the per-app exclude list.

        Args:
            paths: Iterable of URL patterns (fnmatch globs) to add.
        """
        for path in paths:
            self.add_exclude_list(path)

    def unregister_exclusions(self, paths: Iterable[str]) -> None:
        """Bulk idempotent remove of multiple paths from the per-app exclude list.

        Args:
            paths: Iterable of URL patterns to remove.
        """
        for path in paths:
            self.remove_exclude_list(path)

    def add_exclude_provider(self, provider: Callable[[], Awaitable[Iterable[str]]]) -> None:
        """Register an async callable that yields auth-exempt paths.

        On each server startup, AuthHandler will call every registered provider
        and pass the yielded paths to ``register_exclusions()``. This re-hydrates
        runtime exemptions after a restart.

        Providers are called in registration order.  A failing provider is
        logged at WARNING and does NOT abort startup — other providers still run.

        Args:
            provider: Async callable with no arguments returning an iterable of
                      path strings (fnmatch glob patterns accepted).
        """
        self._exclude_providers.append(provider)

    def _log_authz_grant(self, backend, request: web.Request) -> None:
        """Explicitly log an IP/Host/User-Agent authorization grant.

        Records *which* authz backend authorized the request together with the
        requesting client's User-Agent and IP/host information (real client IP,
        direct peer, X-Forwarded-For and the target Host). Gated by
        ``AUTHZ_DEBUG`` so it stays silent unless explicitly enabled.
        """
        if not AUTHZ_DEBUG:
            return
        try:
            headers = request.headers
            proxies = getattr(backend, "_proxies", None)
            client_ip = get_client_ip(request, proxies)
            self.logger.info(
                "AUTHZ GRANT [%s] client_ip=%s remote_peer=%s "
                "forwarded_for=%s host=%s User-Agent=%r method=%s path=%s",
                type(backend).__name__,
                client_ip,
                request.remote,
                headers.get("X-Forwarded-For"),
                headers.get("Host", getattr(request, "host", None)),
                headers.get("User-Agent", "unknown"),
                request.method,
                request.path_qs,
            )
        except Exception as exc:  # never let logging break authorization
            self.logger.warning("AUTHZ debug logging failed: %s", exc)

    def _mark_authz(self, request: web.Request, reason: str) -> None:
        """Stamp the request as *authorized without authentication*.

        This flag is strictly about **authorization**, not authentication: it
        records that navigator-auth let the request through even though no
        authentication happened (no user, no session) — e.g. a whitelisted IP,
        allowed host/User-Agent, an excluded path or anonymous access. The
        ``reason`` is the authorizing backend class name or a short tag.

        Downstream, session-based enforcers (e.g. QuerySource PBAC) can read
        ``request[AUTHORIZED_KEY]`` / ``request[AUTHZ_BACKEND_KEY]`` to allow a
        session-less request that was nonetheless authorized here. Neither key
        is set for authenticated requests — those carry a real user/session
        (``request["authenticated"]``) and QS enforces on that instead.
        """
        request[AUTHORIZED_KEY] = True
        request[AUTHZ_BACKEND_KEY] = reason

    async def verify_exceptions(self, request: web.Request) -> bool:
        # avoid authorization backend on OPTION method:
        if request.method == hdrs.METH_OPTIONS:
            self._mark_authz(request, "options")
            return True

        # Check for explicit exclude list matches (per-app, not global)
        if is_excluded(request):
            self._mark_authz(request, "exclude_list")
            return True

        # Check if it's a static route
        with contextlib.suppress(AttributeError):
            # In case of missing attributes during routing
            if isinstance(request.match_info.route.resource, StaticResource):
                self._mark_authz(request, "static_resource")
                return True

        # Check if the request is for a static resource
        if request.path.startswith("/static/"):
            self._mark_authz(request, "static_resource")
            return True

        # avoid check system routes
        try:
            if isinstance(request.match_info.route, SystemRoute):  # eg. 404
                self._mark_authz(request, "system_route")
                return True
        except Exception:  # pylint: disable=W0703
            pass

        ### Authorization backends:
        for backend in self._authz_backends:
            if await backend.check_authorization(request):
                # Stamp the request so downstream, session-based enforcers
                # (e.g. QuerySource PBAC) can detect that this request was
                # authorized by a sessionless backend (IP / host / User-Agent)
                # and allow access even without a user session.
                self._mark_authz(request, type(backend).__name__)
                self._log_authz_grant(backend, request)
                return True

        ### Allow Anonymous Access
        if getattr(request, "allow_anonymous", False) is True:
            self._mark_authz(request, "anonymous")
            return True

        ## Already Authenticated: this request carries real authentication
        ## (user + session). Do NOT stamp the authz flag here — that flag is
        ## only for requests authorized *without* authentication.
        if request.get("authenticated", False) is True:
            return True
        return False  # Assuming no authentication match by default

    async def _token_is_revoked(self, payload: dict) -> bool:
        """Return True when this token's ``jti`` was revoked (RFC 7009).

        OAuth2 access tokens are self-contained JWTs, so revoking one only
        marks its ``jti`` in the provider's access-token storage. Without this
        check a revoked token would keep passing ``auth_middleware`` until it
        expires. Only tokens that carry a ``jti`` cost a storage lookup.
        Storages on the same store are asked once.
        Storage errors abort authentication with 503, including for Basic JWTs.
        """
        jti = payload.get("jti") if payload else None
        if not jti:
            return False
        seen: set = set()
        for owner in (*self.backends.values(), getattr(self, "_idp", None)):
            storage = getattr(owner, "access_token_storage", None)
            if storage is None:
                continue
            try:
                kwargs = storage.redis.connection_pool.connection_kwargs
                host = kwargs.get("host")
                path = kwargs.get("path")
                # Use object identity when neither host nor socket path identifies a pool.
                # This keeps distinct endpoint-less storages separate while preserving
                # deduplication for known equivalent stores.
                if host is None and path is None:
                    identity = id(storage)
                else:
                    identity = (
                        storage.revoked_prefix,
                        host,
                        kwargs.get("port"),
                        kwargs.get("db"),
                        path,
                    )
            except AttributeError:
                identity = id(storage)
            if identity in seen:
                continue
            seen.add(identity)
            try:
                if await storage.is_revoked(jti):
                    return True
            except Exception as exc:  # pylint: disable=W0703
                self.logger.error(f"Auth Middleware: revocation check failed: {type(exc).__name__}")
                raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from exc
        return False

    async def _device_token_revoked(self, request: web.Request, payload: dict) -> bool:
        """True when a device token must be refused.

        Applies only to a payload with device_id and no jti (UserDevices tokens), so
        other requests cost no query. Looks in {schema}.user_devices and auth.api_keys,
        whichever exist, for a row of (user_id, device_id): in {schema}.user_devices
        only a row with revoked true rejects the token, while any auth.api_keys row,
        revoked or not, rejects it. A token with no row is not rejected.

        Raises:
            web.HTTPServiceUnavailable: the database could not be read.
        """
        device_id = payload.get("device_id")
        user_id = payload.get("user_id")
        if not device_id or payload.get("jti") or not str(user_id).isdecimal():
            return False
        pool = request.app.get("authdb")
        if pool is None:
            return False  # no user database configured: there are no device rows
        try:
            async with await pool.acquire() as conn:
                for table in dict.fromkeys((f"{AUTH_DB_SCHEMA}.user_devices", "auth.api_keys")):
                    if await conn.fetchval("SELECT to_regclass($1)::text", table) is None:
                        continue
                    # FEAT-138: the JWT of an API key is no longer a credential, whatever the row's state.
                    revoked = "" if table == "auth.api_keys" else " AND revoked = TRUE"
                    sql = f"SELECT 1 FROM {table} WHERE user_id = $1 AND device_id::text = $2{revoked} LIMIT 1"
                    if await conn.fetchval(sql, int(user_id), str(device_id)) is not None:
                        return True
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"Auth Middleware: device check failed: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from err
        return False

    async def _oauth_generation_ok(self, request: web.Request, payload: Optional[dict]) -> bool:
        """Return whether an OAuth user token carries the current credential generation."""
        if not payload or not is_oauth_user_token(payload):
            return True
        pool = request.app.get("authdb") if request.app is not None else None
        if pool is None:
            raise SecurityStateError("authdb is not configured")
        return await generation_matches(pool, int(payload["user_id"]), generation_of(payload))

    async def _user_enabled(self, request: web.Request, payload: Optional[dict] = None, user: Any = None) -> bool:
        """Return False when the credential belongs to a disabled user.

        The id comes from the token payload, else from the resolved session user.

        Raises:
            web.HTTPServiceUnavailable: The user store could not be read.
        """
        user_id = (payload or {}).get("user_id")
        if user_id is None and user is not None:
            user_id = getattr(user, "user_id", None) or getattr(user, "id", None)
        app = getattr(request, "app", None)
        if user_id is None or app is None:
            return True
        if app.get("authdb") is None:
            return True  # no user database configured: nothing to judge against
        try:
            return await is_user_enabled(app, self._idp, user_id)
        except IdentityStoreUnavailable as err:
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from err

    @staticmethod
    def _is_open_route(request: web.Request) -> bool:
        """Tell whether the route is excluded, static or a system route (host grants do not count)."""
        if is_excluded(request) or request.path.startswith("/static/"):
            return True
        route = getattr(request.match_info, "route", None)
        return isinstance(route, SystemRoute) or isinstance(getattr(route, "resource", None), StaticResource)

    @web.middleware
    async def resource_middleware(
        self,
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        """Select the credential of a marked resource route once; a selected credential succeeds or ends the request."""
        if request.method == hdrs.METH_OPTIONS:
            return await handler(request)
        basic_marked = route_marked(request, "__allow_basic_apikeys__")
        entra_marked = route_marked(request, "__allow_entra_bearer__")
        if (not basic_marked and not entra_marked) or self._is_open_route(request):
            return await handler(request)
        # FEAT-144: the header and explicit-key rules apply to every marked route; Basic only to Basic-key routes.
        backend = self.backends.get("APIKeyAuth")
        if backend is None:
            # Fail closed: without the key backend no presented key can be verified.
            scheme = request.headers.get(hdrs.AUTHORIZATION, "").split(None, 1)[:1]
            basic_key = basic_marked and [word.lower() for word in scheme] == ["basic"]
            if APIKeyAuth._explicit_key(request)[0] or basic_key:
                raise APIKeyAuth._refusal(401, "apikey_invalid", "API Key: Invalid Token")
            if len(request.headers.getall(hdrs.AUTHORIZATION, [])) > 1:
                raise APIKeyAuth._refusal(401, "apikey_invalid", "API Key: Invalid Token")
        else:
            try:
                transport, key = backend.resource_key(request, basic=basic_marked)
            except web.HTTPUnauthorized as error:
                scheme = request.headers.get(hdrs.AUTHORIZATION, "").split(None, 1)[:1]
                transport = "basic" if [word.lower() for word in scheme] == ["basic"] else "header"
                await backend._record_usage(request, "invalid", None, error.status, transport=transport)
                raise
            if transport is not None:

                async def resume(served: web.Request) -> web.StreamResponse:
                    served[RESOURCE_AUTH_DONE] = True
                    return await handler(served)

                return await backend._apikey_request(request, resume, key, transport=transport)

        authorization = request.headers.get(hdrs.AUTHORIZATION, "")
        words = authorization.split(None, 1)
        if len(words) != 2 or words[0].lower() != "bearer":
            if [word.lower() for word in words] == ["bearer"]:
                # FEAT-144: an empty bearer is a refused credential, never an anonymous request.
                raise self.Unauthorized(reason="Invalid token for this resource", code="invalid_token")
            return await handler(request)
        if not is_microsoft_issuer(words[1]):
            return await self._navigator_resource_request(request, handler)
        if not entra_marked:
            return await handler(request)

        outcome, status = "invalid", 500
        try:
            try:
                await self._entra_resource.check_credentials(request)
            except JWKSUnavailable as error:
                status, outcome = 503, "unavailable"
                self.logger.error(
                    "Entra resource verification unavailable: type=%s code=jwks_unavailable",
                    type(error).__name__,
                )
                raise APIKeyAuth._refusal(
                    503,
                    "unavailable",
                    "Authentication temporarily unavailable",
                ) from error
            except IdentityStoreUnavailable as error:
                status, outcome = 503, "unavailable"
                self.logger.error(
                    "Entra resource identity unavailable: type=%s code=identity_store_unavailable",
                    type(error).__name__,
                )
                raise APIKeyAuth._refusal(
                    503,
                    "unavailable",
                    "Authentication temporarily unavailable",
                ) from error
            except (InvalidAuth, InvalidToken) as error:
                status = 401
                reason = getattr(error, "code", None) or "malformed"
                self.logger.info("Entra resource token refused: reason=%s", reason)
                raise APIKeyAuth._refusal(
                    401,
                    "entra_invalid",
                    "Invalid Entra credential",
                ) from error
            request[RESOURCE_AUTH_DONE] = True
            outcome = "allowed"
            response = await handler(request)
            status = response.status
            return response
        except web.HTTPException as error:
            status = error.status
            raise
        finally:
            await self._audit_entra_resource(request, outcome, status)

    async def _navigator_resource_request(
        self,
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        """Validate an explicit Navigator Bearer on a marked resource route before any other shortcut."""

        async def resume(served: web.Request) -> web.StreamResponse:
            served[RESOURCE_AUTH_DONE] = True
            return await handler(served)

        request[_RESOURCE_BEARER] = True
        request[BEARER_CHALLENGE_KEY] = True
        return await self.auth_middleware(request, resume)

    def _resource_token_allowed(self, payload: dict) -> bool:
        """Tell whether a validated JWT may act as a user on a resource route.

        A first-party JWT (no ``aud``, no ``client_id``) passes. Any other token needs a numeric
        ``user_id`` and the ``user`` audience marker, alone or bound to one of this application's
        ``RESOURCE_ROUTE_AUDIENCES``. With none configured, a bound token is refused.
        """
        if "aud" not in payload and "client_id" not in payload:
            return True
        if not str(payload.get("user_id")).isdecimal():
            return False
        audience = payload.get("aud")
        if audience == "user":
            return True
        if not isinstance(audience, list) or len(audience) != 2 or audience[0] != "user":
            return False
        return audience[1] in RESOURCE_ROUTE_AUDIENCES

    async def _bearer_user(self, payload: dict) -> Any:
        """Load the user a bearer payload names: username claim, else numeric user id, else email.

        A numeric user id is never looked up as a username: another account may be named that number.
        """
        if username := payload.get(self._idp.username_attribute):
            return await self._idp.get_user(str(username))
        user_id = payload.get(self._idp.userid_attribute)
        if str(user_id).isdecimal():
            return await self._idp.user_from_id(int(user_id))
        if uid := user_id or payload.get("email"):
            return await self._idp.get_user(str(uid))
        return None

    def _is_token_user(self, user: Any, user_id: int) -> bool:
        """Tell whether a user record (mapping or model) is the one with ``user_id``."""
        attribute = self._idp.userid_attribute
        if isinstance(user, Mapping):
            value = user.get(attribute, user.get("user_id"))
        else:
            value = getattr(user, attribute, getattr(user, "user_id", None))
        return str(value) == str(user_id)

    async def _audit_impersonation(self, event: ImpersonationEvent) -> None:
        """Write a secret-free audit record for an impersonation transition."""
        try:
            from .abac.policies import PolicyEffect
            from .abac.policies.abstract import PolicyResponse

            started = isinstance(event, ImpersonationStarted)
            fields = {
                "impersonation_id": event.impersonation_id,
                "kind": event.kind,
                "actor": event.actor_user_id,
                "target": event.user_id,
            }
            if not started:
                fields.update(end_reason=event.end_reason, ended_by=event.ended_by)
            rule = "auth.impersonation.started" if started else "auth.impersonation.ended"
            answer = PolicyResponse(
                effect=PolicyEffect.ALLOW,
                response=rule + " " + " ".join(f"{key}={value}" for key, value in fields.items()),
                rule=rule,
                actions=["auth:impersonate"],
            )
            pdp = self.app.get("abac") or getattr(self.app.get("security"), "pdp", None)
            auditlog = getattr(pdp, "_auditlog", None) or self._auditlog
            actor = SimpleNamespace(id=event.actor_user_id, username=str(event.actor_user_id))
            await auditlog.log(answer, "ALLOW", actor)
        except Exception as error:  # pylint: disable=W0703  # audit must never break a request
            self.logger.warning("Impersonation audit failed: %s", type(error).__name__)

    async def _audit_entra_resource(self, request: web.Request, outcome: str, status: int) -> None:
        """Write one secret-free audit record for a selected Entra credential."""
        try:
            from .abac.policies import PolicyEffect
            from .abac.policies.abstract import PolicyResponse

            claims = request.get(ENTRA_AUDIT_CLAIMS) or {}
            fields = {
                "outcome": outcome,
                "status": status,
                "method": request.method,
                "path": request.path,
                "tid": claims.get("tid"),
                "oid": claims.get("oid"),
                "appid": claims.get("appid"),
            }
            message = "entra_resource " + " ".join(
                f"{key}={header_safe(value, 256).replace(' ', '_')}" for key, value in fields.items()
            )
            allowed = outcome == "allowed"
            answer = PolicyResponse(
                effect=PolicyEffect.ALLOW if allowed else PolicyEffect.DENY,
                response=message,
                rule="entra_resource",
                actions=["entra:use"],
            )
            pdp = request.app.get("abac") or getattr(request.app.get("security"), "pdp", None)
            auditlog = getattr(pdp, "_auditlog", None) or self._auditlog
            user = getattr(request, "user", None) or claims.get("oid") or "unknown"
            await auditlog.log(answer, "ALLOW" if allowed else "DENY", user)
        except Exception as error:  # pylint: disable=W0703  # audit must never break a request
            self.logger.warning("Entra resource audit failed: %s", type(error).__name__)

    @web.middleware
    async def auth_middleware(
        self,
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        """Basic Auth Middleware.

        FEAT-095 TASK-044: every 401 raised out of the authentication path —
        including the revoked-``jti`` rejection — is decorated with the RFC
        9728 ``WWW-Authenticate: Bearer resource_metadata=...`` challenge when
        the request presented a bearer token.  Doing it once here, at the
        boundary, guarantees no 401 path is missed.
        """
        try:
            return await self._auth_middleware(request, handler)
        except web.HTTPUnauthorized as exc:
            for header, value in self.bearer_challenge(request).items():
                if header not in exc.headers:
                    exc.headers[header] = value
            raise

    @staticmethod
    def _is_impersonation_token(token: Optional[str], payload: Optional[dict] = None) -> bool:
        """Tell whether a presented bearer is an impersonation credential, accepted or not.

        A token that could not be verified is classified by its unverified claims.
        The answer only ever makes a request stricter, it grants nothing.

        Args:
            token: The presented bearer, optionally prefixed with ``<tenant>:``.
            payload: Its verified claims, when it could be decoded.

        Returns:
            True for a dedicated impersonation JWT or a ticket bearer.
        """
        claims = payload
        if not claims and token:
            try:
                claims = jwt.decode(token.split(":")[-1], options={"verify_signature": False})
            except Exception:  # pylint: disable=W0703
                return False
        if not claims:
            return False
        if claims.get("iss") == IMPERSONATION_ISSUER:
            return True
        # A token of another issuer is an ordinary invalid bearer, whatever it claims.
        ours = claims.get("iss") in (None, AUTH_TOKEN_ISSUER)
        return ours and bool(claims.get("act") or claims.get("impersonation_id"))

    def _refuse_beside_cookie(self, request: web.Request, outage: Optional[web.HTTPException] = None) -> None:
        """Stop an excluded route from acting on the cookie sent with a refused impersonation.

        The v1 logout is exempt: it answers its own 202 no-op for a credential it
        cannot use.

        Args:
            request: The request on the excluded route.
            outage: A store failure met while judging the credential.

        Raises:
            web.HTTPUnauthorized: The request carries a session cookie.
            web.HTTPServiceUnavailable: The same, but the credential could not be judged.
        """
        if not request.cookies or self._cookie_session_id(request) is None:
            return
        if getattr(request.match_info.route, "name", None) in ("api_logout", "api_logout_post"):
            return
        self._detach_impersonation(request)
        if outage is not None:
            raise outage
        raise self.Unauthorized(reason="Impersonation session has ended", code="session_ended")

    async def _auth_middleware(
        self,
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        """
        Basic Auth Middleware.
        Description: Basic Authentication for Basic, Token and Django.

        A missing session is recreated from the token claims, except for an
        impersonation token (``act`` claim), which answers 401.
        """
        if request.get(RESOURCE_AUTH_DONE) is True:
            return await handler(request)
        # FEAT-144: an explicit Bearer on a resource route takes no host, IP or anonymous shortcut.
        resource = request.get(_RESOURCE_BEARER) is True
        if not resource and await self.verify_exceptions(request):
            # Still attempt authentication if a token is present,
            # so downstream middlewares (e.g. ABAC) see authenticated=True.
            # An API-key request keeps its identity: a bearer sent along must not replace it.
            if hdrs.AUTHORIZATION in request.headers and request.get(AUTH_MECHANISM_KEY) != AUTH_MECHANISM_APIKEY:
                dedicated = outage = token = payload = swallowed = None
                accepted = False
                try:
                    token = await self._idp.get_payload(request)
                    try:
                        _, payload = self._idp.decode_token(code=token)
                    except InvalidIssuer:
                        # Possibly an impersonation token: handled outside this best-effort block.
                        dedicated, payload = token, None
                    if (
                        payload
                        and not await self._token_is_revoked(payload)
                        and not await self._device_token_revoked(request, payload)
                        and await self._oauth_generation_ok(request, payload)
                        and await self._user_enabled(request, payload)
                    ):
                        try:
                            session = await get_session(request, payload, new=False)
                        except Exception:  # pylint: disable=W0703
                            session = None
                        try:
                            if session:
                                await self._ticket_request(request, session, payload)
                            elif payload.get("act") or payload.get("impersonation_id"):
                                await self._require_session_store()
                        except web.HTTPServiceUnavailable as err:
                            outage = err
                            session = None
                        except web.HTTPUnauthorized:
                            # Nothing of a refused impersonation stays reachable by the handler.
                            self._detach_impersonation(request)
                            request.pop(SESSION_ID, None)
                            request.pop(SESSION_KEY, None)
                            session = None
                        if session:
                            user = await self.get_session_user(session)
                            if user:
                                request.user = user
                                request["userdata"] = payload
                                request["authenticated"] = True
                                request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_BEARER
                                request[AUTH_BEARER_CONTEXT_KEY] = bearer_context_from_claims(payload)
                                accepted = True
                except web.HTTPServiceUnavailable as err:
                    swallowed = err
                except Exception:
                    pass  # Best-effort: if token is invalid, proceed unauthenticated
                if outage is not None:
                    # A storage failure is never swallowed for an impersonation.
                    self._detach_impersonation(request)
                    raise outage
                if dedicated is None and not accepted and self._is_impersonation_token(token, payload):
                    self._refuse_beside_cookie(request, swallowed)
                if dedicated is not None:
                    installed = False
                    try:
                        await self._impersonated_request(request, dedicated)
                        installed = True
                    except web.HTTPServiceUnavailable:
                        raise
                    except Exception as err:  # pylint: disable=W0703
                        # Optional authentication: refused means unauthenticated, never another session.
                        self.logger.debug(f"Impersonation token ignored on excluded route: {type(err).__name__}")
                        if self._is_impersonation_token(dedicated):
                            self._refuse_beside_cookie(request)
                    try:
                        return await handler(request)
                    finally:
                        # A refused token installed nothing: a session the handler opens must survive.
                        if installed:
                            self._detach_impersonation(request)
            return await handler(request)
        self.logger.debug(":: AUTH MIDDLEWARE ::")
        try:
            token = await self._idp.get_payload(request)
            _, payload = self._idp.decode_token(code=token)
        except Forbidden as err:
            self.logger.error(f"Auth Middleware: Access Denied: {err}")
            raise self.Unauthorized(reason=err.message) from err
        except InvalidIssuer as err:
            try:
                await self._impersonated_request(request, token)
            except InvalidIssuer:
                code = err.code or "invalid_token"
                self.logger.error(f"Auth Middleware: {code}")
                raise self.Unauthorized(reason=err.message, exception=err, code=code) from err
            except AuthException as other:
                code = other.code or "invalid_token"
                self.logger.error(f"Auth Middleware: {code}: {type(other).__name__}")
                raise self.Unauthorized(reason=other.message, exception=other, code=code) from other
            try:
                if resource and not self._resource_token_allowed(request["userdata"]):
                    raise self.Unauthorized(reason="Invalid token for this resource", code="invalid_token")
                enforce_baseline(request)
                return await handler(request)
            finally:
                self._detach_impersonation(request)
        except AuthException as err:
            # Any rejected token is a 401, never a server error. The response
            # names the cause in ``code`` (token_expired, invalid_issuer, ...).
            code = err.code or "invalid_token"
            self.logger.error(f"Auth Middleware: {code}: {err}")
            raise self.Unauthorized(reason=err.message, exception=err, code=code) from err
        token_user_id = None
        if resource:
            # No payload must not fall back to the session cookie.
            if not payload or not self._resource_token_allowed(payload):
                raise self.Unauthorized(reason="Invalid token for this resource", code="invalid_token")
            if str(payload.get("user_id")).isdecimal():
                token_user_id = int(payload["user_id"])
        if payload and await self._device_token_revoked(request, payload):
            raise self.Unauthorized(reason="Token has been revoked", code="token_revoked")
        if payload and await self._token_is_revoked(payload):
            raise self.Unauthorized(reason="Token has been revoked", code="token_revoked")
        if payload:
            try:
                generation_ok = await self._oauth_generation_ok(request, payload)
            except (SecurityStateError, ValueError, TypeError) as err:
                self.logger.error(f"Auth Middleware: credential generation check failed: {type(err).__name__}")
                raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from err
            if not generation_ok:
                raise self.Unauthorized(reason="Token has been revoked", code="token_revoked")
            if not await self._user_enabled(request, payload):
                raise self.Unauthorized(reason="User account is disabled", code="user_disabled")
        try:
            if payload:
                ## check if user has a session:
                # load session information
                try:
                    session = await get_session(request, payload, new=False)
                except Exception as err:
                    self.logger.error(str(err))
                    session = None

                if not session:
                    if payload.get("act") or payload.get("impersonation_id"):
                        # An outage must not read as an ended session.
                        await self._require_session_store()
                        # Rebuilding it would drop the deadline and undo a logout.
                        raise self.Unauthorized(reason="Impersonation session has ended", code="session_ended")
                    self.logger.warning("Session Missing or Expired, recreating from Token")
                    try:
                        session = await get_session(request, payload, new=True)

                        user = None
                        try:
                            if token_user_id is not None:
                                user = await self._idp.user_from_id(token_user_id)
                            else:
                                user = await self._bearer_user(payload)
                        except IdentityStoreUnavailable as ex:
                            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from ex
                        except Exception as ex:
                            self.logger.warning(f"Could not fetch user for recreated session: {type(ex).__name__}")

                        if not user:
                            raise self.Unauthorized(
                                reason="Unable to resolve user object from token payload.",
                            )
                        try:
                            await session.save_encoded_data(request, "user", user)
                            user.is_authenticated = True
                        except Exception as ex:
                            self.logger.error(f"Error saving user in new session: {ex}")

                        if not await self._user_enabled(request, payload, user):
                            raise self.Unauthorized(reason="User account is disabled", code="user_disabled")
                        request.user = user
                        request["userdata"] = payload
                        request["authenticated"] = True
                        request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_BEARER
                        request[AUTH_BEARER_CONTEXT_KEY] = bearer_context_from_claims(payload)

                    except web.HTTPException:
                        raise
                    except Exception as err:
                        self.logger.error(f"Error creating fallback session: {err}")
                        raise self.Unauthorized(
                            reason="There is no Session or Authentication is missing",
                        )

                else:
                    try:
                        await self._ticket_request(request, session, payload)
                        user = await self.get_session_user(session)
                        if not user:
                            try:
                                if token_user_id is not None:
                                    user = await self._idp.user_from_id(token_user_id)
                                else:
                                    user = await self._bearer_user(payload)
                                if user:
                                    await session.save_encoded_data(request, "user", user)
                                    user.is_authenticated = True
                            except IdentityStoreUnavailable as ex:
                                raise web.HTTPServiceUnavailable(
                                    reason="Authentication temporarily unavailable"
                                ) from ex
                            except Exception as ex:
                                self.logger.warning(f"Could not resolve user from payload: {type(ex).__name__}")
                        if not user:
                            raise self.Unauthorized(
                                reason="Unable to resolve user object from session or token payload.",
                            )
                        if token_user_id is not None and not self._is_token_user(user, token_user_id):
                            raise self.Unauthorized(reason="Session does not match the token", code="invalid_token")
                        if not await self._user_enabled(request, payload, user):
                            raise self.Unauthorized(reason="User account is disabled", code="user_disabled")
                        request.user = user
                        request["userdata"] = payload
                        request["authenticated"] = True
                        request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_BEARER
                        request[AUTH_BEARER_CONTEXT_KEY] = bearer_context_from_claims(payload)
                    except web.HTTPException:
                        raise
                    except Exception as ex:  # pylint: disable=W0703
                        # Fail closed: a request whose user cannot be established never reaches the handler.
                        self.logger.error(f"Missing User Object from Session: {type(ex).__name__}")
                        raise self.Unauthorized(reason="Unable to resolve user object from session.") from ex
            elif self.secure_cookies is True:
                # No bearer token: fall back to the session cookie. This branch
                # exists precisely for cookie-based sessions (the browser leg of
                # the OAuth2 flow, e.g. /oauth2/consent), so the cookie must be
                # honoured -- get_session() ignores it by default.
                session = await get_session(request, None, new=False, ignore_cookie=False)
                if not session:
                    raise self.Unauthorized(reason="There is no Session or Authentication is missing")
                await self._ticket_request(request, session, None)
                # verify if a user is in session:
                try:
                    user = await self.get_session_user(session)
                    if user and not await self._user_enabled(request, user=user):
                        raise self.Unauthorized(reason="User account is disabled", code="user_disabled")
                    if user:
                        request.user = user
                        request["authenticated"] = True
                        request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_COOKIE
                    else:
                        raise self.Unauthorized(
                            reason="There is no Session or Authentication is missing",
                        )
                except web.HTTPException:
                    raise
                except Exception as err:
                    self.logger.warning(f"Error checking User in Session: {err}")
                    raise self.Unauthorized(reason="Error checking User in Session") from err
        except AuthException as err:
            logging.error(f"Auth Middleware: Invalid Signature,\
                secret or authentication failed: {err}")
            raise self.Unauthorized(
                reason="Auth Middleware: Invalid Signature, \
                secret or authentication failed.",
                exception=err,
            )
        # An OAuth2 access token is a delegated credential: authenticated is
        # not enough. Handlers that declare scopes check them themselves; the
        # rest need the baseline (navigator_auth.scopes).
        if resource and request.get("authenticated") is not True:
            raise self.Unauthorized(reason="There is no Session or Authentication is missing")
        enforce_baseline(request)
        return await handler(request)
