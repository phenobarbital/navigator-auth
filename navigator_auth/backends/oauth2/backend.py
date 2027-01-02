"""Oauth2 Provider.

Navigator as a Oauth2 Provider.

FEAT-093 changes (in task order):
  TASK-023 — Nested model field renamed client_id -> client throughout.
  TASK-024 — P0 Correctness:
      * user_id always comes from session['user'], never from client.user.
      * B1: expires_in is seconds (int).
      * B2: confidential clients verified with hmac.compare_digest.
      * B3: redirect_uri exact-match; render error, never redirect on mismatch.
      * B4: response_type validated (must be "code").
      * B5: auth codes single-use; used+deleted on exchange.
  TASK-025 — PKCE (S256): capture at authorize, verify at token.
  TASK-026 — Refresh rotation/reuse/absolute-expiry + offline_access gate.
  TASK-027 — OauthGrant + consent-skip + jti mint + /revoke + grants API.
  TASK-028 — userinfo / logout / finish_logout implemented (no stubs).
  TASK-029 — audience kwarg on create_token ('user'/'app').

FEAT-094 changes (in task order):
  TASK-033 — POST /oauth2/introspect (RFC 7662): confidential-client auth,
             same-client-only, real-time jti/refresh revocation check.
  TASK-034 — POST /oauth2/device_authorization (RFC 8628 §3.1-3.2).
  TASK-035 — GET/POST /oauth2/device verification page (RFC 8628 §3.3).
  TASK-036 — device_code grant branch on POST /oauth2/token (RFC 8628 §3.4-3.5).
"""

import asyncio
import functools
from datetime import datetime, timedelta, timezone
from typing import Any, NoReturn, Optional
from collections.abc import AsyncIterator, Awaitable, Mapping
from contextlib import asynccontextmanager
from contextvars import ContextVar
from types import SimpleNamespace
import base64
import hashlib
import hmac
import importlib
import json
import re
import secrets
from urllib.parse import urlencode, unquote_plus, urlparse, urlunparse
from uuid import uuid4

from aiohttp import web
from yarl import URL
from datamodel.exceptions import ValidationError
from navconfig import config
import jsonpickle
import redis.asyncio as aioredis

from ...decorators import impersonator_of
from ...identities import AuthUser
from ...events import UserLoggedIn, publish
from ...events.dispatcher import new_trace
from ...events.types import project_oauth_event, user_fields
from ...conf import (
    AUTH_MECHANISM_BEARER,
    AUTH_BEARER_CONTEXT_KEY,
    AUTH_LOGIN_FAILED_URI,
    AUTH_LOGOUT_REDIRECT_URI,
    AUTH_MISSING_ACCOUNT,
    AUTH_SUCCESSFUL_CALLBACKS,
    PREFERRED_AUTH_SCHEME,
    AUTH_EXCLUDE_LIST_KEY,
    REDIS_URL,
    OAUTH_ACCESS_TOKEN_TTL,
    OAUTH_ALLOW_PUBLIC_CLIENTS,
    OAUTH_REQUIRE_PKCE_PUBLIC,
    OAUTH_REQUIRE_STATE,
    OAUTH_REFRESH_TOKEN_TTL,
    OAUTH_REFRESH_ABSOLUTE_TTL,
    OAUTH_REFRESH_ROTATION,
    OAUTH_SCOPES,
    # FEAT-094
    # FEAT-142
    OAUTH_INTROSPECTION_RESOURCES,
    OAUTH_DEVICE_CODE_TTL,
    OAUTH_DEVICE_REFRESH_CLIENT_ID,
    OAUTH_DEVICE_POLL_INTERVAL,
    OAUTH_DEVICE_SLOW_DOWN_INCREMENT,
    OAUTH_DEVICE_USER_CODE_LENGTH,
    OAUTH_DEVICE_USER_CODE_ALPHABET,
    OAUTH_DEVICE_VERIFICATION_URI,
    OAUTH_DEVICE_MAX_USER_CODE_ATTEMPTS,
    OAUTH_DEVICE_LOCKOUT_TTL,
    # FEAT-095 TASK-038
    AUTH_ISSUER_URL,
    # FEAT-095 TASK-039
    OAUTH_DCR_POLICY,
    OAUTH_JWT_KEYS,
    # FEAT-095 TASK-040
    OAUTH_DCR_REDIRECT_ALLOWLIST,
    OAUTH_DCR_DEFAULT_SCOPES,
    OAUTH_DCR_ALLOWED_SCOPES,
    OAUTH_DCR_GATE_NEW_CLIENTS,
    OAUTH_DCR_DEFAULT_CLIENT_ID,
    OAUTH_AUDIT_FINGERPRINT_KEY,
    OAUTH_DCR_RATE_LIMIT,
    OAUTH_DCR_UNUSED_TTL,
    # FEAT-095 TASK-041
    OAUTH_UPSTREAM_IDP_BACKENDS,
    OAUTH_UPSTREAM_FLOW_TTL,
    REDIS_AUTH_URL,
    # FEAT-095 TASK-042
    OAUTH_ACCESS_GATE_ENABLED,
    OAUTH_ACCESS_GATE_QUEUE,
    # Shared trusted-proxy list (review finding: X-Forwarded-For spoofing).
    ALLOWED_IP_TRUSTED_PROXIES,
)
from navigator_session import (
    get_session,
    SESSION_ID,
)
from navigator_session.conf import (
    SESSION_OBJECT,
    SESSION_REQUEST_KEY,
    SESSION_STORAGE,
    SESSION_TIMEOUT,
)
from ...middlewares.csrf import csrf_form_token
from ...exceptions import (
    AuthExpired,
    FailedAuth,
    UserNotFound,
    InvalidAuth,
    IdentityStoreUnavailable,
    TooManyAttempts,
    LoginChallengeRequired,
    ConfigError,
)
from ...libs.login_attempts import Admission, LoginAttemptGuard, LoginProof, is_credential_text
from ...libs.login_device import set_device_cookie
from ...responses import JSONResponse, RedirectResponse
from ...scopes import enforce_baseline, scope_exempt
from ..abstract import BaseAuthBackend, mark_verified_login, user_is_active
from ... import conf as auth_conf
from ...exceptions import MFARefused
from ...mfa.login import SecondFactorGate, VerifyRefused
from ...mfa.services import mfa_services_lease
from ...mfa.types import TRUSTED_COOKIE, trusted_cookie_kwargs
from ...mfa.exceptions import MfaStorageError
from ...mfa.security import acquire_bounded, advisory_user_lock
from ...security_state.store import (
    SecurityStateError,
    current_generation,
    generation_matches,
    generation_of,
    stamp_generation,
)
from .models import (
    OAuthClient,
    OauthUser,
    OauthRefreshToken,
    OauthGrant,
    OauthAccessTokenRecord,
    OauthCodeReceipt,
    is_oauth_user_token,
)
from .client_backend import PostgresClientStorage, RedisClientStorage, MemoryClientStorage
from .code_backend import (
    AuthorizationCodeStorage,
    get_refresh_token_storage,
    get_grant_storage,
    get_access_token_storage,
    get_device_code_storage,
)
from .pkce import verify as pkce_verify
from . import resources as resource_policy
from .resources import REASON_UNAVAILABLE, ResourceDecision, authorize_resource
from .devicecode import generate_user_code, poll_decision as _poll_decision
from .metadata import (
    WELL_KNOWN_AS_PATH,
    WELL_KNOWN_PRM_PATH,
    DEFAULT_GRANT_TYPES_SUPPORTED,
    build_as_metadata,
    build_protected_resource_metadata,
)
from ..external import (
    OAUTH2_DEVICE_RESUME_COOKIE,
    OAUTH2_DEVICE_RESUME_KEY,
    OAUTH2_PENDING_FLOW_KEY,
    OAUTH2_RESUME_COOKIE,
)
from ...identity.flow_store import IdentityFlowStore
from ...authorizations._client_ip import get_client_ip, parse_proxies
from .client_access import get_client_access_storage
from .dcr import (
    DCRError,
    build_registration_response,
    parse_rate_limit,
    to_oauth_client,
    validate_registration,
)

#: Upper bound on the discovery-document memo.  The cache key is the issuer,
#: which is derived from request headers when AUTH_ISSUER_URL is unset, so it
#: must never be allowed to grow without limit (FEAT-095 review finding).
METADATA_CACHE_MAX_ENTRIES: int = 32

#: Internal payload key carrying the percent-decoded variant of a
#: client_secret presented via HTTP Basic (FEAT-095 review finding).  Never
#: read as a credential itself — only `_secret_matches` consults it.
BASIC_SECRET_ALT_KEY = object()  # Cannot be supplied as a form field.

#: RFC 8628 device grant identifier.
DEVICE_CODE_GRANT: str = "urn:ietf:params:oauth:grant-type:device_code"

#: Grant types of a client registered without any (RFC 7591 §2 default, plus
#: the refresh that the authorization-code flow issues).
DEFAULT_CLIENT_GRANT_TYPES: tuple = ("authorization_code", "refresh_token")

#: RFC 6749 Appendix A.5: ``state = 1*VSCHAR`` (empty means "not sent").
_STATE_PATTERN = re.compile(r"[\x20-\x7E]*")

#: FEAT-106 review fix #1 (M6): opaque handle of one browser authentication event.
#: The record (Redis, keyed by sha256 of the handle) carries the login's assurance so it
#: never lives in the identity-shared OAuth2 session. Validated by TASK-186.
OAUTH2_EVENT_COOKIE: str = "nav_oauth2_event"
OAUTH2_EVENT_KEY_PREFIX: str = "oauth2:event:"

#: Seconds a browser consent review stays approvable.
CONSENT_REVIEW_TTL: int = 600

#: A target shown for approval holds visible ASCII only.
_VISIBLE_URI = re.compile(r"[\x21-\x7E]+")


def _introspection_registry(raw: Any) -> dict[str, tuple[int, str]]:
    """Validate the operator registry for foreign-token introspection.

    Args:
        raw: A JSON string, bytes, or an already parsed list of registry records.

    Returns:
        A mapping from public client UID to its tenant and exact resource URI.

    Raises:
        ConfigError: If the value is malformed or violates the registry policy.
    """
    if raw is None or raw == "" or raw == b"":
        return {}

    if isinstance(raw, (str, bytes)):
        try:
            raw = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise ConfigError("OAUTH_INTROSPECTION_RESOURCES: invalid JSON " f"({type(error).__name__})") from None

    if not isinstance(raw, list):
        raise ConfigError("OAUTH_INTROSPECTION_RESOURCES: value must be a list")

    registry: dict[str, tuple[int, str]] = {}
    resources: set[tuple[int, str]] = set()
    expected_keys = {"client_uid", "tenant_id", "resource"}

    for index, entry in enumerate(raw):
        prefix = f"OAUTH_INTROSPECTION_RESOURCES[{index}]"
        if not isinstance(entry, Mapping) or set(entry) != expected_keys:
            raise ConfigError(f"{prefix}: entry must contain exactly client_uid, tenant_id and resource")

        client_uid = entry["client_uid"]
        if not isinstance(client_uid, str) or not client_uid:
            raise ConfigError(f"{prefix}.client_uid: must be a nonempty string")
        if client_uid in registry:
            raise ConfigError(f"{prefix}.client_uid: duplicate client_uid")

        tenant_id = entry["tenant_id"]
        if isinstance(tenant_id, bool) or not isinstance(tenant_id, int) or tenant_id <= 0:
            raise ConfigError(f"{prefix}.tenant_id: must be a positive integer")

        resource = entry["resource"]
        if not isinstance(resource, str) or not resource:
            raise ConfigError(f"{prefix}.resource: must be an HTTPS URI")
        try:
            parsed = urlparse(resource)
        except (TypeError, ValueError):
            raise ConfigError(f"{prefix}.resource: must be an HTTPS URI") from None
        if (
            parsed.scheme != "https"
            or not parsed.netloc
            or "@" in resource
            or "*" in resource
            or "?" in resource
            or "#" in resource
        ):
            raise ConfigError(f"{prefix}.resource: must be an exact HTTPS URI without userinfo, query or fragment")

        resource_key = (tenant_id, resource)
        if resource_key in resources:
            raise ConfigError(f"{prefix}.resource: duplicate tenant/resource binding")

        registry[client_uid] = (tenant_id, resource)
        resources.add(resource_key)

    return registry


def validate_resource_uri(resource: str) -> bool:
    """RFC 8707 §2: a resource indicator is an absolute URI with no fragment.

    Minimal support per D5 — navigator-auth validates the value and reflects
    it into ``aud``; enforcing that a token is used only at its audience is
    the resource server's responsibility.
    """
    if not resource or not isinstance(resource, str):
        return False
    try:
        parsed = urlparse(resource)
    except (ValueError, AttributeError):
        return False
    if not parsed.scheme or not parsed.netloc:
        return False
    return not parsed.fragment


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _now() -> datetime:
    return datetime.now()


# ---------------------------------------------------------------------------
# FEAT-095 TASK-038 — canonical issuer identity
# ---------------------------------------------------------------------------

#: Hosts for which a plain-http issuer is tolerated (local development).
LOCALHOST_NAMES: frozenset = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})


def _is_localhost(host: str) -> bool:
    """True when ``host`` (optionally ``host:port``) is a loopback name."""
    if not host:
        return False
    hostname = host.split(",")[0].strip()
    if hostname.startswith("["):  # IPv6 literal, e.g. [::1]:8080
        hostname = hostname.split("]")[0] + "]"
    else:
        hostname = hostname.split(":")[0]
    return hostname.lower() in LOCALHOST_NAMES


def issuer_url(request: Optional[web.Request] = None) -> str:
    """Return the canonical OAuth2 issuer identifier for this deployment.

    RFC 8414 §2 requires the issuer to be an ``https`` URL without query or
    fragment, and RFC 8414 §3 requires the metadata document to be served at
    ``{issuer}/.well-known/oauth-authorization-server``.  ``AUTH_TOKEN_ISSUER``
    (``urn:Navigator``) is a URN and cannot serve that role, hence the separate
    ``AUTH_ISSUER_URL`` setting.

    Resolution order:
      1. ``AUTH_ISSUER_URL`` when configured — returned verbatim (minus any
         trailing slash).
      2. Derived from the request: ``X-Forwarded-Proto`` (first value) is
         honoured for the scheme and ``X-Forwarded-Host`` / ``Host`` for the
         authority, so the value is correct behind a reverse proxy.

    https is enforced: a derived ``http`` issuer is upgraded to ``https``
    unless the host is a loopback address (local development).

    Args:
        request: the current request; may be ``None`` when a static
            ``AUTH_ISSUER_URL`` is configured.

    Returns:
        The issuer URL with no trailing slash.

    Raises:
        RuntimeError: when the issuer cannot be resolved (no setting and no
            request).
    """
    if AUTH_ISSUER_URL:
        return AUTH_ISSUER_URL.rstrip("/")
    if request is None:
        raise RuntimeError("Oauth2: cannot derive the issuer URL — set AUTH_ISSUER_URL.")
    headers = request.headers
    forwarded_proto = headers.get("X-Forwarded-Proto", "")
    scheme = forwarded_proto.split(",")[0].strip().lower() if forwarded_proto else ""
    if not scheme:
        scheme = (getattr(request, "scheme", "") or "https").lower()
    host = (
        headers.get("X-Forwarded-Host", "")
        or headers.get("Host", "")
        or getattr(getattr(request, "url", None), "netloc", "")
        or ""
    )
    host = host.split(",")[0].strip()
    if not host:
        raise RuntimeError("Oauth2: cannot derive the issuer URL — no Host header; " "set AUTH_ISSUER_URL.")
    # https enforcement: http is only tolerated for loopback development.
    if scheme != "https" and not _is_localhost(host):
        scheme = "https"
    return f"{scheme}://{host}".rstrip("/")


_DEVICE_USER_CODE_RE = re.compile(r"[A-Za-z0-9 -]{1,32}")


#: Decision reasons that are not a policy denial.
_POLICY_PASSED: frozenset = frozenset({"allowed", "owner_pending", "enforcement_off", "no_target"})
#: Device polling answers that are progress, not a refused issuance.
_POLLING_ERRORS: frozenset = frozenset({"authorization_pending", "slow_down"})
#: Facts of the current token request, published once by ``token_request``.
_MINT_AUDIT: ContextVar[Optional[dict]] = ContextVar("navigator_auth_oauth_mint_audit", default=None)


#: Policy decisions of the current browser or device request, audited when its handler ends.
_POLICY_AUDIT: ContextVar[Optional[list]] = ContextVar("navigator_auth_oauth_policy_audit", default=None)
_DEVICE_GRANT: str = "urn:ietf:params:oauth:grant-type:device_code"


def _note_policy(client: Any, resource: Optional[str], decision: Any = None, reason: Optional[str] = None) -> None:
    """Record a policy decision, or an owner's refusal (``reason``), of the current request."""
    notes = _POLICY_AUDIT.get()
    if notes is not None:
        notes.append((client, resource, decision, reason))


def _audited_policy(grant_type: str):
    """Publish a handler's policy refusals after it returns, outside every lock it held."""

    def wrap(handler):
        @functools.wraps(handler)
        async def run(self, request):
            notes: list = []
            token = _POLICY_AUDIT.set(notes)
            try:
                return await handler(self, request)
            finally:
                _POLICY_AUDIT.reset(token)
                await self._audit_policy(request, grant_type, notes)

        return run

    return wrap


def _note_mint(**facts: Any) -> None:
    """Record server-resolved facts for the audit of the current token request."""
    record = _MINT_AUDIT.get()
    if record is not None:
        record.update(facts)


class Oauth2Provider(BaseAuthBackend):
    """Oauth2Provider.

    Navigator-Auth as a Oauth2 provider.
    """

    user_attribute: str = "user"
    username_attribute: str = "username"
    pwd_atrribute: str = "password"
    user_mapping: dict = {}
    _ident: AuthUser = OauthUser
    _success_callbacks: Optional[list[str]] = AUTH_SUCCESSFUL_CALLBACKS
    _callbacks: Optional[list[Any]] = None

    def __init__(
        self,
        user_attribute: str = None,
        userid_attribute: str = None,
        password_attribute: str = None,
        **kwargs,
    ):
        super().__init__(user_attribute, userid_attribute, password_attribute, **kwargs)
        self.base_url: str = ""
        self.login_uri: str = "/oauth2/login"
        self.authorize_uri: str = "/oauth2/authorize"
        self.token_uri: str = "/oauth2/token"
        self.userinfo_uri: str = "/oauth2/userinfo"
        self.logout_uri: str = "/oauth2/logout"
        self.finish_logout_uri: str = "/oauth2/logout/complete"
        self.consent_uri: str = "/oauth2/consent"
        self.revoke_uri: str = "/oauth2/revoke"
        self.grants_uri: str = "/api/v1/oauth2/grants"
        # FEAT-094 new URIs
        self.introspect_uri: str = "/oauth2/introspect"
        self.device_authorization_uri: str = "/oauth2/device_authorization"
        self.device_uri: str = "/oauth2/device"
        # FEAT-095 TASK-039: discovery documents (RFC 8414 / RFC 9728).
        self.as_metadata_uri: str = WELL_KNOWN_AS_PATH
        self.prm_metadata_uri: str = WELL_KNOWN_PRM_PATH
        # FEAT-095 TASK-040: Dynamic Client Registration (RFC 7591).
        self.register_uri: str = "/oauth2/register"
        # FEAT-095 TASK-043: JWK Set (asymmetric verification keys).
        self.jwks_uri: str = "/oauth2/jwks"
        # FEAT-095 TASK-041: flow store for parked authorize requests
        # (built lazily — see the flow_store property).
        self._flow_store = None
        self.login_failed_uri = AUTH_LOGIN_FAILED_URI
        self.logout_redirect_uri = AUTH_LOGOUT_REDIRECT_URI or "/oauth2/logout/complete"
        self.redirect_uri = None
        self.client_storage = None
        self.code_storage = None
        self.refresh_token_storage = None
        self.grant_storage = None
        self.access_token_storage = None
        self.device_code_storage = None
        # FEAT-095 TASK-042: per-client access gate storage.
        self.client_access_storage = None
        # Parsed once: trusted reverse proxies whose X-Forwarded-For we honour.
        self._trusted_proxies = parse_proxies(ALLOWED_IP_TRUSTED_PROXIES)
        # FEAT-095 TASK-039: in-process cache of the built discovery documents,
        # keyed by issuer (a deployment can legitimately serve several hosts).
        self._metadata_cache: dict = {}
        # FEAT-142: validated once at setup; empty disables foreign introspection.
        self._introspection_resources: dict[str, tuple[int, str]] = _introspection_registry(
            OAUTH_INTROSPECTION_RESOURCES
        )

    def configure(self, app):
        router = app.router
        router.add_route("*", self.authorize_uri, self.authorize, name="nav_oauth2_authorize")
        router.add_route("*", "/oauth2/authorize/", self.authorize, name="nav_oauth2_authorize_alt")
        app[AUTH_EXCLUDE_LIST_KEY].append(self.authorize_uri)
        app[AUTH_EXCLUDE_LIST_KEY].append("/oauth2/authorize/")

        router.add_route("*", self.login_uri, self.auth_login, name="nav_oauth2_login")
        app[AUTH_EXCLUDE_LIST_KEY].append(self.login_uri)
        # FEAT-106 review fix #1 (M6): second-factor step of the OAuth2 password form.
        router.add_route("POST", f"{self.login_uri}/mfa", self.auth_login_mfa, name="nav_oauth2_login_mfa")
        app[AUTH_EXCLUDE_LIST_KEY].append(f"{self.login_uri}/mfa")

        router.add_route("*", self.consent_uri, self.consent, name="nav_oauth2_consent")

        router.add_route("POST", self.token_uri, self.token_request, name="nav_oauth2_token_request")
        app[AUTH_EXCLUDE_LIST_KEY].append(self.token_uri)

        router.add_route("GET", self.userinfo_uri, self.userinfo, name="nav_oauth2_userinfo")
        router.add_route("GET", self.logout_uri, self.logout, name="nav_oauth2_api_logout")
        router.add_route(
            "GET",
            self.logout_redirect_uri,
            self.finish_logout,
            name="nav_oauth2_complete_logout",
        )
        app[AUTH_EXCLUDE_LIST_KEY].append(self.logout_redirect_uri)

        # RFC 7009 revocation
        router.add_route("POST", self.revoke_uri, self.revoke, name="nav_oauth2_revoke")
        app[AUTH_EXCLUDE_LIST_KEY].append(self.revoke_uri)

        # Grants API
        router.add_route("GET", self.grants_uri, self.list_grants, name="nav_oauth2_grants_list")
        router.add_route(
            "DELETE",
            f"{self.grants_uri}/{{client_id}}",
            self.revoke_grant,
            name="nav_oauth2_grants_revoke",
        )

        # FEAT-094: Token Introspection (RFC 7662) — TASK-033
        router.add_route("POST", self.introspect_uri, self.introspect, name="nav_oauth2_introspect")
        app[AUTH_EXCLUDE_LIST_KEY].append(self.introspect_uri)

        # FEAT-094: Device Authorization Grant (RFC 8628) — TASK-034/035
        router.add_route(
            "POST",
            self.device_authorization_uri,
            self.device_authorization,
            name="nav_oauth2_device_authorization",
        )
        app[AUTH_EXCLUDE_LIST_KEY].append(self.device_authorization_uri)

        router.add_route("*", self.device_uri, self.device_verification, name="nav_oauth2_device")
        app[AUTH_EXCLUDE_LIST_KEY].append(self.device_uri)

        # FEAT-095 TASK-039: discovery documents (RFC 8414 + RFC 9728).
        # RFC 8414 §3 requires the AS metadata at the ORIGIN ROOT; the aliases
        # under the AS path exist for deployments mounted behind a prefix.
        for path, handler, name in (
            (self.as_metadata_uri, self.as_metadata, "nav_oauth2_as_metadata"),
            (self.prm_metadata_uri, self.protected_resource_metadata, "nav_oauth2_prm_metadata"),
            (f"/oauth2{self.as_metadata_uri}", self.as_metadata, "nav_oauth2_as_metadata_alias"),
            (f"/oauth2{self.prm_metadata_uri}", self.protected_resource_metadata, "nav_oauth2_prm_metadata_alias"),
        ):
            router.add_route("GET", path, handler, name=name)
            app[AUTH_EXCLUDE_LIST_KEY].append(path)

        # FEAT-095 TASK-040: Dynamic Client Registration (RFC 7591).
        # Anonymous by design (D1) — the endpoint must bypass auth entirely.
        router.add_route("POST", self.register_uri, self.register, name="nav_oauth2_register")
        app[AUTH_EXCLUDE_LIST_KEY].append(self.register_uri)

        # FEAT-095 TASK-043: JWK Set — public verification keys, unauthenticated
        # (a resource server must be able to fetch it before it holds a token).
        router.add_route("GET", self.jwks_uri, self.jwks, name="nav_oauth2_jwks")
        app[AUTH_EXCLUDE_LIST_KEY].append(self.jwks_uri)

        super(Oauth2Provider, self).configure(app)

    async def on_startup(self, app: web.Application):
        """Used to initialize Backend requirements."""
        if AUTH_MISSING_ACCOUNT == "create":
            self._user_model = self._idp.user_model
        else:
            self._user_model = None
        if self._success_callbacks:
            self.get_successful_callbacks()

        storage_type = config.get("OAUTH2_CLIENT_STORAGE", fallback="postgres")
        if storage_type == "redis":
            self.client_storage = RedisClientStorage(REDIS_URL)
        elif storage_type == "memory":
            self.client_storage = MemoryClientStorage()
        else:
            self.client_storage = PostgresClientStorage()

        self.code_storage = AuthorizationCodeStorage(REDIS_URL)
        self.refresh_token_storage = get_refresh_token_storage(storage_type, REDIS_URL)
        self.grant_storage = get_grant_storage(storage_type, REDIS_URL)
        self.access_token_storage = get_access_token_storage(storage_type, REDIS_URL)
        app["oauth2_access_token_storage"] = self.access_token_storage
        # FEAT-094: device code storage
        self.device_code_storage = get_device_code_storage(storage_type, REDIS_URL)
        # FEAT-095 TASK-042: per-client access gate storage.
        self.client_access_storage = get_client_access_storage(storage_type, REDIS_URL)
        app["oauth2_client_access_storage"] = self.client_access_storage
        # Failed-login counter and lock for the login form; same Redis keys as BasicAuth.
        self._login_guard = LoginAttemptGuard()
        self._require_code_reuse_support()

    def _require_code_reuse_support(self) -> None:
        """Refuse to start with stores that cannot attribute and revoke a reused code.

        A subclass that replaces a store after ``super().on_startup()`` must call this again.

        Raises:
            ConfigError: A configured store lacks a required operation.
        """
        required = (
            (self.code_storage, ("get_receipt", "consume_with_receipt")),
            (self.refresh_token_storage, ("get_token", "save_token", "revoke_token", "revoke_chain")),
            (self.access_token_storage, ("save_grant_token", "revoke_code_family", "bind_reuse_stores")),
        )
        for storage, names in required:
            missing = [name for name in names if not callable(getattr(storage, name, None))]
            if missing:
                raise ConfigError(f"{type(storage).__name__} lacks {', '.join(missing)} (code reuse, RFC 6749 4.1.2)")

        self.access_token_storage.bind_reuse_stores(self.code_storage, self.refresh_token_storage)
        self._reuse_stores = (self.code_storage, self.refresh_token_storage, self.access_token_storage)

    def _check_reuse_stores(self) -> None:
        """A provider swapping stores after startup must bind them again before issuing grants."""
        configured = getattr(self, "_reuse_stores", None)
        current = (self.code_storage, self.refresh_token_storage, self.access_token_storage)
        if configured and any(new is not old for new, old in zip(current, configured)):
            raise RuntimeError("OAuth2 code reuse stores changed after startup")

    async def on_cleanup(self, app: web.Application):
        """Close every Redis-backed storage and the lazily built flow-store pool.

        Several of these storages are selectable at runtime
        (``OAUTH2_CLIENT_STORAGE=memory|postgres|redis``) and only the
        Redis-backed implementations expose a ``.redis`` attribute, so each
        is guarded with ``getattr(storage, "redis", None)`` before closing.
        A failure closing one storage's connection is logged and does not
        prevent the others from being closed (mirrors the pattern in
        ``BasicAuth.on_cleanup``, ``navigator_auth/backends/basic.py``).
        """
        for attr in (
            "client_storage",
            "code_storage",
            "refresh_token_storage",
            "grant_storage",
            "access_token_storage",
            "device_code_storage",
            "client_access_storage",
        ):
            storage = getattr(self, attr, None)
            redis_conn = getattr(storage, "redis", None)
            if redis_conn is None:
                continue
            try:
                await redis_conn.aclose()
            except Exception as ex:  # pylint: disable=W0703
                self.logger.warning(f"Oauth2Provider: error closing {attr} Redis connection: {ex}")
        flow_store = getattr(self, "_flow_store", None)
        if flow_store is not None:
            pool = getattr(flow_store, "_pool", None)
            try:
                if pool is not None:
                    await pool.disconnect()
            except Exception as ex:  # pylint: disable=W0703
                self.logger.warning(f"Oauth2Provider: error closing the flow store pool: {ex}")
            self._flow_store = None
        guard = getattr(self, "_login_guard", None)
        if guard is not None:
            try:
                await guard.close()
            except Exception as ex:  # pylint: disable=W0703
                self.logger.warning(f"Oauth2Provider: error closing the login guard: {type(ex).__name__}")

    def get_successful_callbacks(self) -> list[Awaitable]:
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

    def issuer_url(self, request: web.Request = None) -> str:
        """Canonical issuer for this AS (FEAT-095 TASK-038).

        Thin delegation to the module-level :func:`issuer_url` helper so every
        FEAT-095 surface (discovery, DCR, JWKS, challenges) shares one
        definition of "who this authorization server is".
        """
        return issuer_url(request)

    def get_domain(self, request: web.Request) -> str:
        uri = urlparse(str(request.url))
        domain_url = f"{PREFERRED_AUTH_SCHEME}://{uri.netloc}"
        return domain_url

    def prepare_url(self, url: str, params: dict = None) -> str:
        if not params:
            return url
        parsed = urlparse(url)
        query = "&".join(part for part in (parsed.query, urlencode(params)) if part)
        return urlunparse(parsed._replace(query=query))

    def redirect(self, uri: str, location: bool = False):
        self.logger.debug(f"Redirect URI: {uri}")
        if location is True:
            raise web.HTTPFound(location=uri)
        raise web.HTTPFound(uri)

    def _error_response(self, error: str, description: str, status: int = 400):
        """Return a JSON error response following RFC 6749."""
        return JSONResponse(
            {"error": error, "error_description": description},
            status=status,
        )

    def _owner_store_unavailable(self) -> web.StreamResponse:
        """Generic 503 for an identity-store outage (FEAT-108 D6) — no database detail."""
        return self._error_response("server_error", "The identity service is temporarily unavailable.", status=503)

    def _redirect_to_login(self, request: web.Request, data: dict) -> NoReturn:
        """Raise HTTPFound to nav_oauth2_login carrying the authorization request (FEAT-108).

        Extracted from ``authorize``'s no-session branch so the no-session and the
        unknown-owner paths share it. The session is never invalidated here (D3).
        """
        location = request.app.router["nav_oauth2_login"].url_for()
        payload = {"action_url": str(location), **data}
        url = location.with_query(**payload)
        self.redirect(url, location=True)

    async def _resolve_resource_owner(self, user_id: Any) -> Any:
        """Return the IdP user for ``user_id`` (FEAT-108).

        Raises:
            UserNotFound: the IdP raised UserNotFound or a datamodel ValidationError.
            FailedAuth: ``user_is_active(user)`` is False (D4).
            IdentityStoreUnavailable: the store failed, or the IdP raised anything else.
        """
        try:
            user = await self._idp.user_from_id(user_id)
        except (UserNotFound, ValidationError) as exc:
            raise UserNotFound("Unknown resource owner.") from exc
        except IdentityStoreUnavailable:
            raise
        except Exception as exc:  # pylint: disable=W0703
            # Class name only: a store exception string can carry DSN fragments.
            self.logger.error(f"Oauth2: resource-owner lookup failed for user_id={user_id}: {type(exc).__name__}")
            raise IdentityStoreUnavailable() from exc
        if user is None:
            # A custom IdP may return None instead of raising; user_is_active(None)
            # is True, so without this a missing owner would pass (fail-open).
            raise UserNotFound("Unknown resource owner.")
        if not user_is_active(user):
            raise FailedAuth("Disabled resource owner.")
        return user

    async def get_payload(self, request):
        ctype = request.content_type
        if request.method == "POST":
            if ctype in (
                "multipart/mixed",
                "multipart/form-data",
                "application/x-www-form-urlencoded",
            ):
                data = await request.post()
            elif ctype == "application/json":
                try:
                    data = await request.json()
                except Exception:
                    self.logger.error("Oauth2: Error getting JSON data from request")
                    data = {}
            else:
                data = {}
        else:
            data = request.query.copy()
        return data

    async def check_session(self, request):
        """Return the jsonpickle-encoded user string from the session, or None."""
        try:
            session = request.get("session")
            if not session:
                try:
                    session = await get_session(request, None, new=False, ignore_cookie=False)
                except Exception:
                    pass
            if session and "user" in session:
                return session["user"]
        except Exception as e:
            self.logger.warning(f"Error checking session: {e}")
        return None

    def _decode_session_user(self, encoded_user) -> Optional[OauthUser]:
        """Rebuild the resource owner from the session user blob.

        The blob is treated as **untrusted data**, never as a pickle. It is
        parsed with :func:`json.loads` and the resource owner is rebuilt
        field-by-field; it is deliberately *not* handed to
        ``jsonpickle.decode``, which reconstructs whatever class the document
        names and honours ``py/reduce`` — turning any tampered or
        attacker-planted session into arbitrary code execution. (jsonpickle's
        ``safe=True`` does **not** close that hole: it still executes
        ``py/reduce`` payloads.)

        Blobs written by :meth:`_create_user_session` carry jsonpickle's
        ``py/object``/``__dict__`` envelope; the fields are read straight out
        of it without importing or instantiating anything it names.

        Returns:
            The resource owner as an :class:`OauthUser`, or ``None`` when the
            blob is unparseable or carries no usable ``user_id``.
        """
        if encoded_user is None:
            return None
        payload = encoded_user
        if isinstance(payload, (bytes, bytearray)):
            try:
                payload = payload.decode("utf-8")
            except UnicodeDecodeError as e:
                self.logger.warning(f"Could not decode session user: {e}")
                return None
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except (ValueError, TypeError) as e:
                self.logger.warning(f"Could not decode session user: {e}")
                return None
        if not isinstance(payload, dict):
            self.logger.warning("Session user is not a JSON object; ignoring.")
            return None
        # jsonpickle envelope: the real attributes live under "__dict__",
        # alongside a "py/object" class name that is read as text and ignored.
        fields = payload.get("__dict__", payload)
        if not isinstance(fields, dict):
            self.logger.warning("Session user has no readable attributes.")
            return None

        try:
            user_id = int(fields["user_id"])
        except (KeyError, TypeError, ValueError):
            self.logger.warning("Session user carries no usable user_id.")
            return None

        def _text(*names: str) -> str:
            """First non-empty string among ``names``, else an empty string."""
            for name in names:
                value = fields.get(name)
                if isinstance(value, str) and value:
                    return value
            return ""

        email = fields.get("email")
        try:
            return OauthUser(
                user_id=user_id,
                username=_text("username"),
                given_name=_text("first_name", "given_name"),
                family_name=_text("last_name", "family_name"),
                email=email if isinstance(email, str) else None,
            )
        except (ValidationError, TypeError, ValueError) as e:
            self.logger.warning(f"Could not rebuild session user: {e}")
            return None

    # ------------------------------------------------------------------
    # Session binding
    # ------------------------------------------------------------------
    #
    # navigator-auth resolves the current user from a *server-side session*:
    # ``AuthHandler.auth_middleware`` decodes the bearer JWT and then loads the
    # session it points at, and ``@user_session()`` reads the user out of that
    # session. An OAuth2 access token therefore has to be bound to a session,
    # exactly like the token BasicAuth mints in ``remember()``; otherwise every
    # request carrying a perfectly valid 3LO token is rejected because no
    # session can be resolved from its claims.

    def _session_storage(self, request: web.Request):
        """Return the configured session storage (or None when unavailable)."""
        storage = request.get(SESSION_STORAGE)
        if storage is not None:
            return storage
        try:
            return request.app["auth"].session.storage
        except (KeyError, AttributeError, TypeError):
            return None

    async def _create_user_session(
        self,
        request: web.Request,
        user: Any,
        response: web.StreamResponse = None,
        extra: Optional[dict] = None,
    ):
        """Create (or refresh) the server-side session for a resource owner.

        ``extra`` is ``None`` for 2FA-off and token-endpoint sessions (pre-FEAT-106
        behaviour); a dict additionally records a browser authentication event that
        carries the login's assurance, never stored in the shared session data.

        The session is keyed by the user's identity, so the interactive login
        and any token minted for that same user share one session — the same
        one-session-per-user model the other backends use.

        Args:
            request: the current request.
            user: the authenticated user object.
            response: when given, the session cookie is written on it (needed
                for the browser leg: ``/oauth2/login`` -> ``/oauth2/authorize``).

        Returns:
            The ``SessionData`` object, or None when no storage is configured.
        """
        storage = self._session_storage(request)
        if storage is None:
            self.logger.error("Oauth2: no session storage configured.")
            return None
        try:
            identity = user[self.username_attribute]
        except (KeyError, TypeError):
            identity = getattr(user, self.username_attribute, None)
        if not identity:
            self.logger.error("Oauth2: cannot resolve the user identity for a session.")
            return None
        identity = str(identity)
        try:
            user.is_authenticated = True
        except (AttributeError, TypeError):
            pass
        # Resolve the session purely from the identity: a stale session id left
        # on the request (e.g. a cookie from another user) must not be reused.
        for key in (SESSION_ID, SESSION_OBJECT, SESSION_REQUEST_KEY):
            request.pop(key, None)
        request[self.session_key_property] = identity
        session_data = {
            self.session_key_property: identity,
        }
        # ``user`` is a stored account resolved by the caller: only its own
        # positive integer id marks the session as locally resolved.
        if isinstance(user, dict):
            owner_id = user.get(self.userid_attribute)
        else:
            try:
                owner_id = user[self.userid_attribute]
            except (KeyError, TypeError, AttributeError):
                owner_id = getattr(user, self.userid_attribute, None)
        if type(owner_id) is int and owner_id > 0:
            for key, value in (("user_id", owner_id), ("local_user_resolved", True)):
                session_data[key] = value
                if isinstance(user, dict):
                    user[key] = value
                try:
                    setattr(user, key, value)
                except (AttributeError, TypeError, ValueError):
                    pass
        session_data["user"] = jsonpickle.encode(user)
        mark_verified_login(session_data, identity, user)
        try:
            session = await storage.new_session(request, session_data, response=response)
        except TypeError:
            # storages whose new_session() has no ``response`` argument.
            session = await storage.new_session(request, session_data)
        if not session:
            self.logger.error("Oauth2: unable to create the User session.")
            return None
        if extra is not None:
            await self._issue_auth_event(request, response, session, user, extra)
        return session

    async def _issue_auth_event(
        self,
        request: web.Request,
        response: Optional[web.StreamResponse],
        session: Any,
        user: Any,
        extra: dict,
    ) -> None:
        """Record one browser authentication event and bind it to the browser.

        Args:
            request: The login request.
            response: The redirect carrying the session cookie; receives the event cookie.
            session: The ``SessionData`` just created for ``user``.
            user: The authenticated resource owner.
            extra: ``{"auth_method": ..., "mfa"?: True, "amr"?: [...]}`` from the gate adapter.

        Raises:
            web.HTTPServiceUnavailable: the event could not be stored (fail closed).
        """
        handle = secrets.token_urlsafe(32)
        if isinstance(user, dict):
            raw_uid = user.get(self.userid_attribute)
        else:
            try:
                raw_uid = user[self.userid_attribute]
            except (KeyError, TypeError, AttributeError):
                raw_uid = getattr(user, self.userid_attribute, None)
        try:
            user_id = int(raw_uid)
        except (TypeError, ValueError) as err:
            self.logger.error("Oauth2: cannot resolve the user id for the login event")
            raise web.HTTPServiceUnavailable(reason="Auth: login temporarily unavailable.") from err
        record = {
            "user_id": user_id,
            "session_id": session.session_id,
            "mfa": bool(extra.get("mfa", False)),
            "amr": list(extra["amr"]) if extra.get("amr") else None,
            "auth_method": extra.get("auth_method", "oauth2"),
            "issued_at": int(datetime.now(timezone.utc).timestamp()),
        }
        ttl = int(SESSION_TIMEOUT)
        key = OAUTH2_EVENT_KEY_PREFIX + hashlib.sha256(handle.encode("utf-8")).hexdigest()
        try:
            await self.flow_store.set(key, record, ttl=ttl)
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"Oauth2: cannot record the login event: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Auth: login temporarily unavailable.") from err
        if response is not None:
            response.set_cookie(
                OAUTH2_EVENT_COOKIE,
                handle,
                max_age=ttl,
                httponly=True,
                samesite="Lax",
                secure=(PREFERRED_AUTH_SCHEME == "https"),
                path="/oauth2",
            )

    async def _load_auth_event(self, request: web.Request) -> Optional[dict]:
        """Return the raw event record named by the browser's event cookie, if any.

        Load only: TASK-186 validates it against the current session. ``None`` when
        the cookie is missing, unknown, expired or unreadable.
        """
        handle = request.cookies.get(OAUTH2_EVENT_COOKIE)
        if not handle:
            return None
        key = OAUTH2_EVENT_KEY_PREFIX + hashlib.sha256(handle.encode("utf-8")).hexdigest()
        try:
            record = await self.flow_store.get(key)
        except Exception as err:  # pylint: disable=W0703
            self.logger.warning(f"Oauth2: cannot read the login event: {type(err).__name__}")
            return None
        return record if isinstance(record, dict) else None

    async def _token_session_claims(
        self,
        request: web.Request,
        user_id: int,
        *,
        conn: Any = None,
        user: Any = None,
    ) -> dict:
        """Bind a freshly issued access token to a session.

        Returns the extra JWT claims (``id``, ``session_id``, ``username``)
        that let ``auth_middleware`` resolve the session — and therefore the
        user — from the bearer token alone. Returns an empty dict when a
        session cannot be created. An unresolvable owner raises so grants can
        fail closed without consuming state during an identity-store outage.

        Args:
            request: The token request.
            user_id: The resource owner's id.
            conn: The per-user lock connection, when the caller holds it.
            user: An owner the caller already resolved with
                ``_resolve_resource_owner``; skips the second lookup.

        Returns:
            dict: The session-binding claims, or ``{}`` without a session.
        """

        # FEAT-108: an unresolvable or disabled owner must not get a token.
        # UserNotFound, FailedAuth and IdentityStoreUnavailable propagate to
        # the grant handler, which maps each outcome without leaking details.
        if user is None:
            user = await self._resolve_resource_owner(user_id)
        session = await self._create_user_session(request, user)
        if not session:
            return {}
        identity = str(user[self.username_attribute])
        return {
            self.session_key_property: identity,
            self.session_id_property: session.session_id,
            self.username_attribute: identity,
        }

    async def _session_auth_context(self, request: web.Request) -> dict:
        """Return the second-factor assurance of the validated browser event.

        The event must belong to the current browser session and its user. The
        identity-shared session is never consulted for assurance, so a later
        login elsewhere cannot upgrade an older event.

        Returns:
            ``{"mfa": True, "amr": [...]}`` for an MFA event, or an empty
            dictionary when 2FA is disabled or no event is present.

        Raises:
            InvalidAuth: If a present event is malformed or bound to another
                session or user.
        """
        if not auth_conf.AUTH_BASIC_2FA_ENABLED:
            return {}

        record = await self._load_auth_event(request)
        if record is None:
            # Passkey and upstream-IdP sessions do not issue OAuth2 events.
            return {}

        try:
            session = await get_session(request, None, new=False, ignore_cookie=False)
            user = self._decode_session_user(session.get("user") if session else None)
            if session is None or user is None:
                raise ValueError("session user unavailable")
            if not hmac.compare_digest(str(record.get("session_id")), str(session.session_id)):
                raise ValueError("session binding mismatch")
            if not hmac.compare_digest(str(record.get("user_id")), str(user.user_id)):
                raise ValueError("user binding mismatch")
        except Exception as err:  # pylint: disable=W0703
            self.logger.warning(f"Oauth2: invalid login event binding: {type(err).__name__}")
            raise InvalidAuth("Oauth2: login required.", status=401) from err

        if not record.get("mfa"):
            return {}
        amr = record.get("amr")
        if not isinstance(amr, list) or not amr or not all(isinstance(value, str) for value in amr):
            raise InvalidAuth("Oauth2: invalid login event.", status=401)
        return {"mfa": True, "amr": list(amr)}

    def _auth_pool(self, request: web.Request) -> Any:
        """Return the configured auth database pool, failing closed when absent."""
        app = getattr(request, "app", None)
        pool = app.get("authdb") if app is not None else None
        if pool is None:
            raise SecurityStateError("authdb is not configured")
        return pool

    @asynccontextmanager
    async def _user_generation(self, request: web.Request, user_id: int) -> AsyncIterator[tuple[Any, int]]:
        """Hold the per-user lock and yield its connection and generation."""
        async with advisory_user_lock(self._auth_pool(request), int(user_id)) as conn:
            yield conn, await current_generation(conn, int(user_id))

    @asynccontextmanager
    async def _generation_scope(self, request: web.Request, user_id: int, held: Optional[int]) -> AsyncIterator[int]:
        """Yield the generation the caller holds under the user lock, or lock and read it."""
        if held is not None:
            yield held
            return
        async with self._user_generation(request, user_id) as (_conn, generation):
            yield generation

    async def _generation_ok(self, request: web.Request, user_id: int, presented: int) -> bool:
        """Return whether a presented generation matches the authoritative value."""
        return await generation_matches(self._auth_pool(request), int(user_id), int(presented))

    async def validate_client(self, client_id, redirect_uri=None, request=None):
        """Fetch client by public uid; optionally validate redirect_uri (exact match)."""
        client = await self.client_storage.get_client(client_id, request=request)
        if not client:
            return None
        if redirect_uri:
            # B3: exact match against allow-list
            if redirect_uri not in client.redirect_uris:
                return None
        return client

    # ------------------------------------------------------------------
    # Discovery documents (FEAT-095 TASK-039, RFC 8414 + RFC 9728)
    # ------------------------------------------------------------------

    def _dcr_enabled(self) -> bool:
        """True when Dynamic Client Registration is offered by this deployment."""
        return str(OAUTH_DCR_POLICY).lower() != "disabled"

    def _jwks_enabled(self) -> bool:
        """True when a signing-key registry is configured.

        Read from configuration only: the ``jwks_uri`` must never be advertised
        without keys behind it, and this must not create a code dependency on
        the (independently shippable) JWKS module.
        """
        return bool(OAUTH_JWT_KEYS)

    def _build_metadata_documents(self, issuer: str) -> dict:
        """Build (and memoise) both discovery documents for one issuer.

        The cache is **bounded**.  When ``AUTH_ISSUER_URL`` is unset the issuer
        is derived from the request's ``Host`` / ``X-Forwarded-Host``, so the
        key is attacker-controlled on an unauthenticated endpoint; an unbounded
        dict would grow without limit under a flood of distinct Host values.
        Deployments that set ``AUTH_ISSUER_URL`` (recommended) only ever
        occupy a single slot.
        """
        cached = self._metadata_cache.get(issuer)
        if cached is not None:
            return cached
        if len(self._metadata_cache) >= METADATA_CACHE_MAX_ENTRIES:
            # Simple FIFO eviction: this is a memo of cheap pure builders, so
            # the only property that matters is that it cannot grow unbounded.
            self._metadata_cache.pop(next(iter(self._metadata_cache)), None)
        documents = {
            "as": build_as_metadata(
                issuer,
                dcr_enabled=self._dcr_enabled(),
                jwks=self._jwks_enabled(),
                grant_types=DEFAULT_GRANT_TYPES_SUPPORTED,
                scopes=OAUTH_SCOPES,
            ),
            "prm": build_protected_resource_metadata(
                resource=issuer,
                auth_servers=[issuer],
                scopes=OAUTH_SCOPES,
            ),
        }
        if not OAUTH_ALLOW_PUBLIC_CLIENTS:
            for endpoint in ("token", "revocation"):
                key = f"{endpoint}_endpoint_auth_methods_supported"
                documents["as"][key] = [m for m in documents["as"][key] if m != "none"]
        self._metadata_cache[issuer] = documents
        return documents

    def _metadata_response(self, document: dict) -> web.Response:
        """Serve a discovery document (public, cacheable, JSON)."""
        return JSONResponse(
            document,
            status=200,
            headers={
                "Cache-Control": "public, max-age=3600",
                "Access-Control-Allow-Origin": "*",
            },
        )

    async def as_metadata(self, request: web.Request):
        """GET /.well-known/oauth-authorization-server — RFC 8414 §3.

        Unauthenticated (the path is in the exclude list) and served from an
        in-process cache, so it stays far inside Claude's 10 s discovery budget.
        """
        issuer = self.issuer_url(request)
        return self._metadata_response(self._build_metadata_documents(issuer)["as"])

    async def protected_resource_metadata(self, request: web.Request):
        """GET /.well-known/oauth-protected-resource — RFC 9728.

        Describes *this* deployment as a protected resource.  External resource
        servers (ai-parrot MCP mounts, spec D6) serve their own document using
        :func:`~.metadata.build_protected_resource_metadata` directly.
        """
        issuer = self.issuer_url(request)
        return self._metadata_response(self._build_metadata_documents(issuer)["prm"])

    # ------------------------------------------------------------------
    # OAuth 2.1 / Claude conformance (FEAT-095 TASK-044, decision D5)
    # ------------------------------------------------------------------

    @staticmethod
    def _has_duplicates(data: Mapping) -> bool:
        """Check aiohttp multidicts before any conversion to dict."""
        return len(data) != len(set(data))

    def _merge_basic_auth(self, request: web.Request, payload: Mapping) -> dict | web.Response:
        """Validate one credential source, preserving raw Basic secret compatibility."""
        if not isinstance(payload, Mapping) or self._has_duplicates(payload):
            return self._error_response("invalid_request", "Expected unique form parameters.")
        headers = getattr(request, "headers", {})
        merged = dict(payload)
        if any(not isinstance(merged.get(name, ""), str) for name in ("client_id", "client_secret")):
            return self._error_response("invalid_request", "Expected string client credentials.")
        if not isinstance(headers, Mapping) or "Authorization" not in headers:
            return merged
        if hasattr(headers, "getall") and len(headers.getall("Authorization")) != 1:
            return self._error_response("invalid_request", "Multiple Authorization headers.")
        if "client_secret" in merged:
            return self._error_response("invalid_request", "Use only one client authentication method.")
        scheme, _, credentials = headers["Authorization"].partition(" ")
        if scheme.lower() != "basic":
            return self._invalid_client(request, "Unsupported client authentication method.")
        try:
            decoded = base64.b64decode(credentials.strip(), validate=True).decode("utf-8")
            client_id, secret = decoded.split(":", 1)
            client_id = unquote_plus(client_id, errors="strict")
        except ValueError:
            return self._invalid_client(request, "Invalid Basic credentials.")
        if not client_id:
            return self._invalid_client(request, "Missing client identifier.")
        if "client_id" in merged and merged["client_id"] != client_id:
            return self._error_response("invalid_request", "Conflicting client identifiers.")
        merged.update(client_id=client_id, client_secret=secret)
        alternate = unquote_plus(secret)
        if alternate != secret:
            merged[BASIC_SECRET_ALT_KEY] = alternate
        return merged

    @staticmethod
    def _secret_matches(stored: str, payload: dict) -> bool:
        """Constant-time client_secret check accepting both Basic encodings.

        Compares against the value as presented and, when the credentials
        arrived via HTTP Basic and were percent-encoded, against the decoded
        form too.  Every candidate is always compared so the work done does
        not depend on which one matches.
        """
        stored = stored or ""
        candidates = [payload.get("client_secret", "") or ""]
        alternate = payload.get(BASIC_SECRET_ALT_KEY)
        if alternate:
            candidates.append(alternate)
        matched = False
        for candidate in candidates:
            if hmac.compare_digest(stored.encode("utf-8"), str(candidate).encode("utf-8")):
                matched = True
        # A client with no stored secret has nothing to authenticate with: an
        # empty secret must never match an empty (or absent) presented one.
        return matched and bool(stored)

    # ------------------------------------------------------------------
    # Client type, client authentication, grant and scope policy
    # (RFC 6749 §2.1, §2.3, §3.2.1, §3.3, §4.4, §5.2)
    # ------------------------------------------------------------------

    @staticmethod
    def _is_public_client(client) -> bool:
        """Whether the client is registered as public (RFC 6749 §2.1).

        Anything that is not explicitly ``public`` is treated as confidential,
        so an unknown or malformed ``client_type`` fails closed.
        """
        return str(getattr(client, "client_type", "") or "").strip().lower() == "public"

    def _public_client_refused(self, client) -> Optional[web.Response]:
        """Refuse a public client when ``OAUTH_ALLOW_PUBLIC_CLIENTS`` is off.

        Returns:
            The ``unauthorized_client`` response to send, or ``None``.
        """
        if OAUTH_ALLOW_PUBLIC_CLIENTS or not self._is_public_client(client):
            return None
        return self._error_response("unauthorized_client", "Public clients are disabled on this server.")

    def _client_type_claim(self, client) -> str:
        """Value of the ``client_type`` claim of a token issued to ``client``."""
        return "public" if self._is_public_client(client) else "confidential"

    @staticmethod
    def _client_allows_grant(client, grant_type: str) -> bool:
        """Whether ``grant_type`` is registered for the client.

        Legacy static clients without grants get the local compatibility
        default (``DEFAULT_CLIENT_GRANT_TYPES``); ``client_credentials`` and
        the device grant therefore always need an explicit registration.
        """
        registered = [g for g in (getattr(client, "allowed_grant_types", None) or []) if g]
        if getattr(client, "registration_source", None) == "dcr":
            return grant_type != "client_credentials" and grant_type in registered
        return grant_type in (registered or DEFAULT_CLIENT_GRANT_TYPES)

    def _unauthorized_client(self, grant_type: str) -> web.Response:
        """RFC 6749 §5.2 ``unauthorized_client`` for a grant the client may not use."""
        return self._error_response(
            "unauthorized_client",
            f"This client is not authorized to use the '{grant_type}' grant type.",
        )

    def _invalid_client(self, request, description: str) -> web.Response:
        """RFC 6749 §5.2 ``invalid_client``.

        Answers 401 with ``WWW-Authenticate`` when the client authenticated
        through the ``Authorization`` header, as the RFC requires; 400 otherwise.
        """
        header = getattr(request, "headers", None)
        authorization = header.get("Authorization", "") if isinstance(header, Mapping) else ""
        if isinstance(authorization, str) and authorization:
            return JSONResponse(
                {"error": "invalid_client", "error_description": description},
                status=401,
                headers={"WWW-Authenticate": 'Basic realm="oauth2"'},
            )
        return self._error_response("invalid_client", description)

    def _authenticate_client(self, client, payload: dict, request) -> Optional[web.Response]:
        """Authenticate the client at the token endpoint (RFC 6749 §3.2.1).

        A public client has no credentials and is only identified.  Every
        other client must present the secret it was registered with; one with
        no stored secret cannot authenticate at all.

        Returns:
            The error response to send, or ``None`` when the client is accepted.
        """
        if self._is_public_client(client):
            return None
        if not self._secret_matches(client.client_secret or "", payload):
            return self._invalid_client(request, "Invalid client_secret.")
        return None

    @staticmethod
    def _registered_scopes(client) -> list:
        """The scopes registered for the client, as a list."""
        raw = getattr(client, "default_scopes", None) or []
        if isinstance(raw, str):
            raw = raw.split()
        return [s for s in raw if s]

    def _validate_scopes(self, client, scopes: list) -> Optional[web.Response]:
        """Check requested scopes against the client and the scope registry.

        Every scope must be registered for the client (RFC 6749 §3.3); a
        client with no registered scope may only use ``default``.  When the
        ``OAUTH_SCOPES`` registry is configured the scopes must be known to it.

        Returns:
            The ``invalid_scope`` response to send, or ``None`` when valid.
        """
        allowed = self._registered_scopes(client) or ["default"]
        if getattr(client, "registration_source", None) == "dcr":
            allowed = [s for s in allowed if s in OAUTH_DCR_ALLOWED_SCOPES]
        invalid_scopes = [s for s in scopes if s not in allowed]
        if invalid_scopes:
            return self._error_response(
                "invalid_scope",
                f"Scope(s) not allowed: {', '.join(invalid_scopes)}",
            )
        if OAUTH_SCOPES:
            unknown_scopes = [s for s in scopes if s not in OAUTH_SCOPES]
            if unknown_scopes:
                return self._error_response(
                    "invalid_scope",
                    f"Unknown scope(s): {', '.join(unknown_scopes)}",
                )
        return None

    def _validate_state(self, data) -> Optional[web.Response]:
        """Check the ``state`` of an authorization request.

        ``state`` must be made of printable ASCII (RFC 6749 Appendix A.5).  A
        request that carries no PKCE challenge has no other CSRF protection,
        so with ``OAUTH_REQUIRE_STATE`` it must carry a ``state`` (RFC 6749
        §10.12, RFC 9700 §2.1).

        Returns:
            The ``invalid_request`` response to send, or ``None`` when valid.
        """
        state = data.get("state") or ""
        if not isinstance(state, str) or not _STATE_PATTERN.fullmatch(state):
            return self._error_response(
                "invalid_request",
                "The 'state' parameter must contain only printable ASCII characters.",
            )
        if OAUTH_REQUIRE_STATE and not state and not data.get("code_challenge"):
            return self._error_response(
                "invalid_request",
                "The 'state' parameter is required when no PKCE code_challenge is sent.",
            )
        return None

    def _resource_audience(self, marker: str, resource: Optional[str]):
        """Build the ``aud`` claim for a token.

        Keeps the FEAT-093 ``'user'``/``'app'`` token-class marker and appends
        the RFC 8707 canonical resource when one was requested, producing a
        list-valued audience.  With no resource the claim stays the plain
        string it has always been — existing tokens are unchanged.
        """
        if not resource:
            return marker
        return [marker, resource]

    # ------------------------------------------------------------------
    # JWK Set (FEAT-095 TASK-043, decision D4)
    # ------------------------------------------------------------------

    async def jwks(self, request: web.Request):
        """GET /oauth2/jwks — the public JWK Set (RFC 7517).

        Lets a third-party resource server validate tokens **offline**,
        without an introspection round-trip.  Serves public parameters only:
        the registry has no code path that can serialise private material.

        When no keys are configured this returns an empty set rather than a
        404 — the discovery document only advertises ``jwks_uri`` when keys
        are loaded, so an empty set is the correct answer for a direct hit.
        """
        try:
            document = self._idp.key_registry.jwk_set()
        except Exception as e:  # pylint: disable=W0703
            self.logger.error(f"OAuth2: cannot build the JWK Set: {e}")
            document = {"keys": []}
        return JSONResponse(
            document,
            status=200,
            headers={
                "Cache-Control": "public, max-age=3600",
                "Access-Control-Allow-Origin": "*",
            },
        )

    # ------------------------------------------------------------------
    # Per-client access gate (FEAT-095 TASK-042, decisions D3 + D7)
    # ------------------------------------------------------------------

    def _gate_applies(self, client) -> bool:
        """Is the access gate enforced for this client?

        Enforced when the global switch is on **or** the client carries its
        own ``enforce_access_gate`` flag (DCR clients are born gated).  With
        both off the FEAT-093 behaviour is untouched — the gate is opt-in.
        """
        if OAUTH_ACCESS_GATE_ENABLED:
            return True
        return bool(getattr(client, "enforce_access_gate", False))

    async def _gate_permits(self, request: web.Request, client, user_id) -> bool:
        """May this user hold a token for this client right now?

        The bare predicate, with no redirect and no queueing, so the token
        endpoint can consult the gate too.  Fails **closed**: an unconfigured
        or unavailable gate denies rather than admits.
        """
        if not self._gate_applies(client):
            return True
        if not self.client_access_storage:
            self.logger.error("OAuth2 gate: enforced but no ClientAccessStorage is configured; " "denying access.")
            return False
        if user_id is None:
            return False
        try:
            return bool(await self.client_access_storage.check(user_id, client.client_id, request=request))
        except Exception as e:  # pylint: disable=W0703
            self.logger.error(f"OAuth2 gate: check failed, denying: {e}")
            return False

    async def _enforce_access_gate(
        self,
        request: web.Request,
        client,
        user_id: int,
        redirect_uri: str,
        state: str,
    ):
        """Return an ``access_denied`` response, or None to let the flow run.

        Called after authentication and **before** consent, from
        ``/oauth2/authorize``, ``/oauth2/consent`` and device verification.
        Every path that reaches ``_issue_code`` must go through here, or the
        gate is simply routed around (spec §6 risk).
        """
        if not self._gate_applies(client):
            return None

        client_uid = client.client_id
        if await self._gate_permits(request, client, user_id):
            return None

        # D7: record the denied attempt so an admin can approve it later.
        # Inert unless a gate is actually enforced, which it is here.
        if OAUTH_ACCESS_GATE_QUEUE:
            try:
                await self.client_access_storage.request_access(
                    user_id,
                    client_uid,
                    client_pk=getattr(client, "client_pk", None),
                    request=request,
                )
            except Exception as e:  # pylint: disable=W0703
                self.logger.warning(f"OAuth2 gate: could not queue request: {e}")

        self.logger.warning(f"OAuth2 gate: user {user_id} is not activated for client " f"{client_uid}; access_denied.")
        return self._access_denied(request, redirect_uri, state)

    def _access_denied(self, request: web.Request, redirect_uri: str, state: str):
        """Standard OAuth ``access_denied`` outcome.

        Redirects to the client's registered callback with the original
        ``state`` (RFC 6749 §4.1.2.1) so the client can correlate the failure.
        Falls back to a rendered error when there is no usable redirect_uri —
        never emit a redirect we have not validated.
        """
        if not redirect_uri:
            return self._error_response(
                "access_denied",
                "You are not authorized to use this application. " "An administrator must approve your access.",
                status=403,
            )
        params = {
            "error": "access_denied",
            "error_description": (
                "You are not authorized to use this application. " "An administrator must approve your access."
            ),
        }
        if state:
            params["state"] = state
        return RedirectResponse(self.prepare_url(redirect_uri, params))

    async def cascade_access_revocation(self, user_id: int, client_uid: str, request: web.Request = None) -> dict:
        """Revoke everything a (user, client) pair currently holds.

        Deactivation must take effect within one access-token TTL (the
        FEAT-093 acceptance model), so this uses only existing primitives:
        the consent grant, the refresh-token chain, and the live ``jti``
        records.  Access tokens already minted stay syntactically valid until
        they expire, but introspection and the jti check report them revoked.

        A failed step does not stop the others; their names are then listed
        under ``failed`` (``grant``, ``refresh``, ``jti``).
        """
        result = {"grants": 0, "refresh_chains": 0, "access_tokens": 0}
        failed: list[str] = []

        # 1. Consent grant.
        if self.grant_storage:
            try:
                if await self.grant_storage.revoke_grant(user_id, client_uid):
                    result["grants"] = 1
            except Exception as e:  # pylint: disable=W0703
                failed.append("grant")
                self.logger.warning("Gate cascade: grant revoke failed: %s", type(e).__name__)

        # 2. Refresh-token families.
        if self.refresh_token_storage:
            try:
                tokens = await self.refresh_token_storage.list_tokens(user_id)
                for rt in tokens:
                    rt_client = getattr(getattr(rt, "client", None), "client_id", None)
                    if rt_client == client_uid and not rt.revoked:
                        await self.refresh_token_storage.revoke_chain(rt.refresh_token)
                        result["refresh_chains"] += 1
            except Exception as e:  # pylint: disable=W0703
                failed.append("refresh")
                self.logger.warning("Gate cascade: refresh revoke failed: %s", type(e).__name__)

        # 3. Live access-token jtis for this pair.
        result["access_tokens"] = await self._revoke_client_jtis(user_id, client_uid, failed)
        if failed:
            result["failed"] = failed

        self.logger.info("OAuth2 gate: revocation cascade for user %s: %s", user_id, result)
        return result

    async def _revoke_client_jtis(self, user_id: int, client_uid: str, failed: Optional[list] = None) -> int:
        """Sweep even pre-index records for administrative deactivation only.

        A failed sweep appends ``jti`` to ``failed`` and returns the partial count.
        """
        storage = self.access_token_storage
        redis_conn = getattr(storage, "redis", None)
        if storage is None or redis_conn is None:
            return 0
        revoked = 0
        try:
            pattern = f"{storage.prefix}*"
            async for key in redis_conn.scan_iter(match=pattern):
                # Skip the revocation markers, which share the prefix.
                if key.startswith(storage.revoked_prefix):
                    continue
                raw = await redis_conn.get(key)
                if not raw:
                    continue
                try:
                    record = json.loads(raw)
                except Exception:
                    continue
                if record.get("client_id") != client_uid:
                    continue
                if record.get("user_id") != user_id:
                    continue
                if record.get("revoked"):
                    continue
                await storage.revoke(record["jti"])
                revoked += 1
        except Exception as e:  # pylint: disable=W0703
            if failed is not None:
                failed.append("jti")
            self.logger.warning("Gate cascade: jti revoke failed: %s", type(e).__name__)
        return revoked

    # ------------------------------------------------------------------
    # Upstream IdP proxy login (FEAT-095 TASK-041, decision D2)
    # ------------------------------------------------------------------

    #: Authorize-request members that MUST survive the upstream hop.
    #: Losing ``state`` breaks CSRF protection; losing ``code_challenge``
    #: breaks PKCE and the later token exchange fails outright.
    PENDING_AUTHORIZE_FIELDS = (
        "client_id",
        "redirect_uri",
        "response_type",
        "scope",
        "state",
        "code_challenge",
        "code_challenge_method",
        "nonce",
        "prompt",
        "resource",
    )

    def _upstream_providers(self) -> list:
        """Upstream IdP service names offered at the AS login page."""
        return list(OAUTH_UPSTREAM_IDP_BACKENDS or [])

    @property
    def flow_store(self):
        """Lazy :class:`IdentityFlowStore` for parked authorize requests.

        ``Oauth2Provider`` extends ``BaseAuthBackend``, not ``ExternalAuth``,
        so it does not inherit the latter's store; it builds its own over the
        same Redis URL.  Flow state must never live on ``self`` — backends are
        process-wide singletons.
        """
        if self._flow_store is None:
            pool = aioredis.ConnectionPool.from_url(REDIS_AUTH_URL, decode_responses=True, encoding="utf-8")
            self._flow_store = IdentityFlowStore(pool)
        return self._flow_store

    async def _start_upstream_login(self, request: web.Request, provider: str, data: dict):
        """Park the pending authorize request and detour to an upstream IdP."""
        if provider not in self._upstream_providers():
            return self._error_response(
                "invalid_request",
                f"Unknown or disabled login provider '{provider}'.",
                status=400,
            )

        pending = {key: data[key] for key in self.PENDING_AUTHORIZE_FIELDS if data.get(key) is not None}
        if not pending.get("client_id"):
            return self._error_response(
                "invalid_request",
                "Cannot start provider login without a pending authorize request.",
                status=400,
            )

        flow_id = secrets.token_urlsafe(32)
        try:
            await self.flow_store.set(
                OAUTH2_PENDING_FLOW_KEY.format(flow_id=flow_id),
                pending,
                ttl=OAUTH_UPSTREAM_FLOW_TTL,
            )
        except Exception as e:
            self.logger.error(f"OAuth2: cannot park the authorize request: {e}")
            return self._error_response(
                "server_error",
                "Unable to start provider login; please retry.",
                status=500,
            )

        response = RedirectResponse(f"/auth/{provider}/login")
        # Only the opaque handle rides in the browser.
        response.set_cookie(
            OAUTH2_RESUME_COOKIE,
            flow_id,
            max_age=OAUTH_UPSTREAM_FLOW_TTL,
            httponly=True,
            samesite="Lax",
            secure=(PREFERRED_AUTH_SCHEME == "https"),
            path="/",
        )
        self.logger.notice(f"OAuth2: parked authorize flow {flow_id}, delegating to '{provider}'")
        return response

    async def _start_device_upstream_login(self, request: web.Request, provider: str, user_code: str):
        """Park one live device verification and send it to an upstream IdP."""
        from .models import DeviceCodeStatus

        if provider not in self._upstream_providers() or provider not in {"azure", "adfs"}:
            raise web.HTTPBadRequest(reason="Unknown or disabled login provider.")
        normalized_code = user_code.upper().replace("-", "").replace(" ", "")
        if not _DEVICE_USER_CODE_RE.fullmatch(user_code) or not normalized_code:
            raise web.HTTPBadRequest(reason="Invalid device code.")
        device = await self.device_code_storage.get_by_user_code(normalized_code)
        if not device or device.status != DeviceCodeStatus.PENDING or _now() >= device.expires_at:
            raise web.HTTPBadRequest(reason="Invalid or expired user code.")
        remaining = int((device.expires_at - _now()).total_seconds())
        ttl = min(remaining, OAUTH_UPSTREAM_FLOW_TTL)
        if ttl <= 0:
            raise web.HTTPBadRequest(reason="Invalid or expired user code.")
        handle = secrets.token_urlsafe(32)
        browser_binding = secrets.token_urlsafe(32)
        record = {
            "purpose": "device_resume",
            "provider": provider,
            "device_id": device.device_code,
            "user_code": normalized_code,
            "client_id": device.client_id,
            "browser_digest": hashlib.sha256(browser_binding.encode("utf-8")).hexdigest(),
        }
        try:
            await self.flow_store.set(OAUTH2_DEVICE_RESUME_KEY.format(handle=handle), record, ttl=ttl)
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"OAuth2: cannot park device continuation: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Device login temporarily unavailable.") from err
        response = RedirectResponse(f"/auth/{provider}/login?device_resume={handle}")
        response.set_cookie(
            OAUTH2_DEVICE_RESUME_COOKIE.format(handle=handle),
            browser_binding,
            max_age=ttl,
            httponly=True,
            samesite="Lax",
            secure=(PREFERRED_AUTH_SCHEME == "https"),
            path="/",
        )
        return response

    async def _resume_pending_authorize(self, data: dict) -> Optional[dict]:
        """Restore an authorize request parked before the upstream hop.

        Single-use (``getdel``): a replayed ``flow`` id must not resurrect the
        request.  Returns None when the flow is missing or expired, so the
        caller can restart cleanly instead of emitting a broken redirect.
        """
        flow_id = data.get("flow")
        if not flow_id:
            return None
        try:
            pending = await self.flow_store.getdel(OAUTH2_PENDING_FLOW_KEY.format(flow_id=flow_id))
        except Exception as e:
            self.logger.error(f"OAuth2: cannot read parked authorize flow: {e}")
            return None
        if not pending:
            self.logger.warning(f"OAuth2: authorize flow {flow_id} is missing or expired.")
            return None
        # Anything explicitly present on the resume URL wins over the
        # parked copy, but the parked copy is the source of truth for the
        # security-critical members (state, PKCE challenge).
        restored = {**data, **pending}
        restored.pop("flow", None)
        return restored

    # ------------------------------------------------------------------
    # Dynamic Client Registration (FEAT-095 TASK-040, RFC 7591)
    # ------------------------------------------------------------------

    def _client_source_ip(self, request: web.Request) -> str:
        """Resolve the rate-limiting identity, honouring trusted proxies only.

        ``X-Forwarded-For`` is client-supplied.  Taking its leftmost value
        unconditionally (the FEAT-094 device-lockout approach) let any caller
        reset its own counter by rotating the header on every request, which
        made the limit on the unauthenticated, open-by-default
        ``/oauth2/register`` endpoint no limit at all.

        ``get_client_ip`` only honours forwarding headers when the direct TCP
        peer is in ``ALLOWED_IP_TRUSTED_PROXIES``, and walks the chain
        right-to-left so injected values are never trusted.

        Still IP-based, so a genuine botnet or a large NAT remains a caveat —
        but it is no longer defeated by a single header.
        """
        client_ip = get_client_ip(request, self._trusted_proxies)
        return client_ip or request.remote or "unknown"

    async def _check_dcr_rate_limit(self, request: web.Request) -> bool:
        """Consume one registration token for this source IP.

        Uses a fixed-window counter in Redis (shared across workers) taken from
        ``self.code_storage``, the one Redis handle that is always present
        regardless of the configured client-storage tier.

        Returns:
            True when the request may proceed.  Fails **open** when Redis is
            unreachable — a broken cache must not make the AS unregisterable.
        """
        count, window = parse_rate_limit(OAUTH_DCR_RATE_LIMIT)
        if count <= 0:
            return True
        redis_conn = getattr(self.code_storage, "redis", None)
        if redis_conn is None:
            return True
        key = f"oauth2:dcr:ratelimit:{self._client_source_ip(request)}"
        try:
            used = await redis_conn.incr(key)
            if int(used) == 1:
                await redis_conn.expire(key, window)
            return int(used) <= count
        except Exception as e:
            self.logger.warning("OAuth2 DCR: rate-limit check unavailable: %s", type(e).__name__)
            return True

    async def register(self, request: web.Request):
        """POST /oauth2/register — RFC 7591 Dynamic Client Registration.

        Open by default (D1): registration is anonymous and confers no
        privileges.  A registered client still cannot reach anything until a
        user authenticates and passes the access gate (TASK-042), and DCR
        clients are born gated via ``OAUTH_DCR_GATE_NEW_CLIENTS``.
        """
        if str(OAUTH_DCR_POLICY).strip().lower() == "disabled":
            return self._error_response(
                "registration_not_supported",
                "Dynamic client registration is disabled on this server.",
                status=400,
            )

        if not await self._check_dcr_rate_limit(request):
            _, window = parse_rate_limit(OAUTH_DCR_RATE_LIMIT)
            return JSONResponse(
                {
                    "error": "too_many_requests",
                    "error_description": ("Too many client registrations from this source. " "Please retry later."),
                },
                status=429,
                headers={"Retry-After": str(window)},
            )

        # RFC 7591 §3.1: the registration request is a JSON document.
        try:
            body = await request.json()
        except Exception:
            return self._error_response(
                "invalid_client_metadata",
                "The registration request body must be valid JSON.",
                status=400,
            )

        try:
            reg = validate_registration(
                body, OAUTH_DCR_POLICY, OAUTH_DCR_REDIRECT_ALLOWLIST, allow_public=OAUTH_ALLOW_PUBLIC_CLIENTS
            )
        except DCRError as exc:
            return self._error_response(exc.error, exc.description, status=exc.status)

        client = to_oauth_client(
            reg,
            default_scopes=OAUTH_DCR_DEFAULT_SCOPES,
            gate_new_clients=OAUTH_DCR_GATE_NEW_CLIENTS,
            tenant_id=OAUTH_DCR_DEFAULT_CLIENT_ID,
        )

        if self._validate_scopes(client, self._registered_scopes(client) or ["default"]) is not None:
            return self._error_response("invalid_client_metadata", "Scope not allowed for dynamic registration.")

        saved = await self.client_storage.save_client(client, request)
        if not saved:
            self.logger.error(f"OAuth2 DCR: failed to persist client {client.client_id}")
            return self._error_response(
                "server_error",
                "The client could not be registered; please retry.",
                status=500,
            )

        await self._audit_dcr_event(
            request.app,
            "oauth.client.registered",
            client.tenant_id,
            {
                "outcome": "success",
                "client_uid": client.client_id,
                "source": "dcr",
                "client_type": client.client_type,
                "grant_types": client.allowed_grant_types,
                "scopes": self._registered_scopes(client),
                "redirect_uris": client.redirect_uris,
                "source_ip": self._client_source_ip(request),
            },
        )
        self.logger.info(
            f"OAuth2 DCR: registered {client.client_type} client "
            f"{client.client_id} "
            f"gated={client.enforce_access_gate}"
        )

        response = build_registration_response(reg, client)
        # exclude_none drops client_secret for public clients (RFC 7591 §3.2.1).
        return JSONResponse(
            response.model_dump(exclude_none=True),
            status=201,
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    async def _audit_dcr_event(self, app, event, tenant_id, fields):
        """Publish a safe lifecycle event without changing a committed outcome."""
        if not isinstance(app, (web.Application, dict)):
            return
        owner = app.get("auth")
        audit = getattr(owner, "audit_oauth", None)
        if not callable(audit):
            return
        try:
            projected = project_oauth_event(event, tenant_id, fields, fingerprint_key=OAUTH_AUDIT_FINGERPRINT_KEY)
            await audit(app, projected)
        except Exception as exc:
            self.logger.warning("OAuth2 DCR audit failed: %s", type(exc).__name__)

    async def reap_unused_dcr_clients(self, request: web.Request = None) -> int:
        """Sweep DCR clients that never completed a token exchange.

        Anti-abuse counterpart to open registration (``OAUTH_DCR_UNUSED_TTL``).
        Exposed as a method so deployments can drive it from a scheduler or a
        maintenance command; it is deliberately not run on the request path.

        The Postgres tier (the default) answers "was this client ever used?"
        authoritatively in SQL and ignores the predicate below.  The memory and
        Redis tiers have no index from client to issued tokens, so the
        predicate fails **safe** — unknown means "assume used", and nothing is
        deleted.  Those tiers are ephemeral anyway; a process restart is their
        reaper.
        """

        async def _is_used(client_uid: str) -> bool:
            storage = self.access_token_storage
            lister = getattr(storage, "list_by_client", None)
            if not callable(lister):
                # Cannot prove the client is unused ⇒ never delete it.
                return True
            try:
                # pylint infers the getattr() default and reports not-callable.
                return bool(await lister(client_uid))  # pylint: disable=not-callable
            except Exception:
                return True

        async def _on_removed(client_uid, tenant_id, age_seconds):
            app = self._app if self._app is not None else getattr(request, "app", None)
            await self._audit_dcr_event(
                app,
                "oauth.client.reaped",
                tenant_id,
                {"outcome": "success", "client_uid": client_uid, "age_seconds": age_seconds},
            )

        try:
            storage_request = request
            if storage_request is None and self._app is not None:
                storage_request = SimpleNamespace(app=self._app)
            return await self.client_storage.reap_unused_dcr_clients(
                OAUTH_DCR_UNUSED_TTL, is_used=_is_used, request=storage_request, on_removed=_on_removed
            )
        except Exception as e:
            self.logger.error("OAuth2 DCR: reaper failed: %s", type(e).__name__)
            return 0

    # ------------------------------------------------------------------
    # authorize
    # ------------------------------------------------------------------

    @_audited_policy("authorization_code")
    async def authorize(self, request: web.Request):
        """Start a Oauth2 Authorization Code Flow.

        B4: validates response_type == "code".
        """
        data = await self.get_payload(request)
        if not isinstance(data, Mapping) or self._has_duplicates(data):
            return self._error_response("invalid_request", "Expected unique authorization parameters.")

        # FEAT-095 TASK-041: resume a request parked before an upstream-IdP
        # hop.  Single-use; an expired flow restarts cleanly as
        # invalid_request rather than redirecting somewhere half-formed.
        if data.get("flow"):
            restored = await self._resume_pending_authorize(data)
            if restored is None:
                return self._error_response(
                    "invalid_request",
                    (
                        "Your sign-in session expired before the authorization "
                        "request could be completed. Please start again."
                    ),
                    status=400,
                )
            data = restored

        client_id = data.get("client_id")
        if not client_id:
            raise web.HTTPBadRequest(reason="Missing client_id")
        client = await self.client_storage.get_client(client_id, request=request)
        if not client:
            raise web.HTTPBadRequest(reason="Invalid client_id")
        redirect_uri = self._registered_redirect(client, data.get("redirect_uri"))
        if not redirect_uri:
            return self._error_response("invalid_request", "Missing or unregistered redirect_uri.")

        # Only a validated callback may receive authorization errors.
        state = data.get("state") or ""
        if not isinstance(state, str) or not _STATE_PATTERN.fullmatch(state):
            return self._error_response("invalid_request", "Invalid state.")

        def redirect_error(error: str) -> web.Response:
            params = {"error": error}
            if state:
                params["state"] = state
            return RedirectResponse(self.prepare_url(redirect_uri, params))

        if not data.get("response_type"):
            return redirect_error("invalid_request")
        if data["response_type"] != "code":
            return redirect_error("unsupported_response_type")
        resource = data.get("resource")
        if resource and not validate_resource_uri(resource):
            return redirect_error("invalid_target")
        requested_scope = data.get("scope") or "default"
        rejected = self._validate_client_grant(client, redirect_uri, requested_scope)
        if rejected is None:
            rejected = self._validate_authorization_proof(client, data)
        if rejected is not None:
            return redirect_error(json.loads(rejected.body)["error"])
        scopes = requested_scope.split()

        # Check user session.
        if await impersonator_of(request) is not None:
            return self._error_response("access_denied", "Not available while impersonating.", status=403)
        session = await self.check_session(request)
        if not session:
            self._redirect_to_login(request, data)

        # FEAT-106 review fixes (M9): a stale or foreign browser event never lends assurance.
        try:
            await self._session_auth_context(request)
        except InvalidAuth:
            location = request.app.router["nav_oauth2_login"].url_for()
            payload = {"action_url": str(location), **data}
            self.redirect(location.with_query(**payload), location=True)

        # FEAT-095 TASK-042: ACCESS GATE — after login, BEFORE consent.
        # A non-activated user must never see the consent screen and never
        # receive a code.
        gate_user = self._decode_session_user(session)
        if gate_user is None:
            self._redirect_to_login(request, data)
        try:
            await self._resolve_resource_owner(gate_user.user_id)
        except (UserNotFound, FailedAuth):
            # FEAT-108 D3: re-authenticate THIS authorization; the shared session is kept.
            self._redirect_to_login(request, data)
        except IdentityStoreUnavailable:
            return self._owner_store_unavailable()
        denied = await self._enforce_access_gate(
            request,
            client,
            gate_user.user_id,
            redirect_uri,
            data.get("state", ""),
        )
        if denied is not None:
            return denied

        # Resource policy, before any consent is read or shown. An empty target is
        # passed on as supplied, so enforce mode refuses it.
        decision = await self._resource_decision(request, client, resource, gate_user.user_id, "authorize")
        refusal = self._policy_refusal(request, decision, redirect_uri, state)
        if refusal is not None:
            return refusal
        # Compatibility modes: an empty target is no target.
        resource = resource or None

        # TASK-027: Consent-skip — only an active grant of this exact target covering the scopes.
        prompt = str(data.get("prompt") or "")
        if "consent" not in prompt.split() and self.grant_storage:
            existing_grant = await self.grant_storage.get_grant(gate_user.user_id, client_id, resource=resource)
            if self._grant_covers(existing_grant, client, resource, scopes):
                # Same user lock as approval and revocation: read the grant again under it.
                issued: Optional[web.HTTPException] = None
                try:
                    async with self._user_generation(request, gate_user.user_id) as (conn, generation):
                        existing_grant = await self.grant_storage.get_grant(
                            gate_user.user_id, client_id, resource=resource
                        )
                        if self._grant_covers(existing_grant, client, resource, scopes):
                            decision = await self._resource_decision(
                                request, client, resource, gate_user.user_id, "authorize", conn=conn
                            )
                            refusal = self._policy_refusal(request, decision, redirect_uri, state)
                            if refusal is not None:
                                return refusal
                            try:
                                await self._issue_code(
                                    request,
                                    client,
                                    gate_user,
                                    data.get("redirect_uri"),
                                    requested_scope,
                                    state,
                                    data.get("code_challenge"),
                                    data.get("code_challenge_method"),
                                    resource=resource,
                                    tenant_id=client.tenant_id,
                                    resource_consent=resource is not None,
                                    generation=generation,
                                )
                            except web.HTTPFound as found:
                                issued = found
                except (SecurityStateError, MfaStorageError) as err:
                    self.logger.error(f"Oauth2: cannot read the credential generation: {type(err).__name__}")
                    raise web.HTTPServiceUnavailable(reason="Authorization temporarily unavailable.") from err
                if issued is not None:
                    raise issued

        # Show Consent page.
        location = request.app.router["nav_oauth2_consent"].url_for()
        payload = {
            **data,
            "scope": requested_scope,
            "client_name": client.client_name,
        }
        if resource is None:
            payload.pop("resource", None)
        url = location.with_query(**payload)
        self.redirect(url, location=True)

    @staticmethod
    def _grant_covers(grant, client, resource: Optional[str], scopes: list) -> bool:
        """Whether a stored grant allows skipping consent for this target and scope set."""
        if not grant or grant.revoked or getattr(grant, "revoked_at", None) is not None:
            return False
        if getattr(grant, "resource", None) != resource:
            return False
        if resource is not None and grant.tenant_id != client.tenant_id:
            return False
        return set(scopes).issubset(set(grant.scopes))

    async def _resource_decision(
        self,
        request: web.Request,
        client,
        resource: Optional[str],
        user_id: int,
        stage: str,
        conn: Any = None,
    ):
        """Ask the resource policy, on the held connection or a short user-locked one.

        Without a connection the policy itself decides: audit keeps issuance
        open and enforce refuses as unavailable.
        """
        arguments = {"resource": resource, "user_id": user_id, "device": False, "stage": stage}
        decision = None
        if conn is None and resource is not None:
            try:
                async with self._user_generation(request, user_id) as (locked, _generation):
                    decision = await authorize_resource(locked, client, **arguments)
            except (SecurityStateError, MfaStorageError) as err:
                self.logger.warning(f"Oauth2: resource policy connection unavailable: {type(err).__name__}")
        if decision is None:
            decision = await authorize_resource(conn, client, **arguments)
        _note_policy(client, resource, decision)
        return decision

    async def _audit_policy(self, request: web.Request, grant_type: str, notes: list) -> None:
        """Publish each distinct refusal, would-refusal or lookup failure once."""
        app = getattr(request, "app", None)
        seen: set = set()
        for client, resource, decision, reason in notes:
            events = []
            if reason is not None:
                events.append(("oauth.token.refused", reason, "refused"))
            elif decision.reason not in _POLICY_PASSED:
                reason = decision.reason
                if reason == REASON_UNAVAILABLE:
                    events.append(("oauth.policy.lookup_unavailable", reason, "failed"))
                elif resource_policy.OAUTH_RESOURCE_ENFORCEMENT == "audit":
                    events.append(("oauth.policy.would_refuse", reason, "refused"))
                if not decision.allowed:
                    outcome = "failed" if reason == REASON_UNAVAILABLE else "refused"
                    events.append(("oauth.token.refused", reason, outcome))
            for event, why, outcome in events:
                key = (event, getattr(client, "client_id", None), resource, why)
                if key in seen:
                    continue
                seen.add(key)
                await self._audit_dcr_event(
                    app,
                    event,
                    getattr(client, "tenant_id", None),
                    {
                        "client_uid": getattr(client, "client_id", None),
                        "grant_type": grant_type,
                        "resource_id": getattr(decision, "resource_id", None),
                        "resource": resource,
                        "reason": why,
                        "outcome": outcome,
                    },
                )

    def _policy_refusal(self, request: web.Request, decision, redirect_uri: str, state: str):
        """Map a refusing decision to its response; ``None`` when the request may continue.

        ``redirect_uri`` must already be validated against the registered client.
        """
        if decision.allowed:
            return None
        if decision.reason == REASON_UNAVAILABLE:
            return self._error_response("temporarily_unavailable", "Authorization temporarily unavailable.", status=503)
        self.logger.warning(f"OAuth2 resource policy refused client {decision.client_uid}: {decision.reason}")
        if decision.reason in ("gate_denied", "owner_required"):
            return self._access_denied(request, redirect_uri, state)
        params = {"error": "invalid_target"}
        if state:
            params["state"] = state
        return RedirectResponse(self.prepare_url(redirect_uri, params))

    @staticmethod
    def _registered_redirect(client, redirect_uri: Optional[str]) -> Optional[str]:
        """Resolve an omitted callback only for a single registered URI."""
        registered = client.redirect_uris
        if not redirect_uri and len(registered) == 1:
            candidate = registered[0]
            return candidate if candidate and "#" not in candidate else None
        if not redirect_uri:
            return None
        for candidate in registered:
            if candidate == redirect_uri and "#" not in candidate:
                return candidate
        return None

    def _validate_authorization_proof(self, client, data: Mapping) -> Optional[web.Response]:
        """Reject missing public PKCE or unusable challenges before issuing a code."""
        challenge = data.get("code_challenge")
        method = data.get("code_challenge_method")
        if challenge:
            if method != "S256" or not isinstance(challenge, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", challenge):
                return self._error_response("invalid_request", "Expected a valid S256 challenge.")
        elif method or (self._is_public_client(client) and OAUTH_REQUIRE_PKCE_PUBLIC):
            return self._error_response("invalid_request", "Missing S256 challenge.")
        return self._validate_state(data)

    def _validate_client_grant(
        self, client, redirect_uri: Optional[str], requested_scope: str
    ) -> Optional[web.Response]:
        """Check a requested redirect_uri and scope against the registered client.

        Shared by `authorize` and `consent`, which both lead to `_issue_code`.
        Returns the error response to send (never a redirect), or None when valid.
        """
        if not self._registered_redirect(client, redirect_uri):
            # B3: do NOT redirect — render error page.
            return self._error_response(
                "invalid_request",
                "redirect_uri does not match registered URIs.",
                status=400,
            )

        rejected = self._public_client_refused(client)
        if rejected is not None:
            return rejected

        # The client must be registered for the authorization-code grant.
        if not self._client_allows_grant(client, "authorization_code"):
            return self._unauthorized_client("authorization_code")

        # Requested scope against the client allow-list and the global
        # OAUTH_SCOPES registry (fail closed: no registered scope, no scope).
        return self._validate_scopes(client, requested_scope.split())

    async def _issue_code(
        self,
        request,
        client,
        user_obj: OauthUser,
        redirect_uri: str,
        scope: str,
        state: str,
        code_challenge: Optional[str] = None,
        code_challenge_method: Optional[str] = None,
        resource: Optional[str] = None,
        tenant_id: Optional[int] = None,
        resource_consent: bool = False,
        generation: Optional[int] = None,
    ):
        """Issue an authorization code and redirect to the client.

        A ``generation`` means the caller already holds the user lock: it is not
        acquired again.
        """
        from .models import OauthAuthorizationCode

        auth_code = secrets.token_urlsafe(32)
        try:
            async with self._generation_scope(request, user_obj.user_id, generation) as current:
                code_obj = OauthAuthorizationCode(
                    client=client,
                    user_id=user_obj.user_id,
                    code=auth_code,
                    redirect_uri=self._registered_redirect(client, redirect_uri),
                    redirect_uri_supplied=bool(redirect_uri),
                    scope=scope,
                    state=state,
                    response_type="code",
                    code_challenge=code_challenge,
                    code_challenge_method=code_challenge_method,
                    # RFC 8707: carried through the code to the token exchange.
                    resource=resource,
                    # Approval provenance of this exact target.
                    tenant_id=tenant_id,
                    resource_consent=resource_consent,
                    # FEAT-106 review fixes (M9): assurance of the validated browser event.
                    **await self._session_auth_context(request),
                    generation=current,
                )
                await self.code_storage.save_code(code_obj)
        except (SecurityStateError, MfaStorageError) as err:
            self.logger.error(f"Oauth2: cannot read the credential generation: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Authorization temporarily unavailable.") from err
        payload = {"code": auth_code}
        if state:
            # RFC 6749 §4.1.2: echoed exactly, and only when the client sent one.
            payload["state"] = state
        uri = self.prepare_url(code_obj.redirect_uri, params=payload)
        self.redirect(uri)

    # ------------------------------------------------------------------
    # consent
    # ------------------------------------------------------------------

    @_audited_policy("authorization_code")
    async def consent(self, request: web.Request):
        """Show one bound review (GET) and act on its decision (POST).

        An approval is accepted only with the one-use handle of a review shown to
        the same session and owner, whose every field matches the server snapshot.
        """
        data = await self.get_payload(request)
        if not isinstance(data, Mapping) or self._has_duplicates(data):
            return self._error_response("invalid_request", "Expected unique consent parameters.")
        if request.method == "GET":
            return await self._consent_review(request, data)

        elif request.method == "POST":
            action = data.get("action")
            if action == "approve":
                return await self._consent_approve(request, data)

            else:
                client_id = data.get("client_id")
                client = await self.client_storage.get_client(client_id, request=request) if client_id else None
                if not client:
                    return self._error_response("invalid_client", "Unknown client.", status=400)
                redirect_uri = self._registered_redirect(client, data.get("redirect_uri"))
                if not redirect_uri:
                    return self._error_response("invalid_request", "Missing or unregistered redirect_uri.")
                state = data.get("state") or ""
                if not isinstance(state, str) or not _STATE_PATTERN.fullmatch(state):
                    return self._error_response("invalid_request", "Invalid state.")
                params = {"error": "access_denied"}
                if state:
                    params["state"] = state
                _note_policy(client, data.get("resource") or None, reason="access_denied")
                uri = self.prepare_url(redirect_uri, params=params)
                self.redirect(uri)

    async def _consent_owner(self, request: web.Request) -> tuple[Optional[OauthUser], Optional[web.Response]]:
        """Return the session's active resource owner, or the response refusing it."""

        def refuse(message: str, status: int = 401):
            return None, self._error_response("access_denied", message, status=status)

        # Resolve authenticated user from session — NEVER from client.user.
        if await impersonator_of(request) is not None:
            return refuse("Not available while impersonating.", 403)
        session_user = await self.check_session(request)
        if not session_user:
            return refuse("User not authenticated.")
        user_obj = self._decode_session_user(session_user)
        if not user_obj:
            return refuse("Cannot resolve user from session.")
        try:
            await self._resolve_resource_owner(user_obj.user_id)
        except (UserNotFound, FailedAuth):
            return refuse("Unknown or disabled resource owner.")
        except IdentityStoreUnavailable:
            return None, self._owner_store_unavailable()
        try:
            await self._session_auth_context(request)
        except InvalidAuth:
            return refuse("User not authenticated.")
        return user_obj, None

    async def _consent_session_binding(self, request: web.Request) -> Optional[str]:
        """Digest of the browser session id; ``None`` when there is no session to bind."""
        session = request.get("session")
        if session is None:
            try:
                session = await get_session(request, None, new=False, ignore_cookie=False)
            except Exception:  # pylint: disable=W0703
                return None
        session_id = getattr(session, "session_id", None)
        if not isinstance(session_id, (str, int)) or session_id == "":
            return None
        return hashlib.sha256(str(session_id).encode("utf-8")).hexdigest()

    @staticmethod
    def _consent_review_key(handle: str) -> str:
        """Flow-store key of a browser review, apart from every other flow namespace."""
        return f"oauth2:consent:review:{hashlib.sha256(handle.encode('utf-8')).hexdigest()}"

    @staticmethod
    def _consent_snapshot(data: Mapping, binding: str, user_id: int, client, resource: Optional[str]) -> dict:
        """Everything an approval is bound to.

        Omitted and empty OAuth parameters are the same, except the target:
        an absent one (``None``) never equals an empty one.
        """
        optional = (
            "redirect_uri",
            "response_type",
            "state",
            "nonce",
            "code_challenge",
            "code_challenge_method",
        )
        return {
            **{name: data.get(name) or None for name in optional},
            "session": binding,
            "owner": user_id,
            "tenant": client.tenant_id,
            "client_uid": client.client_id,
            "scopes": str(data.get("scope") or "default").split(),
            "resource": resource,
        }

    @staticmethod
    def _displayable_resource(resource: Any) -> bool:
        """Whether a target is a valid URI a person can read in full (no hidden characters)."""
        return validate_resource_uri(resource) and _VISIBLE_URI.fullmatch(resource) is not None

    def _invalid_target(self) -> web.Response:
        return self._error_response(
            "invalid_target", "The 'resource' parameter must be an absolute URI without a fragment."
        )

    async def _consent_review(self, request: web.Request, data: Mapping):
        """Validate a consent request and render it bound to a fresh one-use handle."""
        client_id = data.get("client_id")
        client = await self.client_storage.get_client(client_id, request=request) if client_id else None
        if not client:
            return self._error_response("invalid_client", "Unknown client.", status=400)
        scope = data.get("scope") or "default"
        rejected = self._validate_client_grant(client, data.get("redirect_uri"), scope)
        if rejected is not None:
            return rejected
        resource = data.get("resource")
        if resource is not None and resource != "" and not self._displayable_resource(resource):
            return self._invalid_target()
        user_obj, refused = await self._consent_owner(request)
        if refused is not None:
            return refused
        redirect_uri = self._registered_redirect(client, data.get("redirect_uri"))
        state = data.get("state") or ""
        gate_denied = await self._enforce_access_gate(request, client, user_obj.user_id, redirect_uri, state)
        if gate_denied is not None:
            return gate_denied
        decision = await self._resource_decision(request, client, resource, user_obj.user_id, "consent")
        refusal = self._policy_refusal(request, decision, redirect_uri, state)
        if refusal is not None:
            return refusal
        resource = resource or None

        binding = await self._consent_session_binding(request)
        if binding is None:
            return self._error_response("access_denied", "User not authenticated.", status=401)
        snapshot = self._consent_snapshot(data, binding, user_obj.user_id, client, resource)
        handle = secrets.token_urlsafe(32)
        try:
            await self.flow_store.set(self._consent_review_key(handle), snapshot, ttl=CONSENT_REVIEW_TTL)
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"Oauth2: cannot store the consent review: {type(err).__name__}")
            return self._error_response(
                "temporarily_unavailable", "Consent review is temporarily unavailable.", status=503
            )

        params = dict(data)
        # The page names the registered client and target, never a query parameter.
        params["client_name"] = client.client_name
        params["scope"] = " ".join(snapshot["scopes"])
        params["resource"] = resource
        params["resource_name"] = decision.name
        params["approval_handle"] = handle
        params["csrf_token"] = csrf_form_token(request) or ""
        page = await self._parser.view(filename="oauth/consent.html", params=params)
        page.headers["Cache-Control"] = "no-store"
        return page

    async def _consent_approve(self, request: web.Request, data: Mapping):
        """Record the consent and mint a code, only for a matching one-use review.

        CSRF is validated by ``csrf_middleware`` before this handler runs.
        """
        client_id = data.get("client_id")
        redirect_uri = data.get("redirect_uri")
        scope = data.get("scope") or "default"
        state = data.get("state", "")
        # FEAT-095 TASK-044 (RFC 8707): the resource indicator must
        # survive the consent hop, exactly like the PKCE challenge.
        resource = data.get("resource")
        if resource and not self._displayable_resource(resource):
            return self._invalid_target()

        user_obj, refused = await self._consent_owner(request)
        if refused is not None:
            return refused

        client = await self.client_storage.get_client(client_id, request=request)
        if not client:
            return self._error_response("invalid_client", "Unknown client.", status=400)
        rejected = self._validate_client_grant(client, redirect_uri, scope)
        if rejected is None:
            rejected = self._validate_authorization_proof(client, data)
        if rejected is not None:
            return rejected

        # FEAT-095 TASK-042: ACCESS GATE — re-checked here, not only in
        # `authorize`.  This endpoint mints a code on its own, so a
        # non-activated user could otherwise POST straight to
        # /oauth2/consent and skip the gate entirely.  Every path that
        # reaches _issue_code must be gated (cf. the device flow).
        gate_denied = await self._enforce_access_gate(request, client, user_obj.user_id, redirect_uri, state)
        if gate_denied is not None:
            return gate_denied

        # Consume the review once, then require it to match what was submitted.
        handle = data.get("approval_handle")
        binding = await self._consent_session_binding(request)
        review = None
        if isinstance(handle, str) and handle and binding is not None:
            try:
                review = await self.flow_store.getdel(self._consent_review_key(handle))
            except Exception as err:  # pylint: disable=W0703
                self.logger.error(f"Oauth2: cannot read the consent review: {type(err).__name__}")
                return self._error_response(
                    "temporarily_unavailable", "Consent review is temporarily unavailable.", status=503
                )
        if not review or review != self._consent_snapshot(data, binding, user_obj.user_id, client, resource):
            self.logger.warning(f"Oauth2: refused a missing or changed consent review for {client.client_id}")
            return self._error_response(
                "invalid_request", "Missing, expired or changed consent review. Please start again."
            )

        # From here only the reviewed snapshot is used.
        scopes = review["scopes"]
        resource = review["resource"]
        state = review["state"] or ""
        redirect_uri = review["redirect_uri"]
        issued: Optional[web.HTTPException] = None
        saved = False
        try:
            async with self._user_generation(request, user_obj.user_id) as (conn, generation):
                decision = await self._resource_decision(
                    request, client, resource, user_obj.user_id, "consent", conn=conn
                )
                refusal = self._policy_refusal(
                    request, decision, self._registered_redirect(client, redirect_uri), state
                )
                if refusal is not None:
                    return refusal

                # TASK-027: upsert grant record.
                if self.grant_storage:
                    grant = OauthGrant(
                        user_id=user_obj.user_id,
                        client_id=client.client_id,
                        scopes=scopes,
                        tenant_id=client.tenant_id,
                        resource=resource,
                    )
                    await self.grant_storage.save_grant(grant)
                    saved = True

                try:
                    await self._issue_code(
                        request,
                        client,
                        user_obj,
                        redirect_uri,
                        " ".join(scopes),
                        state,
                        review["code_challenge"],
                        review["code_challenge_method"],
                        resource=resource,
                        tenant_id=review["tenant"],
                        resource_consent=resource is not None,
                        generation=generation,
                    )
                except web.HTTPFound as found:
                    issued = found
        except (SecurityStateError, MfaStorageError) as err:
            self.logger.error(f"Oauth2: cannot read the credential generation: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Authorization temporarily unavailable.") from err
        finally:
            # Published after the lock is released, also when the code could not be issued.
            if saved:
                await self._audit_consent(
                    request,
                    "oauth.consent.granted",
                    client,
                    user_id=user_obj.user_id,
                    outcome="success",
                    scopes=scopes,
                    resource=resource,
                )
        if issued is not None:
            raise issued

    async def _audit_consent(self, request: web.Request, event: str, client, **fields) -> None:
        """Publish one consent decision. ``client`` is the server-resolved registration, or ``None``."""
        await self._audit_dcr_event(
            getattr(request, "app", None),
            event,
            getattr(client, "tenant_id", None),
            {"client_uid": getattr(client, "client_id", None), **fields},
        )

    # ------------------------------------------------------------------
    # auth_login
    # ------------------------------------------------------------------

    async def get_login_form(self, request: web.Request):
        ctype = request.content_type
        if request.method == "POST":
            if ctype in (
                "multipart/mixed",
                "multipart/form-data",
                "application/x-www-form-urlencoded",
            ):
                data = await request.post()
            elif ctype == "application/json":
                try:
                    data = await request.json()
                except Exception as err:
                    self.logger.error(f"Oauth2: Error getting JSON data: {err}")
                    data = {}
            else:
                data = {}
            username = data.get("username")
            password = data.get("password")
            if not username or not password or not (is_credential_text(username) and is_credential_text(password)):
                self.logger.error("Oauth2: Invalid username or password")
                raise self.auth_error(reason="Oauth2: Invalid username or password", status=400)
            return (username, password, data)
        else:
            raise self.auth_error(reason=f"Invalid HTTP Form Data: {request.method}", status=400)

    def _authorize_redirect(self, request: web.Request, data: dict) -> web.Response:
        """Build the redirect back to ``/oauth2/authorize`` carrying the authorize request.

        Extracted verbatim from ``auth_login``; the key list is fixed.
        """
        device_user_code = data.get("device_user_code")
        if device_user_code:
            # FEAT-108: device login resumes the verification form; the code is data, never a URL.
            if not _DEVICE_USER_CODE_RE.fullmatch(str(device_user_code)):
                raise web.HTTPBadRequest(reason="Invalid device code.")
            device_location = request.app.router["nav_oauth2_device"].url_for()
            return RedirectResponse(device_location.with_query(user_code=str(device_user_code)))
        location = request.app.router["nav_oauth2_authorize"].url_for()
        payload = {
            "client_id": data.get("client_id"),
            "redirect_uri": data.get("redirect_uri"),
            "response_type": data.get("response_type", "code") or "code",
        }
        # Carry the rest of the authorization request across the login hop.
        # PKCE in particular MUST survive it: dropping code_challenge here
        # makes every public-client exchange fail later with
        # "PKCE required for public clients".
        for key in (
            "state",
            "scope",
            "code_challenge",
            "code_challenge_method",
            "nonce",
            "resource",
            "prompt",
        ):
            value = data.get(key)
            if value:
                payload[key] = value
        payload = {k: v for k, v in payload.items() if v is not None}
        url = location.with_query(**payload)
        return RedirectResponse(url)

    def _publish_login(self, user: Any) -> None:
        """Publish the login event for a successfully created browser session."""
        try:
            fields = user_fields(user)
            if fields:
                publish(
                    self._app,
                    UserLoggedIn(  # pylint: disable=E1123
                        trace_context=new_trace(),
                        backend="Oauth2Provider",
                        auth_method="oauth2",
                        **fields,
                    ),
                )
        except Exception as exc:
            self.logger.warning("Unable to publish OAuth2 login event: %s", type(exc).__name__)

    def _second_factor_issuer(self, request: web.Request, response: web.Response):
        """Return the gate issuer that creates the session on ``response``."""

        async def _issue(fresh: Any, extra: dict) -> web.Response:
            try:
                session = await self._create_user_session(
                    request, fresh, response=response, extra={**extra, "auth_method": "oauth2"}
                )
            except web.HTTPException:
                raise
            except Exception as err:  # pylint: disable=W0703
                self.logger.error(f"Error creating session: {type(err).__name__}")
                raise web.HTTPBadRequest(reason="Auth: unable to create the User session.") from err
            if not session:
                raise web.HTTPBadRequest(reason="Auth: unable to create the User session.")
            self._publish_login(fresh)
            self._set_login_device(response, fresh)
            return response

        return _issue

    def _set_login_device(self, response: web.StreamResponse, user: Any) -> None:
        """Give the browser of a completed password login its device cookie (device mode only)."""
        guard = getattr(self, "_login_guard", None)
        if guard is not None and guard.device_mode:
            attribute = self.username_attribute
            set_device_cookie(response, user[attribute] if isinstance(user, dict) else getattr(user, attribute))

    async def _oauth2_second_factor(
        self,
        request: web.Request,
        user: Any,
        data: dict,
        response: web.Response,
        *,
        username: str = "",
        admission: Optional[Admission] = None,
    ):
        """2FA-on tail of the password POST: decide through the shared gate (spec M6, D4).

        ``username`` and ``admission`` tell the login guard which attempt is completed or owes a factor.
        """
        guard = getattr(self, "_login_guard", None)
        async with mfa_services_lease(request.app) as services:
            if services is None or not services.available:
                raise web.HTTPServiceUnavailable(reason="Auth: second factor temporarily unavailable.")
            gate = SecondFactorGate(
                services, userid_attribute=self.userid_attribute, password_attribute=self.password_attribute
            )
            try:
                result = await gate.decide(request, user, self._second_factor_issuer(request, response))
            except FailedAuth as err:
                status = getattr(err, "status", None) or 401
                return await self._render_login_error(request, data, "Login failed.", status=status)
            except MFARefused as err:
                message = "Second factor is not available."
                if err.code == "rate_limited":
                    message = "Too many attempts. Please try again later."
                return await self._render_login_error(request, data, message, status=getattr(err, "status", 403) or 403)
        if result.session is not None:
            if result.device:
                response.set_cookie(
                    TRUSTED_COOKIE, result.device["token"], **trusted_cookie_kwargs(result.device["max_age"])
                )
            if guard is not None:
                await guard.login_completed(username, admission)
            return response
        if guard is not None:
            await guard.second_factor_owed(username, admission, result.challenge.token)
        return await self._render_mfa_page(request, data, result.challenge)

    async def _render_login_challenge(self, request: web.Request, data: dict, challenge: dict) -> web.Response:
        """Return a no-store proof-of-work challenge without creating a session."""
        params = {key: data.get(key) or "" for key in self._MFA_FORM_KEYS}
        params.update(
            action_url=str(request.app.router["nav_oauth2_login"].url_for()),
            upstream_providers=self._upstream_providers(),
            pow_challenge=challenge["challenge"],
            pow_bits=challenge["bits"],
        )
        page = await self._parser.view(filename="oauth/login.html", params=params, status=401)
        page.headers["Cache-Control"] = "no-store"
        return page

    async def _render_login_error(
        self, request: web.Request, data: dict, error: str, *, status: int = 401, show_unlock: bool = False
    ) -> web.Response:
        """Render ``oauth/login.html`` with an error (no session, no-store)."""
        params = {key: data.get(key) or "" for key in self._MFA_FORM_KEYS}
        params["error"] = error
        params["show_unlock"] = show_unlock
        params["action_url"] = str(request.app.router["nav_oauth2_login"].url_for())
        params["upstream_providers"] = self._upstream_providers()
        page = await self._parser.view(filename="oauth/login.html", params=params, status=status)
        page.headers["Cache-Control"] = "no-store"
        return page

    _MFA_FORM_KEYS = (
        "client_id",
        "redirect_uri",
        "response_type",
        "state",
        "scope",
        "code_challenge",
        "code_challenge_method",
        "nonce",
        "prompt",
        "resource",
        "device_user_code",
    )

    async def _render_mfa_page(
        self,
        request: web.Request,
        data: dict,
        challenge: Any,
        *,
        error: Optional[str] = None,
        attempts_remaining: Optional[int] = None,
        status: int = 200,
    ) -> web.Response:
        """Render ``oauth/mfa.html`` (no-store) carrying the challenge and the authorize request."""
        params = {key: data.get(key) or "" for key in self._MFA_FORM_KEYS}
        if challenge is not None:
            providers = list(challenge.providers)
            preferred = challenge.preferred
            expires_in = challenge.expires_in
            token = challenge.token
        else:
            raw = str(data.get("providers") or "")
            providers = [p for p in raw.split(",") if p]
            preferred = data.get("provider")
            expires_in = None
            token = str(data.get("challenge") or "")
        params.update(
            action_url=str(request.app.router["nav_oauth2_login_mfa"].url_for()),
            challenge=token,
            providers=providers,
            preferred=preferred,
            expires_in=expires_in,
            error=error,
            attempts_remaining=attempts_remaining,
        )
        page = await self._parser.view(filename="oauth/mfa.html", params=params, status=status)
        page.headers["Cache-Control"] = "no-store"
        return page

    async def auth_login_mfa(self, request: web.Request) -> web.StreamResponse:
        """POST {login_uri}/mfa — complete an OAuth2 password login's second factor (spec M6)."""
        if not auth_conf.AUTH_BASIC_2FA_ENABLED:
            raise web.HTTPNotFound()  # no new surface with 2FA off (AC5)
        data = await self.get_payload(request)
        response = self._authorize_redirect(request, data)
        async with mfa_services_lease(request.app) as services:
            if services is None or not services.available:
                raise web.HTTPServiceUnavailable(reason="Auth: second factor temporarily unavailable.")
            gate = SecondFactorGate(
                services, userid_attribute=self.userid_attribute, password_attribute=self.password_attribute
            )
            try:
                result = await gate.verify(
                    request,
                    str(data.get("challenge") or ""),
                    str(data.get("provider") or ""),
                    str(data.get("code") or ""),
                    self._second_factor_issuer(request, response),
                    remember_device=bool(data.get("remember_device")),
                    device_label=str(data.get("device_label") or "")[:128],
                )
            except VerifyRefused as err:
                code = err.code
                if code == "invalid_code":
                    return await self._render_mfa_page(
                        request,
                        data,
                        None,
                        error="Invalid code.",
                        attempts_remaining=err.extra.get("attempts_remaining"),
                        status=401,
                    )
                if code == "rate_limited":
                    return await self._render_mfa_page(
                        request, data, None, error="Too many attempts, try again later.", status=429
                    )
                if code == "mfa_unavailable":
                    return await self._render_mfa_page(
                        request, data, None, error="Second factor is temporarily unavailable.", status=503
                    )
                if code == "invalid_request":
                    return await self._render_mfa_page(request, data, None, error="Invalid request.", status=400)
                message = (
                    "Your login expired, please sign in again."
                    if code in ("invalid_challenge", "stale_challenge")
                    else "Login failed."
                )
                return await self._render_login_error(request, data, message, status=err.status or 401)
        if result.device:
            response.set_cookie(
                TRUSTED_COOKIE, result.device["token"], **trusted_cookie_kwargs(result.device["max_age"])
            )
        guard = getattr(self, "_login_guard", None)
        if guard is not None:
            await guard.second_factor_completed(str(data["challenge"]))
        return response

    async def auth_login(self, request: web.Request):
        """Login page for OAuth2 resource owner authentication.

        FEAT-095 TASK-041 (D2): when ``OAUTH_UPSTREAM_IDP_BACKENDS`` is
        configured the page also offers the upstream providers, and a
        ``provider=`` selection hands the browser to that backend's normal
        login route.  With the setting empty this method behaves exactly as
        it did before the feature.
        """
        if request.method == "GET":
            data = dict(request.query)
            # Provider selected: park the authorize request and detour.
            provider = data.pop("provider", None)
            device_user_code = data.get("device_user_code")
            if provider and device_user_code:
                if any(data.get(key) for key in self.PENDING_AUTHORIZE_FIELDS):
                    raise web.HTTPBadRequest(reason="Device login cannot include an authorization request.")
                return await self._start_device_upstream_login(request, provider, str(device_user_code))
            if provider:
                return await self._start_upstream_login(request, provider, data)
            # Server-only template arguments: never taken from the query string.
            for key in ("pow_challenge", "pow_bits", "show_unlock"):
                data.pop(key, None)
            data["upstream_providers"] = self._upstream_providers()
            # Always server-side: a query-supplied ``action_url`` would let a crafted link
            # point the credential form at another origin (reflected XSS / phishing).
            data["action_url"] = str(request.app.router["nav_oauth2_login"].url_for())
            return await self._parser.view(filename="oauth/login.html", params=data)
        elif request.method == "POST":
            username, password, data = await self.get_login_form(request)
            # FEAT-108: refuse a malformed device code before any credential check.
            device_user_code = data.get("device_user_code")
            if device_user_code and not _DEVICE_USER_CODE_RE.fullmatch(str(device_user_code)):
                raise web.HTTPBadRequest(reason="Invalid device code.")
            guard = getattr(self, "_login_guard", None)
            admission = None
            # A blind refusal (429) can come out of either password outcome, so one
            # outer handler covers admission, failure and success.
            try:
                if guard is not None:
                    admission = await guard.admit(request, username, LoginProof.from_body(data))
                try:
                    user = await self._idp.authenticate_credentials(login=username, password=password)
                except IdentityStoreUnavailable as exc:
                    # An outage, not a wrong password: never counted as a failed login.
                    raise web.HTTPServiceUnavailable(reason="Auth: authentication temporarily unavailable.") from exc
                except (FailedAuth, UserNotFound) as exc:
                    if guard is not None:
                        await guard.failure(request, username, admission, unknown_user=isinstance(exc, UserNotFound))
                    # Same text for an unknown user and a wrong or missing password.
                    raise web.HTTPBadRequest(reason="Auth: Invalid Credentials") from exc
                except (ValidationError, InvalidAuth) as exc:
                    raise web.HTTPBadRequest(reason=f"Auth: User Invalid {exc}")
                except Exception as exc:
                    raise web.HTTPBadRequest(reason=f"Auth: Exception {exc}")

                if guard is not None:
                    await guard.success(request, username, admission, user=user)
            except LoginChallengeRequired as exc:
                return await self._render_login_challenge(request, data, exc.payload())
            except TooManyAttempts as exc:
                page = await self._render_login_error(
                    request, data, exc.message, status=429, show_unlock=bool(exc.unlock)
                )
                page.headers["Retry-After"] = str(exc.retry_after)
                return page
            finally:
                if guard is not None:
                    # An outcome that was not counted must not keep the attempt in flight.
                    await guard.release(username, admission)
            if not user_is_active(user):
                self.logger.warning("Oauth2: rejected login for a disabled user")
                raise web.HTTPForbidden(reason="Auth: User account is disabled.")

            response = self._authorize_redirect(request, data)
            if auth_conf.AUTH_BASIC_2FA_ENABLED:
                return await self._oauth2_second_factor(
                    request, user, data, response, username=username, admission=admission
                )

            # Establish the browser session for the resource owner: the
            # session cookie is written on this redirect, and /oauth2/authorize
            # reads it back on the next hop (see check_session).
            try:
                session = await self._create_user_session(request, user, response=response)
                if not session:
                    raise web.HTTPBadRequest(reason="Auth: unable to create the User session.")
            except web.HTTPException:
                raise
            except Exception as e:  # pylint: disable=W0703
                self.logger.error(f"Error creating session: {e}")
                raise web.HTTPBadRequest(reason=f"Auth: unable to create the User session: {e}") from e

            self._publish_login(user)
            self._set_login_device(response, user)
            if guard is not None:
                await guard.login_completed(username, admission)
            return response
        else:
            raise self.auth_error(reason=f"Invalid HTTP Login Method: {request.method}", status=400)

    # ------------------------------------------------------------------
    # token_request
    # ------------------------------------------------------------------

    async def token_request(self, request):
        """Token endpoint (authorization_code / client_credentials / refresh_token).

        FEAT-095 TASK-044: OAuth 2.1 requires the token request to be
        ``application/x-www-form-urlencoded`` (RFC 6749 §4.1.3).  Claude's
        client sends form; JSON-only servers are what make Claude fail, so we
        invert that — accept form, refuse JSON with **415**.
        """
        if request.method == "POST":
            # Read the RAW header, not request.content_type: aiohttp defaults
            # that property to "application/octet-stream" when the header is
            # absent, which would 415 every caller that simply omits it (and
            # which pre-FEAT-095 callers were allowed to do).
            raw_content_type = request.headers.get("Content-Type") or ""
            content_type = raw_content_type.split(";")[0].strip().lower()
            if content_type and content_type != "application/x-www-form-urlencoded":
                return JSONResponse(
                    {
                        "error": "invalid_request",
                        "error_description": (
                            "The token endpoint requires "
                            "application/x-www-form-urlencoded; "
                            f"got '{content_type}'."
                        ),
                    },
                    status=415,
                    headers={"Accept": "application/x-www-form-urlencoded"},
                )

        payload = await self.get_payload(request)
        # RFC 6749 §2.3.1 / RFC 8414: client_secret_basic as well as _post.
        payload = self._merge_basic_auth(request, payload)
        if isinstance(payload, web.Response):
            return payload
        record: dict = {}
        scope_token = _MINT_AUDIT.set(record)
        try:
            response = await self._dispatch_grant(payload, request)
        except (RuntimeError, aioredis.RedisError) as err:
            # A malformed live grant or a storage outage is retryable, never an invalid_grant.
            self.logger.error(f"Oauth2: grant storage unavailable: {type(err).__name__}")
            response = self._error_response(
                "temporarily_unavailable", "Token issuance temporarily unavailable.", status=503
            )
        finally:
            _MINT_AUDIT.reset(scope_token)
        # Published here only, after every lock of the grant handler was released.
        await self._audit_mint(request, payload.get("grant_type"), record, response)
        response.headers.update({"Cache-Control": "no-store", "Pragma": "no-cache"})
        return response

    async def _audit_mint(self, request: web.Request, grant_type: Any, record: dict, response: web.Response) -> None:
        """Publish the outcome of one token request. Never changes that outcome."""
        try:
            app = getattr(request, "app", None)
            client = record.get("client")
            tenant_id = getattr(client, "tenant_id", None)
            decision = record.get("decision")
            base = {
                "client_uid": getattr(client, "client_id", None),
                "grant_type": grant_type,
                "resource_id": getattr(decision, "resource_id", None),
                "resource": record.get("resource"),
            }
            reason = record.get("would_refuse")
            if decision is not None and decision.reason not in _POLICY_PASSED:
                reason = decision.reason
            if reason == REASON_UNAVAILABLE:
                await self._audit_dcr_event(
                    app, "oauth.policy.lookup_unavailable", tenant_id, {**base, "reason": reason, "outcome": "failed"}
                )
            elif reason and resource_policy.OAUTH_RESOURCE_ENFORCEMENT == "audit":
                await self._audit_dcr_event(
                    app, "oauth.policy.would_refuse", tenant_id, {**base, "reason": reason, "outcome": "refused"}
                )
            if response.status == 200:
                if record.get("jti"):
                    await self._audit_dcr_event(
                        app,
                        "oauth.token.issued",
                        tenant_id,
                        {
                            **base,
                            "user_id": record.get("user_id"),
                            "scopes": record.get("scopes"),
                            "jti": record.get("jti"),
                            "mode": resource_policy.OAUTH_RESOURCE_ENFORCEMENT,
                            "outcome": "success",
                        },
                    )
                return
            error = json.loads(response.body).get("error")
            if error in _POLLING_ERRORS:
                return
            await self._audit_dcr_event(
                app,
                "oauth.token.refused",
                tenant_id,
                {**base, "reason": reason or error, "outcome": "failed" if response.status >= 500 else "refused"},
            )
        except Exception as err:  # pylint: disable=W0703
            self.logger.warning(f"Oauth2: token audit failed: {type(err).__name__}")

    # ------------------------------------------------------------------
    # Mint-time resource policy
    # ------------------------------------------------------------------

    @staticmethod
    def _apply_resource_proof(token_data: dict, decision: Optional[ResourceDecision]) -> None:
        """Discard untrusted evidence before applying a fresh server decision."""
        token_data.pop("resource_authorization", None)
        if (
            decision is not None
            and decision.allowed
            and decision.checked
            and decision.resource is not None
            and type(decision.tenant_id) is int
            and decision.tenant_id > 0
        ):
            token_data["resource_authorization"] = {
                "tenant_id": decision.tenant_id,
                "resource": decision.resource,
            }

    def _supplied_target(self, payload: Mapping) -> tuple[Optional[str], Optional[web.Response]]:
        """Read the requested target. Omitted differs from empty, which enforce mode refuses."""
        if "resource" not in payload:
            return None, None
        value = payload.get("resource")
        if value == "" and resource_policy.OAUTH_RESOURCE_ENFORCEMENT != "enforce":
            return None, None
        if not validate_resource_uri(value):
            return None, self._error_response(
                "invalid_target", "The 'resource' parameter must be an absolute URI without a fragment."
            )
        return value, None

    def _provenance_refusal(self, grant: Any, client: Any) -> Optional[web.Response]:
        """Refuse a targeted grant without consent for this tenant (enforce mode).

        The old grant is never upgraded by a registry lookup.
        """
        if grant.resource_consent and grant.tenant_id is not None and grant.tenant_id == client.tenant_id:
            return None
        if resource_policy.OAUTH_RESOURCE_ENFORCEMENT != "enforce":
            _note_mint(would_refuse="missing_provenance")
            return None
        return self._error_response("invalid_grant", "Fresh authorization is required for this resource.")

    def _decision_refusal(self, decision: Optional[ResourceDecision]) -> Optional[web.Response]:
        """Map a refusing mint decision to its token-endpoint error."""
        _note_mint(decision=decision)
        if decision is None or decision.allowed:
            return None
        if decision.reason == REASON_UNAVAILABLE:
            return self._error_response(
                "temporarily_unavailable", "Token issuance temporarily unavailable.", status=503
            )
        self.logger.warning(f"OAuth2 resource policy refused client {decision.client_uid}: {decision.reason}")
        if decision.reason in ("gate_denied", "owner_required"):
            return self._error_response("invalid_grant", "Access for this user has been withdrawn.")
        return self._error_response("invalid_target", "The 'resource' is not available to this client.")

    @asynccontextmanager
    async def _machine_decision(
        self, request: web.Request, client: Any, resource: Optional[str]
    ) -> AsyncIterator[Optional[ResourceDecision]]:
        """Decide a machine grant in a bounded auth-pool transaction held until the caller ends.

        Without a connection the policy itself decides: audit keeps issuance
        open and enforce refuses as unavailable. No user lock is taken.
        """
        if resource is None:
            yield None
            return
        arguments = {"resource": resource, "user_id": None, "device": False, "stage": "machine"}
        holder = conn = None
        if resource_policy.OAUTH_RESOURCE_ENFORCEMENT != "off":
            try:
                pool = self._auth_pool(request)
                holder = await acquire_bounded(pool, auth_conf.AUTH_MFA_LOCK_TIMEOUT)
                conn = await holder.__aenter__()
                await conn.transaction()
                limit = f"{max(int(auth_conf.AUTH_MFA_LOCK_TIMEOUT * 1000), 1)}ms"
                await conn.fetchval("SELECT set_config('lock_timeout', $1, true)", limit)
            except Exception as err:  # pylint: disable=W0703
                self.logger.warning(f"Oauth2: resource policy connection unavailable: {type(err).__name__}")
                if conn is not None:
                    await self._close_machine_connection(holder, conn)
                elif holder is not None:
                    await self._close_machine_connection(holder, None)
                holder = conn = None
        try:
            yield await authorize_resource(conn, client, **arguments)
        finally:
            if holder is not None:
                await self._close_machine_connection(holder, conn)

    async def _close_machine_connection(self, holder: Any, conn: Any) -> None:
        """End the read-only policy transaction, releasing its locks, and return the connection."""
        try:
            if conn is not None:
                await conn.rollback()
        except Exception as err:  # pylint: disable=W0703
            self.logger.warning(f"Oauth2: cannot end the policy transaction: {type(err).__name__}")
        finally:
            try:
                await holder.__aexit__(None, None, None)
            except Exception as err:  # pylint: disable=W0703
                self.logger.warning(f"Oauth2: cannot release the policy connection: {type(err).__name__}")

    async def _discard_minted(self, refresh_token: Optional[str] = None, jti: Optional[str] = None) -> None:
        """Best-effort invalidation of credentials written before a failed issuance."""
        writes = []
        if refresh_token:
            writes.append((getattr(self.refresh_token_storage, "revoke_token", None), (refresh_token, "cascade")))
        if jti:
            writes.append((getattr(self.access_token_storage, "revoke", None), (jti,)))
        for write, args in writes:
            if write is None:
                continue
            try:
                await write(*args)
            except Exception as err:  # pylint: disable=W0703
                self.logger.error(f"Oauth2: cannot invalidate a partial issuance: {type(err).__name__}")

    def _device_state_refusal(self, current: Any, reviewed: Any) -> Optional[web.Response]:
        """Refuse a finished device record, or one whose verified target or owner changed."""
        from .models import DeviceCodeStatus

        if current is None:
            return JSONResponse({"error": "expired_token"}, status=400)
        if current.status == DeviceCodeStatus.DENIED:
            return JSONResponse({"error": "access_denied"}, status=400)
        if current.status == DeviceCodeStatus.CONSUMED:
            return JSONResponse({"error": "expired_token"}, status=400)
        fields = ("client_id", "tenant_id", "resource", "user_id", "auth_code")
        if any(getattr(current, name) != getattr(reviewed, name) for name in fields):
            return self._error_response("invalid_grant", "Invalid device authorization carrier.")
        return None

    async def _claim_device(self, dc: Any) -> Optional[web.Response]:
        """Consume the approved device by CAS. ``None`` means this poll won."""
        from .models import DeviceCodeStatus

        unavailable = ("temporarily_unavailable", "Device polling temporarily unavailable.")
        current = dc
        for _ in range(3):
            replacement = current.model_copy(deep=True)
            replacement.status = DeviceCodeStatus.CONSUMED
            replacement.last_polled_at = _now()
            try:
                claimed = await self.device_code_storage.compare_and_set_device(current, replacement)
            except Exception:  # pylint: disable=W0703
                return self._error_response(*unavailable, status=503)
            if claimed:
                return None
            current = await self.device_code_storage.get_by_device_code(dc.device_code)
            refusal = self._device_state_refusal(current, dc)
            if refusal is not None:
                return refusal
            if current.status != DeviceCodeStatus.APPROVED:
                return JSONResponse({"error": "expired_token"}, status=400)
        return self._error_response(*unavailable, status=503)

    async def _dispatch_grant(self, payload: dict, request: web.Request) -> web.Response:
        """Handle a single validated token request."""
        grant_type = payload.get("grant_type")
        if not grant_type:
            return self._error_response("invalid_request", "Missing grant_type.")

        if grant_type == "authorization_code":
            return await self._handle_authorization_code(payload, request)
        elif grant_type == "client_credentials":
            return await self._handle_client_credentials(payload, request)
        elif grant_type == "refresh_token":
            return await self._handle_refresh_token(payload, request)
        elif grant_type == DEVICE_CODE_GRANT:
            return await self._handle_device_code(payload, request)
        else:
            return self._error_response(
                "unsupported_grant_type",
                f"grant_type '{grant_type}' is not supported.",
                status=400,
            )

    def _invalid_code(self) -> web.Response:
        """Keep unknown, expired and consumed codes indistinguishable."""
        return self._error_response("invalid_grant", "Invalid or expired authorization code.")

    @staticmethod
    def _redirect_matches(binding, payload: Mapping) -> bool:
        redirect = payload.get("redirect_uri")
        return not (redirect or binding.redirect_uri_supplied) or redirect == binding.redirect_uri

    @staticmethod
    def _pkce_error(binding, payload: Mapping, *, require_pkce: bool) -> Optional[str]:
        verifier = payload.get("code_verifier")
        if binding.code_challenge:
            if not verifier:
                return "code_verifier required."
            if not pkce_verify(verifier, binding.code_challenge, binding.code_challenge_method or "S256"):
                return "PKCE verification failed."
        elif verifier:
            return "Unexpected code_verifier."
        elif require_pkce:
            return "PKCE required for public clients."
        return None

    async def _handle_authorization_code(self, payload, request, *, device_origin: bool = False, device: Any = None):
        """Handle authorization_code grant.

        B1: expires_in is int seconds.
        B2: confidential client verified with hmac.compare_digest.
        B3: redirect_uri exact-match (already checked at authorize; recheck here).
        B5: single-use code enforcement.
        TASK-025 PKCE: verify code_verifier.
        TASK-027: jti mint + AccessTokenRecord persist.

        ``device`` is the approved device record of a device-code poll. It is
        consumed here, after every check and before the carrier.
        """
        code = payload.get("code")
        if not code:
            return self._error_response("invalid_request", "Missing code.", status=400)

        self._check_reuse_stores()
        client_id = payload.get("client_id")

        # B5: fetch and validate code.
        auth_code = await self.code_storage.get_code(code)
        if not auth_code:
            if device_origin:
                return self._invalid_code()
            return await self._handle_missing_code(code, payload, request)

        # B5: reject if already used.
        if auth_code.used:
            # Delete the compromised code.
            await self.code_storage.delete_code(code)
            return self._invalid_code()

        # B5: reject if expired.
        if _now() > auth_code.expires_at:
            await self.code_storage.delete_code(code)
            return self._invalid_code()

        # Validate client_id matches what was stored.
        if auth_code.client.client_id != client_id:
            return self._invalid_client(request, "client_id mismatch.")

        # Device carriers can only be exchanged by the device-code handler.  The
        # origin is a private call argument, never a client-supplied payload flag.
        is_device_carrier = auth_code.response_type == "device_code"
        if is_device_carrier != device_origin:
            return self._error_response("invalid_grant", "Authorization code grant is not valid for this carrier.")

        # Device-origin carriers have no redirect URI; normal carriers retain
        # the exact-match check.
        if not device_origin and not self._redirect_matches(auth_code, payload):
            return self._error_response("invalid_grant", "redirect_uri does not match the authorization request.")

        # Fetch the live client.
        client = await self.client_storage.get_client(client_id, request=request)
        if not client:
            return self._invalid_client(request, "Unknown client.")
        _note_mint(client=client)

        # B2: authenticate the client (confidential clients must present
        # their secret; an empty stored secret never authenticates).
        rejected = self._public_client_refused(client) or self._authenticate_client(client, payload, request)
        if rejected is not None:
            return rejected

        # The client must be registered for the grant being exercised.
        grant_type = DEVICE_CODE_GRANT if device_origin else "authorization_code"
        if not self._client_allows_grant(client, grant_type):
            return self._unauthorized_client(grant_type)

        if getattr(client, "registration_source", None) == "dcr":
            rejected = self._validate_scopes(client, auth_code.scope.split())
            if rejected is not None:
                return rejected

        pkce_error = self._pkce_error(
            auth_code, payload, require_pkce=self._is_public_client(client) and OAUTH_REQUIRE_PKCE_PUBLIC
        )
        if pkce_error:
            return self._error_response("invalid_grant", pkce_error)

        # FEAT-095 TASK-044 (RFC 8707): a `resource` on the token request must
        # match the one the code was issued for; otherwise fall back to the
        # code's own value.  Downgrading silently would let a client swap the
        # audience after consent.
        enforce = resource_policy.OAUTH_RESOURCE_ENFORCEMENT == "enforce"
        requested_resource, rejected = self._supplied_target(payload)
        if rejected is not None:
            return rejected
        code_resource = auth_code.resource or None
        resource = code_resource or requested_resource
        _note_mint(resource=resource)
        if requested_resource and requested_resource != code_resource:
            if code_resource or enforce:
                return self._error_response(
                    "invalid_target",
                    "The 'resource' does not match the authorization request.",
                )
            # Compatibility only: an introduced target never inherits consent.
            _note_mint(would_refuse="target_introduced")
        if code_resource:
            rejected = self._provenance_refusal(auth_code, client)
            if rejected is not None:
                return rejected

        # TASK-024: user_id comes from the auth code, never from client.user.
        user_id = auth_code.user_id
        try:
            async with self._user_generation(request, user_id) as (conn, generation):
                if auth_code.generation != generation:
                    await self.code_storage.delete_code(code)
                    return self._error_response("invalid_grant", "Authorization code is no longer valid.")
                if device is not None:
                    current = await self.device_code_storage.get_by_device_code(device.device_code)
                    rejected = self._device_state_refusal(current, device)
                    if rejected is not None:
                        return rejected
                # Decided on the lock connection, before anything is consumed. The shared
                # resource locks it takes are held until the credentials are indexed.
                decision = None
                if resource is not None:
                    decision = await authorize_resource(
                        conn,
                        client,
                        resource=resource,
                        user_id=user_id,
                        device=device_origin,
                        stage="exchange",
                    )
                    rejected = self._decision_refusal(decision)
                    if rejected is not None:
                        return rejected
                # FEAT-108: resolve the owner before consuming the code.  A
                # transient identity-store outage therefore leaves it retryable.
                # ``claim_code``/``release_claim`` are optional storage
                # capabilities: a storage without them (e.g. the in-memory one)
                # relies on the atomic consume operation.
                claim = getattr(self.code_storage, "claim_code", None)
                if claim is not None and not await claim(code):
                    # A held claim does not mean the code was consumed: only a
                    # consumed (or vanished) code is fatal for the client.
                    current = await self.code_storage.get_code(code)
                    if current is None or current.used:
                        return await self._refuse_reused_code(code, client, payload, generation, user_id, device_origin)
                    # Another redemption of this still-unconsumed code is in
                    # flight (e.g. waiting out an outage): ask the client to retry.
                    return self._error_response(
                        "server_error",
                        "The authorization code is being redeemed; retry shortly.",
                        status=503,
                    )
                release = getattr(self.code_storage, "release_claim", None)
                try:
                    owner = await self._resolve_resource_owner(user_id)
                except (UserNotFound, FailedAuth):
                    await self.code_storage.mark_used(code)
                    await self.code_storage.delete_code(code)
                    return self._error_response("invalid_grant", "The resource owner of this grant cannot be resolved.")
                except IdentityStoreUnavailable:
                    if release is not None:
                        await release(code)
                    return self._owner_store_unavailable()
                except BaseException:
                    # Any other failure before the code is consumed must not
                    # leave the claim held (it would block a retry for its TTL).
                    if release is not None:
                        await release(code)
                    raise
                # B5: consume the code, leaving a receipt that attributes its tokens.
                # Device carriers keep their private path and have no lineage.
                issuance_id = None if device_origin else secrets.token_urlsafe(24)
                try:
                    if device is not None:
                        rejected = await self._claim_device(device)
                        if rejected is not None:
                            if release is not None:
                                await release(code)
                            return rejected
                    if device_origin:
                        consumed = await self.code_storage.mark_used(code)
                    else:
                        consumed = await self.code_storage.consume_with_receipt(code, auth_code, issuance_id)
                except BaseException:
                    if release is not None:
                        await release(code)
                    raise
                if not consumed:
                    # A concurrent exchange already consumed this code (RFC 6749 §4.1.2: single use).
                    return await self._refuse_reused_code(code, client, payload, generation, user_id, device_origin)
                if device_origin:
                    await self.code_storage.delete_code(code)
                # Bind the session only once this request owns the code: the
                # session is shared per identity, so a redeemer that lost
                # the consume race must not have rewritten it (issue:42d67472eccd).
                try:
                    session_claims = await self._token_session_claims(request, user_id, conn=conn, user=owner)
                except Exception as exc:  # pylint: disable=W0703
                    # The code is already consumed, so a session-store failure
                    # must not cost the client its grant: issue the token
                    # unbound, as when no session can be created; the next
                    # refresh binds one. Class name only (DSN fragments).
                    self.logger.error(f"Oauth2: cannot bind a session for user_id={user_id}: {type(exc).__name__}")
                    session_claims = {}

                try:
                    response = await self._issue_code_tokens(
                        client,
                        auth_code,
                        session_claims,
                        resource,
                        device_origin=device_origin,
                        issuance_id=issuance_id,
                        decision=decision,
                    )
                except Exception as err:  # pylint: disable=W0703
                    # The code is consumed: release no token, keep the receipt, drop partial descendants.
                    self.logger.error(f"Oauth2: token issuance failed after consumption: {type(err).__name__}")
                    if issuance_id:
                        try:
                            revoked = await self.access_token_storage.revoke_code_family(
                                user_id, client.client_id, issuance_id
                            )
                            if revoked is False:
                                raise RuntimeError("Partial issuance revocation failed")
                        except Exception as revoke_err:  # pylint: disable=W0703
                            # The receipt stays, so a proven replay can still revoke this issuance.
                            self.logger.error(
                                f"Oauth2: cannot revoke partial issuance {issuance_id}: {type(revoke_err).__name__}"
                            )
                    return self._error_response(
                        "temporarily_unavailable", "Token issuance temporarily unavailable.", status=503
                    )
        except (SecurityStateError, MfaStorageError) as err:
            self.logger.error(f"Oauth2: token issuance unavailable: {type(err).__name__}")
            return self._error_response(
                "temporarily_unavailable", "Token issuance temporarily unavailable.", status=503
            )

        return JSONResponse(response, status=200)

    async def _issue_code_tokens(
        self,
        client,
        auth_code,
        session_claims: dict,
        resource: Optional[str],
        *,
        device_origin: bool,
        issuance_id,
        decision: Optional[ResourceDecision] = None,
    ) -> dict:
        """Mint and index the tokens of one consumed code. Nothing is returned before it is indexed."""
        user_id = auth_code.user_id
        scope = auth_code.scope
        # TASK-027: mint jti.
        jti = str(uuid4())
        token_data = stamp_generation(
            {
                "user_id": user_id,
                "client_id": client.client_id,  # public uid in JWT claim
                # Lets a resource server refuse tokens of public
                # clients (OAUTH_ALLOW_PUBLIC_CLIENTS).
                "client_type": self._client_type_claim(client),
                "scope": scope,
                "jti": jti,
                # Bind the token to a session so the auth middleware,
                # @is_authenticated() and @user_session() can resolve the user.
                **session_claims,
            },
            auth_code.generation,
        )
        if auth_code.mfa and auth_code.amr:
            token_data["mfa"] = True
            token_data["amr"] = list(auth_code.amr)
        self._apply_resource_proof(token_data, decision)

        # TASK-029: audience = 'user' for 3LO tokens; TASK-044 appends the
        # canonical resource when one was requested (list-valued aud).
        public_device = device_origin and self._is_public_client(client)
        token_ttl = min(OAUTH_ACCESS_TOKEN_TTL, 600) if public_device else OAUTH_ACCESS_TOKEN_TTL
        access_token, _, exp_abs, scheme = self._idp.create_token(
            token_data,
            expiration=token_ttl,
            audience=self._resource_audience("user", resource),
        )
        jti = self._signed_jti(access_token, jti)

        # B1: expires_in is seconds (not an absolute timestamp).
        now_utc = _now_utc()
        expires_in = int(exp_abs - now_utc.timestamp())

        refresh_token_str = None
        if public_device:
            issue_refresh = (
                self._device_refresh_allowed(client)
                and auth_code.code_challenge
                and (auth_code.code_challenge_method or "S256") == "S256"
            )
        else:
            issue_refresh = "offline_access" in scope.split() and self._client_allows_grant(client, "refresh_token")
        if issue_refresh:
            refresh_token_str = secrets.token_urlsafe(48)
            now = _now()
            sliding_ttl = timedelta(seconds=OAUTH_REFRESH_TOKEN_TTL)
            absolute_ttl = timedelta(seconds=OAUTH_REFRESH_ABSOLUTE_TTL)
            if public_device:
                absolute_ttl = min(absolute_ttl, timedelta(days=30))
                sliding_ttl = min(sliding_ttl, absolute_ttl)
            rt = OauthRefreshToken(
                public_device=public_device,
                resource=resource,
                tenant_id=client.tenant_id,
                # Only the consented target of this code; an introduced one has none.
                resource_consent=bool(resource and auth_code.resource == resource and auth_code.resource_consent),
                device_origin=device_origin,
                client=client,
                user_id=user_id,
                refresh_token=refresh_token_str,
                scope=scope,
                issued_at=now,
                expires_at=now + sliding_ttl,
                absolute_expires_at=now + absolute_ttl,
                mfa=bool(auth_code.mfa and auth_code.amr),
                amr=list(auth_code.amr) if auth_code.mfa and auth_code.amr else None,
                generation=auth_code.generation,
                issuance_id=issuance_id,
            )
            if await self.refresh_token_storage.save_token(rt) is False:
                raise RuntimeError("Refresh token write failed")

        # TASK-027: persist access token jti.
        if self.access_token_storage:
            rec = OauthAccessTokenRecord(
                jti=jti,
                user_id=user_id,
                client_id=client.client_id,
                client_pk=client.client_pk,
                scope=scope,
                tenant_id=client.tenant_id,
                resource=resource,
                device_origin=device_origin,
                issued_at=_now(),
                expires_at=datetime.fromtimestamp(exp_abs),
                issuance_id=issuance_id,
            )
            try:
                await self._save_grant_token(rec)
            except BaseException:
                # With a lineage the caller revokes the whole family; a device grant has none.
                if not issuance_id:
                    await self._discard_minted(refresh_token=refresh_token_str)
                raise
        _note_mint(jti=jti, user_id=user_id, scopes=scope)

        response = {
            "access_token": access_token,
            "token_type": scheme,
            "expires_in": expires_in,
            "scope": scope,
        }
        if refresh_token_str:
            response["refresh_token"] = refresh_token_str
        return response

    @classmethod
    def _replay_is_proven(cls, receipt: OauthCodeReceipt, client, payload: Mapping) -> bool:
        """Whether a second exchange proves the same possession as the first (RFC 6749 §4.1.2)."""
        if receipt.client_id != client.client_id or not cls._redirect_matches(receipt, payload):
            return False
        public = cls._is_public_client(client)
        if public and (receipt.code_challenge_method or "S256") != "S256":
            return False
        return cls._pkce_error(receipt, payload, require_pkce=public) is None

    async def _refuse_reused_code(
        self, code: str, client, payload: Mapping, generation: int, user_id: int, device_origin: bool = False
    ) -> web.Response:
        """Re-read proof under the owner's lock. Device carriers never have receipts."""
        if device_origin:
            return self._invalid_code()
        receipt = await self.code_storage.get_receipt(code)
        if (
            receipt is not None
            and receipt.user_id == user_id
            and receipt.generation == generation
            and self._replay_is_proven(receipt, client, payload)
        ):
            try:
                revoked = await self.access_token_storage.revoke_code_family(
                    receipt.user_id, receipt.client_id, receipt.issuance_id
                )
                if revoked is False:
                    raise RuntimeError("Code family revocation failed")
            except Exception:
                self.logger.error(
                    "OAuth2: revoking reused-code issuance %s failed; its tokens may still be active",
                    receipt.issuance_id,
                )
                raise
            self.logger.warning(f"OAuth2: authorization code reuse, issuance {receipt.issuance_id} revoked")
        return self._invalid_code()

    async def _handle_missing_code(self, code: str, payload: Mapping, request) -> web.Response:
        """Answer an exchange whose code is gone: unknown, expired or already consumed."""
        invalid = self._invalid_code()
        receipt = await self.code_storage.get_receipt(code)
        if receipt is None:
            return invalid
        client_id = payload.get("client_id")
        if receipt.client_id != client_id:
            return invalid
        client = await self.client_storage.get_client(client_id, request=request)
        if not client:
            return self._invalid_client(request, "Unknown client.")
        rejected = self._public_client_refused(client) or self._authenticate_client(client, payload, request)
        if rejected is not None:
            return rejected
        if not self._client_allows_grant(client, "authorization_code"):
            return self._unauthorized_client("authorization_code")
        if not self._replay_is_proven(receipt, client, payload):
            return invalid
        try:
            async with self._user_generation(request, receipt.user_id) as (_conn, generation):
                return await self._refuse_reused_code(code, client, payload, generation, receipt.user_id)
        except (SecurityStateError, MfaStorageError) as err:
            self.logger.error(f"Oauth2: code reuse handling unavailable: {type(err).__name__}")
            return self._error_response(
                "temporarily_unavailable", "Token issuance temporarily unavailable.", status=503
            )

    @staticmethod
    def _signed_jti(access_token: str, fallback: str) -> str:
        """Read only our freshly minted token. The IdP replaces the input jti."""
        try:
            encoded = access_token.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
            return claims.get("jti", fallback)
        except (IndexError, TypeError, ValueError):
            return fallback

    async def _save_grant_token(self, record: OauthAccessTokenRecord) -> None:
        """Use the grant index when the storage supports cascading revocation."""
        storage = self.access_token_storage
        if record.issuance_id:
            save = storage.save_grant_token
        else:
            save = getattr(storage, "save_grant_token", None) or storage.save
        if await save(record) is False:
            raise RuntimeError("Access token indexing failed")

    async def _handle_client_credentials(self, payload, request):
        """Handle client_credentials grant (2LO).

        B2: client_secret verified via hmac.compare_digest.
        TASK-029: audience = 'app'.
        """
        client_id = payload.get("client_id")

        client = await self.client_storage.get_client(client_id, request=request)
        if not client:
            return self._invalid_client(request, "Unknown client.")
        _note_mint(client=client)

        # RFC 6749 §4.4: this grant MUST only be used by confidential clients.
        # A public client cannot authenticate, so it can never be the subject
        # of a token that represents the client itself.
        if self._is_public_client(client):
            return self._unauthorized_client("client_credentials")
        rejected = self._authenticate_client(client, payload, request)
        if rejected is not None:
            return rejected
        if not self._client_allows_grant(client, "client_credentials"):
            return self._unauthorized_client("client_credentials")

        # RFC 6749 §3.3: the granted scope never exceeds what is registered
        # for the client; with no scope requested, the registered set is used.
        scope = str(payload.get("scope") or "").strip() or " ".join(self._registered_scopes(client))
        rejected = self._validate_scopes(client, scope.split())
        if rejected is not None:
            return rejected

        jti = str(uuid4())
        token_data = {
            "client_id": client.client_id,
            "client_type": "confidential",
            "scope": scope,
            "jti": jti,
        }

        # FEAT-095 TASK-044 (RFC 8707): client_credentials may also target a
        # resource; there is no code to carry it, so it comes off the request.
        cc_resource, rejected = self._supplied_target(payload)
        if rejected is not None:
            return rejected
        _note_mint(resource=cc_resource)

        # The policy transaction stays open until the token is indexed.
        async with self._machine_decision(request, client, cc_resource) as decision:
            rejected = self._decision_refusal(decision)
            if rejected is not None:
                return rejected
            self._apply_resource_proof(token_data, decision)

            # TASK-029: audience = 'app' for 2LO tokens; TASK-044 appends the
            # canonical resource when one was requested (list-valued aud).
            access_token, _, exp_abs, scheme = self._idp.create_token(
                token_data,
                expiration=OAUTH_ACCESS_TOKEN_TTL,
                audience=self._resource_audience("app", cc_resource),
            )
            jti = self._signed_jti(access_token, jti)

            now_utc = _now_utc()
            expires_in = int(exp_abs - now_utc.timestamp())

            # TASK-027: persist jti record (user_id = None for machine-to-machine).
            if self.access_token_storage:
                rec = OauthAccessTokenRecord(
                    jti=jti,
                    user_id=None,
                    client_id=client.client_id,
                    client_pk=client.client_pk,
                    scope=scope,
                    tenant_id=client.tenant_id,
                    resource=cc_resource,
                    issued_at=_now(),
                    expires_at=datetime.fromtimestamp(exp_abs),
                )
                if await self.access_token_storage.save(rec) is False:
                    raise RuntimeError("Access token indexing failed")
        _note_mint(jti=jti, scopes=scope)

        return JSONResponse(
            {"access_token": access_token, "token_type": scheme, "expires_in": expires_in, "scope": scope},
            status=200,
        )

    @staticmethod
    def _device_refresh_allowed(client):
        return (
            bool(OAUTH_DEVICE_REFRESH_CLIENT_ID)
            and client.client_id == OAUTH_DEVICE_REFRESH_CLIENT_ID
            and client.client_type == "public"
            and client.registration_source == "static"
        )

    async def _handle_refresh_token(self, payload, request):
        """Handle refresh_token grant.

        TASK-024: user_id read from refresh token, not from client.user.
        TASK-026: rotation + reuse detection + absolute expiry + offline_access.
        """
        self._check_reuse_stores()
        refresh_token = payload.get("refresh_token")
        client_id = payload.get("client_id")

        if not refresh_token:
            return self._error_response("invalid_request", "Missing refresh_token.")

        client = await self.client_storage.get_client(client_id, request=request)
        if not client:
            return self._invalid_client(request, "Unknown client.")
        _note_mint(client=client)

        # B2: confidential client must verify secret.
        rejected = self._public_client_refused(client) or self._authenticate_client(client, payload, request)
        if rejected is not None:
            return rejected

        rt = await self.refresh_token_storage.get_token(refresh_token)
        if not rt:
            return self._error_response("invalid_grant", "Invalid refresh token.")

        if rt.client.client_id != client_id:
            return self._error_response("invalid_grant", "Token does not belong to this client.")

        if not rt.public_device and not self._client_allows_grant(client, "refresh_token"):
            return self._unauthorized_client("refresh_token")
        if rt.public_device and not self._device_refresh_allowed(client):
            return self._error_response("invalid_grant", "Device refresh is disabled for this client.")
        rotate = self._is_public_client(client) or rt.public_device or OAUTH_REFRESH_ROTATION

        # TASK-026: Reuse detection — if already rotated, revoke chain.
        if rt.revoked:
            if rt.revoked_reason == "rotated" and rotate:
                await self.refresh_token_storage.revoke_chain(refresh_token)
            return self._error_response("invalid_grant", "Refresh token has been revoked.")

        # FEAT-095 TASK-042: ACCESS GATE — re-checked on every refresh.
        # The admin revoke endpoint cascades the refresh chain, but turning
        # the gate on globally (or setting enforce_access_gate on an existing
        # client) does not walk existing tokens; without this check, refresh
        # tokens minted while the client was ungated would keep working
        # indefinitely, silently outliving the policy change.
        if not await self._gate_permits(request, client, rt.user_id):
            await self.refresh_token_storage.revoke_chain(refresh_token)
            return self._error_response(
                "invalid_grant",
                "Access for this user has been withdrawn.",
            )

        now = _now()

        # TASK-026: sliding expiry check.
        if rt.expires_at <= now:
            return self._error_response("invalid_grant", "Refresh token expired.")

        # TASK-026: absolute expiry check.
        if rt.absolute_expires_at <= now:
            await self.refresh_token_storage.revoke_token(refresh_token, "expired")
            return self._error_response("invalid_grant", "Refresh token absolute lifetime exceeded.")

        # TASK-024: user_id always from the refresh token.
        user_id = rt.user_id
        try:
            async with self._user_generation(request, user_id) as (conn, generation):
                if rt.generation != generation:
                    await self.refresh_token_storage.revoke_chain(refresh_token)
                    return self._error_response("invalid_grant", "Refresh token is no longer valid.")
                # Re-read under the user lock: a concurrent refresh of the same token may have rotated it
                # after the pre-lock read above (rotation race / reuse detection).
                current = await self.refresh_token_storage.get_token(refresh_token)
                if not current:
                    return self._error_response("invalid_grant", "Invalid refresh token.")
                if current.revoked:
                    if current.revoked_reason == "rotated" and rotate:
                        await self.refresh_token_storage.revoke_chain(refresh_token)
                    return self._error_response("invalid_grant", "Refresh token has been revoked.")
                scope = payload.get("scope", rt.scope)
                if getattr(client, "registration_source", None) == "dcr":
                    rejected = self._validate_scopes(client, scope.split())
                    if rejected is not None:
                        return rejected
                # Scope narrowing only.
                if set(scope.split()) - set(rt.scope.split()):
                    return self._error_response("invalid_scope", "Cannot widen scope during refresh.")

                # The audience is the stored one; a refresh can never change it.
                resource = rt.resource or None
                device_origin = rt.device_origin is True or rt.public_device is True
                _note_mint(resource=resource)
                if "resource" in payload and (not resource or payload.get("resource") != resource):
                    if resource_policy.OAUTH_RESOURCE_ENFORCEMENT == "enforce":
                        return self._error_response(
                            "invalid_target", "The 'resource' does not match the original grant."
                        )
                    _note_mint(would_refuse="target_changed")
                decision = None
                if resource is not None:
                    rejected = self._provenance_refusal(rt, client)
                    if rejected is not None:
                        return rejected
                    # Current permission, before rotation and held until it is published.
                    decision = await authorize_resource(
                        conn,
                        client,
                        resource=resource,
                        user_id=user_id,
                        device=device_origin,
                        stage="refresh",
                    )
                    rejected = self._decision_refusal(decision)
                    if rejected is not None:
                        return rejected

                # FEAT-108 (D6): check the owner before rotation. A confirmed
                # missing or disabled owner revokes its chain; an outage does not.
                try:
                    session_claims = await self._token_session_claims(request, user_id, conn=conn)
                except (UserNotFound, FailedAuth):
                    await self.refresh_token_storage.revoke_chain(refresh_token)
                    return self._error_response("invalid_grant", "The resource owner of this grant cannot be resolved.")
                except IdentityStoreUnavailable:
                    return self._owner_store_unavailable()

                jti = str(uuid4())
                token_data = stamp_generation(
                    {
                        "user_id": user_id,
                        "client_id": client.client_id,
                        "client_type": self._client_type_claim(client),
                        "scope": scope,
                        "jti": jti,
                        # Same session binding as the authorization_code grant.
                        **session_claims,
                    },
                    rt.generation,
                )
                if rt.mfa and rt.amr:
                    token_data["mfa"] = True
                    token_data["amr"] = list(rt.amr)

                self._apply_resource_proof(token_data, decision)

                token_ttl = min(OAUTH_ACCESS_TOKEN_TTL, 600) if rt.public_device else OAUTH_ACCESS_TOKEN_TTL
                access_token, _, exp_abs, scheme = self._idp.create_token(
                    token_data,
                    expiration=token_ttl,
                    audience=self._resource_audience("user", rt.resource),
                )
                jti = self._signed_jti(access_token, jti)
                now_utc = _now_utc()
                expires_in = int(exp_abs - now_utc.timestamp())

                # TASK-027: persist new jti.
                if self.access_token_storage:
                    rec = OauthAccessTokenRecord(
                        jti=jti,
                        user_id=user_id,
                        client_id=client.client_id,
                        client_pk=client.client_pk,
                        scope=scope,
                        tenant_id=client.tenant_id,
                        resource=resource,
                        device_origin=device_origin,
                        issued_at=now,
                        expires_at=datetime.fromtimestamp(exp_abs),
                        issuance_id=rt.issuance_id,
                    )
                    await self._save_grant_token(rec)

                response = {
                    "access_token": access_token,
                    "token_type": scheme,
                    "expires_in": expires_in,
                    "scope": scope,
                }

                # TASK-026: rotation.
                if rotate:
                    new_refresh_token = secrets.token_urlsafe(48)
                    sliding_ttl = timedelta(seconds=OAUTH_REFRESH_TOKEN_TTL)
                    expires_at = now + sliding_ttl
                    if rt.public_device:
                        expires_at = min(expires_at, rt.absolute_expires_at)
                    new_rt = OauthRefreshToken(
                        public_device=rt.public_device,
                        resource=rt.resource,
                        tenant_id=client.tenant_id,
                        resource_consent=rt.resource_consent is True,
                        device_origin=device_origin,
                        client=client,
                        user_id=user_id,
                        refresh_token=new_refresh_token,
                        scope=scope,
                        parent_token=refresh_token,
                        issued_at=now,
                        expires_at=expires_at,
                        absolute_expires_at=rt.absolute_expires_at,  # copy from chain root
                        mfa=rt.mfa,
                        amr=list(rt.amr) if rt.amr else None,
                        generation=rt.generation,
                        issuance_id=rt.issuance_id,
                    )
                    try:
                        if await self.refresh_token_storage.save_token(new_rt) is False:
                            raise RuntimeError("Refresh token rotation failed")
                        # Mark old token as rotated.
                        if await self.refresh_token_storage.revoke_token(refresh_token, "rotated") is False:
                            raise RuntimeError("Parent refresh token revocation failed")
                    except BaseException:
                        # The new refresh value was never disclosed; the signed token is revoked.
                        await self._discard_minted(jti=jti)
                        raise
                    response["refresh_token"] = new_refresh_token
                else:
                    response["refresh_token"] = refresh_token
                _note_mint(jti=jti, user_id=user_id, scopes=scope)
        except (SecurityStateError, MfaStorageError) as err:
            self.logger.error(f"Oauth2: token refresh unavailable: {type(err).__name__}")
            return self._error_response("temporarily_unavailable", "Token refresh temporarily unavailable.", status=503)

        return JSONResponse(response, status=200)

    # ------------------------------------------------------------------
    # _handle_device_code (FEAT-094 TASK-036, RFC 8628 §3.4-3.5)
    # ------------------------------------------------------------------

    async def _handle_device_code(self, payload, request):
        """Handle grant_type=urn:ietf:params:oauth:grant-type:device_code.

        D-2: on approval, delegates to the existing authorization_code exchange
        via the stored auth_code carrier.  This gives device tokens the same
        owner binding and single-use checks as regular authorization codes.
        Public device refresh requires an explicitly configured client.

        State machine per RFC 8628 §3.5:
          too_soon     → slow_down  (+ bump interval)
          pending      → authorization_pending
          denied       → access_denied
          expired/unknown → expired_token
          approved     → verify PKCE → delegate to auth_code exchange
          consumed     → expired_token (single-use guard)
        """
        from .models import DeviceCodeStatus

        device_code_str = payload.get("device_code", "")
        client_id = payload.get("client_id", "")
        if not device_code_str:
            return self._error_response("invalid_request", "Missing device_code.", status=400)

        client = await self.client_storage.get_client(client_id, request=request)
        if not client:
            return self._invalid_client(request, "Unknown client.")
        _note_mint(client=client)
        rejected = self._public_client_refused(client) or self._authenticate_client(client, payload, request)
        if rejected is not None:
            return rejected
        if not self._client_allows_grant(client, DEVICE_CODE_GRANT):
            return self._unauthorized_client(DEVICE_CODE_GRANT)

        dc = await self.device_code_storage.get_by_device_code(device_code_str)
        if not dc:
            return self._error_response("expired_token", "Unknown or expired device_code.", status=400)

        # Client match.
        if not client_id or dc.client_id != client_id:
            return self._invalid_client(request, "device_code does not belong to this client.")

        for _ in range(3):
            now = _now()
            decision = _poll_decision(dc, now)

            if decision == "access_denied":
                return JSONResponse({"error": "access_denied"}, status=400)

            if decision == "expired_token":
                return JSONResponse({"error": "expired_token"}, status=400)

            if decision in {"slow_down", "authorization_pending"}:
                replacement = dc.model_copy(deep=True)
                replacement.last_polled_at = now
                if decision == "slow_down":
                    replacement.interval += OAUTH_DEVICE_SLOW_DOWN_INCREMENT
                try:
                    published = await self.device_code_storage.compare_and_set_device(dc, replacement)
                except Exception:
                    return self._error_response(
                        "temporarily_unavailable", "Device polling temporarily unavailable.", status=503
                    )
                if published:
                    if decision == "slow_down":
                        return JSONResponse({"error": "slow_down", "interval": replacement.interval}, status=400)
                    return JSONResponse({"error": "authorization_pending"}, status=400)
                dc = await self.device_code_storage.get_by_device_code(device_code_str)
                if not dc:
                    return JSONResponse({"error": "expired_token"}, status=400)
                continue

            break
        else:
            return self._error_response(
                "temporarily_unavailable", "Device polling temporarily unavailable.", status=503
            )

        # decision == "approved": delegate to the authorization_code exchange.
        if not dc.auth_code:
            return JSONResponse({"error": "server_error"}, status=500)

        # Validate the immutable carrier binding before claiming the device
        # record, so a rejected exchange remains retryable.
        carrier = await self.code_storage.get_code(dc.auth_code)
        if not carrier or carrier.response_type != "device_code" or carrier.client.client_id != dc.client_id:
            return self._error_response("invalid_grant", "Invalid device authorization carrier.", status=400)
        # The carrier is bound to the reviewed target and owner.
        if isinstance(carrier.resource, str) or isinstance(dc.resource, str):
            bound = (carrier.resource, carrier.tenant_id, carrier.user_id) == (dc.resource, dc.tenant_id, dc.user_id)
        else:
            bound = not isinstance(dc.user_id, int) or carrier.user_id == dc.user_id
        if not bound:
            return self._error_response("invalid_grant", "Invalid device authorization carrier.", status=400)
        requested_resource = payload.get("resource")
        if requested_resource:
            if not validate_resource_uri(requested_resource) or requested_resource != getattr(
                carrier, "resource", None
            ):
                return self._error_response(
                    "invalid_target", "The 'resource' does not match the authorization request."
                )

        # PKCE is verified here (against dc.code_challenge) AND again inside
        # _handle_authorization_code (against the carrier auth_code.code_challenge,
        # which is a copy). The double-verify is harmless — both checks use the
        # same value — but is noted for future refactoring.
        # D4: PKCE verification for public clients.
        if dc.code_challenge:
            code_verifier = payload.get("code_verifier", "")
            if not code_verifier:
                return self._error_response("invalid_grant", "code_verifier required (PKCE).", status=400)
            if not pkce_verify(code_verifier, dc.code_challenge, dc.code_challenge_method or "S256"):
                return self._error_response("invalid_grant", "PKCE verification failed.", status=400)

        # Only the internal device_origin flag exempts this carrier from redirect matching.
        injected_payload = dict(payload)
        injected_payload["grant_type"] = "authorization_code"
        injected_payload["code"] = dc.auth_code
        # The exchange claims the approved device after its last check, under the
        # owner lock; a losing concurrent poll never consumes the carrier.
        return await self._handle_authorization_code(injected_payload, request, device_origin=True, device=dc)

    # ------------------------------------------------------------------
    # userinfo (TASK-028)
    # ------------------------------------------------------------------

    @scope_exempt  # filters its own claims by scope; needs no baseline scope
    async def userinfo(self, request):
        """Return scope-gated userinfo claims.

        Returns 401 on invalid/expired/revoked token.
        """
        # Extract bearer token.
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return self._error_response("invalid_token", "Bearer token required.", status=401)
        token = auth_header[7:]

        try:
            _, payload = self._idp.decode_token(token)
        except Exception:
            return self._error_response("invalid_token", "Invalid or expired token.", status=401)

        if not payload:
            return self._error_response("invalid_token", "Invalid token.", status=401)

        # TASK-027: check jti revocation.
        jti = payload.get("jti")
        if jti and self.access_token_storage:
            if await self.access_token_storage.is_revoked(jti):
                return self._error_response("invalid_token", "Token has been revoked.", status=401)

        if is_oauth_user_token(payload):
            try:
                if not await self._generation_ok(request, int(payload["user_id"]), generation_of(payload)):
                    return self._error_response("invalid_token", "Token is no longer valid.", status=401)
            except (SecurityStateError, ValueError, TypeError):
                return self._error_response("temporarily_unavailable", "Userinfo temporarily unavailable.", status=503)

        scope = payload.get("scope", "")
        scopes = scope.split()
        user_id = payload.get("user_id", "")
        claims = {"sub": str(user_id)}

        # Look up the user record for profile claims not present in the JWT.
        # Profile attributes (name, email) are not embedded in the access token,
        # so we resolve them from the user storage backend.
        user = None
        if is_oauth_user_token(payload):
            # FEAT-108 (issue:3ae0de8a2704): a bearer minted before its owner was
            # deleted or disabled must stop answering here, not only at mint time.
            try:
                user = await self._resolve_resource_owner(user_id)
            except (UserNotFound, FailedAuth):
                return self._error_response("invalid_token", "Token is no longer valid.", status=401)
            except IdentityStoreUnavailable:
                return self._error_response("temporarily_unavailable", "Userinfo temporarily unavailable.", status=503)
        elif user_id and ("profile" in scopes or "email" in scopes):
            try:
                user = await self._idp.user_from_id(user_id)
            except Exception as e:  # noqa: BLE001
                self.logger.warning(f"userinfo: could not load user {user_id}: {e}")

        def _claim(name: str, default: str = "") -> str:
            # Prefer the JWT payload, then the user record attribute.
            if payload.get(name) not in (None, ""):
                return payload.get(name)
            if user is not None:
                val = getattr(user, name, None)
                if val not in (None, ""):
                    return val
            return default

        # FEAT-106 review fixes (M9): authentication methods are not scope-gated.
        if payload.get("amr"):
            claims["amr"] = list(payload["amr"])

        def _set(name: str, value: Any) -> None:
            # FEAT-108 G7: never answer an empty-string claim — omit what we cannot supply.
            if value not in (None, ""):
                claims[name] = str(value)

        # Scope-gated claims.
        if "profile" in scopes:
            _set("username", _claim("username"))
            _set("given_name", _claim("given_name") or _claim("first_name"))
            _set("family_name", _claim("family_name") or _claim("last_name"))
        if "email" in scopes:
            _set("email", _claim("email"))

        return JSONResponse(claims, status=200)

    # ------------------------------------------------------------------
    # logout / finish_logout (TASK-028)
    # ------------------------------------------------------------------

    async def logout(self, request):
        """Tear down session and redirect to AUTH_LOGOUT_REDIRECT_URI."""
        try:
            session = await get_session(request, None, new=False)
            if session:
                await session.invalidate(request)
        except Exception as e:
            self.logger.warning(f"logout: could not invalidate session: {e}")
        raise web.HTTPFound(self.logout_redirect_uri)

    async def finish_logout(self, request):
        """Handle the OAuth2 post-logout redirect."""
        return web.Response(status=200, text="Logged out successfully.")

    # ------------------------------------------------------------------
    # revoke (TASK-027, RFC 7009)
    # ------------------------------------------------------------------

    async def revoke(self, request: web.Request) -> web.Response:
        """Authenticate before checking ownership. Unknown tokens are idempotent."""
        if request.content_type != "application/x-www-form-urlencoded":
            return self._error_response("invalid_request", "Expected a form-encoded request.", status=415)
        payload = self._merge_basic_auth(request, await self.get_payload(request))
        if isinstance(payload, web.Response):
            return payload
        token = payload.get("token")
        if not token:
            return self._error_response("invalid_request", "Missing token.")
        client_id = payload.get("client_id")
        if not client_id:
            return self._invalid_client(request, "Missing client identifier.")
        try:
            client = await self.client_storage.get_client(client_id, request=request)
            if not client:
                return self._invalid_client(request, "Unknown client.")
            rejected = self._public_client_refused(client) or self._authenticate_client(client, payload, request)
            if rejected is not None:
                return rejected

            # RFC 7009 §2.1 allows ignoring the hint. Our opaque refresh
            # tokens are URL-safe strings, access tokens are signed JWTs.
            if "." in token:
                return await self._revoke_access_token(token, client_id)
            if not re.fullmatch(r"[A-Za-z0-9_-]+", token):
                return web.Response(status=200)
            refresh = await self.refresh_token_storage.get_token(token)
            if not refresh or refresh.revoked or min(refresh.expires_at, refresh.absolute_expires_at) <= _now():
                return web.Response(status=200)
            if refresh.client.client_id != client_id:
                return self._error_response("invalid_grant", "Token does not belong to this client.")
            # Serialize with issuance and rotation. Re-read inside the lock
            # so an expired/revoked token cannot affect a later grant.
            async with self._user_generation(request, refresh.user_id) as (_, generation):
                current = await self.refresh_token_storage.get_token(token)
                if (
                    not current
                    or current.revoked
                    or current.generation != generation
                    or current.user_id != refresh.user_id
                    or current.client.client_id != client_id
                    or min(current.expires_at, current.absolute_expires_at) <= _now()
                ):
                    return web.Response(status=200)
                cascade = getattr(self.access_token_storage, "revoke_grant_tokens", None)
                if cascade is not None:
                    await cascade(refresh.user_id, client_id)
                if await self.refresh_token_storage.revoke_chain(token) is False:
                    raise RuntimeError("Refresh token revocation failed")
            return web.Response(status=200)
        except Exception as exc:
            self.logger.error("OAuth2 revocation unavailable: %s", type(exc).__name__)
            return self._error_response("temporarily_unavailable", "Revocation unavailable.", status=503)

    async def _revoke_access_token(self, token: str, client_id: str) -> web.Response:
        """Use verified claims, including expiry and the actual signed jti."""
        try:
            _, claims = self._idp.decode_token(token, audience=["user", "app"])
        except (InvalidAuth, FailedAuth, AuthExpired):
            return web.Response(status=200)
        if not claims or not claims.get("jti") or not claims.get("client_id") or not claims.get("exp"):
            return web.Response(status=200)
        if claims["client_id"] != client_id:
            return self._error_response("invalid_grant", "Token does not belong to this client.")
        # The decoder allows 30s clock skew. Cover that window and rounding.
        ttl = max(1, int(claims["exp"] - _now_utc().timestamp()) + 31)
        if not await self.access_token_storage.revoke(claims["jti"], ttl=ttl):
            raise RuntimeError("Revocation marker was not stored")
        return web.Response(status=200)

    # ------------------------------------------------------------------
    # grants API (TASK-027)
    # ------------------------------------------------------------------

    async def list_grants(self, request):
        """GET /api/v1/oauth2/grants — list current user's authorized apps."""
        if await impersonator_of(request) is not None:
            return self._error_response("access_denied", "Not available while impersonating.", status=403)
        user_id = self._get_request_user_id(request)
        if not user_id:
            return self._error_response("unauthorized", "Not authenticated.", status=401)

        grants = await self.grant_storage.list_grants(user_id)
        return JSONResponse(
            [
                {
                    "client_id": g.client_id,
                    "scopes": g.scopes,
                    "granted_at": g.granted_at.isoformat(),
                    "revoked": g.revoked,
                    "resource": g.resource,
                }
                for g in grants
                if not g.revoked and g.revoked_at is None
            ],
            status=200,
        )

    async def revoke_grant(self, request):
        """DELETE /api/v1/oauth2/grants/{client_id} — revoke grant + cascade."""
        if await impersonator_of(request) is not None:
            return self._error_response("access_denied", "Not available while impersonating.", status=403)
        user_id = self._get_request_user_id(request)
        if not user_id:
            return self._error_response("unauthorized", "Not authenticated.", status=401)

        client_id = request.match_info.get("client_id")
        if not client_id:
            return self._error_response("invalid_request", "client_id required.", status=400)

        removed = False
        chains = 0
        failure: Optional[Exception] = None
        try:
            # The approval lock: no consent or code can slip in between the two steps.
            async with self._user_generation(request, user_id):
                # Revoke every target bucket of the registration.
                if self.grant_storage:
                    removed = bool(await self.grant_storage.revoke_grant(user_id, client_id))

                # Cascade: revoke all live refresh tokens for (user_id, client_id).
                if self.refresh_token_storage:
                    tokens = await self.refresh_token_storage.list_tokens(user_id)
                    for rt in tokens:
                        if rt.client.client_id == client_id and not rt.revoked:
                            await self.refresh_token_storage.revoke_chain(rt.refresh_token)
                            chains += 1
        except Exception as err:  # pylint: disable=W0703
            failure = err

        if failure is not None or removed or chains:
            # The path parameter is untrusted: only a registered UID is named.
            try:
                client = await self.client_storage.get_client(client_id, request=request)
            except Exception:  # pylint: disable=W0703
                client = None
            outcome = "success"
            if failure is not None:
                outcome = "partial" if removed or chains else "failed"
            await self._audit_consent(request, "oauth.consent.revoked", client, user_id=user_id, outcome=outcome)
        if failure is not None:
            self.logger.error(f"Oauth2: grant revocation incomplete: {type(failure).__name__}")
            return self._error_response(
                "temporarily_unavailable", "Revocation is temporarily unavailable; retry.", status=503
            )

        return web.Response(status=204)

    # ------------------------------------------------------------------
    # introspect (FEAT-094 TASK-033, RFC 7662)
    # ------------------------------------------------------------------

    async def _authorized_resource(
        self,
        request: web.Request,
        caller: OAuthClient,
        claims: Mapping[str, Any],
    ) -> str | None:
        """Return the exact registered resource only after tenant, token and audience checks."""
        entry = getattr(self, "_introspection_resources", {}).get(str(caller.client_id))
        if entry is None:
            return None
        tenant_id, resource = entry
        caller_tenant = caller.tenant_id
        if (
            caller.registration_source != "static"
            or self._is_public_client(caller)
            or type(caller_tenant) is not int
            or caller_tenant <= 0
            or caller_tenant != tenant_id
        ):
            return None
        if (
            not is_oauth_user_token(claims)
            or str(claims.get("token_type", "")).lower() == "refresh_token"
            or not claims.get("iss")
            or claims.get("aud") != ["user", resource]
        ):
            return None

        token_client_id = str(claims["client_id"])
        try:
            token_client = await self.client_storage.get_client(token_client_id, request=request)
        except Exception as exc:  # pylint: disable=W0703
            self.logger.warning(
                "OAuth2 foreign introspection inactive: caller=%s token_client=%s "
                "reason=token_client_lookup error_type=%s error_code=%s",
                caller.client_id,
                token_client_id,
                type(exc).__name__,
                getattr(exc, "code", "unknown"),
            )
            return None
        if token_client is None:
            return None
        token_tenant = token_client.tenant_id
        if (
            type(token_tenant) is not int
            or token_tenant <= 0
            or token_tenant != tenant_id
            or (not OAUTH_ALLOW_PUBLIC_CLIENTS and self._is_public_client(token_client))
        ):
            return None
        return resource

    async def check_resource_token(
        self, request: web.Request, claims: Mapping[str, Any], *, tenant_id: int, resource: str
    ) -> bool:
        """Check that an already validated token is still permitted for a tenant's resource.

        The caller has verified signature, issuer, expiry, token kind and scope; raw JWT
        input must never be passed here. The signed evidence, the indexed JTI record, the
        revocation marker, the current registration and owner, and the current resource
        policy (binding, ceiling, gate, device permission) must all agree. The policy must
        actually be evaluated: with enforcement off no token passes.

        Args:
            request: The current request; supplies the auth database pool.
            claims: The validated claims of the access token.
            tenant_id: The tenant the resource server is configured for.
            resource: The exact resource URI the resource server is configured for.

        Returns:
            True only when every check passed. False on mismatch, revocation, missing
            state or an unavailable store or policy.
        """
        from ...abac.context import (
            bearer_context_from_claims,
        )  # noqa: PLC0415 — lazy: oauth2 must not import abac at load

        try:
            evidence = bearer_context_from_claims(claims)
            if (
                not evidence["resource_authorized"]
                or type(tenant_id) is not int
                or evidence["tenant_id"] != tenant_id
                or evidence["resource"] != resource
                or not claims["exp"] > _now_utc().timestamp()
            ):
                return False
            jti, client_id, user_id = claims["jti"], claims["client_id"], claims.get("user_id")
            if await self.access_token_storage.is_revoked(jti):
                return False
            record = await self.access_token_storage.get(jti)
            if (
                record is None
                or record.revoked
                or record.expires_at <= _now()
                or str(record.jti) != jti
                or record.client_id != client_id
                or (record.user_id is None) != (user_id is None)
                or (user_id is not None and str(record.user_id) != str(user_id))
                or record.tenant_id != tenant_id
                or record.resource != resource
                or record.scope != claims.get("scope", "")
            ):
                return False
            client = await self.client_storage.get_client(client_id, request=request)
            if (
                not client
                or client.client_id != client_id
                or type(client.tenant_id) is not int
                or client.tenant_id != tenant_id
                or (self._is_public_client(client) and (user_id is None or not OAUTH_ALLOW_PUBLIC_CLIENTS))
            ):
                return False
            if user_id is not None:
                if not await self._generation_ok(request, int(user_id), generation_of(claims)):
                    return False
                await self._resolve_resource_owner(user_id)
            pool = self._auth_pool(request)
            holder = await acquire_bounded(pool, auth_conf.AUTH_MFA_LOCK_TIMEOUT)
            async with holder as conn:
                decision = await authorize_resource(
                    conn,
                    client,
                    resource=resource,
                    user_id=None if user_id is None else int(user_id),
                    device=record.device_origin,
                    stage="live",
                )
            # Audit mode leaves ``checked`` false; the reason names a policy that really passed.
            return decision.allowed and decision.reason == "allowed"
        except Exception as err:  # pylint: disable=W0703
            # Class name only: store and driver messages can echo credentials.
            self.logger.warning(f"OAuth2 live resource check unavailable: {type(err).__name__}")
            return False

    async def _audit_introspection(
        self, request: web.Request, caller: OAuthClient, token_client_uid: str, outcome: str
    ) -> None:
        """Audit one foreign introspection answer: caller, target and result, never token data."""
        tenant_id, resource = getattr(self, "_introspection_resources", {}).get(
            str(caller.client_id), (caller.tenant_id, None)
        )
        await self._audit_dcr_event(
            getattr(request, "app", None),
            "oauth.introspection.foreign",
            tenant_id,
            {
                "caller_uid": str(caller.client_id),
                "token_client_uid": str(token_client_uid) or None,
                "resource": resource,
                "outcome": outcome,
            },
        )

    async def introspect(self, request: web.Request):
        """POST /oauth2/introspect — RFC 7662 token introspection.

        Caller authentication: confidential client (client_id + client_secret).
        Foreign access: disabled unless the caller is a registered resource for the exact audience.
        A foreign token that carries resource evidence, and every foreign token under enforce
        mode, must also pass check_resource_token.
        Revocation truth is real-time (no cache).

        Response:
          200 {"active": true, ...RFC 7662 claims...} for active own-client tokens.
          200 with a limited active projection for an authorized foreign resource.
          200 {"active": false}                        for everything else.
          400 {"error": "invalid_request"}             on missing/duplicate token.
          401 {"error": "invalid_client"} + WWW-Authenticate on bad client creds.
        """
        payload = await self.get_payload(request)

        # --- Authenticate the calling confidential client ---
        # FEAT-095 TASK-044: client_secret_basic and _post, via the shared
        # helper (which also form-urldecodes per RFC 6749 §2.3.1).
        payload = self._merge_basic_auth(request, payload)
        if isinstance(payload, web.Response):
            return payload
        caller_client_id = payload.get("client_id", "")

        caller = await self.client_storage.get_client(caller_client_id, request=request)
        if not caller or self._is_public_client(caller):
            return web.Response(
                status=401,
                content_type="application/json",
                headers={"WWW-Authenticate": 'Basic realm="oauth2"'},
                text='{"error":"invalid_client","error_description":"Client authentication required."}',
            )
        stored_secret = caller.client_secret or ""
        if not self._secret_matches(stored_secret, payload):
            return web.Response(
                status=401,
                content_type="application/json",
                headers={"WWW-Authenticate": 'Basic realm="oauth2"'},
                text='{"error":"invalid_client","error_description":"Invalid client credentials."}',
            )

        # --- Validate token parameter ---
        token = payload.get("token", "")
        if not token:
            return self._error_response("invalid_request", "Missing token parameter.", status=400)

        hint = payload.get("token_type_hint", "")

        # --- Decode token (without raising) ---
        try:
            _, token_payload = self._idp.decode_token(token)
        except Exception:
            token_payload = None

        # If no JWT and no refresh hint, nothing to look up.
        if not token_payload and hint != "refresh_token":
            return JSONResponse({"active": False}, status=200)

        # Determine token type: access or refresh.
        # For opaque tokens (token_payload is None), honour the hint.
        token_type = token_payload.get("token_type", "").lower() if token_payload else ""
        is_refresh = hint == "refresh_token" or token_type == "refresh_token"
        is_access = not is_refresh

        # --- Revocation / activity check ---
        active = False
        rt = None
        if is_access:
            jti = token_payload.get("jti") if token_payload else None
            if jti and self.access_token_storage:
                revoked = await self.access_token_storage.is_revoked(jti)
                if not revoked:
                    # Check not expired.
                    exp = token_payload.get("exp", 0)
                    if exp > _now_utc().timestamp():
                        active = True
            elif not jti:
                # No jti in payload — treat as inactive (can't verify revocation).
                active = False
        else:
            # Refresh token: look it up in storage (handles opaque tokens too).
            rt = await self.refresh_token_storage.get_token(token)
            if rt and not rt.revoked:
                if rt.expires_at > _now():
                    active = True

        if active:
            try:
                if is_access and token_payload and is_oauth_user_token(token_payload):
                    active = await self._generation_ok(
                        request, int(token_payload["user_id"]), generation_of(token_payload)
                    )
                elif not is_access and rt is not None:
                    active = await self._generation_ok(request, int(rt.user_id), rt.generation)
            except (SecurityStateError, ValueError, TypeError):
                active = False

        # For opaque refresh tokens, derive client_id from the stored record.
        if token_payload:
            token_client_id = token_payload.get("client_id", "")
        elif rt:
            token_client_id = str(rt.client.client_id) if getattr(rt, "client", None) else ""
        else:
            token_client_id = ""
        foreign = not hmac.compare_digest(str(caller.client_id), str(token_client_id))

        if not active:
            # An unknown token names no client, so it is not known to be foreign.
            if foreign and token_client_id:
                await self._audit_introspection(request, caller, token_client_id, "refused")
            return JSONResponse({"active": False}, status=200)

        # --- Caller authorization boundary (RFC 7662 §2.2) ---
        if foreign:
            inactive = JSONResponse({"active": False}, status=200)
            if not (is_access and token_payload):
                self.logger.info(
                    "OAuth2 foreign introspection outcome=inactive caller=%s token_client=%s",
                    caller.client_id,
                    token_client_id,
                )
                await self._audit_introspection(request, caller, token_client_id, "refused")
                return inactive
            resource = await self._authorized_resource(request, caller, token_payload)
            if resource is None:
                self.logger.info(
                    "OAuth2 foreign introspection outcome=inactive caller=%s token_client=%s",
                    caller.client_id,
                    token_client_id,
                )
                await self._audit_introspection(request, caller, token_client_id, "refused")
                return inactive

            try:
                record = await self.access_token_storage.get(str(token_payload["jti"]))
                if (
                    record is None
                    or record.revoked
                    or record.expires_at <= _now()
                    or str(record.user_id) != str(token_payload["user_id"])
                    or record.client_id != token_client_id
                    or record.scope != token_payload.get("scope", "")
                ):
                    self.logger.info(
                        "OAuth2 foreign introspection outcome=inactive caller=%s token_client=%s",
                        caller.client_id,
                        token_client_id,
                    )
                    await self._audit_introspection(request, caller, token_client_id, "refused")
                    return inactive
            except Exception as exc:  # pylint: disable=W0703
                self.logger.warning(
                    "OAuth2 foreign introspection inactive: caller=%s token_client=%s "
                    "reason=access_record_lookup error_type=%s error_code=%s",
                    caller.client_id,
                    token_client_id,
                    type(exc).__name__,
                    getattr(exc, "code", "unknown"),
                )
                await self._audit_introspection(request, caller, token_client_id, "refused")
                return inactive

            try:
                await self._resolve_resource_owner(token_payload["user_id"])
            except (UserNotFound, FailedAuth, IdentityStoreUnavailable) as exc:
                self.logger.info(
                    "OAuth2 foreign introspection outcome=inactive caller=%s token_client=%s "
                    "error_type=%s error_code=%s",
                    caller.client_id,
                    token_client_id,
                    type(exc).__name__,
                    getattr(exc, "code", "unknown"),
                )
                await self._audit_introspection(request, caller, token_client_id, "refused")
                return inactive

            tenant_id = getattr(self, "_introspection_resources", {})[str(caller.client_id)][0]
            # Signed evidence is only as good as the current permission behind it.
            proof_required = (
                "resource_authorization" in token_payload or resource_policy.OAUTH_RESOURCE_ENFORCEMENT == "enforce"
            )
            if proof_required and not await self.check_resource_token(
                request, token_payload, tenant_id=tenant_id, resource=resource
            ):
                self.logger.info(
                    "OAuth2 foreign introspection outcome=inactive caller=%s token_client=%s",
                    caller.client_id,
                    token_client_id,
                )
                await self._audit_introspection(request, caller, token_client_id, "refused")
                return inactive
            self.logger.info(
                "OAuth2 foreign introspection outcome=active caller=%s token_client=%s",
                caller.client_id,
                token_client_id,
            )
            await self._audit_introspection(request, caller, token_client_id, "success")
            return JSONResponse(
                {
                    "active": True,
                    "iss": token_payload["iss"],
                    "aud": token_payload["aud"],
                    "sub": str(token_payload["user_id"]),
                    "client_id": token_client_id,
                    "tenant_id": tenant_id,
                    "scope": token_payload.get("scope", ""),
                    "exp": int(token_payload["exp"]),
                    "token_type": "Bearer",
                },
                status=200,
                headers={"Cache-Control": "no-store"},
            )

        # --- Owner re-check (FEAT-108, issue:3ae0de8a2704) ---
        # Only after the same-client check, so a foreign caller never triggers a
        # lookup. A missing or disabled owner — or an outage, which RFC 7662 has
        # no error for — makes the token inactive (fail closed).
        owner = None
        owner_checked = False
        if is_access and token_payload and is_oauth_user_token(token_payload):
            owner_id = token_payload["user_id"]
        elif not is_access and rt is not None and getattr(rt, "user_id", None) is not None:
            owner_id = rt.user_id
        else:
            owner_id = None
        if owner_id is not None:
            try:
                owner = await self._resolve_resource_owner(owner_id)
            except (UserNotFound, FailedAuth, IdentityStoreUnavailable):
                return JSONResponse({"active": False}, status=200)
            owner_checked = True

        # --- Build active response (RFC 7662 §2.2 claims) ---
        exp = token_payload.get("exp") if token_payload else None
        iat = token_payload.get("iat") if token_payload else None
        scope = token_payload.get("scope", "") if token_payload else (getattr(rt, "scope", "") if rt else "")
        user_id = token_payload.get("user_id") if token_payload else (getattr(rt, "user_id", None) if rt else None)
        sub = str(user_id) if user_id else token_client_id
        aud = token_payload.get("aud", "") if token_payload else ""
        jti_claim = token_payload.get("jti") if token_payload else None

        claims: dict = {
            "active": True,
            "scope": scope,
            "client_id": caller.client_id,  # wire value = client_uid
            "token_type": "Bearer",
            "sub": sub,
        }
        if exp:
            claims["exp"] = int(exp)
        if iat:
            claims["iat"] = int(iat)
        if aud:
            claims["aud"] = aud
        if jti_claim:
            claims["jti"] = jti_claim
        presented_amr = token_payload.get("amr") if token_payload else (rt.amr if rt is not None and rt.mfa else None)
        if presented_amr:
            claims["amr"] = list(presented_amr)
            claims["mfa"] = True

        # Resolve username for 3LO tokens (reusing the owner checked above).
        if user_id:
            try:
                user = owner if owner_checked else await self._idp.user_from_id(user_id)
                if user:
                    username = getattr(user, "username", None) or getattr(user, "email", "")
                    claims["username"] = str(username)
            except Exception:
                pass

        return JSONResponse(claims, status=200)

    # ------------------------------------------------------------------
    # device_authorization (FEAT-094 TASK-034, RFC 8628 §3.1-3.2)
    # ------------------------------------------------------------------

    @_audited_policy(_DEVICE_GRANT)
    async def device_authorization(self, request: web.Request):
        """POST /oauth2/device_authorization — RFC 8628 §3.1/§3.2.

        Issues device_code + user_code; persists a pending OauthDeviceCode;
        returns the RFC 8628 response payload.
        """
        from .models import OauthDeviceCode

        payload = self._merge_basic_auth(request, await self.get_payload(request))
        if isinstance(payload, web.Response):
            return payload
        client_id = payload.get("client_id", "")
        if not client_id:
            return self._error_response("invalid_request", "Missing client_id.", status=400)

        client = await self.client_storage.get_client(client_id, request=request)
        if not client:
            return self._invalid_client(request, "Unknown client.")

        rejected = self._public_client_refused(client)
        if rejected is not None:
            return rejected

        # The client must be registered for the device grant.
        if not self._client_allows_grant(client, DEVICE_CODE_GRANT):
            return self._unauthorized_client(DEVICE_CODE_GRANT)

        rejected = self._authenticate_client(client, payload, request)
        if rejected is not None:
            return rejected

        # Scope validation — against the client allow-list (fail closed).
        requested_scope = payload.get("scope", "default")
        scopes = requested_scope.split()
        allowed = self._registered_scopes(client)
        is_public = self._is_public_client(client)
        if is_public and (not allowed or not scopes):
            return self._error_response("invalid_scope", "Public clients require an explicit allowed scope.")
        if is_public and "offline_access" in scopes:
            return self._error_response("invalid_scope", "offline_access is not permitted for public device clients.")
        rejected = self._validate_scopes(client, scopes)
        if rejected is not None:
            return rejected

        # D4: PKCE — required (S256) for public clients.
        code_challenge = payload.get("code_challenge")
        code_challenge_method = payload.get("code_challenge_method", "S256")
        if is_public and OAUTH_REQUIRE_PKCE_PUBLIC:
            if not code_challenge:
                return self._error_response(
                    "invalid_request",
                    "code_challenge required for public clients (PKCE S256).",
                    status=400,
                )
            if code_challenge_method.upper() != "S256":
                return self._error_response(
                    "invalid_request",
                    "Only code_challenge_method=S256 is supported.",
                    status=400,
                )

        # Requested target (RFC 8707). Only the client and target are checked here:
        # the owner, and therefore the owner gate, is unknown until verification.
        resource = payload.get("resource")
        if "resource" in payload and not isinstance(resource, str):
            return self._invalid_target()
        if resource and not self._displayable_resource(resource):
            return self._invalid_target()
        decision = await self._device_request_decision(request, client, resource)
        if not decision.allowed:
            if decision.reason == REASON_UNAVAILABLE:
                return self._error_response(
                    "temporarily_unavailable", "Authorization temporarily unavailable.", status=503
                )
            self.logger.warning(f"OAuth2 resource policy refused client {decision.client_uid}: {decision.reason}")
            return self._invalid_target()
        # Compatibility modes: an empty target is no target.
        resource = resource or None

        # Generate device_code + user_code (regenerate on collision).
        device_code_str = secrets.token_urlsafe(32)
        alphabet = OAUTH_DEVICE_USER_CODE_ALPHABET
        length = OAUTH_DEVICE_USER_CODE_LENGTH
        max_attempts = 10
        user_code_str = None
        for _ in range(max_attempts):
            candidate = generate_user_code(length=length, alphabet=alphabet)
            existing = await self.device_code_storage.get_by_user_code(candidate)
            if not existing:
                user_code_str = candidate
                break
        if not user_code_str:
            user_code_str = generate_user_code(length=length, alphabet=alphabet)

        now = _now()
        ttl = OAUTH_DEVICE_CODE_TTL
        interval = OAUTH_DEVICE_POLL_INTERVAL
        expires_at = now + timedelta(seconds=ttl)

        dc = OauthDeviceCode(
            device_code=device_code_str,
            user_code=user_code_str,
            client_id=client.client_id,
            client_pk=client.client_pk,
            scopes=scopes,
            tenant_id=client.tenant_id,
            resource=resource,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method if code_challenge else None,
            interval=interval,
            issued_at=now,
            expires_at=expires_at,
        )
        await self.device_code_storage.save(dc)

        # Build verification_uri.
        if OAUTH_DEVICE_VERIFICATION_URI:
            verification_uri = OAUTH_DEVICE_VERIFICATION_URI
        else:
            domain = self.get_domain(request)
            verification_uri = f"{domain}{self.device_uri}"

        verification_uri_complete = f"{verification_uri}?user_code={user_code_str}"

        return JSONResponse(
            {
                "device_code": device_code_str,
                "user_code": user_code_str,
                "verification_uri": verification_uri,
                "verification_uri_complete": verification_uri_complete,
                "expires_in": ttl,
                "interval": interval,
            },
            status=200,
        )

    async def _device_request_decision(self, request: web.Request, client, resource: Optional[str]):
        """Ask the resource policy for a device request, before any owner is known.

        A missing connection is left to the policy: audit keeps issuance open
        and enforce refuses as unavailable.
        """
        arguments = {"resource": resource, "user_id": None, "device": True, "stage": "device_request"}
        decision = None
        if resource:
            try:
                holder = await acquire_bounded(self._auth_pool(request), auth_conf.AUTH_MFA_LOCK_TIMEOUT)
                async with holder as conn:
                    decision = await authorize_resource(conn, client, **arguments)
            except Exception as err:  # pylint: disable=W0703
                self.logger.warning(f"Oauth2: resource policy connection unavailable: {type(err).__name__}")
        if decision is None:
            decision = await authorize_resource(None, client, **arguments)
        _note_policy(client, resource, decision)
        return decision

    # ------------------------------------------------------------------
    # device_verification (FEAT-094 TASK-035, RFC 8628 §3.3)
    # ------------------------------------------------------------------

    @_audited_policy(_DEVICE_GRANT)
    async def device_verification(self, request: web.Request):
        """Review or decide a live device. Validate session, owner, nonce and permissions."""

        from .models import DeviceCodeStatus

        def device_response(status: int, text: str) -> web.Response:
            """Return a non-cacheable browser response without rendering secrets."""
            return self._device_headers(web.Response(status=status, content_type="text/html", text=text))

        def has_duplicate_values(payload, name: str) -> bool:
            """Return whether a form/query parameter was submitted more than once."""
            getall = getattr(payload, "getall", None)
            return bool(getall and len(getall(name, [])) != 1) if name in payload else False

        async def session_binding(session_user: str) -> str:
            """Derive a stable binding for the current browser session."""
            session = request.get("session") if hasattr(request, "get") else None
            if session is None:
                try:
                    session = await get_session(request, None, new=False, ignore_cookie=False)
                except Exception:
                    session = None
            session_id = getattr(session, "session_id", None)
            if not isinstance(session_id, (str, int)):
                session_id = None
            if session_id is None and isinstance(session, dict):
                session_id = session.get(SESSION_ID)
            material = str(session_id if session_id is not None else session_user)
            return hashlib.sha256(material.encode("utf-8")).hexdigest()

        async def render(filename: str, params: dict, status: int = 200) -> web.Response:
            """Render a device page with browser security headers."""
            return self._device_headers(await self._parser.view(filename=filename, params=params, status=status))

        async def device_error(status: int, text: str, user_code: str = "") -> web.Response:
            """Re-render the code form with a generic error; bare text if the template fails."""
            try:
                return await render(
                    "oauth/device.html",
                    {"error": text, "user_code": user_code, "action_url": self.device_uri},
                    status,
                )
            except Exception:  # noqa: BLE001 - the page is best effort, the status is not
                return device_response(status, text)

        if request.method == "GET":
            data = request.query
            if any(key != "user_code" for key in data) or has_duplicate_values(data, "user_code"):
                return await device_error(400, "Invalid or expired user code.")
            try:
                return await render("oauth/device.html", {"user_code": data.get("user_code", "")})
            except Exception:
                return device_response(503, "Device review is temporarily unavailable.")

        if any(key in request.query for key in ("action", "decision_nonce")):
            return await device_error(400, "Invalid or expired user code.")
        data = await request.post()
        if any(key not in {"user_code", "action", "decision_nonce"} for key in data):
            return await device_error(400, "Invalid or expired user code.")
        if any(has_duplicate_values(data, key) for key in ("user_code", "action", "decision_nonce")):
            return await device_error(400, "Invalid or expired user code.")
        action = data.get("action", "review")
        if action not in {"review", "approve", "deny"}:
            return await device_error(400, "Invalid or expired user code.")
        typed_code = data.get("user_code", "")
        if not isinstance(typed_code, str) or has_duplicate_values(data, "user_code"):
            typed_code = ""
        raw_user_code = typed_code.upper().replace("-", "").replace(" ", "")

        if not raw_user_code:
            return await device_error(400, "Invalid or expired user code.")

        # --- Anti-brute-force: Redis-backed rate-limit + lockout (D3) ---
        # Proxy-aware identity: forwarding headers count only from a trusted proxy.
        # NOTE: IP-only lockout is bypassable behind a shared NAT; see issue M-3.
        client_ip = self._client_source_ip(request)
        lockout_key = f"oauth2:device:lockout:{client_ip}"
        attempt_key = f"oauth2:device:attempts:{client_ip}"

        # Check if locked out (Redis only when RedisDeviceCodeStorage is active).
        locked_out = False
        if hasattr(self.device_code_storage, "redis"):
            try:
                locked_out = bool(await self.device_code_storage.redis.exists(lockout_key))
            except Exception:
                pass

        if locked_out:
            return await device_error(429, "Too many failed attempts. Please try again later.", typed_code)

        # Look up user_code.
        dc = await self.device_code_storage.get_by_user_code(raw_user_code)
        if not dc or dc.status != DeviceCodeStatus.PENDING or _now() >= dc.expires_at:
            # Increment bad-attempt counter (generic error — no info leakage).
            await self._record_device_attempt(attempt_key, lockout_key)
            return await device_error(400, "Invalid or expired user code.", typed_code)

        # Reset attempt counter on valid code.
        if hasattr(self.device_code_storage, "redis"):
            try:
                await self.device_code_storage.redis.delete(attempt_key)
            except Exception:
                pass

        if await impersonator_of(request) is not None:
            return await device_error(403, "Not available while impersonating.", typed_code)

        # --- Require authenticated session ---
        session_user = await self.check_session(request)
        if not session_user:
            # Redirect to login, with return URL.
            self._redirect_to_login(request, {"device_user_code": raw_user_code})

        user_obj = self._decode_session_user(session_user)
        if not user_obj:
            return await device_error(403, "Device review requires an authenticated session.", typed_code)
        try:
            await self._resolve_resource_owner(user_obj.user_id)
        except (UserNotFound, FailedAuth):
            # FEAT-108 D5: re-authenticate; the device code stays pending.
            self._redirect_to_login(request, {"device_user_code": raw_user_code})
        except IdentityStoreUnavailable:
            return await device_error(503, "Device review is temporarily unavailable.", typed_code)

        try:
            await self._session_auth_context(request)
        except InvalidAuth:
            location = request.app.router["nav_oauth2_login"].url_for()
            raise web.HTTPFound(location.with_query(action_url=str(location), device_user_code=raw_user_code))

        client = await self.client_storage.get_client(dc.client_id, request=request)
        if not client:
            return await device_error(400, "Invalid or expired user code.", typed_code)

        # FEAT-095 TASK-042: ACCESS GATE — device-flow parity is a security
        # requirement: without this check the device grant is a way around
        # the gate entirely (spec §6 risk).  There is no redirect_uri in the
        # device flow, so denial renders instead of redirecting.
        gate_denied = await self._enforce_access_gate(request, client, user_obj.user_id, redirect_uri=None, state="")
        if gate_denied is not None:
            return self._device_headers(gate_denied)

        scopes = dc.scopes
        allowed_scopes = client.default_scopes if isinstance(client.default_scopes, list) else [client.default_scopes]
        if not set(scopes).issubset(set(allowed_scopes)):
            return await device_error(403, "Device review is no longer permitted.", typed_code)

        # The stored target belongs to one tenant and is approved only as it was
        # requested; a target a person cannot read in full is never approved.
        if (dc.tenant_id is not None and dc.tenant_id != client.tenant_id) or (
            dc.resource is not None
            and (dc.tenant_id != client.tenant_id or not self._displayable_resource(dc.resource))
        ):
            return await device_error(403, "Device review is no longer permitted.", typed_code)

        binding = await session_binding(session_user)
        if action == "review":
            policy = await self._resource_decision(request, client, dc.resource, user_obj.user_id, "approval")
            if not policy.allowed:
                if policy.reason == REASON_UNAVAILABLE:
                    return await device_error(503, "Device review is temporarily unavailable.", typed_code)
                self.logger.warning(f"OAuth2 resource policy refused client {policy.client_uid}: {policy.reason}")
                return await device_error(403, "Device review is no longer permitted.", typed_code)
            nonce = secrets.token_urlsafe(32)
            nonce_key = self._device_nonce_key(nonce)
            ttl = max(int((dc.expires_at - _now()).total_seconds()), 1)
            try:
                await self.flow_store.set(
                    nonce_key,
                    {
                        "device_code": dc.device_code,
                        "owner_id": user_obj.user_id,
                        "session_binding": binding,
                        "client_id": client.client_id,
                        "scopes": list(scopes),
                        "tenant": dc.tenant_id,
                        "resource": dc.resource,
                    },
                    ttl,
                )
                return await render(
                    "oauth/device_consent.html",
                    {
                        "action_url": self.device_uri,
                        "client_name": client.client_name,
                        "account_label": user_obj.email or user_obj.username,
                        "scopes": scopes,
                        "resource": dc.resource,
                        "resource_name": policy.name,
                        "user_code": raw_user_code,
                        "decision_nonce": nonce,
                    },
                )
            except Exception:
                return await device_error(503, "Device review is temporarily unavailable.", typed_code)

        origin = request.headers.get("Origin")
        expected_origin = self._device_expected_origin(request)
        if not origin or not expected_origin or not hmac.compare_digest(origin, expected_origin):
            return await device_error(403, "Device decision was rejected.", typed_code)
        nonce = data.get("decision_nonce", "")
        if not nonce:
            return await device_error(403, "Device decision was rejected.", typed_code)
        nonce_key = self._device_nonce_key(nonce)
        try:
            decision = await self.flow_store.getdel(nonce_key)
        except Exception:
            return await device_error(503, "Device review is temporarily unavailable.", typed_code)
        expected_decision = {
            "device_code": dc.device_code,
            "owner_id": user_obj.user_id,
            "session_binding": binding,
            "client_id": client.client_id,
            "scopes": list(scopes),
            "tenant": dc.tenant_id,
            "resource": dc.resource,
        }
        # Exact equality: a missing key or another type is a different review.
        if decision != expected_decision:
            return await device_error(403, "Device decision was rejected.", typed_code)

        if action == "deny":
            for _ in range(3):
                replacement = dc.model_copy(deep=True)
                replacement.status = DeviceCodeStatus.DENIED
                try:
                    published = await self.device_code_storage.compare_and_set_device(dc, replacement)
                except Exception:
                    return await device_error(503, "Device decision is temporarily unavailable.", typed_code)
                if published:
                    _note_policy(client, dc.resource, reason="access_denied")
                    try:
                        return await render("oauth/device_denied.html", {})
                    except Exception:
                        return device_response(200, "Authorization denied.")
                dc = await self.device_code_storage.get_by_device_code(dc.device_code)
                if not dc or dc.status != DeviceCodeStatus.PENDING or _now() >= dc.expires_at:
                    return await device_error(403, "Device decision was rejected.", typed_code)
            return await device_error(503, "Device decision is temporarily unavailable.", typed_code)

        return self._device_headers(await self._approve_device_code(dc, user_obj, scopes, client, request))

    def _device_expected_origin(self, request: web.Request) -> str:
        """Return the origin a device decision's Origin header must equal.

        The origin of OAUTH_DEVICE_VERIFICATION_URI when it is configured and
        parses to a scheme and netloc; otherwise self.get_domain(request).
        Never reads request.scheme or forwarding headers. Returns an empty
        string when no host is known; the caller rejects that.
        """
        for url in (OAUTH_DEVICE_VERIFICATION_URI, self.get_domain(request)):
            try:
                return str(URL(url).origin())
            except ValueError:
                continue
        return ""

    @staticmethod
    def _device_headers(response: web.StreamResponse) -> web.StreamResponse:
        """Set the device-flow browser security headers on a response and return it."""
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
        return response

    @staticmethod
    def _device_nonce_key(nonce: str) -> str:
        """Return the flow-store key of a device decision nonce."""
        return f"oauth2:device:decision:{hashlib.sha256(nonce.encode('utf-8')).hexdigest()}"

    async def _record_device_attempt(self, attempt_key: str, lockout_key: str) -> None:
        """Increment the bad-attempt counter; lock out if threshold exceeded."""
        if not hasattr(self.device_code_storage, "redis"):
            return
        try:
            count = await self.device_code_storage.redis.incr(attempt_key)
            await self.device_code_storage.redis.expire(attempt_key, OAUTH_DEVICE_LOCKOUT_TTL)
            if int(count) >= OAUTH_DEVICE_MAX_USER_CODE_ATTEMPTS:
                await self.device_code_storage.redis.set(lockout_key, "1", ex=OAUTH_DEVICE_LOCKOUT_TTL)
        except Exception:
            pass

    async def _approve_device_code(self, dc, user_obj, scopes, client, request):
        """Publish only the winning approved carrier and its consent bucket.

        Policy is rechecked, the carrier staged, the decision published and the
        consent saved under one user lock. A losing carrier is discarded; if
        consent cannot be saved, the published approval is made unusable.
        """
        from .models import OauthAuthorizationCode, DeviceCodeStatus, OauthGrant

        def unavailable() -> web.Response:
            return self._error_response(
                "temporarily_unavailable", "Device approval temporarily unavailable.", status=503
            )

        def rejected() -> web.Response:
            return self._error_response("access_denied", "Device decision was rejected.", status=403)

        async def discard(code: str) -> bool:
            try:
                await self.code_storage.delete_code(code)
            except Exception:  # pylint: disable=W0703
                self.logger.error("Oauth2: unable to discard unpublished device carrier")
                return False
            return True

        async def withdraw(approved, code: str) -> None:
            """Kill a published approval: a terminal device state and no carrier."""
            consumed = approved.model_copy(deep=True)
            consumed.status = DeviceCodeStatus.CONSUMED
            try:
                await self.device_code_storage.compare_and_set_device(approved, consumed)
            except Exception as err:  # pylint: disable=W0703
                self.logger.error(f"Oauth2: cannot withdraw device approval: {type(err).__name__}")
            await discard(code)

        # The reviewed request; a record that no longer matches it is never approved.
        reviewed = (dc.client_id, dc.tenant_id, dc.resource, list(dc.scopes))
        for _ in range(3):
            auth_code_str = secrets.token_urlsafe(32)
            now = _now()
            approved = False
            try:
                async with self._user_generation(request, user_obj.user_id) as (conn, generation):
                    policy = await self._resource_decision(
                        request, client, dc.resource, user_obj.user_id, "approval", conn=conn
                    )
                    if not policy.allowed:
                        if policy.reason == REASON_UNAVAILABLE:
                            return unavailable()
                        self.logger.warning(
                            f"OAuth2 resource policy refused client {policy.client_uid}: {policy.reason}"
                        )
                        return rejected()
                    carrier = OauthAuthorizationCode(
                        client=client,
                        user_id=user_obj.user_id,
                        code=auth_code_str,
                        redirect_uri="",
                        scope=" ".join(scopes),
                        state="",
                        response_type="device_code",
                        code_challenge=dc.code_challenge,
                        code_challenge_method=dc.code_challenge_method,
                        tenant_id=dc.tenant_id,
                        resource=dc.resource,
                        resource_consent=dc.resource is not None,
                        device_origin=True,
                        expires_at=min(now + timedelta(seconds=OAUTH_DEVICE_CODE_TTL), dc.expires_at),
                        **await self._session_auth_context(request),
                        generation=generation,
                    )
                    if not await self.code_storage.save_code(carrier):
                        return unavailable()
                    replacement = dc.model_copy(deep=True)
                    replacement.status = DeviceCodeStatus.APPROVED
                    replacement.user_id = user_obj.user_id
                    replacement.granted_scopes = list(scopes)
                    replacement.auth_code = auth_code_str
                    try:
                        published = await self.device_code_storage.compare_and_set_device(dc, replacement)
                    except BaseException as err:
                        # The write may have landed (also on cancellation): leave nothing usable behind.
                        self.logger.error(f"Oauth2: cannot publish device decision: {type(err).__name__}")
                        await withdraw(replacement, auth_code_str)
                        if not isinstance(err, Exception):
                            raise
                        return unavailable()
                    if published:
                        if self.grant_storage:
                            saved = False
                            try:
                                saved = await self.grant_storage.save_grant(
                                    OauthGrant(
                                        user_id=user_obj.user_id,
                                        client_id=client.client_id,
                                        scopes=scopes,
                                        tenant_id=client.tenant_id,
                                        resource=dc.resource,
                                    )
                                )
                            except Exception as err:  # pylint: disable=W0703
                                self.logger.error(f"Oauth2: unable to save device consent: {type(err).__name__}")
                            finally:
                                # Also on cancellation: no approval without its consent.
                                if saved is False:
                                    await withdraw(replacement, auth_code_str)
                            if saved is False:
                                return unavailable()
                        approved = True
                    elif not await discard(auth_code_str):
                        return unavailable()
            except (SecurityStateError, MfaStorageError) as err:
                self.logger.error(f"Oauth2: cannot read the credential generation: {type(err).__name__}")
                # A lock that fails to close after a complete approval does not undo it.
                if not approved:
                    await discard(auth_code_str)
                    return unavailable()
            except Exception as err:  # pylint: disable=W0703
                self.logger.error(f"Oauth2: cannot persist device carrier: {type(err).__name__}")
                if not approved:
                    await discard(auth_code_str)
                    return unavailable()
            if approved:
                if self.grant_storage:
                    # Published after the lock is released.
                    await self._audit_consent(
                        request,
                        "oauth.consent.granted",
                        client,
                        user_id=user_obj.user_id,
                        outcome="success",
                        scopes=list(scopes),
                        resource=dc.resource,
                    )
                try:
                    return self._device_headers(
                        await self._parser.view(filename="oauth/device_approved.html", params={})
                    )
                except Exception:  # pylint: disable=W0703
                    return self._device_headers(
                        web.Response(status=200, text="Authorization approved. You may close this window.")
                    )
            dc = await self.device_code_storage.get_by_device_code(dc.device_code)
            if (
                not dc
                or dc.status != DeviceCodeStatus.PENDING
                or _now() >= dc.expires_at
                or (dc.client_id, dc.tenant_id, dc.resource, list(dc.scopes)) != reviewed
            ):
                return rejected()
        return unavailable()

    def _get_request_user_id(self, request) -> Optional[int]:
        """Extract user_id from the authenticated request.

        The auth middleware publishes the decoded token claims under
        ``request["userdata"]`` (``"userinfo"`` is the ABAC context key, which
        nothing sets on the request — reading only that made every call to the
        grants API return 401). The authenticated user object is used as a
        fallback for cookie-session requests, whose claims are not on the
        request at all.
        """
        for source in (request.get("userdata"), request.get("userinfo")):
            if isinstance(source, dict):
                uid = source.get("user_id")
                if uid:
                    try:
                        return int(uid)
                    except (TypeError, ValueError):
                        pass
        user = request.get(self.user_property) or getattr(request, "user", None)
        for attr in (self.userid_attribute, "user_id", "id"):
            uid = getattr(user, attr, None) if user is not None else None
            if uid:
                try:
                    return int(uid)
                except (TypeError, ValueError):
                    continue
        return None

    # ------------------------------------------------------------------
    # Resource-Server side: validating an issued access token
    # ------------------------------------------------------------------

    async def authenticate(self, request: web.Request):
        """Validate the ``Authorization: Bearer <access_token>`` credential.

        This is the Resource-Server half of the provider and the hook
        ``@is_authenticated()`` calls when a request has not already been
        authenticated by ``AuthHandler.auth_middleware``. On success the
        user, the session and the token claims are attached to the request.

        Returns:
            The decoded token claims.

        Raises:
            InvalidAuth: no token, invalid/expired token, revoked ``jti``, or
                a token that resolves to no session/user.
        """
        token = await self._idp.get_payload(request)
        if not token:
            raise InvalidAuth("Oauth2: Missing Bearer access token.", status=401)
        _, payload = self._idp.decode_token(code=token)
        if not payload:
            raise InvalidAuth("Oauth2: Invalid access token.", status=401)

        # Real-time revocation check (RFC 7009 marks the jti, not the JWT).
        jti = payload.get("jti")
        if jti and self.access_token_storage:
            try:
                if await self.access_token_storage.is_revoked(jti):
                    raise InvalidAuth("Oauth2: access token has been revoked.", status=401)
            except InvalidAuth:
                raise
            except Exception as exc:  # pylint: disable=W0703
                self.logger.error(f"Oauth2: revocation check failed: {type(exc).__name__}")
                raise InvalidAuth("Oauth2: authentication temporarily unavailable.", status=503) from exc

        if is_oauth_user_token(payload):
            try:
                current = await self._generation_ok(request, int(payload["user_id"]), generation_of(payload))
            except (SecurityStateError, ValueError, TypeError) as err:
                self.logger.error(f"Oauth2: credential generation check failed: {type(err).__name__}")
                raise InvalidAuth("Oauth2: authentication temporarily unavailable.", status=503) from err
            if not current:
                raise InvalidAuth("Oauth2: access token is no longer valid.", status=401)

        try:
            session = await get_session(request, payload, new=False)
        except Exception as exc:  # pylint: disable=W0703
            self.logger.error(f"Oauth2: error loading the token session: {exc}")
            session = None
        if not session:
            raise InvalidAuth(
                "Oauth2: the access token is not bound to a valid session.",
                status=401,
            )
        user = await self.get_session_user(session)
        if not user:
            raise InvalidAuth("Oauth2: cannot resolve the user of this access token.", status=401)
        request["userdata"] = payload
        from ...abac.context import (
            bearer_context_from_claims,
        )  # noqa: PLC0415 — lazy: oauth2 must not import abac at load

        request[AUTH_BEARER_CONTEXT_KEY] = bearer_context_from_claims(payload)
        # Authenticated is not enough for a delegated token: apply the scope
        # baseline before the request is marked as authenticated.
        enforce_baseline(request)
        request["authenticated"] = True
        self._set_user_request(request, user, mechanism=AUTH_MECHANISM_BEARER)
        return payload

    async def check_credentials(self, request):
        """Check the credentials carried by the request (bearer access token)."""
        return await self.authenticate(request)
