"""
Navigator Auth Configuration.
"""

# Import Config Class
import base64
import ipaddress
import re
from typing import Optional
from uuid import UUID
import warnings
import orjson
import contextlib
from cryptography import fernet
from navconfig import config, BASE_DIR
from navconfig.logging import logging
from navigator_session import SESSION_TIMEOUT
from navigator_auth.exceptions import ConfigError

## Disable aiohttp Logging
logging.getLogger(name="aiohttp.access").setLevel(logging.WARNING)

############
#
### Authentication System
#
############

## Hosts
DOMAIN_HOST = config.get("API_HOST", fallback="localhost:5000")
HOSTS = [e.strip() for e in list(config.get("HOSTS", fallback="localhost").split(","))]

## Default Domain
DOMAIN = config.get("DOMAIN", fallback="dev.local")
ENVIRONMENT = config.get("ENVIRONMENT", fallback="development")

### DATABASE INFORMATION:
AUTH_DB_SCHEMA = config.get("AUTH_DB_SCHEMA", fallback="auth")
AUTH_USERS_TABLE = config.get("AUTH_USERS_TABLE", fallback="users")
AUTH_USERS_VIEW = config.get("AUTH_USERS_VIEW", fallback="vw_users")
AUTH_GROUPS_TABLE = config.get("AUTH_GROUPS_TABLE", fallback="groups")

#### Main Database
DBUSER = config.get("DBUSER")
DBHOST = config.get("DBHOST", fallback="localhost")
DBPWD = config.get("DBPWD")
DBNAME = config.get("DBNAME", fallback="navigator")
DBPORT = config.get("DBPORT", fallback=5432)

default_dsn = f"postgres://{DBUSER}:{DBPWD}@{DBHOST}:{DBPORT}/{DBNAME}"

## Admin credentials for `navauth self upgrade` (FEAT-110). Schema changes run with
## these, never with the runtime DBUSER unless nothing else is configured.
AUTH_ADMIN_DSN = config.get("AUTH_ADMIN_DSN", fallback=None)
AUTH_ADMIN_USER = config.get("AUTH_ADMIN_USER", fallback=None)
AUTH_ADMIN_PWD = config.get("AUTH_ADMIN_PWD", fallback=None)

### Exclude List:
AUTH_EXCLUDE_LIST_KEY = "auth_exclude_list"
### Method-limited exclusions: {pattern: {methods}}. See navigator_auth/exclusions.py.
AUTH_EXCLUDE_METHODS_KEY = "auth_exclude_methods"

### Request key set when a request is authorized by a *sessionless* authz
### backend (authz_allowed_ips, authz_hosts, authz_allow_hosts,
### authz_useragent). Downstream consumers (e.g. QuerySource PBAC) can read
### ``request[AUTHZ_BACKEND_KEY]`` to detect IP/host/User-Agent authorization
### and allow access even when there is no user session.
AUTHZ_BACKEND_KEY = "authz_backend"

### Boolean companion of ``AUTHZ_BACKEND_KEY``: ``request[AUTHORIZED_KEY]`` is
### True when the request was *authorized* (allowed to pass) without being
### *authenticated* (no user, no session). Mirrors ``request["authenticated"]``
### so downstream code can distinguish the two states explicitly.
AUTHORIZED_KEY = "authorized"

EXCLUDE_DEFAULTS: list[str] = [
    "/static/",
    "/api/v1/login",
    "/api/v1/logout",
    "/api/v1/forgot-password",
    "/api/v1/reset-password",
]
_extra_excluded = [e.strip() for e in config.get("ROUTES_EXCLUDED", fallback="").split(",")]
# Combined defaults used to seed per-app exclude lists.
exclude_list = EXCLUDE_DEFAULTS + [e for e in _extra_excluded if e]

# AUTH_CREDENTIALS_REQUIRED has been removed (SOC2).
# Authentication is always enforced and cannot be disabled via environment.

# Security Headers:
ENABLE_XFRAME_OPTIONS = config.getboolean("ENABLE_XFRAME_OPTIONS", fallback=True)
XFRAME_OPTIONS = config.get("XFRAME_OPTIONS", fallback="DENY")

# Security: Referer Policy
ENABLE_XREFERER_POLICY = config.getboolean("XREFERER_POLICY", fallback=True)
XREFERER_POLICY = config.get("XREFERER_POLICY", fallback="strict-origin-when-cross-origin")

# Content Security Policy:
HSTS_MAX_AGE = config.getint("HSTS_MAX_AGE", fallback=31536000)
STRICT_INCLUDE_SUBDOMAINS = config.getboolean("STRICT_INCLUDE_SUBDOMAINS", fallback=True)
ENABLE_XSS_PROTECTION = config.getboolean("ENABLE_XSS_PROTECTION", fallback=True)
XSS_PROTECTION = config.get("XSS_PROTECTION", fallback="1; mode=block")
XCONTENT_TYPE_OPTIONS = config.get("XCONTENT_TYPE_OPTIONS", fallback="nosniff")

# CSRF Protection (signed double-submit cookie, navigator_auth/libs/csrf.py):
# only requests authenticated by the ambient session cookie
# (AUTH_MECHANISM_COOKIE below) are checked - see middlewares/csrf.py.
ENABLE_CSRF_PROTECTION = config.getboolean("ENABLE_CSRF_PROTECTION", fallback=True)
CSRF_COOKIE_NAME = config.get("CSRF_COOKIE_NAME", fallback="csrf_token")
CSRF_HEADER_NAME = config.get("CSRF_HEADER_NAME", fallback="X-CSRF-Token")
CSRF_COOKIE_MAX_AGE = config.getint("CSRF_COOKIE_MAX_AGE", fallback=SESSION_TIMEOUT)

# Which credential actually authenticated the request. Each auth middleware
# records one of the AUTH_MECHANISM_* values under this request key, and the
# CSRF middleware checks only AUTH_MECHANISM_COOKIE: the session cookie is the
# one credential a browser attaches on its own, so it is the only one a
# cross-site page can forge. An API key, partner token or bearer token has
# to be supplied explicitly by the caller (custom header or query string).
AUTH_MECHANISM_KEY = "auth_mechanism"
AUTH_MECHANISM_COOKIE = "cookie"
AUTH_MECHANISM_BEARER = "bearer"
AUTH_MECHANISM_APIKEY = "apikey"
AUTH_MECHANISM_PARTNER = "partner"
AUTH_MECHANISM_TOKEN = "token"
AUTH_MECHANISM_DJANGO = "django"
AUTH_MECHANISM_ENTRA = "entra"
# FEAT-106 review fixes (M9, D9): request key holding the immutable, request-local
# assurance (mfa/amr/auth_method) and identity of the VALIDATED bearer token. ABAC
# uses it instead of the identity-shared session for bearer requests.
AUTH_BEARER_CONTEXT_KEY = "auth_bearer_context"
AUTH_API_KEY_IDENTITY_KEY = "api_key_identity"

# Version / Deployment Headers:
import platform  # noqa: E402
from .version import __version__ as _PKG_VERSION  # noqa: E402

ENABLE_VERSION_HEADERS = config.getboolean("ENABLE_VERSION_HEADERS", fallback=True)
APP_VERSION = config.get("APP_VERSION", fallback=_PKG_VERSION)
GIT_SHA = config.get("GIT_SHA", fallback="unknown")

# Server Info Headers (API_HOST, PYTHON_VERSION, QS_PBAC_ENABLED, ENVIRONMENT):
ENABLE_SERVER_HEADERS = config.getboolean("ENABLE_SERVER_HEADERS", fallback=True)
API_HOST = config.get("API_HOST", fallback=DOMAIN_HOST)
PYTHON_VERSION = platform.python_version()
QS_PBAC_ENABLED = config.getboolean("QS_PBAC_ENABLED", fallback=False)

# Security: enable/disable the "/api/v1/security/config" debug endpoint (ConfigHandler).
SECURITY_CONFIG_HANDLER = config.getboolean("SECURITY_CONFIG_HANDLER", fallback=False)

# what happen when a user doesn't exists?
# possible values are: create (user is created), raise (a UserDoesntExists raises)
# and ignore, session is created but user is missing.
AUTH_MISSING_ACCOUNT = config.get("AUTH_MISSING_ACCOUNT", fallback="create")
# List of function callbacks called (in order) when a user is

# AsyncDB Model representing a User Record.
AUTH_USER_MODEL = config.get("AUTH_USER_MODEL", fallback="navigator_auth.models.User")
# User View can represent a more complex user View used for getting User Data.
AUTH_USER_VIEW = config.get("AUTH_USER_VIEW", fallback="navigator_auth.models.User")

# Group Record.
AUTH_GROUP_MODEL = config.get("AUTH_GROUP_MODEL", fallback="navigator_auth.models.Group")

# User Group Record.
AUTH_USER_GROUP_MODEL = config.get("AUTH_USER_GROUP_MODEL", fallback="navigator_auth.models.UserGroup")

AUTH_PERMISSION_MODEL = config.get("AUTH_PERMISSION_MODEL", fallback=None)

# Tenant (client) Record served by handlers.clients.ClientManager.
AUTH_TENANT_CLIENT_MODEL = config.get("AUTH_TENANT_CLIENT_MODEL", fallback="navigator_auth.models.TenantClient")

AUTH_USER_IDENTITY_MODEL = config.get("AUTH_USER_IDENTITY_MODEL", fallback=None)

ALLOWED_HOSTS = [e.strip() for e in list(config.get("ALLOWED_HOSTS", fallback="localhost*").split(","))]

## Redirections:
AUTH_REDIRECT_URI = config.get("AUTH_REDIRECT_URI", fallback="/")
AUTH_FAILED_REDIRECT_URI = config.get("AUTH_FAILED_REDIRECT_URI", fallback="/login")

# Open-redirect protection for user-supplied redirect targets
# (``?redirect_uri=``, SAML ``RelayState``, identity-link ``finish_redirect``).
# Base domains the browser may be sent to after login; every subdomain of an
# entry is trusted too, and the host serving the current request is always
# trusted. Defaults to ``localhost`` plus DOMAIN and the host part of
# DOMAIN_HOST, so a single-domain deployment works with no extra setting.
# Production deployments serving several apps should set it explicitly, e.g.
# ``AUTH_TRUSTED_DOMAINS: trocdigital.io,localhost``.
AUTH_TRUSTED_DOMAINS = [
    e.strip()
    for e in config.get(
        "AUTH_TRUSTED_DOMAINS",
        fallback=f"localhost,{DOMAIN},{DOMAIN_HOST}",
    ).split(",")
    if e.strip()
]
# Optional allow-list of non-HTTP schemes (mobile deep links such as
# ``navigator://`` or reverse-DNS ``com.example.app:/``). Empty (the default)
# accepts any custom scheme except the ones a browser would execute
# (``javascript:``, ``data:`` ...), because the set of Android apps served by
# the API is open-ended.
AUTH_TRUSTED_REDIRECT_SCHEMES = [
    e.strip().lower() for e in config.get("AUTH_TRUSTED_REDIRECT_SCHEMES", fallback="").split(",") if e.strip()
]
AUTH_LOGIN_FAILED_URI = config.get("AUTH_LOGIN_FAILED_URI", fallback="/login")
AUTH_LOGOUT_REDIRECT_URI = config.get("AUTH_LOGOUT_REDIRECT_URI", fallback="/oauth2/logout/complete")
AUTH_SUCCESSFUL_CALLBACKS = ()
AUTH_EVENT_SUBSCRIBERS: Optional[dict] = None
event_subscribers = config.get("AUTH_EVENT_SUBSCRIBERS")
if event_subscribers:
    try:
        AUTH_EVENT_SUBSCRIBERS = orjson.loads(event_subscribers)
    except orjson.JSONDecodeError:
        logging.exception("Auth: Invalid JSON on *AUTH_EVENT_SUBSCRIBERS*")

# Enable authentication backends.
# Comma-separated list of dotted paths, e.g.:
#   AUTHENTICATION_BACKENDS="navigator_auth.backends.BasicAuth,navigator_auth.backends.oauth2.Oauth2Provider"
# Defaults to an empty tuple (no backend enabled) to preserve previous behaviour.
AUTHENTICATION_BACKENDS = tuple(
    e.strip() for e in config.get("AUTHENTICATION_BACKENDS", fallback="").split(",") if e.strip()
)

# No permissive fallback: if AUTHORIZATION_BACKENDS is unset/empty, no authz
# backend is active (requests must pass authentication, not a host allowlist).
AUTHORIZATION_BACKENDS = [e.strip() for e in config.get("AUTHORIZATION_BACKENDS", fallback="").split(",") if e.strip()]

### Allowed IPs (individual IPs or CIDR ranges, comma-separated):
ALLOWED_IPS = [e.strip() for e in config.get("ALLOWED_IPS", section="auth", fallback="").split(",") if e.strip()]

### Trusted proxy IPs or CIDR ranges (for X-Forwarded-For resolution):
ALLOWED_IP_TRUSTED_PROXIES = [
    e.strip() for e in config.get("ALLOWED_IP_TRUSTED_PROXIES", section="auth", fallback="").split(",") if e.strip()
]

### PowerBI IP authorization (authz_powerbi backend).
# Static PBI CIDRs to seed the backend (fallback when the live Azure
# Service-Tag fetch is unavailable, e.g. offline startup):
POWERBI_ALLOWED_IPS = [
    e.strip() for e in config.get("POWERBI_ALLOWED_IPS", section="auth", fallback="").split(",") if e.strip()
]

# Classify requests for ABAC without granting access to sessionless callers.
ABAC_POWERBI_ENABLED = config.getboolean("ABAC_POWERBI_ENABLED", fallback=False)

# Azure Service Tags used by the ABAC classifier and the optional authz backend.
POWERBI_SERVICE_TAGS = [
    e.strip()
    for e in config.get("POWERBI_SERVICE_TAGS", section="auth", fallback="PowerBI,PowerQueryOnline").split(",")
    if e.strip()
]

### Allowed User-Agents:
ALLOWED_UA = [e.strip() for e in list(config.get("ALLOWED_UA", fallback="*").split(",")) if e.strip() != ""]

### User-Agent authorization hardening (geo-fence).
# When True, authz_useragent requires a matching User-Agent AND that the
# real client IP geolocates to one of USERAGENT_ALLOWED_COUNTRIES. This is a
# temporary measure for service clients (e.g. PowerBI) that cannot be pinned
# to a CIDR range while they migrate to API-key authentication.
USERAGENT_SECURITY = config.getboolean("USERAGENT_SECURITY", fallback=False)

### Explicit authorization debug logging (IP / Host / User-Agent based authz):
# When True, every IP/host/User-Agent authorization decision made by the
# authz backends (authz_allowed_ips, authz_hosts, authz_allow_hosts,
# authz_useragent) is logged explicitly with the requesting client's
# User-Agent and IP/host information. Default: False.
AUTHZ_DEBUG = config.getboolean("AUTHZ_DEBUG", fallback=False)

### Repeated unauthenticated probes (protected_paths_middleware):
# When one client IP gets AUTH_PROBE_THRESHOLD unauthenticated requests
# answered with a 4xx (blocked system path, failed authentication, unknown
# route, refused by a handler) within AUTH_PROBE_WINDOW seconds, a single
# security warning is logged on the "navigator_auth.security" logger. The same
# host is not reported again until AUTH_PROBE_COOLDOWN seconds have passed. At
# most AUTH_PROBE_MAX_HOSTS hosts are tracked in memory (per worker process).
# The client IP honours ALLOWED_IP_TRUSTED_PROXIES. Threshold 0 disables it.
AUTH_PROBE_THRESHOLD = config.getint("AUTH_PROBE_THRESHOLD", fallback=20)
AUTH_PROBE_WINDOW = config.getint("AUTH_PROBE_WINDOW", fallback=60)
AUTH_PROBE_COOLDOWN = config.getint("AUTH_PROBE_COOLDOWN", fallback=300)
AUTH_PROBE_MAX_HOSTS = config.getint("AUTH_PROBE_MAX_HOSTS", fallback=10000)
# Client IPs or CIDR ranges (comma-separated) that are never counted, e.g. the
# subnets of an AWS load balancer whose health checks hit the server all the
# time. Matched against the resolved client IP, not the direct peer.
AUTH_PROBE_IGNORE_IPS = [e.strip() for e in config.get("AUTH_PROBE_IGNORE_IPS", fallback="").split(",") if e.strip()]

### Failed password logins (BasicAuth on /api/v1/login and the OAuth2 login form):
# After AUTH_LOGIN_MAX_ATTEMPTS failed logins for the same user within
# AUTH_LOGIN_ATTEMPTS_WINDOW seconds, one warning is logged on the
# "navigator_auth.security" logger. When the failures come from the same client
# IP, that client is refused for that user for AUTH_LOGIN_LOCKOUT_TTL seconds
# (HTTP 429 with Retry-After), unless AUTH_LOGIN_LOCKOUT is off. Counters live
# in Redis (REDIS_AUTH_URL), shared by all workers; a Redis error lets the
# login through. The client IP honours ALLOWED_IP_TRUSTED_PROXIES. 0 disables it.
AUTH_LOGIN_MAX_ATTEMPTS = config.getint("AUTH_LOGIN_MAX_ATTEMPTS", fallback=10)  # was 20
AUTH_LOGIN_ATTEMPTS_WINDOW = config.getint("AUTH_LOGIN_ATTEMPTS_WINDOW", fallback=900)
AUTH_LOGIN_LOCKOUT = config.getboolean("AUTH_LOGIN_LOCKOUT", fallback=True)
AUTH_LOGIN_LOCKOUT_TTL = config.getint("AUTH_LOGIN_LOCKOUT_TTL", fallback=300)
# Device cookie, proof-of-work challenge and per-user lock (off: user + IP lock as before).
AUTH_LOGIN_DEVICE_COOKIE = config.getboolean("AUTH_LOGIN_DEVICE_COOKIE", fallback=False)
# Failures by clients without the user's device cookie after which a login needs a proof of work.
AUTH_LOGIN_CHALLENGE_ATTEMPTS = config.getint("AUTH_LOGIN_CHALLENGE_ATTEMPTS", fallback=5)
# Leading zero bits of the first challenge; one more per further failure.
AUTH_LOGIN_POW_BITS = config.getint("AUTH_LOGIN_POW_BITS", fallback=16)
AUTH_LOGIN_DEVICE_TTL = config.getint("AUTH_LOGIN_DEVICE_TTL", fallback=2592000)
# Different non-existent usernames tried with one device cookie that revoke it.
AUTH_LOGIN_UNKNOWN_USERS = config.getint("AUTH_LOGIN_UNKNOWN_USERS", fallback=5)
# Lifetime of an unlock code, and minimum time between two unlock e-mails for one user.
AUTH_LOGIN_UNLOCK_TTL = config.getint("AUTH_LOGIN_UNLOCK_TTL", fallback=900)

### Protected system paths (protected_paths_middleware):
# Hidden files (/.env, /.git/...), the env/, etc/ and logs/ top-level
# directories and config/key/log/backup/source files are always answered with
# 404 before authentication or any ABAC/PBAC policy runs. That built-in list
# cannot be turned off; AUTH_DENY_PATHS only ADDS fnmatch patterns
# (comma-separated, case-insensitive), e.g. "/private/*,*.yaml".
AUTH_DENY_PATHS = [e.strip().lower() for e in config.get("AUTH_DENY_PATHS", fallback="").split(",") if e.strip()]

### ISO-3166 country codes allowed when USERAGENT_SECURITY is on:
USERAGENT_ALLOWED_COUNTRIES = [
    e.strip().upper()
    for e in config.get("USERAGENT_ALLOWED_COUNTRIES", section="auth", fallback="US,CA").split(",")
    if e.strip()
]

### Path to the MaxMind GeoLite2-Country database (.mmdb) for geo-fencing:
GEOIP_DATABASE = config.get(
    "GEOIP_DATABASE",
    section="auth",
    fallback="/etc/navigator/GeoLite2-Country.mmdb",
)

### Path to the MaxMind GeoLite2-City database (.mmdb) for IP->coordinate lookup.
### Distinct from GEOIP_DATABASE (Country): only the City database carries
### latitude/longitude. Used by ``authorizations._geoip.lookup_location`` as a
### GPS-off fallback (cell/city granularity).
GEOIP_CITY_DATABASE = config.get(
    "GEOIP_CITY_DATABASE",
    section="auth",
    fallback="/etc/navigator/GeoLite2-City.mmdb",
)

## Basic Authorization Middlewares
AUTHORIZATION_MIDDLEWARES = ()

DEFAULT_MAPPING = {
    "user_id": "user_id",
    "username": "username",
    "password": "password",
    "first_name": "first_name",
    "last_name": "last_name",
    "email": "email",
    "enabled": "is_active",
    "superuser": "is_superuser",
    "last_login": "last_login",
    "title": "title",
}

USER_MAPPING = DEFAULT_MAPPING
mapping = config.get("AUTH_USER_MAPPING")
if mapping is not None:
    try:
        USER_MAPPING = orjson.loads(mapping)
    except orjson.JSONDecodeError:
        logging.exception("Auth: Invalid User Mapping on *AUTH_USER_MAPPING*")

### Custom User Attributes:
# FILTERS: functions called on "filter" process.
USER_ATTRIBUTES = ["navigator_auth.backends.attributes.DomainAttribute"]


## Redis Session:
REDIS_HOST = config.get("REDIS_HOST", fallback="localhost")
REDIS_PORT = config.get("REDIS_PORT", fallback=6379)
REDIS_DB = config.get("REDIS_DB", fallback=1)
REDIS_URL = f"redis://{REDIS_HOST}:{REDIS_PORT}/{REDIS_DB}"
REDIS_AUTH_URL = config.get("REDIS_AUTH_URL", fallback=REDIS_URL)

### Session and Auth Backends:
REDIS_SESSION_DB = config.get("SESSION_DB", fallback=0)
CACHE_PREFIX = config.get("CACHE_PREFIX", fallback="navigator")
SESSION_PREFIX = f"{CACHE_PREFIX}_session"

# Basic Authentication
SECRET_KEY = config.get("AUTH_SECRET_KEY")
if not SECRET_KEY:
    fernet_key = fernet.Fernet.generate_key()
    SECRET_KEY = base64.urlsafe_b64decode(fernet_key)


AUTH_CLIENT_ID = config.get("AUTH_CLIENT_ID", fallback="navigator_dev.client_id")
AUTH_SESSION_OBJECT = config.get("AUTH_SESSION_OBJECT", fallback="session")

## Basic Password Auth
AUTH_PWD_DIGEST = config.get("AUTH_PWD_DIGEST", fallback="sha256")
AUTH_PWD_ALGORITHM = config.get("AUTH_PWD_ALGORITHM", fallback="argon2id")
if AUTH_PWD_ALGORITHM not in ("argon2id", "pbkdf2_sha256"):
    raise ConfigError("Invalid AUTH_PWD_ALGORITHM")
AUTH_PWD_LENGTH = config.get("AUTH_PWD_LENGTH", fallback=32)
AUTH_JWT_ALGORITHM = config.get("JWT_ALGORITHM", fallback="HS256")
AUTH_PWD_SALT_LENGTH = config.get("AUTH_PWD_SALT_LENGTH", fallback=6)
AUTH_USERID_ATTRIBUTE = config.get("AUTH_USERID_ATTRIBUTE", fallback="user_id")
AUTH_USERNAME_ATTRIBUTE = config.get("AUTH_USERNAME_ATTRIBUTE", fallback="username")
AUTH_PASSWORD_ATTRIBUTE = config.get("AUTH_PASSWORD_ATTRIBUTE", fallback="password")
AUTH_OAUTH2_REDIRECT_URL = config.get("AUTH_OAUTH2_REDIRECT_URL", fallback=None)

## Django Auth Backend:
DJANGO_SESSION_DB = config.get("DJANGO_SESSION_DB", fallback=REDIS_SESSION_DB)
DJANGO_SESSION_URL = f"redis://{REDIS_HOST}:{REDIS_PORT}/{DJANGO_SESSION_DB}"
DJANGO_SESSION_PREFIX = config.get("DJANGO_SESSION_PREFIX", fallback=f"{CACHE_PREFIX}_session")

BASIC_USER_MAPPING = {"user_id": "user_id", "name": "display_name", "email": "email", "upn": "email"}

DJANGO_USER_MAPPING = {
    "groups": "groups",
    "programs": "programs",
    "modules": "modules",
    "api_url": "api_url",
    "api_query": "api_query",
    "filtering_fixed": "filtering_fixed",
    "hierarchy": "hierarchy",
    "employee": "employee",
}

# Retired TrocToken v1 secret. It authorizes nothing: it is read only so that a
# new secret equal to it can be refused.
PARTNER_KEY = config.get("PARTNER_KEY")
# Where a TrocToken link login lands when its ``redirect_uri`` is empty.
TROCTOKEN_REDIRECT_URI = config.get("TROCTOKEN_REDIRECT_URI", fallback=AUTH_REDIRECT_URI)
# Lifetime, in seconds, of a TrocToken v2: 1 to 300. A larger value fails startup.
TROCTOKEN_MAX_AGE = config.getint("TROCTOKEN_MAX_AGE", fallback=300)
# TrocToken v2 key ring: a secret JSON document injected by the secret manager.
TROCTOKEN_KEYRING = config.get("TROCTOKEN_KEYRING")
# Encryptions this process may perform; a fresh allocation for every start.
TROCTOKEN_ISSUE_BUDGET = config.get("TROCTOKEN_ISSUE_BUDGET")
# Payload claims a TrocToken may add to the user session (comma-separated).
# Any other claim is dropped; a value of the user record is never replaced.
TROCTOKEN_ALLOWED_CLAIMS = frozenset(
    e.strip()
    for e in config.get("TROCTOKEN_ALLOWED_CLAIMS", fallback="firstName,lastName,timestamp").split(",")
    if e.strip()
)
## Oauth2 authentication:
AUTH_TOKEN_ISSUER = config.get("AUTH_TOKEN_ISSUER", fallback="urn:Navigator")
# Signs partner JWTs. No fallback: its consumers fail closed when it is missing.
AUTH_TOKEN_SECRET = config.get("AUTH_TOKEN_SECRET")
# Encrypts device API keys: exactly 32 ASCII bytes, shared with no other setting.
AUTH_DEVICE_API_KEY = config.get("AUTH_DEVICE_API_KEY")
AUTH_CODE_EXPIRATION = config.getint("AUTH_CODE_EXPIRATION", fallback=600)
AUTH_DEFAULT_SCHEME = config.get("AUTH_DEFAULT_SCHEME", fallback="Bearer")
AUTH_DEFAULT_ISSUER = AUTH_TOKEN_ISSUER
# Maximum users per call of POST /api/v1/users/sessions/revoke.
AUTH_SESSION_REVOKE_MAX_USERS = config.getint("AUTH_SESSION_REVOKE_MAX_USERS", fallback=100)

### Azure Authentication
# Microsoft Azure
AZURE_ADFS_CLIENT_ID = config.get("AZURE_ADFS_CLIENT_ID")
AZURE_ADFS_CLIENT_SECRET = config.get("AZURE_ADFS_CLIENT_SECRET")
AZURE_ADFS_TENANT_ID = config.get("AZURE_ADFS_TENANT_ID", fallback="common")
AZURE_ADFS_SECRET = config.get("AZURE_ADFS_SECRET")
AZURE_ADFS_DOMAIN = config.get("AZURE_ADFS_DOMAIN", fallback="contoso.onmicrosoft.com")


### Resource credentials (FEAT-144)
def _csv(name: str) -> list[str]:
    """Trimmed, non-empty comma-separated values of one setting."""
    return [e.strip() for e in config.get(name, fallback="").split(",") if e.strip()]


def _is_guid(value: str) -> bool:
    """Return whether a string is a UUID accepted as a GUID setting."""
    try:
        UUID(value)
    except (AttributeError, TypeError, ValueError):
        return False
    return True


def _validate_resource_settings(
    audiences: list[str], tenants: list[str], scope: str, client_ids: list[str]
) -> tuple[list[str], list[str]]:
    """Return the (v1 URI, v2 GUID) audience partition, or raise ConfigError.

    Raises:
        ConfigError: Naming the invalid setting, never its value.
    """
    if not audiences:
        return [], []

    if len(tenants) != 1 or not _is_guid(tenants[0]):
        raise ConfigError("Invalid ENTRA_RESOURCE_TENANTS")

    if any(not _is_guid(client_id) for client_id in client_ids):
        raise ConfigError("Invalid ENTRA_RESOURCE_CLIENT_IDS")

    if not scope or len(scope.split()) != 1:
        raise ConfigError("Invalid ENTRA_RESOURCE_SCOPE")

    v1_audiences = []
    v2_audiences = []
    for audience in audiences:
        if _is_guid(audience):
            v2_audiences.append(str(UUID(audience)))
            continue

        scheme, separator, resource = audience.partition("://")
        valid_scheme = (
            bool(scheme)
            and scheme[0].isalpha()
            and all(character.isalnum() or character in "+-." for character in scheme)
        )
        if not separator or not resource or not valid_scheme or any(character.isspace() for character in resource):
            raise ConfigError("Invalid ENTRA_RESOURCE_AUDIENCES")
        v1_audiences.append(audience)

    return v1_audiences, v2_audiences


def _resource_int_setting(name: str, fallback: int, *, minimum: int, maximum: int | None = None) -> int:
    """Read and bound one integer resource setting."""
    # config.getint() swallows bad input and returns the fallback, so parse the raw value here.
    raw = config.get(name, fallback=None)
    try:
        value = fallback if raw is None or str(raw).strip() == "" else int(str(raw).strip())
    except ValueError:
        raise ConfigError(f"Invalid {name}") from None

    if value < minimum or (maximum is not None and value > maximum):
        raise ConfigError(f"Invalid {name}")
    return value


ENTRA_RESOURCE_AUDIENCES = _csv("ENTRA_RESOURCE_AUDIENCES")
ENTRA_RESOURCE_TENANTS = _csv("ENTRA_RESOURCE_TENANTS")
if not ENTRA_RESOURCE_TENANTS and _is_guid(AZURE_ADFS_TENANT_ID):
    ENTRA_RESOURCE_TENANTS = [AZURE_ADFS_TENANT_ID]
ENTRA_RESOURCE_SCOPE = config.get("ENTRA_RESOURCE_SCOPE", fallback="user_impersonation")
ENTRA_RESOURCE_CLIENT_IDS = _csv("ENTRA_RESOURCE_CLIENT_IDS")
ENTRA_RESOURCE_AUDIENCES_V1, ENTRA_RESOURCE_AUDIENCES_V2 = _validate_resource_settings(
    ENTRA_RESOURCE_AUDIENCES,
    ENTRA_RESOURCE_TENANTS,
    ENTRA_RESOURCE_SCOPE,
    ENTRA_RESOURCE_CLIENT_IDS,
)
JWKS_CACHE_TTL = _resource_int_setting("JWKS_CACHE_TTL", 3600, minimum=1)
JWKS_KID_REFRESH_MIN_SECONDS = _resource_int_setting("JWKS_KID_REFRESH_MIN_SECONDS", 60, minimum=1)
APIKEY_ROTATION_GRACE_HOURS = _resource_int_setting("APIKEY_ROTATION_GRACE_HOURS", 168, minimum=0, maximum=720)
# Resource URIs of THIS application. A resource-bound OAuth2 user token (aud ["user", <uri>]) is
# accepted on marked routes only for one of them. Empty (the default) refuses every bound token.
RESOURCE_ROUTE_AUDIENCES = _csv("RESOURCE_ROUTE_AUDIENCES")


default_scopes = "User.Read,User.Read.All,User.ReadBasic.All,openid"
AZURE_ADFS_SCOPES = [e.strip() for e in list(config.get("AZURE_ADFS_SCOPES", fallback="").split(","))]
# Extra application (client) ids whose access tokens `_verify_access_token`
# accepts besides our own AZURE_ADFS_CLIENT_ID — e.g. the Teams bridge app
# that calls this backend on behalf of users. Comma-separated GUIDs.
AZURE_TRUSTED_APPIDS = [e.strip() for e in config.get("AZURE_TRUSTED_APPIDS", fallback="").split(",") if e.strip()]

PREFERRED_AUTH_SCHEME = config.get("PREFERRED_AUTH_SCHEME", fallback="https")

azure_mapping = {
    "phone": "businessPhones",
    "display_name": "displayName",
    "first_name": "givenName",
    "given_name": "givenName",
    "last_name": "surname",
    "family_name": "surname",
    "userid": "id",
    "id": "id",
    "job_title": "jobTitle",
    "title": "jobTitle",
    "email": "mail",
    "mobile": "mobilePhone",
    "username": "userPrincipalName",
    "utid": "utid",
    "name": "displayName",
}
az_mapping = config.get("AZURE_MAPPING")

if az_mapping is not None:
    try:
        azure_mapping = orjson.loads(az_mapping)
    except orjson.JSONDecodeError:
        logging.exception("Auth: Invalid Azure Mapping on *AZURE_MAPPING*")
AZURE_MAPPING = azure_mapping

# ADFS SSO
ADFS_SERVER = config.get("ADFS_SERVER")
ADFS_CLIENT_ID = config.get("ADFS_CLIENT_ID")
ADFS_RELYING_PARTY_ID = config.get("ADFS_RELYING_PARTY_ID")
ADFS_RESOURCE = config.get("ADFS_RESOURCE")
ADFS_DEFAULT_RESOURCE = config.get("ADFS_DEFAULT_RESOURCE", fallback="urn:microsoft:userinfo")
ADFS_AUDIENCE = config.get("ADFS_AUDIENCE")
ADFS_ISSUER = config.get("ADFS_ISSUER")
ADFS_SCOPES = config.get("ADFS_SCOPES", fallback="https://graph.microsoft.com/.default")
ADFS_TENANT_ID = config.get("ADFS_TENANT_ID", fallback=None)
USERNAME_CLAIM = config.get("USERNAME_CLAIM")
GROUP_CLAIM = config.get("GROUP_CLAIM")
ADFS_LOGIN_REDIRECT_URL = config.get("ADFS_LOGIN_REDIRECT_URL")
ADFS_CALLBACK_REDIRECT_URL = config.get("ADFS_CALLBACK_REDIRECT_URL", fallback=None)

ADFS_MAPPING = {
    "upn": "upn",
    "email": "email",
    "given_name": "given_name",
    "family_name": "family_name",
    "department": "Department",
    "name": "Display-Name",
    "display_name": "Display-Name",
}
ad_mapping = config.get("ADFS_CLAIM_MAPPING")
if ad_mapping is not None:
    try:
        ad_mapping = orjson.loads(ad_mapping)
    except orjson.JSONDecodeError:
        logging.exception("Auth: Invalid Azure Mapping on *ADFS_MAPPING*")
ADFS_CLAIM_MAPPING = ad_mapping

AZURE_AD_SERVER = config.get("AZURE_AD_SERVER", fallback="login.microsoftonline.com")
# FEAT-103 Module 8 — two unrelated jobs, two settings.
#
# AZURE_SESSION_TIMEOUT is the OIDC `max_age` freshness requirement sent to
# Entra and enforced by MSAL on the callback (with its own hardcoded 120s skew,
# msal/oauth2cli/oidc.py). It is NOT a TTL.
AZURE_SESSION_TIMEOUT = config.getint("AZURE_SESSION_TIMEOUT", fallback=120)
# AZURE_FLOW_TTL is the Redis lifetime of the login-flow record written by
# AzureAuth.authenticate. 600 matches every sibling flow TTL in this file
# (AUTH_CODE_EXPIRATION, SAML_FLOW_TTL, IDENTITY_LINK_TTL, OAUTH_CODE_TTL,
# OAUTH_DEVICE_CODE_TTL, OAUTH_UPSTREAM_FLOW_TTL); at the old shared 120s a
# user who lingered on the Microsoft login screen lost the flow record and got
# "Lost Authentication Flow, please try again."
AZURE_FLOW_TTL = config.getint("AZURE_FLOW_TTL", fallback=600)
# AZURE_LOGIN_PROMPT is the OIDC `prompt` sent on the login authorization
# request. Empty (the default) keeps silent SSO: Entra reuses its own session
# AND the access token it already issued for it, so a re-login can publish an
# already-aged provider token (issue:3fd80396c685). Set it to `login` where a
# genuinely newly-issued credential is required (or to measure token lifetime
# across logins) — at the cost of a credential prompt on every login.
AZURE_LOGIN_PROMPT = config.get("AZURE_LOGIN_PROMPT", fallback="").strip() or None

# ADFS SAML Relay: When set, after OIDC login the user is redirected
# to ADFS IdP-initiated SSO for this Relying Party (display name as
# shown in ADFS Management), enabling SSO with a third-party SAML SP
# without re-authentication. Example: "Network Ninja Production Management"
ADFS_SAML_RELAY_RP = config.get("ADFS_SAML_RELAY_RP", fallback=None)


# SAML
SAML_PATH = config.get("SAML_PATH")
SAML_SETTINGS = config.get("SAML_SETTINGS")
if SAML_SETTINGS:
    try:
        SAML_SETTINGS = orjson.loads(SAML_SETTINGS)
    except orjson.JSONDecodeError:
        logging.exception("Auth: Invalid SAML Settings on *SAML_SETTINGS*")

SAML_MAPPING = {
    "email": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
    "first_name": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname",
    "last_name": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname",
    "username": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
    "groups": "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
    "object_id": "http://schemas.microsoft.com/identity/claims/objectidentifier",
    "tenant_id": "http://schemas.microsoft.com/identity/claims/tenantid",
}

saml_mapping = config.get("SAML_MAPPING")
if saml_mapping is not None:
    try:
        SAML_MAPPING = orjson.loads(saml_mapping)
    except orjson.JSONDecodeError:
        logging.exception("Auth: Invalid SAML Mapping on *SAML_MAPPING*")

# FEAT-097: AbstractSAMLBackend (SP role) configuration.
SAML_METADATA = config.get("SAML_METADATA")
SAML_SP_KEY_FILE = config.get("SAML_SP_KEY_FILE")
SAML_SP_CERT_FILE = config.get("SAML_SP_CERT_FILE")
SAML_BINDING = config.get("SAML_BINDING", fallback="redirect")
SAML_ALLOW_UNSOLICITED = config.getboolean("SAML_ALLOW_UNSOLICITED", fallback=True)
SAML_WANT_ASSERTIONS_SIGNED = config.getboolean("SAML_WANT_ASSERTIONS_SIGNED", fallback=True)
SAML_WANT_RESPONSE_SIGNED = config.getboolean("SAML_WANT_RESPONSE_SIGNED", fallback=False)

# FEAT-097: AbstractSAMLIdentityProvider (IdP role) configuration.
SAML_IDP_KEY_FILE = config.get("SAML_IDP_KEY_FILE")
SAML_IDP_CERT_FILE = config.get("SAML_IDP_CERT_FILE")
SAML_IDP_KEY_PASSPHRASE = config.get("SAML_IDP_KEY_PASSPHRASE")
SAML_IDP_ENTITY_ID = config.get("SAML_IDP_ENTITY_ID")

SAML_IDP_SERVICE_PROVIDERS = []
saml_idp_service_providers = config.get("SAML_IDP_SERVICE_PROVIDERS")
if saml_idp_service_providers:
    try:
        SAML_IDP_SERVICE_PROVIDERS = orjson.loads(saml_idp_service_providers)
    except orjson.JSONDecodeError:
        logging.exception("Auth: Invalid SAML IdP Service Providers on *SAML_IDP_SERVICE_PROVIDERS*")

SAML_IDP_SETTINGS = config.get("SAML_IDP_SETTINGS")
if SAML_IDP_SETTINGS:
    try:
        SAML_IDP_SETTINGS = orjson.loads(SAML_IDP_SETTINGS)
    except orjson.JSONDecodeError:
        logging.exception("Auth: Invalid SAML IdP Settings on *SAML_IDP_SETTINGS*")

SAML_IDP_REQUIRE_AUTH_METHODS = []
saml_idp_require_auth_methods = config.get("SAML_IDP_REQUIRE_AUTH_METHODS")
if saml_idp_require_auth_methods:
    try:
        SAML_IDP_REQUIRE_AUTH_METHODS = orjson.loads(saml_idp_require_auth_methods)
    except orjson.JSONDecodeError:
        logging.exception("Auth: Invalid SAML IdP Auth Methods on *SAML_IDP_REQUIRE_AUTH_METHODS*")

# FEAT-097: shared between SP and IdP roles.
SAML_XMLSEC_BINARY = config.get("SAML_XMLSEC_BINARY")
SAML_CLOCK_SKEW = config.getint("SAML_CLOCK_SKEW", fallback=60)
SAML_FLOW_TTL = config.getint("SAML_FLOW_TTL", fallback=600)
SAML_METADATA_RELOAD = config.getint("SAML_METADATA_RELOAD", fallback=3600)
SAML_EXECUTOR_WORKERS = config.getint("SAML_EXECUTOR_WORKERS", fallback=4)


# Okta
OKTA_CLIENT_ID = config.get("OKTA_CLIENT_ID")
OKTA_CLIENT_SECRET = config.get("OKTA_CLIENT_SECRET")
OKTA_DOMAIN = config.get("OKTA_DOMAIN")
OKTA_APP_NAME = config.get("OKTA_APP_NAME")
OKTA_AUDIENCE = config.get("OKTA_AUDIENCE", fallback="api://default")

# GOOGLE
GOOGLE_CLIENT_ID = config.get("GOOGLE_CLIENT_ID")
GOOGLE_CLIENT_SECRET = config.get("GOOGLE_CLIENT_SECRET")
GOOGLE_API_SCOPES = [
    "https://www.googleapis.com/auth/youtube",
    "https://www.googleapis.com/auth/youtube.force-ssl",
    "email",
]

## Github Support:
GITHUB_CLIENT_ID = config.get("GITHUB_CLIENT_ID")
GITHUB_CLIENT_SECRET = config.get("GITHUB_CLIENT_SECRET")
GITHUB_SCOPES = [s.strip() for s in config.get("GITHUB_SCOPES", fallback="user:email").split(",")]

## Odoo Support (OCA oauth_provider module):
# Endpoint paths are configurable because OCA deployments vary.
ODOO_DOMAIN = config.get("ODOO_DOMAIN")
ODOO_CLIENT_ID = config.get("ODOO_CLIENT_ID")
ODOO_CLIENT_SECRET = config.get("ODOO_CLIENT_SECRET")
ODOO_AUTHORIZE_PATH = config.get("ODOO_AUTHORIZE_PATH", fallback="/oauth2/auth")
ODOO_TOKEN_PATH = config.get("ODOO_TOKEN_PATH", fallback="/oauth2/token")
ODOO_USERINFO_PATH = config.get("ODOO_USERINFO_PATH", fallback="/oauth2/userinfo")
ODOO_SCOPES = [s.strip() for s in config.get("ODOO_SCOPES", fallback="profile,email").split(",")]

## Identity Vault (linked external credentials)
IDENTITY_LINK_TTL = config.getint("IDENTITY_LINK_TTL", fallback=600)
IDENTITY_CACHE_TTL = config.getint("IDENTITY_CACHE_TTL", fallback=3600)
IDENTITY_REFRESH_LEEWAY = config.getint("IDENTITY_REFRESH_LEEWAY", fallback=120)
# Seconds a credential refresh waits while another worker refreshes the same
# credential (Postgres advisory lock, IdentityStore.refresh_lock).
IDENTITY_REFRESH_LOCK_TIMEOUT = config.getint("IDENTITY_REFRESH_LOCK_TIMEOUT", fallback=30)
# Scopes requested when linking an identity (offline/refresh access included
# where the provider needs it explicitly):
AZURE_IDENTITY_SCOPES = [s.strip() for s in config.get("AZURE_IDENTITY_SCOPES", fallback="User.Read").split(",")]
GOOGLE_IDENTITY_SCOPES = [
    s.strip() for s in config.get("GOOGLE_IDENTITY_SCOPES", fallback="openid,email,profile").split(",")
]
GITHUB_IDENTITY_SCOPES = [
    s.strip() for s in config.get("GITHUB_IDENTITY_SCOPES", fallback="read:user,user:email").split(",")
]
OKTA_IDENTITY_SCOPES = [
    s.strip() for s in config.get("OKTA_IDENTITY_SCOPES", fallback="openid,email,profile,offline_access").split(",")
]
ODOO_IDENTITY_SCOPES = [
    s.strip() for s in config.get("ODOO_IDENTITY_SCOPES", fallback=",".join(ODOO_SCOPES)).split(",")
]

## External Token Exchange (FEAT-096) — TokenExchangeAuth backend.
# Caps the internal JWT/session lifetime at the external token's own
# expiry (D2); when the provider reports no expiry, this fallback is
# used instead (D6). Defaults to the same value as the Basic session
# timeout (navigator_session.SESSION_TIMEOUT).
TOKEN_EXCHANGE_MAX_TTL = config.getint("TOKEN_EXCHANGE_MAX_TTL", fallback=SESSION_TIMEOUT)
# Providers eligible for X-Auth-Method: TokenExchangeAuth; each must also
# be a loaded, exchange-capable backend (verify_external_token overridden).
TOKEN_EXCHANGE_PROVIDERS = [
    s.strip() for s in config.get("TOKEN_EXCHANGE_PROVIDERS", fallback="azure,google,github").split(",") if s.strip()
]

## Passkey (WebAuthn) authentication (FEAT-101) — PasskeyAuth backend.
# Exact-origin allow-list of relying parties (one per tenant site), JSON list:
#   [{"origin": "https://app.a.com", "rp_id": "a.com", "rp_name": "A",
#     "org_id": 5, "client_id": 1}]
# Empty when unset or invalid; PasskeyAuth refuses to start with an empty map.
PASSKEY_RELYING_PARTIES: list = []
_passkey_rps = config.get("PASSKEY_RELYING_PARTIES")
if _passkey_rps:
    try:
        PASSKEY_RELYING_PARTIES = orjson.loads(_passkey_rps)
    except orjson.JSONDecodeError:
        logging.exception("Auth: Invalid JSON on *PASSKEY_RELYING_PARTIES*")
    if not isinstance(PASSKEY_RELYING_PARTIES, list):
        logging.error("Auth: *PASSKEY_RELYING_PARTIES* must be a JSON list")
        PASSKEY_RELYING_PARTIES = []
# Seconds a registration/login challenge stays valid in Redis (single use).
PASSKEY_CHALLENGE_TTL = config.getint("PASSKEY_CHALLENGE_TTL", fallback=300)
# "required" (default) or "preferred". With "required", assertions without UV are rejected.
PASSKEY_USER_VERIFICATION = config.get("PASSKEY_USER_VERIFICATION", fallback="required")
# Optional user attribute compared to the RP's org_id (e.g. "org_id"); unset disables the check.
PASSKEY_TENANT_ATTRIBUTE = config.get("PASSKEY_TENANT_ATTRIBUTE", fallback=None)
# Number of decoy credential ids returned for unknown users (username-first, E5).
PASSKEY_DECOY_CREDENTIALS = config.getint("PASSKEY_DECOY_CREDENTIALS", fallback=1)
# Max POST /login/options calls per remote address per minute; 0 disables (limit at the proxy).
PASSKEY_LOGIN_OPTIONS_RATE = config.getint("PASSKEY_LOGIN_OPTIONS_RATE", fallback=0)

## Backend-Based Password Recovery (FEAT-098) — 3-step signed flow.
# HMAC key for signing both the recovery and confirmation tokens (D12).
# Falls back to SECRET_KEY when unset, and is always coerced to bytes so it
# can be used directly with hmac.new().
AUTH_RECOVERY_SECRET = config.get("AUTH_RECOVERY_SECRET")
if not AUTH_RECOVERY_SECRET:
    AUTH_RECOVERY_SECRET = SECRET_KEY
if isinstance(AUTH_RECOVERY_SECRET, str):
    AUTH_RECOVERY_SECRET = AUTH_RECOVERY_SECRET.encode("utf-8")
# Stage-1 (recovery token) lifetime, in seconds.
AUTH_RECOVERY_TTL = config.getint("AUTH_RECOVERY_TTL", fallback=3600)
# Stage-2 (confirmation token) lifetime, in seconds (D5).
AUTH_RECOVERY_CONFIRM_TTL = config.getint("AUTH_RECOVERY_CONFIRM_TTL", fallback=900)
# Dotted path to the notification callable (D1). navigator-auth never sends
# e-mail itself; this callback receives a NotificationPayload.
AUTH_RECOVERY_CALLBACK = config.get("AUTH_RECOVERY_CALLBACK")
# e.g. "https://app/reset?token={token}" (D16).
AUTH_RECOVERY_URL_TEMPLATE = config.get("AUTH_RECOVERY_URL_TEMPLATE")
# Per-address / per-IP rate limits (D14). "<count>/<window>", parsed by
# backends/oauth2/dcr.py:parse_rate_limit.
AUTH_RECOVERY_RATE_EMAIL = config.get("AUTH_RECOVERY_RATE_EMAIL", fallback="3/hour")
AUTH_RECOVERY_RATE_IP = config.get("AUTH_RECOVERY_RATE_IP", fallback="10/hour")
# Password policy applied at step 3 (D13).
AUTH_RECOVERY_PWD_MIN_LENGTH = config.getint("AUTH_RECOVERY_PWD_MIN_LENGTH", fallback=8)
AUTH_RECOVERY_PWD_REQUIRE_LETTER = config.getboolean("AUTH_RECOVERY_PWD_REQUIRE_LETTER", fallback=True)
AUTH_RECOVERY_PWD_REQUIRE_DIGIT = config.getboolean("AUTH_RECOVERY_PWD_REQUIRE_DIGIT", fallback=True)
# Deprecated: the legacy callback name read by the pre-FEAT-098
# handlers/recovery.py. Honoured for one release when AUTH_RECOVERY_CALLBACK
# is not set.
FORGOT_PASSWORD_CALLBACK = config.get("FORGOT_PASSWORD_CALLBACK")
if FORGOT_PASSWORD_CALLBACK and not AUTH_RECOVERY_CALLBACK:
    warnings.warn(
        "FORGOT_PASSWORD_CALLBACK is deprecated; use AUTH_RECOVERY_CALLBACK " "instead.",
        DeprecationWarning,
        stacklevel=2,
    )
    AUTH_RECOVERY_CALLBACK = FORGOT_PASSWORD_CALLBACK

## Two-factor authentication for BasicAuth (FEAT-106).
# Global kill switch. The per-tenant policy is data, not configuration.
AUTH_BASIC_2FA_ENABLED = config.getboolean("AUTH_BASIC_2FA_ENABLED", fallback=False)
# Least strict mode any password login may get: off | optional | enforced. It also covers users without an
# organization and organizations without a policy; a tenant policy can only be stricter.
AUTH_MFA_MINIMUM_MODE = config.get("AUTH_MFA_MINIMUM_MODE", fallback="off")

## Encrypted credentials for BasicAuth. When true: POST /auth/basic/handshake exists, and
## /api/v1/login requires the "credentials" envelope (a plaintext password is refused).
## GET never accepts a plaintext password, whatever this flag says.
AUTH_BASIC_SECURITY = config.getboolean("AUTH_BASIC_SECURITY", fallback=False)
# Handshakes allowed per client IP, as count/window (second, minute, hour or day). Empty disables the limit.
AUTH_BASIC_HANDSHAKE_RATE = config.get("AUTH_BASIC_HANDSHAKE_RATE", fallback="30/minute")

# REQUIRED when enabled; deliberately no fallback to SECRET_KEY.
AUTH_OTP_SECRET = config.get("AUTH_OTP_SECRET")
if isinstance(AUTH_OTP_SECRET, str):
    AUTH_OTP_SECRET = AUTH_OTP_SECRET.encode("utf-8")
if not AUTH_OTP_SECRET:
    AUTH_OTP_SECRET = None
AUTH_OTP_CHALLENGE_TTL = config.getint("AUTH_OTP_CHALLENGE_TTL", fallback=300)
AUTH_OTP_MAX_ATTEMPTS = config.getint("AUTH_OTP_MAX_ATTEMPTS", fallback=5)
AUTH_OTP_CODE_LENGTH = config.getint("AUTH_OTP_CODE_LENGTH", fallback=6)
AUTH_OTP_RATE_USER = config.get("AUTH_OTP_RATE_USER", fallback="10/hour")
AUTH_OTP_RATE_IP = config.get("AUTH_OTP_RATE_IP", fallback="30/hour")
AUTH_OTP_EMAIL_CALLBACK = config.get("AUTH_OTP_EMAIL_CALLBACK")
# Bound (seconds) on the MFA per-user lock: pool acquire AND advisory-lock wait (FEAT-106 review fixes, M2).
# navconfig has no getfloat(): parse explicitly.
AUTH_MFA_LOCK_TIMEOUT = float(config.get("AUTH_MFA_LOCK_TIMEOUT", fallback=5.0))
# Minimum seconds between two rebuild attempts of transiently unavailable MFA services (FEAT-106 review fixes, M1).
AUTH_MFA_RETRY_INTERVAL = config.getint("AUTH_MFA_RETRY_INTERVAL", fallback=15)
AUTH_TOTP_ISSUER = config.get("AUTH_TOTP_ISSUER", fallback="Navigator")
AUTH_MFA_BACKUP_CODE_COUNT = config.getint("AUTH_MFA_BACKUP_CODE_COUNT", fallback=10)
AUTH_MFA_BACKUP_CODE_LENGTH = config.getint("AUTH_MFA_BACKUP_CODE_LENGTH", fallback=8)
AUTH_MFA_NOTIFY_CALLBACK = config.get("AUTH_MFA_NOTIFY_CALLBACK")
AUTH_WELCOME_MAIL_ENABLED = config.getboolean("AUTH_WELCOME_MAIL_ENABLED", fallback=False)
AUTH_WELCOME_URL_TEMPLATE = config.get("AUTH_WELCOME_URL_TEMPLATE")
AUTH_INVITATION_TTL = config.getint("AUTH_INVITATION_TTL", fallback=259200)
AUTH_MAIL_FROM = config.get("AUTH_MAIL_FROM")

## Audit Backend
# this is the backend for saving Authentication information
ENABLE_AUDIT_LOG = config.getboolean("NAVAUTH_ENABLE_AUDIT_LOG", fallback=True)


def _optional_flag(name: str) -> bool | None:
    """Read a tri-state switch: ``None`` when unset, otherwise its boolean value."""
    value = config.get(name)
    if value is None or value == "":
        return None
    return bool(config.getboolean(name, fallback=False))


# Export every audit event over OTLP alongside the configured backend.
AUDIT_OTEL_ENABLED: bool = config.getboolean("NAVAUTH_AUDIT_OTEL_ENABLED", fallback=False)
AUDIT_OTEL_INCLUDE_CLIENT_IP: bool = config.getboolean("NAVAUTH_AUDIT_OTEL_INCLUDE_CLIENT_IP", fallback=False)
# Login outcome switches. Unset follows the effective OTLP activation.
AUDIT_LOGIN_FAILURES: bool | None = _optional_flag("NAVAUTH_AUDIT_LOGIN_FAILURES")
AUDIT_LOGIN_SUCCESSES: bool | None = _optional_flag("NAVAUTH_AUDIT_LOGIN_SUCCESSES")
# OTLP audit destination. Raw and inert: validated only when an enabled sink is built.
AUDIT_OTEL_TARGET: str = config.get("NAVAUTH_AUDIT_OTEL_TARGET", fallback="otlp")
AUDIT_GRAFANA_OTLP_ENDPOINT: str | None = config.get("NAVAUTH_AUDIT_GRAFANA_OTLP_ENDPOINT")
AUDIT_GRAFANA_INSTANCE_ID: str | None = config.get("NAVAUTH_AUDIT_GRAFANA_INSTANCE_ID")
AUDIT_GRAFANA_API_TOKEN: str | None = config.get("NAVAUTH_AUDIT_GRAFANA_API_TOKEN")
# Supported values:
#   "log"    — Python logger only (no external dependency).
#   "influx" — InfluxDB (time-series point write).
#   "mongo"  — MongoDB (document insert).
#   "otel"   — OTLP export only (no primary write; needs the "otel" extra).
#   any asyncdb SQL driver name — "pg", "postgres", "mysql", "mysqlclient",
#       "mariadb", "mssql", "sqlite", "duckdb", "oracle", ... (requires NAVAUTH_AUDIT_DSN).
AUDIT_BACKEND = config.get("NAVAUTH_AUDIT_BACKEND", fallback="influx")

# Driver-specific credentials.
# For "influx":
INFLUX_CREDENTIALS = {
    "host": config.get("INFLUX_HOST", fallback="localhost"),
    "port": config.get("INFLUX_PORT", fallback=8086),
    "bucket": config.get("INFLUX_DATABASE", fallback="navigator_audit"),
    "org": config.get("INFLUX_ORG", fallback="navigator"),
    "token": config.get("INFLUX_TOKEN"),
}
# For any asyncdb SQL/document driver (mongo, pg, mysql, mssql, oracle, ...):
AUDIT_DSN = config.get("NAVAUTH_AUDIT_DSN", fallback=None)
# Destination table (SQL) or collection (document/Mongo) name.
AUDIT_TABLE = config.get("NAVAUTH_AUDIT_TABLE", fallback="audit_log")
# SQL bind placeholder dialect for drivers not auto-detected in
# navigator_auth.abac.audit.SQL_PARAMSTYLES. One of:
#   "numeric" ($1, $2 — asyncpg/Postgres)
#   "format"  (%s     — MySQL/MariaDB)
#   "qmark"   (?      — SQLite/MSSQL/DuckDB)
#   "named"   (:1, :2 — Oracle)
AUDIT_PARAMSTYLE = config.get("NAVAUTH_AUDIT_PARAMSTYLE", fallback="format")

# Backwards-compatible alias
AUDIT_CREDENTIALS = INFLUX_CREDENTIALS


## ABAC / PBAC Configuration
# Business hours for time-based access control
BUSINESS_HOURS_START = config.get("BUSINESS_HOURS_START", fallback="08:00")
BUSINESS_HOURS_END = config.get("BUSINESS_HOURS_END", fallback="18:00")
BUSINESS_DAYS = config.get("BUSINESS_DAYS", fallback="1,2,3,4,5")

# Day segment boundaries (HH:MM-HH:MM)
DAY_SEGMENT_MORNING = config.get("DAY_SEGMENT_MORNING", fallback="06:00-12:00")
DAY_SEGMENT_AFTERNOON = config.get("DAY_SEGMENT_AFTERNOON", fallback="12:00-18:00")
DAY_SEGMENT_EVENING = config.get("DAY_SEGMENT_EVENING", fallback="18:00-22:00")

# YAML policy storage directory
POLICY_STORAGE_DIR = config.get(
    "POLICY_STORAGE_DIR", fallback=str(BASE_DIR / "env" / "policies") if hasattr(BASE_DIR, "__truediv__") else None
)

# Default effect when no policies match a request ("deny" or "allow").
ABAC_DEFAULT_EFFECT = config.get("ABAC_DEFAULT_EFFECT", fallback="deny")

# Protected groups (FEAT-107). Membership or definition of these groups can
# only be changed by an actor holding the ``users:grant_role`` ABAC action who
# belongs to the group; nobody can add themselves. ``superuser`` is always
# protected, whatever this says.
AUTH_PROTECTED_GROUPS = [
    e.strip() for e in config.get("AUTH_PROTECTED_GROUPS", fallback="superuser,security_admin").split(",") if e.strip()
]

# Keys a client may write into its own session (PUT /api/v2/user/in_session).
# Empty by default: nothing is writable. Keys the server trusts are refused even when listed.
AUTH_SESSION_WRITABLE_KEYS = frozenset(
    e.strip() for e in config.get("AUTH_SESSION_WRITABLE_KEYS", fallback="").split(",") if e.strip()
)

# ABAC Hot-Reload Interval (seconds). Default: 0 (disabled).
ABAC_RELOAD_INTERVAL = config.getint("ABAC_RELOAD_INTERVAL", fallback=0)

# Explicit debug logging of every authorization decision, including the
# requesting client's User-Agent and IP/host information (remote IP,
# X-Forwarded-For, Host header). Useful for tracing *who* asked for what.
# Default: False (keep the audit noise down in production).
ABAC_DEBUG_AUTHORIZATION = config.getboolean("ABAC_DEBUG_AUTHORIZATION", fallback=False)

# ---------------------------------------------------------------------------
# Per-tenant policy scoping (FEAT-092)
# ---------------------------------------------------------------------------

# Allow X-Org-Id / X-Client-Id request headers to set the request tenant.
# SECURITY: enable ONLY when headers are stripped and re-injected by a trusted
# edge (reverse proxy / API gateway).  Default: False.
ABAC_TENANT_TRUST_HEADERS = config.getboolean("ABAC_TENANT_TRUST_HEADERS", fallback=False)

# Header names for tenant resolution (overridable per deployment).
ABAC_TENANT_HEADER_ORG = config.get("ABAC_TENANT_HEADER_ORG", fallback="X-Org-Id")
ABAC_TENANT_HEADER_CLIENT = config.get("ABAC_TENANT_HEADER_CLIENT", fallback="X-Client-Id")

# (Phase 2) SQL-side prefetch + per-tenant evaluator instances.
# Default: False (Phase-1 in-engine filtering is the backstop).
ABAC_TENANT_SQL_FILTERING = config.getboolean("ABAC_TENANT_SQL_FILTERING", fallback=False)

## Oauth Provider:
OAUTH_DEFAULT_TOKEN_EXPIRATION_DAYS = config.getint("OAUTH_DEFAULT_TOKEN_EXPIRATION_DAYS", fallback=4)

# Access token TTL in seconds (default: 1 hour).
OAUTH_ACCESS_TOKEN_TTL = config.getint("OAUTH_ACCESS_TOKEN_TTL", fallback=3600)

# Seconds the middleware caches a user's is_active flag (0 = read it on every request).
AUTH_ACTIVE_CHECK_TTL = config.getint("AUTH_ACTIVE_CHECK_TTL", fallback=30)

# Authorization code TTL in seconds (default: 10 minutes).
OAUTH_CODE_TTL = config.getint("OAUTH_CODE_TTL", fallback=600)

# Seconds an in-flight authorization-code redemption holds its claim (FEAT-108).
# Must exceed the slowest owner lookup + session creation, or a retry is told 503
# only after the claim lapses; single use itself never depends on it.
OAUTH_CODE_CLAIM_TTL = config.getint("OAUTH_CODE_CLAIM_TTL", fallback=30)

# Refresh token sliding TTL in seconds (default: 30 days).
OAUTH_REFRESH_TOKEN_TTL = config.getint("OAUTH_REFRESH_TOKEN_TTL", fallback=2592000)

# Refresh token absolute maximum lifetime in seconds (default: 90 days).
OAUTH_REFRESH_ABSOLUTE_TTL = config.getint("OAUTH_REFRESH_ABSOLUTE_TTL", fallback=7776000)

# Enable refresh token rotation on every use (default: True).
OAUTH_REFRESH_ROTATION = config.getboolean("OAUTH_REFRESH_ROTATION", fallback=True)

# Require PKCE for public clients (default: True per FEAT-093 spec).
OAUTH_REQUIRE_PKCE_PUBLIC = config.getboolean("OAUTH_REQUIRE_PKCE_PUBLIC", fallback=True)

# Require a `state` on authorization requests that carry no PKCE code_challenge
# (RFC 6749 §10.12, RFC 9700 §2.1): without either, the client has no CSRF
# protection for its redirect URI. Set to false only for legacy clients that
# send neither.
OAUTH_REQUIRE_STATE = config.getboolean("OAUTH_REQUIRE_STATE", fallback=True)

# Public clients (no secret: SPAs, native and device apps). Set to false to
# refuse them everywhere: /authorize, /token, the device flow and dynamic
# registration reject them, and access tokens already issued to one stop
# being accepted by the authentication middleware.
OAUTH_ALLOW_PUBLIC_CLIENTS = config.getboolean("OAUTH_ALLOW_PUBLIC_CLIENTS", fallback=True)

# Scopes an OAuth2 access token needs to reach a handler that declares no
# scope of its own (see navigator_auth.scopes). An access token is a delegated
# credential, so being authenticated with one is not enough by itself.
# Comma-separated; set it empty to accept any authenticated token (legacy).
_oauth_undeclared_scopes_raw = config.get("OAUTH_UNDECLARED_HANDLER_SCOPES", fallback="default")
OAUTH_UNDECLARED_HANDLER_SCOPES: list[str] = [s.strip() for s in _oauth_undeclared_scopes_raw.split(",") if s.strip()]

# Revocation cache TTL in seconds (default: 30 s).
# Controls how long a jti revocation marker survives independently of the token's remaining TTL.
OAUTH_REVOCATION_CACHE_TTL = config.getint("OAUTH_REVOCATION_CACHE_TTL", fallback=30)

# ---------------------------------------------------------------------------
# OAuth2 Scope registry (FEAT-093 TASK-030)
# ---------------------------------------------------------------------------
# Comma-separated list of valid scope identifiers (reject unknown at authorize per D5).
# Override via environment: OAUTH_SCOPES="default,profile,email,offline_access,read,write"
_oauth_scopes_raw = config.get(
    "OAUTH_SCOPES",
    fallback="default,profile,email,offline_access,read,write,admin",
)
OAUTH_SCOPES: list[str] = [s.strip() for s in _oauth_scopes_raw.split(",") if s.strip()]

# Action → required scope(s) mapping.
# Format: "action_name:scope1+scope2,...".  Multiple scopes per action are AND-ed.
# Override via environment: OAUTH_SCOPE_ACTIONS="tool:execute:default,kb:query:default+read"
_oauth_scope_actions_raw = config.get("OAUTH_SCOPE_ACTIONS", fallback="")
OAUTH_SCOPE_ACTIONS: dict[str, list[str]] = {}
if _oauth_scope_actions_raw.strip():
    for _entry in _oauth_scope_actions_raw.split(","):
        _entry = _entry.strip()
        if ":" in _entry:
            # Last colon separates action from scope list; earlier colons are part of action.
            _parts = _entry.rsplit(":", 1)
            _action_key = _parts[0].strip()
            _scope_list = [s.strip() for s in _parts[1].split("+") if s.strip()]
            if _action_key and _scope_list:
                OAUTH_SCOPE_ACTIONS[_action_key] = _scope_list


# ---------------------------------------------------------------------------
# OAuth2 Token Introspection (RFC 7662) — FEAT-094 TASK-033
# ---------------------------------------------------------------------------

# When True, include FEAT-093 effective ABAC scopes in introspection responses.
# Resolved D5: default False (strict RFC 7662 claims only).
OAUTH_INTROSPECT_INCLUDE_ABAC_SCOPES = config.getboolean("OAUTH_INTROSPECT_INCLUDE_ABAC_SCOPES", fallback=False)

# FEAT-142: operator-only registry of confidential resource servers that may introspect a
# foreign user access token issued for their exact audience. JSON list of
# {"client_uid": "<uid>", "tenant_id": <positive int>, "resource": "https://..."}.
# Empty (the default) disables foreign introspection. Validated when Oauth2Provider is built;
# changing it requires restarting the workers.
OAUTH_INTROSPECTION_RESOURCES = config.get("OAUTH_INTROSPECTION_RESOURCES", fallback="[]")

# ---------------------------------------------------------------------------
# OAuth2 Device Authorization Grant (RFC 8628) — FEAT-094 TASK-034
# ---------------------------------------------------------------------------

# Lifetime of a device_code in seconds (RFC 8628 §3.2 default 600 s).
OAUTH_DEVICE_CODE_TTL = config.getint("OAUTH_DEVICE_CODE_TTL", fallback=600)

# Explicit opt-in for one public dashboard. Empty disables device refresh.
OAUTH_DEVICE_REFRESH_CLIENT_ID = config.get("OAUTH_DEVICE_REFRESH_CLIENT_ID", fallback="")

# Initial poll interval returned to the device client in seconds.
OAUTH_DEVICE_POLL_INTERVAL = config.getint("OAUTH_DEVICE_POLL_INTERVAL", fallback=5)

# Seconds added to the interval on a slow_down response (RFC 8628 §3.5).
OAUTH_DEVICE_SLOW_DOWN_INCREMENT = config.getint("OAUTH_DEVICE_SLOW_DOWN_INCREMENT", fallback=5)

# Length of the user_code (excluding any formatting hyphens).
OAUTH_DEVICE_USER_CODE_LENGTH = config.getint("OAUTH_DEVICE_USER_CODE_LENGTH", fallback=8)

# Unambiguous alphabet for user_code generation.
OAUTH_DEVICE_USER_CODE_ALPHABET = config.get("OAUTH_DEVICE_USER_CODE_ALPHABET", fallback="BCDFGHJKLMNPQRSTVWXZ")

# Verification URI for the device flow.  When empty, derived from request host.
OAUTH_DEVICE_VERIFICATION_URI = config.get("OAUTH_DEVICE_VERIFICATION_URI", fallback="")

# Max bad user_code attempts before the client IP is locked out.
OAUTH_DEVICE_MAX_USER_CODE_ATTEMPTS = config.getint("OAUTH_DEVICE_MAX_USER_CODE_ATTEMPTS", fallback=5)

# Lockout duration in seconds after too many bad attempts.
OAUTH_DEVICE_LOCKOUT_TTL = config.getint("OAUTH_DEVICE_LOCKOUT_TTL", fallback=300)

# ---------------------------------------------------------------------------
# OAuth 2.1 for MCP Agents (FEAT-095) — issuer, DCR, upstream IdP, gate, JWKS
# ---------------------------------------------------------------------------

# Canonical https issuer identifier for RFC 8414 / RFC 9728 discovery.
# When empty, the issuer is derived per-request from the request scheme/host
# (honouring X-Forwarded-Proto / Host so it is reverse-proxy safe).
# NOTE: this is a NEW setting; AUTH_TOKEN_ISSUER (urn:Navigator) keeps its
# current semantics for the non-OAuth2 JWT ``iss`` claim.
AUTH_ISSUER_URL = config.get("AUTH_ISSUER_URL", fallback="")

# --- Dynamic Client Registration (RFC 7591) — D1: open by default ----------

# open | allowlist | disabled
OAUTH_DCR_POLICY = config.get("OAUTH_DCR_POLICY", fallback="open")

# Glob patterns accepted as redirect_uris when OAUTH_DCR_POLICY == "allowlist".
# Claude's MCP connector callbacks ship as defaults.
_oauth_dcr_allowlist_raw = config.get(
    "OAUTH_DCR_REDIRECT_ALLOWLIST",
    fallback=("https://claude.ai/api/mcp/auth_callback," "https://claude.com/api/mcp/auth_callback"),
)
OAUTH_DCR_REDIRECT_ALLOWLIST: list[str] = [s.strip() for s in _oauth_dcr_allowlist_raw.split(",") if s.strip()]

# Scopes granted to DCR clients that request none.
_oauth_dcr_default_scopes_raw = config.get("OAUTH_DCR_DEFAULT_SCOPES", fallback="")
OAUTH_DCR_DEFAULT_SCOPES: list[str] = [s.strip() for s in _oauth_dcr_default_scopes_raw.split(",") if s.strip()]

# Restrict both new registrations and future issuances for existing DCR clients.
_oauth_dcr_allowed_raw = config.get("OAUTH_DCR_ALLOWED_SCOPES", fallback=_oauth_dcr_default_scopes_raw or "default")
OAUTH_DCR_ALLOWED_SCOPES: list[str] = [s.strip() for s in _oauth_dcr_allowed_raw.split(",") if s.strip()]

# --- OAuth audit (FEAT-152) -------------------------------------------------

# Dedicated deployment secret for the keyed fingerprints of unknown targets and
# redirect URIs. It is only handed to the event projection. Without it the
# fingerprints are omitted; no signing secret is ever used instead.
OAUTH_AUDIT_FINGERPRINT_KEY = config.get("OAUTH_AUDIT_FINGERPRINT_KEY", fallback="")
# Successful token issuance is audited only on opt-in. Lifecycle, gate and
# refusal events do not depend on this switch.
OAUTH_AUDIT_ISSUANCE = config.getboolean("OAUTH_AUDIT_ISSUANCE", fallback=False)

# --- Protected resource policy (FEAT-152) ----------------------------------

_RESOURCE_MODES: tuple[str, ...] = ("off", "audit", "enforce")
_RESOURCE_AUTHORITY = re.compile(r"(?:\[(?P<v6>[^\]]*)\]|(?P<host>[^:\[\]]+))(?::(?P<port>[1-9][0-9]{0,4}))?")
_RESOURCE_HOST = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*")
_RESOURCE_FORBIDDEN = frozenset('@*?#\\"<>^`{|}')


def is_canonical_resource_uri(resource: object) -> bool:
    """Whether ``resource`` is an exact HTTPS resource URI in its advertised spelling.

    Nothing is normalized: callers compare the accepted value byte for byte.

    Args:
        resource: Candidate value from configuration, an operator or a request.

    Returns:
        False for non-strings, non-HTTPS, ambiguous authority, whitespace, controls,
        non-ASCII, userinfo, wildcard, query, fragment, bad escapes or a trailing slash.
    """
    if not isinstance(resource, str) or not resource.startswith("https://") or resource.endswith("/"):
        return False
    if any(not "!" <= char <= "~" or char in _RESOURCE_FORBIDDEN for char in resource):
        return False
    if re.search(r"%(?![0-9A-Fa-f]{2})", resource):
        return False
    match = _RESOURCE_AUTHORITY.fullmatch(resource[len("https://") :].split("/", 1)[0])
    if match is None or int(match["port"] or 443) > 65535:
        return False
    try:
        if match["v6"] is not None:
            return "%" not in match["v6"] and bool(ipaddress.IPv6Address(match["v6"]))
        if not _RESOURCE_HOST.fullmatch(match["host"]):
            return False
        if match["host"].rsplit(".", 1)[-1].isdigit():
            ipaddress.IPv4Address(match["host"])
    except ValueError:
        return False
    return True


def _resource_mode(value: object) -> str:
    """Return the exact enforcement mode, or raise ConfigError without echoing the value."""
    if value not in _RESOURCE_MODES:
        raise ConfigError("Invalid OAUTH_RESOURCE_ENFORCEMENT: expected off, audit or enforce")
    return value


def _dcr_resource_ceiling(raw: object) -> frozenset[tuple[int, str]]:
    """Parse the DCR ceiling: a JSON array of exact ``{"tenant_id", "resource"}`` pairs.

    Raises:
        ConfigError: Naming the invalid entry, never its value.
    """
    name = "OAUTH_DCR_ALLOWED_RESOURCES"
    if raw is None or raw == "":
        return frozenset()
    if isinstance(raw, (str, bytes)):
        try:
            raw = orjson.loads(raw)
        except orjson.JSONDecodeError:
            raise ConfigError(f"{name}: invalid JSON") from None
    if not isinstance(raw, list):
        raise ConfigError(f"{name}: value must be a list")
    pairs: set[tuple[int, str]] = set()
    for index, entry in enumerate(raw):
        prefix = f"{name}[{index}]"
        if not isinstance(entry, dict) or set(entry) != {"tenant_id", "resource"}:
            raise ConfigError(f"{prefix}: entry must contain exactly tenant_id and resource")
        tenant_id, resource = entry["tenant_id"], entry["resource"]
        if type(tenant_id) is not int or tenant_id <= 0:
            raise ConfigError(f"{prefix}.tenant_id: must be a positive integer")
        if not is_canonical_resource_uri(resource):
            raise ConfigError(f"{prefix}.resource: must be an exact HTTPS URI without a trailing slash")
        if (tenant_id, resource) in pairs:
            raise ConfigError(f"{prefix}: duplicate tenant/resource pair")
        pairs.add((tenant_id, resource))
    return frozenset(pairs)


# off | audit | enforce. An unknown value stops startup instead of widening policy.
OAUTH_RESOURCE_ENFORCEMENT: str = _resource_mode(config.get("OAUTH_RESOURCE_ENFORCEMENT", fallback="audit"))

# Ceiling for DCR clients, applied on every check. Reload all workers together to change it.
OAUTH_DCR_ALLOWED_RESOURCES: frozenset[tuple[int, str]] = _dcr_resource_ceiling(
    config.get("OAUTH_DCR_ALLOWED_RESOURCES", fallback="[]")
)

# DCR-registered clients are born with enforce_access_gate = True.
OAUTH_DCR_GATE_NEW_CLIENTS = config.getboolean("OAUTH_DCR_GATE_NEW_CLIENTS", fallback=True)

# Owning tenant for registrations created through RFC 7591.
OAUTH_DCR_DEFAULT_CLIENT_ID = config.getint("OAUTH_DCR_DEFAULT_CLIENT_ID", fallback=1)

# Per-source-IP registration rate limit, "<count>/<window>" where window is
# one of second | minute | hour | day.
OAUTH_DCR_RATE_LIMIT = config.get("OAUTH_DCR_RATE_LIMIT", fallback="10/hour")

# Reap DCR clients that never completed a token exchange (seconds; 30 days).
OAUTH_DCR_UNUSED_TTL = config.getint("OAUTH_DCR_UNUSED_TTL", fallback=2592000)

# --- Upstream IdP proxy login (D2) -----------------------------------------

# ExternalAuth service names offered at the AS login page (e.g. "google,azure").
# Empty (default) keeps the current local-password-only behaviour.
_oauth_upstream_idp_raw = config.get("OAUTH_UPSTREAM_IDP_BACKENDS", fallback="")
OAUTH_UPSTREAM_IDP_BACKENDS: list[str] = [s.strip() for s in _oauth_upstream_idp_raw.split(",") if s.strip()]

# TTL of the parked pending-authorize flow record (seconds).
OAUTH_UPSTREAM_FLOW_TTL = config.getint("OAUTH_UPSTREAM_FLOW_TTL", fallback=600)

# --- Per-client access gate (D3 / D7) --------------------------------------

# Enforce the access gate for ALL clients (global kill-switch, default off).
OAUTH_ACCESS_GATE_ENABLED = config.getboolean("OAUTH_ACCESS_GATE_ENABLED", fallback=False)

# Record a status='pending' approval-queue row on a denied gated attempt.
# Inert unless a gate is actually enforced for that client.
OAUTH_ACCESS_GATE_QUEUE = config.getboolean("OAUTH_ACCESS_GATE_QUEUE", fallback=True)

# --- Asymmetric signing + JWKS (D4) ----------------------------------------

# HS256 (default) | RS256 | ES256.
OAUTH_JWT_SIGNING_ALG = config.get("OAUTH_JWT_SIGNING_ALG", fallback="HS256")

# Signing key registry.  JSON list of objects:
#   [{"kid": "...", "algorithm": "RS256",
#     "private_key_file": "/path/key.pem", "public_key_file": "/path/pub.pem",
#     "active": true}]
# Inline PEM is also accepted via "private_key" / "public_key".
# Exactly one entry may carry "active": true (the signer); the rest verify only.
_oauth_jwt_keys_raw = config.get("OAUTH_JWT_KEYS", fallback="")
OAUTH_JWT_KEYS: list = []
if _oauth_jwt_keys_raw:
    if isinstance(_oauth_jwt_keys_raw, (list, tuple)):
        OAUTH_JWT_KEYS = list(_oauth_jwt_keys_raw)
    else:
        try:
            _parsed_jwt_keys = orjson.loads(_oauth_jwt_keys_raw)
            if isinstance(_parsed_jwt_keys, list):
                OAUTH_JWT_KEYS = _parsed_jwt_keys
            elif isinstance(_parsed_jwt_keys, dict):
                OAUTH_JWT_KEYS = [_parsed_jwt_keys]
        except Exception:  # pylint: disable=W0703
            logging.warning("OAUTH_JWT_KEYS is not valid JSON; asymmetric signing disabled.")
            OAUTH_JWT_KEYS = []


with contextlib.suppress(ImportError):
    from settings.settings import *  # pylint: disable=W0614,W0401 # noqa
with contextlib.suppress(ImportError):
    from settings import *  # pylint: disable=W0614,W0401 # noqa
