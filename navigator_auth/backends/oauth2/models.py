"""OAuth2 Pydantic models for navigator-auth.

FEAT-093:
  TASK-023 — OAuthClient.client_id is now the PUBLIC opaque uid (str).
             OAuthClient.client_pk carries the internal integer PK.
  TASK-024 — user_id added to OauthAuthorizationCode and OauthRefreshToken;
             nested OAuthClient field renamed client_id -> client.
  TASK-026 — parent_token, absolute_expires_at, revoked_reason on OauthRefreshToken.
  TASK-027 — OauthGrant (consent) and OauthAccessTokenRecord (jti tracking).

FEAT-094:
  TASK-032 — OauthDeviceCode + DeviceCodeStatus for RFC 8628 device grant.

FEAT-095:
  TASK-040 — ClientRegistrationRequest/Response (RFC 7591 DCR) and the
             token_endpoint_auth_method / registration_source /
             enforce_access_gate members on OAuthClient.
  TASK-044 — resource (RFC 8707) on OauthAuthorizationCode.
"""

from collections.abc import Mapping
from typing import Any, Literal, Optional, Union
from datetime import datetime, timedelta
from enum import Enum
import json
from uuid import UUID, uuid4
from pydantic import BaseModel, ConfigDict, Field, StrictInt, field_validator

from ...conf import OAUTH_DEFAULT_TOKEN_EXPIRATION_DAYS

# ---------------------------------------------------------------------------
# Resource Owner representation (lightweight, no DB dependency)
# ---------------------------------------------------------------------------


class OauthUser(BaseModel):
    user_id: int = Field()
    username: str = Field()
    given_name: str = Field()
    family_name: str = Field()
    email: Optional[str] = Field(default=None)

    @property
    def first_name(self):
        return self.given_name

    @property
    def last_name(self):
        return self.family_name

    @classmethod
    def from_user(cls, user):
        """Convert a navigator_auth User object to OauthUser."""
        return cls(
            user_id=user.user_id,
            username=user.username,
            given_name=getattr(user, "first_name", "") or "",
            family_name=getattr(user, "last_name", "") or "",
            email=getattr(user, "email", None),
        )


def default_expiration():
    return datetime.now() + timedelta(days=365)


# ---------------------------------------------------------------------------
# OAuth2 Client (TASK-023: client_id = public uid; client_pk = int PK)
# ---------------------------------------------------------------------------


class OAuthClient(BaseModel):
    """OAuthClient.

    Application making requests to the OAuth2 Server on behalf of
    the Resource Owner.

    client_id  : str  — the PUBLIC opaque identifier (= auth.oauth_clients.client_uid).
                        This is the value that appears on the wire and in JWT claims.
    client_pk  : int  — internal surrogate PK (auth.oauth_clients.oauth_client_id bigserial).
                        Used by token, device-code and access-gate rows.
                        Never returned to clients.
    """

    # Public wire identifier (opaque, non-enumerable).
    client_id: str = Field()
    # Internal integer PK — None for in-memory / Redis clients.
    client_pk: Optional[int] = Field(default=None)
    # Owning tenant (auth.clients.client_id). Optional for memory and Redis.
    tenant_id: Optional[int] = Field(default=None)
    client_name: str = Field()
    client_secret: Optional[str] = Field(default=None)
    client_type: str = Field(default="public")
    redirect_uris: list = Field(default_factory=list)
    policy_uri: Optional[str] = Field(default=None)
    client_logo_uri: Optional[str] = Field(default=None)
    # `user` is kept for reference only; MUST NOT be used to derive token owners.
    user: Optional[OauthUser] = Field(default=None)
    default_scopes: Union[str, list] = Field(default_factory=list)
    allowed_grant_types: list = Field(default_factory=list)
    # FEAT-095 TASK-040: how this client authenticates at the token endpoint —
    # "none" marks a public client (no secret; PKCE mandatory downstream).
    token_endpoint_auth_method: Optional[str] = Field(default=None)
    # "static" (operator-provisioned) | "dcr" (RFC 7591 self-registration).
    registration_source: str = Field(default="static")
    # FEAT-095 TASK-042: per-client access gate; DCR clients are born gated.
    enforce_access_gate: bool = Field(default=False)
    created_at: datetime = Field(default_factory=datetime.now)
    updated_at: datetime = Field(default_factory=datetime.now)
    expiration_date: datetime = Field(default_factory=default_expiration)

    @field_validator("client_id", mode="before")
    @classmethod
    def parse_client_id(cls, v):
        # Ensure it is always stored as a string (uid).
        return str(v)

    @field_validator("redirect_uris", "allowed_grant_types", mode="before")
    @classmethod
    def parse_list(cls, v):
        if v is None:
            return []
        if isinstance(v, str):
            try:
                return json.loads(v)
            except Exception:
                return [v]
        return v

    @field_validator("default_scopes", mode="before")
    @classmethod
    def parse_default_scopes(cls, v):
        if v is None:
            return []
        if isinstance(v, str):
            try:
                parsed = json.loads(v)
                if isinstance(parsed, list):
                    return parsed
            except Exception:
                pass
            return [v]
        return v

    @property
    def client(self):
        return self.client_name


# ---------------------------------------------------------------------------
# Dynamic Client Registration — RFC 7591 (FEAT-095 TASK-040)
# ---------------------------------------------------------------------------


class ClientRegistrationRequest(BaseModel):
    """RFC 7591 §2 client metadata, as submitted to ``POST /oauth2/register``.

    Field names are the RFC's, not navigator-auth's — this is the wire
    contract Claude's connector infrastructure speaks.  Unknown members are
    ignored rather than rejected: RFC 7591 §2 allows clients to send metadata
    the server does not understand, and Claude sends a few extras.
    """

    model_config = ConfigDict(extra="ignore")

    redirect_uris: list[str] = Field()
    client_name: Optional[str] = Field(default=None)
    grant_types: list[str] = Field(default_factory=lambda: ["authorization_code"])
    response_types: list[str] = Field(default_factory=lambda: ["code"])
    token_endpoint_auth_method: str = Field(default="client_secret_post")
    scope: Optional[str] = Field(default=None)
    client_uri: Optional[str] = Field(default=None)
    logo_uri: Optional[str] = Field(default=None)


class ClientRegistrationResponse(BaseModel):
    """RFC 7591 §3.2.1 registration success body.

    ``client_id`` is the opaque public ``client_uid``; the internal integer PK
    never appears here.  ``client_secret`` is omitted entirely for public
    clients — serialise with ``exclude_none=True``.
    """

    client_id: str = Field()
    client_secret: Optional[str] = Field(default=None)
    client_id_issued_at: int = Field()
    # 0 = the secret does not expire (RFC 7591 §3.2.1).
    client_secret_expires_at: int = Field(default=0)
    # Echo of the registered metadata.
    redirect_uris: list[str] = Field(default_factory=list)
    client_name: Optional[str] = Field(default=None)
    grant_types: list[str] = Field(default_factory=list)
    response_types: list[str] = Field(default_factory=list)
    token_endpoint_auth_method: str = Field(default="client_secret_post")
    scope: Optional[str] = Field(default=None)
    client_uri: Optional[str] = Field(default=None)
    logo_uri: Optional[str] = Field(default=None)


# ---------------------------------------------------------------------------
# Auth code TTL helper
# ---------------------------------------------------------------------------


def code_expiration():
    return datetime.now() + timedelta(minutes=2)


# ---------------------------------------------------------------------------
# Authorization Code (TASK-024: user_id required; nested field = client)
# ---------------------------------------------------------------------------


def grant_client_ref(client: OAuthClient) -> str:
    """Return a nonempty public UID only.

    Raises:
        ValueError: The client has no valid public identifier.
    """
    uid = getattr(client, "client_id", None)
    # OAuthClient stringifies its identifier, so an absent one arrives as "None".
    if not isinstance(uid, str) or not uid.strip() or uid == "None":
        raise ValueError("The grant client has no public identifier.")
    return uid


class _GrantClient(BaseModel):
    """The only client data a grant may carry: its public identifier."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    client_id: str = Field(min_length=1)


class _GrantEnvelope(BaseModel):
    """Shared base of the stored grants.

    New grants use envelope version 3. A grant read from a version 2 record keeps
    that marker: it has no provenance, whatever its stored audience says.
    """

    client: _GrantClient = Field()
    envelope_version: Literal[2, 3] = 3
    # Version 3 provenance. The defaults mean "none recorded", never consent.
    tenant_id: Optional[StrictInt] = None
    resource_consent: bool = Field(default=False, strict=True)
    # How the grant chain began; independent of the refresh token's public_device restriction.
    device_origin: bool = Field(default=False, strict=True)

    @field_validator("client", mode="before")
    @classmethod
    def _reference_only(cls, value: Any) -> Any:
        """Reduce a registry client to its public identifier."""
        if isinstance(value, OAuthClient):
            return _GrantClient(client_id=grant_client_ref(value))
        return value


class OauthAuthorizationCode(_GrantEnvelope):
    """Authorization code issued during consent.

    TASK-023: nested OAuthClient field is ``client`` (was ``client_id``).
    TASK-024: ``user_id`` (int, required) — the authenticated resource owner.
              ``used`` / ``used_at`` enforce single-use (B5).
    """

    # Authenticated resource owner — must originate from session, never client.user.
    user_id: int = Field()
    code: str = Field()
    nonce: Optional[str] = Field(default=None)
    redirect_uri: str = Field()
    redirect_uri_supplied: bool = True  # Require it for outstanding pre-upgrade codes.
    response_type: str = Field(default="code")
    scope: str = Field()
    state: str = Field()
    expires_at: datetime = Field(default_factory=code_expiration)
    code_challenge: Optional[str] = Field(default=None)
    code_challenge_method: Optional[str] = Field(default=None)
    # FEAT-095 TASK-044 (RFC 8707): the canonical resource this code was
    # requested for.  Carried through the code so the token exchange can
    # reflect it into `aud`; audience *enforcement* is the resource server's
    # job (D5), navigator-auth only validates and propagates.
    resource: Optional[str] = Field(default=None)
    created_at: datetime = Field(default_factory=datetime.now)
    # Single-use enforcement (B5).
    used: bool = Field(default=False)
    used_at: Optional[datetime] = Field(default=None)
    # FEAT-106 review fixes (M9, D8): second-factor outcome of the approving browser
    # authentication event. ``amr`` is None when that login did not pass MFA.
    mfa: bool = Field(default=False)
    amr: Optional[list[str]] = Field(default=None)
    # FEAT-106 review fix (M4): 0 preserves compatibility with legacy carriers.
    generation: int = Field(default=0)


class OauthCodeReceipt(BaseModel):
    """Evidence of a consumed authorization code, kept until the code's own deadline.

    Holds no raw code, verifier, bearer token or secret.
    """

    issuance_id: str = Field(min_length=1)
    client_id: str = Field(min_length=1)
    user_id: int = Field()
    generation: int = Field()
    redirect_uri: str = Field()
    redirect_uri_supplied: bool = Field()
    code_challenge: Optional[str] = Field(default=None)
    code_challenge_method: Optional[str] = Field(default=None)
    expires_at: datetime = Field()


# ---------------------------------------------------------------------------
# Refresh Token (TASK-024: user_id + renamed client; TASK-026: rotation fields)
# ---------------------------------------------------------------------------


class OauthRefreshToken(_GrantEnvelope):
    """Refresh token with rotation/reuse-detection support.

    TASK-023: nested OAuthClient field is ``client``.
    TASK-024: ``user_id`` (int, required).
    TASK-026: ``parent_token``, ``absolute_expires_at``, ``revoked_reason``.
    """

    user_id: int = Field()
    refresh_token: str = Field()
    scope: str = Field()
    # Preserve the public device grant restrictions across rotations.
    public_device: bool = False
    resource: Optional[str] = None
    # Rotation chain: new token sets parent_token = old token's refresh_token.
    parent_token: Optional[str] = Field(default=None)
    issued_at: datetime = Field(default_factory=datetime.now)
    # Sliding expiry (renewed on each rotation within absolute limit).
    expires_at: datetime = Field(default_factory=default_expiration)
    # Hard-stop: copied from the chain root; never extended.
    absolute_expires_at: datetime = Field(default_factory=default_expiration)
    revoked: bool = Field(default=False)
    revoked_at: Optional[datetime] = Field(default=None)
    # 'rotated' | 'revoked' | 'reuse_detected' | 'cascade'
    revoked_reason: Optional[str] = Field(default=None)
    # FEAT-106 review fixes (M9, D8): copied from the authorization code at exchange and
    # from the parent token on rotation — never re-derived.
    mfa: bool = Field(default=False)
    amr: Optional[list[str]] = Field(default=None)
    # FEAT-106 review fix (M4): copied from the issuing carrier.
    generation: int = Field(default=0)
    # Server-side lineage of the code exchange; never a token claim. None for device grants.
    issuance_id: Optional[str] = Field(default=None)


# ---------------------------------------------------------------------------
def is_oauth_user_token(payload: Mapping[str, Any]) -> bool:
    """Return whether ``payload`` is an OAuth access token for a user.

    BasicAuth JWTs have no ``client_id`` and client-credentials tokens have no
    ``user_id``; neither participates in OAuth credential-generation checks.
    """
    return bool(payload) and all(payload.get(key) not in (None, "") for key in ("client_id", "user_id", "jti"))


# OauthGrant — durable consent record (TASK-027)
# ---------------------------------------------------------------------------


class OauthGrant(BaseModel):
    """Durable consent grant record.

    Persists the user's decision to authorise a client for a set of scopes.
    Powers consent-skip and per-app revocation.

    ``client_id`` here is the PUBLIC ``client_uid`` string (not the int PK).
    """

    grant_id: UUID = Field(default_factory=uuid4)
    user_id: int = Field()
    client_id: str = Field()  # public client_uid
    scopes: list = Field(default_factory=list)
    # Consent target; both None for a grant without one.
    tenant_id: Optional[StrictInt] = Field(default=None)
    resource: Optional[str] = Field(default=None)
    granted_at: datetime = Field(default_factory=datetime.now)
    revoked: bool = Field(default=False)
    revoked_at: Optional[datetime] = Field(default=None)


# ---------------------------------------------------------------------------
# OauthAccessTokenRecord — jti tracking (TASK-027)
# ---------------------------------------------------------------------------


class OauthAccessTokenRecord(BaseModel):
    """Per-access-token jti record for revocation checking.

    ``client_id`` here is the PUBLIC ``client_uid`` string.
    ``client_pk`` is the integer FK for DB joins.
    """

    jti: UUID = Field(default_factory=uuid4)
    # None for client_credentials (2LO) tokens with no associated end user.
    user_id: Optional[int] = Field(default=None)
    client_id: str = Field()  # public client_uid (wire/claim value)
    client_pk: Optional[int] = Field(default=None)  # int FK for DB
    scope: str = Field(default="")
    tenant_id: Optional[StrictInt] = Field(default=None)
    resource: Optional[str] = Field(default=None)
    device_origin: bool = Field(default=False, strict=True)
    issued_at: datetime = Field(default_factory=datetime.now)
    expires_at: datetime = Field(default_factory=default_expiration)
    revoked: bool = Field(default=False)
    # Server-side lineage of the code exchange; never a token claim. None for device grants.
    issuance_id: Optional[str] = Field(default=None)


# ---------------------------------------------------------------------------
# OauthToken (composite; kept for backward compat, uses renamed fields)
# ---------------------------------------------------------------------------


def token_uid():
    return uuid4()


def token_expiration():
    return datetime.now() + timedelta(days=OAUTH_DEFAULT_TOKEN_EXPIRATION_DAYS)


class OauthToken(BaseModel):
    token_id: UUID = Field(default_factory=token_uid, json_schema_extra={"primary_key": True})
    token_type: str = Field(default="Bearer")
    code: OauthAuthorizationCode = Field()
    # client field mirrors code.client (the OAuthClient object).
    client: OAuthClient = Field()
    refresh_token: OauthRefreshToken = Field()
    access_token: str = Field()
    scope: str = Field()
    expires_at: datetime = Field(default_factory=token_expiration)
    issued_at: datetime = Field(default_factory=datetime.now)


# ---------------------------------------------------------------------------
# Device Code Grant — RFC 8628 (FEAT-094 TASK-032)
# ---------------------------------------------------------------------------


class DeviceCodeStatus(str, Enum):
    """Status of an OauthDeviceCode record (RFC 8628)."""

    PENDING = "pending"  # waiting for user to visit verification_uri
    APPROVED = "approved"  # user has authenticated and granted scopes
    DENIED = "denied"  # user explicitly denied the request
    CONSUMED = "consumed"  # single-use guard: token polling succeeded


class OauthDeviceCode(BaseModel):
    """RFC 8628 device code record.

    Lifecycle:
      1. Created with status=PENDING by POST /oauth2/device_authorization.
      2. Updated to APPROVED (+ user_id, granted_scopes, auth_code carrier)
         by the GET/POST /oauth2/device verification page.
      3. Consumed (status=CONSUMED) by the device_code token polling branch
         after a successful token exchange.

    Key constraints (FEAT-094 spec §2):
      - device_code : high-entropy opaque (secrets.token_urlsafe)
      - user_code   : short human-legible (unambiguous alphabet, configurable length)
      - client_id   : public client_uid (wire/claim value, string)
      - client_pk   : internal integer PK (FK target in auth.oauth_device_codes)
      - user_id     : set ONLY at approval from the authenticated session —
                      NEVER from client.user (owner-binding invariant)
      - auth_code   : D-2 internal owner-bound OauthAuthorizationCode carrier ref
      - code_challenge / code_challenge_method: D4 PKCE — required (S256) for
                      public clients
    """

    device_code: str = Field()  # high-entropy opaque
    user_code: str = Field()  # human-legible
    client_id: str = Field()  # public client_uid
    client_pk: Optional[int] = Field(default=None)  # integer FK for DB
    scopes: list = Field(default_factory=list)  # requested, filtered to allow-list
    # Requested target, immutable across status transitions. Older records have none.
    tenant_id: Optional[StrictInt] = Field(default=None)
    resource: Optional[str] = Field(default=None)
    status: DeviceCodeStatus = Field(default=DeviceCodeStatus.PENDING)
    # D4: PKCE — required (S256) for public clients
    code_challenge: Optional[str] = Field(default=None)
    code_challenge_method: Optional[str] = Field(default=None)
    # Set at approval from the authenticated session (owner-binding invariant).
    user_id: Optional[int] = Field(default=None)
    granted_scopes: list = Field(default_factory=list)
    # D-2: internal owner-bound OauthAuthorizationCode carrier reference.
    auth_code: Optional[str] = Field(default=None)
    # Polling state machine
    interval: int = Field(default=5)  # current required poll interval (s)
    last_polled_at: Optional[datetime] = Field(default=None)
    issued_at: datetime = Field(default_factory=datetime.now)
    expires_at: datetime = Field()  # issued_at + OAUTH_DEVICE_CODE_TTL
