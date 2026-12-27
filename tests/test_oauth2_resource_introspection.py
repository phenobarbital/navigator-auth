"""Resource-server introspection of foreign tokens (FEAT-142, RFC 7662 authorization policy)."""

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from navigator_auth.backends import idp as idp_module
from navigator_auth.backends.idp import IdentityProvider
from navigator_auth.backends.oauth2 import backend as oauth_backend
from navigator_auth.backends.oauth2.backend import Oauth2Provider, _introspection_registry
from navigator_auth.backends.oauth2.models import OAuthClient, OauthAccessTokenRecord
from navigator_auth.exceptions import ConfigError

RESOURCE = "https://mcp.example.com/"
ENTRY = {"client_uid": "rs_client", "tenant_id": 1, "resource": RESOURCE}


def test_resource_registration():
    """Validate the empty policy and every invalid registry rule."""
    assert _introspection_registry("[]") == {}
    assert _introspection_registry(json.dumps([ENTRY])) == {"rs_client": (1, RESOURCE)}
    assert _introspection_registry([ENTRY]) == {"rs_client": (1, RESOURCE)}

    with pytest.raises(ConfigError, match=r"invalid JSON"):
        _introspection_registry("{not json")
    with pytest.raises(ConfigError, match=r"value must be a list"):
        _introspection_registry("{}")
    with pytest.raises(ConfigError, match=r"entry must contain exactly"):
        _introspection_registry([{"client_uid": "rs_client", "tenant_id": 1, "resource": RESOURCE, "extra": "secret"}])
    with pytest.raises(ConfigError, match=r"entry must contain exactly"):
        _introspection_registry([{"client_uid": "rs_client", "tenant_id": 1}])
    with pytest.raises(ConfigError, match=r"client_uid"):
        _introspection_registry([{**ENTRY, "client_uid": ""}])
    with pytest.raises(ConfigError, match=r"tenant_id"):
        _introspection_registry([{**ENTRY, "tenant_id": 0}])
    with pytest.raises(ConfigError, match=r"tenant_id"):
        _introspection_registry([{**ENTRY, "tenant_id": -1}])
    with pytest.raises(ConfigError, match=r"tenant_id"):
        _introspection_registry([{**ENTRY, "tenant_id": True}])
    with pytest.raises(ConfigError, match=r"tenant_id"):
        _introspection_registry([{**ENTRY, "tenant_id": "1"}])
    with pytest.raises(ConfigError, match=r"resource"):
        _introspection_registry([{**ENTRY, "resource": "http://mcp.example.com/"}])
    with pytest.raises(ConfigError, match=r"resource"):
        _introspection_registry([{**ENTRY, "resource": "https://user@mcp.example.com/"}])
    with pytest.raises(ConfigError, match=r"resource") as query_error:
        _introspection_registry([{**ENTRY, "resource": "https://mcp.example.com/?token=secret"}])
    assert "secret" not in str(query_error.value)
    with pytest.raises(ConfigError, match=r"resource"):
        _introspection_registry([{**ENTRY, "resource": "https://mcp.example.com/#fragment"}])
    with pytest.raises(ConfigError, match=r"resource"):
        _introspection_registry([{**ENTRY, "resource": "https://mcp.example.com/*"}])
    with pytest.raises(ConfigError, match=r"duplicate client_uid"):
        _introspection_registry([ENTRY, {**ENTRY, "resource": "https://other.example.com/"}])
    with pytest.raises(ConfigError, match=r"duplicate tenant/resource"):
        _introspection_registry([ENTRY, {**ENTRY, "client_uid": "other_client"}])

    assert _introspection_registry([{**ENTRY, "resource": "https://mcp.example.com"}]) == {
        "rs_client": (1, "https://mcp.example.com")
    }


def test_provider_exposes_resource_registry(monkeypatch):
    """Provider construction validates and exposes the parsed registry."""
    monkeypatch.setattr(
        "navigator_auth.backends.oauth2.backend.OAUTH_INTROSPECTION_RESOURCES",
        [ENTRY],
    )

    provider = Oauth2Provider(user_model=object())

    assert provider._introspection_resources == {"rs_client": (1, RESOURCE)}


ALLOWED = {"active", "iss", "aud", "sub", "client_id", "tenant_id", "scope", "exp", "token_type"}
TEST_SECRET = "resource-introspection-test-secret-at-least-32-bytes"


def _client(
    client_id: str,
    *,
    tenant_id: int | None = 1,
    public: bool = False,
    registration_source: str = "static",
) -> OAuthClient:
    """Build a synthetic client with an explicit tenant and registration source."""
    return OAuthClient(
        client_id=client_id,
        client_pk=10 if client_id == "rs_client" else 20,
        tenant_id=tenant_id,
        client_name=client_id,
        client_secret=None if public else f"{client_id}-secret",
        client_type="public" if public else "confidential",
        redirect_uris=["https://app.example.com/callback"] if public else [],
        default_scopes=["default", "read"],
        allowed_grant_types=["authorization_code"] if public else ["client_credentials"],
        registration_source=registration_source,
    )


class _AccessStorage:
    """Small live-record store used by the foreign introspection harness."""

    def __init__(self, record=None, *, revoked: bool = False, get_error: Exception | None = None):
        self.record = record
        self.revoked = revoked
        self.get_error = get_error

    async def is_revoked(self, jti: str) -> bool:
        return self.revoked

    async def get(self, jti: str):
        if self.get_error is not None:
            raise self.get_error
        if self.record is not None and str(self.record.jti) == str(jti):
            return self.record
        return None


def _claims(*, client_id: str = "app_client", jti: str | None = None, aud=None) -> dict:
    """Build signed-claim-shaped data accepted by the existing introspection path."""
    now = datetime.now(timezone.utc)
    return {
        "iss": "urn:navigator:test",
        "aud": ["user", RESOURCE] if aud is None else aud,
        "user_id": 41,
        "client_id": client_id,
        "jti": jti or str(uuid4()),
        "scope": "default read",
        "exp": (now + timedelta(hours=1)).timestamp(),
        "iat": now.timestamp(),
        "token_type": "Bearer",
        "generation": 0,
    }


def _record(claims: dict, **updates) -> OauthAccessTokenRecord:
    """Build the live access-token record corresponding to claims."""
    values = {
        "jti": claims["jti"],
        "user_id": claims["user_id"],
        "client_id": claims["client_id"],
        "scope": claims["scope"],
        "issued_at": datetime.now() - timedelta(minutes=1),
        "expires_at": datetime.now() + timedelta(hours=1),
    }
    values.update(updates)
    return OauthAccessTokenRecord(**values)


def _request(caller: OAuthClient, token: str = "signed-access-token", **extra) -> MagicMock:
    """Build the form request accepted by the real introspection handler."""
    request = MagicMock()
    request.method = "POST"
    request.content_type = "application/x-www-form-urlencoded"
    request.headers = {}
    request.post = AsyncMock(
        return_value={
            "client_id": caller.client_id,
            "client_secret": caller.client_secret,
            "token": token,
            **extra,
        }
    )
    return request


def _provider(
    caller: OAuthClient,
    token_client: OAuthClient,
    claims: dict,
    *,
    record=None,
    registry=None,
    access_storage=None,
    user=None,
    token_client_error: Exception | None = None,
    identity_provider=None,
) -> Oauth2Provider:
    """Build the existing handler with explicit caller and token-client lookups."""
    provider = Oauth2Provider.__new__(Oauth2Provider)
    provider.logger = MagicMock()
    provider._introspection_resources = (
        {str(caller.client_id): (1, RESOURCE)} if registry is None else registry
    )

    async def get_client(client_id: str, request=None):
        if str(client_id) == str(caller.client_id):
            return caller
        if str(client_id) == str(token_client.client_id):
            if token_client_error is not None:
                raise token_client_error
            return token_client
        return None

    provider.client_storage = MagicMock()
    provider.client_storage.get_client = AsyncMock(side_effect=get_client)
    provider.access_token_storage = access_storage or _AccessStorage(record)
    provider.refresh_token_storage = MagicMock()
    provider.refresh_token_storage.get_token = AsyncMock(return_value=None)
    provider._generation_ok = AsyncMock(return_value=True)
    provider._idp = identity_provider or MagicMock()
    if identity_provider is None:
        provider._idp.decode_token = MagicMock(return_value=(None, claims))
    if user is None:
        user = SimpleNamespace(user_id=claims.get("user_id"), username="owner", is_active=True)
    provider._idp.user_from_id = AsyncMock(return_value=user)
    return provider


async def _introspect(provider: Oauth2Provider, caller: OAuthClient, **request_values):
    """Invoke the real handler and decode its JSON response."""
    response = await provider.introspect(_request(caller, **request_values))
    return response, json.loads(response.body)


@pytest.mark.asyncio
async def test_foreign_token_projection():
    """Decision table, exact claims and every fail-closed condition."""
    caller = _client("rs_client")
    token_client = _client("app_client", public=True)
    claims = _claims()
    record = _record(claims)

    provider = _provider(caller, token_client, claims, record=record)
    response, body = await _introspect(
        provider,
        caller,
        token="opaque-secret-token",
        resource="https://attacker.example.com/",
    )
    assert response.status == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert set(body) == ALLOWED
    assert body == {
        "active": True,
        "iss": claims["iss"],
        "aud": ["user", RESOURCE],
        "sub": "41",
        "client_id": token_client.client_id,
        "tenant_id": 1,
        "scope": "default read",
        "exp": int(claims["exp"]),
        "token_type": "Bearer",
    }
    assert "opaque-secret-token" not in str(provider.logger.mock_calls)
    assert str(caller.client_secret) not in str(provider.logger.mock_calls)

    invalid_issuer = _provider(caller, token_client, claims, record=record)
    invalid_issuer._idp.decode_token.side_effect = ValueError("invalid issuer")
    _, body = await _introspect(invalid_issuer, caller)
    assert body == {"active": False}

    bad_audiences = [
        "user",
        ["user"],
        ["user", f"{RESOURCE}x"],
        ["user", RESOURCE, "https://other.example.com/"],
        ["app", RESOURCE],
        ["user", RESOURCE.rstrip("/")],
    ]
    for audience in bad_audiences:
        bad_claims = {**claims, "aud": audience}
        _, body = await _introspect(
            _provider(caller, token_client, bad_claims, record=record),
            caller,
        )
        assert body == {"active": False}, audience

    for missing_claim in ("iss", "client_id", "user_id", "jti"):
        incomplete_claims = {key: value for key, value in claims.items() if key != missing_claim}
        _, body = await _introspect(
            _provider(caller, token_client, incomplete_claims, record=record),
            caller,
        )
        assert body == {"active": False}, missing_claim

    refresh_claims = {**claims, "token_type": "refresh_token"}
    _, body = await _introspect(
        _provider(caller, token_client, refresh_claims, record=record),
        caller,
        token_type_hint="access_token",
    )
    assert body == {"active": False}

    _, body = await _introspect(
        _provider(
            caller,
            token_client,
            claims,
            record=record,
            access_storage=_AccessStorage(record, revoked=True),
        ),
        caller,
    )
    assert body == {"active": False}

    record_cases = [
        None,
        _record(claims, user_id=42),
        _record(claims, client_id="other_client"),
        _record(claims, scope="other"),
        _record(claims, revoked=True),
        _record(claims, expires_at=datetime.now() - timedelta(seconds=1)),
    ]
    for candidate in record_cases:
        _, body = await _introspect(
            _provider(caller, token_client, claims, record=candidate),
            caller,
        )
        assert body == {"active": False}

    disabled = SimpleNamespace(user_id=41, username="owner", is_active=False)
    _, body = await _introspect(
        _provider(caller, token_client, claims, record=record, user=disabled),
        caller,
    )
    assert body == {"active": False}

    generation_changed = _provider(caller, token_client, claims, record=record)
    generation_changed._generation_ok.return_value = False
    _, body = await _introspect(generation_changed, caller)
    assert body == {"active": False}

    unavailable = _provider(
        caller,
        token_client,
        claims,
        access_storage=_AccessStorage(record, get_error=RuntimeError("store unavailable")),
    )
    _, body = await _introspect(unavailable, caller)
    assert body == {"active": False}
    assert "RuntimeError" in str(unavailable.logger.mock_calls)

    client_unavailable = _provider(
        caller,
        token_client,
        claims,
        record=record,
        token_client_error=RuntimeError("client store unavailable"),
    )
    _, body = await _introspect(client_unavailable, caller)
    assert body == {"active": False}
    assert "RuntimeError" in str(client_unavailable.logger.mock_calls)

    own_client = _client("own_client")
    own_claims = _claims(client_id=own_client.client_id, aud="user")
    own_provider = _provider(
        own_client,
        own_client,
        own_claims,
        record=_record(own_claims),
        registry={},
    )
    _, own_body = await _introspect(own_provider, own_client)
    assert own_body["active"] is True
    assert own_body["client_id"] == own_client.client_id
    assert {"username", "jti", "iat"}.issubset(own_body)


@pytest.mark.asyncio
async def test_resource_registration_callers(monkeypatch):
    """A DCR caller and a cross-tenant caller never receive an active foreign answer."""
    token_client = _client("app_client", public=True)
    claims = _claims()
    record = _record(claims)

    callers = [
        _client("rs_client", registration_source="dcr"),
        _client("rs_client", tenant_id=None),
        _client("rs_client", tenant_id=2),
    ]
    for caller in callers:
        _, body = await _introspect(
            _provider(caller, token_client, claims, record=record),
            caller,
        )
        assert body == {"active": False}

    caller = _client("rs_client")
    wrong_tenant_client = _client("app_client", tenant_id=2, public=True)
    _, body = await _introspect(
        _provider(caller, wrong_tenant_client, claims, record=record),
        caller,
    )
    assert body == {"active": False}

    monkeypatch.setattr(oauth_backend, "OAUTH_ALLOW_PUBLIC_CLIENTS", False)
    _, body = await _introspect(
        _provider(caller, token_client, claims, record=record),
        caller,
    )
    assert body == {"active": False}


@pytest.mark.asyncio
async def test_public_pkce_resource_introspection(monkeypatch):
    """Public client obtains a token for R; R introspects it; an unrelated client cannot."""
    monkeypatch.setattr(idp_module, "SECRET_KEY", TEST_SECRET)
    issuer = IdentityProvider()
    issuer.logger = MagicMock()

    caller = _client("rs_client")
    public_client = _client("app_client", public=True)
    token, _, _, _ = issuer.create_token(
        {
            "user_id": 41,
            "client_id": public_client.client_id,
            "scope": "default read",
            "token_type": "Bearer",
            "generation": 0,
        },
        audience=["user", RESOURCE],
    )
    _, claims = issuer.decode_token(token)
    record = _record(claims)
    provider = _provider(
        caller,
        public_client,
        claims,
        record=record,
        identity_provider=issuer,
    )

    response, body = await _introspect(provider, caller, token=token)
    assert response.headers["Cache-Control"] == "no-store"
    assert set(body) == ALLOWED
    assert body["client_id"] == public_client.client_id
    assert body["tenant_id"] == 1

    unrelated = _client("unrelated")
    unrelated_provider = _provider(
        unrelated,
        public_client,
        claims,
        record=record,
        registry={caller.client_id: (1, RESOURCE)},
        identity_provider=issuer,
    )
    _, unrelated_body = await _introspect(unrelated_provider, unrelated, token=token)
    assert unrelated_body == {"active": False}

    provider.access_token_storage.revoked = True
    _, revoked_body = await _introspect(provider, caller, token=token)
    assert revoked_body == {"active": False}

    other_tenant = _client("app_client", tenant_id=2, public=True)
    tenant_provider = _provider(
        caller,
        other_tenant,
        claims,
        record=record,
        identity_provider=issuer,
    )
    _, tenant_body = await _introspect(tenant_provider, caller, token=token)
    assert tenant_body == {"active": False}

    own_client = _client("own_client")
    own_token, _, _, _ = issuer.create_token(
        {
            "user_id": 41,
            "client_id": own_client.client_id,
            "scope": "default",
            "token_type": "Bearer",
            "generation": 0,
        },
        audience="user",
    )
    _, own_claims = issuer.decode_token(own_token)
    own_provider = _provider(
        own_client,
        own_client,
        own_claims,
        record=_record(own_claims),
        registry={},
        identity_provider=issuer,
    )
    _, own_body = await _introspect(own_provider, own_client, token=own_token)
    assert own_body["active"] is True
    assert own_body["client_id"] == own_client.client_id
    assert {"username", "jti", "iat"}.issubset(own_body)
