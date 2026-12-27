"""Stored OAuth2 grants reference a client; they never embed one (FEAT-137, AC 3)."""

import json
from contextlib import nullcontext
from unittest.mock import AsyncMock, MagicMock

import pytest

from navigator_auth.backends.oauth2 import backend
from navigator_auth.backends.oauth2.code_backend import AuthorizationCodeStorage, RefreshTokenStorage
from navigator_auth.backends.oauth2.models import (
    OAuthClient,
    OauthAuthorizationCode,
    OauthRefreshToken,
    grant_client_ref,
)

SECRET = "CANARY-SECRET"
CALLBACK = "https://app.example/cb"


def _client(**extra) -> OAuthClient:
    return OAuthClient(
        client_id="app",
        client_name="App",
        client_secret=SECRET,
        redirect_uris=[CALLBACK],
        **extra,
    )


class _Pipeline:
    """Minimal async Redis pipeline that applies writes to its owner."""

    def __init__(self, redis):
        self.redis = redis
        self.results = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, traceback):
        return False

    def set(self, key, value, **kwargs):
        self.redis.data[key] = value
        self.redis.writes.append(value)
        self.results.append(True)
        return self

    def sadd(self, key, value):
        self.results.append(True)
        return self

    def expire(self, key, ttl):
        self.results.append(True)
        return self

    async def execute(self):
        return self.results


class _Redis:
    """Small fake covering the grant storage operations under test."""

    def __init__(self):
        self.data = {}
        self.writes = []

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, *, nx=False, xx=False, **kwargs):
        if nx and key in self.data:
            return False
        if xx and key not in self.data:
            return False
        self.data[key] = value
        self.writes.append(value)
        return True

    async def ttl(self, key):
        return -2

    def pipeline(self, transaction=True):
        return _Pipeline(self)


def _code_storage(redis) -> AuthorizationCodeStorage:
    storage = AuthorizationCodeStorage.__new__(AuthorizationCodeStorage)
    storage.prefix = "oauth2:code:"
    storage.redis = redis
    return storage


def _refresh_storage(redis) -> RefreshTokenStorage:
    storage = RefreshTokenStorage.__new__(RefreshTokenStorage)
    storage.prefix = "oauth2:refresh:"
    storage.user_index_prefix = "oauth2:refresh:user:"
    storage.redis = redis
    return storage


def _code(value="code", **extra) -> OauthAuthorizationCode:
    redirect_uri = extra.pop("redirect_uri", CALLBACK)
    scope = extra.pop("scope", "default")
    return OauthAuthorizationCode(
        client=_client(),
        user_id=7,
        code=value,
        redirect_uri=redirect_uri,
        scope=scope,
        state="state",
        **extra,
    )


def _refresh(value="refresh", **extra) -> OauthRefreshToken:
    return OauthRefreshToken(
        client=_client(),
        user_id=7,
        refresh_token=value,
        scope="default",
        **extra,
    )


@pytest.mark.parametrize("uid", [None, "", "  "])
def test_reference_needs_an_identifier(uid):
    """No grant is written for a client without a public identifier."""
    with pytest.raises(ValueError):
        grant_client_ref(MagicMock(client_id=uid))


def test_grant_drops_the_client_object():
    """Only client_id survives construction."""
    grant = OauthRefreshToken(user_id=7, client=_client(), refresh_token="r", scope="default")
    assert grant.client.model_dump() == {"client_id": "app"}
    assert SECRET not in grant.model_dump_json()


@pytest.mark.asyncio
async def test_all_writers_store_envelope_v2():
    """save_code, mark_used, save_token and revoke_token write only a flat client_id."""
    redis = _Redis()
    codes = _code_storage(redis)
    refresh_tokens = _refresh_storage(redis)

    await codes.save_code(_code())
    await codes.save_code(_code("device", response_type="device_code", redirect_uri=""))
    assert await codes.mark_used("code") is True
    await refresh_tokens.save_token(_refresh(parent_token="rotated-parent"))
    assert await refresh_tokens.revoke_token("refresh") is True

    records = [value for value in redis.writes if isinstance(value, str) and value.startswith("{")]
    assert len(records) == 5
    for raw in records:
        data = json.loads(raw)
        assert data["envelope_version"] == 2
        assert data["client_id"] == "app"
        assert "client" not in data
        assert SECRET not in raw
    assert json.loads(redis.data["oauth2:code:device"])["response_type"] == "device_code"
    assert json.loads(redis.data["oauth2:refresh:refresh"])["parent_token"] == "rotated-parent"


@pytest.mark.asyncio
@pytest.mark.parametrize("raw", ["not json", "[]"])
async def test_malformed_record_is_retryable(raw):
    """A damaged live record raises RuntimeError without quoting its content."""
    redis = _Redis()
    codes = _code_storage(redis)
    refresh_tokens = _refresh_storage(redis)
    redis.data["oauth2:code:code"] = raw
    redis.data["oauth2:refresh:refresh"] = raw

    for reader, value in ((codes.get_code, "code"), (refresh_tokens.get_token, "refresh")):
        with pytest.raises(RuntimeError) as raised:
            await reader(value)
        assert str(raised.value) == "Unreadable grant record"
        assert raw not in str(raised.value)

    current = _code().model_dump(mode="json")
    current["client"] = {"client_id": "app", "client_secret": SECRET}
    redis.data["oauth2:code:code"] = json.dumps(current)
    with pytest.raises(RuntimeError, match="Unreadable grant record") as raised:
        await codes.get_code("code")
    assert SECRET not in str(raised.value)

    await refresh_tokens.save_token(_refresh())
    mismatched = json.loads(redis.data["oauth2:refresh:refresh"])
    mismatched["refresh_token"] = "other"
    redis.data["oauth2:refresh:refresh"] = json.dumps(mismatched)
    with pytest.raises(RuntimeError, match="Inconsistent grant record"):
        await refresh_tokens.get_token("refresh")


@pytest.mark.asyncio
async def test_legacy_record_is_refused(caplog):
    """A record without envelope_version 2 reads as absent, so the grant is invalid."""
    redis = _Redis()
    codes = _code_storage(redis)
    refresh_tokens = _refresh_storage(redis)
    legacy = json.dumps({"client": _client().model_dump(mode="json"), "secret": SECRET})
    redis.data["oauth2:code:code"] = legacy
    redis.data["oauth2:refresh:refresh"] = legacy

    assert await codes.get_code("code") is None
    assert await refresh_tokens.get_token("refresh") is None
    assert SECRET not in caplog.text


@pytest.mark.asyncio
async def test_token_endpoint_maps_storage_errors_to_503(caplog):
    """RuntimeError and RedisError give temporarily_unavailable with no-store headers."""
    provider = backend.Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
    provider.get_payload = AsyncMock(return_value={"grant_type": "authorization_code"})
    provider._merge_basic_auth = MagicMock(side_effect=lambda request, payload: payload)
    provider._dispatch_grant = AsyncMock()
    request = MagicMock(method="POST")
    request.headers = {"Content-Type": "application/x-www-form-urlencoded"}

    for error in (RuntimeError("private detail"), backend.aioredis.RedisError("private detail")):
        provider._dispatch_grant.side_effect = error
        response = await provider.token_request(request)
        assert response.status == 503
        assert json.loads(response.body)["error"] == "temporarily_unavailable"
        assert response.headers["Cache-Control"] == "no-store"
        assert response.headers["Pragma"] == "no-cache"
        assert b"private detail" not in response.body

    assert "RuntimeError" in caplog.text
    assert "RedisError" in caplog.text
    assert "private detail" not in caplog.text


@pytest.mark.asyncio
async def test_client_policy_is_read_live():
    """Client removal or narrower scopes take effect at exchange and refresh."""
    provider = backend.Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
    provider.code_storage = AsyncMock(spec=AuthorizationCodeStorage)
    provider.refresh_token_storage = AsyncMock(spec=RefreshTokenStorage)
    provider.client_storage = MagicMock()
    provider.client_storage.get_client = AsyncMock()
    request = MagicMock()
    request.headers = {}

    provider.code_storage.get_code.return_value = _code(scope="default profile")
    provider.client_storage.get_client.return_value = _client(
        client_type="confidential",
        registration_source="dcr",
        default_scopes=["default"],
        allowed_grant_types=["authorization_code", "refresh_token"],
    )
    response = await provider._handle_authorization_code(
        {
            "grant_type": "authorization_code",
            "code": "code",
            "client_id": "app",
            "client_secret": SECRET,
            "redirect_uri": CALLBACK,
        },
        request,
    )
    assert response.status == 400
    assert json.loads(response.body)["error"] == "invalid_scope"

    provider.client_storage.get_client.return_value = None
    response = await provider._handle_refresh_token(
        {"grant_type": "refresh_token", "refresh_token": "refresh", "client_id": "app"},
        request,
    )
    assert response.status == 400
    assert json.loads(response.body)["error"] == "invalid_client"
    provider.refresh_token_storage.get_token.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "grants, expected",
    [
        (["authorization_code", "refresh_token"], "invalid_scope"),
        (["authorization_code"], "unauthorized_client"),
    ],
)
async def test_refresh_obeys_narrowed_live_client_policy(grants, expected, monkeypatch):
    """Stored grants cannot restore scopes or grant types removed from the live client."""
    monkeypatch.setattr(backend, "OAUTH_DCR_ALLOWED_SCOPES", ["default", "profile"])
    monkeypatch.setattr(backend, "OAUTH_SCOPES", ["default", "profile"])
    provider = backend.Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
    provider.client_storage = MagicMock()
    provider.client_storage.get_client = AsyncMock(
        return_value=_client(
            client_type="confidential",
            registration_source="dcr",
            default_scopes=["default"],
            allowed_grant_types=grants,
        )
    )
    stored = _refresh()
    stored.scope = "default profile"
    provider.refresh_token_storage = AsyncMock(spec=RefreshTokenStorage)
    provider.refresh_token_storage.get_token.return_value = stored
    provider._user_generation = MagicMock(return_value=nullcontext((None, stored.generation)))
    provider._token_session_claims = AsyncMock()
    response = await provider._handle_refresh_token(
        {"client_id": "app", "client_secret": SECRET, "refresh_token": "refresh"}, MagicMock(headers={})
    )
    assert response.status == 400
    assert json.loads(response.body)["error"] == expected
    provider._token_session_claims.assert_not_awaited()
    provider.refresh_token_storage.save_token.assert_not_awaited()
    provider.refresh_token_storage.revoke_token.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["absolute_expires_at", "issuance_id", "generation", "expires_at"])
async def test_partial_refresh_record_cannot_inherit_defaults(field):
    redis = _Redis()
    store = _refresh_storage(redis)
    await store.save_token(_refresh())
    key = "oauth2:refresh:refresh"
    damaged = json.loads(redis.data[key])
    del damaged[field]
    redis.data[key] = json.dumps(damaged)
    with pytest.raises(RuntimeError, match="Unreadable grant record"):
        await store.get_token("refresh")
