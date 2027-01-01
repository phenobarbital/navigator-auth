"""Stored OAuth2 grants reference a client; they never embed one (FEAT-137, AC 3)."""

import json
from contextlib import nullcontext
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, MagicMock

import pytest
from pydantic import ValidationError
from redis import ResponseError, WatchError

from navigator_auth.backends.oauth2 import backend
from navigator_auth.backends.oauth2.code_backend import (
    AuthorizationCodeStorage,
    MemoryDeviceCodeStorage,
    RedisDeviceCodeStorage,
    RefreshTokenStorage,
)
from navigator_auth.backends.oauth2.models import (
    DeviceCodeStatus,
    OAuthClient,
    OauthAccessTokenRecord,
    OauthAuthorizationCode,
    OauthDeviceCode,
    OauthGrant,
    OauthRefreshToken,
    grant_client_ref,
)

SECRET = "CANARY-SECRET"
CALLBACK = "https://app.example/cb"
RESOURCE = "https://service.example/api"
PROVENANCE = ("tenant_id", "resource_consent", "device_origin")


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
        self.commands = []
        self.watched = {}
        self.in_multi = False

    def __len__(self):
        return len(self.commands)

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, traceback):
        return False

    def multi(self):
        self.in_multi = True

    async def watch(self, *keys):
        for key in keys:
            await self.redis.exists(key)
            self.watched.setdefault(key, self.redis.versions.get(key, 0))

    def __getattr__(self, name):
        def command(*args, **kwargs):
            operation = getattr(self.redis, name)
            if self.watched and not self.in_multi:
                return operation(*args, **kwargs)
            self.commands.append((operation, args, kwargs))
            return self

        return command

    async def execute(self):
        for key, version in self.watched.items():
            await self.redis.exists(key)
            if self.redis.versions.get(key, 0) != version:
                raise WatchError
        return [await operation(*args, **kwargs) for operation, args, kwargs in self.commands]


class _Redis:
    """Small fake covering the grant storage operations under test."""

    def __init__(self, now=None):
        self.data = {}
        self.writes = []
        self.versions = {}
        self.deadlines = {}
        self.sorted_sets = set()
        self.now_ms = int((now or datetime.now()).timestamp() * 1000)

    async def get(self, key):
        if self.deadlines.get(key, self.now_ms + 1) <= self.now_ms:
            await self.delete(key)
        return self.data.get(key)

    def _changed(self, key):
        self.versions[key] = self.versions.get(key, 0) + 1

    async def exists(self, key):
        return int(await self.get(key) is not None)

    async def set(self, key, value, *, nx=False, xx=False, ex=None, px=None, pxat=None, keepttl=False):
        present = await self.exists(key)
        if (nx and present) or (xx and not present):
            return False
        self.data[key] = value
        self.sorted_sets.discard(key)
        if not keepttl:
            self.deadlines.pop(key, None)
        expiry = pxat if pxat is not None else self.now_ms + (px or (ex or 0) * 1000)
        if pxat is not None or px is not None or ex is not None:
            self.deadlines[key] = expiry
        self.writes.append(value)
        self._changed(key)
        return True

    async def delete(self, *keys):
        deleted = 0
        for key in keys:
            if self.data.pop(key, None) is not None:
                deleted += 1
                self._changed(key)
            self.sorted_sets.discard(key)
            self.deadlines.pop(key, None)
        return deleted

    async def ttl(self, key):
        ttl = await self.pttl(key)
        return ttl // 1000 if ttl >= 0 else ttl

    async def pttl(self, key):
        if not await self.exists(key):
            return -2
        # Older tests seed strings directly without modelling their expiration.
        return self.deadlines.get(key, self.now_ms + 60_000) - self.now_ms

    async def time(self):
        return self.now_ms // 1000, (self.now_ms % 1000) * 1000

    async def type(self, key):
        value = await self.get(key)
        if value is None:
            return "none"
        if key in self.sorted_sets:
            return "zset"
        return {dict: "hash", set: "set", str: "string"}[type(value)]

    async def expire(self, key, ttl):
        return await self.pexpireat(key, self.now_ms + ttl * 1000)

    async def pexpireat(self, key, deadline):
        if not await self.exists(key):
            return False
        self.deadlines[key] = deadline
        self._changed(key)
        return True

    async def sadd(self, key, value):
        members = self.data.setdefault(key, set())
        added = int(value not in members)
        members.add(value)
        self._changed(key)
        return added

    async def srem(self, key, value):
        members = self.data.get(key, set())
        if value not in members:
            return 0
        members.remove(value)
        self._changed(key)
        return 1

    async def hset(self, key, field=None, value=None, *, mapping=None):
        fields = self.data.setdefault(key, {})
        previous = len(fields)
        fields.update(mapping if mapping is not None else {field: value})
        self._changed(key)
        return len(fields) - previous

    async def hget(self, key, field):
        return (await self.get(key) or {}).get(field)

    async def hexists(self, key, field):
        return await self.hget(key, field) is not None

    async def _zset(self, key):
        kind = await self.type(key)
        if kind == "none":
            return {}
        if kind != "zset":
            raise ResponseError("Wrong value type")
        return self.data[key]

    async def zadd(self, key, mapping, *, gt=False):
        scores = await self._zset(key)
        new = len(mapping.keys() - scores.keys())
        for member, score in mapping.items():
            if not gt or member not in scores or score > scores[member]:
                scores[member] = float(score)
        self.data[key] = scores
        self.sorted_sets.add(key)
        self._changed(key)
        return new

    async def zrange(self, key, start, end, *, withscores=False):
        scores = await self._zset(key)
        ordered = sorted(scores.items(), key=lambda entry: (entry[1], entry[0]))
        stop = end + 1 if end >= 0 else len(ordered) + end + 1
        entries = ordered[start:stop]
        return entries if withscores else [member for member, _ in entries]

    async def zscore(self, key, member):
        return (await self._zset(key)).get(member)

    async def zcard(self, key):
        return len(await self._zset(key))

    async def zrem(self, key, *members):
        scores = await self._zset(key)
        selected = scores.keys() & set(members)
        for member in selected:
            del scores[member]
        if selected:
            self._changed(key)
        if not scores:
            await self.delete(key)
        return len(selected)

    async def zremrangebyscore(self, key, minimum, maximum):
        scores = await self._zset(key)
        return await self.zrem(key, *(member for member, score in scores.items()
                                     if float(minimum) <= score <= float(maximum)))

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
async def test_all_writers_store_envelope_v3():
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
        assert data["envelope_version"] == 3
        assert set(PROVENANCE) <= data.keys()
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
    """A record without a supported envelope_version reads as absent, so the grant is invalid."""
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


def _v2(grant) -> str:
    """Hand-build the record a version 2 writer stored: no provenance keys."""
    data = grant.model_dump(mode="json", exclude=set(PROVENANCE))
    data["client_id"] = data.pop("client")["client_id"]
    data["envelope_version"] = 2
    return json.dumps(data)


#: (storage factory, grant factory, save method, read method, key attribute, key prefix)
GRANT_KINDS = [
    (_code_storage, _code, "save_code", "get_code", "code", "oauth2:code:"),
    (_refresh_storage, _refresh, "save_token", "get_token", "refresh_token", "oauth2:refresh:"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("storage, factory, save, read, field, prefix", GRANT_KINDS)
async def test_complete_v2_record_keeps_its_version(storage, factory, save, read, field, prefix):
    """A legacy target reads as unconsented, and rewriting the record does not promote it."""
    redis = _Redis()
    store = storage(redis)
    source = factory(resource=RESOURCE)
    key = f"{prefix}{getattr(source, field)}"
    redis.data[key] = _v2(source)

    grant = await getattr(store, read)(getattr(source, field))
    assert grant.envelope_version == 2
    assert grant.resource == RESOURCE
    assert (grant.tenant_id, grant.resource_consent, grant.device_origin) == (None, False, False)

    await getattr(store, save)(grant)
    assert json.loads(redis.data[key]) == json.loads(_v2(source))


@pytest.mark.asyncio
async def test_legacy_mark_used_and_revocation_stay_v2():
    redis = _Redis()
    codes = _code_storage(redis)
    refresh_tokens = _refresh_storage(redis)
    redis.data["oauth2:code:code"] = _v2(_code())
    redis.data["oauth2:refresh:refresh"] = _v2(_refresh())

    assert await codes.mark_used("code") is True
    assert await refresh_tokens.revoke_token("refresh") is True
    for key in ("oauth2:code:code", "oauth2:refresh:refresh"):
        data = json.loads(redis.data[key])
        assert data["envelope_version"] == 2
        assert data.keys().isdisjoint(PROVENANCE)


@pytest.mark.parametrize("name, value", [("tenant_id", 1), ("resource_consent", True), ("device_origin", True)])
def test_v2_grant_cannot_be_written_with_provenance(name, value):
    """Writing version 2 must never silently discard provenance."""
    grant = _refresh(envelope_version=2)
    setattr(grant, name, value)
    with pytest.raises(RuntimeError, match="Inconsistent grant record"):
        RefreshTokenStorage.revoked_value(grant, "revoked")


@pytest.mark.asyncio
@pytest.mark.parametrize("version", [2, 3])
@pytest.mark.parametrize("storage, factory, save, read, field, prefix", GRANT_KINDS)
async def test_every_missing_key_is_retryable(storage, factory, save, read, field, prefix, version):
    """Each version requires every key it writes, including the null ones."""
    redis = _Redis()
    store = storage(redis)
    source = factory()
    key = f"{prefix}{getattr(source, field)}"
    if version == 2:
        raw = _v2(source)
    else:
        await getattr(store, save)(source)
        raw = redis.data[key]

    for missing in json.loads(raw):
        damaged = json.loads(raw)
        del damaged[missing]
        redis.data[key] = json.dumps(damaged)
        if missing == "envelope_version":
            assert await getattr(store, read)(getattr(source, field)) is None
            continue
        with pytest.raises(RuntimeError, match="Unreadable grant record"):
            await getattr(store, read)(getattr(source, field))


@pytest.mark.asyncio
@pytest.mark.parametrize("name", PROVENANCE)
async def test_v2_record_with_v3_provenance_is_retryable(name):
    redis = _Redis()
    codes = _code_storage(redis)
    data = json.loads(_v2(_code()))
    data[name] = None
    redis.data["oauth2:code:code"] = json.dumps(data)
    with pytest.raises(RuntimeError, match="Unreadable grant record"):
        await codes.get_code("code")


@pytest.mark.asyncio
@pytest.mark.parametrize("version", [1, 4, "3", 3.0, True, None])
async def test_unsupported_version_yields_no_grant(version):
    redis = _Redis()
    codes = _code_storage(redis)
    await codes.save_code(_code())
    data = json.loads(redis.data["oauth2:code:code"])
    data["envelope_version"] = version
    redis.data["oauth2:code:code"] = json.dumps(data)
    assert await codes.get_code("code") is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "name, value",
    [("tenant_id", "1"), ("tenant_id", True), ("tenant_id", 1.0), ("resource_consent", 1), ("device_origin", "true")],
)
async def test_coerced_provenance_is_retryable(name, value):
    redis = _Redis()
    codes = _code_storage(redis)
    await codes.save_code(_code())
    data = json.loads(redis.data["oauth2:code:code"])
    data[name] = value
    redis.data["oauth2:code:code"] = json.dumps(data)
    with pytest.raises(RuntimeError, match="Unreadable grant record"):
        await codes.get_code("code")


@pytest.mark.asyncio
@pytest.mark.parametrize("storage, factory, save, read, field, prefix", GRANT_KINDS)
async def test_v3_round_trip_is_uid_only(storage, factory, save, read, field, prefix):
    redis = _Redis()
    store = storage(redis)
    source = factory(tenant_id=3, resource=RESOURCE, resource_consent=True, device_origin=True)
    await getattr(store, save)(source)

    assert await getattr(store, read)(getattr(source, field)) == source
    raw = redis.data[f"{prefix}{getattr(source, field)}"]
    assert json.loads(raw)["client_id"] == "app"
    assert "client" not in json.loads(raw)
    assert SECRET not in raw


def test_public_device_is_independent_of_device_origin():
    assert _refresh(public_device=True).device_origin is False
    assert _refresh(device_origin=True).public_device is False


@pytest.mark.asyncio
@pytest.mark.parametrize("version", [2, 3])
async def test_watched_consumption_decodes_like_ordinary_reads(version):
    redis = _Redis()
    codes = _code_storage(redis)
    source = _code(expires_at=datetime.now() + timedelta(minutes=1))
    if version == 2:
        redis.data["oauth2:code:code"] = _v2(source)
    else:
        await codes.save_code(source)

    expected = await codes.get_code("code")
    assert expected.envelope_version == version
    assert await codes.consume_with_receipt("code", expected, "issuance") is True
    assert "oauth2:code:code" not in redis.data


def test_records_default_to_no_target():
    """Records stored before the target fields existed stay targetless."""
    grant = OauthGrant(user_id=7, client_id="app")
    record = OauthAccessTokenRecord(client_id="app")
    device = OauthDeviceCode(device_code="d", user_code="BCDF", client_id="app", expires_at=datetime.now())
    for item in (grant, record, device):
        assert (item.tenant_id, item.resource) == (None, None)
        with pytest.raises(ValidationError):
            type(item).model_validate({**item.model_dump(), "tenant_id": "1"})
    assert record.device_origin is False


@pytest.mark.asyncio
@pytest.mark.parametrize("backing", ["memory", "redis"])
@pytest.mark.parametrize("name, value", [("tenant_id", 2), ("resource", "https://other.example/api")])
async def test_device_cas_keeps_the_target(backing, name, value):
    if backing == "memory":
        store = MemoryDeviceCodeStorage()
    else:
        store = RedisDeviceCodeStorage.__new__(RedisDeviceCodeStorage)
        store.redis = _Redis()
        store.prefix = "oauth2:device:"
        store.user_index_prefix = "oauth2:device:user:"
    await store.save(
        OauthDeviceCode(
            device_code="device",
            user_code="BCDFBCDF",
            client_id="app",
            tenant_id=1,
            resource=RESOURCE,
            expires_at=datetime.now() + timedelta(minutes=1),
        )
    )
    expected = await store.get_by_device_code("device")
    approved = expected.model_copy(update={"status": DeviceCodeStatus.APPROVED, "user_id": 7})

    for changed in (value, None):
        assert await store.compare_and_set_device(expected, approved.model_copy(update={name: changed})) is False
    assert await store.compare_and_set_device(expected, approved) is True
