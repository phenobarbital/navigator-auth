"""FEAT-152 credential storage regressions."""

import asyncio
import os
import secrets
from datetime import datetime, timedelta
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from redis import WatchError

from navigator_auth.backends.oauth2 import code_backend
from navigator_auth.backends.oauth2.code_backend import (
    AccessTokenStorage,
    GrantStorage,
    MemoryDeviceCodeStorage,
    RedisDeviceCodeStorage,
    _expiry_ms,
    _target_key,
)
from navigator_auth.backends.oauth2.models import (
    DeviceCodeStatus,
    OauthAccessTokenRecord,
    OauthDeviceCode,
    OauthGrant,
    OauthRefreshToken,
)
from tests.test_oauth2_grant_serialization import _Redis, _code, _code_storage, _refresh_storage, _v2

TARGET = "https://service.example/api"
SIBLING = "https://service.example/other"


@pytest_asyncio.fixture(params=["double", "live"])
async def store(request):
    """Use a unique namespace on disposable Redis when configured."""
    namespace = secrets.token_hex(8)
    if request.param == "live":
        url = os.environ.get("OAUTH_TEST_REDIS_URL")
        if not url:
            pytest.skip("Set OAUTH_TEST_REDIS_URL to an isolated test Redis")
        access = AccessTokenStorage(url)
        redis = access.redis
    else:
        redis = _Redis()
        access = AccessTokenStorage.__new__(AccessTokenStorage)
        access.redis = redis
        access._refresh_store = None
    access.prefix = f"test:{namespace}:jti:"
    access.revoked_prefix = f"test:{namespace}:revoked:"
    refresh = _refresh_storage(redis)
    refresh.prefix = f"test:{namespace}:refresh:"
    refresh.user_index_prefix = f"test:{namespace}:user:"
    access._refresh_store = refresh
    yield redis, access, refresh, namespace
    if request.param == "live":
        await redis.aclose()


def _refresh_record(uid, token, tenant, expires_at, *, resource=TARGET, parent=None):
    return OauthRefreshToken(
        client={"client_id": uid},
        user_id=tenant,
        refresh_token=token,
        scope="read",
        tenant_id=tenant,
        resource=resource,
        device_origin=True,
        expires_at=expires_at,
        absolute_expires_at=expires_at + timedelta(minutes=10),
        parent_token=parent,
    )


def _access_record(uid, tenant, expires_at, *, resource=TARGET, user_id=None):
    return OauthAccessTokenRecord(
        client_id=uid, tenant_id=tenant, resource=resource, expires_at=expires_at, user_id=user_id
    )


@pytest.mark.asyncio
async def test_legacy_reader_and_device_cas(store) -> None:
    """A complete legacy record remains legacy and device approval freezes its target."""
    redis, _, _, namespace = store
    codes = _code_storage(redis)
    codes.prefix = f"test:{namespace}:code:"
    deadline = datetime.now() + timedelta(minutes=2)
    legacy = _code(expires_at=deadline, resource=TARGET)
    key = f"{codes.prefix}{legacy.code}"
    raw = _v2(legacy)
    await redis.set(key, raw, ex=120)
    read = await codes.get_code(legacy.code)
    assert (read.envelope_version, read.tenant_id, read.resource_consent, read.resource) == (2, None, False, TARGET)
    await redis.set(key, raw.replace('"resource": ', '"missing_resource": '), ex=120)
    with pytest.raises(RuntimeError, match="Unreadable grant record"):
        await codes.get_code(legacy.code)
    current = legacy.model_copy(update={"tenant_id": 1, "resource_consent": True, "device_origin": True})
    await codes.save_code(current)
    assert await codes.get_code(current.code) == current

    redis_devices = RedisDeviceCodeStorage.__new__(RedisDeviceCodeStorage)
    redis_devices.redis = redis
    redis_devices.prefix = f"test:{namespace}:device:"
    redis_devices.user_index_prefix = f"test:{namespace}:device-user:"
    for devices in (MemoryDeviceCodeStorage(), redis_devices):
        device = OauthDeviceCode(
            device_code="sample",
            user_code="BCDFGHJK",
            client_id=namespace,
            tenant_id=1,
            resource=TARGET,
            expires_at=deadline,
        )
        await devices.save(device)
        approved = device.model_copy(update={"status": DeviceCodeStatus.APPROVED, "user_id": 7})
        for field, value in (("resource", SIBLING), ("tenant_id", 2)):
            assert not await devices.compare_and_set_device(device, approved.model_copy(update={field: value}))
        assert await devices.compare_and_set_device(device, approved)
        assert not await devices.compare_and_set_device(device, approved)
        assert await devices.get_by_device_code(device.device_code) == approved


@pytest.mark.asyncio
async def test_concurrent_buckets_and_rotation(store) -> None:
    """Independent grants survive migration and a long-lived rotated family remains indexed."""
    redis, access, refresh, uid = store
    tenant = int(uid[:7], 16) + 1
    grants = GrantStorage.__new__(GrantStorage)
    grants.redis = redis
    grants.prefix = f"test:{uid}:grant:"
    grants.bucket_prefix = f"test:{uid}:grant-buckets:"
    grants.user_index_prefix = f"test:{uid}:grant-user:"
    legacy = OauthGrant(user_id=tenant, client_id=uid, scopes=["old"])
    legacy_key = f"{grants.prefix}{tenant}:{uid}"
    await redis.set(legacy_key, legacy.model_dump_json(exclude={"resource", "tenant_id"}), ex=120)
    left = OauthGrant(user_id=tenant, client_id=uid, tenant_id=tenant, resource=TARGET, scopes=["read"])
    right = OauthGrant(user_id=tenant, client_id=uid, tenant_id=tenant, resource=SIBLING, scopes=["write"])
    results = await asyncio.gather(grants.get_grant(tenant, uid), grants.save_grant(left), grants.save_grant(right))
    assert results == [legacy, True, True]
    assert await redis.get(legacy_key) is None
    assert await grants.get_grant(tenant, uid, resource=TARGET) == left
    assert await grants.get_grant(tenant, uid, resource=SIBLING) == right
    assert await grants.revoke_grant(tenant, uid)
    assert await grants.get_grant(tenant, uid) is None
    assert await grants.get_grant(tenant, uid, resource=TARGET) is None

    deadline = datetime.now() + timedelta(minutes=10)
    parent = _refresh_record(uid, f"{uid}-parent", tenant, deadline)
    child = _refresh_record(uid, f"{uid}-child", tenant, deadline - timedelta(minutes=1), parent=parent.refresh_token)
    original_jti = _access_record(uid, tenant, deadline, user_id=tenant)
    short_jti = _access_record(uid, tenant, deadline - timedelta(minutes=1), user_id=tenant)
    assert await refresh.save_token(parent)
    assert await refresh.get_token(parent.refresh_token) == parent
    assert await access.save_grant_token(original_jti)
    assert await refresh.save_token(child)
    assert await refresh.revoke_token(parent.refresh_token, "rotated")
    with pytest.raises(RuntimeError, match="credential already exists"):
        await refresh.save_token(parent)
    assert await access.save_grant_token(short_jti)
    base = _target_key(tenant, TARGET, uid)
    assert await redis.pttl(f"{base}:refresh") > 590_000
    assert await redis.pttl(f"{base}:jtis") > 620_000
    assert await redis.pttl(_target_key(tenant, TARGET)) > 620_000
    assert await access.revoke_resource_tokens(tenant, TARGET, client_uid=uid) == (2, 2)
    assert await access.is_revoked(str(original_jti.jti))
    assert await access.is_revoked(str(short_jti.jti))
    assert await redis.pttl(f"{access.revoked_prefix}{original_jti.jti}") > 620_000
    assert await redis.zrange(_target_key(tenant, TARGET), 0, -1) == []
    assert await refresh.revoke_token(parent.refresh_token, "rotated")
    for grant in (parent, child):
        revoked = await refresh.get_token(grant.refresh_token)
        assert revoked.revoked and revoked.revoked_reason == "resource_withdrawn"
        assert revoked.parent_token == grant.parent_token
        assert await redis.pttl(f"{refresh.prefix}{grant.refresh_token}") > 530_000


@pytest.mark.asyncio
async def test_selective_cleanup_retry(store, monkeypatch) -> None:
    """A failed batch retains its cursor and deactivation reaches unbound machine clients."""
    redis, access, refresh, uid = store
    tenant = int(uid[:7], 16) + 1
    monkeypatch.setattr(code_backend, "_TARGET_BATCH_SIZE", 1)
    now = datetime.now()
    first = _access_record(uid, tenant, now + timedelta(minutes=2), user_id=tenant)
    second = _access_record(uid, tenant, now + timedelta(minutes=3))
    child = _refresh_record(uid, f"{uid}-refresh", tenant, now + timedelta(minutes=3))
    others = [
        _access_record(uid, tenant + 1, now + timedelta(minutes=3)),
        _access_record(uid, tenant, now + timedelta(minutes=3), resource=SIBLING),
        _access_record(f"{uid}-implicit", tenant, now + timedelta(minutes=3)),
    ]
    assert await access.save_grant_token(first)
    assert await access.save(second)
    assert await refresh.save_token(child)
    for record in others:
        assert await access.save(record)
    sibling = _refresh_record(uid, f"{uid}-sibling", tenant, now + timedelta(minutes=3), resource=SIBLING)
    assert await refresh.save_token(sibling)
    sibling_key = f"{refresh.prefix}{sibling.refresh_token}"
    sibling_ttl = await redis.pttl(sibling_key)
    # A missing short-lived credential is prunable only after its indexed deadline.
    base = _target_key(tenant, TARGET, uid)
    await redis.zadd(f"{base}:jtis", {"expired": _expiry_ms(now - timedelta(seconds=1))})

    advance = access._advance_target_batch
    fail = AsyncMock(side_effect=[WatchError, RuntimeError("interrupted cursor write")])
    monkeypatch.setattr(access, "_advance_target_batch", fail)
    with pytest.raises(RuntimeError, match="interrupted cursor write"):
        await access.revoke_resource_tokens(tenant, TARGET, client_uid=uid)
    assert await redis.zscore(f"{base}:refresh", child.refresh_token) is not None
    assert (await refresh.get_token(child.refresh_token)).revoked
    monkeypatch.setattr(access, "_advance_target_batch", advance)

    key = f"{access.prefix}{second.jti}"
    for damage in ("missing", "corrupt", "foreign", "short"):
        if damage == "missing":
            await redis.delete(key)
        elif damage == "corrupt":
            await redis.set(key, "corrupt", ex=300)
        elif damage == "foreign":
            await redis.set(key, second.model_copy(update={"resource": SIBLING}).model_dump_json(), ex=300)
        else:
            await redis.set(key, second.model_dump_json(), ex=1)
        with pytest.raises(RuntimeError, match="OAuth target"):
            await access.revoke_resource_tokens(tenant, TARGET, client_uid=uid)
        assert await redis.zscore(f"{base}:jtis", str(second.jti)) is not None
        assert not await access.is_revoked(str(second.jti))
    assert await access.is_revoked(str(first.jti))
    await redis.set(
        key,
        second.model_dump_json(),
        pxat=_expiry_ms(second.expires_at) + code_backend._JTI_EXPIRY_BUFFER_MS,
    )
    assert await access.revoke_resource_tokens(tenant, TARGET, client_uid=uid) == (1, 0)
    assert await access.is_revoked(str(second.jti))
    for record in others:
        assert not await access.is_revoked(str(record.jti))
    assert await access.revoke_resource_tokens(tenant, TARGET, client_uid=None) == (1, 0)
    assert await access.is_revoked(str(others[2].jti))
    assert not await access.is_revoked(str(others[0].jti))
    assert not await access.is_revoked(str(others[1].jti))
    assert await refresh.get_token(sibling.refresh_token) == sibling
    assert sibling_ttl - 5000 <= await redis.pttl(sibling_key) <= sibling_ttl
    assert await access.revoke_resource_tokens(tenant, TARGET, client_uid=None) == (0, 0)


@pytest.mark.asyncio
async def test_failed_mandatory_write_keeps_index_for_retry(monkeypatch) -> None:
    """A transaction with a failed marker write cannot remove a live JTI from its index."""
    redis = _Redis()
    access = AccessTokenStorage.__new__(AccessTokenStorage)
    access.redis = redis
    access.prefix = "test:jti:"
    access.revoked_prefix = "test:revoked:"
    access._refresh_store = None
    records = [_access_record("test", 42, datetime.now() + timedelta(minutes=2)) for _ in range(2)]
    for record in records:
        assert await access.save(record)
    marker = f"{access.revoked_prefix}{records[0].jti}"
    set_value = redis.set

    async def fail_marker(key, value, **kwargs):
        if key == marker:
            return False
        return await set_value(key, value, **kwargs)

    monkeypatch.setattr(redis, "set", fail_marker)
    with pytest.raises(RuntimeError, match="writes were not confirmed"):
        await access.revoke_resource_tokens(42, TARGET, client_uid="test")
    assert await redis.zcard(f"{_target_key(42, TARGET, 'test')}:jtis") == 2
    assert not await access.is_revoked(str(records[0].jti))
    assert await access.is_revoked(str(records[1].jti))
    monkeypatch.setattr(redis, "set", set_value)
    assert await access.revoke_resource_tokens(42, TARGET, client_uid="test") == (2, 0)


@pytest.mark.asyncio
async def test_publication_prunes_expired_rows_and_checks_index_type(store) -> None:
    """Malformed indexes decline issuance, and old scores are removed on the next save."""
    redis, access, _, uid = store
    tenant = int(uid[:7], 16) + 1
    now = datetime.now()
    record = _access_record(uid, tenant, now + timedelta(minutes=2))
    pair = _target_key(tenant, TARGET)
    index = f"{_target_key(tenant, TARGET, uid)}:jtis"
    await redis.set(index, "incorrect-type", ex=300)
    with pytest.raises(RuntimeError, match="publication failed"):
        await access.save(record)
    assert await access.get(str(record.jti)) is None
    assert await redis.zrange(pair, 0, -1) == []

    await redis.delete(index)
    expired = _expiry_ms(now - timedelta(seconds=1))
    await redis.zadd(index, {"expired": expired})
    await redis.zadd(pair, {"expired-pair": expired})
    assert await access.save(record)
    assert await redis.zrange(pair, 0, -1) == [uid]
    assert await redis.zrange(index, 0, -1) == [str(record.jti)]
    assert await access.revoke_resource_tokens(tenant, TARGET, client_uid=None) == (1, 0)


@pytest.mark.asyncio
@pytest.mark.parametrize("queued", [True, False], ids=["one-process", "many-processes"])
async def test_concurrent_publishers_of_one_resource(store, monkeypatch, queued) -> None:
    """Every publisher of a popular resource commits, whether or not a local queue helps it."""
    redis, access, _, uid = store
    tenant = int(uid[:7], 16) + 1
    real_now = code_backend._redis_now_ms

    async def slow_now(pipe) -> int:
        await asyncio.sleep(0)  # let the other writers in between WATCH and EXEC
        return await real_now(pipe)

    monkeypatch.setattr(code_backend, "_redis_now_ms", slow_now)
    if not queued:
        monkeypatch.setattr(code_backend, "_PUBLISH_LOCKS", _NoQueue())
    expires_at = datetime.now() + timedelta(minutes=2)
    records = [_access_record(f"{uid}-{i % 3}", tenant, expires_at) for i in range(12)]
    assert all(await asyncio.gather(*(access.save(record) for record in records)))
    for record in records:
        assert await access.get(record.jti) == record


class _NoQueue(dict):
    """Give every publisher its own lock, as separate worker processes would."""

    def get(self, key, default=None):
        return None

    def __setitem__(self, key, value) -> None:
        pass
