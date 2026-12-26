"""Authorization code reuse: receipt, issuance index and scoped revocation (FEAT-137, AC 7-9)."""

import asyncio
import json
import os
import secrets
import time
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, MagicMock

import asyncpg
import pytest
import pytest_asyncio
import redis.asyncio as aioredis

from navigator_auth.backends.oauth2.backend import DEVICE_CODE_GRANT, Oauth2Provider
from navigator_auth.backends.oauth2.client_backend import MemoryClientStorage
from navigator_auth.backends.oauth2.code_backend import (
    AccessTokenStorage,
    AuthorizationCodeStorage,
    RedisDeviceCodeStorage,
    RefreshTokenStorage,
    _issuance_keys,
)
from navigator_auth.backends.oauth2.models import (
    DeviceCodeStatus,
    OAuthClient,
    OauthAccessTokenRecord,
    OauthAuthorizationCode,
    OauthCodeReceipt,
    OauthDeviceCode,
    OauthRefreshToken,
)
from navigator_auth.backends.oauth2.pkce import generate_challenge
from navigator_auth.exceptions import ConfigError
from navigator_auth.security_state.migrations import ensure_security_state_tables
from tests.test_oauth2_unknown_resource_owner import (
    CLIENT_UID,
    REDIRECT_URI,
    VERIFIER,
    _auth_code,
    _code_payload,
    _grant_provider,
)
from tests.unit.migrations._live import provision_base_tables, throwaway_database

CALLBACK = "https://app.example/cb"


@pytest_asyncio.fixture
async def stores():
    """Real storages on an isolated Redis (same variable as test_oauth2_compliance_review.py)."""
    url = os.environ.get("OAUTH_TEST_REDIS_URL")
    if not url:
        pytest.skip("Set OAUTH_TEST_REDIS_URL to an isolated test Redis")
    items = AuthorizationCodeStorage(url), RefreshTokenStorage(url), AccessTokenStorage(url)
    items[2].bind_reuse_stores(items[0], items[1])
    yield items
    for item in items:
        await item.redis.aclose()


def _client(client_id: str) -> OAuthClient:
    return OAuthClient(
        client_id=client_id,
        client_name=client_id,
        client_type="public",
        redirect_uris=[CALLBACK],
    )


def _code(client: OAuthClient, user_id: int, code: str) -> OauthAuthorizationCode:
    return OauthAuthorizationCode(
        client=client,
        user_id=user_id,
        code=code,
        redirect_uri=CALLBACK,
        redirect_uri_supplied=True,
        scope="default",
        state="state",
        code_challenge="challenge",
        code_challenge_method="S256",
        generation=3,
        expires_at=datetime.now() + timedelta(seconds=90),
    )


def _refresh(client: OAuthClient, user_id: int, issuance_id: str, token: str) -> OauthRefreshToken:
    deadline = datetime.now() + timedelta(seconds=120)
    return OauthRefreshToken(
        client=client,
        user_id=user_id,
        refresh_token=token,
        scope="default",
        issued_at=datetime.now(),
        expires_at=deadline,
        absolute_expires_at=deadline,
        issuance_id=issuance_id,
    )


def _access(client: OAuthClient, user_id: int, issuance_id: str) -> OauthAccessTokenRecord:
    return OauthAccessTokenRecord(
        user_id=user_id,
        client_id=client.client_id,
        expires_at=datetime.now() + timedelta(seconds=120),
        issuance_id=issuance_id,
    )


@pytest.mark.asyncio
async def test_one_consumer_wins(stores):
    """Of several concurrent consumers one gets True; the receipt holds no raw code."""
    codes, _, _ = stores
    raw_code = secrets.token_urlsafe(48)
    client = _client(f"app-{secrets.token_hex(8)}")
    expected = _code(client, secrets.randbelow(2**30), raw_code)
    await codes.save_code(expected)
    original_ttl = await codes.redis.pttl(f"{codes.prefix}{raw_code}")
    issuance_ids = [secrets.token_urlsafe(32) for _ in range(5)]

    results = await asyncio.gather(
        *(codes.consume_with_receipt(raw_code, expected, issuance_id) for issuance_id in issuance_ids)
    )

    assert results.count(True) == 1
    winner = issuance_ids[results.index(True)]
    receipt_key = codes._receipt_key(raw_code)
    receipt = await codes.get_receipt(raw_code)
    receipt_ttl = await codes.redis.pttl(receipt_key)
    assert receipt.issuance_id == winner
    assert receipt.client_id == client.client_id
    assert receipt.user_id == expected.user_id
    assert 0 < receipt_ttl <= original_ttl
    assert await codes.redis.get(f"{codes.prefix}{raw_code}") is None
    stored_receipt = await codes.redis.get(receipt_key)
    assert raw_code not in stored_receipt
    for forbidden in ("verifier", "bearer", "refresh_token", "access_token", "secret"):
        assert forbidden not in stored_receipt
    assert await codes.redis.exists(f"oauth2:issuance:{winner}") == 1
    for loser in (item for item in issuance_ids if item != winner):
        assert await codes.redis.exists(f"oauth2:issuance:{loser}") == 0


@pytest.mark.asyncio
async def test_family_revocation_is_scoped(stores):
    """Refresh tokens and jtis of one issuance are revoked; a second issuance of the same user and client is not."""
    codes, refresh, access = stores
    client = _client(f"app-{secrets.token_hex(8)}")
    user_id = secrets.randbelow(2**30)
    target_issuance = secrets.token_urlsafe(32)
    other_issuance = secrets.token_urlsafe(32)

    for issuance_id in (target_issuance, other_issuance):
        raw_code = secrets.token_urlsafe(48)
        expected = _code(client, user_id, raw_code)
        await codes.save_code(expected)
        assert await codes.consume_with_receipt(raw_code, expected, issuance_id)

    target_refreshes = [_refresh(client, user_id, target_issuance, secrets.token_urlsafe(48)) for _ in range(2)]
    other_refresh = _refresh(client, user_id, other_issuance, secrets.token_urlsafe(48))
    target_accesses = [_access(client, user_id, target_issuance) for _ in range(2)]
    other_access = _access(client, user_id, other_issuance)
    for token in (*target_refreshes, other_refresh):
        assert await refresh.save_token(token)
    for record in (*target_accesses, other_access):
        assert await access.save_grant_token(record)

    # An acknowledged retry of either write must leave one indexed descendant.
    assert await refresh.save_token(target_refreshes[0])
    assert await access.save_grant_token(target_accesses[0])
    await access.revoke_code_family(user_id, client.client_id, target_issuance)
    await access.revoke_code_family(user_id, client.client_id, target_issuance)

    for token in target_refreshes:
        stored = await refresh.get_token(token.refresh_token)
        assert stored.revoked is True
        assert stored.revoked_reason == "reuse_detected"
    assert (await refresh.get_token(other_refresh.refresh_token)).revoked is False
    for record in target_accesses:
        assert await access.is_revoked(str(record.jti)) is True
    assert await access.is_revoked(str(other_access.jti)) is False


@pytest.mark.asyncio
async def test_inconsistent_binding_revokes_nothing(stores):
    """A wrong user, client or indexed grant raises RuntimeError before any write."""
    codes, refresh, access = stores
    client = _client(f"app-{secrets.token_hex(8)}")
    user_id = secrets.randbelow(2**30)
    issuance_id = secrets.token_urlsafe(32)
    raw_code = secrets.token_urlsafe(48)
    expected = _code(client, user_id, raw_code)
    await codes.save_code(expected)
    assert await codes.consume_with_receipt(raw_code, expected, issuance_id)

    target_refresh = _refresh(client, user_id, issuance_id, secrets.token_urlsafe(48))
    target_access = _access(client, user_id, issuance_id)
    assert await refresh.save_token(target_refresh)
    assert await access.save_grant_token(target_access)

    for wrong_user, wrong_client in (
        (user_id + 1, client.client_id),
        (user_id, f"other-{client.client_id}"),
    ):
        with pytest.raises(RuntimeError, match="Issuance binding unavailable"):
            await access.revoke_code_family(wrong_user, wrong_client, issuance_id)
        assert (await refresh.get_token(target_refresh.refresh_token)).revoked is False
        assert await access.is_revoked(str(target_access.jti)) is False

    other_issuance = secrets.token_urlsafe(32)
    inconsistent = _refresh(client, user_id, other_issuance, secrets.token_urlsafe(48))
    assert await refresh.save_token(inconsistent)
    await refresh.redis.sadd(f"oauth2:issuance:{issuance_id}:refresh", inconsistent.refresh_token)

    with pytest.raises(RuntimeError, match="Inconsistent issuance index"):
        await access.revoke_code_family(user_id, client.client_id, issuance_id)
    assert (await refresh.get_token(target_refresh.refresh_token)).revoked is False
    assert (await refresh.get_token(inconsistent.refresh_token)).revoked is False
    assert await access.is_revoked(str(target_access.jti)) is False


@pytest.mark.asyncio
async def test_redis_failure_propagates(caplog):
    """A connection error is not reported as contention."""

    class BrokenRedis:
        def pipeline(self, transaction=True):
            raise ConnectionError("Redis unavailable")

    store = AuthorizationCodeStorage.__new__(AuthorizationCodeStorage)
    store.prefix = "oauth2:code:"
    store.redis = BrokenRedis()

    with pytest.raises(ConnectionError, match="Redis unavailable"):
        await store.consume_with_receipt("code", object(), "issuance")

    class DamagedReceiptRedis:
        async def get(self, key):
            return "{"

    store.redis = DamagedReceiptRedis()
    with pytest.raises(RuntimeError, match="Unreadable code receipt"):
        await store.get_receipt("code")
    assert "receipt_key=oauth2:code-receipt:" in caplog.text
    assert "error_type=ValidationError" in caplog.text
    assert "error_code=json_invalid" in caplog.text


# --- Handler cases (no Redis) -----------------------------------------------------------------
SECRET = "s" * 40


@pytest.fixture
def provider():
    prov = Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
    prov.logger = MagicMock()
    return prov


def _receipt(**changes) -> OauthCodeReceipt:
    values = {
        "issuance_id": "issuance-1",
        "client_id": CLIENT_UID,
        "user_id": 35,
        "generation": 0,
        "redirect_uri": REDIRECT_URI,
        "redirect_uri_supplied": True,
        "code_challenge": generate_challenge(VERIFIER),
        "code_challenge_method": "S256",
        "expires_at": datetime.now() + timedelta(seconds=60),
    }
    values.update(changes)
    return OauthCodeReceipt(**values)


def _codes(*reads, receipt=None, claimable=True, consumed=True) -> MagicMock:
    """Code storage double; ``reads`` are the successive ``get_code`` results."""
    codes = MagicMock()
    codes.get_code = AsyncMock(side_effect=list(reads))
    codes.get_receipt = AsyncMock(return_value=receipt)
    codes.claim_code = AsyncMock(return_value=claimable)
    codes.release_claim = AsyncMock()
    codes.consume_with_receipt = AsyncMock(return_value=consumed)
    codes.delete_code = AsyncMock()
    return codes


async def _token_provider(provider, codes):
    await _grant_provider(provider, {"return_value": {}})
    provider.code_storage = codes
    provider.access_token_storage = MagicMock()
    provider.access_token_storage.save_grant_token = AsyncMock(return_value=True)
    provider.access_token_storage.revoke_code_family = AsyncMock()
    provider.refresh_token_storage = MagicMock()
    provider.refresh_token_storage.save_token = AsyncMock(return_value=True)
    return provider


async def _make_confidential(provider):
    await provider.client_storage.save_client(
        OAuthClient(
            client_id=CLIENT_UID,
            client_name="App",
            client_type="confidential",
            client_secret=SECRET,
            redirect_uris=[REDIRECT_URI],
            allowed_grant_types=["authorization_code", "refresh_token"],
            enforce_access_gate=False,
        )
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "receipt, payload, confidential",
    [
        ({"client_id": "other"}, {}, False),
        ({}, {"client_id": "other"}, False),
        ({}, {"client_secret": "wrong"}, True),
        ({}, {"redirect_uri": "https://evil.example/cb"}, False),
        ({}, {"redirect_uri": None}, False),
        ({}, {"code_verifier": "w" * 50}, False),
        ({}, {"code_verifier": None}, False),
        ({"code_challenge": None, "code_challenge_method": None}, {}, False),
        ({"generation": 1}, {}, False),
        ({"code_challenge": VERIFIER, "code_challenge_method": "plain"}, {}, False),
        ({"code_challenge": None, "code_challenge_method": None}, {"code_verifier": None}, False),
        (None, {}, False),
    ],
    ids=[
        "receipt_other_client",
        "wrong_client",
        "wrong_secret",
        "wrong_redirect_uri",
        "missing_redirect_uri",
        "wrong_verifier",
        "missing_verifier",
        "unexpected_verifier",
        "stale_generation",
        "public_plain",
        "public_without_pkce",
        "expired_or_unknown",
    ],
)
async def test_unproven_replay_revokes_nothing(provider, receipt, payload, confidential):
    """Wrong client, secret, redirect URI, verifier, generation, or a non-S256 public proof: refused, no revocation."""
    stored = None if receipt is None else _receipt(**receipt)
    await _token_provider(provider, _codes(None, receipt=stored))
    if confidential:
        await _make_confidential(provider)
    request = MagicMock()
    request.headers = {}

    response = await provider._handle_authorization_code({**_code_payload(), **payload}, request)

    assert response.status in (400, 401)
    assert json.loads(response.body)["error"] in ("invalid_grant", "invalid_client")
    provider.access_token_storage.revoke_code_family.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["missing_at_read", "claim_lost", "consume_lost"])
@pytest.mark.parametrize("confidential", [False, True], ids=["public", "confidential"])
async def test_proven_replay_revokes_the_issuance(provider, path, confidential):
    """The same proof revokes the bound issuance once and answers invalid_grant."""
    codes = {
        "missing_at_read": lambda: _codes(None, receipt=_receipt()),
        "claim_lost": lambda: _codes(_auth_code(), None, receipt=_receipt(), claimable=False),
        "consume_lost": lambda: _codes(_auth_code(), receipt=_receipt(), consumed=False),
    }[path]()
    await _token_provider(provider, codes)
    payload = _code_payload()
    if confidential:
        await _make_confidential(provider)
        payload["client_secret"] = SECRET

    response = await provider._handle_authorization_code(payload, MagicMock())

    assert response.status == 400
    body = json.loads(response.body)
    assert body["error"] == "invalid_grant"
    assert "access_token" not in body
    provider.access_token_storage.revoke_code_family.assert_awaited_once_with(35, CLIENT_UID, "issuance-1")


@pytest.mark.asyncio
@pytest.mark.parametrize("step", ["consume", "mint", "save_token", "save_grant_token", "revoke_code_family"])
async def test_failure_at_each_step(provider, step):
    """No token leaves; before consumption the claim is released, after it the partial issuance is revoked."""
    auth_code = _auth_code()
    auth_code.scope = "default offline_access"
    codes = _codes(auth_code)
    await _token_provider(provider, codes)
    access, refresh = provider.access_token_storage, provider.refresh_token_storage
    failure = aioredis.ConnectionError("down")
    if step == "consume":
        codes.consume_with_receipt.side_effect = failure
    elif step == "mint":
        provider._idp.create_token.side_effect = ValueError("cannot sign")
    elif step == "save_token":
        refresh.save_token.side_effect = failure
    else:
        access.save_grant_token.side_effect = failure
        if step == "revoke_code_family":
            access.revoke_code_family.side_effect = ValueError("cannot revoke")
    provider.get_payload = AsyncMock(return_value={**_code_payload(), "grant_type": "authorization_code"})
    request = MagicMock()
    request.method = "POST"
    request.headers = {}

    response = await provider.token_request(request)

    assert response.status == 503
    body = json.loads(response.body)
    assert body["error"] == "temporarily_unavailable"
    assert "access_token" not in body and "refresh_token" not in body
    codes.delete_code.assert_not_awaited()
    if step == "consume":
        codes.release_claim.assert_awaited_once()
        access.revoke_code_family.assert_not_awaited()
    else:
        codes.release_claim.assert_not_awaited()
        issuance_id = codes.consume_with_receipt.await_args.args[2]
        access.revoke_code_family.assert_awaited_once_with(35, CLIENT_UID, issuance_id)


@pytest.mark.asyncio
async def test_issuance_id_follows_the_code_and_its_rotation(provider):
    """Both tokens of an exchange, and of a later rotation, carry the same issuance_id (AC 7)."""
    auth_code = _auth_code()
    auth_code.scope = "default offline_access"
    codes = _codes(auth_code)
    await _token_provider(provider, codes)
    access, refresh = provider.access_token_storage, provider.refresh_token_storage

    response = await provider._handle_authorization_code(_code_payload(), MagicMock())

    assert response.status == 200
    issuance_id = codes.consume_with_receipt.await_args.args[2]
    first = refresh.save_token.await_args.args[0]
    assert first.issuance_id == issuance_id
    assert access.save_grant_token.await_args.args[0].issuance_id == issuance_id

    refresh.get_token = AsyncMock(return_value=first)
    refresh.revoke_token = AsyncMock()
    rotated = await provider._handle_refresh_token(
        {"refresh_token": first.refresh_token, "client_id": CLIENT_UID}, MagicMock()
    )

    assert rotated.status == 200
    assert refresh.save_token.await_args.args[0].parent_token == first.refresh_token
    assert refresh.save_token.await_args.args[0].issuance_id == issuance_id
    assert access.save_grant_token.await_args.args[0].issuance_id == issuance_id


@pytest.mark.parametrize(
    "store, missing",
    [
        ("code_storage", "consume_with_receipt"),
        ("code_storage", "get_receipt"),
        ("refresh_token_storage", "save_token"),
        ("refresh_token_storage", "get_token"),
        ("access_token_storage", "revoke_code_family"),
        ("access_token_storage", "bind_reuse_stores"),
    ],
)
def test_startup_refuses_incomplete_stores(provider, store, missing):
    """_require_code_reuse_support raises ConfigError naming the missing method."""
    provider.code_storage = MagicMock(spec=["get_receipt", "consume_with_receipt"])
    provider.refresh_token_storage = MagicMock(spec=RefreshTokenStorage)
    provider.access_token_storage = MagicMock(spec=AccessTokenStorage)
    provider._require_code_reuse_support()
    delattr(getattr(provider, store), missing)

    with pytest.raises(ConfigError, match=missing):
        provider._require_code_reuse_support()


def test_redis_coordinator_refuses_incompatible_stores(provider):
    url = "redis://localhost:6379/1"
    provider.code_storage = AuthorizationCodeStorage(url)
    provider.access_token_storage = AccessTokenStorage(url)
    provider.refresh_token_storage = MagicMock(spec=RefreshTokenStorage)
    with pytest.raises(ConfigError, match="refresh stores"):
        provider._require_code_reuse_support()
    provider.refresh_token_storage = RefreshTokenStorage("redis://localhost:6379/2")
    with pytest.raises(ConfigError, match="database"):
        provider._require_code_reuse_support()
    provider.refresh_token_storage = RefreshTokenStorage(url)
    provider._require_code_reuse_support()
    provider.refresh_token_storage = MagicMock(spec=RefreshTokenStorage)
    with pytest.raises(RuntimeError, match="changed after startup"):
        provider._check_reuse_stores()


@pytest.mark.asyncio
async def test_consumed_code_is_indistinguishable_from_unknown(provider):
    responses = []
    for receipt in (None, _receipt(client_id="other"), _receipt()):
        await _token_provider(provider, _codes(None, receipt=receipt))
        response = await provider._handle_authorization_code(_code_payload(), MagicMock())
        responses.append((response.status, response.body))
    assert responses[0] == responses[1] == responses[2]
    assert responses[0][0] == 400
    assert json.loads(responses[0][1])["error"] == "invalid_grant"


# --- Live cases: real Redis stores, real PostgreSQL owner lock (TASK-340, AC 3, AC 7-8) ------------
# Both variables must be set: OAUTH_TEST_REDIS_URL (isolated Redis) and NAVAUTH_MIGRATIONS_TEST_DSN
# (admin DSN of a disposable PostgreSQL). Without either, every live case skips and is NOT evidence.
ALL_GRANTS = ["authorization_code", "refresh_token", DEVICE_CODE_GRANT]


def _request() -> MagicMock:
    request = MagicMock()
    request.headers = {}
    return request


def _live_client(client_id: str, secret: str | None = None) -> OAuthClient:
    """Public client by default; a secret makes it confidential with the registered grant types."""
    if secret is None:
        return OAuthClient(
            client_id=client_id,
            client_name=client_id,
            client_type="public",
            redirect_uris=[CALLBACK],
            allowed_grant_types=list(ALL_GRANTS),
            enforce_access_gate=False,
        )
    return OAuthClient(
        client_id=client_id,
        client_name=client_id,
        client_type="confidential",
        client_secret=secret,
        redirect_uris=[CALLBACK],
        allowed_grant_types=list(ALL_GRANTS),
        enforce_access_gate=False,
    )


def _live_code(client: OAuthClient, user_id: int, raw_code: str, scope: str = "default offline_access", **changes):
    """Authorization code saved at generation 0 (the absent-row value of oauth_user_generation)."""
    values = {
        "client": client,
        "user_id": user_id,
        "code": raw_code,
        "redirect_uri": CALLBACK,
        "redirect_uri_supplied": True,
        "scope": scope,
        "state": "state",
        "code_challenge": generate_challenge(VERIFIER),
        "code_challenge_method": "S256",
        "generation": 0,
        "expires_at": datetime.now() + timedelta(seconds=90),
    }
    values.update(changes)
    return OauthAuthorizationCode(**values)


def _exchange_payload(client_id: str, raw_code: str, *, verifier: str = VERIFIER, secret: str | None = None) -> dict:
    payload = {"code": raw_code, "client_id": client_id, "redirect_uri": CALLBACK, "code_verifier": verifier}
    if secret is not None:
        payload["client_secret"] = secret
    return payload


async def _register(providers, *clients: OAuthClient) -> None:
    """Each provider has its own client storage; every provider must know every client."""
    for prov in providers:
        for client in clients:
            await prov.client_storage.save_client(client)


async def _issue(provider, codes, client: OAuthClient, user_id: int, scope: str = "default offline_access"):
    """Save one code and exchange it through ``provider``; return (response, issuance_id, raw_code)."""
    raw_code = secrets.token_urlsafe(48)
    await codes.save_code(_live_code(client, user_id, raw_code, scope))
    response = await provider._handle_authorization_code(_exchange_payload(client.client_id, raw_code), _request())
    issuance_id = None
    if response.status == 200:
        receipt = await codes.get_receipt(raw_code)
        issuance_id = receipt.issuance_id
    return response, issuance_id, raw_code


async def _family_jtis(access, issuance_id: str) -> list[str]:
    """Every access-token jti indexed under one issuance (the set revoke_code_family walks)."""
    return list(await access.redis.zrange(_issuance_keys(issuance_id)[2], 0, -1))


async def _family_refreshes(refresh, issuance_id: str) -> list[str]:
    """Every refresh token indexed under one issuance."""
    return list(await refresh.redis.smembers(_issuance_keys(issuance_id)[1]))


async def _all_redis_text(redis) -> str:
    """Concatenate every key and every value of the test database, typed by Redis."""
    chunks: list[str] = []
    async for key in redis.scan_iter(count=500):
        chunks.append(str(key))
        kind = await redis.type(key)
        if kind == "string":
            chunks.append(str(await redis.get(key)))
        elif kind == "hash":
            chunks.append(json.dumps(await redis.hgetall(key), default=str))
        elif kind == "set":
            chunks.append(" ".join(str(item) for item in await redis.smembers(key)))
        elif kind == "zset":
            chunks.append(" ".join(str(item) for item in await redis.zrange(key, 0, -1)))
        elif kind == "list":
            chunks.append(" ".join(str(item) for item in await redis.lrange(key, 0, -1)))
    return "\n".join(chunks)


@pytest_asyncio.fixture
async def live_providers(stores):
    """Two providers sharing Redis and one throwaway database, each with its own pool."""
    asyncdb = pytest.importorskip("asyncdb")
    codes, refresh, access = stores
    device = RedisDeviceCodeStorage(os.environ["OAUTH_TEST_REDIS_URL"])
    try:
        async with throwaway_database() as dsn:
            conn = await asyncpg.connect(dsn)
            try:
                await provision_base_tables(conn)
            finally:
                await conn.close()
            pools = []
            try:
                for _ in range(2):
                    pool = asyncdb.AsyncPool("pg", dsn=dsn)
                    await pool.connect()
                    pools.append(pool)
                await ensure_security_state_tables(pools[0])
                providers = []
                for pool in pools:
                    prov = Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
                    prov.logger = MagicMock()
                    prov.code_storage = codes
                    prov.refresh_token_storage = refresh
                    prov.access_token_storage = access
                    prov._require_code_reuse_support()
                    prov.device_code_storage = device
                    prov.client_storage = MemoryClientStorage()
                    # Real: _user_generation, advisory_user_lock and current_generation (the owner lock).
                    # Stubbed: the identity lookup, session claims, the access gate and the JWT signer.
                    prov._auth_pool = lambda request, _pool=pool: _pool
                    prov._resolve_resource_owner = AsyncMock(return_value=MagicMock(is_active=True))
                    prov._token_session_claims = AsyncMock(return_value={})
                    prov._gate_permits = AsyncMock(return_value=True)
                    prov._idp.create_token = MagicMock(return_value=("tok", None, time.time() + 60, "Bearer"))
                    providers.append(prov)
                yield tuple(providers)
            finally:
                for pool in pools:
                    await pool.close()
    finally:
        await device.redis.aclose()


@pytest.mark.asyncio
async def test_two_providers_race_one_code(live_providers, stores):
    """At most one 200; the loser gets invalid_grant or a retryable 503."""
    codes, _, _ = stores
    first, second = live_providers
    client = _live_client(f"app-{secrets.token_hex(8)}")
    await _register(live_providers, client)
    allowed_losses = {("invalid_grant", 400), ("server_error", 503), ("temporarily_unavailable", 503)}

    for _ in range(20):
        raw_code = secrets.token_urlsafe(48)
        await codes.save_code(_live_code(client, secrets.randbelow(2**30), raw_code))
        barrier = asyncio.Barrier(2)

        async def redeem(prov):
            await barrier.wait()
            return await prov._handle_authorization_code(_exchange_payload(client.client_id, raw_code), _request())

        responses = await asyncio.gather(redeem(first), redeem(second))

        winners = [r for r in responses if r.status == 200]
        losers = [r for r in responses if r.status != 200]
        # Exactly one winner: the owner lock serialises the two exchanges, so zero winners would be a regression.
        assert len(winners) == 1
        assert "access_token" in json.loads(winners[0].body)
        assert len(losers) == 1
        loser = json.loads(losers[0].body)
        assert (loser["error"], losers[0].status) in allowed_losses


@pytest.mark.asyncio
@pytest.mark.parametrize("prefix", ["oauth2:refresh:", "tenant:refresh:"])
async def test_replay_after_rotation_revokes_descendants(live_providers, stores, prefix):
    """Exchange, refresh, replay: both access tokens and the live refresh token stop working."""
    codes, refresh, access = stores
    refresh.prefix = prefix
    first, second = live_providers
    client = _live_client(f"app-{secrets.token_hex(8)}")
    await _register(live_providers, client)
    user_id = secrets.randbelow(2**30)

    response, issuance_id, raw_code = await _issue(first, codes, client, user_id)
    assert response.status == 200
    first_refresh = json.loads(response.body)["refresh_token"]
    rotated = await second._handle_refresh_token(
        {"refresh_token": first_refresh, "client_id": client.client_id}, _request()
    )
    assert rotated.status == 200
    live_refresh = json.loads(rotated.body)["refresh_token"]
    family_jtis = await _family_jtis(access, issuance_id)
    assert len(family_jtis) == 2  # the exchange's token and the rotation's token, both indexed
    assert not any([await access.is_revoked(jti) for jti in family_jtis])

    # A replay without the verifier is not proof: it must revoke nothing.
    unproven = await second._handle_authorization_code(
        _exchange_payload(client.client_id, raw_code, verifier="w" * 50), _request()
    )
    assert unproven.status == 400
    assert json.loads(unproven.body)["error_description"] == "Invalid or expired authorization code."
    assert not any([await access.is_revoked(jti) for jti in family_jtis])
    assert (await refresh.get_token(live_refresh)).revoked is False

    # The same code with its verifier is proof: the whole issuance is revoked.
    proven = await second._handle_authorization_code(_exchange_payload(client.client_id, raw_code), _request())
    assert proven.status == 400
    assert json.loads(proven.body)["error"] == "invalid_grant"
    for jti in family_jtis:
        assert await access.is_revoked(jti) is True
    stored = await refresh.get_token(live_refresh)
    assert stored.revoked is True
    assert stored.revoked_reason == "reuse_detected"


@pytest.mark.asyncio
async def test_other_grants_survive(live_providers, stores):
    """A second issuance of the same user and client, another client, and a device grant keep working."""
    codes, refresh, access = stores
    first, second = live_providers
    client_x = _live_client(f"app-{secrets.token_hex(8)}")
    client_y = _live_client(f"app-{secrets.token_hex(8)}")
    await _register(live_providers, client_x, client_y)
    user_id = secrets.randbelow(2**30)

    replayed, replayed_issuance, replayed_code = await _issue(first, codes, client_x, user_id)
    assert replayed.status == 200
    replayed_refresh = json.loads(replayed.body)["refresh_token"]
    second_issue, second_issuance, _ = await _issue(second, codes, client_x, user_id)
    assert second_issue.status == 200
    second_refresh = json.loads(second_issue.body)["refresh_token"]
    other_client, other_issuance, _ = await _issue(first, codes, client_y, user_id)
    assert other_client.status == 200
    other_refresh = json.loads(other_client.body)["refresh_token"]

    # Device grant: an approved device record whose carrier is an owner-bound device_code auth code.
    carrier_code = secrets.token_urlsafe(48)
    carrier = _live_code(
        client_x,
        user_id,
        carrier_code,
        response_type="device_code",
        redirect_uri="",
        redirect_uri_supplied=False,
        expires_at=datetime.now() + timedelta(minutes=5),
    )
    await codes.save_code(carrier)
    device_code = secrets.token_urlsafe(32)
    await first.device_code_storage.save(
        OauthDeviceCode(
            device_code=device_code,
            user_code="BCDFBCDF",
            client_id=client_x.client_id,
            scopes=["default", "offline_access"],
            status=DeviceCodeStatus.APPROVED,
            user_id=user_id,
            granted_scopes=["default", "offline_access"],
            auth_code=carrier_code,
            code_challenge=generate_challenge(VERIFIER),
            code_challenge_method="S256",
            expires_at=datetime.now() + timedelta(seconds=120),
        )
    )
    device_response = await second._handle_device_code(
        {
            "grant_type": DEVICE_CODE_GRANT,
            "device_code": device_code,
            "client_id": client_x.client_id,
            "code_verifier": VERIFIER,
        },
        _request(),
    )
    assert device_response.status == 200
    assert "access_token" in json.loads(device_response.body)
    # Device carriers keep a private path with no receipt or issuance index (by design); read the minted jti
    # from the signer call, which the unsigned test token echoes unchanged.
    device_jti = second._idp.create_token.call_args.args[0]["jti"]
    assert await access.get(device_jti) is not None

    # Revoking the first code's issuance must not touch the others.
    replay = await second._handle_authorization_code(_exchange_payload(client_x.client_id, replayed_code), _request())
    assert replay.status == 400
    assert json.loads(replay.body)["error"] == "invalid_grant"
    for jti in await _family_jtis(access, replayed_issuance):
        assert await access.is_revoked(jti) is True
    assert (await refresh.get_token(replayed_refresh)).revoked is True

    survivors = [*await _family_jtis(access, second_issuance), *await _family_jtis(access, other_issuance), device_jti]
    assert len(survivors) == 3
    for survivor_jti in survivors:
        assert await access.is_revoked(survivor_jti) is False
    # The second issuance and the other client's grant still refresh.
    kept = await first._handle_refresh_token(
        {"refresh_token": second_refresh, "client_id": client_x.client_id}, _request()
    )
    assert kept.status == 200
    assert "refresh_token" in json.loads(kept.body)
    other = await second._handle_refresh_token(
        {"refresh_token": other_refresh, "client_id": client_y.client_id}, _request()
    )
    assert other.status == 200
    assert "refresh_token" in json.loads(other.body)


@pytest.mark.asyncio
async def test_redis_holds_no_client_or_secret(live_providers, stores):
    """Scan every key of the test database for the canary secret and the raw consumed code."""
    codes, _, _ = stores
    first, _ = live_providers
    canary = f"canary-{secrets.token_urlsafe(32)}"
    client_id = f"app-{secrets.token_hex(8)}"
    await _register(live_providers, _live_client(client_id, secret=canary))
    # The code carries the public shape of the client; the secret lives only in client storage.
    raw_code = secrets.token_urlsafe(48)
    await codes.save_code(_live_code(_live_client(client_id), secrets.randbelow(2**30), raw_code))

    response = await first._handle_authorization_code(_exchange_payload(client_id, raw_code, secret=canary), _request())

    assert response.status == 200
    assert "access_token" in json.loads(response.body)
    dump = await _all_redis_text(codes.redis)
    assert canary not in dump
    assert raw_code not in dump
    assert client_id in dump  # non-vacuous: the scan really read the stored grant state
    assert (await codes.get_receipt(raw_code)).client_id == client_id


@pytest.mark.asyncio
@pytest.mark.parametrize("damage", ["missing_refresh", "missing_jtis", "foreign_jti", "bad_score", "bad_binding"])
async def test_damaged_family_does_not_report_revocation(stores, damage):
    """Reject missing or inconsistent indexes before writing any revocation."""
    codes, refresh, access = stores
    client = _client(f"app-{secrets.token_hex(8)}")
    user_id = secrets.randbelow(2**30)
    issuance = secrets.token_urlsafe(32)
    code = _code(client, user_id, secrets.token_urlsafe(48))
    await codes.save_code(code)
    assert await codes.consume_with_receipt(code.code, code, issuance)
    token = _refresh(client, user_id, issuance, secrets.token_urlsafe(48))
    record = _access(client, user_id, issuance)
    await refresh.save_token(token)
    await access.save_grant_token(record)
    base, refresh_key, jti_key = _issuance_keys(issuance)
    redis = codes.redis
    if damage == "missing_refresh":
        await redis.delete(refresh_key)
    elif damage == "missing_jtis":
        await redis.delete(jti_key)
    elif damage == "bad_score":
        await redis.zadd(jti_key, {str(record.jti): time.time() - 10})
    elif damage == "foreign_jti":
        record.issuance_id = "unrelated"
        await redis.set(f"{access.prefix}{record.jti}", record.model_dump_json(), ex=120)
    else:
        await redis.set(base, "{", ex=120)

    with pytest.raises((RuntimeError, aioredis.RedisError)):
        await access.revoke_code_family(user_id, client.client_id, issuance)
    assert not (await refresh.get_token(token.refresh_token)).revoked
    assert not await access.is_revoked(str(record.jti))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "operation", ["save_token", "save_grant_token", "rotate", "revoke_token", "revoke_code_family"]
)
async def test_false_storage_result_never_returns_credentials(provider, operation):
    code = _auth_code()
    code.scope = "default offline_access"
    replay = operation == "revoke_code_family"
    await _token_provider(provider, _codes(None if replay else code, receipt=_receipt()))
    refresh, access = provider.refresh_token_storage, provider.access_token_storage
    payload = {**_code_payload(), "grant_type": "authorization_code"}
    if operation in ("rotate", "revoke_token"):
        stored = _refresh(_client(CLIENT_UID), 35, "issuance-1", "original")
        refresh.get_token = AsyncMock(return_value=stored)
        refresh.revoke_token = AsyncMock(return_value=operation != "revoke_token")
        refresh.save_token.return_value = operation != "rotate"
        payload = {"client_id": CLIENT_UID, "refresh_token": "original", "grant_type": "refresh_token"}
    elif operation == "save_token":
        refresh.save_token.return_value = False
    else:
        getattr(access, operation).return_value = False

    provider.get_payload = AsyncMock(return_value=payload)
    response = await provider.token_request(MagicMock(method="POST", headers={}))
    body = json.loads(response.body)
    assert response.status == 503
    assert body["error"] == "temporarily_unavailable"
    assert "access_token" not in body and "refresh_token" not in body
    if operation in ("rotate", "revoke_token"):
        getattr(refresh, "save_token" if operation == "rotate" else operation).assert_awaited_once()
    else:
        access.revoke_code_family.assert_awaited_once()
