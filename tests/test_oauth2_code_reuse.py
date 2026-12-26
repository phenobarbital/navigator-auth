"""Authorization code reuse: receipt, issuance index and scoped revocation (FEAT-137, AC 7-9)."""

import asyncio
import json
import os
import secrets
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
import redis.asyncio as aioredis

from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.backends.oauth2.code_backend import (
    AccessTokenStorage,
    AuthorizationCodeStorage,
    RefreshTokenStorage,
)
from navigator_auth.backends.oauth2.models import (
    OAuthClient,
    OauthAccessTokenRecord,
    OauthAuthorizationCode,
    OauthCodeReceipt,
    OauthRefreshToken,
)
from navigator_auth.backends.oauth2.pkce import generate_challenge
from navigator_auth.exceptions import ConfigError
from tests.test_oauth2_unknown_resource_owner import (
    CLIENT_UID,
    REDIRECT_URI,
    VERIFIER,
    _auth_code,
    _code_payload,
    _grant_provider,
)

CALLBACK = "https://app.example/cb"


@pytest_asyncio.fixture
async def stores():
    """Real storages on an isolated Redis (same variable as test_oauth2_compliance_review.py)."""
    url = os.environ.get("OAUTH_TEST_REDIS_URL")
    if not url:
        pytest.skip("Set OAUTH_TEST_REDIS_URL to an isolated test Redis")
    items = AuthorizationCodeStorage(url), RefreshTokenStorage(url), AccessTokenStorage(url)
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
    [("code_storage", "consume_with_receipt"), ("access_token_storage", "revoke_code_family")],
)
def test_startup_refuses_incomplete_stores(provider, store, missing):
    """_require_code_reuse_support raises ConfigError naming the missing method."""
    provider.code_storage = MagicMock(spec=["get_receipt", "consume_with_receipt"])
    provider.access_token_storage = MagicMock(spec=["save_grant_token", "revoke_code_family"])
    provider._require_code_reuse_support()
    delattr(getattr(provider, store), missing)

    with pytest.raises(ConfigError, match=missing):
        provider._require_code_reuse_support()
