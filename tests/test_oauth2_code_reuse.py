"""Authorization code reuse: receipt, issuance index and scoped revocation (FEAT-137, AC 7-9)."""

import asyncio
import os
import secrets
from datetime import datetime, timedelta

import pytest
import pytest_asyncio

from navigator_auth.backends.oauth2.code_backend import (
    AccessTokenStorage,
    AuthorizationCodeStorage,
    RefreshTokenStorage,
)
from navigator_auth.backends.oauth2.models import (
    OAuthClient,
    OauthAccessTokenRecord,
    OauthAuthorizationCode,
    OauthRefreshToken,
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

    target_refreshes = [
        _refresh(client, user_id, target_issuance, secrets.token_urlsafe(48)) for _ in range(2)
    ]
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
