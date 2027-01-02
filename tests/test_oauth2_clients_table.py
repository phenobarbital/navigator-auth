"""Exercise tenant-owned registrations without a shared database."""

import json
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from asyncdb.exceptions import NoDataFound

from navigator_auth.backends.oauth2 import client_backend
from navigator_auth.backends.oauth2 import backend
from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.backends.oauth2.client_backend import MemoryClientStorage, PostgresClientStorage, RedisClientStorage
from navigator_auth.backends.oauth2.models import OAuthClient


def _client(client_id: str, *, tenant_id: int | None, client_pk: int | None = None) -> OAuthClient:
    """Build a confidential client with a distinct registration identity."""
    return OAuthClient(
        client_id=client_id,
        client_pk=client_pk,
        tenant_id=tenant_id,
        client_name=client_id,
        client_secret=f"secret-{client_id}",
        client_type="confidential",
        default_scopes=[client_id],
        allowed_grant_types=["client_credentials"],
    )


def _row(
    client_uid: str,
    *,
    oauth_client_id: int,
    tenant_id: int,
    is_active: bool = True,
    scope: str | None = None,
) -> MagicMock:
    """Build one database row with intentionally different IDs."""
    row = MagicMock()
    data = {
        "oauth_client_id": oauth_client_id,
        "client_uid": client_uid,
        "client_id": tenant_id,
        "client_name": client_uid,
        "client_secret": f"secret-{client_uid}",
        "client_type": "confidential",
        "default_scopes": [scope or client_uid],
        "allowed_grant_types": ["client_credentials"],
        "is_active": is_active,
    }
    row.to_dict.side_effect = lambda: dict(data)
    return row


def _pool(conn: MagicMock) -> MagicMock:
    """Return a pool matching ``async with await db.acquire()``."""
    context = MagicMock()
    context.__aenter__ = AsyncMock(return_value=conn)
    context.__aexit__ = AsyncMock(return_value=False)
    pool = MagicMock()
    pool.acquire = AsyncMock(return_value=context)
    return pool


@pytest.mark.asyncio
async def test_get_client_maps_columns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Distinguish uid, PK and owning tenant."""
    model = MagicMock()
    model.Meta = MagicMock()
    model.get = AsyncMock(return_value=_row("uid-one", oauth_client_id=101, tenant_id=1))
    model.return_value.insert = AsyncMock()
    monkeypatch.setattr(client_backend, "ClientModel", model)
    storage = PostgresClientStorage()

    found = await storage._get_client_db("uid-one")

    assert found is not None
    assert found.client_id == "uid-one"
    assert found.client_pk == 101
    assert found.tenant_id == 1

    model.get.reset_mock()
    model.get.side_effect = NoDataFound
    first = _client("uid-one", tenant_id=1, client_pk=101)
    second = _client("uid-two", tenant_id=1)

    assert await storage._save_client_db(first) is True
    assert await storage._save_client_db(second) is True
    assert model.get.await_args_list[0].kwargs == {"client_uid": "uid-one"}
    assert model.get.await_args_list[1].kwargs == {"oauth_client_id": 101}
    assert model.get.await_args_list[2].kwargs == {"client_uid": "uid-two"}

    first_insert = model.call_args_list[0].kwargs
    second_insert = model.call_args_list[1].kwargs
    assert first_insert["client_id"] == second_insert["client_id"] == 1
    assert first_insert["oauth_client_id"] == 101
    assert "oauth_client_id" not in second_insert
    assert first_insert["client_uid"] == "uid-one"
    assert second_insert["client_uid"] == "uid-two"


@pytest.mark.asyncio
async def test_get_client_inactive_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    """Treat inactive as absent but preserve service failures."""
    model = MagicMock()
    model.get = AsyncMock(return_value=_row("disabled", oauth_client_id=11, tenant_id=1, is_active=False))
    monkeypatch.setattr(client_backend, "ClientModel", model)
    storage = PostgresClientStorage()

    assert await storage._get_client_db("disabled") is None

    model.get.side_effect = NoDataFound
    assert await storage._get_client_db("missing") is None

    model.get.side_effect = ConnectionError("database unavailable")
    with pytest.raises(web.HTTPServiceUnavailable):
        await storage._get_client_db("broken")


@pytest.mark.asyncio
async def test_save_client_without_tenant_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reject before any lookup or insert."""
    model = MagicMock()
    model.get = AsyncMock()
    logger = MagicMock()
    monkeypatch.setattr(client_backend, "ClientModel", model)
    monkeypatch.setattr(client_backend.logging, "error", logger)
    client = _client("missing-tenant", tenant_id=None)

    assert await PostgresClientStorage()._save_client_db(client) is False
    model.get.assert_not_awaited()
    model.assert_not_called()
    logger.assert_called_once_with("Cannot save OAuth2 registration without tenant_id")
    assert client.client_secret not in str(logger.call_args)


@pytest.mark.asyncio
async def test_reaper_targets_oauth_clients() -> None:
    """Inspect executed SQL and bound TTL through a fake pool."""
    conn = MagicMock()
    conn.fetch_all = AsyncMock(
        return_value=[
            {"client_uid": "one", "client_id": 1, "age_seconds": 91},
            {"client_uid": "two", "client_id": 2, "age_seconds": 120},
        ]
    )
    request = MagicMock()
    request.app = {"authdb": _pool(conn)}
    on_removed = AsyncMock()

    removed = await PostgresClientStorage().reap_unused_dcr_clients(90, request=request, on_removed=on_removed)

    assert removed == 2
    assert [call.args for call in on_removed.await_args_list] == [("one", 1, 91), ("two", 2, 120)]
    sql, ttl = conn.fetch_all.await_args.args
    assert 'DELETE FROM "auth"."oauth_clients" c' in sql
    assert "WHERE t.client_id = c.oauth_client_id" in sql
    assert "WHERE g.client_id = c.client_uid" in sql
    assert "DELETE FROM auth.clients c" not in sql
    assert "RETURNING c.client_uid, c.client_id" in sql
    assert ttl == "90"


@pytest.mark.asyncio
async def test_registration_audit_only_after_save(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(backend, "OAUTH_DCR_POLICY", "open")
    monkeypatch.setattr(backend, "OAUTH_DCR_RATE_LIMIT", "")
    monkeypatch.setattr(backend, "OAUTH_DCR_DEFAULT_CLIENT_ID", 42)
    monkeypatch.setattr(backend, "OAUTH_DCR_DEFAULT_SCOPES", ["default"])
    monkeypatch.setattr(backend, "OAUTH_DCR_ALLOWED_SCOPES", ["default"])
    monkeypatch.setattr(backend, "OAUTH_SCOPES", {})
    monkeypatch.setattr(backend, "OAUTH_AUDIT_FINGERPRINT_KEY", "audit-test-key")
    provider = Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
    provider.client_storage = MagicMock()
    provider.client_storage.save_client = AsyncMock(return_value=True)
    owner = MagicMock()
    owner.audit_oauth = AsyncMock()
    request = MagicMock()
    request.app = {"auth": owner}
    request.json = AsyncMock(
        return_value={
            "redirect_uris": ["https://client.example/cb?secret=canary"],
            "tenant_id": 999,
            "resources": ["https://untrusted.example"],
        }
    )

    assert (await provider.register(request)).status == 201
    client = provider.client_storage.save_client.await_args.args[0]
    assert client.tenant_id == 42
    event = owner.audit_oauth.await_args.args[1]
    assert event.tenant_id == 42
    assert event.event == "oauth.client.registered"
    assert dict(event.fields)["client_uid"] == client.client_id
    assert "canary" not in str(event)
    owner.audit_oauth.side_effect = RuntimeError("sensitive driver detail")
    assert (await provider.register(request)).status == 201
    provider.client_storage.save_client.return_value = False
    assert (await provider.register(request)).status == 500
    assert owner.audit_oauth.await_count == 2


@pytest.mark.asyncio
async def test_scheduled_memory_reaper_audits_confirmed_removal() -> None:
    provider = Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
    provider.client_storage = MemoryClientStorage()
    provider.access_token_storage = MagicMock()
    provider.access_token_storage.list_by_client = AsyncMock(return_value=[])
    owner = MagicMock()
    owner.audit_oauth = AsyncMock()
    provider._app = {"auth": owner}
    client = _client("old-client", tenant_id=7)
    client.registration_source = "dcr"
    client.created_at = datetime.now() - timedelta(days=3650)
    await provider.client_storage.save_client(client)

    assert await provider.reap_unused_dcr_clients() == 1
    assert await provider.reap_unused_dcr_clients() == 0
    event = owner.audit_oauth.await_args.args[1]
    assert owner.audit_oauth.await_count == 1
    assert event.tenant_id == 7
    assert event.event == "oauth.client.reaped"
    assert dict(event.fields)["client_uid"] == "old-client"
    assert dict(event.fields)["age_seconds"] > 0


@pytest.mark.asyncio
async def test_scheduled_postgres_reaper_uses_application_database() -> None:
    provider = Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
    provider.client_storage = PostgresClientStorage()
    conn = MagicMock()
    conn.fetch_all = AsyncMock(
        return_value=[
            {"client_uid": "deleted", "client_id": 9, "age_seconds": 100},
        ]
    )
    owner = MagicMock()
    owner.audit_oauth = AsyncMock()
    provider._app = {"auth": owner, "authdb": _pool(conn)}

    assert await provider.reap_unused_dcr_clients() == 1
    event = owner.audit_oauth.await_args.args[1]
    assert event.tenant_id == 9
    assert dict(event.fields)["client_uid"] == "deleted"


@pytest.mark.asyncio
async def test_redis_reaper_counts_only_confirmed_deletes() -> None:
    client = _client("old-client", tenant_id=7)
    client.registration_source = "dcr"
    client.created_at = datetime.now() - timedelta(days=30)
    redis = MagicMock()

    async def keys(**kwargs):
        yield "oauth2:client:old-client"

    redis.scan_iter = keys
    redis.get = AsyncMock(return_value=client.model_dump_json())
    redis.delete = AsyncMock(return_value=0)
    storage = RedisClientStorage.__new__(RedisClientStorage)
    storage.redis = redis
    on_removed = AsyncMock()
    assert await storage.reap_unused_dcr_clients(60, on_removed=on_removed) == 0
    on_removed.assert_not_awaited()
    redis.delete.return_value = 1
    assert await storage.reap_unused_dcr_clients(60, on_removed=on_removed) == 1
    assert on_removed.await_args.args[:2] == ("old-client", 7)


@pytest.mark.asyncio
async def test_two_clients_one_tenant_different_scopes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify both directions through the provider token endpoint."""
    rows = {
        "scope-one": _row("scope-one", oauth_client_id=21, tenant_id=1, scope="read"),
        "scope-two": _row("scope-two", oauth_client_id=22, tenant_id=1, scope="write"),
        "inactive": _row("inactive", oauth_client_id=23, tenant_id=1, is_active=False),
    }

    async def get_registration(**kwargs):
        return rows.get(kwargs.get("client_uid"))

    model = MagicMock()
    model.Meta = MagicMock()
    model.get = AsyncMock(side_effect=get_registration)
    monkeypatch.setattr(client_backend, "ClientModel", model)

    conn = MagicMock()
    pool = _pool(conn)
    provider = Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
    provider.client_storage = PostgresClientStorage()
    provider._idp.create_token = MagicMock(return_value=("TOKEN", None, 4102444800, "Bearer"))

    async def token(payload: dict) -> tuple[int, dict]:
        request = MagicMock()
        request.method = "POST"
        request.headers = {"Content-Type": "application/x-www-form-urlencoded"}
        request.app = {"authdb": pool}
        provider.get_payload = AsyncMock(return_value=payload)
        response = await provider.token_request(request)
        return response.status, json.loads(response.body)

    status, body = await token(
        {
            "grant_type": "client_credentials",
            "client_id": "scope-one",
            "client_secret": "secret-scope-one",
            "scope": "read",
        }
    )
    assert status == 200
    assert body["scope"] == "read"

    status, body = await token(
        {
            "grant_type": "client_credentials",
            "client_id": "scope-two",
            "client_secret": "secret-scope-two",
            "scope": "write",
        }
    )
    assert status == 200
    assert body["scope"] == "write"

    status, body = await token(
        {
            "grant_type": "client_credentials",
            "client_id": "scope-one",
            "client_secret": "secret-scope-one",
            "scope": "write",
        }
    )
    assert status == 400
    assert body["error"] == "invalid_scope"

    status, body = await token(
        {
            "grant_type": "client_credentials",
            "client_id": "inactive",
            "client_secret": "secret-inactive",
            "scope": "inactive",
        }
    )
    assert status == 400
    assert body["error"] == "invalid_client"
