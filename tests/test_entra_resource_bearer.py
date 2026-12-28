"""Migration and access controls for verified Entra tenant bindings (FEAT-144)."""

import json
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID

import asyncpg
import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from asyncdb.exceptions import NoDataFound, ProviderError

from navigator_auth.backends.azure import AzureAuth
from navigator_auth.exceptions import InvalidAuth
from navigator_auth.handlers.userattrs import UserIdentityHandler
from navigator_auth.identity import store as store_module
from navigator_auth.identity.crypto import IdentityCipher
from navigator_auth.identity.store import AzureResourceLinkNotFound, IdentityStore
from navigator_auth.identity.types import TokenResponse
from navigator_auth.migrations.catalog import MigrationFile, discover
from navigator_auth.migrations.checks import check_postconditions
from navigator_auth.models import UserIdentity

from tests.unit.identity.conftest import make_backend
from tests.unit.handlers.test_user_identity_handler_access import (
    OTHER_ID,
    _Capture,
    _Row,
    _audit_pdp,
    _handler,
    _patch_sessions,
    _session,
    _wh,
)
from tests.unit.migrations._live import live_admin_dsn, throwaway_database

FILENAME = "011_azure_identity_tenant.sql"
SQL = Path(__file__).resolve().parents[1] / "navigator_auth/migrations/sql/identity" / FILENAME
INDEX = "idx_user_identities_azure_resource"


def test_tenant_column_is_protected():
    """The tenant binding uses the handler's role-independent protection hooks."""
    assert "azure_tenant_id" in UserIdentityHandler.readonly_columns
    assert "azure_tenant_id" in UserIdentityHandler.credential_columns
    assert "azure_tenant_id" not in UserIdentityHandler.public_columns


@pytest.mark.asyncio
async def test_tenant_column_cannot_be_written_by_owner_or_superuser():
    """PUT and PATCH reject the tenant binding before any role-specific branch."""
    owner = _wh()
    with (
        _patch_sessions(_session()),
        patch(
            "navigator.views.ModelView._post_data",
            new=AsyncMock(return_value={"azure_tenant_id": "00000000-0000-0000-0000-000000000001"}),
        ),
        pytest.raises(web.HTTPBadRequest),
    ):
        await owner._post_data()

    pdp, _ = _audit_pdp()
    superuser = _wh(pdp=pdp)
    with _patch_sessions(_session(groups=["superuser"])), pytest.raises(web.HTTPBadRequest):
        await superuser._set_update(
            _Row(OTHER_ID),
            {"azure_tenant_id": "00000000-0000-0000-0000-000000000001"},
        )


@pytest.mark.asyncio
async def test_tenant_column_is_absent_from_rows_and_metadata():
    """Scalar, list and metadata responses do not expose the tenant binding."""
    handler = _handler()
    capture = _Capture()
    row = {
        "identity_id": "abc",
        "user_id": OTHER_ID,
        "email": "e@example.test",
        "azure_tenant_id": "00000000-0000-0000-0000-000000000001",
    }
    with patch("navigator.views.ModelView._model_response", new=capture):
        await handler._model_response(row)
        assert "azure_tenant_id" not in capture.payload
        await handler._model_response([row])
        assert "azure_tenant_id" not in capture.payload[0]

    handler.get_model = UserIdentity
    metadata = json.loads((await handler._get_meta_info(":meta", None)).text)
    assert "azure_tenant_id" not in metadata["properties"]


def _migration() -> MigrationFile:
    """Return the catalog entry of identity 011."""
    return next(file for file in discover(["identity"]) if file.filename == FILENAME)


async def _apply(conn: asyncpg.Connection) -> None:
    """Run 011 and its postcondition in one transaction, as the runner does."""
    async with conn.transaction():
        await conn.execute(SQL.read_text())
        await check_postconditions(conn, _migration())


async def _schema_state(conn: asyncpg.Connection) -> tuple[list[tuple], list[str]]:
    """Return the identity columns and index definitions."""
    columns = await conn.fetch(
        "SELECT attname, atttypid::regtype::text AS type, attnotnull FROM pg_attribute "
        "WHERE attrelid = 'auth.user_identities'::regclass AND attnum > 0 AND NOT attisdropped ORDER BY attnum"
    )
    indexes = await conn.fetch(
        "SELECT indexdef FROM pg_indexes "
        "WHERE schemaname = 'auth' AND tablename = 'user_identities' ORDER BY indexname"
    )
    return [tuple(row) for row in columns], [row["indexdef"] for row in indexes]


@pytest.mark.asyncio
async def test_resource_migrations_011_live():
    """Legacy rows survive unbound and a second migration run is a no-op."""
    live_admin_dsn()
    async with throwaway_database() as dsn:
        conn = await asyncpg.connect(dsn)
        try:
            await conn.execute("CREATE SCHEMA auth")
            await conn.execute(
                "CREATE TABLE auth.user_identities ("
                "identity_id uuid PRIMARY KEY, user_id integer NOT NULL, "
                "auth_provider varchar(255), provider_user_id varchar(255))"
            )
            identity_id = UUID("00000000-0000-0000-0000-000000000001")
            await conn.execute(
                "INSERT INTO auth.user_identities "
                "(identity_id, user_id, auth_provider, provider_user_id) VALUES ($1, $2, $3, $4)",
                identity_id,
                7,
                "azure",
                "legacy-object-id",
            )

            await _apply(conn)
            applied = await _schema_state(conn)
            assert ("azure_tenant_id", "uuid", False) in applied[0]
            assert any(INDEX in definition for definition in applied[1])
            legacy = await conn.fetchrow(
                "SELECT identity_id::text, user_id, auth_provider, provider_user_id, azure_tenant_id "
                "FROM auth.user_identities WHERE identity_id = $1",
                identity_id,
            )
            assert tuple(legacy) == (str(identity_id), 7, "azure", "legacy-object-id", None)

            await _apply(conn)
            assert await _schema_state(conn) == applied
            assert await conn.fetchval("SELECT count(*) FROM auth.user_identities") == 1
        finally:
            await conn.close()


TID, OID = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
OTHER_TID = "33333333-3333-3333-3333-333333333333"
EVIDENCE = (UUID(TID), UUID(OID))


def _pool(conn):
    """Fake asyncdb pool handing out ``conn``."""
    context = MagicMock()
    context.__aenter__ = AsyncMock(return_value=conn)
    context.__aexit__ = AsyncMock(return_value=False)

    async def _acquire():
        return context

    pool = MagicMock()
    pool.acquire = MagicMock(side_effect=lambda: _acquire())
    return pool


def _identity_store(conn=None) -> IdentityStore:
    return IdentityStore(_pool(conn or AsyncMock()), cipher=IdentityCipher(master_keys={1: bytes(32)}))


@pytest.fixture
def memory_store(monkeypatch):
    """IdentityStore over in-memory rows."""
    # the store assigns this class-level slot; restore it after the test
    monkeypatch.setattr(UserIdentity.Meta, "connection", UserIdentity.Meta.connection)
    rows: list[UserIdentity] = []

    def matching(criteria):
        return [row for row in rows if all(getattr(row, key, None) == value for key, value in criteria.items())]

    async def get_row(**criteria):
        found = matching(criteria)
        if not found:
            raise NoDataFound("missing")
        return found[0]

    async def filter_rows(connection, **criteria):
        return matching(criteria)

    async def update_row(connection, identity_id, provider_user_id, changes, **kwargs):
        for row in matching({"identity_id": identity_id, "provider_user_id": provider_user_id}):
            for column, value in changes.items():
                setattr(row, column, value)
            return True
        return False

    async def insert_row(identity):
        identity.identity_id = UUID(int=len(rows) + 1)
        rows.append(identity)
        return identity

    async def delete_row(identity):
        rows.remove(identity)

    monkeypatch.setattr(store_module, "_filter_identities", filter_rows)
    monkeypatch.setattr(store_module, "_update_identity_row", update_row)
    monkeypatch.setattr(UserIdentity, "get", get_row)
    monkeypatch.setattr(UserIdentity, "insert", insert_row)
    monkeypatch.setattr(UserIdentity, "delete", delete_row)
    store = _identity_store()

    @asynccontextmanager
    async def no_lock(*args, **kwargs):
        yield

    monkeypatch.setattr(store, "refresh_lock", no_lock)
    return store, rows


def _grant(evidence=None, account=OID) -> TokenResponse:
    return TokenResponse(
        access_token="access", refresh_token="refresh", provider_user_id=account, verified_tenant=evidence
    )


def test_tenant_evidence_requires_matching_profile():
    assert AzureAuth._tenant_evidence({"tid": TID, "oid": OID}, {"id": OID}) == EVIDENCE
    assert AzureAuth._tenant_evidence({"tid": TID, "oid": OID}, {"id": TID}) is None
    assert AzureAuth._tenant_evidence({"tid": "common", "oid": OID}, {"id": OID}) is None
    assert AzureAuth._tenant_evidence({"tid": TID.replace("-", ""), "oid": OID}, {"id": OID}) is None
    assert AzureAuth._tenant_evidence({"tid": TID, "oid": OID}, {"userPrincipalName": OID}) is None
    assert AzureAuth._tenant_evidence(None, {"id": OID}) is None
    token = _grant(EVIDENCE)
    assert "verified_tenant" not in repr(token)
    assert TID not in repr(token)
    assert TID not in json.dumps(token.credential())
    assert token.raw == {}


@pytest.mark.asyncio
async def test_entra_binding_lifecycle(memory_store):
    """Only verified evidence binds; unproven saves never create, move or keep a stale binding."""
    store, rows = memory_store

    # unproven captures and foreign evidence create no binding
    await store.save_linked_identity(1, "azure", _grant())
    await store.save_linked_identity(2, "azure", _grant(EVIDENCE, account=OTHER_TID))
    await store.save_linked_identity(3, "github", _grant(EVIDENCE))
    assert [row.azure_tenant_id for row in rows] == [None, None, None]
    rows.clear()

    # verified sign-in or link binds; a later unproven save of the same account keeps it
    row = await store.save_linked_identity(1, "azure", _grant(EVIDENCE))
    assert row.azure_tenant_id == UUID(TID)
    await store.save_linked_identity(1, "azure", _grant(), {"id": OTHER_TID, "tid": OTHER_TID})
    await store.save_linked_identity(1, "azure", _grant((UUID(OTHER_TID), UUID(OTHER_TID))))
    assert row.azure_tenant_id == UUID(TID)
    assert TID not in json.dumps(row.auth_data)

    # the same external account on another user does not receive the binding
    other = await store.save_linked_identity(2, "azure", _grant())
    assert other.azure_tenant_id is None
    assert row.azure_tenant_id == UUID(TID)

    # conversion to a delegated grant clears it
    row.enabled = False
    await store.save_delegated_grant(1, "azure", _grant(EVIDENCE), metadata={})
    assert row.azure_tenant_id is None

    # re-linking a disconnected grant without evidence stays unbound
    row.enabled = False
    row.azure_tenant_id = UUID(TID)
    await store.save_linked_identity(1, "azure", _grant())
    assert row.azure_tenant_id is None

    # unlink removes the binding with the row; a new row starts unbound
    await store.save_linked_identity(1, "azure", _grant(EVIDENCE))
    assert await store.delete(1, row.identity_id) is True
    relinked = await store.save_linked_identity(1, "azure", _grant())
    assert relinked.azure_tenant_id is None


@pytest.mark.asyncio
async def test_entra_binding_cleared_on_account_replacement(monkeypatch):
    """A row whose account changes loses its binding unless the new one is proven."""
    # the store assigns this class-level slot; restore it after the test
    monkeypatch.setattr(UserIdentity.Meta, "connection", UserIdentity.Meta.connection)
    existing = UserIdentity(identity_id=UUID(int=1), user_id=1, auth_provider="azure", provider_user_id=OTHER_TID)
    existing.azure_tenant_id = UUID(TID)
    update = AsyncMock(return_value=True)
    monkeypatch.setattr(UserIdentity, "get", AsyncMock(return_value=existing))
    monkeypatch.setattr(store_module, "_update_identity_row", update)
    await _identity_store().save_linked_identity(1, "azure", _grant())
    assert update.await_args.args[3]["azure_tenant_id"] is None


@pytest.mark.asyncio
@pytest.mark.parametrize("evidence_matches", [True, False])
async def test_entra_link_flow_evidence(evidence_matches):
    """Explicit link produces evidence only from validated claims and a matching Graph id."""
    backend = make_backend(AzureAuth)
    result = {"access_token": "access", "id_token": "id.jwt"}
    app = MagicMock()
    app.acquire_token_by_auth_code_flow = MagicMock(return_value=result)
    backend.get_msal_app = MagicMock(return_value=app)
    backend._verify_id_token = AsyncMock(return_value={"tid": TID, "oid": OID})
    backend.get_identity_userinfo = AsyncMock(return_value={"id": OID if evidence_matches else OTHER_TID})
    request = make_mocked_request("GET", "/cb?code=c&state=s")
    token = await backend.exchange_code_for_tokens(request, {"extra": {"msal_flow": {}}})
    assert token.verified_tenant == (EVIDENCE if evidence_matches else None)

    backend._verify_id_token = AsyncMock(side_effect=InvalidAuth("bad_signature"))
    backend.get_identity_userinfo.reset_mock()
    token = await backend.exchange_code_for_tokens(request, {"extra": {"msal_flow": {}}})
    assert token.verified_tenant is None
    backend.get_identity_userinfo.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("profile_id, expected", [(OID, EVIDENCE), (OTHER_TID, None)])
async def test_entra_login_callback_evidence(profile_id, expected):
    """The login callback hands the capture path evidence from its own id_token."""
    backend = make_backend(AzureAuth)
    app = MagicMock()
    app.acquire_token_by_auth_code_flow = MagicMock(
        return_value={"access_token": "access", "token_type": "Bearer", "id_token": "id.jwt", "expires_in": 3600}
    )
    backend.get_msal_app = MagicMock(return_value=app)
    backend.userinfo_uri = "https://graph.microsoft.com/v1.0/me"
    backend._claim_login = AsyncMock(return_value={"state": "s"})
    backend._bind_device_resume = AsyncMock()
    backend._finish_device_resume = AsyncMock(return_value=None)
    backend.get = AsyncMock(return_value={"id": profile_id, "userPrincipalName": "u@example.test"})
    backend.build_user_info = MagicMock(return_value=({}, "u"))
    backend.validate_user_info = AsyncMock(return_value={"token": "NAV"})
    backend.capture_login_credential = AsyncMock()
    backend.home_redirect = MagicMock(return_value="HOME")
    backend._verify_id_token = AsyncMock(return_value={"tid": TID, "oid": OID})
    assert await backend.auth_callback(make_mocked_request("GET", "/cb?code=c&state=s")) == "HOME"
    backend._verify_id_token.assert_awaited_once_with("id.jwt")
    assert backend.capture_login_credential.await_args.args[1].verified_tenant == expected


def _link_row(user_id=7, enabled=True, auth_data=None):
    return {"user_id": user_id, "enabled": enabled, "auth_data": auth_data or {}}


@pytest.mark.asyncio
async def test_entra_subject_mapping():
    """Only one enabled, non-grant, tenant-bound row resolves; no secrets are read."""
    conn = AsyncMock()
    conn.fetch_all = AsyncMock(return_value=[_link_row()])
    store = _identity_store(conn)
    store._cipher = MagicMock()
    assert await store.resolve_azure_resource_user(*EVIDENCE) == 7
    sql, *params = conn.fetch_all.await_args.args
    assert params == ["azure", UUID(TID), OID]
    assert "auth_provider = $1 AND azure_tenant_id = $2 AND provider_user_id = $3 LIMIT 2" in sql
    for column in ("access_token", "refresh_token", "id_token", "*"):
        assert column not in sql

    refused = [
        None,  # missing, unbound, wrong tenant and UPN-only rows never match the predicate
        [],
        [_link_row(), _link_row(user_id=8)],
        [_link_row(), _link_row(user_id=8, enabled=False)],
        [_link_row(enabled=False)],
        [_link_row(enabled=None)],
        [_link_row(auth_data={"delegated_grant": True})],
        [_link_row(auth_data='{"delegated_grant": true}')],
    ]
    for rows in refused:
        conn.fetch_all.return_value = rows
        with pytest.raises(AzureResourceLinkNotFound):
            await store.resolve_azure_resource_user(*EVIDENCE)
    assert not store._cipher.method_calls

    conn.fetch_all.side_effect = ProviderError("database down")
    with pytest.raises(ProviderError) as error:
        await store.resolve_azure_resource_user(*EVIDENCE)
    assert not isinstance(error.value, AzureResourceLinkNotFound)
