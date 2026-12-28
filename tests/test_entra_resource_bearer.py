"""Migration and access controls for verified Entra tenant bindings (FEAT-144)."""

import json
from pathlib import Path
from unittest.mock import AsyncMock, patch
from uuid import UUID

import asyncpg
import pytest
from aiohttp import web

from navigator_auth.handlers.userattrs import UserIdentityHandler
from navigator_auth.migrations.catalog import MigrationFile, discover
from navigator_auth.migrations.checks import check_postconditions
from navigator_auth.models import UserIdentity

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
