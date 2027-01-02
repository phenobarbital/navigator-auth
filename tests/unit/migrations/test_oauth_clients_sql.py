"""Verify the managed cutover on disposable databases."""

import re

import asyncpg
import pytest

from navigator_auth.conf import AUTH_DB_SCHEMA, AUTH_USERS_TABLE
from navigator_auth.migrations.catalog import render_sql, set_dir, set_filenames
from navigator_auth.migrations.checks import qualified
from navigator_auth.migrations.runner import get_status, upgrade

from ._live import provision_base_tables, runtime_role, throwaway_database

SQL_PATH = set_dir("oauth2") / "002_oauth_clients.sql"
RESOURCES_SQL_PATH = SQL_PATH.with_name("003_oauth_resources.sql")
AFTER_001 = (SQL_PATH.name, RESOURCES_SQL_PATH.name)
SOURCE_TABLES = (
    "oauth_refresh_tokens",
    "oauth_access_tokens",
    "oauth_device_codes",
    "client_access",
)
DROPPED_COLUMNS = (
    "client_secret",
    "client_type",
    "redirect_uris",
    "default_scopes",
    "allowed_grant_types",
    "token_endpoint_auth_method",
    "registration_source",
    "enforce_access_gate",
    "user_id",
    "expiration_date",
    "policy_uri",
    "client_logo_uri",
)


def test_002_is_discovered_after_001() -> None:
    """Check ordered discovery."""
    assert set_filenames("oauth2")[-3:] == ("001_oauth2_schema.sql", *AFTER_001)


def test_002_has_no_literal_schema_and_no_cascade() -> None:
    """Allow cascading FK actions only."""
    sql = SQL_PATH.read_text(encoding="utf-8")
    rendered = render_sql(sql)

    assert "{schema}" in sql
    assert "{users_table}" in sql
    assert not re.search(r"\bauth\.", sql)
    assert "DROP COLUMN IF EXISTS" in sql
    assert not re.search(r"DROP\s+(?:TABLE|COLUMN|INDEX)\b[^;]*\bCASCADE\b", sql, re.IGNORECASE)
    assert not re.search(r"DELETE\s+FROM\b[^;]*\bCASCADE\b", sql, re.IGNORECASE)
    assert not re.search(r"TRUNCATE(?:\s+TABLE)?\b[^;]*\bCASCADE\b", sql, re.IGNORECASE)
    assert rendered.count(f"{AUTH_DB_SCHEMA}.oauth_clients") >= 1
    assert AUTH_USERS_TABLE in rendered
    assert all(f"'{table}'" in sql for table in SOURCE_TABLES)
    assert "dependent_table || '_oauth_client_fkey'" in sql


async def _apply_001_only(conn: asyncpg.Connection, role: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Apply 001 through the runner while 002 is temporarily undiscoverable."""
    runner_globals = upgrade.__globals__
    discover = runner_globals["discover"]
    first_file = tuple(file for file in discover(["oauth2"]) if file.filename == "001_oauth2_schema.sql")
    monkeypatch.setitem(runner_globals, "discover", lambda _sets=None: first_file)
    report = await upgrade(conn, sets=["oauth2"], runtime_role=role, fail_fast=True)
    assert [result.file.filename for result in report.applied] == ["001_oauth2_schema.sql"]
    assert not report.failed
    monkeypatch.setitem(runner_globals, "discover", discover)


async def _upgrade_from_001(conn: asyncpg.Connection, role: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Seed a real 001 database, then apply the complete OAuth2 catalog."""
    await _apply_001_only(conn, role, monkeypatch)
    report = await upgrade(conn, sets=["oauth2"], runtime_role=role, fail_fast=True)
    assert tuple(result.file.filename for result in report.applied) == AFTER_001
    assert not report.failed


@pytest.mark.asyncio
async def test_002_live_final_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify all columns, indexes, key endpoints and nullability."""
    async with throwaway_database() as dsn:
        admin_conn = await asyncpg.connect(dsn)
        try:
            await provision_base_tables(admin_conn)
            async with runtime_role(admin_conn) as (role, _password):
                await _apply_001_only(admin_conn, role, monkeypatch)
                statuses = await get_status(admin_conn, sets=["oauth2"])
                assert [(status.file.filename, status.state.value) for status in statuses] == [
                    ("001_oauth2_schema.sql", "applied"),
                    ("002_oauth_clients.sql", "pending"),
                    ("003_oauth_resources.sql", "pending"),
                ]
                report = await upgrade(admin_conn, sets=["oauth2"], runtime_role=role, fail_fast=True)
                assert tuple(result.file.filename for result in report.applied) == AFTER_001
                assert not report.failed

                columns = await admin_conn.fetch(
                    "SELECT column_name, is_nullable FROM information_schema.columns "
                    "WHERE table_schema = $1 AND table_name = 'oauth_clients'",
                    AUTH_DB_SCHEMA,
                )
                by_name = {column["column_name"]: column["is_nullable"] for column in columns}
                assert {"oauth_client_id", "client_uid", "client_id", "client_name"} <= by_name.keys()
                assert by_name["client_uid"] == "NO"
                assert by_name["client_id"] == "NO"
                assert by_name["client_name"] == "NO"
                indexes = await admin_conn.fetch(
                    "SELECT indexname FROM pg_indexes WHERE schemaname = $1 " "AND tablename = 'oauth_clients'",
                    AUTH_DB_SCHEMA,
                )
                assert {"idx_oauth_clients_client", "idx_oauth_clients_registration_source"} <= {
                    index["indexname"] for index in indexes
                }
                for table in SOURCE_TABLES:
                    target = await admin_conn.fetchval(
                        "SELECT EXISTS (SELECT 1 FROM pg_constraint c "
                        "JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey) "
                        "WHERE c.conrelid = to_regclass($1) AND c.contype = 'f' "
                        "AND c.confrelid = to_regclass($2) AND a.attname = 'client_id')",
                        qualified(AUTH_DB_SCHEMA, table),
                        qualified(AUTH_DB_SCHEMA, "oauth_clients"),
                    )
                    assert target
                names = {
                    row["column_name"]
                    for row in await admin_conn.fetch(
                        "SELECT column_name FROM information_schema.columns "
                        "WHERE table_schema = $1 AND table_name = 'clients'",
                        AUTH_DB_SCHEMA,
                    )
                }
                assert not names.intersection(DROPPED_COLUMNS)
                assert {
                    "client_id",
                    "client_uid",
                    "client",
                    "client_name",
                    "is_active",
                    "created_at",
                    "updated_at",
                } <= names
        finally:
            await admin_conn.close()


@pytest.mark.asyncio
async def test_002_live_purges_and_deletes_dcr_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    """Retain a static tenant while clearing all five dependent tables."""
    async with throwaway_database() as dsn:
        admin_conn = await asyncpg.connect(dsn)
        try:
            await provision_base_tables(admin_conn)
            async with runtime_role(admin_conn) as (role, _password):
                await _apply_001_only(admin_conn, role, monkeypatch)
                static_id = await admin_conn.fetchval(
                    "INSERT INTO auth.clients (client, client_name, client_uid, registration_source) "
                    "VALUES ('static', 'Static', 'static-uid', 'static') RETURNING client_id"
                )
                dcr_id = await admin_conn.fetchval(
                    "INSERT INTO auth.clients (client, client_name, client_uid, registration_source) "
                    "VALUES ('dcr', 'DCR', 'dcr-uid', 'dcr') RETURNING client_id"
                )
                user_id = await admin_conn.fetchval(
                    "INSERT INTO auth.users (username) VALUES ('owner') RETURNING user_id"
                )
                await admin_conn.execute(
                    "INSERT INTO auth.oauth_refresh_tokens "
                    "(refresh_token, client_id, user_id, expires_at, absolute_expires_at) "
                    "VALUES ('refresh', $1, $2, NOW(), NOW())",
                    static_id,
                    user_id,
                )
                await admin_conn.execute(
                    "INSERT INTO auth.oauth_access_tokens (jti, client_id, expires_at) "
                    "VALUES (gen_random_uuid(), $1, NOW())",
                    static_id,
                )
                await admin_conn.execute(
                    "INSERT INTO auth.oauth_device_codes (device_code, user_code, client_id, expires_at) "
                    "VALUES ('device', 'user-code', $1, NOW())",
                    static_id,
                )
                await admin_conn.execute(
                    "INSERT INTO auth.oauth_grants (user_id, client_id) VALUES ($1, 'static-uid')",
                    user_id,
                )
                await admin_conn.execute(
                    "INSERT INTO auth.client_access (user_id, client_id, client_uid) VALUES ($1, $2, 'static-uid')",
                    user_id,
                    static_id,
                )

                report = await upgrade(admin_conn, sets=["oauth2"], runtime_role=role, fail_fast=True)
                assert tuple(result.file.filename for result in report.applied) == AFTER_001
                assert not report.failed
                assert (
                    await admin_conn.fetchval("SELECT COUNT(*) FROM auth.clients WHERE client_id = $1", static_id) == 1
                )
                assert await admin_conn.fetchval("SELECT COUNT(*) FROM auth.clients WHERE client_id = $1", dcr_id) == 0
                for table in (*SOURCE_TABLES, "oauth_grants"):
                    assert await admin_conn.fetchval(f"SELECT COUNT(*) FROM auth.{table}") == 0
        finally:
            await admin_conn.close()


@pytest.mark.asyncio
async def test_002_live_is_idempotent(monkeypatch: pytest.MonkeyPatch) -> None:
    """Replay the rendered SQL twice and verify stable constraints."""
    async with throwaway_database() as dsn:
        admin_conn = await asyncpg.connect(dsn)
        try:
            await provision_base_tables(admin_conn)
            async with runtime_role(admin_conn) as (role, _password):
                await _upgrade_from_001(admin_conn, role, monkeypatch)
                rendered_sql = render_sql(SQL_PATH.read_text(encoding="utf-8"))
                user_id = await admin_conn.fetchval(
                    "INSERT INTO auth.users (username) VALUES ('owner') RETURNING user_id"
                )
                await admin_conn.execute(
                    "INSERT INTO auth.oauth_grants (user_id, client_id) VALUES ($1, 'live-uid')",
                    user_id,
                )
                await admin_conn.execute(rendered_sql)
                await admin_conn.execute(rendered_sql)
                assert await admin_conn.fetchval("SELECT COUNT(*) FROM auth.oauth_grants") == 1
                constraints = await admin_conn.fetch(
                    "SELECT conname FROM pg_constraint WHERE conrelid = to_regclass($1) "
                    "AND contype = 'f' AND conname LIKE '%_oauth_client_fkey'",
                    qualified(AUTH_DB_SCHEMA, "oauth_refresh_tokens"),
                )
                assert [row["conname"] for row in constraints] == ["oauth_refresh_tokens_oauth_client_fkey"]
                report = await upgrade(admin_conn, sets=["oauth2"], runtime_role=role, fail_fast=True)
                assert not report.applied
                assert not report.failed
        finally:
            await admin_conn.close()


@pytest.mark.asyncio
async def test_002_live_fails_when_a_view_depends_on_a_column(monkeypatch: pytest.MonkeyPatch) -> None:
    """Rollback restores data and leaves 002 pending."""
    async with throwaway_database() as dsn:
        admin_conn = await asyncpg.connect(dsn)
        try:
            await provision_base_tables(admin_conn)
            async with runtime_role(admin_conn) as (role, _password):
                await _apply_001_only(admin_conn, role, monkeypatch)
                await admin_conn.execute(
                    "INSERT INTO auth.clients (client, client_name, client_uid, registration_source) "
                    "VALUES ('static', 'Static', 'static-uid', 'static')"
                )
                await admin_conn.execute(
                    "CREATE VIEW auth.oauth_client_source AS SELECT registration_source FROM auth.clients"
                )
                failed = await upgrade(admin_conn, sets=["oauth2"], runtime_role=role, fail_fast=True)
                assert [result.file.filename for result in failed.failed] == ["002_oauth_clients.sql"]
                assert await admin_conn.fetchval(
                    "SELECT EXISTS (SELECT 1 FROM information_schema.columns "
                    "WHERE table_schema = $1 AND table_name = 'clients' AND column_name = 'registration_source')",
                    AUTH_DB_SCHEMA,
                )
                assert not await admin_conn.fetchval(
                    "SELECT EXISTS (SELECT 1 FROM auth.schema_migrations "
                    "WHERE migration_set = 'oauth2' AND filename = '002_oauth_clients.sql')"
                )
                assert not await admin_conn.fetchval(
                    "SELECT to_regclass($1) IS NOT NULL",
                    qualified(AUTH_DB_SCHEMA, "oauth_clients"),
                )

                await admin_conn.execute("DROP VIEW auth.oauth_client_source")
                repaired = await upgrade(admin_conn, sets=["oauth2"], runtime_role=role, fail_fast=True)
                assert tuple(result.file.filename for result in repaired.applied) == AFTER_001
                assert not repaired.failed
        finally:
            await admin_conn.close()


@pytest.mark.asyncio
async def test_002_live_fails_when_a_platform_row_references_a_dcr_client(monkeypatch: pytest.MonkeyPatch) -> None:
    """A referencing platform row rolls the whole file back."""
    async with throwaway_database() as dsn:
        admin_conn = await asyncpg.connect(dsn)
        try:
            await provision_base_tables(admin_conn)
            async with runtime_role(admin_conn) as (role, _password):
                await _apply_001_only(admin_conn, role, monkeypatch)
                dcr_id = await admin_conn.fetchval(
                    "INSERT INTO auth.clients (client, client_name, client_uid, registration_source) "
                    "VALUES ('dcr', 'DCR', 'dcr-uid', 'dcr') RETURNING client_id"
                )
                await admin_conn.execute(
                    "CREATE TABLE auth.platform_rows (client_id INTEGER NOT NULL REFERENCES auth.clients(client_id))"
                )
                await admin_conn.execute("INSERT INTO auth.platform_rows (client_id) VALUES ($1)", dcr_id)

                failed = await upgrade(admin_conn, sets=["oauth2"], runtime_role=role, fail_fast=True)

                assert [result.file.filename for result in failed.failed] == ["002_oauth_clients.sql"]
                assert await admin_conn.fetchval("SELECT COUNT(*) FROM auth.clients WHERE client_id = $1", dcr_id) == 1
                assert not await admin_conn.fetchval(
                    "SELECT to_regclass($1) IS NOT NULL",
                    qualified(AUTH_DB_SCHEMA, "oauth_clients"),
                )
        finally:
            await admin_conn.close()


@pytest.mark.asyncio
async def test_002_live_allows_two_registrations_of_one_tenant(monkeypatch: pytest.MonkeyPatch) -> None:
    """The tenant key carries no unique constraint."""
    async with throwaway_database() as dsn:
        admin_conn = await asyncpg.connect(dsn)
        try:
            await provision_base_tables(admin_conn)
            async with runtime_role(admin_conn) as (role, _password):
                await _upgrade_from_001(admin_conn, role, monkeypatch)
                tenant_id = await admin_conn.fetchval(
                    "INSERT INTO auth.clients (client, client_name, client_uid) "
                    "VALUES ('tenant', 'Tenant', 'tenant-uid') RETURNING client_id"
                )
                for client_uid in ("reader", "admin"):
                    await admin_conn.execute(
                        "INSERT INTO auth.oauth_clients (client_uid, client_id, client_name) VALUES ($1, $2, $1)",
                        client_uid,
                        tenant_id,
                    )

                count = await admin_conn.fetchval(
                    "SELECT COUNT(*) FROM auth.oauth_clients WHERE client_id = $1", tenant_id
                )
                assert count == 2
        finally:
            await admin_conn.close()


@pytest.mark.asyncio
async def test_002_stays_pending_when_001_fails() -> None:
    """A continued run cannot retain partial 002 objects after 001 fails."""
    async with throwaway_database() as dsn:
        admin_conn = await asyncpg.connect(dsn)
        try:
            await provision_base_tables(admin_conn)
            await admin_conn.execute("INSERT INTO auth.clients (client, client_name) VALUES (NULL, NULL)")
            async with runtime_role(admin_conn) as (role, _password):
                report = await upgrade(admin_conn, sets=["oauth2"], runtime_role=role)
                assert [result.file.filename for result in report.failed] == [
                    "001_oauth2_schema.sql",
                    *AFTER_001,
                ]
                assert not await admin_conn.fetchval(
                    "SELECT to_regclass($1) IS NOT NULL",
                    qualified(AUTH_DB_SCHEMA, "oauth_clients"),
                )
                statuses = await get_status(admin_conn, sets=["oauth2"])
                assert [status.state.value for status in statuses] == ["pending"] * 3
        finally:
            await admin_conn.close()


@pytest.mark.asyncio
async def test_002_live_waits_for_001_on_hand_applied_tables(monkeypatch: pytest.MonkeyPatch) -> None:
    """Token tables that predate a failing 001 are never re-pointed by 002."""
    async with throwaway_database() as dsn:
        admin_conn = await asyncpg.connect(dsn)
        try:
            await provision_base_tables(admin_conn)
            async with runtime_role(admin_conn) as (role, _password):
                await _apply_001_only(admin_conn, role, monkeypatch)
                await admin_conn.execute("DELETE FROM auth.schema_migrations WHERE migration_set = 'oauth2'")
                await admin_conn.execute("ALTER TABLE auth.clients ALTER COLUMN client_name DROP NOT NULL")
                await admin_conn.execute(
                    "INSERT INTO auth.clients (client, client_name, client_uid) VALUES (NULL, NULL, 'legacy-uid')"
                )

                report = await upgrade(admin_conn, sets=["oauth2"], runtime_role=role)

                assert [result.file.filename for result in report.failed] == [
                    "001_oauth2_schema.sql",
                    *AFTER_001,
                ]
                assert "001_oauth2_schema.sql has not been applied" in report.failed[1].error
                assert "002_oauth_clients.sql has not been applied" in report.failed[2].error
        finally:
            await admin_conn.close()


@pytest.mark.asyncio
async def test_003_live_upgrades_recorded_002(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reject missing prerequisites and malformed tables and preserve tenant data on replay."""
    async with throwaway_database() as dsn:
        admin_conn = await asyncpg.connect(dsn)
        try:
            await provision_base_tables(admin_conn)
            async with runtime_role(admin_conn) as (role, _password):
                runner_globals = upgrade.__globals__
                files = runner_globals["discover"](["oauth2"])
                with monkeypatch.context() as patch:
                    patch.setitem(runner_globals, "discover", lambda _sets=None: files[:-1])
                    seed = await upgrade(admin_conn, sets=["oauth2"], runtime_role=role, fail_fast=True)
                    assert [result.file.filename for result in seed.applied] == ["001_oauth2_schema.sql", SQL_PATH.name]
                    assert not seed.failed

                with monkeypatch.context() as patch:
                    patch.setitem(runner_globals, "discover", lambda _sets=None: files[-1:])
                    async with admin_conn.transaction():
                        await admin_conn.execute("SAVEPOINT missing_002")
                        await admin_conn.execute(
                            "DELETE FROM auth.schema_migrations WHERE migration_set = 'oauth2' AND filename = $1",
                            SQL_PATH.name,
                        )
                        blocked = await upgrade(admin_conn, sets=["oauth2"], runtime_role=role, fail_fast=True)
                        assert "002_oauth_clients.sql has not been applied" in blocked.failed[0].error
                        assert await admin_conn.fetchval("SELECT to_regclass('auth.oauth_resources')") is None
                        await admin_conn.execute("ROLLBACK TO SAVEPOINT missing_002")

                ledger_before = await admin_conn.fetch("SELECT * FROM auth.schema_migrations ORDER BY filename")
                rendered = render_sql(RESOURCES_SQL_PATH.read_text(encoding="utf-8"))
                async with admin_conn.transaction():
                    await admin_conn.execute("SAVEPOINT malformed_003")
                    await admin_conn.execute(rendered)
                    await admin_conn.execute(
                        "ALTER TABLE auth.oauth_resources ALTER COLUMN allow_device SET DEFAULT true"
                    )
                    blocked = await upgrade(admin_conn, sets=["oauth2"], runtime_role=role, fail_fast=True)
                    assert [result.file.filename for result in blocked.failed] == [RESOURCES_SQL_PATH.name]
                    assert "allow_device" in blocked.failed[0].error
                    assert (
                        await admin_conn.fetch("SELECT * FROM auth.schema_migrations ORDER BY filename")
                        == ledger_before
                    )
                    await admin_conn.execute("ROLLBACK TO SAVEPOINT malformed_003")

                registration_ids = []
                tenant_ids = []
                for uid in ("tenant-a", "tenant-b"):
                    tenant_id = await admin_conn.fetchval(
                        "INSERT INTO auth.clients (client, client_name, client_uid) VALUES ($1, $1, $1) "
                        "RETURNING client_id",
                        uid,
                    )
                    registration_ids.append(
                        await admin_conn.fetchval(
                            "INSERT INTO auth.oauth_clients (client_uid, client_id, client_name) VALUES ($1, $2, $1) "
                            "RETURNING oauth_client_id",
                            uid,
                            tenant_id,
                        )
                    )
                    tenant_ids.append(tenant_id)

                upgraded = await upgrade(admin_conn, sets=["oauth2"], runtime_role=role, fail_fast=True)
                assert [result.file.filename for result in upgraded.applied] == [RESOURCES_SQL_PATH.name]
                assert not upgraded.failed and not upgraded.access_errors
                resource_insert = (
                    "INSERT INTO auth.oauth_resources (tenant_id, uri, name) VALUES ($1, $2, 'Registry') "
                    "RETURNING resource_id"
                )
                uri = "https://example.test/registry"
                resource_ids = [await admin_conn.fetchval(resource_insert, tenant_id, uri) for tenant_id in tenant_ids]
                for bad_uri in ("", "https://example.test/", "https://example.test/a?b"):
                    with pytest.raises(asyncpg.CheckViolationError):
                        await admin_conn.fetchval(resource_insert, tenant_ids[0], bad_uri)

                insert = (
                    "INSERT INTO auth.oauth_client_resources (tenant_id, oauth_client_id, resource_id, status, actor) "
                    "VALUES ($1, $2, $3, 'granted', 'operator')"
                )
                await admin_conn.execute(insert, tenant_ids[0], registration_ids[0], resource_ids[0])
                with pytest.raises(asyncpg.ForeignKeyViolationError):
                    await admin_conn.execute(insert, tenant_ids[0], registration_ids[0], resource_ids[1])
                with pytest.raises(asyncpg.ForeignKeyViolationError):
                    await admin_conn.execute(insert, tenant_ids[0], registration_ids[1], resource_ids[0])
                # This tenant owns no resource, so only the trigger can reject the move.
                spare_tenant = await admin_conn.fetchval(
                    "INSERT INTO auth.clients (client, client_name, client_uid) VALUES ($1, $1, $1) "
                    "RETURNING client_id",
                    "tenant-spare",
                )
                with pytest.raises(asyncpg.CheckViolationError, match="immutable"):
                    await admin_conn.execute(
                        "UPDATE auth.oauth_resources SET tenant_id = $1 WHERE resource_id = $2",
                        spare_tenant,
                        resource_ids[1],
                    )
                with pytest.raises(asyncpg.CheckViolationError, match="immutable"):
                    await admin_conn.execute(
                        "UPDATE auth.oauth_resources SET uri = 'https://other.example.test' WHERE resource_id = $1",
                        resource_ids[1],
                    )
                await admin_conn.execute(
                    "UPDATE auth.oauth_resources SET is_active = false WHERE resource_id = $1",
                    resource_ids[0],
                )

                ledger_after = await admin_conn.fetch("SELECT * FROM auth.schema_migrations ORDER BY filename")
                assert ledger_after[:2] == ledger_before
                for _ in range(2):
                    await admin_conn.execute(rendered)
                    replayed = await upgrade(admin_conn, sets=["oauth2"], runtime_role=role, fail_fast=True)
                    assert not replayed.applied and not replayed.failed and not replayed.access_errors
                assert await admin_conn.fetch("SELECT * FROM auth.schema_migrations ORDER BY filename") == ledger_after
                assert await admin_conn.fetchval("SELECT count(*) FROM auth.oauth_resources WHERE uri = $1", uri) == 2
                assert (
                    await admin_conn.fetchval(
                        "SELECT is_active FROM auth.oauth_resources WHERE resource_id = $1",
                        resource_ids[0],
                    )
                    is False
                )
                assert await admin_conn.fetchval("SELECT count(*) FROM auth.oauth_client_resources") == 1
        finally:
            await admin_conn.close()
