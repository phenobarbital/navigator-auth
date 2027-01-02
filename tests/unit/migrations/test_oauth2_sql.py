import re

import asyncpg
import pytest

from navigator_auth.migrations import access, catalog, checks, runner
from navigator_auth.migrations.catalog import set_dir
from navigator_auth.migrations.runner import upgrade

from . import _live
from ._live import provision_base_tables, runtime_role, throwaway_database

SQL_PATH = set_dir("oauth2") / "001_oauth2_schema.sql"
TABLES = ("oauth_refresh_tokens", "oauth_grants", "oauth_access_tokens", "oauth_device_codes", "client_access")
CLIENT_COLUMNS = (
    "client",
    "client_name",
    "client_type",
    "client_secret",
    "redirect_uris",
    "policy_uri",
    "client_logo_uri",
    "user_id",
    "default_scopes",
    "allowed_grant_types",
    "is_active",
    "expiration_date",
    "created_at",
    "updated_at",
    "client_uid",
    "token_endpoint_auth_method",
    "registration_source",
    "enforce_access_gate",
)
INDEXES = (
    "idx_oauth_refresh_tokens_user",
    "idx_oauth_refresh_tokens_client",
    "idx_oauth_refresh_tokens_parent",
    "idx_oauth_grants_user",
    "idx_oauth_access_tokens_jti",
    "idx_oauth_access_tokens_user",
    "idx_oauth_device_codes_device_code",
    "idx_oauth_device_codes_user_code",
    "idx_oauth_device_codes_client",
    "idx_oauth_device_codes_status_expires",
    "idx_clients_registration_source",
    "uq_client_access_user_client",
    "uq_client_access_user_client_uid",
    "idx_client_access_client_uid",
    "idx_client_access_client_status",
)


def test_oauth2_sql_is_guarded_and_has_no_seed_data():
    """Check safety guards, placeholders, and the absence of fabricated client data."""
    sql = SQL_PATH.read_text()

    assert "test_client_secret" not in sql
    assert "localhost" not in sql
    assert "DROP CONSTRAINT" not in sql
    assert not re.search(r"\bauth\.", sql)
    assert re.search(r"ALTER TABLE IF EXISTS \{schema\}\.clients", sql)
    assert all(re.search(rf"ADD COLUMN IF NOT EXISTS\s+{re.escape(column)}\b", sql) for column in CLIENT_COLUMNS)

    add_constraint_block = re.search(r"(?s)DO \$\$.*?ADD CONSTRAINT clients_client_uid_key.*?END\s*\$\$;", sql)
    assert add_constraint_block
    assert "FROM pg_constraint" in add_constraint_block.group(0)
    assert re.findall(r"ALTER COLUMN (\w+) SET NOT NULL", sql) == ["client_name", "client_uid"]
    assert "{schema}" in sql
    assert "{users_table}" in sql


def test_oauth2_sql_covers_every_object_of_old_ddl():
    """Check coverage of the legacy OAuth2 schema and removal of its source file."""
    sql = SQL_PATH.read_text()

    for name in (*TABLES, *CLIENT_COLUMNS, *INDEXES, "scopes"):
        assert re.search(rf"\b{re.escape(name)}\b", sql), name
    assert not (SQL_PATH.parents[4] / "backends/oauth2/ddl.sql").exists()


@pytest.mark.asyncio
async def test_003_requires_recorded_002_and_its_table(fake_conn) -> None:
    """Block 003 before DDL if either part of its prerequisite is absent."""
    file = catalog.discover(["oauth2"])[-1]
    fake_conn.relations = {f"{schema}.{table}" for schema, table in checks.prerequisite_tables("oauth2")}
    recorded = set()
    fake_conn.respond("FROM " + runner.ledger_name(), lambda _sql, args: args in recorded)

    with pytest.raises(runner.MigrationError, match="002_oauth_clients.sql has not been applied"):
        await checks.check_prerequisites(fake_conn, file)
    recorded.add(("oauth2", "002_oauth_clients.sql"))
    with pytest.raises(runner.MigrationError, match="oauth_clients is missing"):
        await checks.check_prerequisites(fake_conn, file)
    assert not fake_conn.writes()


@pytest.mark.asyncio
async def test_003_grant_plan_is_read_only_in_the_runtime_schema(fake_conn, monkeypatch: pytest.MonkeyPatch) -> None:
    """Route both OAuth resource tables through the quoted SELECT-only grant path."""
    schema = "oauth-alternate"
    monkeypatch.setattr(access, "AUTH_DB_SCHEMA", schema)
    fake_conn.relations = {f"{schema}.{table}" for table in ("clients", "oauth_resources", "oauth_client_resources")}
    fake_conn.respond("pg_depend", [])
    fake_conn.respond("has_schema_privilege", True)
    fake_conn.respond("has_any_column_privilege", False)
    fake_conn.respond("has_table_privilege", True)

    await access.grant_runtime_access(fake_conn, "oauth2", "runtime")
    assert [sql for _, sql, _ in fake_conn.writes()] == [
        'GRANT USAGE ON SCHEMA "oauth-alternate" TO "runtime"',
        'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "oauth-alternate"."clients" TO "runtime"',
        'GRANT SELECT ON "oauth-alternate"."oauth_resources" TO "runtime"',
        'GRANT SELECT ON "oauth-alternate"."oauth_client_resources" TO "runtime"',
    ]
    assert not await access.missing_runtime_access(fake_conn, "oauth2", "runtime")


@pytest.mark.asyncio
async def test_oauth2_completion_live() -> None:
    """OAuth2 completion remains pending until client names are repaired, then is idempotent."""
    async with throwaway_database() as dsn:
        admin_conn = await asyncpg.connect(dsn)
        try:
            await provision_base_tables(admin_conn)
            await admin_conn.execute('INSERT INTO "auth"."clients" (client, client_name) VALUES (NULL, NULL)')
            async with runtime_role(admin_conn) as (role, _password):
                blocked = await upgrade(admin_conn, sets=["oauth2"], runtime_role=role, fail_fast=True)
                assert [result.file.filename for result in blocked.failed] == ["001_oauth2_schema.sql"]
                assert not await admin_conn.fetchval(
                    'SELECT EXISTS (SELECT 1 FROM "auth"."schema_migrations" '
                    "WHERE migration_set = 'oauth2' AND filename = '001_oauth2_schema.sql')"
                )

                await admin_conn.execute(
                    "UPDATE \"auth\".\"clients\" SET client = 'live-client', client_name = 'Live Client' "
                    "WHERE client IS NULL OR client_name IS NULL"
                )
                repaired = await upgrade(admin_conn, sets=["oauth2"], runtime_role=role, fail_fast=True)
                assert [result.file.filename for result in repaired.applied] == [
                    "001_oauth2_schema.sql",
                    "002_oauth_clients.sql",
                    "003_oauth_resources.sql",
                ]
                assert not repaired.failed

                columns = await admin_conn.fetch(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema = 'auth' AND table_name = 'clients'"
                )
                names = {column["column_name"] for column in columns}
                assert {
                    "client_id",
                    "client_uid",
                    "client",
                    "client_name",
                    "is_active",
                    "created_at",
                    "updated_at",
                } <= names
                assert (
                    not set(CLIENT_COLUMNS)
                    .difference({"client", "client_name", "is_active", "created_at", "updated_at", "client_uid"})
                    .intersection(names)
                )
        finally:
            await admin_conn.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("schema", ["auth", "oauth_alternate"])
async def test_003_runtime_access_live(schema: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Give the runtime login read-only access on fresh installs in either schema."""
    for module in (access, catalog, checks, runner, _live):
        monkeypatch.setattr(module, "AUTH_DB_SCHEMA", schema)

    async with throwaway_database() as dsn:
        admin_conn = await asyncpg.connect(dsn)
        try:
            await provision_base_tables(admin_conn)
            async with runtime_role(admin_conn) as (role, password):
                installed = await upgrade(admin_conn, sets=["oauth2"], runtime_role=role, fail_fast=True)
                assert [result.file.filename for result in installed.applied] == list(catalog.set_filenames("oauth2"))
                assert not installed.failed and not installed.access_errors
                runtime_conn = await asyncpg.connect(dsn, user=role, password=password)
                try:
                    for table, field in (("oauth_resources", "name"), ("oauth_client_resources", "status")):
                        relation = checks.qualified(schema, table)
                        assert await runtime_conn.fetchval(f"SELECT count(*) FROM {relation}") == 0
                        with pytest.raises(asyncpg.InsufficientPrivilegeError):
                            await runtime_conn.execute(f"UPDATE {relation} SET {field} = {field} WHERE false")
                        with pytest.raises(asyncpg.InsufficientPrivilegeError):
                            await runtime_conn.execute(f"DELETE FROM {relation} WHERE false")
                    assert not await runtime_conn.fetchval(
                        "SELECT has_sequence_privilege($1, 'USAGE, SELECT, UPDATE')",
                        checks.qualified(schema, "oauth_resources_resource_id_seq"),
                    )
                finally:
                    await runtime_conn.close()

                relation = checks.qualified(schema, "oauth_resources")
                role_sql = runner.quote_ident(role)
                await admin_conn.execute(f"GRANT UPDATE (name) ON {relation} TO {role_sql}")
                errors = await access.missing_runtime_access(admin_conn, "oauth2", role)
                assert errors == [f"{role} has write privileges on {schema}.oauth_resources; expected SELECT only"]
                await admin_conn.execute(f"REVOKE UPDATE (name) ON {relation} FROM {role_sql}")
                repeated = await upgrade(admin_conn, sets=["oauth2"], runtime_role=role, fail_fast=True)
                assert not repeated.applied and not repeated.failed and not repeated.access_errors
        finally:
            await admin_conn.close()
