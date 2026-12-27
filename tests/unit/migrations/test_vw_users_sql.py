"""Identity 008: ``auth.vw_users`` is created when absent and never replaced."""

import json

import asyncpg
import pytest

from navigator_auth.migrations.access import grant_runtime_access, missing_runtime_access
from navigator_auth.migrations.runner import upgrade

from ._live import provision_base_tables, runtime_role, throwaway_database

FILENAME = "008_vw_users.sql"

PLATFORM_DDL = """
CREATE TABLE auth.users (
    user_id BIGSERIAL PRIMARY KEY, username VARCHAR NOT NULL, first_name VARCHAR, last_name VARCHAR,
    display_name VARCHAR, email VARCHAR, alt_email VARCHAR, password VARCHAR(128), last_login TIMESTAMPTZ,
    is_superuser BOOLEAN DEFAULT FALSE, is_staff BOOLEAN DEFAULT TRUE, title VARCHAR, avatar TEXT,
    is_active BOOLEAN DEFAULT TRUE, is_new BOOLEAN DEFAULT TRUE, created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE auth.groups (group_id BIGINT PRIMARY KEY, group_name VARCHAR, is_active BOOLEAN DEFAULT TRUE);
CREATE TABLE auth.user_groups (user_id BIGINT, group_id BIGINT);
CREATE TABLE auth.programs (program_id BIGINT PRIMARY KEY, program_slug VARCHAR, is_active BOOLEAN DEFAULT TRUE);
CREATE TABLE auth.program_groups (program_id BIGINT, group_id BIGINT);
CREATE TABLE auth.organizations (org_id BIGINT PRIMARY KEY, organization VARCHAR);
CREATE TABLE auth.organization_users (user_id BIGINT, org_id BIGINT);
INSERT INTO auth.users (user_id, username) VALUES (1, 'member'), (2, 'bare');
INSERT INTO auth.groups VALUES (10, 'staff', TRUE), (11, 'retired', FALSE);
INSERT INTO auth.user_groups VALUES (1, 10), (1, 11);
INSERT INTO auth.programs VALUES (20, 'demo', TRUE);
INSERT INTO auth.program_groups VALUES (20, 10);
INSERT INTO auth.organizations VALUES (30, 'Acme');
INSERT INTO auth.organization_users VALUES (1, 30);
"""


async def _platform(conn: asyncpg.Connection) -> None:
    """Provision the platform tables that the view reads."""
    await conn.execute("CREATE SCHEMA auth")
    await conn.execute(PLATFORM_DDL)
    await provision_base_tables(conn, with_oauth_base=False)


@pytest.mark.asyncio
async def test_view_access_is_select_only(fake_conn) -> None:
    """The runtime role gets SELECT, and only SELECT, on the view."""
    fake_conn.relations = {"auth.vw_users"}
    await grant_runtime_access(fake_conn, "identity", "app")
    grants = [sql for method, sql, _ in fake_conn.statements if method == "execute"]
    assert grants == ['GRANT SELECT ON "auth"."vw_users" TO "app"']

    fake_conn.respond("has_table_privilege", False)
    assert await missing_runtime_access(fake_conn, "identity", "app") == ["app lacks SELECT on auth.vw_users"]


@pytest.mark.asyncio
async def test_live_creates_view_readable_by_runtime_role() -> None:
    """A database without the view gets it, with correct content and grants."""
    async with throwaway_database() as dsn:
        conn = await asyncpg.connect(dsn)
        try:
            await _platform(conn)
            async with runtime_role(conn) as (role, _password):
                report = await upgrade(conn, sets=["identity"], runtime_role=role)
                assert not report.failed
                await conn.execute("INSERT INTO auth.user_attributes (user_id, associate_id) VALUES (1, 'A1')")
                await conn.execute(f'SET ROLE "{role}"')
                rows = await conn.fetch("SELECT * FROM auth.vw_users ORDER BY user_id")
                await conn.execute("RESET ROLE")

                member, bare = rows
                assert (member["associate_id"], member["groups"], member["programs"]) == ("A1", ["staff"], ["demo"])
                organization = json.loads(member["organizations"])[0]
                assert (organization["org_id"], organization["name"]) == (30, "Acme")
                assert json.loads(bare["organizations"]) == []
                assert bare["groups"] is None

                again = await upgrade(conn, sets=["identity"], runtime_role=role)
                assert not again.applied and not again.failed
        finally:
            await conn.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("has_organizations", [True, False])
async def test_live_custom_view_is_never_replaced(has_organizations: bool) -> None:
    """A customised view survives; without organizations the file stays pending."""
    extra = ", '[]'::jsonb AS organizations" if has_organizations else ""
    async with throwaway_database() as dsn:
        conn = await asyncpg.connect(dsn)
        try:
            await _platform(conn)
            await conn.execute(
                f"CREATE VIEW auth.vw_users AS SELECT user_id, 'custom'::text AS origin{extra} FROM auth.users"
            )
            definition = "SELECT pg_get_viewdef('auth.vw_users'::regclass)"
            before = await conn.fetchval(definition)
            async with runtime_role(conn) as (role, _password):
                report = await upgrade(conn, sets=["identity"], runtime_role=role)
                failed = {result.file.filename: result.error for result in report.failed}
                if has_organizations:
                    assert not failed
                else:
                    assert set(failed) == {FILENAME}
                    assert "without an organizations column" in (failed[FILENAME] or "")
                assert await conn.fetchval(definition) == before
        finally:
            await conn.close()
