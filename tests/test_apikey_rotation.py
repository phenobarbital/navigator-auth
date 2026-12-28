"""Identity 010: ``rotated_from`` lineage on ``auth.api_keys`` (FEAT-144)."""

from pathlib import Path

import asyncpg
import pytest

from navigator_auth.migrations.catalog import MigrationFile, discover
from navigator_auth.migrations.checks import check_postconditions
from navigator_auth.migrations.runner import MigrationError

from tests.unit.migrations._live import live_admin_dsn, throwaway_database

FILENAME = "010_api_keys_rotation.sql"
SQL = Path(__file__).resolve().parents[1] / "navigator_auth/migrations/sql/identity" / FILENAME
INDEX = "uq_api_keys_rotated_from"


def test_rotation_migration_sql():
    """The file guards the absent table, then the column and the index independently."""
    text = SQL.read_text()
    assert "to_regclass('auth.api_keys') IS NULL" in text
    assert "attname = 'rotated_from'" in text
    assert "ADD COLUMN rotated_from uuid" in text
    assert "to_regclass('auth.uq_api_keys_rotated_from') IS NULL" in text
    assert "CREATE UNIQUE INDEX uq_api_keys_rotated_from" in text and "WHERE rotated_from IS NOT NULL" in text


def _migration() -> MigrationFile:
    """Return the catalog entry of identity 010."""
    return next(file for file in discover(["identity"]) if file.filename == FILENAME)


async def _apply(conn: asyncpg.Connection) -> None:
    """Run 010 and its postcondition in one transaction, as the runner does."""
    async with conn.transaction():
        await conn.execute(SQL.read_text())
        await check_postconditions(conn, _migration())


async def _schema_state(conn: asyncpg.Connection) -> tuple[list[tuple], list[str]]:
    """Return the columns and index definitions of ``auth.api_keys``."""
    columns = await conn.fetch(
        "SELECT attname, atttypid::regtype::text AS type, attnotnull FROM pg_attribute "
        "WHERE attrelid = 'auth.api_keys'::regclass AND attnum > 0 AND NOT attisdropped ORDER BY attnum"
    )
    indexes = await conn.fetch(
        "SELECT indexdef FROM pg_indexes WHERE schemaname = 'auth' AND tablename = 'api_keys' ORDER BY indexname"
    )
    return [tuple(row) for row in columns], [row["indexdef"] for row in indexes]


@pytest.mark.asyncio
async def test_resource_migrations_010_live():
    """Absent table, fresh table, half-applied state, re-runs and wrong schemas on PostgreSQL."""
    live_admin_dsn()
    async with throwaway_database() as dsn:
        conn = await asyncpg.connect(dsn)
        try:
            await conn.execute("CREATE SCHEMA auth")
            # Absent table: a completed no-op that creates nothing.
            await _apply(conn)
            assert await conn.fetchval("SELECT to_regclass('auth.api_keys')") is None

            # Existing table: column and index are added, and a second run changes nothing.
            await conn.execute("CREATE TABLE auth.api_keys (device_id uuid PRIMARY KEY)")
            await _apply(conn)
            applied = await _schema_state(conn)
            assert ("rotated_from", "uuid", False) in applied[0]
            assert any(INDEX in definition for definition in applied[1])
            await _apply(conn)
            assert await _schema_state(conn) == applied

            # Column without index (partially applied): the next run adds the index.
            await conn.execute(f"DROP INDEX auth.{INDEX}")
            with pytest.raises(MigrationError, match=INDEX):
                await check_postconditions(conn, _migration())
            await _apply(conn)
            assert await _schema_state(conn) == applied

            # A non-unique, non-partial or misplaced index under the same name is rejected.
            for definition in (
                f"CREATE INDEX {INDEX} ON auth.api_keys (rotated_from) WHERE rotated_from IS NOT NULL",
                f"CREATE UNIQUE INDEX {INDEX} ON auth.api_keys (rotated_from)",
                f"CREATE UNIQUE INDEX {INDEX} ON auth.api_keys (device_id) WHERE rotated_from IS NOT NULL",
            ):
                await conn.execute(f"DROP INDEX auth.{INDEX}")
                await conn.execute(definition)
                with pytest.raises(MigrationError, match="wrong definition"):
                    await _apply(conn)

            # Missing column.
            await conn.execute("ALTER TABLE auth.api_keys DROP COLUMN rotated_from")
            with pytest.raises(MigrationError, match="rotated_from is missing"):
                await check_postconditions(conn, _migration())
        finally:
            await conn.close()
