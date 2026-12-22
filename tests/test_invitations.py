"""Live PostgreSQL tests for the FEAT-125 invitation store and migration.

Set ``NAVAUTH_MIGRATIONS_TEST_DSN`` to an admin DSN of a disposable server
(see ``tests/unit/migrations/_live.py``); every test skips without one.
"""

import asyncio
import hashlib
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import asyncpg
import pytest

from navigator_auth.conf import AUTH_DB_SCHEMA, AUTH_USERS_TABLE
from navigator_auth.invitations.store import (
    INVITATIONS,
    consume_invitation,
    invitation_user,
    issue_invitation,
)
from navigator_auth.migrations.catalog import render_sql, set_dir
from navigator_auth.migrations.runner import upgrade
from tests.unit.migrations._live import provision_base_tables, runtime_role, throwaway_database

SQL_PATH = set_dir("invitations") / "001_user_invitations.sql"
USERS = f"{AUTH_DB_SCHEMA}.{AUTH_USERS_TABLE}"
ACTIVE_SQL = f"SELECT count(*) FROM {INVITATIONS} WHERE user_id = $1 AND used_at IS NULL AND revoked_at IS NULL"


@asynccontextmanager
async def invitation_db() -> AsyncIterator[tuple[str, asyncpg.Connection, int]]:
    """Yield ``(dsn, connection, user_id)`` on a migrated throwaway database."""
    async with throwaway_database() as dsn:
        conn = await asyncpg.connect(dsn)
        try:
            await provision_base_tables(conn)
            async with runtime_role(conn) as (role, _password):
                report = await upgrade(conn, sets=["invitations"], runtime_role=role)
                assert not report.failed and not report.access_errors
                user_id = await conn.fetchval(f"INSERT INTO {USERS} (username) VALUES ('invitee') RETURNING user_id")
                yield dsn, conn, user_id
        finally:
            await conn.close()


class TestInvitationStore:
    """Live integration coverage for this task; skips without a disposable PostgreSQL."""

    @pytest.mark.asyncio
    async def test_hash_only_and_rotation(self, caplog):
        """Only the digest is stored and re-issuing revokes the previous token."""
        caplog.set_level(logging.DEBUG)
        async with invitation_db() as (_dsn, conn, user_id):
            async with conn.transaction():
                first = await issue_invitation(conn, user_id, created_by=None, ttl=3600)
            row = await conn.fetchrow(f"SELECT * FROM {INVITATIONS} WHERE user_id = $1", user_id)
            assert row["token_hash"] == hashlib.sha256(first.encode("utf-8")).hexdigest()
            assert first not in [str(value) for value in row.values()]
            assert len(first) == 43  # token_urlsafe(32)
            assert (row["expires_at"] - row["created_at"]).total_seconds() == 3600
            assert await invitation_user(conn, first) == user_id

            async with conn.transaction():
                second = await issue_invitation(conn, user_id, created_by=user_id, ttl=3600)
            assert await invitation_user(conn, first) is None
            assert await consume_invitation(conn, first) is None
            assert await invitation_user(conn, second) == user_id
            assert await conn.fetchval(ACTIVE_SQL, user_id) == 1
            assert first not in caplog.text and second not in caplog.text

    @pytest.mark.asyncio
    async def test_concurrent_issue_keeps_one_active(self):
        """Of two overlapping rotations the loser fails on the partial unique index."""
        async with invitation_db() as (dsn, conn, user_id):
            await issue_invitation(conn, user_id, created_by=None, ttl=3600)
            other = await asyncpg.connect(dsn)
            try:
                transaction = conn.transaction()
                await transaction.start()
                winner = await issue_invitation(conn, user_id, created_by=None, ttl=3600)

                async def rotate() -> None:
                    async with other.transaction():
                        await issue_invitation(other, user_id, created_by=None, ttl=3600)

                loser = asyncio.ensure_future(rotate())
                await asyncio.sleep(0.2)
                await transaction.commit()
                with pytest.raises(asyncpg.UniqueViolationError):
                    await loser
            finally:
                await other.close()
            assert await conn.fetchval(ACTIVE_SQL, user_id) == 1
            assert await invitation_user(conn, winner) == user_id

    @pytest.mark.asyncio
    async def test_single_use_concurrent_and_expiry(self):
        """One concurrent consumer wins; used and expired tokens are rejected."""
        async with invitation_db() as (dsn, conn, user_id):
            token = await issue_invitation(conn, user_id, created_by=None, ttl=3600)
            first = await asyncpg.connect(dsn)
            second = await asyncpg.connect(dsn)
            try:
                results = await asyncio.gather(consume_invitation(first, token), consume_invitation(second, token))
            finally:
                await first.close()
                await second.close()
            assert sorted(results, key=lambda value: value is None) == [user_id, None]
            assert await invitation_user(conn, token) is None
            assert await consume_invitation(conn, token) is None

            expired = await issue_invitation(conn, user_id, created_by=None, ttl=-1)
            assert await invitation_user(conn, expired) is None
            assert await consume_invitation(conn, expired) is None

    @pytest.mark.asyncio
    async def test_migration_idempotence(self):
        """Applying the SQL again, twice, is a no-op that keeps existing rows."""
        async with invitation_db() as (_dsn, conn, user_id):
            token = await issue_invitation(conn, user_id, created_by=None, ttl=3600)
            sql = render_sql(SQL_PATH.read_text(encoding="utf-8"))
            await conn.execute(sql)
            await conn.execute(sql)
            assert await invitation_user(conn, token) == user_id
