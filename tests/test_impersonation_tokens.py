"""Audited, short-lived impersonation (FEAT-149): setting, record, rule, JWT profile and listeners."""

import uuid
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio

from navigator_auth import conf
from navigator_auth.conf import AUTH_DB_SCHEMA
from navigator_auth.mfa.migrations import render_sql
from navigator_auth.migrations import catalog
from navigator_auth.exceptions import IdentityStoreUnavailable
from navigator_auth.security_state import active, impersonation
from navigator_auth.security_state.migrations import (
    SQL_DIR,
    ensure_security_state_tables,
    security_state_tables_present,
)
from navigator_auth.security_state.store import SecurityStateError
from tests.fixtures.mfa import mfa_db  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning")


class _Conn:
    """A connection whose ``fetchval`` answers a fixed value or raises."""

    def __init__(self, result=None, error=None):
        self.fetchval = AsyncMock(return_value=result, side_effect=error)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def _app(result=None, error=None) -> dict:
    """An application mapping whose ``authdb`` pool has the ``async with await pool.acquire()`` shape."""
    conn = _Conn(result, error)
    pool = type("Pool", (), {"acquire": AsyncMock(return_value=conn)})()
    return {"authdb": pool, "conn": conn}


def test_issuer_groups_setting():
    """The setting is a frozenset of clean names and the issuer is not the ordinary one."""
    assert isinstance(conf.AUTH_IMPERSONATION_GROUPS, frozenset)
    assert conf.IMPERSONATION_ISSUER == "urn:Navigator:impersonation"
    assert conf.IMPERSONATION_ISSUER != conf.AUTH_TOKEN_ISSUER
    assert all(name and name == name.strip() for name in conf.AUTH_IMPERSONATION_GROUPS)


@pytest.mark.asyncio
@pytest.mark.parametrize("result, error", [(None, None), (1, None), (None, RuntimeError("private-detail"))])
async def test_stored_member_fails_closed(result, error, caplog):
    """A missing or non-boolean result and a store failure raise; nothing private is logged."""
    with pytest.raises(IdentityStoreUnavailable):
        await active.is_stored_member(_app(result, error), 7, {"superuser"})
    assert "private-detail" not in caplog.text


@pytest.mark.asyncio
async def test_stored_member_binds_the_groups():
    """The group list is bound as one array parameter, sorted and deduplicated; the id is an int."""
    app = _app(True)
    assert await active.is_stored_member(app, "7", ["b", "a", "b"]) is True
    sql, user_id, groups = app["conn"].fetchval.await_args.args
    assert (user_id, groups) == (7, ["a", "b"]) and "$2::text[]" in sql

    assert await active.is_stored_superuser(app, 7) is True
    app["conn"].fetchval.assert_awaited_with(sql, 7, ["superuser"])


_ACTOR, _TARGET = 2_000_000_007, 2_000_000_042


@pytest_asyncio.fixture
async def store(mfa_db):  # noqa: F811
    """A live application mapping with the table ensured; removes the rows the test opened."""
    await ensure_security_state_tables(mfa_db)
    yield {"authdb": mfa_db}
    async with await mfa_db.acquire() as conn:
        await conn.fetchval(
            f"WITH gone AS (DELETE FROM {AUTH_DB_SCHEMA}.impersonations WHERE actor_user_id = $1 RETURNING 1) "
            "SELECT count(*) FROM gone",
            _ACTOR,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("result, error", [(None, None), ({"id": "not-a-row"}, None), (None, RuntimeError("private"))])
async def test_open_fails_closed(result, error):
    """A missing result, an unreadable row and a database error all prevent minting."""
    with pytest.raises(SecurityStateError):
        await impersonation.open_impersonation(_app(result, error), kind="jwt", actor_id=7, target_id=42, ttl=900)
    for kind, ttl in (("other", 900), ("jwt", 0), ("jwt", True)):
        app = _app()
        with pytest.raises(ValueError):
            await impersonation.open_impersonation(app, kind=kind, actor_id=7, target_id=42, ttl=ttl)
        app["conn"].fetchval.assert_not_awaited()


@pytest.mark.asyncio
async def test_get_refuses_other_ids(store):
    """Only a canonical UUID string reaches the table; an unknown id is None."""
    record = await impersonation.open_impersonation(store, kind="jwt", actor_id=_ACTOR, target_id=_TARGET, ttl=900)
    assert (record.live, record.started_at, record.ended_at) == (False, None, None)
    assert (await impersonation.get_impersonation(store, str(record.id))).id == record.id
    for other in (str(record.id).upper(), str(record.id).replace("-", ""), "", None, 7, str(uuid.uuid4())):
        assert await impersonation.get_impersonation(store, other) is None


@pytest.mark.asyncio
async def test_record_migration(store, monkeypatch):
    """The DDL applies twice, the probe reports ready, and the row checks hold."""
    await ensure_security_state_tables(store["authdb"])
    assert await security_state_tables_present(store["authdb"]) is True
    sql = (SQL_DIR / "003_impersonations.sql").read_text()
    assert "auth." not in sql
    assert sql.count("{schema}.impersonations") == 3
    async with await store["authdb"].acquire() as conn:
        statements = (
            "VALUES ('jwt', 7, 7, now() + interval '1 minute')",
            "VALUES ('other', 7, 42, now() + interval '1 minute')",
            "VALUES ('jwt', 7, 42, now())",
            "VALUES ('jwt', 7, 42, now() + interval '1 minute', now())",
        )
        for index, values in enumerate(statements):
            columns = "kind, actor_user_id, target_user_id, expires_at"
            if index == 3:
                columns += ", ended_at"
            try:
                result = await conn.fetchval(
                    f"INSERT INTO {AUTH_DB_SCHEMA}.impersonations ({columns}) {values} RETURNING id"
                )
            except Exception:
                result = None
            assert result is None
        assert (
            await conn.fetchval(
                "SELECT count(*) FROM pg_indexes WHERE schemaname = $1 "
                "AND indexname IN ('impersonations_actor_open_idx', 'impersonations_target_open_idx')",
                AUTH_DB_SCHEMA,
            )
            == 2
        )

        # Exercise schema substitution without leaving a schema or rows behind.
        schema = "impersonation_test_" + uuid.uuid4().hex
        await conn.transaction()
        try:
            result = await conn.execute(f'CREATE SCHEMA "{schema}"')
            assert not (isinstance(result, (tuple, list)) and len(result) == 2 and result[1])
            monkeypatch.setattr(catalog, "AUTH_DB_SCHEMA", schema)
            for _ in range(2):
                result = await conn.execute(render_sql(sql))
                assert not (isinstance(result, (tuple, list)) and len(result) == 2 and result[1])
            assert await conn.fetchval("SELECT to_regclass($1) IS NOT NULL", f"{schema}.impersonations") is True
        finally:
            await conn.rollback()
