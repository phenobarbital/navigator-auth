"""Audited, short-lived impersonation (FEAT-149): setting, record, rule, JWT profile and listeners."""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio

from navigator_auth import conf
from navigator_auth.conf import AUTH_DB_SCHEMA, AUTH_GROUPS_TABLE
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
from tests.fixtures.mfa import mfa_db, mfa_user_factory  # noqa: F401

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


def _deadline(seconds: int) -> datetime:
    return datetime.now(timezone.utc) + timedelta(seconds=seconds)


@pytest.mark.asyncio
@pytest.mark.parametrize("selectors", [{}, {"impersonation_id": str(uuid.uuid4()), "user_id": 7}])
async def test_end_requires_one_selector(selectors):
    """Invalid selectors and end reasons raise before any statement runs."""
    conn = _Conn([])
    with pytest.raises(ValueError, match="exactly one"):
        await impersonation.end_impersonations(conn, reason="revoked", ended_by=None, **selectors)
    with pytest.raises(ValueError, match="unknown end reason"):
        await impersonation.end_impersonations(conn, reason="other", ended_by=None, user_id=7)
    conn.fetchval.assert_not_awaited()


@pytest.mark.asyncio
async def test_record_states(store):
    """Bind every start field and preserve deadlines and the first end attribution."""
    record = await impersonation.open_impersonation(store, kind="jwt", actor_id=_ACTOR, target_id=_TARGET, ttl=900)
    for update in (
        {"id": uuid.uuid4()},
        {"kind": "troctoken"},
        {"actor_user_id": _ACTOR + 1},
        {"target_user_id": _TARGET + 1},
    ):
        wrong = record.model_copy(update=update)
        assert await impersonation.start_impersonation(store, wrong, deadline=_deadline(600), user={}) is None
    assert await impersonation.start_impersonation(store, record, deadline=_deadline(-60), user={}) is None
    started = await impersonation.start_impersonation(store, record, deadline=_deadline(4000), user={})
    assert started.live and started.expires_at == record.expires_at
    assert await impersonation.start_impersonation(store, record, deadline=_deadline(600), user={}) is None

    async with await store["authdb"].acquire() as conn:
        (ended,) = await impersonation.end_impersonations(
            conn, reason="deleted", ended_by=_ACTOR, impersonation_id=str(record.id)
        )
        assert ended.id == record.id and ended.started_at == started.started_at
        assert ended.ended_at is not None and not ended.live
        assert (ended.end_reason, ended.ended_by) == ("deleted", _ACTOR)
        assert (
            await impersonation.end_impersonations(
                conn, reason="revoked", ended_by=_ACTOR + 1, impersonation_id=str(record.id)
            )
            == []
        )
    assert await impersonation.get_impersonation(store, str(record.id)) == ended

    ticket = await impersonation.open_impersonation(
        store, kind="troctoken", actor_id=_ACTOR, target_id=_TARGET, ttl=300
    )
    deadline = _deadline(3600)
    started_ticket = await impersonation.start_impersonation(store, ticket, deadline=deadline, user={})
    assert started_ticket.live and started_ticket.expires_at == deadline > ticket.expires_at

    reverse = await impersonation.open_impersonation(
        store, kind="troctoken", actor_id=_TARGET, target_id=_ACTOR, ttl=300
    )
    try:
        async with await store["authdb"].acquire() as conn:
            rows = await impersonation.end_impersonations(conn, reason="revoked", ended_by=None, user_id=_ACTOR)
        assert {row.id: row.started_at for row in rows} == {ticket.id: started_ticket.started_at, reverse.id: None}
        assert await impersonation.start_impersonation(store, reverse, deadline=_deadline(3600), user={}) is None
    finally:
        async with await store["authdb"].acquire() as conn:
            await conn.fetchval(f"DELETE FROM {AUTH_DB_SCHEMA}.impersonations WHERE id = $1 RETURNING id", reverse.id)


@pytest.mark.asyncio
async def test_rule_matrix(store, mfa_user_factory, monkeypatch):  # noqa: F811
    """Apply stored issuer and target policies with the mapped target veto."""
    actor = (await mfa_user_factory(superuser=True))["user_id"]
    target = (await mfa_user_factory())["user_id"]
    inactive_actor = (await mfa_user_factory(superuser=True, active=False))["user_id"]
    inactive_target = (await mfa_user_factory(active=False))["user_id"]
    custom_actor = (await mfa_user_factory())["user_id"]
    custom_target = (await mfa_user_factory())["user_id"]
    allowed = impersonation.impersonation_allowed
    monkeypatch.setattr(conf, "AUTH_IMPERSONATION_GROUPS", frozenset({"superuser", "security_admin"}))
    assert await allowed(store, actor, target, {}) is True
    assert await allowed(store, actor, target, {"superuser": True}) is False
    assert await allowed(store, actor, target, {"groups": ["superuser"]}) is False
    assert await allowed(store, actor, actor, {}) is False
    assert await allowed(store, target, custom_target, {}) is False
    assert await allowed(store, actor, 2_000_000_999, {}) is False
    assert await allowed(store, 2_000_000_999, target, {}) is False
    assert await allowed(store, inactive_actor, target, {}) is False
    assert await allowed(store, actor, inactive_target, {}) is False
    monkeypatch.setattr(conf, "AUTH_IMPERSONATION_GROUPS", frozenset())
    assert await allowed(store, actor, target, {}) is False

    groups = f"{AUTH_DB_SCHEMA}.{AUTH_GROUPS_TABLE}"
    memberships = f"{AUTH_DB_SCHEMA}.user_groups"
    async with await store["authdb"].acquire() as conn:
        # Seeded groups can occupy IDs still ahead of the shared sequence.
        for _ in range(3):
            nonce = uuid.uuid4()
            group_name = "imp_" + nonce.hex[:12]
            group_id = await conn.fetchval(
                f"INSERT INTO {groups} (group_id, group_name, is_active) OVERRIDING SYSTEM VALUE "
                "VALUES ($1, $2, true) ON CONFLICT (group_id) DO NOTHING RETURNING group_id",
                1_000_000_000 + nonce.int % 1_000_000_000,
                group_name,
            )
            if group_id is not None:
                break
        else:
            pytest.fail("Could not allocate an ID for the temporary impersonation group")
    try:
        async with await store["authdb"].acquire() as conn:
            for member in (custom_actor, custom_target):
                assert (
                    await conn.fetchval(
                        f"INSERT INTO {memberships} (user_id, group_id) VALUES ($1, $2) RETURNING user_id",
                        member,
                        group_id,
                    )
                    == member
                )
        monkeypatch.setattr(conf, "AUTH_IMPERSONATION_GROUPS", frozenset({group_name}))
        assert await allowed(store, custom_actor, target, {}) is True
        assert await allowed(store, actor, target, {}) is False
        assert await allowed(store, custom_actor, actor, {}) is False
        assert await allowed(store, custom_actor, custom_target, {}) is False
        async with await store["authdb"].acquire() as conn:
            assert (
                await conn.fetchval(
                    f"UPDATE {groups} SET is_active = false WHERE group_id = $1 RETURNING group_id", group_id
                )
                == group_id
            )
        assert await allowed(store, custom_actor, target, {}) is False
    finally:
        async with await store["authdb"].acquire() as conn:
            await conn.fetchval(f"DELETE FROM {memberships} WHERE group_id = $1 RETURNING user_id", group_id)
            await conn.fetchval(f"DELETE FROM {groups} WHERE group_id = $1 RETURNING group_id", group_id)

    for unavailable in (_app(None), _app(1), _app(error=RuntimeError())):
        with pytest.raises(IdentityStoreUnavailable):
            await allowed(unavailable, actor, target, {})


@pytest.mark.asyncio
async def test_events_follow_the_record(store, monkeypatch):
    """Publish only committed starts and explicit ends of started records."""
    sent = MagicMock()
    monkeypatch.setattr(impersonation, "publish", sent)
    record = await impersonation.open_impersonation(store, kind="jwt", actor_id=_ACTOR, target_id=_TARGET, ttl=900)
    unstarted = await impersonation.open_impersonation(
        store, kind="troctoken", actor_id=_ACTOR, target_id=_TARGET, ttl=300
    )
    expired = await impersonation.open_impersonation(store, kind="jwt", actor_id=_ACTOR, target_id=_TARGET, ttl=900)
    async with await store["authdb"].acquire() as conn:
        assert (
            await conn.fetchval(
                f"UPDATE {AUTH_DB_SCHEMA}.impersonations SET created_at = now() - interval '3 minutes', "
                "started_at = now() - interval '2 minutes', expires_at = now() - interval '1 minute' "
                "WHERE id = $1 RETURNING id",
                expired.id,
            )
            == expired.id
        )
    user = {"user_id": _TARGET, "username": "target", "email": "target@example.com", "session_id": "unused"}
    deadline = _deadline(600)
    started = await impersonation.start_impersonation(store, record, deadline=deadline, user=user)
    sent.assert_called_once()
    app, event = sent.call_args.args
    assert app is store and isinstance(event, impersonation.ImpersonationStarted)
    assert (event.user_id, event.impersonation_id, event.actor_user_id) == (_TARGET, str(record.id), _ACTOR)
    assert event.expires_at == started.expires_at == deadline
    assert event.username == user["username"] and not hasattr(event, "session_id")
    assert await impersonation.start_impersonation(store, record, deadline=_deadline(600), user=user) is None
    sent.assert_called_once()
    sent.reset_mock()

    async with await store["authdb"].acquire() as conn:
        await conn.transaction()
        try:
            rolled_back = await impersonation.end_impersonations(
                conn, reason="logout", ended_by=_ACTOR, user_id=_TARGET
            )
            assert {row.id for row in rolled_back} == {record.id, unstarted.id}
        finally:
            await conn.rollback()
    sent.assert_not_called()
    assert await impersonation.get_impersonation(store, str(record.id)) == started

    async with await store["authdb"].acquire() as conn:
        await conn.transaction()
        try:
            rows = await impersonation.end_impersonations(conn, reason="revoked", ended_by=_ACTOR, user_id=_TARGET)
        except BaseException:
            await conn.rollback()
            raise
        await conn.commit()
    sent.assert_not_called()
    assert {row.id for row in rows} == {record.id, unstarted.id}
    impersonation.publish_ended(store, rows)
    impersonation.publish_ended(store, [])
    sent.assert_called_once()
    app, event = sent.call_args.args
    assert app is store and isinstance(event, impersonation.ImpersonationEnded)
    assert (event.user_id, event.impersonation_id, event.actor_user_id) == (_TARGET, str(record.id), _ACTOR)
    assert (event.end_reason, event.ended_by) == ("revoked", _ACTOR)
    assert event.username is None and event.email is None
