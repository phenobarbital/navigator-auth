"""Audited, short-lived impersonation (FEAT-149): setting, record, rule, JWT profile and listeners."""

import json
import logging
import math
import time
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import jwt
import pytest
import pytest_asyncio
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from navigator_session import SESSION_ID, SESSION_KEY, SESSION_OBJECT
from navigator_session.conf import SESSION_REQUEST_KEY

from navigator_auth import auth as auth_module

from navigator_auth import conf
from navigator_auth.auth import AuthHandler
from navigator_auth.backends import idp as idp_module
from navigator_auth.backends.api import APIKeyAuth
from navigator_auth.backends.basic import BasicAuth
from navigator_auth.backends.idp import IdentityProvider
from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.conf import AUTH_DB_SCHEMA, AUTH_GROUPS_TABLE
from navigator_auth.mfa.migrations import render_sql
from navigator_auth.middlewares import strategies
from navigator_auth.migrations import catalog
from navigator_auth.exceptions import IdentityStoreUnavailable, InvalidAuth, InvalidIssuer, UserNotFound
from navigator_auth.events.dispatcher import AuthEvents, new_trace
from navigator_auth.events.types import ImpersonationEnded, ImpersonationStarted, UserCreated
from navigator_auth.security_state import active, impersonation
from navigator_auth.security_state import migrations as security_migrations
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

    assert not hasattr(active, "is_stored_superuser")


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
            # Both partial indexes, in the configured schema and in the substituted one.
            for owner in (AUTH_DB_SCHEMA, schema):
                for column in ("actor", "target"):
                    definition = await conn.fetchval(
                        "SELECT indexdef FROM pg_indexes WHERE schemaname = $1 AND indexname = $2",
                        owner,
                        f"impersonations_{column}_open_idx",
                    )
                    assert f"({column}_user_id, expires_at)" in definition
                    assert "WHERE (ended_at IS NULL)" in definition
        finally:
            await conn.rollback()

    # The readiness probe needs the relation in the configured schema.
    monkeypatch.setattr(security_migrations, "AUTH_DB_SCHEMA", "impersonation_absent_" + uuid.uuid4().hex)
    assert await security_state_tables_present(store["authdb"]) is False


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


_SECRET = "impersonation-test-secret-of-at-least-32-bytes"
_RID = "0b6f2a54-7a1e-4c57-9a2e-4f0b2d6c1a11"
_JTI = "5d9c1c1e-9d0f-4a57-8a2b-0f9a3c7e2b22"


def _mapper() -> BasicAuth:
    """A BasicAuth used for mapping only, without application wiring."""
    mapper = BasicAuth.__new__(BasicAuth)
    mapper.logger = logging.getLogger(__name__)
    mapper.user_property = "user"
    mapper.username_attribute = "username"
    mapper._user_attributes = []
    return mapper


def _auth(monkeypatch, **overrides) -> AuthHandler:
    """An AuthHandler without application wiring, as tests/test_jwt_issuer.py:91 builds it."""
    monkeypatch.setattr(idp_module, "SECRET_KEY", _SECRET)
    auth = AuthHandler.__new__(AuthHandler)
    auth.logger = logging.getLogger(__name__)
    auth._idp = IdentityProvider()
    auth._json = json
    auth.verify_exceptions = AsyncMock(return_value=False)
    auth.backends = {}
    for name, value in overrides.items():
        setattr(auth, name, value)
    return auth


def _claims(**changes) -> dict:
    """The dedicated profile for record _RID, actor 7, target 42; ``changes`` overrides or drops (None) claims."""
    iat = int(time.time())
    claims = {
        "iss": conf.IMPERSONATION_ISSUER,
        "iat": iat,
        "exp": iat + 900.5,
        "jti": _JTI,
        "user": 42,
        "username": "target",
        "user_id": 42,
        "impersonated_by": 7,
        "act": {"sub": "7"},
        "impersonation_id": _RID,
        SESSION_KEY: f"impersonation:{_RID}",
        **changes,
    }
    return {key: value for key, value in claims.items() if value is not None}


def _dedicated(**changes) -> str:
    """A signed token of ``_claims``."""
    return jwt.encode(_claims(**changes), _SECRET, "HS256")


def _request(token: str):
    return make_mocked_request("GET", "/resource", headers={"Authorization": f"Bearer {token}"})


_PROFILE_DEVIATIONS = {
    "unknown_issuer": lambda: _dedicated(iss="urn:other"),
    "wrong_signature": lambda: jwt.encode(_claims(), "x" * 40, "HS256"),
    "aud": lambda: _dedicated(aud="user"),
    "client_id": lambda: _dedicated(client_id="c"),
    "scope": lambda: _dedicated(scope="read"),
    "session_id": lambda: _dedicated(**{SESSION_ID: "abc"}),
    "bool_user_id": lambda: _dedicated(user_id=True, user=True),
    "bool_actor": lambda: _dedicated(impersonated_by=True, act={"sub": "True"}),
    "alias": lambda: _dedicated(user=43),
    "act": lambda: _dedicated(act={"sub": "8"}),
    "upper_id": lambda: _dedicated(impersonation_id=_RID.upper(), **{SESSION_KEY: f"impersonation:{_RID.upper()}"}),
    "upper_jti": lambda: _dedicated(jti=_JTI.upper()),
    "session_key": lambda: _dedicated(**{SESSION_KEY: "target"}),
    "tenant": lambda: "t:" + _dedicated(),
    "short": lambda: _dedicated(exp=int(time.time()) + 59),
    "long": lambda: _dedicated(exp=int(time.time()) + 3601),
    "float_iat": lambda: _dedicated(iat=time.time() - 1),
    "future_iat": lambda: _dedicated(iat=int(time.time()) + 10, exp=int(time.time()) + 910),
    "nan_exp": lambda: _dedicated(exp=math.nan),
    "inf_exp": lambda: _dedicated(exp=math.inf),
    "expired_in_leeway": lambda: _dedicated(iat=int(time.time()) - 900, exp=time.time() - 5),
    **{f"missing_{name}": (lambda name=name: _dedicated(**{name: None})) for name in _claims()},
}


@pytest.mark.parametrize("case", list(_PROFILE_DEVIATIONS))
@pytest.mark.asyncio
async def test_jwt_profile(monkeypatch, case):
    """Only the complete dedicated profile is accepted; every deviation is a 401 before any record is read."""
    live = AsyncMock()
    auth = _auth(monkeypatch, backends={"BasicAuth": _mapper()}, _impersonation_live=live)
    handler = AsyncMock()
    with pytest.raises(web.HTTPUnauthorized) as err:
        await auth.auth_middleware(_request(_PROFILE_DEVIATIONS[case]()), handler)
    if case == "unknown_issuer":
        assert json.loads(err.value.text)["code"] == "invalid_issuer"
    live.assert_not_awaited()
    handler.assert_not_awaited()


def _record(**changes) -> impersonation.Impersonation:
    data = {
        "id": _RID,
        "kind": "jwt",
        "actor_user_id": 7,
        "target_user_id": 42,
        "expires_at": _deadline(900),
        "started_at": _deadline(0),
        "ended_at": None,
        "ended_by": None,
        "end_reason": None,
        "live": True,
        **changes,
    }
    return impersonation.Impersonation(**data)


def _wire(monkeypatch, auth: AuthHandler, *, record=None, users=None, allowed=True):
    """Double the record read, the two user loads and the rule."""
    users = users or {
        7: {"user_id": 7, "username": "actor", "is_active": True},
        42: {"user_id": 42, "username": "target", "is_active": True},
    }

    async def user_from_id(uid, **kwargs):
        value = users[uid]
        if isinstance(value, Exception):
            raise value
        return value

    auth._idp.user_from_id = user_from_id
    get = AsyncMock(side_effect=record) if isinstance(record, Exception) else AsyncMock(return_value=record)
    rule = AsyncMock(side_effect=allowed) if isinstance(allowed, Exception) else AsyncMock(return_value=allowed)
    monkeypatch.setattr(auth_module, "get_impersonation", get)
    monkeypatch.setattr(auth_module, "impersonation_allowed", rule)


_INACTIVE = {"user_id": 0, "username": "x", "is_active": False}
_ACTIVE = {"user_id": 0, "username": "target", "is_active": True}
_REFUSALS = {
    "absent": ({"record": None}, 401),
    "not_live": ({"record": {"live": False}}, 401),
    "other_kind": ({"record": {"kind": "troctoken"}}, 401),
    "other_actor": ({"record": {"actor_user_id": 8}}, 401),
    "other_target": ({"record": {"target_user_id": 43}}, 401),
    "inactive_actor": ({"users": {7: _INACTIVE, 42: _ACTIVE}}, 401),
    "inactive_target": ({"users": {7: _ACTIVE, 42: _INACTIVE}}, 401),
    "missing_user": ({"users": {7: _ACTIVE, 42: UserNotFound("gone")}}, 401),
    "renamed_target": ({"users": {7: _ACTIVE, 42: {**_ACTIVE, "username": "other"}}}, 401),
    "rule": ({"allowed": False}, 401),
    "record_store": ({"record": SecurityStateError("down")}, 503),
    "user_store": ({"users": {7: IdentityStoreUnavailable(), 42: _ACTIVE}}, 503),
    "rule_store": ({"allowed": IdentityStoreUnavailable()}, 503),
    "no_mapper": ({"backends": {}}, 503),
}


@pytest.mark.parametrize("case", list(_REFUSALS))
@pytest.mark.asyncio
async def test_impersonated_request_refusals(monkeypatch, case):
    """Record and user checks: 401 session_ended on denial, 503 on an unavailable store."""
    options, status = _REFUSALS[case]
    options = dict(options)
    record = options.pop("record", {})
    if isinstance(record, dict):
        record = _record(**record)
    auth = _auth(monkeypatch, backends=options.pop("backends", {"BasicAuth": _mapper()}))
    _wire(monkeypatch, auth, record=record, **options)
    handler = AsyncMock()
    request = _request(_dedicated())
    with pytest.raises(web.HTTPError) as err:
        await auth.auth_middleware(request, handler)
    assert err.value.status == status
    if status == 401:
        assert json.loads(err.value.text)["code"] == "session_ended"
    handler.assert_not_awaited()
    assert SESSION_OBJECT not in request and not request.get("authenticated")


@pytest.mark.asyncio
async def test_jwt_request_is_ephemeral(monkeypatch):
    """The identity exists during the handler only, and a dirty session is not left for the session middleware."""
    auth = _auth(monkeypatch, backends={"BasicAuth": _mapper()})
    _wire(monkeypatch, auth, record=_record())
    seen = []

    async def handler(request):
        session = request[SESSION_OBJECT]
        assert request[SESSION_REQUEST_KEY] is session
        assert request.user.id == 42 and request.user.username == "target"
        assert request["userdata"]["act"] == {"sub": "7"}
        assert request[SESSION_KEY] == f"impersonation:{_RID}"
        assert session.decode("user").username == "target"
        assert session["impersonator"] == {"user_id": 7, "username": "actor"}
        session["x"] = 1
        seen.append(session)
        raise web.HTTPFound("/next")

    request = _request(_dedicated())
    with pytest.raises(web.HTTPFound):
        await auth.auth_middleware(request, handler)
    assert len(seen) == 1 and seen[0].is_changed is False
    assert SESSION_OBJECT not in request and SESSION_REQUEST_KEY not in request


@pytest.mark.parametrize("allowed", [True, False, IdentityStoreUnavailable()], ids=["accepted", "refused", "down"])
@pytest.mark.asyncio
async def test_jwt_on_excluded_route(monkeypatch, allowed):
    """Optional authentication: one handler run, no identity or cookie fallback on refusal, a 503 is kept."""
    auth = _auth(monkeypatch, backends={"BasicAuth": _mapper()}, verify_exceptions=AsyncMock(return_value=True))
    _wire(monkeypatch, auth, record=_record(), allowed=allowed)
    cookie = AsyncMock()
    monkeypatch.setattr(auth_module, "get_session", cookie)
    handler = AsyncMock(return_value=web.Response())
    request = _request(_dedicated())
    if isinstance(allowed, Exception):
        with pytest.raises(web.HTTPServiceUnavailable):
            await auth.auth_middleware(request, handler)
        handler.assert_not_awaited()
    else:
        await auth.auth_middleware(request, handler)
        handler.assert_awaited_once_with(request)
        assert bool(request.get("authenticated")) is allowed
    cookie.assert_not_awaited()
    assert SESSION_OBJECT not in request and SESSION_REQUEST_KEY not in request


@pytest.mark.asyncio
async def test_refused_token_keeps_handler_session(monkeypatch):
    """A refused token installs nothing, so a session the excluded handler opens is not dropped."""
    auth = _auth(monkeypatch, backends={"BasicAuth": _mapper()}, verify_exceptions=AsyncMock(return_value=True))
    _wire(monkeypatch, auth, record=_record(), allowed=False)
    opened = MagicMock(is_changed=True)

    async def handler(request):
        request[SESSION_OBJECT] = request[SESSION_REQUEST_KEY] = opened
        return web.Response()

    request = _request(_dedicated())
    await auth.auth_middleware(request, handler)
    assert request[SESSION_OBJECT] is opened and request[SESSION_REQUEST_KEY] is opened
    assert opened.is_changed is True


@pytest.mark.asyncio
async def test_audit_listener(monkeypatch, caplog):
    """Both impersonation events audit the actor and redact private values on failure."""
    auditlog = MagicMock(log=AsyncMock())
    auth = _auth(monkeypatch, app={}, _auditlog=auditlog)
    common = {
        "trace_context": new_trace(),
        "user_id": 42,
        "username": "private-name",
        "impersonation_id": "2b715c9a-7fea-4631-8b47-c00599fc985a",
        "kind": "jwt",
        "actor_user_id": 17,
    }

    await auth._audit_impersonation(ImpersonationStarted(expires_at=_deadline(900), **common))
    await auth._audit_impersonation(ImpersonationEnded(end_reason="deleted", ended_by=17, **common))

    started, ended = (entry.args for entry in auditlog.log.await_args_list)
    assert (started[0].rule, ended[0].rule) == ("auth.impersonation.started", "auth.impersonation.ended")
    assert (started[1], started[2].id, started[2].username) == ("ALLOW", 17, "17")
    assert (
        "impersonation_id=2b715c9a-7fea-4631-8b47-c00599fc985a" in started[0].response
        and "actor=17" in started[0].response
        and "target=42" in started[0].response
    )
    assert (
        "impersonation_id=2b715c9a-7fea-4631-8b47-c00599fc985a" in ended[0].response
        and "actor=17" in ended[0].response
        and "target=42" in ended[0].response
        and "end_reason=deleted" in ended[0].response
        and "ended_by=17" in ended[0].response
    )
    assert "private-name" not in started[0].response and "private-name" not in ended[0].response

    auditlog.log.reset_mock(side_effect=False)
    auditlog.log.side_effect = RuntimeError("private-detail")
    with caplog.at_level(logging.WARNING, logger="Nav.Auth"):
        await auth._audit_impersonation(ImpersonationStarted(expires_at=_deadline(900), **common))
    assert "RuntimeError" in caplog.text
    assert "private-detail" not in caplog.text

    for enabled in (False, True):
        monkeypatch.setattr(auth_module, "ENABLE_AUDIT_LOG", enabled)
        configured = AuthHandler(enable_authdb=False, backends=("navigator_auth.backends.NoAuth",), authz_backends=())
        configured.setup(web.Application())
        assert configured.events._registry.has_subscribers(ImpersonationStarted) is enabled

        # Through the dispatcher: one entry per event when auditing is on, none when it is off.
        configured._auditlog = MagicMock(log=AsyncMock())
        events = (
            ImpersonationStarted(expires_at=_deadline(900), **common),
            ImpersonationEnded(end_reason="logout", ended_by=17, **common),
        )
        for event in events:
            configured.events.publish(event)
        await configured.events.drain()
        rules = sorted(entry.args[0].rule for entry in configured._auditlog.log.await_args_list)
        assert rules == (["auth.impersonation.ended", "auth.impersonation.started"] if enabled else [])

        # A failing audit backend does not reach the publisher, and nothing private is logged.
        configured._auditlog.log.side_effect = RuntimeError("private-detail")
        caplog.clear()
        for event in events:
            configured.events.publish(event)
        await configured.events.drain()
        assert "private-detail" not in caplog.text and "private-name" not in caplog.text


_BUS_DELIVERED: list = []


async def _configured_subscriber(event) -> None:
    """The subscriber named in the attach-bus test's event configuration."""
    _BUS_DELIVERED.append(type(event).__name__)


@pytest.mark.asyncio
async def test_attach_bus_ids_only():
    """Both events reach the attached bus as ids and times only; a failing bus never fails the caller."""
    events = AuthEvents()
    handler = f"{__name__}:_configured_subscriber"
    events.configure({"subscribers": [{"handler": handler, "events": ["ImpersonationEvent"], "forward_to_bus": True}]})
    old, bus = MagicMock(emit=AsyncMock()), MagicMock(emit=AsyncMock())
    events.attach_bus(old)
    events.attach_bus(bus)  # replaces the destination, subscribes only once
    record = _record()
    app = {**_app(record.model_dump(mode="json")), "auth_events": events}
    saved = list(_BUS_DELIVERED)
    _BUS_DELIVERED.clear()
    try:
        user = {"username": "private-name", "email": "private@example.test"}
        started = await impersonation.start_impersonation(app, record, deadline=_deadline(600), user=user)
        ended = record.model_copy(update={"ended_at": _deadline(0), "ended_by": 7, "end_reason": "deleted"})
        impersonation.publish_ended(app, [ended])
        events.publish(UserCreated(trace_context=new_trace(), user_id=42, username="private-name"))
        await events.drain()

        base = {"impersonation_id": _RID, "kind": "jwt", "actor_user_id": 7, "user_id": 42}
        sent = {call.args[0]: call.args[1] for call in bus.emit.await_args_list}
        assert bus.emit.await_count == 2
        assert sent == {
            "auth.ImpersonationStarted": {**base, "expires_at": started.expires_at.isoformat()},
            "auth.ImpersonationEnded": {**base, "end_reason": "deleted", "ended_by": 7},
        }
        assert "private" not in repr(sent)
        old.emit.assert_not_awaited()
        assert sorted(_BUS_DELIVERED) == ["ImpersonationEnded", "ImpersonationStarted"]

        bus.emit.side_effect = RuntimeError("private-detail")
        impersonation.publish_ended(app, [ended])
        await events.drain()
        assert bus.emit.await_count == 3
    finally:
        _BUS_DELIVERED[:] = saved


def _alternate_token(kind: str) -> str:
    """A signed impersonation bearer: the dedicated profile, or a ticket session token of the ordinary issuer."""
    return _dedicated() if kind == "jwt" else _dedicated(iss=conf.AUTH_TOKEN_ISSUER, **{SESSION_ID: "ticket-sid"})


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["jwt", "troctoken"])
async def test_alternate_consumers(monkeypatch, kind):
    """No consumer outside the main middleware accepts an impersonation bearer."""
    monkeypatch.setattr(idp_module, "SECRET_KEY", _SECRET)
    monkeypatch.setattr(strategies, "SECRET_KEY", _SECRET)
    token = _alternate_token(kind)
    idp = IdentityProvider()
    # A ticket session token carries a jti: answer "not revoked" without Redis.
    idp.access_token_storage = SimpleNamespace(is_revoked=AsyncMock(return_value=False))
    headers = {"Authorization": f"Bearer {token}"}

    def bearer_request():
        return make_mocked_request("GET", "/resource", headers=headers, app=web.Application())

    # APIKeyAuth declines without installing an identity.
    backend = object.__new__(APIKeyAuth)
    backend.logger = logging.getLogger(__name__)
    backend._idp, backend.scheme = idp, "Bearer"
    request = bearer_request()
    assert await backend.check_credentials(request) is False
    assert not request.get("authenticated") and SESSION_OBJECT not in request

    # The unified-middleware JWT strategy: Navigator's key, then a custom key with and without an issuer.
    # Navigator's key requires the ordinary issuer, so a dedicated token fails before the marker check (400).
    for options in ({}, {"secret_key": _SECRET}, {"secret_key": _SECRET, "issuer": conf.AUTH_TOKEN_ISSUER}):
        if kind == "troctoken" and options:
            continue  # with a custom key the issuer owner decides what its own claims mean
        with pytest.raises((web.HTTPBadRequest, web.HTTPForbidden)):
            await strategies.JWTStrategy(**options).validate(token, "Bearer", web.Application())

    provider = object.__new__(Oauth2Provider)
    provider.logger = logging.getLogger(__name__)
    provider._idp = idp
    provider._error_response = lambda error, message, status: web.json_response({"error": error}, status=status)
    assert (await provider.userinfo(bearer_request())).status == 401

    provider.get_payload = AsyncMock(return_value={"token": token, "client_id": "resource"})
    provider._merge_basic_auth = lambda request, payload: payload
    provider.client_storage = SimpleNamespace(get_client=AsyncMock(return_value=SimpleNamespace(client_secret="s")))
    provider._is_public_client = lambda caller: False
    provider._secret_matches = lambda stored, payload: True
    response = await provider.introspect(make_mocked_request("POST", "/oauth2/introspect"))
    assert (response.status, json.loads(response.body)) == (200, {"active": False})

    # The resource-server fallback of the provider.
    with pytest.raises((InvalidAuth, InvalidIssuer)):
        await provider.authenticate(bearer_request())
