"""Client input reaches the database as a bound value, never as SQL text (no database needed)."""

import logging
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from aiohttp import web
from asyncdb.exceptions import DriverError, ModelError, NoDataFound
from asyncdb.models import Column, Model

from navigator_auth.backends.idp import IdentityProvider
from navigator_auth.backends.oauth2.client_access import PostgresClientAccessStorage
from navigator_auth.backends.oauth2.client_backend import PostgresClientStorage
from navigator_auth.exceptions import IdentityStoreUnavailable, UserNotFound
from navigator_auth.handlers import apikeys, partners  # noqa: F401  # registers their models
from navigator_auth.abac.storages import pg  # noqa: F401  # registers its model
from navigator_auth.libs.safe_model import SafeModel
from navigator_auth.models import ClientAccess, Group, TenantClient, User, UserGroup

PAYLOADS = [
    "' OR 1=1 --\"",
    "' OR '1'='1",
    "o'brien",
    'a"b',
    "back\\slash' --",
    "x'; DROP TABLE auth.users; --",
    "null",
    "NULL",
    "None",
    "!null",
    "!NULL",
]


class _Conn:
    """Record every statement; answer reads with ``rows``."""

    def __init__(self, rows=(), error=None) -> None:
        self.rows = list(rows)
        self.error = error
        self.calls = []

    def _record(self, sql, args):
        self.calls.append((" ".join(sql.split()), args))
        if self.error:
            raise self.error

    async def fetch_one(self, sql, *args):
        self._record(sql, args)
        return self.rows[0] if self.rows else None

    async def fetch_all(self, sql, *args):
        self._record(sql, args)
        return self.rows or None

    def is_connected(self) -> bool:
        return True

    async def _update_(self, _model, **kwargs):
        self._record("UPDATE", ())
        return _model

    async def _delete_(self, _model, _filter=None, **kwargs):
        self._record("DELETE", ())
        return "DELETE 1"

    async def _updating_(self, _model, _filter=None, **kwargs):
        self._record("UPDATING", ())
        return []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def _pool(conn) -> SimpleNamespace:
    async def acquire():
        return conn

    return SimpleNamespace(acquire=acquire)


def _idp(conn, model=User) -> IdentityProvider:
    idp = object.__new__(IdentityProvider)
    idp.logger = logging.getLogger("test.safe_model")
    idp.app = {"authdb": _pool(conn)}
    idp.user_search = model
    idp.username_attribute = "username"
    idp.userid_attribute = "user_id"
    return idp


class CustomView(Model):
    """A deployment's own ``AUTH_USER_VIEW``: a plain asyncdb model."""

    user_id: int = Column(required=False, primary_key=True)
    username: str = Column(required=False)

    class Meta:
        name = "vw_custom_users"
        schema = "auth"
        strict = True
        connection = None


@pytest.fixture(autouse=True)
def _reset_connections():
    yield
    for model in (User, UserGroup, Group, TenantClient, ClientAccess, CustomView):
        model.Meta.connection = None


def test_every_package_model_binds_its_filters() -> None:
    """A new model of the package must not go back to the asyncdb filters."""

    def subclasses(cls):
        for sub in cls.__subclasses__():
            yield sub
            yield from subclasses(sub)

    unsafe = [
        model.__name__
        for model in subclasses(Model)
        if model.__module__.startswith("navigator_auth") and not issubclass(model, SafeModel)
    ]
    assert unsafe == []


@pytest.mark.asyncio
@pytest.mark.parametrize("payload", PAYLOADS)
@pytest.mark.parametrize("model", [User, CustomView])
async def test_get_user_binds_the_username(payload, model) -> None:
    """The login name is a parameter, also for ``null`` words and custom views."""
    conn = _Conn()
    with pytest.raises(UserNotFound):
        await _idp(conn, model).get_user(payload)
    ((sql, args),) = conn.calls
    assert sql.endswith("WHERE username = $1")
    assert args == (payload,)
    assert payload not in sql


@pytest.mark.asyncio
async def test_get_user_returns_the_model_and_drops_unknown_columns() -> None:
    conn = _Conn([{"user_id": 7, "username": "o'brien", "legacy_column": 1}])
    user = await _idp(conn).get_user("o'brien")
    assert isinstance(user, User)
    assert (user.user_id, user["username"]) == (7, "o'brien")


@pytest.mark.asyncio
@pytest.mark.parametrize("login", [None, ["a", "b']) OR 1=1 --"], {"$ne": ""}, "nul\x00", "\ud800"])
async def test_get_user_refuses_what_no_username_can_be(login) -> None:
    conn = _Conn([{"user_id": 1, "username": "admin"}])
    with pytest.raises(UserNotFound):
        await _idp(conn).get_user(login)
    assert conn.calls == []


@pytest.mark.asyncio
async def test_lookup_outage_is_still_identity_store_unavailable() -> None:
    conn = _Conn(error=RuntimeError("down"))
    with pytest.raises(IdentityStoreUnavailable):
        await _idp(conn).get_user("alice")
    with pytest.raises(IdentityStoreUnavailable):
        await _idp(conn).user_from_id(1)


@pytest.mark.asyncio
async def test_user_from_id_never_copies_text_into_a_numeric_comparison() -> None:
    conn = _Conn([{"user_id": 5, "username": "a"}])
    assert (await _idp(conn).user_from_id("5")).user_id == 5
    assert conn.calls[0][0].endswith("WHERE user_id = $1") and conn.calls[0][1] == (5,)
    with pytest.raises(IdentityStoreUnavailable):
        await _idp(conn).user_from_id("5 OR 1=1")
    assert len(conn.calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("payload", PAYLOADS)
async def test_oauth2_client_lookup_binds_the_client_id(payload) -> None:
    """``client_id`` of /oauth2/authorize arrives before any authentication."""
    conn = _Conn()
    request = SimpleNamespace(app={"authdb": _pool(conn)})
    assert await PostgresClientStorage().get_client(payload, request=request) is None
    ((sql, args),) = conn.calls
    assert sql.endswith("WHERE client_uid = $1") and args == (payload,)


@pytest.mark.asyncio
async def test_oauth2_client_outage_is_still_503() -> None:
    request = SimpleNamespace(app={"authdb": _pool(_Conn(error=RuntimeError("down")))})
    with pytest.raises(web.HTTPServiceUnavailable):
        await PostgresClientStorage().get_client("uid", request=request)


@pytest.mark.asyncio
async def test_client_access_filter_is_bound() -> None:
    conn = _Conn()
    request = SimpleNamespace(app={"authdb": _pool(conn)})
    assert await PostgresClientAccessStorage().check("3", "' OR 1=1 --\"", request=request) is False
    ((sql, args),) = conn.calls
    assert sql == "SELECT * FROM auth.client_access WHERE user_id = $1 AND client_uid = $2"
    assert args == (3, "' OR 1=1 --\"")


@pytest.mark.asyncio
async def test_filter_binds_lists_and_keeps_null_operators() -> None:
    conn = _Conn([{"group_id": 1, "group_name": "a", "legacy": True}])
    rows = await Group.filter(
        _connection=conn, group_name=["a", "b'] OR 1=1 --", None], client_id="null", created_by="!null", page="1"
    )
    assert [row.group_name for row in rows] == ["a"]
    ((sql, args),) = conn.calls
    assert sql == (
        "SELECT * FROM auth.groups WHERE (group_name IN ($1, $2) OR group_name IS NULL)"
        " AND client_id IS NULL AND created_by IS NOT NULL"
    )
    assert args == ("a", "b'] OR 1=1 --")
    assert await Group.filter(_connection=conn, group_name=[]) and conn.calls[-1] == (
        "SELECT * FROM auth.groups WHERE FALSE",
        (),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["1 OR 1=1", "1;", "true", "", {"$ne": 1}])
async def test_filter_refuses_a_value_that_does_not_fit_the_column(value) -> None:
    conn = _Conn()
    with pytest.raises(DriverError):
        await UserGroup.filter(_connection=conn, user_id=value)
    assert conn.calls == []


@pytest.mark.asyncio
async def test_varchar_or_uuid_column_is_compared_as_text() -> None:
    conn = _Conn()
    uid = uuid4()
    with pytest.raises(NoDataFound):
        await TenantClient.get(_connection=conn, client_uid=UUID(str(uid)))
    sql, args = conn.calls[0]
    assert sql.endswith("WHERE client_uid::text = $1") and args == (str(uid),)


@pytest.mark.asyncio
async def test_get_and_remove_need_a_real_filter() -> None:
    """Without a condition asyncdb read the first row, or emptied the table."""
    conn = _Conn()
    with pytest.raises(ModelError):
        await User.get(_connection=conn, unknown="x")
    for filters in ({}, {"unknown": "x"}, {"group_id": 1, "unknown": "x"}):
        with pytest.raises(ModelError):
            await Group.remove(_connection=conn, **filters)
    assert conn.calls == []


@pytest.mark.asyncio
async def test_remove_binds_and_ignores_null_operators() -> None:
    conn = _Conn([{"?column?": 1}])
    assert (await Group.remove(_connection=conn, group_name="!null")).startswith("DELETE 1:")
    assert conn.calls == [("DELETE FROM auth.groups WHERE group_name = $1 RETURNING 1", ("!null",))]


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["1 OR 1=1", "1' OR '1'='1", "!null", ["1"], {"$gt": 0}])
async def test_writes_refuse_an_unsafe_key(value) -> None:
    """asyncdb writes the key of a write into the statement, so it is checked first."""
    conn = _Conn()
    with pytest.raises(ModelError):
        await UserGroup.updating(_connection=conn, _filter={"user_id": value}, group_id=2)
    with pytest.raises(ModelError):
        await UserGroup.updating(_connection=conn, _filter={"user_id": 1}, user_id=value)
    with pytest.raises(ModelError):
        await UserGroup.deleting(_connection=conn, _filter={"user_id": value})
    row = UserGroup(user_id=1, group_id=2)
    with pytest.raises(ModelError):
        await row.delete({"user_id": value}, _connection=conn)
    row.user_id = value
    for write in (row.update, row.save, row.delete):
        with pytest.raises(ModelError):
            await write(_connection=conn)
    assert conn.calls == []


@pytest.mark.asyncio
async def test_writes_with_a_plain_key_still_run() -> None:
    conn = _Conn()
    row = UserGroup(user_id=1, group_id=2)
    assert await row.update(_connection=conn) is row
    assert await row.delete(_connection=conn) == "DELETE 1"
    assert await UserGroup.updating(_connection=conn, _filter={"user_id": "1", "group_id": 2}, created_by="o'b") == []
    assert [sql for sql, _ in conn.calls] == ["UPDATE", "DELETE", "UPDATING"]


@pytest.mark.asyncio
@pytest.mark.parametrize(("args", "kwargs"), [(("username",), {}), ((), {"where": {"user_id": 1}})])
async def test_filter_refuses_asyncdb_only_arguments(args, kwargs):
    """A condition that would be ignored must not return the whole table."""
    with pytest.raises(ModelError):
        await User.filter(*args, _connection=object(), **kwargs)
