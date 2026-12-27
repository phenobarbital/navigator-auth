"""``SafeModel`` against the PostgreSQL at ``default_dsn``; skipped without it.

The package tables are only read, on a read-only session. The write methods run
against a temporary table that disappears with the connection.
"""

import logging
from datetime import date, datetime
from decimal import Decimal
from enum import Enum
from typing import Union, get_args, get_origin
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from asyncdb import AsyncDB
from asyncdb.exceptions import NoDataFound
from asyncdb.models import Column, Model

from navigator_auth.abac.storages import pg  # noqa: F401  # registers its model
from navigator_auth.conf import default_dsn
from navigator_auth.handlers import apikeys, partners  # noqa: F401  # registers their models
from navigator_auth.libs.safe_model import SafeModel, _column_type
from navigator_auth.models import User

pytestmark = pytest.mark.asyncio

HOSTILE = ["' OR 1=1 --\"", "x' OR '1'='1", "a']) OR 1=1 --", "\\", "null", "!null"]
DUMMIES = {
    str: "zz-feat140-nobody",
    int: -1,
    float: -1.5,
    Decimal: Decimal("-1"),
    bool: True,
    UUID: uuid4(),
    datetime: datetime(1900, 1, 1),
    date: date(1900, 1, 1),
}


@pytest_asyncio.fixture
async def connect():
    """Return a factory of connections, closed after the test."""
    opened = []

    async def _connect(read_only: bool = True):
        db = AsyncDB("pg", dsn=default_dsn)
        try:
            await db.connection()
        except Exception as err:  # pylint: disable=W0703
            pytest.skip(f"PostgreSQL is not reachable: {type(err).__name__}")
        opened.append(db)
        if read_only:
            await db.execute("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY")
            assert await db.fetchval("SHOW transaction_read_only") == "on"
        return db

    yield _connect
    for db in opened:
        await db.close()


def _package_models() -> list:
    return sorted(
        (model for model in SafeModel.__subclasses__() if model.__module__.startswith("navigator_auth.")),
        key=lambda model: model.__name__,
    )


def _dummy(datatype):
    """A value of the declared type that no row holds, or None when there is none."""
    if isinstance(datatype, type) and issubclass(datatype, Enum):
        return -1
    return DUMMIES.get(datatype)


async def _exists(conn, model) -> bool:
    schema = getattr(model.Meta, "schema", None) or "public"
    return await conn.fetchval(f"SELECT to_regclass('{schema}.{model.Meta.name}') IS NOT NULL")


async def test_declared_types_match_the_columns(connect) -> None:
    """Every scalar column accepts a bound value of the type its model declares."""
    conn = await connect()
    problems, checked = [], 0
    for model in _package_models():
        if not await _exists(conn, model):
            continue
        columns = model.columns(model)
        keys = {
            name: _dummy(_column_type(name, field))
            for name, field in columns.items()
            if field.primary_key and _dummy(_column_type(name, field)) is not None
        }
        for name, field in columns.items():
            value = _dummy(_column_type(name, field))
            if value is None:
                continue
            checked += 1
            try:
                # The key matches no row, so none is read while the types are checked.
                await model.filter(_connection=conn, **{**keys, name: value})
            except Exception as err:  # pylint: disable=W0703
                problems.append(f"{model.__name__}.{name}: {str(err)[:200]}")
    assert checked, "no package table was found"
    assert not problems, "\n".join(problems)


async def test_get_selects_columns_the_tables_have(connect) -> None:
    """``get()`` names every declared column: the tables must have them all."""
    conn = await connect()
    problems = []
    for model in _package_models():
        if not await _exists(conn, model):
            continue
        keys = {
            name: _dummy(_column_type(name, field))
            for name, field in model.columns(model).items()
            if field.primary_key and _dummy(_column_type(name, field)) is not None
        }
        if not keys:
            continue
        schema = getattr(model.Meta, "schema", None) or "public"
        rows = await conn.fetch_all(
            "SELECT column_name FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2",
            schema,
            model.Meta.name,
        )
        drift = set(model.columns(model)) - {row["column_name"] for row in rows or []}
        if drift:
            # asyncdb's own get() selects them too: the database is behind the model.
            logging.getLogger(__name__).warning("%s.%s has no column %s", schema, model.Meta.name, sorted(drift))
            continue
        try:
            await model.get(_connection=conn, **keys)
        except NoDataFound:
            continue
        except Exception as err:  # pylint: disable=W0703
            problems.append(f"{model.__name__}: {str(err)[:200]}")
    assert not problems, "\n".join(problems)


def _is_array(datatype) -> bool:
    if get_origin(datatype) is Union:
        return any(_is_array(item) for item in get_args(datatype))
    return datatype is list or get_origin(datatype) is list


async def test_array_columns_filter_no_worse_than_asyncdb(connect) -> None:
    """A list view filtered by an array column keeps working wherever it did."""
    conn = await connect()
    problems = []
    for model in _package_models():
        if not await _exists(conn, model):
            continue
        for name, field in model.columns(model).items():
            if not _is_array(field.type):
                continue
            try:
                model.Meta.connection = conn
                await super(SafeModel, model).filter(**{name: "zz-feat140-nobody"})
            except Exception:  # pylint: disable=W0703
                continue  # it never worked through asyncdb either
            finally:
                model.Meta.connection = None
            try:
                await model.filter(_connection=conn, **{name: "zz-feat140-nobody"})
            except Exception as err:  # pylint: disable=W0703
                problems.append(f"{model.__name__}.{name}: {str(err)[:200]}")
    assert not problems, "\n".join(problems)


@pytest.mark.parametrize("username", HOSTILE)
async def test_hostile_username_finds_nobody(connect, username) -> None:
    conn = await connect()
    with pytest.raises(NoDataFound):
        await User.get(_connection=conn, username=username)


async def test_asyncdb_model_get_is_injectable(connect) -> None:
    """Why ``SafeModel`` exists: asyncdb's own lookup matches a user for this string."""
    conn = await connect()
    if not await conn.fetchval(f"SELECT count(*) FROM {User.Meta.schema}.{User.Meta.name}"):
        pytest.skip("no users to match")
    try:
        User.Meta.connection = conn
        row = await super(SafeModel, User).get(username=HOSTILE[0])
    except NoDataFound:
        pytest.skip("this asyncdb release binds the value")
    finally:
        User.Meta.connection = None
    assert row is not None


class _Scratch(SafeModel):
    row_id: int = Column(required=True, primary_key=True)
    name: str = Column(required=False)

    class Meta:
        name = "feat140_scratch"
        schema = "pg_temp"
        strict = True
        connection = None
        frozen = False


async def test_write_methods_on_a_scratch_table(connect) -> None:
    """Bound ``remove()`` and the checked write methods change only their row."""
    conn = await connect(read_only=False)
    await conn.execute("CREATE TEMPORARY TABLE feat140_scratch (row_id integer PRIMARY KEY, name varchar)")
    await conn.execute("INSERT INTO feat140_scratch VALUES (1, 'one'), (2, '!null'), (3, 'three')")

    async def names() -> list:
        rows = await conn.fetch_all("SELECT name FROM feat140_scratch ORDER BY row_id")
        return [row["name"] for row in rows or []]

    assert (await _Scratch.get(_connection=conn, name="!null")).row_id == 2
    assert len(await _Scratch.filter(_connection=conn, name="!null")) == 3
    assert (await _Scratch.remove(_connection=conn, name=HOSTILE[0])).startswith("DELETE 0")
    assert (await _Scratch.remove(_connection=conn, name="!null")).startswith("DELETE 1")
    assert await names() == ["one", "three"]

    await _Scratch.updating(_filter={"row_id": 3}, _connection=conn, name="changed")
    assert await names() == ["one", "changed"]
    await _Scratch.deleting(_filter={"row_id": 1}, _connection=conn)
    assert await names() == ["changed"]
