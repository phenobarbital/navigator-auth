"""asyncdb models whose filters never reach the SQL text.

``asyncdb`` before 2.16.6 writes the values of ``Model.get()``, ``filter()`` and
``remove()`` into the statement: text goes through ``repr()`` (which ends the
literal early on ``' OR 1=1 --"``), list items are not escaped at all, and the
value of a numeric column is copied as it is. Every version also reads the
strings ``"null"`` and ``"!null"`` as operators, so a client could ask for the
username ``!null`` and get the first user of the table.

:class:`SafeModel` binds the values instead. ``get()`` and ``remove()`` compare
them exactly; ``filter()``, the only one that list views call with a query
string, keeps the ``null`` / ``!null`` operators. The write methods still run in
asyncdb, which writes the key into the text: a key that is not plainly safe to
quote is refused.
"""

import re
from datetime import date, datetime, time
from decimal import Decimal
from enum import Enum
from typing import Any, Optional, Union, get_args, get_origin
from uuid import UUID

from asyncdb.exceptions import ConnectionMissing, DriverError, ModelError, NoDataFound
from asyncdb.models import Model
from datamodel.exceptions import ValidationError

_NULL = frozenset({"null", "NULL", "None"})
_NOT_NULL = frozenset({"!null", "!NULL"})
# Declared as text, but an integer user id in some deployments. Never a lookup key.
_AUDIT_COLUMNS = frozenset({"created_by", "updated_by", "modified_by"})
_INTEGER = re.compile(r"[+-]?[0-9]{1,19}")
_NUMBER = re.compile(r"[+-]?[0-9]+(\.[0-9]+)?|true|false", re.IGNORECASE)
_BOOLEANS = {"true": True, "t": True, "1": True, "false": False, "f": False, "0": False}


class _Unmatchable(Exception):
    """The value can never be stored, so no row matches it."""


def _column_type(name: str, field: Any) -> Any:
    """Return the scalar type of a column; a foreign key has the type of its target."""
    datatype = field.type
    if isinstance(datatype, type) and issubclass(datatype, Model):
        target = datatype.columns(datatype).get(name)
        datatype = target.type if target is not None else None
    return datatype


def _bind(name: str, value: Any, datatype: Any) -> Any:
    """Convert a filter value to what the driver expects for the column.

    Raises:
        DriverError: The value does not fit the column.
    """
    if isinstance(value, Enum):
        value = value.value
    if isinstance(value, (dict, list, tuple, set)):
        raise DriverError(f"Invalid filter value for {name}")
    try:
        if datatype is str:
            value = str(value)
        elif isinstance(value, str):
            if datatype is bool:
                value = _BOOLEANS[value.strip().lower()]
            elif datatype is int:
                if not _INTEGER.fullmatch(value.strip()):
                    raise ValueError(name)
                value = int(value)
            elif datatype in (float, Decimal, UUID):
                value = datatype(value)
            elif datatype in (date, datetime, time):
                value = datatype.fromisoformat(value)
    except (KeyError, ArithmeticError, ValueError) as err:
        raise DriverError(f"Invalid filter value for {name}") from err
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as err:
            raise _Unmatchable(name) from err
        if "\x00" in value:
            raise _Unmatchable(name)
    return value


def build_where(model: type[Model], filters: dict, *, operators: bool = False) -> tuple[str, list]:
    """Return the predicate (without ``WHERE``) and its bound values.

    Args:
        model: The model that declares the columns.
        filters: ``column=value`` pairs, ANDed. A list matches any of its items
            and ``None`` matches NULL. Names the model does not declare are ignored.
        operators: Read the strings ``null`` and ``!null`` as IS [NOT] NULL.

    Raises:
        DriverError: A value does not fit its column.
    """
    parts: list[str] = []
    params: list[Any] = []

    def placeholder(value: Any) -> str:
        params.append(value)
        return f"${len(params)}"

    for name, field in model.columns(model).items():
        if name not in filters:
            continue
        value = filters[name]
        datatype = _column_type(name, field)
        column = name
        if get_origin(datatype) is Union and {str, UUID} <= set(get_args(datatype)):
            # VARCHAR or UUID, depending on the deployment: compare the text.
            column, datatype = f"{name}::text", str
        elif datatype is str and name in _AUDIT_COLUMNS:
            column = f"{name}::text"
        if value is None or (operators and isinstance(value, str) and value in _NULL):
            parts.append(f"{name} IS NULL")
        elif operators and isinstance(value, str) and value in _NOT_NULL:
            parts.append(f"{name} IS NOT NULL")
        elif isinstance(value, (list, tuple)):
            bound = [placeholder(_bind(name, item, datatype)) for item in value if item is not None]
            clause = f"{column} IN ({', '.join(bound)})" if bound else "FALSE"
            parts.append(f"({clause} OR {name} IS NULL)" if None in value else clause)
        else:
            parts.append(f"{column} = {placeholder(_bind(name, value, datatype))}")
    return " AND ".join(parts), params


def _table(model: type[Model]) -> str:
    """Return the qualified table name of a model."""
    schema = getattr(model.Meta, "schema", None)
    return f"{schema}.{model.Meta.name}" if schema else model.Meta.name


def _hydrate(model: type[Model], row: Any) -> Model:
    """Build a model from a row, dropping the columns it does not declare."""
    fields = model.get_fields(model)
    return model(**{name: value for name, value in dict(row).items() if name in fields})


async def get_exact(model: Any, conn: Any, **filters: Any) -> Any:
    """Return the row equal to ``filters``, with every value bound.

    Same result and exceptions as ``Model.get()``. Works for any asyncdb model,
    such as a custom ``AUTH_USER_VIEW``. An object that is not an asyncdb model
    has its own ``get()``, which is called unchanged.

    Raises:
        NoDataFound: No row matches.
        ModelError: ``filters`` names no column.
        DriverError: The query failed, or a value does not fit its column.
        ValidationError: The stored row does not fit the model.
    """
    if not (isinstance(model, type) and issubclass(model, Model)):
        return await model.get(**filters)
    if not conn:
        raise ConnectionMissing(f"Missing Connection for Model: {model}")
    missing = f"Data not found over {model.Meta.name!s}"
    try:
        where, params = build_where(model, filters)
    except _Unmatchable:
        raise NoDataFound(message=missing) from None
    if not where:
        raise ModelError(f"A filter is required to get one {model.Meta.name}")
    table = _table(model)
    try:
        row = await conn.fetch_one(f"SELECT {','.join(model.columns(model))} FROM {table} WHERE {where}", *params)
    except Exception as err:
        raise DriverError(f"Error: Model GET over {table}: {err}") from err
    if not row:
        raise NoDataFound(message=missing)
    try:
        model.reset_values(model)
        return _hydrate(model, row)
    except ValidationError:
        raise
    except Exception as err:
        raise ModelError(f"Error on get {model.Meta.name}: {err}") from err


def _check_literal(name: str, value: Any, datatype: Any) -> None:
    """Refuse a value that asyncdb could not write as one plain SQL literal.

    Raises:
        ModelError: The value is not safe to write into the statement.
    """
    if isinstance(value, Enum):
        value = value.value
    if value is None or isinstance(value, (bool, int, float, Decimal, UUID, datetime, date, time)):
        return
    if isinstance(value, str):
        if datatype in (int, float, Decimal, bool, bytes):
            safe = _NUMBER.fullmatch(value) is not None
        else:
            safe = repr(value) == f"'{value}'" and value not in _NULL and value not in _NOT_NULL
        if safe:
            return
    raise ModelError(f"Invalid key value for {name}")


class SafeModel(Model):
    """Base of the package models: an asyncdb ``Model`` with bound filters."""

    @classmethod
    def _bound_connection(cls, connection: Any) -> Any:
        conn = connection if connection is not None else cls.Meta.connection
        if not conn:
            raise ConnectionMissing(f"Missing Connection for Model: {cls}")
        return conn

    @classmethod
    def _check_filter(cls, filters: Optional[dict], changes: Optional[dict] = None) -> None:
        """Check the row filter of a write, and the new values of the same columns.

        Raises:
            ModelError: The filter is empty, names no column, or a value is unsafe.
        """
        columns = cls.columns(cls)
        if not isinstance(filters, dict) or not filters or any(name not in columns for name in filters):
            raise ModelError(f"A valid filter is required to write over {cls.Meta.name}")
        for name, value in filters.items():
            datatype = _column_type(name, columns[name])
            _check_literal(name, value, datatype)
            if changes and name in changes:
                _check_literal(name, changes[name], datatype)

    def _check_key(self, extra: Optional[dict] = None) -> None:
        """Check the current and previous primary key, and ``extra`` filters, before a write."""
        for name, field in type(self).columns(type(self)).items():
            datatype = _column_type(name, field)
            if field.primary_key:
                _check_literal(name, getattr(self, name, None), datatype)
                _check_literal(name, self.old_value(name), datatype)
            if extra and name in extra:
                _check_literal(name, extra[name], datatype)

    @classmethod
    async def get(cls, *, _connection: Any = None, **kwargs: Any) -> "SafeModel":
        """Return one row; see :func:`get_exact`."""
        return await get_exact(cls, cls._bound_connection(_connection), **kwargs)

    @classmethod
    async def filter(cls, *args: Any, _connection: Any = None, **kwargs: Any) -> list:
        """Return the rows that match; unknown names are ignored, as in asyncdb."""
        conn = cls._bound_connection(_connection)
        # asyncdb reads these as a column list and a condition tree. Ignoring
        # them would return every row of the table.
        if args or ("where" in kwargs and "where" not in cls.columns(cls)):
            raise ModelError(f"filter() of {cls.Meta.name} takes column=value pairs only")
        try:
            where, params = build_where(cls, kwargs, operators=True)
        except _Unmatchable:
            return []
        table = _table(cls)
        sql = f"SELECT * FROM {table}" + (f" WHERE {where}" if where else "")
        try:
            rows = await conn.fetch_all(sql, *params)
        except Exception as err:
            raise DriverError(f"Error: Model GET over {table}: {err}") from err
        if not rows:
            return []
        try:
            cls.reset_values(cls)
            return [_hydrate(cls, row) for row in rows]
        except ValidationError:
            raise
        except Exception as err:
            raise ModelError(f"Error on filter {cls.Meta.name}: {err}") from err

    @classmethod
    async def remove(cls, *, _connection: Any = None, **kwargs: Any) -> str:
        """Delete the rows equal to ``kwargs``.

        Raises:
            ModelError: ``kwargs`` names no column (it would empty the table) or one
                the model does not declare.
            DriverError: The statement failed, or a value does not fit its column.
        """
        conn = cls._bound_connection(_connection)
        unknown = [name for name in kwargs if name not in cls.columns(cls)]
        try:
            where, params = build_where(cls, kwargs)
        except _Unmatchable:
            return f"DELETE 0: {kwargs!s}"
        if not where or unknown:
            raise ModelError(f"A valid filter is required to delete from {cls.Meta.name}")
        table = _table(cls)
        try:
            # fetch_all + RETURNING: conn.execute() returns errors instead of raising them.
            rows = await conn.fetch_all(f"DELETE FROM {table} WHERE {where} RETURNING 1", *params)
        except Exception as err:
            raise DriverError(message=f"Error on Delete over table {cls.Meta.name}: {err!s}") from err
        return f"DELETE {len(rows or [])}: {kwargs!s}"

    @classmethod
    async def updating(cls, *args: Any, _filter: Optional[dict] = None, _connection: Any = None, **kwargs: Any) -> list:
        """Update the rows that match ``_filter`` after checking its values."""
        cls._check_filter(args[0] if _filter is None and args else _filter, kwargs)
        return await super().updating(*args, _filter=_filter, _connection=_connection, **kwargs)

    @classmethod
    async def deleting(cls, *args: Any, _filter: Optional[dict] = None, _connection: Any = None, **kwargs: Any) -> list:
        """Delete the rows that match ``_filter`` after checking its values."""
        cls._check_filter(args[0] if _filter is None and args else _filter, kwargs)
        return await super().deleting(*args, _filter=_filter, _connection=_connection, **kwargs)

    async def update(self, **kwargs: Any) -> Any:
        """Save this row after checking its key."""
        self._check_key()
        return await super().update(**kwargs)

    async def save(self, **kwargs: Any) -> Any:
        """Insert or update this row after checking its key."""
        self._check_key()
        return await super().save(**kwargs)

    async def delete(self, _filter: Optional[dict] = None, **kwargs: Any) -> Any:
        """Delete this row after checking its key."""
        self._check_key(_filter)
        return await super().delete(_filter, **kwargs)

    async def fetch(self, **kwargs: Any) -> Any:
        """Reload this row after checking the filter values."""
        self._check_filter({name: value for name, value in kwargs.items() if name != "_connection"})
        return await super().fetch(**kwargs)
