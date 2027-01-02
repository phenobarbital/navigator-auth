"""Pluggable audit logging for the ABAC/PBAC Policy Decision Point.

The Policy Decision Point (:mod:`navigator_auth.abac.pdp`) records every access
decision through :class:`AuditLog`. The destination is selected with the
``NAVAUTH_AUDIT_BACKEND`` setting and can be one of three families:

============  ==========================================  =========================
Family        ``NAVAUTH_AUDIT_BACKEND`` values            Write mechanism
============  ==========================================  =========================
logger        ``log``                                     Python ``logger.info``
time-series   ``influx``                                  asyncdb point ``write``
OTLP only     ``otel``                                    bounded OTLP export
document      ``mongo``                                   asyncdb ``insert``
SQL           any other asyncdb driver (``pg``,           parameterised ``INSERT``
              ``postgres``, ``mysql``, ``mssql``,         via ``execute``
              ``sqlite``, ``oracle``, ...)
============  ==========================================  =========================

SQL drivers differ only in their parameter placeholder dialect. That mapping is
resolved by :func:`resolve_paramstyle` and the statement is assembled by the
pure helpers :func:`build_placeholders` / :func:`build_insert` / :func:`build_select`,
which are unit tested independently of any live database.

Tenant scoping
--------------
Every record carries an optional ``tenant`` so a multi-tenant deployment can
attribute — and, crucially, *read back* — audit entries per tenant.
:meth:`AuditLog.log` accepts a keyword-only ``tenant`` and threads it to every
write family (SQL column, document field, influx tag, logger message).
:meth:`AuditLog.query` reads entries back and **always** constrains by tenant to
prevent cross-tenant leakage. Structured ``query()`` is currently implemented
for SQL backends only; other families remain write-only and ``query()`` returns
an empty list with a warning (query the backing store directly).

OTLP export
-----------
With ``NAVAUTH_AUDIT_BACKEND=otel`` or ``NAVAUTH_AUDIT_OTEL_ENABLED`` an allowlisted copy of
each event is queued for OTLP delivery, independently of the primary write.
"""

import asyncio
import atexit
import copy
import json
import os
import re
import socket
import time
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from datetime import datetime, timezone
from enum import Enum
from ipaddress import ip_address
from types import SimpleNamespace
from typing import Any, TypedDict
from uuid import UUID
from navconfig.logging import logger
from navigator_auth.events.types import OAuthAuditEvent, is_safe_oauth_event
from navigator_auth.exceptions import ConfigError
from navigator_auth.conf import (
    ENVIRONMENT,
    DOMAIN,
    AUDIT_BACKEND,
    AUDIT_CREDENTIALS,
    AUDIT_DSN,
    AUDIT_TABLE,
    AUDIT_PARAMSTYLE,
    ENABLE_AUDIT_LOG,
    AUDIT_OTEL_ENABLED,
    AUDIT_OTEL_INCLUDE_CLIENT_IP,
    AUDIT_LOGIN_FAILURES,
    AUDIT_LOGIN_SUCCESSES,
)

# ---------------------------------------------------------------------------
# Backend families
# ---------------------------------------------------------------------------
#: Logger-only backend (no external dependency).
LOG_BACKEND = "log"

#: OTLP-only backend: no primary write.
OTEL_BACKEND = "otel"

#: Time-series backends (point/measurement write API).
TIMESERIES_BACKENDS = frozenset({"influx"})

#: Document/NoSQL backends (collection ``insert`` API).
DOCUMENT_BACKENDS = frozenset({"mongo", "documentdb"})

#: SQL parameter placeholder dialects per asyncdb driver name. Any driver not
#: listed here is still treated as SQL and falls back to ``NAVAUTH_AUDIT_PARAMSTYLE``.
SQL_PARAMSTYLES = {
    "pg": "numeric",        # asyncpg    -> $1, $2
    "postgres": "numeric",
    "mysql": "format",      # aiomysql   -> %s
    "mysqlclient": "format",
    "mariadb": "format",
    "mssql": "qmark",       # aioodbc    -> ?
    "sqlite": "qmark",
    "duckdb": "qmark",
    "oracle": "named",      # oracledb   -> :1, :2
}

#: Supported placeholder dialects and how each renders the *n*-th (1-based)
#: bind parameter.
_PARAMSTYLE_RENDERERS = {
    "numeric": lambda n: f"${n}",
    "format": lambda _n: "%s",
    "qmark": lambda _n: "?",
    "named": lambda n: f":{n}",
}


def resolve_paramstyle(backend: str, default: str = "format") -> str:
    """Return the SQL placeholder dialect for an asyncdb ``backend`` driver.

    Known drivers are resolved from :data:`SQL_PARAMSTYLES`; unmapped drivers
    fall back to ``default`` (configurable via ``NAVAUTH_AUDIT_PARAMSTYLE``).
    """
    return SQL_PARAMSTYLES.get(backend, default)


def build_placeholders(paramstyle: str, count: int) -> list[str]:
    """Build a list of ``count`` bind placeholders for a given ``paramstyle``.

    Raises:
        ValueError: if ``paramstyle`` is not a supported dialect.
    """
    try:
        render = _PARAMSTYLE_RENDERERS[paramstyle]
    except KeyError as exc:
        raise ValueError(
            f"Unsupported SQL paramstyle '{paramstyle}'. "
            f"Choose one of {sorted(_PARAMSTYLE_RENDERERS)}."
        ) from exc
    return [render(i + 1) for i in range(count)]


def build_insert(table: str, record: dict, paramstyle: str) -> tuple[str, list]:
    """Assemble a parameterised ``INSERT`` statement for ``record``.

    Returns a ``(sql, values)`` tuple where ``values`` preserves the column
    order used in the statement.
    """
    columns = ", ".join(record.keys())
    values = list(record.values())
    placeholders = ", ".join(build_placeholders(paramstyle, len(values)))
    sql = f"INSERT INTO {table} ({columns}) VALUES ({placeholders})"
    return sql, values


def build_select(
    table: str,
    conditions: list,
    paramstyle: str,
    *,
    order_by: str = None,
    descending: bool = True,
    limit: int = None,
    offset: int = None,
) -> tuple[str, list]:
    """Assemble a parameterised ``SELECT`` from equality/range conditions.

    Args:
        table: Fully-qualified table name.
        conditions: A list of ``(column, operator, value)`` triples, ANDed
            together — e.g. ``[("tenant", "=", t), ("timestamp", ">=", since)]``.
            The operator is a literal SQL comparison (``=``, ``>=``, ``<=``);
            the value is always bound as a placeholder.
        paramstyle: Placeholder dialect (see :func:`build_placeholders`).
        order_by: Optional column to sort by.
        descending: Sort direction when ``order_by`` is set.
        limit: Optional ``LIMIT``. Coerced to ``int`` (defence against injection
            since it is inlined, not bound).
        offset: Optional ``OFFSET``. Coerced to ``int``.

    Returns:
        A ``(sql, values)`` tuple; ``values`` preserves condition order.
    """
    values = [value for (_col, _op, value) in conditions]
    placeholders = build_placeholders(paramstyle, len(values))
    where_parts = [
        f"{col} {op} {ph}"
        for (col, op, _value), ph in zip(conditions, placeholders)
    ]
    sql = f"SELECT * FROM {table}"
    if where_parts:
        sql += " WHERE " + " AND ".join(where_parts)
    if order_by:
        sql += f" ORDER BY {order_by} {'DESC' if descending else 'ASC'}"
    if limit is not None:
        sql += f" LIMIT {int(limit)}"
    if offset:
        sql += f" OFFSET {int(offset)}"
    return sql, values


def _build_record(answer, status, user, host: str, *, tenant: str = None) -> dict:
    """Build a flat audit record usable by db and influx backends.

    ``tenant`` is optional so existing PDP callers are unaffected; when
    provided it is persisted as a first-class column/field for per-tenant reads.
    """
    return {
        "timestamp": datetime.now(timezone.utc),
        "environment": ENVIRONMENT,
        "domain": DOMAIN,
        "host": host,
        "status": status,
        "message": answer.response,
        "rule": getattr(answer, "rule", None),
        "username": user.username if hasattr(user, "username") else str(user),
        "user_id": user.id if hasattr(user, "id") else None,
        "tenant": tenant,
    }


# ---------------------------------------------------------------------------
# Telemetry projection (allowlist)
# ---------------------------------------------------------------------------
_OTEL_COUNTERS = ("enqueued", "rejected", "dropped_full", "failed_batches", "shutdown_timeouts")
_DECISIONS = {"ALLOW": ("Access allowed", 9), "DENY": ("Access denied", 13)}
_SOURCES = frozenset({"authorize", "resource", "filter", "guard", "direct"})
_HTTP_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"})
_FAILURE_SEVERITIES = {
    "rejected": 13,
    "invalid_request": 13,
    "rate_limited": 13,
    "mfa_refused": 13,
    "service_error": 17,
}
_LOGIN_ROUTE = "/api/v1/login"
_LOGIN_SUCCESS_ROUTES = frozenset({("GET", _LOGIN_ROUTE), ("POST", _LOGIN_ROUTE), ("POST", "/auth/mfa/verify")})
_LOGIN_PRIMARY_TIMEOUT = 0.25
_LOGIN_WRITE_TIMEOUT = 10.0  # a login write that outlives its request
_LOGIN_BACKLOG = 1000  # unfinished login writes kept per owner
_DECISION_PRIMARY_TIMEOUT = 5.0
_OAUTH_COUNTERS = ("rejected", "dropped_full", "timeouts", "failed_writes")
_OAUTH_SEVERITIES = {"success": 9, "refused": 13, "partial": 13, "failed": 17}
#: Low-cardinality fields exported as OTLP attributes. Targets and JTIs stay in the body only.
_OAUTH_ATTRIBUTES = ("outcome", "client_uid", "grant_type", "mode", "reason")
_EXECUTORS: dict[tuple[int, str], ThreadPoolExecutor] = {}
_DRIVERS = 4  # concurrent primary writes per owner, one driver each
_CLOSE_TIMEOUT = 5.0
_IDENTIFIER = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_NUMERIC = re.compile(r"[0-9]{1,128}")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

#: Borrowed guard sinks, one per PID, so a forked child never reuses a parent transport.
_GUARD_SINKS: dict = {}
#: Last emission time per diagnostic category.
_DIAGNOSTICS: dict = {}


class AuditContext(TypedDict, total=False):
    """Optional untrusted scalar inputs to the telemetry projection. Never persisted as SQL columns."""

    source: str
    org_id: int
    client_id: int
    actor_id: int | str
    action: str
    policy: str
    resource_type: str
    resource_id: str | int
    method: str
    route: str
    peer_ip: str


class _LoginRecord(SimpleNamespace):
    """Redacted login answer. Writers re-raise for it, so no driver error text is logged."""


class _OAuthRecord(_LoginRecord):
    """Projected OAuth event as an answer: ``response`` is its JSON, ``rule`` its name."""


def _diagnose(category: str) -> None:
    """Warn at most once a minute per category, without event or exception data."""
    if not _due(_DIAGNOSTICS, category):
        return
    logger.warning(f"Audit delivery problem: {category}")


def _audit_context(request: Any, source: str, **values: Any) -> AuditContext:
    """Build bounded request metadata without allowing extraction to escape."""
    context: AuditContext = {"source": source}
    try:
        context.update({key: value for key, value in values.items() if value is not None})
        context["method"] = getattr(request, "method", None)
        context["peer_ip"] = getattr(request, "remote", None)
        match_info = getattr(request, "match_info", None)
        route = getattr(match_info, "route", None)
        resource = getattr(route, "resource", None)
        route_template = getattr(resource, "canonical", None)
        if route_template is None:
            route_template = getattr(resource, "raw_match", None)
        if route_template is not None:
            context["route"] = route_template
    except Exception:  # noqa: BLE001 - telemetry context is best effort
        return {"source": source}
    return context


def login_outcomes(
    enabled: bool,
    backend: str,
    otel_enabled: bool,
    failures: bool | None,
    successes: bool | None,
) -> tuple[bool, bool]:
    """Resolve whether failed and completed logins are audited."""
    active = enabled and (backend == OTEL_BACKEND or otel_enabled)
    failures = active if failures is None else failures
    successes = active if successes is None else successes
    return bool(enabled and failures), bool(enabled and successes)


def _due(seen: dict[str, float], key: str) -> bool:
    """Allow one diagnostic per key each minute."""
    now = time.monotonic()
    previous = seen.get(key)
    if previous is not None and now - previous < 60:
        return False
    seen[key] = now
    return True


def _retrieve(task: Any) -> None:
    """Mark an abandoned write's error as seen."""
    if not task.cancelled():
        task.exception()


async def _bounded(write: Any, timeout: float) -> None:
    """Await a write for at most ``timeout``, then report it even if the driver ignores cancellation.

    asyncdb drivers return from ``finally`` blocks, which swallows ``CancelledError``,
    so ``asyncio.wait_for`` would report an aborted insert as written.
    """
    task = asyncio.ensure_future(write)
    try:
        done, _ = await asyncio.wait({task}, timeout=timeout)
    except asyncio.CancelledError:
        task.cancel()
        task.add_done_callback(_retrieve)
        raise
    if not done:
        task.cancel()
        task.add_done_callback(_retrieve)
        raise asyncio.TimeoutError
    task.result()


def _blocking_executor(kind: str) -> ThreadPoolExecutor:
    """Threads for blocking drivers: one bounded pool per process and kind of write."""
    key = (os.getpid(), kind)
    executor = _EXECUTORS.get(key)
    if executor is None:
        executor = _EXECUTORS.setdefault(
            key, ThreadPoolExecutor(max_workers=_DRIVERS, thread_name_prefix=f"audit-{kind}")
        )
    return executor


def _field(obj: Any, name: str) -> Any:
    """Read ``name`` from a mapping or an object."""
    if isinstance(obj, Mapping):
        return obj.get(name)
    return getattr(obj, name, None)


def _integer(value: Any) -> int | None:
    """Accept a non-negative 64-bit integer, never a boolean."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 2**63:
        return None
    return int(value)


def _decimal(value: Any) -> str | None:
    """Render an integer ID or numeric ID string as a decimal string."""
    if isinstance(value, str):
        return str(value) if _NUMERIC.fullmatch(value) else None
    number = _integer(value)
    return None if number is None else str(number)


def _identifier(value: Any) -> str | None:
    """Accept a bounded ASCII identifier without coercing objects."""
    if isinstance(value, Enum):
        value = value.value
    if isinstance(value, str) and _IDENTIFIER.fullmatch(value):
        return str(value)
    return None


def _resource_id(value: Any) -> str | None:
    """Accept only numeric or UUID identifiers, never names, paths or URIs."""
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, str) and _UUID.fullmatch(value):
        return str(value)
    return _decimal(value)


def _route(value: Any) -> str | None:
    """Accept a bounded route template without controls, query string or scheme."""
    if not isinstance(value, str) or not 0 < len(value) <= 256 or not value.startswith("/"):
        return None
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        return None
    if "?" in value or "#" in value or "://" in value:
        return None
    return str(value)


def _peer_ip(value: Any) -> str | None:
    """Return a valid transport peer address, only when the operator opted in."""
    # A zone id ("%...") is free text, so scoped addresses are refused.
    if not AUDIT_OTEL_INCLUDE_CLIENT_IP or not isinstance(value, str) or "%" in value:
        return None
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def _decision_attributes(answer: Any, status: str, user: Any, tenant: Any, context: Any) -> dict[str, str | int]:
    """Build the allowlisted attributes of one access decision."""
    context = context if isinstance(context, Mapping) else {}
    source = context.get("source")
    source = str(source) if isinstance(source, str) and source in _SOURCES else "direct"
    attributes: dict = {
        "event.name": "auth.access.decision",
        "auth.decision": str(status),
        "auth.source": source,
    }

    org_id = _integer(context.get("org_id"))
    client_id = _integer(context.get("client_id"))
    if org_id is not None and client_id is not None:
        attributes["auth.tenant"] = f"{org_id}:{client_id}"
        attributes["auth.org_id"] = org_id
        attributes["auth.client_id"] = client_id
    else:
        attributes["auth.tenant"] = _identifier(tenant)

    actor = None
    if user is not None:
        actor = _decimal(_field(user, "id"))
        if actor is None:
            actor = _decimal(_field(user, "user_id"))
    # Only the guard adapter may supply an actor, taken from its validated session.
    if actor is None and source == "guard":
        actor = _decimal(context.get("actor_id"))
    attributes["user.id"] = actor

    action = context.get("action")
    if action is None and source == "direct":
        actions = _field(answer, "actions")
        if isinstance(actions, (list, tuple)) and len(actions) == 1:
            action = actions[0]
    attributes["auth.action"] = _identifier(action)

    policy = context.get("policy")
    attributes["auth.policy"] = _identifier(_field(answer, "rule") if policy is None else policy)
    attributes["auth.resource.type"] = _identifier(context.get("resource_type"))
    attributes["auth.resource.id"] = _resource_id(context.get("resource_id"))

    method = context.get("method")
    if isinstance(method, str) and method in _HTTP_METHODS:
        attributes["http.request.method"] = str(method)
    attributes["http.route"] = _route(context.get("route"))
    attributes["client.address"] = _peer_ip(context.get("peer_ip"))
    return {key: value for key, value in attributes.items() if value is not None}


class AuditLog:
    """Pluggable audit logger.

    Supported NAVAUTH_AUDIT_BACKEND values
    ──────────────────────────────
    "log"     — Python logger only (no external dependency).
    "influx"  — InfluxDB via asyncdb influx driver (time-series point write).
    "mongo"   — MongoDB via asyncdb mongo driver (document insert).
    "otel"    — OTLP export only, no primary write.
    <driver>  — Any asyncdb SQL driver (e.g. "pg", "postgres", "mysql",
                "mssql", "sqlite", "oracle"). Requires NAVAUTH_AUDIT_DSN to be set.
                The placeholder dialect is auto-detected (see SQL_PARAMSTYLES)
                and can be overridden with NAVAUTH_AUDIT_PARAMSTYLE for unlisted drivers.
    """

    _backend: str
    _family: str
    _driver = None
    _paramstyle: str = None
    _otel = None
    _owns_sink: bool = False
    _login_failures: bool = False
    _login_successes: bool = False
    _login_primary = None
    _login_pending = None
    _oauth_pending = None
    _oauth_counts = None
    _slots = None
    _writes = "decision"

    def __init__(self) -> None:
        """Resolve the mode and validate enabled telemetry without connecting."""
        self._owns_sink = True
        self._configure(self._new_sink)

    def _configure(self, sink_factory) -> None:
        """Apply the mode matrix, taking the OTLP sink from ``sink_factory`` when active."""
        exclusive = ENABLE_AUDIT_LOG and AUDIT_BACKEND == OTEL_BACKEND
        active = ENABLE_AUDIT_LOG and (exclusive or AUDIT_OTEL_ENABLED)
        self._login_failures, self._login_successes = login_outcomes(
            ENABLE_AUDIT_LOG,
            AUDIT_BACKEND,
            AUDIT_OTEL_ENABLED,
            AUDIT_LOGIN_FAILURES,
            AUDIT_LOGIN_SUCCESSES,
        )

        if exclusive:
            # No host lookup, DSN or driver: there is no primary write.
            self.host = ""
            self._backend = OTEL_BACKEND
            self._family = self._resolve_family(self._backend)
            self._otel = sink_factory()
            return

        self.host = socket.gethostbyname(socket.gethostname())
        if ENABLE_AUDIT_LOG:
            # Automatic fallback for non-production environments to avoid noise
            if ENVIRONMENT in ('development', 'testing') and AUDIT_BACKEND == 'influx':
                self._backend = LOG_BACKEND
            else:
                self._backend = AUDIT_BACKEND
        else:
            self._backend = LOG_BACKEND

        self._family = self._resolve_family(self._backend)

        if self._family == "timeseries":
            self._init_influx()
        elif self._family == "document":
            self._init_driver()
        elif self._family == "sql":
            self._paramstyle = resolve_paramstyle(self._backend, AUDIT_PARAMSTYLE)
            self._init_driver()

        if active:
            self._otel = sink_factory()

    @staticmethod
    def _new_sink():
        """Build an OTLP sink, importing the transport only when export is enabled."""
        from .otel import _OtelAuditSink

        return _OtelAuditSink()

    @classmethod
    def _borrow_guard_sink(cls):
        """Return this process's guard sink, registering its bounded exit drain once."""
        pid = os.getpid()
        sink = _GUARD_SINKS.get(pid)
        if sink is None:
            candidate = cls._new_sink()
            # Atomic: a losing candidate has no worker yet and is simply discarded.
            sink = _GUARD_SINKS.setdefault(pid, candidate)
            if sink is candidate:
                atexit.register(cls._drain_guard_sink, pid)
        return sink

    @staticmethod
    def _drain_guard_sink(pid: int) -> None:
        """Drain the guard sink at exit, only in the process that created it."""
        sink = _GUARD_SINKS.get(pid)
        if sink is not None and os.getpid() == pid:
            sink.close(_CLOSE_TIMEOUT)

    @classmethod
    def _for_guard(cls) -> "AuditLog":
        """Create a fallback with its own primary and borrow the process guard sink when enabled."""
        instance = cls.__new__(cls)
        instance._configure(cls._borrow_guard_sink)
        return instance

    @staticmethod
    def _resolve_family(backend: str) -> str:
        """Classify a backend name into a write family."""
        if backend == LOG_BACKEND:
            return "log"
        if backend == OTEL_BACKEND:
            return "otel"
        if backend in TIMESERIES_BACKENDS:
            return "timeseries"
        if backend in DOCUMENT_BACKENDS:
            return "document"
        return "sql"

    # ------------------------------------------------------------------
    # Backend initialisers
    # ------------------------------------------------------------------

    def _init_influx(self):
        from asyncdb import AsyncDB
        from asyncdb.exceptions import DriverError

        try:
            self._driver = AsyncDB("influx", params=AUDIT_CREDENTIALS, timeout=_DECISION_PRIMARY_TIMEOUT)
        except DriverError as ex:
            raise ConfigError(
                f"Unable to start Audit Backend (influx): {ex}"
            ) from ex

    def _init_driver(self):
        """Initialise any DSN-based asyncdb driver (SQL or document)."""
        from asyncdb import AsyncDB
        from asyncdb.exceptions import DriverError

        if not AUDIT_DSN:
            raise ConfigError(f"NAVAUTH_AUDIT_DSN is required when NAVAUTH_AUDIT_BACKEND='{self._backend}'")
        try:
            self._driver = AsyncDB(self._backend, dsn=AUDIT_DSN)
        except DriverError as ex:
            raise ConfigError(
                f"Unable to start Audit Backend ({self._backend}): {ex}"
            ) from ex

    # ------------------------------------------------------------------
    # Logging methods
    # ------------------------------------------------------------------

    async def log(
        self,
        answer: Any,
        status: str,
        user: Any,
        *,
        tenant: str | None = None,
        context: AuditContext | None = None,
    ) -> None:
        """Record an access decision.

        Args:
            answer: The PDP decision object (exposes ``response`` and ``rule``).
            status: Decision status (e.g. ``"ALLOW"`` / ``"DENY"``).
            user: The subject; ``username`` and ``id`` are read if present.
            tenant: Optional tenant identifier persisted with the record so the
                entry can later be read back per tenant via :meth:`query`.
                Backwards-compatible: existing callers omit it.
            context: Optional structured metadata for the OTLP copy only.
        """
        if self._otel is not None:
            self._offer_decision(answer, status, user, tenant, context)
        await _bounded(self._log_primary(answer, status, user, tenant=tenant), _DECISION_PRIMARY_TIMEOUT)

    def _offer_decision(self, answer, status, user, tenant, context) -> None:
        """Queue the allowlisted copy of a decision. Never raises into the primary write."""
        try:
            event = _DECISIONS.get(status) if isinstance(status, str) else None
            if event is None:
                self._otel._reject()
                return
            body, severity = event
            self._otel.offer(body, severity, _decision_attributes(answer, status, user, tenant, context))
        except Exception:  # noqa: BLE001 - telemetry must not skip the primary write
            _diagnose("decision_export_failed")

    async def _log_primary(self, answer, status, user, *, tenant: str = None) -> None:
        """Run the single configured primary writer, if any."""
        if self._family == "otel":
            return
        if self._family == "log":
            self._log_to_logger(answer, status, user, tenant=tenant)
            return
        write = {"timeseries": self._log_to_influx, "document": self._log_to_document}.get(
            self._family, self._log_to_db
        )
        primary, driver = await self._lease_driver()
        call = partial(write, answer, status, user, tenant=tenant, driver=driver)
        if self._family != "timeseries":
            try:
                await call()
            finally:
                self._return_driver(primary, driver)
            return

        # The influx driver connects with a blocking HTTP call: keep it off the event loop.
        def blocking() -> None:
            asyncio.run(_bounded(call(), _DECISION_PRIMARY_TIMEOUT))

        try:
            future = asyncio.get_running_loop().run_in_executor(_blocking_executor(self._writes), blocking)
        except BaseException:
            self._return_driver(primary, driver)
            raise
        # The thread owns the driver until it finishes, even if the caller stops waiting.
        future.add_done_callback(partial(self._finish_blocking, primary, driver))
        await asyncio.shield(future)

    async def _lease_driver(self) -> tuple[bool, Any]:
        """Hand out a driver no other write is using.

        asyncdb ``connection()`` drops the connection its driver already holds, so
        concurrent writes must never share a driver. Drivers are created once and reused.
        """
        if self._slots is None:
            self._slots, self._spare, self._primary_leased = asyncio.Semaphore(_DRIVERS), [], False
        await self._slots.acquire()
        if not self._primary_leased:
            self._primary_leased = True
            return True, self._driver
        if self._spare:
            return False, self._spare.pop()
        try:
            clone = copy.copy(self)
            clone._init_primary()
        except BaseException:
            self._slots.release()
            raise
        return False, clone._driver

    def _return_driver(self, primary: bool, driver: Any) -> None:
        if primary:
            self._primary_leased = False
        else:
            self._spare.append(driver)
        self._slots.release()

    def _finish_blocking(self, primary: bool, driver: Any, future: Any) -> None:
        self._return_driver(primary, driver)
        if not future.cancelled():
            future.exception()  # retrieved here when the caller is already gone

    def _init_primary(self) -> None:
        """Create the driver of the configured family, keeping the application's loop handler."""
        loop = asyncio.get_running_loop()
        handler = loop.get_exception_handler()
        try:  # asyncdb driver constructors replace the loop's exception handler
            if self._family == "timeseries":
                self._init_influx()
            else:
                self._init_driver()
        finally:
            loop.set_exception_handler(handler)

    def _log_to_logger(self, answer, status, user, *, tenant: str = None):
        username = user.username if hasattr(user, "username") else user
        scope = f" [tenant={tenant}]" if tenant else ""
        logger.info(
            f"Access {status} by: {answer.response} to user {username}{scope}"
        )

    async def _log_to_influx(self, answer, status, user, *, tenant: str = None, driver: Any = None):
        from asyncdb.exceptions import DriverError

        async with await (driver or self._driver).connection() as conn:
            try:
                data = {
                    "measurement": "audit",
                    "location": ENVIRONMENT,
                    "domain": DOMAIN,
                    "timestamp": datetime.now(timezone.utc),
                    "fields": {"status": status},
                    "tags": {
                        "host": self.host,
                        "region": ENVIRONMENT,
                        "message": answer.response,
                        "answer": str(answer),
                        "username": user.username if hasattr(user, "username") else str(user),
                        "user": user.id if hasattr(user, "id") else None,
                        "tenant": tenant,
                    },
                }
                if isinstance(answer, _OAuthRecord):
                    # Tags are index labels: no target, JTI, client or user in them.
                    data["fields"] = {"status": status, "message": answer.response}
                    data["tags"] = {"host": self.host, "region": ENVIRONMENT, "event": answer.rule}
                    if tenant is not None:
                        data["tags"]["tenant"] = tenant
                await conn.write(data, bucket=AUDIT_CREDENTIALS["bucket"])
            except (TypeError, AttributeError, ValueError, DriverError) as ex:
                if isinstance(answer, _LoginRecord):
                    raise
                logger.error(f"InfluxDB: Error saving Audit Log: {ex}")

    async def _log_to_document(self, answer, status, user, *, tenant: str = None, driver: Any = None):
        """Insert the audit record as a document (e.g. MongoDB)."""
        from asyncdb.exceptions import DriverError

        record = _build_record(answer, status, user, self.host, tenant=tenant)
        async with await (driver or self._driver).connection() as conn:
            try:
                await conn.insert(AUDIT_TABLE, record)
            except (TypeError, AttributeError, ValueError, DriverError) as ex:
                if isinstance(answer, _LoginRecord):
                    raise
                logger.error(f"{self._backend}: Error saving Audit Log: {ex}")

    async def _log_to_db(self, answer, status, user, *, tenant: str = None, driver: Any = None):
        from asyncdb.exceptions import DriverError

        record = _build_record(answer, status, user, self.host, tenant=tenant)
        sql, values = build_insert(AUDIT_TABLE, record, self._paramstyle)
        async with await (driver or self._driver).connection() as conn:
            try:
                result = await self._execute_insert(conn, sql, values)
                # asyncdb returns [result, error] instead of raising.
                if isinstance(result, (list, tuple)) and len(result) == 2 and result[1]:
                    raise DriverError("audit insert failed")
            except (TypeError, AttributeError, ValueError, DriverError) as ex:
                if isinstance(answer, _LoginRecord):
                    raise
                logger.error(f"{self._backend}: Error saving Audit Log: {ex}")

    # ------------------------------------------------------------------
    # Login outcomes
    # ------------------------------------------------------------------

    async def _execute_insert(self, conn: Any, sql: str, values: list) -> Any:
        """Run the insert so that errors and cancellation propagate."""
        engine = getattr(conn, "engine", None) if self._backend in ("pg", "postgres") else None
        if engine is None:
            return await conn.execute(sql, *values)
        # asyncdb's pg execute() swallows both; use the asyncpg connection underneath.
        from asyncdb.exceptions import DriverError

        try:
            await engine().execute(sql, *values)
        except Exception:  # noqa: BLE001 - the server's text may carry record values
            raise DriverError("audit insert failed") from None
        return None

    async def log_login_failure(
        self,
        *,
        method: str,
        status_code: int,
        kind: str,
        peer_ip: str | None = None,
    ) -> None:
        """Record one terminal failed login.

        Args:
            method: ``GET`` or ``POST``.
            status_code: HTTP status, 400 to 599.
            kind: ``rejected``, ``invalid_request``, ``rate_limited``,
                ``mfa_refused`` or ``service_error``.
            peer_ip: Transport peer address, exported only on opt-in.

        Invalid input is dropped. Audit errors are isolated; cancellation propagates.
        """
        if not self._login_failures:
            return
        if not (
            isinstance(method, str)
            and method in ("GET", "POST")
            and isinstance(kind, str)
            and kind in _FAILURE_SEVERITIES
            and _integer(status_code) is not None
            and 400 <= status_code <= 599
        ):
            self._reject_login()
            return
        method, kind, status_code = str(method), str(kind), int(status_code)
        self._offer_login(
            "Login failed",
            _FAILURE_SEVERITIES[kind],
            {
                "event.name": "auth.login.failed",
                "auth.source": "login",
                "auth.failure.kind": kind,
                "http.request.method": method,
                "http.route": _LOGIN_ROUTE,
                "http.response.status_code": status_code,
            },
            peer_ip,
        )
        await self._write_login(
            _LoginRecord(
                response=f"Login failed {method} {_LOGIN_ROUTE} {status_code} {kind}",
                rule="auth.login.failed",
            ),
            "DENY",
            "anonymous",
        )

    async def log_login_success(
        self,
        *,
        method: str,
        route: str,
        peer_ip: str | None = None,
    ) -> None:
        """Record one completed login.

        Args:
            method: HTTP method of the completing request.
            route: Canonical route: ``/api/v1/login`` (GET, POST) or
                ``/auth/mfa/verify`` (POST).
            peer_ip: Transport peer address, exported only on opt-in.

        Invalid input is dropped. Audit errors are isolated; cancellation propagates.
        """
        if not self._login_successes:
            return
        if not (isinstance(method, str) and isinstance(route, str) and (method, route) in _LOGIN_SUCCESS_ROUTES):
            self._reject_login()
            return
        method, route = str(method), str(route)
        self._offer_login(
            "Login succeeded",
            9,
            {
                "event.name": "auth.login.succeeded",
                "auth.source": "login",
                "http.request.method": method,
                "http.route": route,
                "http.response.status_code": 200,
            },
            peer_ip,
        )
        await self._write_login(
            _LoginRecord(response=f"Login succeeded {method} {route} 200", rule="auth.login.succeeded"),
            "ALLOW",
            "authenticated",
        )

    def _reject_login(self) -> None:
        """Count and report a login event the projection refused."""
        _diagnose("login_event_rejected")
        if self._otel is None:
            return
        try:
            self._otel._reject()
        except Exception:  # noqa: BLE001 - audit must not change the login result
            _diagnose("login_export_failed")

    def _offer_login(self, body: str, severity: int, attributes: dict, peer_ip: Any) -> None:
        """Queue a login event before the primary write is awaited."""
        if self._otel is None:
            return
        try:
            address = _peer_ip(peer_ip)
            if address is not None:
                attributes["client.address"] = address
            self._otel.offer(body, severity, attributes)
        except Exception:  # noqa: BLE001 - audit must not change the login result
            _diagnose("login_export_failed")

    async def _write_login(self, record: _LoginRecord, status: str, subject: str) -> None:
        """Write the redacted login record, holding the request a bounded time."""
        if self._login_pending is None:
            self._login_pending = set()
        if len(self._login_pending) >= _LOGIN_BACKLOG:
            _diagnose("login_primary_overflow")
            return
        user = SimpleNamespace(username=subject, id=None)
        task = asyncio.create_task(self._persist_login(record, status, user))
        self._login_pending.add(task)
        task.add_done_callback(self._login_pending.discard)
        # The request waits a bounded time; the write itself keeps running.
        done, _ = await asyncio.wait({task}, timeout=_LOGIN_PRIMARY_TIMEOUT)
        if not done:
            _diagnose("login_primary_slow")

    async def _persist_login(self, record: _LoginRecord, status: str, user: Any) -> None:
        """Write one login record, reporting failures without their text."""
        try:
            writer = self if self._family in ("log", "otel") else self._login_writer()
            await _bounded(writer._log_primary(record, status, user, tenant=None), _LOGIN_WRITE_TIMEOUT)
        except asyncio.TimeoutError:
            _diagnose("login_primary_timeout")
        except Exception:  # noqa: BLE001 - audit must not change the login result
            _diagnose("login_primary_failed")

    def _login_writer(self) -> "AuditLog":
        """Return the login-only writer: its drivers are apart from the decision writes."""
        if self._login_primary is None:
            writer = copy.copy(self)
            writer._slots = writer._login_pending = None
            writer._writes = "login"
            writer._init_primary()
            self._login_primary = writer
        return self._login_primary

    # ------------------------------------------------------------------
    # OAuth events
    # ------------------------------------------------------------------

    async def log_oauth(self, event: OAuthAuditEvent) -> None:
        """Write one projected OAuth event to the configured sinks.

        The event is revalidated here. The caller waits a bounded time; losses are
        counted (see :meth:`oauth_stats`) and reported without driver text.
        Cancellation propagates, other errors do not.

        Args:
            event: An event built by ``project_oauth_event``.
        """
        if not is_safe_oauth_event(event):
            self._count_oauth("rejected")
            _diagnose("oauth_event_rejected")
            return
        values = dict(event.fields)
        outcome = values["outcome"]
        payload = {
            "event": event.event,
            "tenant_id": event.tenant_id,
            "timestamp": event.timestamp.isoformat(),
            "trace_id": event.trace_context.trace_id,
            **values,
        }
        record = _OAuthRecord(response=json.dumps(payload, sort_keys=True), rule=event.event)
        self._offer_oauth(record, event, values)

        if self._oauth_pending is None:
            self._oauth_pending = set()
        if len(self._oauth_pending) >= _LOGIN_BACKLOG:
            self._count_oauth("dropped_full")
            _diagnose("oauth_primary_overflow")
            return
        user = SimpleNamespace(username=str(values.get("actor", "system")), id=values.get("user_id"))
        tenant = None if event.tenant_id is None else str(event.tenant_id)
        status = "ALLOW" if outcome == "success" else "DENY"
        task = asyncio.create_task(self._persist_oauth(record, status, user, tenant))
        self._oauth_pending.add(task)
        task.add_done_callback(self._oauth_pending.discard)
        await asyncio.wait({task}, timeout=_LOGIN_PRIMARY_TIMEOUT)

    def _offer_oauth(self, record: _OAuthRecord, event: OAuthAuditEvent, values: dict) -> None:
        """Queue the OTLP copy: the same record as body, filtered attributes."""
        if self._otel is None:
            return
        try:
            attributes = {"event.name": event.event, "auth.source": "oauth"}
            if event.tenant_id is not None:
                attributes["auth.tenant"] = str(event.tenant_id)
            attributes.update({f"auth.oauth.{key}": values[key] for key in _OAUTH_ATTRIBUTES if key in values})
            self._otel.offer(record.response, _OAUTH_SEVERITIES[values["outcome"]], attributes)
        except Exception:  # noqa: BLE001 - telemetry must not skip the primary write
            _diagnose("oauth_export_failed")

    async def _persist_oauth(self, record: _OAuthRecord, status: str, user: Any, tenant: str | None) -> None:
        """Write one OAuth record; on loss keep the safe record in the local log."""
        try:
            writer = self if self._family in ("log", "otel") else self._login_writer()
            await _bounded(writer._log_primary(record, status, user, tenant=tenant), _LOGIN_WRITE_TIMEOUT)
        except asyncio.CancelledError:
            self._lose_oauth(record, "timeouts", "oauth_primary_cancelled")
            raise
        except asyncio.TimeoutError:
            self._lose_oauth(record, "timeouts", "oauth_primary_timeout")
        except Exception:  # noqa: BLE001 - driver text may carry record values
            self._lose_oauth(record, "failed_writes", "oauth_primary_failed")

    def _lose_oauth(self, record: _OAuthRecord, counter: str, category: str) -> None:
        """Count a failed primary write and fall back to the logger."""
        self._count_oauth(counter)
        _diagnose(category)
        logger.warning(f"OAuth audit undelivered: {record.response}")

    def _count_oauth(self, name: str) -> None:
        """Increment one OAuth delivery counter."""
        if self._oauth_counts is None:
            self._oauth_counts = dict.fromkeys(_OAUTH_COUNTERS, 0)
        self._oauth_counts[name] += 1

    def oauth_stats(self) -> dict[str, int]:
        """Return the OAuth audit loss counters."""
        return dict(self._oauth_counts or dict.fromkeys(_OAUTH_COUNTERS, 0))

    # ------------------------------------------------------------------
    # Telemetry lifecycle
    # ------------------------------------------------------------------

    def otel_stats(self) -> dict[str, int]:
        """Return local delivery counters without creating a worker."""
        if self._otel is None:
            return dict.fromkeys(_OTEL_COUNTERS, 0)
        return self._otel.stats()

    async def aclose(self) -> None:
        """Drain only owned telemetry off-loop. Leave storage and borrowed sinks alone."""
        pending = set(self._login_pending or ()) | set(self._oauth_pending or ())
        if pending:
            _, late = await asyncio.wait(pending, timeout=_CLOSE_TIMEOUT)
            if late:
                for task in late:
                    task.cancel()
                await asyncio.wait(late, timeout=_CLOSE_TIMEOUT)
                _diagnose("shutdown_timeout")
        if self._otel is None or not self._owns_sink:
            return
        try:
            await asyncio.wait_for(
                asyncio.to_thread(self._otel.close, _CLOSE_TIMEOUT),
                _CLOSE_TIMEOUT,
            )
        except asyncio.TimeoutError:
            _diagnose("shutdown_timeout")
        except Exception:  # noqa: BLE001 - shutdown is best effort
            _diagnose("shutdown_failed")

    # ------------------------------------------------------------------
    # Read / query API
    # ------------------------------------------------------------------

    async def query(
        self,
        *,
        tenant: str,
        user_id=None,
        username: str = None,
        status: str = None,
        rule: str = None,
        since: datetime = None,
        until: datetime = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict]:
        """Read audit entries back, **always** constrained to one ``tenant``.

        Structured querying is implemented for SQL backends. For the
        ``timeseries`` (influx), ``document`` and ``log`` families this returns
        an empty list and logs a warning — query those stores directly.

        Args:
            tenant: Required tenant scope. Every returned row belongs to it.
            user_id / username / status / rule: Optional equality filters.
            since / until: Optional inclusive ``timestamp`` range bounds.
            limit / offset: Pagination (``LIMIT``/``OFFSET``).

        Returns:
            A list of record dicts (newest first), or ``[]`` on any driver error
            or unsupported backend (best-effort, consistent with the write side).
        """
        if tenant is None:
            raise ValueError("AuditLog.query() requires a 'tenant' scope.")
        if self._family != "sql":
            logger.warning(
                f"AuditLog.query() is only supported for SQL backends; "
                f"backend '{self._backend}' ({self._family}) is write-only. "
                f"Query the backing store directly."
            )
            return []
        return await self._query_db(
            tenant=tenant,
            user_id=user_id,
            username=username,
            status=status,
            rule=rule,
            since=since,
            until=until,
            limit=limit,
            offset=offset,
        )

    @staticmethod
    def _build_conditions(
        *, tenant, user_id, username, status, rule, since, until
    ) -> list:
        """Assemble the WHERE conditions for :meth:`query` (tenant always first)."""
        conditions = [("tenant", "=", tenant)]
        if user_id is not None:
            conditions.append(("user_id", "=", user_id))
        if username is not None:
            conditions.append(("username", "=", username))
        if status is not None:
            conditions.append(("status", "=", status))
        if rule is not None:
            conditions.append(("rule", "=", rule))
        if since is not None:
            conditions.append(("timestamp", ">=", since))
        if until is not None:
            conditions.append(("timestamp", "<=", until))
        return conditions

    async def _query_db(
        self, *, tenant, user_id, username, status, rule, since, until, limit, offset
    ) -> list[dict]:
        from asyncdb.exceptions import DriverError

        conditions = self._build_conditions(
            tenant=tenant,
            user_id=user_id,
            username=username,
            status=status,
            rule=rule,
            since=since,
            until=until,
        )
        sql, values = build_select(
            AUDIT_TABLE,
            conditions,
            self._paramstyle,
            order_by="timestamp",
            descending=True,
            limit=limit,
            offset=offset,
        )
        async with await self._driver.connection() as conn:
            try:
                result = await conn.fetch_all(sql, *values)
            except (TypeError, AttributeError, ValueError, DriverError) as ex:
                logger.error(f"{self._backend}: Error querying Audit Log: {ex}")
                return []
        if not result:
            return []
        return [dict(row) for row in result]
