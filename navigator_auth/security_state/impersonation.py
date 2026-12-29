"""Impersonation records: one row is both the audit entry and the live state (FEAT-149)."""

import json
from collections.abc import Mapping
from datetime import datetime
from typing import Any, Literal, Optional
from uuid import UUID

from navconfig.logging import logging
from pydantic import BaseModel

from .. import conf
from ..conf import AUTH_DB_SCHEMA, AUTH_USERS_TABLE
from ..events.dispatcher import new_trace, publish
from ..events.types import ImpersonationEnded, ImpersonationStarted, user_fields
from ..exceptions import IdentityStoreUnavailable
from .active import _SUPERUSER, _member_sql
from .store import SecurityStateError

logger = logging.getLogger("navigator_auth.security_state")

JWT_DEFAULT_DURATION, JWT_MIN_DURATION, JWT_MAX_DURATION = 900, 60, 3600
_KINDS = ("troctoken", "jwt")
_TABLE = f"{AUTH_DB_SCHEMA}.impersonations"
#: One row as JSON plus ``live``, decided by the database clock. ``r`` is the table alias.
_ROW = (
    "to_jsonb(r) || jsonb_build_object('live', "
    "r.started_at IS NOT NULL AND r.ended_at IS NULL AND r.expires_at > clock_timestamp())"
)
_OPEN = (
    f"INSERT INTO {_TABLE} AS r (kind, actor_user_id, target_user_id, expires_at) "
    f"VALUES ($1, $2, $3, now() + make_interval(secs => $4)) RETURNING {_ROW}"
)
_GET = f"SELECT {_ROW} FROM {_TABLE} AS r WHERE r.id = $1"
_END_REASONS = ("logout", "deleted", "revoked", "issue_failed", "login_failed")
_USERS = f"{AUTH_DB_SCHEMA}.{AUTH_USERS_TABLE}"
#: $1 actor, $2 target, $3 issuer groups, $4 groups a target may not belong to.
_RULE = (
    f"SELECT $1::bigint <> $2::bigint AND {_member_sql('$1', '$3')} "
    f"AND EXISTS(SELECT 1 FROM {_USERS} t WHERE t.user_id = $2 AND t.is_active IS NOT FALSE) "
    f"AND NOT {_member_sql('$2', '$4')}"
)
_START = f"""WITH t AS MATERIALIZED (SELECT clock_timestamp() AS at)
UPDATE {_TABLE} AS r
   SET started_at = greatest(t.at, r.created_at),
       expires_at = CASE WHEN r.kind = 'jwt' THEN least(r.expires_at, $5::timestamptz) ELSE $5::timestamptz END
  FROM t
 WHERE r.id = $1 AND r.kind = $2 AND r.actor_user_id = $3 AND r.target_user_id = $4
   AND r.started_at IS NULL AND r.ended_at IS NULL AND r.expires_at > t.at AND $5::timestamptz > t.at
RETURNING {_ROW}"""
_END = f"""WITH t AS MATERIALIZED (SELECT clock_timestamp() AS at), changed AS (
    UPDATE {_TABLE} AS r
       SET ended_at = greatest(t.at, r.started_at, r.created_at), end_reason = $1, ended_by = $2
      FROM t
     WHERE (r.id = $3::uuid OR r.actor_user_id = $4::bigint OR r.target_user_id = $4::bigint)
       AND r.ended_at IS NULL AND r.expires_at > t.at
    RETURNING {_ROW} AS doc)
SELECT coalesce(jsonb_agg(doc), '[]'::jsonb) FROM changed"""


class Impersonation(BaseModel):
    """One row of the impersonations table. ``live`` is computed by the database clock."""

    id: UUID
    kind: Literal["troctoken", "jwt"]
    actor_user_id: int
    target_user_id: int
    expires_at: datetime
    started_at: datetime | None
    ended_at: datetime | None
    ended_by: int | None
    end_reason: str | None
    live: bool


def _record(value: Any) -> Impersonation:
    """Build the model from a returned row; an unreadable row is a store failure."""
    try:
        return Impersonation.model_validate(json.loads(value) if isinstance(value, str) else value)
    except Exception as err:  # pylint: disable=W0703
        raise SecurityStateError(f"impersonation record unreadable: {type(err).__name__}") from err


async def _fetch(app: Any, sql: str, *args: Any) -> Any:
    """Run one statement on a pooled connection; any failure is a SecurityStateError."""
    try:
        async with await app["authdb"].acquire() as conn:
            return await conn.fetchval(sql, *args)
    except Exception as err:  # pylint: disable=W0703
        raise SecurityStateError(f"impersonation store failed: {type(err).__name__}") from err


async def open_impersonation(app: Any, *, kind: str, actor_id: int, target_id: int, ttl: int) -> Impersonation:
    """Commit an unstarted row with a finite initial deadline before minting.

    Raise SecurityStateError on failure, an absent row or an unconfirmed commit.
    """
    if kind not in _KINDS or type(ttl) is not int or ttl <= 0:
        raise ValueError("invalid impersonation kind or lifetime")
    value = await _fetch(app, _OPEN, kind, int(actor_id), int(target_id), ttl)
    if value is None:
        raise SecurityStateError("impersonation record was not returned")
    return _record(value)


async def get_impersonation(app: Any, impersonation_id: str) -> Optional[Impersonation]:
    """Return None only for a noncanonical UUID or confirmed absence. Raise SecurityStateError on failure."""
    try:
        record_id = UUID(impersonation_id) if isinstance(impersonation_id, str) else None
    except ValueError:
        record_id = None
    if record_id is None or str(record_id) != impersonation_id:
        return None
    value = await _fetch(app, _GET, record_id)
    return None if value is None else _record(value)


async def impersonation_allowed(app: Any, actor_id: int, target_id: int, target_info: Mapping[str, Any]) -> bool:
    """Apply the stored rule and mapped target veto. Raise IdentityStoreUnavailable on error."""
    from ..decorators import _check_superuser  # late: decorators imports the backends

    issuers = sorted(conf.AUTH_IMPERSONATION_GROUPS)
    protected = sorted({*issuers, _SUPERUSER})
    try:
        async with await app["authdb"].acquire() as conn:
            allowed = await conn.fetchval(_RULE, int(actor_id), int(target_id), issuers, protected)
    except Exception as err:  # pylint: disable=W0703
        logger.error(f"Impersonation rule failed: actor={actor_id} target={target_id}: {type(err).__name__}")
        raise IdentityStoreUnavailable() from err
    if not isinstance(allowed, bool):
        raise IdentityStoreUnavailable()
    return allowed and not _check_superuser(dict(target_info))


async def start_impersonation(
    app: Any, record: Impersonation, *, deadline: datetime, user: Mapping[str, Any]
) -> Impersonation | None:
    """Start once with an absolute expiry. Return the changed row or None on refusal.

    Raises:
        SecurityStateError: The store failed.
        ValueError: The deadline is not timezone-aware.
    """
    if deadline.tzinfo is None:
        raise ValueError("deadline must be timezone-aware")
    value = await _fetch(app, _START, record.id, record.kind, record.actor_user_id, record.target_user_id, deadline)
    if value is None:
        return None
    started = _record(value)
    try:
        fields = {**(user_fields(user) or {}), "user_id": started.target_user_id}
        publish(
            app,
            ImpersonationStarted(  # pylint: disable=E1123
                trace_context=new_trace(),
                impersonation_id=str(started.id),
                kind=started.kind,
                actor_user_id=started.actor_user_id,
                expires_at=started.expires_at,
                **fields,
            ),
        )
    except Exception as err:  # pylint: disable=W0703
        logger.warning(f"Impersonation start event skipped: id={started.id}: {type(err).__name__}")
    return started


async def end_impersonations(
    conn: Any, *, reason: str, ended_by: int | None, impersonation_id: str | None = None, user_id: int | None = None
) -> list[Impersonation]:
    """Update only unended, unexpired rows on the caller's connection. Never publish or commit here.

    Raises:
        SecurityStateError: The database failed.
        ValueError: None or both selectors were given, or the reason or id is not valid.
    """
    if (impersonation_id is None) == (user_id is None):
        raise ValueError("exactly one of impersonation_id and user_id is required")
    if reason not in _END_REASONS:
        raise ValueError("unknown end reason")
    record_id = None if impersonation_id is None else UUID(impersonation_id)
    try:
        rows = await conn.fetchval(_END, reason, ended_by, record_id, None if user_id is None else int(user_id))
        if rows is None:
            raise ValueError("no result")
        rows = json.loads(rows) if isinstance(rows, str) else rows
    except Exception as err:  # pylint: disable=W0703
        raise SecurityStateError(f"impersonation end failed: {type(err).__name__}") from err
    return [_record(row) for row in rows]


def publish_ended(app: Any, rows: list[Impersonation]) -> None:
    """Publish ImpersonationEnded for each started row of ``rows``. Call it only after the commit."""
    for row in rows:
        if row.started_at is None:
            continue  # a cancelled, unredeemed ticket: no event
        try:
            publish(
                app,
                ImpersonationEnded(  # pylint: disable=E1123
                    trace_context=new_trace(),
                    user_id=row.target_user_id,
                    impersonation_id=str(row.id),
                    kind=row.kind,
                    actor_user_id=row.actor_user_id,
                    end_reason=row.end_reason,
                    ended_by=row.ended_by,
                ),
            )
        except Exception as err:  # pylint: disable=W0703
            logger.warning(f"Impersonation end event skipped: id={row.id}: {type(err).__name__}")
