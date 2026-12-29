"""Impersonation records: one row is both the audit entry and the live state (FEAT-149)."""

import json
from datetime import datetime
from typing import Any, Literal, Optional
from uuid import UUID

from navconfig.logging import logging
from pydantic import BaseModel

from ..conf import AUTH_DB_SCHEMA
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
