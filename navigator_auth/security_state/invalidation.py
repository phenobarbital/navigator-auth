"""Database steps of an administrative session invalidation (FEAT-127)."""

from typing import Any

from ..conf import AUTH_DB_SCHEMA
from .store import SecurityStateError

_AUDIT_TABLE = f"{AUTH_DB_SCHEMA}.session_invalidation_audit"
_KEY_TABLES = (f"{AUTH_DB_SCHEMA}.user_devices", "auth.api_keys", "public.api_keys")
_COLUMNS = (
    "SELECT array_agg(attname::text) FROM pg_attribute "
    "WHERE attrelid = to_regclass($1) AND attnum > 0 AND NOT attisdropped"
)
# Column that can disable a key -> UPDATE clause for the live keys of user $1.
_DISABLE = {
    "revoked": "SET revoked = TRUE WHERE user_id = $1 AND revoked IS NOT TRUE",
    "expiration": (
        "SET expiration = 1 WHERE user_id = $1 AND (expiration = 0 OR expiration >= extract(epoch from now()))"
    ),
}


async def revoke_api_keys(conn: Any, user_id: int) -> int:
    """Disable the user's keys in every key table that exists.

    Sets revoked where the table has that column. Where it has an expiration column
    (public.api_keys as APIKeyStrategy reads it), sets expiration = 1 on rows whose
    expiration is 0 or in the future, so the strategy rejects them.

    Runs on the caller's transaction. Raises SecurityStateError on any failure.
    """
    total = 0
    try:
        for table in dict.fromkeys(_KEY_TABLES):
            columns = await conn.fetchval(_COLUMNS, table)
            if columns is None:
                continue
            changes = [clause for column, clause in _DISABLE.items() if column in columns]
            if not changes:
                raise ValueError("key table has no column that disables a key")
            counts = []
            for change in changes:
                sql = f"WITH changed AS (UPDATE {table} {change} RETURNING 1) SELECT count(*) FROM changed"
                counts.append(int(await conn.fetchval(sql, int(user_id))))
            total += max(counts)
    except Exception as err:
        raise SecurityStateError(f"API key revocation failed: {type(err).__name__}") from err
    return total


async def record_invalidation(
    conn: Any,
    *,
    actor_user_id: int,
    target_user_id: int,
    reason: str | None,
    outcome: str,
    detail: dict,
) -> None:
    """Insert one audit row. Raises SecurityStateError when no id is returned."""
    sql = (
        f"INSERT INTO {_AUDIT_TABLE} (actor_user_id, target_user_id, reason, outcome, detail) "
        "VALUES ($1, $2, $3, $4, $5) RETURNING id"
    )
    try:
        audit_id = await conn.fetchval(
            sql,
            int(actor_user_id),
            int(target_user_id),
            reason,
            outcome,
            detail,
        )
        if audit_id is None:
            raise ValueError("audit id was not returned")
    except Exception as err:
        raise SecurityStateError(f"session invalidation audit failed: {type(err).__name__}") from err
