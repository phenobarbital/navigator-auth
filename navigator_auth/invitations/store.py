"""Hash-only, single-use PostgreSQL invitation storage."""

import secrets
from typing import Any, Optional

from navigator_auth.conf import AUTH_DB_SCHEMA
from navigator_auth.handlers.recovery.store import _hash_token

INVITATIONS = f"{AUTH_DB_SCHEMA}.user_invitations"


async def issue_invitation(conn: Any, user_id: int, *, created_by: Optional[int], ttl: int) -> str:
    """Rotate the user's invitation inside the caller's transaction.

    Args:
        conn: Connection holding the caller's open transaction.
        user_id: User being invited.
        created_by: User who issued the invitation, if any.
        ttl: Lifetime of the invitation in seconds.

    Returns:
        The raw token; only its sha256 digest is stored.

    Raises:
        RuntimeError: When the new invitation row was not written.
    """
    token = secrets.token_urlsafe(32)
    await conn.fetchval(
        f"UPDATE {INVITATIONS} SET revoked_at = now() "
        "WHERE user_id = $1 AND used_at IS NULL AND revoked_at IS NULL RETURNING user_id",
        user_id,
    )
    # fetchval + RETURNING: asyncdb ``execute`` swallows write errors.
    inserted = await conn.fetchval(
        f"INSERT INTO {INVITATIONS} (token_hash, user_id, created_by, expires_at) "
        "VALUES ($1, $2, $3, now() + make_interval(secs => $4)) RETURNING user_id",
        _hash_token(token),
        user_id,
        created_by,
        ttl,
    )
    if inserted is None:
        raise RuntimeError("Invitation could not be stored")
    return token


async def invitation_user(conn: Any, token: str) -> Optional[int]:
    """Return the user for an unused, unrevoked, unexpired token.

    Args:
        conn: Database connection.
        token: Raw invitation token.
    """
    return await conn.fetchval(
        f"SELECT user_id FROM {INVITATIONS} "
        "WHERE token_hash = $1 AND used_at IS NULL AND revoked_at IS NULL AND expires_at > now()",
        _hash_token(token),
    )


async def consume_invitation(conn: Any, token: str) -> Optional[int]:
    """Consume exactly one valid invitation in a single statement.

    Args:
        conn: Database connection; the caller owns any transaction.
        token: Raw invitation token.

    Returns:
        The invited user id, or ``None`` when the token is not valid.
    """
    return await conn.fetchval(
        f"UPDATE {INVITATIONS} SET used_at = now() "
        "WHERE token_hash = $1 AND used_at IS NULL AND revoked_at IS NULL AND expires_at > now() "
        "RETURNING user_id",
        _hash_token(token),
    )
