"""Reject disabled users (``is_active = false``) on already-issued credentials."""

import time
from collections.abc import Collection
from typing import Any

from navconfig.logging import logging

from ..backends.abstract import user_is_active
from ..conf import AUTH_ACTIVE_CHECK_TTL, AUTH_DB_SCHEMA, AUTH_GROUPS_TABLE, AUTH_USERS_TABLE
from ..exceptions import IdentityStoreUnavailable, UserNotFound

#: app key holding the per-application ``{user_id: (expires_at, active)}`` cache.
_CACHE_KEY = "auth_user_active_cache"
_MAX_ENTRIES = 10000

logger = logging.getLogger("navigator_auth.security_state")


_SUPERUSER = "superuser"


def _member_sql(user: str, groups: str) -> str:
    """Return a SQL predicate for an active stored user's active group membership.

    ``user`` and ``groups`` are placeholders written by this package ("$1", "$2"), never input.
    The stored superuser flag counts only when the group list names ``superuser``.
    """
    return f"""EXISTS(
    SELECT 1 FROM {AUTH_DB_SCHEMA}.{AUTH_USERS_TABLE} u
     WHERE u.user_id = {user} AND u.is_active IS NOT FALSE AND (
        (u.is_superuser AND '{_SUPERUSER}' = ANY({groups}::text[]))
        OR EXISTS(
            SELECT 1 FROM {AUTH_DB_SCHEMA}.user_groups ug
              JOIN {AUTH_DB_SCHEMA}.{AUTH_GROUPS_TABLE} g ON g.group_id = ug.group_id
             WHERE ug.user_id = u.user_id AND g.group_name = ANY({groups}::text[]) AND g.is_active IS NOT FALSE)))"""


async def is_stored_member(app: Any, user_id: int, groups: Collection[str]) -> bool:
    """Tell whether the stored user belongs to one of the active groups.

    Require an existing active user. Count the stored flag only for the superuser group.

    Raises:
        IdentityStoreUnavailable: The store could not be read (fail closed).
    """
    try:
        async with await app["authdb"].acquire() as conn:
            found = await conn.fetchval(
                f"SELECT {_member_sql('$1', '$2')}", int(user_id), sorted(set(groups))
            )
    except Exception as err:  # pylint: disable=W0703
        logger.error(f"Membership check failed for user_id={user_id}: {type(err).__name__}")
        raise IdentityStoreUnavailable() from err
    if not isinstance(found, bool):
        raise IdentityStoreUnavailable()
    return found


async def is_stored_superuser(app: Any, user_id: int) -> bool:
    """Tell whether the stored flag or group membership makes a user a superuser.

    Session data carries the flag and the groups only when ``AUTH_USER_MAPPING``
    maps them, so a check of another account has to read the store.

    Args:
        app: The aiohttp application, holding the ``authdb`` pool.
        user_id: The user to check.

    Raises:
        IdentityStoreUnavailable: The store could not be read (fail closed).
    """
    return await is_stored_member(app, user_id, (_SUPERUSER,))


def setup_active_cache(app: Any) -> None:
    """Create the cache of ``app``. Call it before the app starts: its keys are frozen then."""
    app[_CACHE_KEY] = {}


def forget_user(app: Any, user_id: Any) -> None:
    """Drop the cached state of one user so the next request reads it again."""
    cache = app.get(_CACHE_KEY)
    if cache is not None:
        cache.pop(str(user_id), None)


async def is_user_enabled(app: Any, idp: Any, user_id: Any) -> bool:
    """Return False only when the stored user row is explicitly disabled.

    Identifiers that are not a numeric ``user_id`` (partner or anonymous tokens) and
    users unknown to the IdP are not judged here. The answer is cached for
    ``AUTH_ACTIVE_CHECK_TTL`` seconds, in an app that ran :func:`setup_active_cache`;
    in any other the store is read every time.

    Args:
        app: The aiohttp application.
        idp: Identity provider exposing ``user_from_id``.
        user_id: The user id carried by the credential.

    Raises:
        IdentityStoreUnavailable: The user store could not be read (fail closed).
    """
    if isinstance(user_id, bool) or not str(user_id).isdigit():
        return True
    key = str(user_id)
    cache = app.get(_CACHE_KEY)
    now = time.monotonic()
    if cache is not None and (hit := cache.get(key)) and hit[0] > now:
        return hit[1]
    try:
        user = await idp.user_from_id(int(key))
    except UserNotFound:
        return True
    except IdentityStoreUnavailable:
        raise
    except Exception as err:  # pylint: disable=W0703
        logger.error(f"Active-user check failed for user_id={key}: {type(err).__name__}")
        raise IdentityStoreUnavailable() from err
    active = user_is_active(user)
    if AUTH_ACTIVE_CHECK_TTL > 0 and cache is not None:
        if len(cache) >= _MAX_ENTRIES:
            cache.clear()
        cache[key] = (now + AUTH_ACTIVE_CHECK_TTL, active)
    return active
