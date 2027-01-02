"""SessionRevoker — kills a user's live Redis session and outstanding JWTs
(FEAT-098, Module 5; FEAT-127, Module 2).

This is what makes step 3 of the recovery flow ("revoke sessions and
outstanding JWTs") real rather than cosmetic. Three independent parts, all
best-effort so one failing deletion never aborts the rest:

  - the Redis session: ``session:{session_id}`` plus the ``user:{identity}``
    index key ``navigator_session`` writes on login (for Basic auth,
    ``identity`` is the **username**, not the user_id);
  - every outstanding JWT ``jti`` tracked under
    ``auth:user:jti:{user_id}`` (written by ``BasicAuth.open_session``,
    TASK-066), revoked via each backend's own ``access_token_storage`` and
    the identity provider's (found the same way
    ``AuthHandler._token_is_revoked`` finds them);
  - a scan of the session Redis that deletes every session and refresh
    binding of the given users, whichever identity their session index uses.
  - impersonation sessions indexed for a target or actor under
    ``auth:impersonation:{user_id}``.
"""

import json
import logging
import time
from collections.abc import AsyncIterator, Callable, Collection
from typing import TYPE_CHECKING, Any, Optional

import redis.asyncio as aioredis
from aiohttp import web
from navigator_session import SESSION_KEY
from redis.client import NEVER_DECODE

from navigator_auth.conf import AUTH_SESSION_OBJECT
from navigator_auth.libs.troctoken import _IMPERSONATION_PREFIX

logger = logging.getLogger(__name__)

# Mirrors navigator_auth.backends.basic.JTI_INDEX_PREFIX. Duplicated (not
# imported) to avoid a recovery/ -> backends/ import for a single constant.
JTI_INDEX_PREFIX = "auth:user:jti:"

# Non-Basic refresh bindings issued at or before this per-user instant are refused.
REFRESH_EPOCH_PREFIX = "auth:refresh_epoch:"
# Must cover the whole refresh-binding lifetime so every binding present at revocation remains refused.
REFRESH_EPOCH_TTL = 7776000  # the lifetime of a refresh binding

# Key prefixes purged by ``purge_user_sessions``. Bytes: the scan reads raw replies.
_ROW_KINDS = {b"session:": "session", b"auth:refresh_binding:": "refresh_binding"}
_SCAN_PAGE = 1000
_FROM_REQUEST = object()
# The one instance ``_decode_row`` returns for a value it cannot decode; never written to.
_UNDECODABLE: dict = {}

if TYPE_CHECKING:
    from navigator_auth.security_state.impersonation import Impersonation


def _username_of(user) -> Optional[str]:
    if isinstance(user, dict):
        return user.get("username")
    return getattr(user, "username", None)


def _user_id_of(user):
    if isinstance(user, dict):
        return user.get("user_id")
    return getattr(user, "user_id", None)


class RevocationError(Exception):
    """Strict revocation could not prove that every session and token of a user was revoked.

    Raised only by ``SessionRevoker.revoke_user(..., strict=True)``; the message is secret-free.
    """


class SessionRevoker:
    """Kills live sessions + JWTs for a user. Best-effort per record (strict mode opt-in)."""

    def __init__(self, session_pool: aioredis.ConnectionPool):
        self._session_pool = session_pool

    async def revoke_user(
        self,
        request,
        user,
        *,
        strict: bool = False,
        conn: Any = None,
        ended_by: Any = _FROM_REQUEST,
        pending_ends: "list[Impersonation] | None" = None,
    ) -> int:
        """Revoke a user's live session and every indexed JWT ``jti``.

        The refresh epoch is written first, so earlier non-Basic refresh
        bindings are refused; it is not part of the returned count.

        Args:
            request: Current request (its ``app["auth"].backends`` expose ``access_token_storage``).
            user: Mapping or object with ``username`` and ``user_id``.
            strict: ``False`` (default, FEAT-098) - best-effort, failures are logged and not counted.
                ``True`` (FEAT-106 review fixes: password reset / recovery) - attempt every record, then
                raise when any session, index or token revocation failed or a required backend is missing.

        Returns:
            The count of records actually revoked.

        Raises:
            RevocationError: Only in strict mode.
        """
        if conn is not None and pending_ends is None:
            raise ValueError("a borrowed connection requires pending_ends")
        failures: Optional[list[str]] = [] if strict else None
        count = 0
        if ended_by is _FROM_REQUEST:
            ended_by = self._acting_user(request)
        await self._mark_refresh_epoch(request, user, failures)
        count += await self._revoke_session(
            user,
            failures,
            request,
            conn=conn,
            ended_by=ended_by,
            pending_ends=pending_ends,
        )
        count += await self._revoke_jtis(request, user, failures)
        if failures:
            logger.error(
                "SessionRevoker: strict revocation incomplete for user_id=%s (%d failure(s), %d revoked)",
                _user_id_of(user),
                len(failures),
                count,
            )
            raise RevocationError(f"revocation incomplete: {', '.join(sorted(set(failures)))}")
        return count

    @staticmethod
    def _session_storage(request) -> Any:
        """Return the ``navigator_session`` storage of the running application, or None."""
        auth = (getattr(request, "app", None) or {}).get("auth")
        return getattr(getattr(auth, "_session", None), "storage", None)

    def _pool_for(self, request) -> aioredis.ConnectionPool:
        """Return the pool of the database that holds the sessions.

        ``navigator_session`` keeps its own pool on the session storage; the
        constructor pool belongs to the auth Redis and can be a different
        database. Test doubles and an unstarted application keep the
        constructor pool.
        """
        pool = getattr(self._session_storage(request), "_redis", None)
        return pool if isinstance(pool, aioredis.ConnectionPool) else self._session_pool

    async def _mark_refresh_epoch(self, request, user, failures: Optional[list[str]] = None) -> None:
        """Record the instant from which earlier refresh bindings of a user are revoked.

        Never raises. A user without ``user_id`` is skipped, as the ``jti`` step
        already reports it.

        Args:
            request: Current request; its session storage selects the database.
            user: Mapping or object with ``user_id``.
            failures: In strict mode, receives ``"refresh_epoch"`` when the write fails.
        """
        user_id = _user_id_of(user)
        if user_id is None:
            return
        try:
            async with aioredis.Redis(connection_pool=self._pool_for(request)) as redis:
                await redis.set(f"{REFRESH_EPOCH_PREFIX}{user_id}", str(time.time()), ex=REFRESH_EPOCH_TTL)
        except Exception as exc:  # pylint: disable=W0703
            if failures is not None:
                failures.append("refresh_epoch")
            logger.warning(
                "SessionRevoker: failed to mark the refresh epoch: %s",
                type(exc).__name__,
            )

    @staticmethod
    def _acting_user(request) -> int | None:
        """Return the authenticated request user's id, never the revocation target."""
        if request is None:
            return None
        try:
            if request["authenticated"] is not True:
                return None
        except (KeyError, TypeError):
            return None
        return _user_id_of(getattr(request, "user", None))

    async def revoke_impersonations(
        self,
        request,
        user_id: int | None = None,
        failures: list[str] | None = None,
        *,
        impersonation_id: str | None = None,
        reason: str = "revoked",
        ended_by: int | None = None,
        conn: Any = None,
        pending_ends: "list[Impersonation] | None" = None,
    ) -> int:
        """Require exactly one selector and revoke its impersonation sessions.

        Records are ended before Redis cleanup. A borrowed database connection
        requires ``pending_ends`` and never publishes its changed rows. A
        standalone call with no request retains the legacy Redis-only behavior.
        Store failures are reported through ``failures`` and never raised.
        """
        if (user_id is None) == (impersonation_id is None):
            raise ValueError("exactly one of user_id and impersonation_id is required")
        if conn is not None and pending_ends is None:
            raise ValueError("a borrowed connection requires pending_ends")

        sink = failures if failures is not None else []
        record = None
        if request is not None:
            from navigator_auth.security_state import impersonation as records

            try:
                app = request.app
                if impersonation_id is not None:
                    record = await records.get_impersonation(app, impersonation_id)
                    if record is None:
                        return 0
                selector = {"impersonation_id": impersonation_id, "user_id": user_id}
                if conn is not None:
                    pending_ends.extend(
                        await records.end_impersonations(
                            conn,
                            reason=reason,
                            ended_by=ended_by,
                            **selector,
                        )
                    )
                else:
                    async with await app["authdb"].acquire() as own:
                        rows = await records.end_impersonations(
                            own,
                            reason=reason,
                            ended_by=ended_by,
                            **selector,
                        )
                    records.publish_ended(app, rows)
            except Exception as exc:  # pylint: disable=W0703
                if "impersonation_records" not in sink:
                    sink.append("impersonation_records")
                logger.warning(
                    "SessionRevoker: failed to end impersonation records: %s",
                    type(exc).__name__,
                )
                if impersonation_id is not None and record is None:
                    return 0

        if impersonation_id is not None:
            if record is None or record.kind != "troctoken" or record.started_at is None:
                return 0
            return await self._drop_ticket_sessions(request, record, sink)

        revoked = 0
        key = f"{_IMPERSONATION_PREFIX}{user_id}"
        try:
            async with aioredis.Redis(connection_pool=self._pool_for(request)) as redis:
                for sid in await redis.smembers(key):
                    if await redis.delete(f"session:{sid}"):
                        revoked += 1
                    await redis.delete(f"user:impersonation:{sid}")
                await redis.delete(key)
        except Exception as exc:  # pylint: disable=W0703
            self._record_delete_failure(sink, exc)
        return revoked

    async def _drop_ticket_sessions(self, request, record: "Impersonation", failures: list[str]) -> int:
        """Delete one ticket's sessions from both owner indexes without widening the match."""
        revoked = 0
        try:
            storage = self._session_storage(request)
            decoder = getattr(storage, "_decoder", None) or json.loads
            async with aioredis.Redis(connection_pool=self._pool_for(request)) as redis:
                owner_keys = []
                for owner in (record.actor_user_id, record.target_user_id):
                    owner_key = f"{_IMPERSONATION_PREFIX}{owner}"
                    if owner_key not in owner_keys:
                        owner_keys.append(owner_key)

                for owner_key in owner_keys:
                    cursor = 0
                    while True:
                        cursor, members = await redis.execute_command(
                            "SSCAN",
                            owner_key,
                            cursor,
                            "COUNT",
                            100,
                            **{NEVER_DECODE: True},
                        )
                        for member in members:
                            sid = member if isinstance(member, bytes) else str(member).encode("utf-8")
                            sid_text = sid.decode("utf-8", "replace")
                            key = b"session:" + sid
                            raw = await redis.execute_command("GET", key, **{NEVER_DECODE: True})
                            expected_identity = f"impersonation:{sid_text}"
                            row = self._decode_row(raw, decoder) if raw is not None else {}
                            if raw is not None:
                                if row is _UNDECODABLE:
                                    # Not proof of a match, but incomplete cleanup: keep it for a retry.
                                    self._record_delete_failure(failures, ValueError("undecodable session record"))
                                    continue
                                if row.get("impersonation_id") != str(record.id):
                                    continue
                                if row.get(SESSION_KEY) != expected_identity:
                                    continue
                                before = failures.count("session_delete")
                                deleted = await self._delete_session_row(redis, key, row, failures)
                                if failures.count("session_delete") != before:
                                    continue
                                revoked += deleted
                            else:
                                binding = await redis.execute_command(
                                    "GET",
                                    f"user:impersonation:{sid_text}",
                                    **{NEVER_DECODE: True},
                                )
                                if binding in (sid, sid_text.encode("utf-8")):
                                    await redis.delete(f"user:impersonation:{sid_text}")

                            for owner_to_prune in owner_keys:
                                await redis.srem(owner_to_prune, sid)
                        if cursor == 0:
                            break
        except Exception as exc:  # pylint: disable=W0703
            self._record_delete_failure(failures, exc)
        return revoked

    async def _revoke_session(
        self,
        user,
        failures: Optional[list[str]] = None,
        request=None,
        *,
        conn: Any = None,
        ended_by: int | None = None,
        pending_ends: "list[Impersonation] | None" = None,
    ) -> int:
        revoked = 0
        user_id = _user_id_of(user)
        if user_id is not None:
            revoked += await self.revoke_impersonations(
                request,
                user_id,
                failures,
                ended_by=ended_by,
                conn=conn,
                pending_ends=pending_ends,
            )
        username = _username_of(user)
        if not username:
            if failures is not None:
                failures.append("username_missing")
            return revoked
        try:
            async with aioredis.Redis(connection_pool=self._pool_for(request)) as redis:
                session_id = await redis.get(f"user:{username}")
                if session_id:
                    try:
                        if await redis.delete(f"session:{session_id}"):
                            revoked += 1
                    except Exception as exc:  # pylint: disable=W0703
                        if failures is not None:
                            failures.append("session_delete")
                        logger.warning(
                            "SessionRevoker: failed to delete a session: %s",
                            type(exc).__name__,
                        )
                try:
                    if await redis.delete(f"user:{username}"):
                        revoked += 1
                except Exception as exc:  # pylint: disable=W0703
                    if failures is not None:
                        failures.append("session_index_delete")
                    logger.warning(
                        "SessionRevoker: failed to delete a session index: %s",
                        type(exc).__name__,
                    )
        except Exception as exc:  # pylint: disable=W0703
            if failures is not None:
                failures.append("session_store_unreachable")
            logger.warning(
                "SessionRevoker: unable to reach session Redis: %s",
                type(exc).__name__,
            )
        return revoked

    async def _revoke_jtis(self, request, user, failures: Optional[list[str]] = None) -> int:
        user_id = _user_id_of(user)
        if user_id is None:
            if failures is not None:
                failures.append("user_id_missing")
            return 0
        if request is None:
            if failures is not None:
                failures.append("jti_backend_missing")
            return 0
        auth_handler = getattr(request, "app", {}).get("auth")
        if auth_handler is None:
            if failures is not None:
                failures.append("jti_backend_missing")
            return 0
        revoked = 0
        seen_storage = False
        key = f"{JTI_INDEX_PREFIX}{user_id}"
        owners = (*getattr(auth_handler, "backends", {}).values(), getattr(auth_handler, "_idp", None))
        for backend in owners:
            storage = getattr(backend, "access_token_storage", None)
            if storage is None:
                continue
            seen_storage = True
            try:
                jtis = await storage.redis.smembers(key)
            except Exception as exc:  # pylint: disable=W0703
                if failures is not None:
                    failures.append("jti_index_unreadable")
                logger.warning(
                    "SessionRevoker: unable to read a jti index: %s",
                    type(exc).__name__,
                )
                continue
            for jti in jtis:
                try:
                    await storage.revoke(jti)
                    revoked += 1
                except Exception as exc:  # pylint: disable=W0703
                    if failures is not None:
                        failures.append("jti_revoke")
                    logger.warning(
                        "SessionRevoker: failed to revoke an indexed token: %s",
                        type(exc).__name__,
                    )
                    continue
                try:
                    await storage.redis.srem(key, jti)
                except Exception as exc:  # pylint: disable=W0703
                    logger.warning(
                        "SessionRevoker: failed to prune an indexed token: %s",
                        type(exc).__name__,
                    )
        if not seen_storage and failures is not None:
            failures.append("jti_backend_missing")
        return revoked

    async def purge_user_sessions(
        self, request: web.Request, user_ids: Collection[int], failures: list[str]
    ) -> dict[int, dict[str, int]]:
        """Delete every session and refresh binding of the given users.

        One SCAN pass over the session Redis for all users. A session matches when
        its stored user_id (top level or inside the auth session object) is in
        user_ids; delete session:{sid} and user:{identity} when the index points to
        that sid. A binding auth:refresh_binding:* matches on its user_id. Session
        rows are decoded with the session storage's own decoder. A row that is not
        a string, or that cannot be decoded, is not a usable session: it is skipped
        and never stops the scan. Scan or delete errors append "session_scan" or
        "session_delete" to failures.

        Args:
            request: Current request; its session storage selects the database.
            user_ids: Local user ids to purge.
            failures: Mutable list receiving the names of failed steps.

        Returns:
            Per user id, the number of deleted "session" and "refresh_binding" records.
        """
        counts = {uid: {"session": 0, "refresh_binding": 0} for uid in user_ids}
        if not counts:
            return counts
        targets = set(counts)
        for uid in targets:
            counts[uid]["session"] += await self.revoke_impersonations(
                request,
                uid,
                failures,
                ended_by=self._acting_user(request),
            )
        # Bindings are written with json.dumps by AuthHandler, not by the session storage.
        decoders = {
            "session": getattr(self._session_storage(request), "_decoder", None) or json.loads,
            "refresh_binding": json.loads,
        }
        try:
            async with aioredis.Redis(connection_pool=self._pool_for(request)) as redis:
                async for kind, key, raw in self._scan_rows(redis):
                    row = self._decode_row(raw, decoders[kind])
                    owner = self._row_owner(row, targets)
                    if owner is None:
                        continue
                    try:
                        if kind == "session":
                            deleted = await self._delete_session_row(redis, key, row, failures)
                        else:
                            deleted = await redis.delete(key)
                        if deleted:
                            counts[owner][kind] += 1
                    except Exception as exc:  # pylint: disable=W0703
                        self._record_delete_failure(failures, exc)
        except Exception as exc:  # pylint: disable=W0703
            failures.append("session_scan")
            logger.warning("SessionRevoker: session scan failed: %s", type(exc).__name__)
        return counts

    @staticmethod
    async def _scan_rows(redis: aioredis.Redis) -> AsyncIterator[tuple[str, bytes, bytes]]:
        """Yield ``(kind, key, value)`` of every session and refresh binding, one MGET per page.

        Replies stay bytes: the pool decodes them as UTF-8, so one bad key or
        value would fail a whole page. MGET answers nil for an expired key and
        for a key that is not a string; both are left out.
        """
        cursor = 0
        while True:
            cursor, keys = await redis.execute_command("SCAN", cursor, "COUNT", _SCAN_PAGE, **{NEVER_DECODE: True})
            page = [(kind, key) for key in keys for prefix, kind in _ROW_KINDS.items() if key.startswith(prefix)]
            if page:
                values = await redis.execute_command("MGET", *(key for _, key in page), **{NEVER_DECODE: True})
                for (kind, key), raw in zip(page, values):
                    if raw is not None:
                        yield kind, key, raw
            if cursor == 0:
                return

    async def _delete_session_row(self, redis, key: bytes, row: dict, failures: list[str]) -> int:
        """Delete one ``session:{sid}`` and its index when it still points to it.

        A user who logged in again during the scan may already own
        ``user:{identity}``; that newer index is left alone. A failing index
        cleanup is reported but does not hide the session deletion.
        """
        deleted = await redis.delete(key)
        sid = key.split(b":", 1)[1].decode("utf-8", "replace")
        identity = row.get(SESSION_KEY)
        if identity is not None:
            try:
                index_key = f"user:{identity}"
                if await redis.get(index_key) in (sid, sid.encode("utf-8")):
                    await redis.delete(index_key)
            except Exception as exc:  # pylint: disable=W0703
                self._record_delete_failure(failures, exc)
        return deleted

    @staticmethod
    def _record_delete_failure(failures: list[str], exc: Exception) -> None:
        """Record one ``session_delete`` failure without leaking key material."""
        if "session_delete" not in failures:
            failures.append("session_delete")
        logger.warning(
            "SessionRevoker: failed to delete a session record: %s",
            type(exc).__name__,
        )

    @staticmethod
    def _decode_row(raw: bytes, decoder: Callable[[str], Any]) -> dict:
        """Return the stored object, or ``_UNDECODABLE`` (an empty dict) when ``decoder`` cannot read it.

        The raw bytes are decoded to UTF-8 text inside the exception boundary.
        """
        try:
            text = raw.decode("utf-8")
            row = decoder(text)
        except Exception:  # pylint: disable=W0703
            row = None  # each decoder has its own error type
        if not isinstance(row, dict):
            logger.warning("SessionRevoker: skipping an undecodable session record")
            return _UNDECODABLE
        return row

    @staticmethod
    def _row_owner(row: dict, user_ids: Collection[int]) -> Optional[int]:
        """Return the targeted user this row belongs to, or None.

        Both the top-level ``user_id`` and the one inside the auth session
        object count; integers and decimal strings are accepted, booleans are
        not.
        """
        candidates = [row.get("user_id")]
        auth_session = row.get(AUTH_SESSION_OBJECT)
        if isinstance(auth_session, dict):
            candidates.append(auth_session.get("user_id"))
        for value in candidates:
            if isinstance(value, bool):
                continue
            if isinstance(value, int):
                uid = value
            elif isinstance(value, str) and value.isdecimal():
                uid = int(value)
            else:
                continue
            if uid in user_ids:
                return uid
        return None
