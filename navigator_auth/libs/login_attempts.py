"""Failed password logins: one security warning per user, a temporary lock per client.

Shared by every place that checks a password (``BasicAuth`` behind
``/api/v1/login`` and the OAuth2 login form), so failures against one user add
up whichever backend receives them.

Two fixed-window counters live in Redis, shared by all worker processes:

* per **user**: when it reaches ``AUTH_LOGIN_MAX_ATTEMPTS`` a single warning
  is written to the ``navigator_auth.security`` logger. It never locks, so
  nobody can lock a user out just by knowing the username.
* per **user and client IP**: when it reaches the same threshold that client
  is refused for ``AUTH_LOGIN_LOCKOUT_TTL`` seconds (:class:`TooManyAttempts`,
  HTTP 429 with ``Retry-After``), unless ``AUTH_LOGIN_LOCKOUT`` is off.

The guard fails open: a Redis error is logged and the login goes on.
"""

import hashlib
import logging
from typing import Any, Optional

import redis.asyncio as aioredis
from aiohttp import web

from .. import conf as auth_conf
from ..authorizations._client_ip import limiter_client_ip, parse_proxies
from ..exceptions import TooManyAttempts

# Same logger as middlewares.probes.SECURITY_LOGGER (not imported: that package
# loads the whole middleware stack).
SECURITY_LOGGER = "navigator_auth.security"
KEY_PREFIX = "auth:login:"

# KEYS: user counter, user+ip counter, lock. ARGV: window, threshold, lock ttl, lock on/off.
_FAILURE_LUA = """
local user = redis.call('INCR', KEYS[1])
if user == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
local pair = redis.call('INCR', KEYS[2])
if pair == 1 then redis.call('EXPIRE', KEYS[2], ARGV[1]) end
local locked = 0
if ARGV[4] == '1' and pair >= tonumber(ARGV[2]) then
    redis.call('SET', KEYS[3], '1', 'EX', ARGV[3])
    redis.call('DEL', KEYS[2])
    locked = 1
end
return {user, pair, locked}
"""


def _digest(*parts: Any) -> str:
    """Hash key material so no raw username or address is stored in Redis."""
    text = "|".join(str(part).strip().lower() for part in parts)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class LoginAttemptGuard:
    """Count failed password logins and lock a client that keeps failing.

    Args:
        pool: Redis connection pool. When omitted, one is created from
            ``REDIS_AUTH_URL`` and closed by :meth:`close`.
        max_attempts: Failures within ``window`` that trigger the warning and
            the lock. ``0`` (or less) disables the guard.
        window: Counting window, in seconds.
        lockout_ttl: Seconds a locked client is refused.
        lockout: When false, failures are only counted and reported.
        proxies: Trusted proxy addresses used to resolve the client IP.
        logger: Logger for the warnings; defaults to ``navigator_auth.security``.
    """

    def __init__(
        self,
        pool: Optional[aioredis.ConnectionPool] = None,
        *,
        max_attempts: Optional[int] = None,
        window: Optional[int] = None,
        lockout_ttl: Optional[int] = None,
        lockout: Optional[bool] = None,
        proxies: Optional[set] = None,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        self.max_attempts = int(
            auth_conf.AUTH_LOGIN_MAX_ATTEMPTS if max_attempts is None else max_attempts
        )
        self.window = max(
            1, int(auth_conf.AUTH_LOGIN_ATTEMPTS_WINDOW if window is None else window)
        )
        self.lockout_ttl = max(
            1,
            int(
                auth_conf.AUTH_LOGIN_LOCKOUT_TTL if lockout_ttl is None else lockout_ttl
            ),
        )
        self.lockout = bool(
            auth_conf.AUTH_LOGIN_LOCKOUT if lockout is None else lockout
        )
        self._proxies = (
            parse_proxies(auth_conf.ALLOWED_IP_TRUSTED_PROXIES)
            if proxies is None
            else proxies
        )
        self.logger = logger or logging.getLogger(SECURITY_LOGGER)
        self._owns_pool = pool is None and self.enabled
        if self._owns_pool:
            pool = aioredis.ConnectionPool.from_url(
                auth_conf.REDIS_AUTH_URL, decode_responses=True, encoding="utf-8"
            )
        self._pool = pool

    @property
    def enabled(self) -> bool:
        """Whether failures are counted (threshold greater than zero)."""
        return self.max_attempts > 0

    def _keys(self, request: web.Request, username: str) -> tuple[str, str, str, str]:
        """Return the client IP and the user, user+IP and lock keys."""
        client = limiter_client_ip(request, self._proxies)
        pair = _digest(username, client)
        return (
            client,
            f"{KEY_PREFIX}fail:user:{_digest(username)}",
            f"{KEY_PREFIX}fail:pair:{pair}",
            f"{KEY_PREFIX}lock:{pair}",
        )

    def _skip(self, username: Any) -> bool:
        return not self.enabled or self._pool is None or not username

    async def check(self, request: web.Request, username: str) -> None:
        """Refuse the login when this client is locked for this user.

        Args:
            request: The login request.
            username: The submitted username.

        Raises:
            TooManyAttempts: The client is locked; carries the seconds left.
        """
        if self._skip(username) or not self.lockout:
            return
        _, _, _, lock_key = self._keys(request, username)
        try:
            async with aioredis.Redis(connection_pool=self._pool) as redis:
                remaining = int(await redis.ttl(lock_key))
        except Exception as err:  # pylint: disable=W0703
            self.logger.warning(
                "Login guard: Redis error on check, letting the login through: %s",
                type(err).__name__,
            )
            return
        if remaining > 0:
            raise TooManyAttempts(retry_after=remaining)

    async def failure(self, request: web.Request, username: str) -> bool:
        """Record one failed password login.

        Args:
            request: The login request.
            username: The submitted username.

        Returns:
            True when this failure locked the client.
        """
        if self._skip(username):
            return False
        client, user_key, pair_key, lock_key = self._keys(request, username)
        try:
            async with aioredis.Redis(connection_pool=self._pool) as redis:
                user_count, _, locked = await redis.eval(
                    _FAILURE_LUA,
                    3,
                    user_key,
                    pair_key,
                    lock_key,
                    str(self.window),
                    str(self.max_attempts),
                    str(self.lockout_ttl),
                    "1" if self.lockout else "0",
                )
        except Exception as err:  # pylint: disable=W0703
            self.logger.warning(
                "Login guard: Redis error, failure not counted: %s", type(err).__name__
            )
            return False
        shown = str(username)[:64]
        # Exactly at the threshold: one warning per user and window.
        if int(user_count) == self.max_attempts:
            self.logger.warning(
                "Security: %d failed logins for user %r within %ds (last from %s); possible brute-force attack.",
                self.max_attempts,
                shown,
                self.window,
                client,
            )
        if locked:
            self.logger.warning(
                "Security: logins for user %r from %s locked for %ds after %d failures.",
                shown,
                client,
                self.lockout_ttl,
                self.max_attempts,
            )
        return bool(locked)

    async def success(self, request: web.Request, username: str) -> None:
        """Forget this client's failures for the user after a correct password.

        The per-user counter is kept: it reports an attack, and a login from
        somewhere else does not end it.
        """
        if self._skip(username):
            return
        _, _, pair_key, _ = self._keys(request, username)
        try:
            async with aioredis.Redis(connection_pool=self._pool) as redis:
                await redis.delete(pair_key)
        except Exception as err:  # pylint: disable=W0703
            self.logger.warning(
                "Login guard: Redis error, counter not reset: %s", type(err).__name__
            )

    async def close(self) -> None:
        """Close the Redis pool when this guard created it."""
        if self._owns_pool and self._pool is not None:
            pool, self._pool = self._pool, None
            await pool.disconnect()
