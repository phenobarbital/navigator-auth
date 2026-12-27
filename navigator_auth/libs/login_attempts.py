"""Failed password logins: one security warning per user, a temporary lock per client.

Shared by every place that checks a password (``BasicAuth`` behind
``/api/v1/login`` and the OAuth2 login form), so failures against one user add
up whichever backend receives them.

Counters, locks and codes live in Redis, shared by all worker processes, under
digests: no key or value holds a raw username, address, cookie or code.

**Legacy mode** (``AUTH_LOGIN_DEVICE_COOKIE`` off) keeps two fixed-window counters:

* per **user**: when it reaches ``AUTH_LOGIN_MAX_ATTEMPTS`` a single warning
  is written to the ``navigator_auth.security`` logger. It never locks, so
  nobody can lock a user out just by knowing the username.
* per **user and client IP**: when it reaches the same threshold that client
  is refused for ``AUTH_LOGIN_LOCKOUT_TTL`` seconds (:class:`TooManyAttempts`,
  HTTP 429 with ``Retry-After``), unless ``AUTH_LOGIN_LOCKOUT`` is off.

**Device mode** ignores the address and classifies the client instead:

* a **trusted device** (the user's own ``nav_login_device`` cookie, or a mailed
  unlock code) has its own counter and lock;
* every other client shares one counter per user. From
  ``AUTH_LOGIN_CHALLENGE_ATTEMPTS`` failures it owes a proof of work
  (:class:`LoginChallengeRequired`), and ``AUTH_LOGIN_MAX_ATTEMPTS`` failures lock
  the user for untrusted clients only. Under that lock a password is checked
  blindly: the answer is always 429, and a right one mails an unlock code.

In both modes admission also **reserves** the attempt, in the same Redis step
that reads the counter, so attempts still being checked count towards the
thresholds and a parallel burst cannot pass them. Legacy mode reserves per user
and client IP, and only while ``AUTH_LOGIN_LOCKOUT`` is on. A counted failure replaces its
reservation; every other outcome gives it back (:meth:`LoginAttemptGuard.release`),
and one left by a crashed worker expires after ``RESERVATION_TTL`` seconds.

The guard fails open: a Redis error is logged and the login goes on.
"""

import asyncio
import hashlib
import hmac
import logging
import secrets
from collections.abc import Coroutine, Mapping
from typing import Any, Optional

import redis.asyncio as aioredis
from aiohttp import web
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .. import conf as auth_conf
from ..authorizations._client_ip import limiter_client_ip, parse_proxies
from ..backends.abstract import user_is_active
from ..exceptions import LoginChallengeRequired, TooManyAttempts
from ..mfa.email_otp import _usable_email
from .hmac_keys import derived_key
from .login_device import DEVICE_COOKIE, DeviceCookie, decode_device_cookie, owner_tag
from .login_pow import POW_FIELD, POW_TTL, issue_challenge, verify_solution

# Same logger as middlewares.probes.SECURITY_LOGGER (not imported: that package
# loads the whole middleware stack).
SECURITY_LOGGER = "navigator_auth.security"
KEY_PREFIX = "auth:login:"
UNLOCK_FIELD: str = "unlock_code"  #: request body field that carries the unlock code
RESERVATION_TTL: int = 60  #: seconds an attempt counts as in flight; longer than any password check

_PROOF_LENGTH = 256  # longest value accepted in either proof field
# A store outage: the only errors that let a login through.
_STORE_ERRORS = (aioredis.RedisError, OSError, asyncio.TimeoutError)

# Results of _ADMIT_LUA.
_ADMITTED, _OWES_PROOF, _SATURATED, _BLIND, _DEVICE_LOCKED = range(5)

# KEYS: user counter, user+ip counter, lock, user+ip reservations.
# ARGV: window, threshold, lock ttl, lock on/off, reservation id.
_FAILURE_LUA = """
redis.call('ZREM', KEYS[4], ARGV[5])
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

# Read the counter and reserve the attempt in one step.
# KEYS: counter, lock, reservations (sorted set: id by expiry), redeemed-proof marker.
# ARGV: lock on/off, lock threshold, challenge threshold (0: a trusted device),
#       reservation id, reservation ttl, proof has a valid signature, proof ttl.
# Returns {result, counted failures, seconds left on the lock}.
_ADMIT_LUA = """
local lock = 0
if ARGV[1] == '1' then
    lock = math.max(0, math.ceil(redis.call('PTTL', KEYS[2]) / 1000))
end
local challenge = tonumber(ARGV[3])
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000 + math.floor(tonumber(clock[2]) / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now)
local pending = redis.call('ZCARD', KEYS[3])
local failures = math.max(0, tonumber(redis.call('GET', KEYS[1]) or '0'))
local seen = failures + pending

if challenge == 0 and lock > 0 then return {4, failures, lock} end
local owed = challenge > 0 and (lock > 0 or seen >= challenge)
if owed and (ARGV[6] ~= '1' or redis.call('EXISTS', KEYS[4]) == 1) then
    return {1, failures, lock}
end
if ARGV[1] == '1' and lock == 0 and pending > 0 and seen >= tonumber(ARGV[2]) then
    return {2, failures, lock}
end
if owed then redis.call('SET', KEYS[4], '1', 'EX', ARGV[7]) end
if lock > 0 then return {3, failures, lock} end
local ttl = tonumber(ARGV[5]) * 1000
redis.call('ZADD', KEYS[3], now + ttl, ARGV[4])
redis.call('PEXPIRE', KEYS[3], ttl)
return {0, failures, lock}
"""

# KEYS: counter, lock, unknown-name set, revoked marker, reservations.
# ARGV: window, threshold, lock ttl, lock on/off, unknown digest,
#       unknown threshold, signed-cookie expiry, reservation id.
_DEVICE_FAILURE_LUA = """
redis.call('ZREM', KEYS[5], ARGV[8])
if ARGV[4] == '1' and redis.call('EXISTS', KEYS[2]) == 1 then
    return {0, 0, 0}
end

local count = redis.call('INCR', KEYS[1])
if count == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end

local locked = 0
if ARGV[4] == '1' and count >= tonumber(ARGV[2]) then
    local created = redis.call('SET', KEYS[2], '1', 'NX', 'EX', ARGV[3])
    redis.call('DEL', KEYS[1])
    if created then locked = 1 end
end

local revoked = 0
if ARGV[5] ~= '' and redis.call('EXISTS', KEYS[4]) == 0 then
    local added = redis.call('SADD', KEYS[3], ARGV[5])
    if added == 1 and redis.call('SCARD', KEYS[3]) == 1 then
        redis.call('EXPIRE', KEYS[3], ARGV[1])
    end
    if redis.call('SCARD', KEYS[3]) >= tonumber(ARGV[6]) then
        local now = tonumber(redis.call('TIME')[1])
        local ttl = tonumber(ARGV[7]) - now
        if ttl > 0 then
            local created = redis.call('SET', KEYS[4], '1', 'NX', 'EX', ttl)
            if created then revoked = 1 end
        end
        redis.call('DEL', KEYS[3])
    end
end
return {count, locked, revoked}
"""

# KEYS: sent marker, code. ARGV: ttl, stored keyed-hash/device-id pair.
_RESERVE_UNLOCK_LUA = """
local reserved = redis.call('SET', KEYS[1], '1', 'NX', 'EX', ARGV[1])
if not reserved then return 0 end
redis.call('SET', KEYS[2], ARGV[2], 'EX', ARGV[1])
return 1
"""

# KEYS: unlock code. ARGV: admitted device id.
_CONSUME_UNLOCK_LUA = """
local device = string.match(redis.call('GET', KEYS[1]) or '', '%.([^.]+)$')
if device == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0
"""

# KEYS: unlock code, second-factor marker. ARGV: admitted device id, marker value.
_DEFER_UNLOCK_LUA = """
local device = string.match(redis.call('GET', KEYS[1]) or '', '%.([^.]+)$')
if device ~= ARGV[1] then return 0 end
redis.call('SET', KEYS[2], ARGV[2], 'PX', math.max(1, redis.call('PTTL', KEYS[1])))
return 1
"""


def _digest(*parts: Any) -> str:
    """Hash key material so no raw username or address is stored in Redis."""
    text = "|".join(str(part).strip().lower() for part in parts)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _unlock_digest(label: str, username: str, code: str) -> str:
    """Return a domain-separated digest for private unlock-code state."""
    key = derived_key(b"navigator-auth/login-unlock/v1")
    normalized_username = username.strip().lower()
    material = f"{label}|{normalized_username}|{code}".encode("utf-8")
    return hmac.new(key, material, hashlib.sha256).hexdigest()


def _unlock_code_hash(username: str, code: str) -> str:
    """Return the value stored for a user-bound unlock code."""
    return _unlock_digest("code", username, code)


def _unlock_device_id(username: str, code: str) -> str:
    """Return the distinct trusted-device id derived from an unlock code."""
    return _unlock_digest("device", username, code)


def _unlock_stored_value(username: str, code: str) -> str:
    """Return the private value used to verify and later consume a code."""
    return f"{_unlock_code_hash(username, code)}.{_unlock_device_id(username, code)}"


def _redis_text(value: Any) -> str:
    """Normalize a Redis text response without exposing its contents."""
    return value.decode("utf-8") if isinstance(value, bytes) else str(value)


def is_credential_text(value: Any) -> bool:
    """Whether a submitted credential is a string that can be encoded.

    A list reaches the user lookup as ``ANY(ARRAY[...])`` but is counted under
    a different name, and a lone surrogate breaks every digest of it.
    """
    if not isinstance(value, str):
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


class LoginProof(BaseModel):
    """What a login request carries besides its credentials.

    Every login form reads it with :meth:`from_body`, so all of them drop the same
    values: anything but a non-empty ASCII string of at most 256 characters.
    """

    model_config = ConfigDict(frozen=True)

    pow: Optional[str] = Field(default=None, repr=False)
    unlock_code: Optional[str] = Field(default=None, repr=False)

    @field_validator("pow", "unlock_code")
    @classmethod
    def _ascii_only(cls, value: Optional[str]) -> Optional[str]:
        """Drop a value no genuine solution or code can have."""
        return value if value is None or value.isascii() else None

    @classmethod
    def from_body(cls, data: Any) -> "LoginProof":
        """Read the proof fields of a parsed request body."""
        if not isinstance(data, Mapping):
            return cls()
        work, code = (
            value if isinstance(value, str) and 0 < len(value) <= _PROOF_LENGTH else None
            for value in (data.get(POW_FIELD), data.get(UNLOCK_FIELD))
        )
        return cls(pow=work, unlock_code=code)


class Admission(BaseModel):
    """How :class:`LoginAttemptGuard` classified one login attempt.

    Attributes:
        device: Trusted device id, or None for an untrusted client.
        cookie: Nonce of a genuine device cookie, trusted or not.
        locked: The user is locked: the password is checked blindly.
        retry_after: Seconds left on that lock.
        reservation: Id under which the attempt counts as in flight.
        pair: Legacy mode only: digest of the user and client IP it counts against.
    """

    model_config = ConfigDict(frozen=True)

    device: Optional[str] = None
    cookie: Optional[str] = None
    locked: bool = False
    retry_after: int = 0
    reservation: Optional[str] = None
    pair: Optional[str] = None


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
        device_mode: Whether device-cookie admission applies. Defaults to
            ``AUTH_LOGIN_DEVICE_COOKIE``.
        challenge_attempts: Untrusted failures after which proof is required.
            Defaults to ``AUTH_LOGIN_CHALLENGE_ATTEMPTS`` and is clamped to the
            enabled guard's range.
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
        device_mode: Optional[bool] = None,
        challenge_attempts: Optional[int] = None,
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
        self._device_mode = bool(auth_conf.AUTH_LOGIN_DEVICE_COOKIE if device_mode is None else device_mode)
        configured_challenge_attempts = int(
            auth_conf.AUTH_LOGIN_CHALLENGE_ATTEMPTS if challenge_attempts is None else challenge_attempts
        )
        self.challenge_attempts = max(1, configured_challenge_attempts)
        if self.enabled:
            self.challenge_attempts = min(
                self.challenge_attempts,
                self.max_attempts,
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
        self._unlock_tasks: set[asyncio.Task] = set()
        # Reservations of this process that no outcome has settled yet.
        self._reserved: set[str] = set()
        self._writes: set[asyncio.Task] = set()

    @property
    def enabled(self) -> bool:
        """Whether failures are counted (threshold greater than zero)."""
        return self.max_attempts > 0

    @property
    def device_mode(self) -> bool:
        """Whether the device-cookie rules apply."""
        return self.enabled and self._device_mode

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

    async def admit(
        self,
        request: web.Request,
        username: str,
        proof: Optional[LoginProof] = None,
    ) -> Admission:
        """Classify an attempt before its password is evaluated.

        Legacy mode refuses a locked client and reserves the attempt. Device mode identifies trusted
        devices, checks their locks, and requires single-use proof of work from
        untrusted clients after the configured threshold.

        Args:
            request: The login request.
            username: The submitted username.
            proof: Optional proof-of-work solution or unlock code.

        Returns:
            The trusted device, genuine cookie nonce, blind-lock state and the
            reservation of this attempt. Pass it to :meth:`failure` or
            :meth:`success`, and always to :meth:`release` afterwards.

        Raises:
            TooManyAttempts: The client or trusted device is locked, or the attempts already in
                flight for this client use up what is left before the lock.
            LoginChallengeRequired: An untrusted client owes fresh proof of work.
        """
        if not self.device_mode:
            return await self._admit_pair(request, username)
        if self._skip(username):
            return Admission()
        # A JSON body can carry a number or a list: bind it as the counters do
        # (_digest), or owner_tag/issue_challenge fail on it.
        username = str(username)

        supplied = proof or LoginProof()
        cookies = getattr(request, "cookies", None) or {}
        device_cookie = decode_device_cookie(cookies.get(DEVICE_COOKIE))
        cookie_nonce = device_cookie.nonce if device_cookie is not None else None
        challenge_id = verify_solution(username, supplied.pow)
        reservation = secrets.token_urlsafe(12)
        device: Optional[str] = None

        try:
            async with aioredis.Redis(connection_pool=self._pool) as redis:
                device = await self._trusted_device(redis, username, device_cookie, supplied.unlock_code)
                kind, target = self._target(username, device)
                self._reserved.add(reservation)
                result, failures, lock_ttl = await redis.eval(
                    _ADMIT_LUA,
                    4,
                    f"{KEY_PREFIX}fail:{kind}:{target}",
                    f"{KEY_PREFIX}lock:{kind}:{target}",
                    f"{KEY_PREFIX}pending:{kind}:{target}",
                    f"{KEY_PREFIX}pow:{challenge_id or ''}",
                    "1" if self.lockout else "0",
                    str(self.max_attempts),
                    "0" if device else str(self.challenge_attempts),
                    reservation,
                    str(RESERVATION_TTL),
                    "1" if challenge_id else "0",
                    str(POW_TTL),
                )
        except _STORE_ERRORS as err:
            # Only a store outage lets the login through: any other error must
            # not skip the lock and the challenge.
            self._reserved.discard(reservation)
            self.logger.warning("Login admission failed: %s", type(err).__name__)
            return Admission()
        except BaseException:
            # Cancelled: Redis may hold a reservation the caller will never see.
            await self.release(username, Admission(device=device, reservation=reservation))
            raise

        if result == _ADMITTED:
            return Admission(device=device, cookie=cookie_nonce, reservation=reservation)
        self._reserved.discard(reservation)
        if result == _BLIND:
            return Admission(cookie=cookie_nonce, locked=True, retry_after=lock_ttl)
        if result == _DEVICE_LOCKED:
            raise TooManyAttempts(retry_after=lock_ttl)
        if result == _SATURATED:
            # The attempts being checked right now would reach the lock if they all failed.
            raise TooManyAttempts(retry_after=1)
        extra_bits = 5 if lock_ttl > 0 else min(max(failures - self.challenge_attempts, 0), 5)
        raise LoginChallengeRequired(issue_challenge(username, int(auth_conf.AUTH_LOGIN_POW_BITS) + extra_bits))

    async def _admit_pair(self, request: web.Request, username: str) -> Admission:
        """Legacy admission: refuse a locked client, else reserve the attempt."""
        if self._skip(username) or not self.lockout:
            return Admission()
        _, _, pair_key, lock_key = self._keys(request, username)
        pair = pair_key.rsplit(":", 1)[1]
        admission = Admission(pair=pair, reservation=secrets.token_urlsafe(12))
        self._reserved.add(admission.reservation)
        try:
            # No challenge threshold: the script only checks the lock and reserves.
            result, _, lock_ttl = await self._eval(
                _ADMIT_LUA,
                4,
                pair_key,
                lock_key,
                f"{KEY_PREFIX}pending:pair:{pair}",
                f"{KEY_PREFIX}pow:",
                "1",
                str(self.max_attempts),
                "0",
                admission.reservation,
                str(RESERVATION_TTL),
                "0",
                str(POW_TTL),
            )
        except _STORE_ERRORS as err:
            self._reserved.discard(admission.reservation)
            self.logger.warning(
                "Login guard: Redis error on check, letting the login through: %s",
                type(err).__name__,
            )
            return Admission()
        except BaseException:
            # Cancelled: Redis may hold a reservation the caller will never see.
            await self.release(username, admission)
            raise
        if result == _ADMITTED:
            return admission
        self._reserved.discard(admission.reservation)
        raise TooManyAttempts(retry_after=1 if result == _SATURATED else lock_ttl)

    @staticmethod
    def _target(username: Any, device: Optional[str]) -> tuple[str, str]:
        """Return the kind and id that name the counter, lock and reservations of a client."""
        return ("device", device) if device else ("user", _digest(username))

    async def _trusted_device(
        self,
        redis: aioredis.Redis,
        username: str,
        cookie: Optional[DeviceCookie],
        unlock_code: Optional[str],
    ) -> Optional[str]:
        """Return the device id that the user's cookie or unlock code proves, if any."""
        if cookie is not None:
            revoked = await redis.exists(f"{KEY_PREFIX}revoked:device:{cookie.nonce}")
            if not revoked and hmac.compare_digest(cookie.owner, owner_tag(username)):
                return cookie.nonce
        if unlock_code:
            stored = _redis_text(await redis.get(f"{KEY_PREFIX}unlock:{_digest(username)}") or "")
            if hmac.compare_digest(stored, _unlock_stored_value(username, unlock_code)):
                return _unlock_device_id(username, unlock_code)
        return None

    async def _finish(self, write: Coroutine) -> Any:
        """Run a counter write to its end, even when the login request is cancelled."""
        task = asyncio.ensure_future(write)
        self._writes.add(task)
        task.add_done_callback(self._writes.discard)
        return await asyncio.shield(task)

    async def _eval(self, script: str, *arguments: Any) -> Any:
        """Run one script; ``arguments`` are its key count, keys and values."""
        async with aioredis.Redis(connection_pool=self._pool) as redis:
            return await redis.eval(script, *arguments)

    async def release(self, username: str, admission: Optional[Admission]) -> None:
        """Give back an attempt that ended without a counted result.

        Callers run it when the password check is over, whatever happened: it does
        nothing once :meth:`failure` or :meth:`success` has settled the attempt.
        An identity-store outage or a cancelled request is never a failed login.

        Args:
            username: The submitted username.
            admission: What :meth:`admit` returned, or None when it raised.
        """
        reservation = admission.reservation if admission is not None else None
        if reservation is None or reservation not in self._reserved:
            return
        self._reserved.discard(reservation)
        kind, target = ("pair", admission.pair) if admission.pair else self._target(username, admission.device)

        async def drop() -> None:
            try:
                async with aioredis.Redis(connection_pool=self._pool) as redis:
                    await redis.zrem(f"{KEY_PREFIX}pending:{kind}:{target}", reservation)
            except _STORE_ERRORS as err:
                self.logger.warning(
                    "Login guard: Redis error, attempt held for up to %ds: %s",
                    RESERVATION_TTL,
                    type(err).__name__,
                )

        await self._finish(drop())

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

    async def failure(
        self,
        request: web.Request,
        username: str,
        admission: Optional[Admission] = None,
        *,
        unknown_user: bool = False,
    ) -> bool:
        """Record one failed password login; return whether it set a lock.

        Args:
            request: The login request.
            username: The submitted username.
            admission: Classification made before the password check.
            unknown_user: Whether the user lookup confirmed no such user.

        Returns:
            True when this failure set a lock.

        Raises:
            TooManyAttempts: The request was a blind check under a user lock.
        """
        if self.device_mode:
            classified = admission or Admission()
            if classified.locked:
                raise TooManyAttempts(
                    retry_after=classified.retry_after,
                    unlock="email",
                )
            if self._skip(username):
                return False

            user_digest = _digest(username)
            target_kind, target = self._target(username, classified.device)
            counter_key = f"{KEY_PREFIX}fail:{target_kind}:{target}"
            lock_key = f"{KEY_PREFIX}lock:{target_kind}:{target}"
            unknown_key = f"{KEY_PREFIX}unknown:device:{classified.cookie or user_digest}"
            revoked_key = f"{KEY_PREFIX}revoked:device:{classified.cookie or user_digest}"
            unknown_digest = ""
            cookie_expiry = "0"

            if unknown_user and classified.cookie:
                cookies = getattr(request, "cookies", None) or {}
                cookie = decode_device_cookie(cookies.get(DEVICE_COOKIE))
                if cookie is not None and hmac.compare_digest(
                    cookie.nonce,
                    classified.cookie,
                ):
                    unknown_digest = user_digest
                    cookie_expiry = str(cookie.expires_at)

            self._reserved.discard(classified.reservation)
            try:
                _, locked, revoked = await self._finish(
                    self._eval(
                        _DEVICE_FAILURE_LUA,
                        5,
                        counter_key,
                        lock_key,
                        unknown_key,
                        revoked_key,
                        f"{KEY_PREFIX}pending:{target_kind}:{target}",
                        str(self.window),
                        str(self.max_attempts),
                        str(self.lockout_ttl),
                        "1" if self.lockout else "0",
                        unknown_digest,
                        str(max(1, int(auth_conf.AUTH_LOGIN_UNKNOWN_USERS))),
                        cookie_expiry,
                        classified.reservation or "",
                    )
                )
            except _STORE_ERRORS as err:
                self.logger.warning(
                    "Login guard: Redis error, device failure not counted: %s",
                    type(err).__name__,
                )
                return False

            if locked:
                self.logger.warning(
                    "Security: %s login state locked for %ds after %d failures.",
                    target_kind,
                    self.lockout_ttl,
                    self.max_attempts,
                )
            if revoked:
                self.logger.warning(
                    "Security: login device revoked after %d distinct unknown users.",
                    max(1, int(auth_conf.AUTH_LOGIN_UNKNOWN_USERS)),
                )
            return bool(locked)

        if self._skip(username):
            return False
        client, user_key, pair_key, lock_key = self._keys(request, username)
        reservation = admission.reservation if admission is not None else None
        self._reserved.discard(reservation)
        try:
            user_count, _, locked = await self._finish(
                self._eval(
                    _FAILURE_LUA,
                    4,
                    user_key,
                    pair_key,
                    lock_key,
                    f"{KEY_PREFIX}pending:pair:{pair_key.rsplit(':', 1)[1]}",
                    str(self.window),
                    str(self.max_attempts),
                    str(self.lockout_ttl),
                    "1" if self.lockout else "0",
                    reservation or "",
                )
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

    async def success(
        self,
        request: web.Request,
        username: str,
        admission: Optional[Admission] = None,
        *,
        user: Any = None,
    ) -> None:
        """Record a correct password and clear only trusted-device state.

        The per-user counter is kept because it describes an attack. A blind
        check always raises the same lock response, at once: reserving and mailing
        an unlock code happens in the background, so a right password takes no
        longer to refuse than a wrong one. An unlock code stays valid until
        :meth:`login_completed`, as a second factor may still be owed.
        """
        if self.device_mode:
            classified = admission or Admission()
            if classified.locked:
                self._schedule_unlock(username, user)
                raise TooManyAttempts(
                    retry_after=classified.retry_after,
                    unlock="email",
                )
            if self._skip(username):
                return
            await self.release(username, classified)
            if classified.device is None:
                return
            try:
                async with aioredis.Redis(connection_pool=self._pool) as redis:
                    await redis.delete(f"{KEY_PREFIX}fail:device:{classified.device}")
            except _STORE_ERRORS as err:
                self.logger.warning(
                    "Login guard: Redis error, trusted counter not reset: %s",
                    type(err).__name__,
                )
            return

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

    async def login_completed(self, username: str, admission: Optional[Admission]) -> None:
        """Use up the unlock code that admitted a login, now that its session exists.

        Args:
            username: The submitted username.
            admission: What :meth:`admit` returned for this login.
        """
        if not self.device_mode or self._skip(username) or admission is None or admission.device is None:
            return
        await self._consume_unlock(_digest(username), admission.device)

    async def second_factor_owed(self, username: str, admission: Optional[Admission], challenge: str) -> None:
        """Remember which unlock code the login behind an MFA challenge used.

        The code stays valid, so a failed second factor does not lock the user out again;
        :meth:`second_factor_completed` uses it up.

        Args:
            username: The submitted username.
            admission: What :meth:`admit` returned for this login.
            challenge: Token of the MFA challenge the client received.
        """
        if not self.device_mode or self._skip(username) or admission is None or admission.device is None:
            return
        user_digest = _digest(username)
        try:
            await self._eval(
                _DEFER_UNLOCK_LUA,
                2,
                f"{KEY_PREFIX}unlock:{user_digest}",
                self._challenge_key(challenge),
                admission.device,
                f"{user_digest}.{admission.device}",
            )
        except _STORE_ERRORS as err:
            self.logger.warning("Login guard: Redis error, unlock code not tracked: %s", type(err).__name__)

    async def second_factor_completed(self, challenge: str) -> None:
        """Use up the unlock code of the login that this MFA challenge has completed."""
        if not self.device_mode or self._pool is None or not challenge:
            return
        key = self._challenge_key(challenge)
        try:
            async with aioredis.Redis(connection_pool=self._pool) as redis:
                marker = await redis.get(key)
                if not marker:
                    return
                await redis.delete(key)
        except _STORE_ERRORS as err:
            self.logger.warning("Login guard: Redis error, unlock code not consumed: %s", type(err).__name__)
            return
        user_digest, _, device = _redis_text(marker).partition(".")
        await self._consume_unlock(user_digest, device)

    @staticmethod
    def _challenge_key(challenge: str) -> str:
        """Return the key that ties an MFA challenge to the unlock code of its login."""
        return f"{KEY_PREFIX}unlock:mfa:{hashlib.sha256(challenge.encode('utf-8')).hexdigest()}"

    async def _consume_unlock(self, user_digest: str, device: str) -> None:
        """Delete the user's unlock code when it is the one behind ``device``."""
        try:
            await self._eval(_CONSUME_UNLOCK_LUA, 1, f"{KEY_PREFIX}unlock:{user_digest}", device)
        except _STORE_ERRORS as err:
            self.logger.warning("Login guard: Redis error, unlock code not consumed: %s", type(err).__name__)

    def _schedule_unlock(self, username: str, user: Any) -> None:
        """Start the background task that mails an unlock code, for an eligible user."""
        if self._skip(username) or user is None or not user_is_active(user):
            return
        recipient = _usable_email(user)
        if recipient is None:
            return
        user_digest = _digest(username)
        task = asyncio.create_task(self._send_unlock(username, recipient))
        self._unlock_tasks.add(task)

        def unlock_done(completed: asyncio.Task) -> None:
            self._unlock_tasks.discard(completed)
            if completed.cancelled():
                return
            try:
                completed.result()
            except Exception as err:  # pylint: disable=W0703
                self.logger.warning(
                    "Login unlock task failed for user %.12s: %s (code %s)",
                    user_digest,
                    type(err).__name__,
                    getattr(err, "code", None),
                )

        task.add_done_callback(unlock_done)

    async def _send_unlock(self, username: str, recipient: str) -> None:
        """Reserve the user's only unlock code of this period, store it hashed and mail it."""
        ttl = max(1, int(auth_conf.AUTH_LOGIN_UNLOCK_TTL))
        user_digest = _digest(username)
        code = secrets.token_urlsafe(9)
        try:
            reserved = await self._eval(
                _RESERVE_UNLOCK_LUA,
                2,
                f"{KEY_PREFIX}unlock:sent:{user_digest}",
                f"{KEY_PREFIX}unlock:{user_digest}",
                str(ttl),
                _unlock_stored_value(username, code),
            )
        except _STORE_ERRORS as err:
            self.logger.warning(
                "Login unlock reservation failed for user %.12s: %s (code %s)",
                user_digest,
                type(err).__name__,
                getattr(err, "code", None),
            )
            return
        if not reserved:
            return

        from ..invitations.mail import send_login_unlock

        await send_login_unlock({"email": recipient}, code, max(1, (ttl + 59) // 60))

    async def close(self) -> None:
        """Finish counter writes, cancel pending unlock messages and close an owned Redis pool."""
        if self._writes:
            await asyncio.gather(*self._writes, return_exceptions=True)
        tasks = tuple(self._unlock_tasks)
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
            self._unlock_tasks.difference_update(tasks)
        if self._owns_pool and self._pool is not None:
            pool, self._pool = self._pool, None
            await pool.disconnect()
