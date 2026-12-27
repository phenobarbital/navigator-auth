"""Parallel password logins cannot pass a threshold, and an unlock code outlives a failed second factor.

Needs the Redis at ``REDIS_AUTH_URL``; skipped without it.
"""

import asyncio
from unittest.mock import AsyncMock

import pytest
import redis.asyncio as aioredis

from navigator_auth import conf as auth_conf
from navigator_auth.exceptions import (
    FailedAuth,
    IdentityStoreUnavailable,
    InvalidAuth,
    LoginChallengeRequired,
    MFARequired,
    TooManyAttempts,
)
from navigator_auth.libs import login_attempts
from navigator_auth.libs.login_attempts import (
    KEY_PREFIX,
    RESERVATION_TTL,
    Admission,
    LoginProof,
    _digest,
    _unlock_device_id,
    _unlock_stored_value,
)
from navigator_auth.libs.login_device import DEVICE_COOKIE, encode_device_cookie
from tests.test_login_attempts import _guard, _pending, _plain, _req, login_app, pool, user  # noqa: F401
from tests.test_login_pow import solve
from tests.test_mfa_review_fixes_oauth2 import AUTHORIZE_PARAMS, _app, _request, gate, provider  # noqa: F401

pytestmark = pytest.mark.asyncio

LOGIN = "/api/v1/login"
BASIC = {"X-Auth-Method": "BasicAuth"}


@pytest.fixture
def guard(pool, monkeypatch):  # noqa: F811
    """Device mode with the default thresholds and cheap challenges."""
    monkeypatch.setattr(auth_conf, "AUTH_LOGIN_POW_BITS", 1)
    return _guard(pool, device_mode=True, max_attempts=10, challenge_attempts=5)


def _count(results: list, kind: type) -> int:
    return sum(isinstance(result, kind) for result in results)


async def _burst(guard, size: int, username: str, proofs=None, **request) -> list:
    proofs = proofs or [None] * size
    return await asyncio.gather(
        *(guard.admit(_req(f"198.51.100.{index}", **request), username, proofs[index]) for index in range(size)),
        return_exceptions=True,
    )


def _proofs(username: str, size: int) -> list[LoginProof]:
    """Distinct solved challenges, as an attacker can collect before the burst."""
    return [LoginProof(pow=solve(login_attempts.issue_challenge(username, 1))) for _ in range(size)]


# ---------------------------------------------------------------------------
# Thresholds under concurrency
# ---------------------------------------------------------------------------
async def test_untrusted_burst_stops_at_the_challenge(guard, user) -> None:  # noqa: F811
    """Only as many unproven attempts run as failures are left before the challenge."""
    results = await _burst(guard, 40, user)
    assert _count(results, Admission) == 5
    assert _count(results, LoginChallengeRequired) == 35


async def test_untrusted_burst_with_proofs_stops_at_the_lock(guard, pool, user) -> None:  # noqa: F811
    """Solved challenges raise the limit to the lock threshold, never past it."""
    results = await _burst(guard, 40, user, _proofs(user, 40))
    admitted = [result for result in results if isinstance(result, Admission)]
    refused = [result for result in results if isinstance(result, TooManyAttempts)]
    assert (len(admitted), len(refused)) == (10, 30)
    assert {error.retry_after for error in refused} == {1}
    assert {error.unlock for error in refused} == {None}

    locks = [await guard.failure(_req(), user, admission) for admission in admitted]
    assert locks == [False] * 9 + [True]
    assert await _pending(pool, "user", _digest(user)) == 0
    with pytest.raises(LoginChallengeRequired):
        await guard.admit(_req(), user)


async def test_a_refused_proof_can_be_used_again(guard, user) -> None:  # noqa: F811
    """A 429 for attempts in flight does not spend the client's work."""
    admitted = [item for item in await _burst(guard, 10, user, _proofs(user, 10)) if isinstance(item, Admission)]
    assert len(admitted) == 10
    (proof,) = _proofs(user, 1)
    with pytest.raises(TooManyAttempts):
        await guard.admit(_req(), user, proof)
    await guard.release(user, admitted[0])
    assert (await guard.admit(_req(), user, proof)).reservation


async def test_trusted_device_burst_stops_at_its_lock(guard, pool, user) -> None:  # noqa: F811
    """A trusted device gets no more parallel guesses than failures left on its counter."""
    cookies = {DEVICE_COOKIE: encode_device_cookie(user)}
    first = await guard.admit(_req(cookies=cookies), user)
    await guard.failure(_req(cookies=cookies), user, first)

    results = await _burst(guard, 40, user, cookies=cookies)
    admitted = [result for result in results if isinstance(result, Admission)]
    assert len(admitted) == 9
    assert _count(results, TooManyAttempts) == 31
    assert await _pending(pool, "user", _digest(user)) == 0  # other clients are not affected
    assert (await guard.admit(_req(), user)).device is None

    assert [await guard.failure(_req(), user, item) for item in admitted] == [False] * 8 + [True]


async def test_api_burst_evaluates_no_more_passwords_than_allowed(login_app, guard) -> None:  # noqa: F811
    """End to end: 30 parallel wrong passwords reach the password check 5 times."""
    backend = login_app.handler.backends["BasicAuth"]
    backend._login_guard = guard
    checked = 0

    async def slow_check(login, password):
        nonlocal checked
        checked += 1
        await asyncio.sleep(0.05)
        raise FailedAuth("bad")

    backend.validate_user = slow_check
    body = {"username": login_app.username, "password": "bad"}
    responses = await asyncio.gather(*(login_app.post(LOGIN, json=body, headers=BASIC) for _ in range(30)))
    assert checked == 5
    assert sorted(response.status for response in responses) == [401] * 25 + [403] * 5


async def test_sequential_attempts_see_the_same_thresholds(guard, user) -> None:  # noqa: F811
    """Without concurrency nothing changes: 4 free failures, then proof, then the lock."""
    for _ in range(5):
        await guard.failure(_req(), user, await guard.admit(_req(), user))
    for expected in [False] * 4 + [True]:
        with pytest.raises(LoginChallengeRequired) as owed:
            await guard.admit(_req(), user)
        admission = await guard.admit(_req(), user, LoginProof(pow=solve(owed.value.payload())))
        assert await guard.failure(_req(), user, admission) is expected


async def test_lockout_off_never_refuses_a_proven_burst(pool, user, monkeypatch) -> None:  # noqa: F811
    """With AUTH_LOGIN_LOCKOUT off there is no lock to protect, only the challenge."""
    monkeypatch.setattr(auth_conf, "AUTH_LOGIN_POW_BITS", 1)
    guard = _guard(pool, device_mode=True, max_attempts=3, challenge_attempts=2, lockout=False)
    assert _count(await _burst(guard, 12, user, _proofs(user, 12)), Admission) == 12


# ---------------------------------------------------------------------------
# A reservation never outlives its attempt
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("trusted", [False, True])
async def test_success_and_release_free_the_attempt(guard, pool, user, trusted) -> None:  # noqa: F811
    cookies = {DEVICE_COOKIE: encode_device_cookie(user)} if trusted else {}
    for settle in ("success", "release"):
        admission = await guard.admit(_req(cookies=cookies), user)
        kind, target = ("device", admission.device) if trusted else ("user", _digest(user))
        assert await _pending(pool, kind, target) == 1
        if settle == "success":
            await guard.success(_req(), user, admission)
        await guard.release(user, admission)
        assert await _pending(pool, kind, target) == 0
        async with aioredis.Redis(connection_pool=pool) as redis:
            assert await redis.get(f"{KEY_PREFIX}fail:{kind}:{target}") is None
    assert guard._reserved == set()


@pytest.mark.parametrize(
    ("error", "status"),
    [(IdentityStoreUnavailable("down"), 503), (InvalidAuth("bad"), None), (RuntimeError("x"), None)],
)
async def test_uncounted_api_outcomes_free_the_attempt(login_app, guard, pool, error, status) -> None:  # noqa: F811
    """An identity-store outage is neither a failure nor an attempt in flight."""
    backend = login_app.handler.backends["BasicAuth"]
    backend._login_guard = guard
    backend.validate_user = AsyncMock(side_effect=error)
    for _ in range(6):
        response = await login_app.post(LOGIN, json={"username": login_app.username, "password": "x"}, headers=BASIC)
        assert response.status == status or status is None
        assert "challenge_required" not in await response.text()
    assert await _pending(pool, "user", _digest(login_app.username)) == 0
    async with aioredis.Redis(connection_pool=pool) as redis:
        assert not await redis.exists(f"{KEY_PREFIX}fail:user:{_digest(login_app.username)}")


async def test_oauth2_outage_frees_the_attempt(provider, guard, pool, user) -> None:  # noqa: F811
    provider._login_guard = guard
    provider.get_login_form = AsyncMock(return_value=(user, "good", dict(AUTHORIZE_PARAMS)))
    provider._idp.authenticate_credentials = AsyncMock(side_effect=IdentityStoreUnavailable("down"))
    with pytest.raises(Exception):  # noqa: B017  # 503
        await provider.auth_login(_request(_app()))
    assert await _pending(pool, "user", _digest(user)) == 0


async def test_cancelled_login_frees_the_attempt(login_app, guard, pool) -> None:  # noqa: F811
    """A request cancelled during the password check gives its attempt back."""
    backend = login_app.handler.backends["BasicAuth"]
    backend._login_guard = guard
    started = asyncio.Event()

    async def hang(login, password):
        started.set()
        await asyncio.Event().wait()

    backend.validate_user = hang
    backend.get_payload = AsyncMock(return_value=[login_app.username, "x"])
    backend._login_proof = AsyncMock(return_value=LoginProof())
    task = asyncio.create_task(backend.authenticate(_req()))
    await started.wait()
    assert await _pending(pool, "user", _digest(login_app.username)) == 1
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert await _pending(pool, "user", _digest(login_app.username)) == 0


async def test_cancelled_admission_frees_the_attempt(guard, pool, user, monkeypatch) -> None:  # noqa: F811
    """Redis reserved the attempt, but the caller was cancelled before it got the answer."""
    evaluate = aioredis.Redis.eval

    async def cancelled_after_running(self, *args, **kwargs):
        await evaluate(self, *args, **kwargs)
        raise asyncio.CancelledError

    monkeypatch.setattr(aioredis.Redis, "eval", cancelled_after_running)
    with pytest.raises(asyncio.CancelledError):
        await guard.admit(_req(), user)
    assert await _pending(pool, "user", _digest(user)) == 0
    assert guard._reserved == set()


async def test_a_failure_is_counted_even_when_the_client_hangs_up(guard, pool, user, monkeypatch) -> None:  # noqa: F811
    """Dropping the connection right after a wrong password does not save the guess."""
    admission = await guard.admit(_req(), user)
    evaluate = aioredis.Redis.eval
    started = asyncio.Event()

    async def slow(self, *args, **kwargs):
        started.set()
        await asyncio.sleep(0.05)
        return await evaluate(self, *args, **kwargs)

    monkeypatch.setattr(aioredis.Redis, "eval", slow)
    task = asyncio.create_task(guard.failure(_req(), user, admission))
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await guard.close()
    async with aioredis.Redis(connection_pool=pool) as redis:
        assert await redis.get(f"{KEY_PREFIX}fail:user:{_digest(user)}") == "1"
    assert await _pending(pool, "user", _digest(user)) == 0


async def test_a_crashed_worker_holds_attempts_only_until_they_expire(
    guard, pool, user, monkeypatch
) -> None:  # noqa: F811
    """Nobody releases these attempts: the TTL does."""
    monkeypatch.setattr(login_attempts, "RESERVATION_TTL", 1)
    assert _count(await _burst(guard, 10, user), Admission) == 5
    with pytest.raises(LoginChallengeRequired):
        await guard.admit(_req(), user)
    await asyncio.sleep(1.1)
    assert (await guard.admit(_req(), user)).reservation
    monkeypatch.setattr(login_attempts, "RESERVATION_TTL", RESERVATION_TTL)
    await guard.admit(_req(), user)
    async with aioredis.Redis(connection_pool=pool) as redis:
        assert 0 < await redis.ttl(f"{KEY_PREFIX}pending:user:{_digest(user)}") <= RESERVATION_TTL


async def test_only_store_errors_fail_open(guard, user, monkeypatch) -> None:  # noqa: F811
    """A programming error must not let a login through or lose a failure in silence."""
    monkeypatch.setattr(aioredis.Redis, "eval", AsyncMock(side_effect=ValueError("bug")))
    with pytest.raises(ValueError):
        await guard.admit(_req(), user)
    with pytest.raises(ValueError):
        await guard.failure(_req(), user, Admission())
    monkeypatch.setattr(aioredis.Redis, "eval", AsyncMock(side_effect=aioredis.ConnectionError("down")))
    assert await guard.admit(_req(), user) == Admission()
    assert await guard.failure(_req(), user, Admission()) is False


# ---------------------------------------------------------------------------
# Blind checks
# ---------------------------------------------------------------------------
async def test_blind_answers_wait_for_no_redis_call(guard, user, monkeypatch) -> None:  # noqa: F811
    """Right and wrong passwords under a lock are refused before any store or mail work."""
    calls = []

    async def recorded(self, *args, **kwargs):
        calls.append(args)
        return 0

    monkeypatch.setattr(aioredis.Redis, "eval", recorded)
    blind = Admission(locked=True, retry_after=9)
    with pytest.raises(TooManyAttempts):
        await guard.failure(_req(), user, blind)
    with pytest.raises(TooManyAttempts):
        await guard.success(_req(), user, blind, user={"email": "owner@example.com", "is_active": True})
    assert calls == []
    await asyncio.gather(*guard._unlock_tasks)
    assert len(calls) == 1


# ---------------------------------------------------------------------------
# The unlock code lasts until the login completes (AC 22)
# ---------------------------------------------------------------------------
async def _store_code(pool, username: str, code: str) -> str:  # noqa: F811
    key = f"{KEY_PREFIX}unlock:{_digest(username)}"
    async with aioredis.Redis(connection_pool=pool) as redis:
        await redis.set(key, _unlock_stored_value(username, code), ex=60)
    return key


async def _exists(pool, key: str) -> bool:  # noqa: F811
    async with aioredis.Redis(connection_pool=pool) as redis:
        return bool(await redis.exists(key))


async def test_second_factor_decides_when_the_code_is_used_up(guard, pool, user) -> None:  # noqa: F811
    key = await _store_code(pool, user, "the-code")
    proof = LoginProof(unlock_code="the-code")
    for challenge in ("abandoned", "completed"):  # the first second factor never succeeds
        admission = await guard.admit(_req(), user, proof)
        assert _plain(admission) == Admission(device=_unlock_device_id(user, "the-code"))
        await guard.success(_req(), user, admission)
        await guard.second_factor_owed(user, admission, challenge)
        assert await _exists(pool, key)

    await guard.second_factor_completed("unrelated")
    assert await _exists(pool, key)
    await guard.second_factor_completed("completed")
    assert not await _exists(pool, key)
    assert (await guard.admit(_req(), user, proof)).device is None

    # The other challenge cannot delete a code issued later.
    await _store_code(pool, user, "newer-code")
    await guard.second_factor_completed("abandoned")
    assert await _exists(pool, key)


async def test_a_cookie_login_leaves_the_code_alone(guard, pool, user) -> None:  # noqa: F811
    key = await _store_code(pool, user, "the-code")
    admission = await guard.admit(_req(cookies={DEVICE_COOKIE: encode_device_cookie(user)}), user)
    await guard.success(_req(), user, admission)
    await guard.second_factor_owed(user, admission, "challenge")
    await guard.second_factor_completed("challenge")
    await guard.login_completed(user, admission)
    assert await _exists(pool, key)


async def test_api_code_survives_an_owed_or_failed_login(login_app, guard, pool, monkeypatch) -> None:  # noqa: F811
    """BasicAuth: MFA owed and a failed session keep the code; the opened session uses it up."""
    backend = login_app.handler.backends["BasicAuth"]
    backend._login_guard = guard
    key = await _store_code(pool, login_app.username, "the-code")
    body = {"username": login_app.username, "password": "good", "unlock_code": "the-code"}

    monkeypatch.setattr(auth_conf, "AUTH_BASIC_2FA_ENABLED", True)
    backend._second_factor = AsyncMock(
        side_effect=MFARequired(challenge="chal", providers=["email"], preferred="email", expires_in=300)
    )
    assert (await login_app.post(LOGIN, json=body, headers=BASIC)).status == 401
    assert await _exists(pool, key)
    await guard.second_factor_completed("chal")
    assert not await _exists(pool, key)

    monkeypatch.setattr(auth_conf, "AUTH_BASIC_2FA_ENABLED", False)
    await _store_code(pool, login_app.username, "the-code")
    opened = backend.open_session.return_value
    backend.open_session = AsyncMock(side_effect=RuntimeError("session store down"))
    assert (await login_app.post(LOGIN, json=body, headers=BASIC)).status != 200
    assert await _exists(pool, key)
    backend.open_session = AsyncMock(return_value=opened)
    assert (await login_app.post(LOGIN, json=body, headers=BASIC)).status == 200
    assert not await _exists(pool, key)


@pytest.mark.parametrize("flow", ["plain", "trusted", "verify"])
async def test_oauth2_form_uses_the_code_up_on_completion(
    provider, gate, guard, pool, user, monkeypatch, flow  # noqa: F811
) -> None:
    """Each completed form login deletes the code; the pending second factor does not."""
    provider._login_guard = guard
    provider._idp.authenticate_credentials = AsyncMock(return_value={"user_id": 7, "is_active": True, "username": user})
    data = {**AUTHORIZE_PARAMS, "unlock_code": "the-code"}
    provider.get_login_form = AsyncMock(return_value=(user, "good", data))
    key = await _store_code(pool, user, "the-code")
    if flow == "plain":
        monkeypatch.setattr(auth_conf, "AUTH_BASIC_2FA_ENABLED", False)
    elif flow == "trusted":
        monkeypatch.setattr(gate, "decide_result", "trusted")

    response = await provider.auth_login(_request(_app()))
    if flow == "verify":
        assert response.status == 200
        assert await _exists(pool, key)
        provider.get_payload = AsyncMock(
            return_value={**AUTHORIZE_PARAMS, "challenge": "chal-1", "provider": "otp", "code": "123456"}
        )
        response = await provider.auth_login_mfa(_request(_app(), "/oauth2/login/mfa"))
    assert response.status == 302
    assert not await _exists(pool, key)


async def test_proof_fields_are_bounded_the_same_way_everywhere() -> None:
    """Both login surfaces read the proof through this one method."""
    assert LoginProof.from_body({"pow": "p", "unlock_code": "c" * 256}) == LoginProof(pow="p", unlock_code="c" * 256)
    for value in ("", "x" * 257, 7, ["x"], None, "\u00e9"):
        assert LoginProof.from_body({"pow": value, "unlock_code": value}) == LoginProof()
    assert LoginProof.from_body(["pow"]) == LoginProof()


# ---------------------------------------------------------------------------
# Legacy mode (no device cookie): reservations per user and client IP
# ---------------------------------------------------------------------------
async def _legacy_burst(guard, size: int, username: str, remote: str = "198.51.100.7") -> list:
    return await asyncio.gather(
        *(guard.admit(_req(remote), username) for _ in range(size)),
        return_exceptions=True,
    )


async def test_legacy_burst_stops_at_the_lock(pool, user) -> None:  # noqa: F811
    """A parallel burst from one client evaluates no more passwords than the lock allows."""
    guard = _guard(pool, device_mode=False, max_attempts=10)
    results = await _legacy_burst(guard, 40, user)
    admitted = [result for result in results if isinstance(result, Admission)]
    refused = [result for result in results if isinstance(result, TooManyAttempts)]
    assert (len(admitted), len(refused)) == (10, 30)
    assert {error.retry_after for error in refused} == {1}

    locks = [await guard.failure(_req("198.51.100.7"), user, admission) for admission in admitted]
    assert locks == [False] * 9 + [True]
    assert await _pending(pool, "pair", admitted[0].pair) == 0


async def test_legacy_released_attempts_are_given_back(pool, user) -> None:  # noqa: F811
    """An outage or a success returns the slot, and another client has its own."""
    guard = _guard(pool, device_mode=False, max_attempts=3)
    held = [result for result in await _legacy_burst(guard, 3, user) if isinstance(result, Admission)]
    assert len(held) == 3
    with pytest.raises(TooManyAttempts):
        await guard.admit(_req("198.51.100.7"), user)
    await guard.release(user, await guard.admit(_req("198.51.100.8"), user))

    for admission in held:
        await guard.release(user, admission)
    assert await _pending(pool, "pair", held[0].pair) == 0
    await guard.release(user, await guard.admit(_req("198.51.100.7"), user))


async def test_legacy_lockout_off_reserves_nothing(pool, user) -> None:  # noqa: F811
    guard = _guard(pool, device_mode=False, max_attempts=3, lockout=False)
    results = await _legacy_burst(guard, 10, user)
    assert results == [Admission()] * 10
