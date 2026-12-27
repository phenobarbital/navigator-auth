"""Failed-login counter, lock (429 + Retry-After) and the login 500 fixes.

The guard tests need the Redis at ``REDIS_AUTH_URL``; they are skipped without it.
"""

import asyncio
import json
import logging
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
import redis.asyncio as aioredis
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from navigator_auth import conf
from navigator_auth.auth import AuthHandler
from navigator_auth.authorizations._client_ip import parse_proxies
from navigator_auth.backends.basic import BasicAuth
from navigator_auth.backends.idp import IdentityProvider
from navigator_auth.exceptions import (
    AuthException,
    IdentityStoreUnavailable,
    LoginChallengeRequired,
    TooManyAttempts,
    UserNotFound,
)
from navigator_auth.libs.login_device import (
    DEVICE_COOKIE,
    decode_device_cookie,
    encode_device_cookie,
)
from navigator_auth.libs.login_attempts import (
    KEY_PREFIX,
    SECURITY_LOGGER,
    Admission,
    LoginAttemptGuard,
    LoginProof,
    _digest,
    _unlock_code_hash,
    _unlock_device_id,
)
from navigator_auth.libs.login_pow import POW_TTL, verify_solution

pytestmark = pytest.mark.asyncio

LOGIN = "/api/v1/login"
BASIC = {"X-Auth-Method": "BasicAuth"}


def _req(
    remote: str = "203.0.113.7",
    forwarded: str = "",
    cookies: dict | None = None,
) -> SimpleNamespace:
    headers = {"X-Forwarded-For": forwarded} if forwarded else {}
    return SimpleNamespace(remote=remote, headers=headers, cookies=cookies or {})


@pytest_asyncio.fixture
async def pool():
    pool = aioredis.ConnectionPool.from_url(
        conf.REDIS_AUTH_URL, decode_responses=True, encoding="utf-8"
    )
    try:
        async with aioredis.Redis(connection_pool=pool) as redis:
            await redis.ping()
    except Exception:  # noqa: BLE001
        await pool.disconnect()
        pytest.skip("Redis is not reachable")
    yield pool
    await pool.disconnect()


@pytest.fixture
def user() -> str:
    """A username no other test (or run) shares, so counters start at zero."""
    return f"guard-test-{uuid.uuid4().hex}"


def _guard(pool, **kwargs) -> LoginAttemptGuard:
    options = {
        "max_attempts": 3,
        "window": 60,
        "lockout_ttl": 30,
        "lockout": True,
        "proxies": set(),
    }
    options.update(kwargs)
    return LoginAttemptGuard(pool, **options)


def _user_key(kind: str, username: str) -> str:
    return f"{KEY_PREFIX}{kind}:user:{_digest(username)}"


def _solve(username: str, challenge: dict) -> str:
    for counter in range(1, 1_000_000):
        solution = f"{challenge['challenge']}.{counter}"
        if verify_solution(username, solution) is not None:
            return solution
    raise AssertionError("challenge was not solved within the bounded test work")


# ---------------------------------------------------------------------------
# LoginAttemptGuard
# ---------------------------------------------------------------------------
async def test_login_models_are_frozen_and_redact_proofs() -> None:
    proof = LoginProof(pow="pow-secret", unlock_code="unlock-secret")

    assert LoginProof.model_config["frozen"] is True
    assert Admission.model_config["frozen"] is True
    assert "pow-secret" not in repr(proof)
    assert "unlock-secret" not in repr(proof)


async def test_login_policy_exception_payloads() -> None:
    challenge = {"challenge": "v1.example", "bits": 3}
    required = LoginChallengeRequired(challenge)
    locked = TooManyAttempts(retry_after=0, unlock="email")

    assert required.payload() == challenge
    assert required.payload() is not challenge
    assert required.status == 401 and required.code == "challenge_required"
    assert locked.retry_after == 1 and locked.unlock == "email"


async def test_legacy_mode_unchanged(pool, user) -> None:
    guard = _guard(pool, device_mode=False)
    request = _req()

    assert guard.device_mode is False
    assert await guard.admit(request, user) == Admission()
    for _ in range(3):
        await guard.failure(request, user)
    with pytest.raises(TooManyAttempts):
        await guard.admit(request, user)


async def test_challenge_required_from_fifth_failure(
    pool,
    user,
    monkeypatch,
) -> None:
    monkeypatch.setattr(conf, "AUTH_LOGIN_POW_BITS", 3)
    guard = _guard(
        pool,
        device_mode=True,
        max_attempts=10,
        challenge_attempts=5,
    )
    key = _user_key("fail", user)

    async with aioredis.Redis(connection_pool=pool) as redis:
        await redis.set(key, "4", ex=60)
    assert await guard.admit(_req(), user) == Admission()

    async with aioredis.Redis(connection_pool=pool) as redis:
        await redis.set(key, "5", ex=60)
    with pytest.raises(LoginChallengeRequired) as err:
        await guard.admit(_req(), user)
    assert err.value.status == 401
    assert err.value.code == "challenge_required"
    assert err.value.payload()["bits"] == 3
    async with aioredis.Redis(connection_pool=pool) as redis:
        assert await redis.get(key) == "5"


async def test_bits_grow_with_failures(pool, user, monkeypatch) -> None:
    monkeypatch.setattr(conf, "AUTH_LOGIN_POW_BITS", 3)
    guard = _guard(
        pool,
        device_mode=True,
        max_attempts=10,
        challenge_attempts=5,
    )
    key = _user_key("fail", user)

    for failures, expected_bits in ((5, 3), (6, 4), (10, 8), (20, 8)):
        async with aioredis.Redis(connection_pool=pool) as redis:
            await redis.set(key, str(failures), ex=60)
        with pytest.raises(LoginChallengeRequired) as err:
            await guard.admit(_req(), user)
        assert err.value.payload()["bits"] == expected_bits


async def test_valid_proof_admits_and_is_single_use(
    pool,
    user,
    monkeypatch,
) -> None:
    monkeypatch.setattr(conf, "AUTH_LOGIN_POW_BITS", 3)
    guard = _guard(
        pool,
        device_mode=True,
        max_attempts=10,
        challenge_attempts=5,
    )
    async with aioredis.Redis(connection_pool=pool) as redis:
        await redis.set(_user_key("fail", user), "5", ex=60)

    with pytest.raises(LoginChallengeRequired) as err:
        await guard.admit(_req(), user)
    first_challenge = err.value.payload()
    solution = _solve(user, first_challenge)
    challenge_id = first_challenge["challenge"].split(".")[1]

    results = await asyncio.gather(
        guard.admit(_req(), user, LoginProof(pow=solution)),
        guard.admit(_req(), user, LoginProof(pow=solution)),
        return_exceptions=True,
    )
    admitted = [result for result in results if isinstance(result, Admission)]
    rejected = [
        result for result in results if isinstance(result, LoginChallengeRequired)
    ]
    assert admitted == [Admission()]
    assert len(rejected) == 1
    assert rejected[0].payload()["challenge"] != first_challenge["challenge"]

    async with aioredis.Redis(connection_pool=pool) as redis:
        ttl = await redis.ttl(f"{KEY_PREFIX}pow:{challenge_id}")
    assert 0 < ttl <= POW_TTL


async def test_cookie_trust_foreign_owner_revocation_and_device_lock(
    pool,
    user,
) -> None:
    guard = _guard(
        pool,
        device_mode=True,
        max_attempts=10,
        challenge_attempts=5,
    )
    value = encode_device_cookie(user)
    decoded = decode_device_cookie(value)
    assert decoded is not None
    request = _req(cookies={DEVICE_COOKIE: value})

    foreign = await guard.admit(request, f"foreign-{user}")
    assert foreign == Admission(cookie=decoded.nonce)
    assert await guard.admit(request, user) == Admission(
        device=decoded.nonce,
        cookie=decoded.nonce,
    )

    async with aioredis.Redis(connection_pool=pool) as redis:
        await redis.set(f"{KEY_PREFIX}lock:device:{decoded.nonce}", "1", ex=30)
    with pytest.raises(TooManyAttempts) as err:
        await guard.admit(request, user)
    assert 0 < err.value.retry_after <= 30
    assert err.value.unlock is None

    async with aioredis.Redis(connection_pool=pool) as redis:
        await redis.delete(f"{KEY_PREFIX}lock:device:{decoded.nonce}")
        await redis.set(f"{KEY_PREFIX}revoked:device:{decoded.nonce}", "1", ex=30)
    assert await guard.admit(request, user) == Admission(cookie=decoded.nonce)


async def test_locked_untrusted_proof_returns_blind_admission(
    pool,
    user,
    monkeypatch,
) -> None:
    monkeypatch.setattr(conf, "AUTH_LOGIN_POW_BITS", 3)
    guard = _guard(
        pool,
        device_mode=True,
        max_attempts=10,
        challenge_attempts=5,
    )
    async with aioredis.Redis(connection_pool=pool) as redis:
        await redis.set(_user_key("lock", user), "1", ex=30)

    with pytest.raises(LoginChallengeRequired) as err:
        await guard.admit(_req(), user)
    assert err.value.payload()["bits"] == 8
    solution = _solve(user, err.value.payload())
    admission = await guard.admit(_req(), user, LoginProof(pow=solution))
    assert admission.locked is True
    assert 0 < admission.retry_after <= 30


async def test_unlock_code_admits_as_distinct_trusted_device(pool, user) -> None:
    guard = _guard(
        pool,
        device_mode=True,
        max_attempts=10,
        challenge_attempts=5,
    )
    code = "private-unlock-code"
    unlock_key = f"{KEY_PREFIX}unlock:{_digest(user)}"
    async with aioredis.Redis(connection_pool=pool) as redis:
        await redis.set(
            unlock_key,
            _unlock_code_hash(user, code),
            ex=60,
        )

    wrong = await guard.admit(_req(), user, LoginProof(unlock_code="wrong"))
    assert wrong == Admission()
    correct = await guard.admit(_req(), user, LoginProof(unlock_code=code))
    assert correct == Admission(device=_unlock_device_id(user, code))

    async with aioredis.Redis(connection_pool=pool) as redis:
        stored = await redis.get(unlock_key)
    assert code not in unlock_key
    assert stored is not None and code not in stored


async def test_device_mode_redis_error_fails_open(user, caplog) -> None:
    dead = aioredis.ConnectionPool.from_url(
        "redis://127.0.0.1:1/0",
        socket_connect_timeout=0.2,
        decode_responses=True,
    )
    guard = _guard(
        dead,
        device_mode=True,
        max_attempts=10,
        challenge_attempts=5,
    )
    try:
        with caplog.at_level(logging.WARNING, logger=SECURITY_LOGGER):
            assert await guard.admit(_req(), user) == Admission()
        assert any(
            "Login admission failed:" in record.getMessage()
            for record in caplog.records
        )
    finally:
        await dead.disconnect()


async def test_locks_client_at_threshold(pool, user):
    guard = _guard(pool)
    request = _req()
    assert await guard.failure(request, user) is False
    assert await guard.failure(request, user) is False
    await guard.check(request, user)  # two failures: still allowed
    assert await guard.failure(request, user) is True
    with pytest.raises(TooManyAttempts) as err:
        await guard.check(request, user)
    assert 0 < err.value.retry_after <= 30
    assert err.value.status == 429


async def test_lock_is_per_client_and_username_is_normalized(pool, user):
    guard = _guard(pool)
    for _ in range(3):
        await guard.failure(_req("203.0.113.7"), user)
    await guard.check(_req("198.51.100.9"), user)  # another client is not locked
    with pytest.raises(TooManyAttempts):
        await guard.check(_req("203.0.113.7"), f"  {user.upper()} ")


async def test_lock_follows_forwarded_client_behind_trusted_proxy(pool, user):
    """Behind a load balancer the lock is on the forwarded client, not the balancer."""
    guard = _guard(pool, proxies=parse_proxies(["10.0.8.0/24"]))
    for _ in range(3):
        await guard.failure(_req("10.0.8.15", "203.0.113.7"), user)
    # Same balancer, another client: not locked.
    await guard.check(_req("10.0.8.15", "198.51.100.9"), user)
    # The locked client stays locked through another node of the balancer.
    with pytest.raises(TooManyAttempts):
        await guard.check(_req("10.0.8.47", "203.0.113.7"), user)


async def test_untrusted_peer_cannot_dodge_the_lock_with_forwarded_header(pool, user):
    guard = _guard(pool, proxies=parse_proxies(["10.0.8.0/24"]))
    for attempt in range(3):
        await guard.failure(_req("203.0.113.7", f"192.0.2.{attempt}"), user)
    with pytest.raises(TooManyAttempts):
        await guard.check(_req("203.0.113.7", "192.0.2.99"), user)


async def test_success_resets_the_client_counter(pool, user):
    guard = _guard(pool)
    request = _req()
    await guard.failure(request, user)
    await guard.failure(request, user)
    await guard.success(request, user)
    assert await guard.failure(request, user) is False
    await guard.check(request, user)


async def test_user_warning_across_clients_without_lock(pool, user, caplog):
    guard = _guard(pool)
    with caplog.at_level(logging.WARNING, logger=SECURITY_LOGGER):
        for index in range(4):
            assert await guard.failure(_req(f"198.51.100.{index}"), user) is False
    warnings = [r for r in caplog.records if "failed logins for user" in r.getMessage()]
    assert len(warnings) == 1  # once, exactly at the threshold
    for index in range(4):
        await guard.check(_req(f"198.51.100.{index}"), user)


async def test_lockout_off_only_counts(pool, user, caplog):
    guard = _guard(pool, lockout=False)
    request = _req()
    with caplog.at_level(logging.WARNING, logger=SECURITY_LOGGER):
        for _ in range(5):
            assert await guard.failure(request, user) is False
    await guard.check(request, user)
    assert any("failed logins for user" in r.getMessage() for r in caplog.records)


async def test_disabled_and_empty_username_do_nothing(pool, user):
    guard = _guard(pool, max_attempts=0)
    for _ in range(5):
        assert await guard.failure(_req(), user) is False
    await guard.check(_req(), user)
    assert await _guard(pool).failure(_req(), None) is False


async def test_no_raw_username_in_redis(pool, user):
    guard = _guard(pool)
    await guard.failure(_req(), user)
    async with aioredis.Redis(connection_pool=pool) as redis:
        keys = [key async for key in redis.scan_iter(match=f"{KEY_PREFIX}*")]
    assert keys and not any(user in key for key in keys)


async def test_redis_error_fails_open():
    dead = aioredis.ConnectionPool.from_url(
        "redis://127.0.0.1:1/0", socket_connect_timeout=0.2
    )
    guard = _guard(dead)
    try:
        assert await guard.failure(_req(), "someone") is False
        await guard.check(_req(), "someone")
        await guard.success(_req(), "someone")
    finally:
        await dead.disconnect()


# ---------------------------------------------------------------------------
# /api/v1/login
# ---------------------------------------------------------------------------
class _Search:
    """Stands in for the user view model."""

    class Meta:
        connection = None

    user: dict = {}
    error = None

    @classmethod
    async def get(cls, **kwargs):
        if cls.error is not None:
            raise cls.error
        if kwargs.get("username") != cls.user.get("username"):
            raise UserNotFound("missing")
        return cls.user


class _Conn:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class _DB:
    async def acquire(self):
        return _Conn()


@pytest_asyncio.fixture
async def login_app(pool, user):
    """``api_login`` over the real BasicAuth and IdP, with a fake user store."""
    idp = object.__new__(IdentityProvider)
    idp.logger = logging.getLogger("test.idp")
    idp.app = {"authdb": _DB()}
    idp.user_search = _Search
    _Search.error = None
    _Search.user = {
        "username": user,
        "password": idp.set_password("good", iterations=1000),
        "is_active": True,
    }

    backend = object.__new__(BasicAuth)
    backend._idp = idp
    backend.logger = idp.logger
    backend.username_attribute = "username"
    backend.pwd_atrribute = "password"
    backend.open_session = AsyncMock(return_value={"token": "t", "user_id": 1})
    backend._login_guard = _guard(pool)

    handler = object.__new__(AuthHandler)
    handler.backends = {"BasicAuth": backend}
    handler.logger = idp.logger
    handler._json = SimpleNamespace(dumps=lambda obj: json.dumps(obj, default=str))
    handler._session = SimpleNamespace(
        storage=SimpleNamespace(load_session=AsyncMock())
    )

    app = web.Application()
    app.router.add_route("*", LOGIN, handler.api_login)
    client = TestClient(TestServer(app))
    await client.start_server()
    client.handler = handler
    client.username = user
    yield client
    await client.close()
    _Search.error = None


async def _login(client, password="bad", headers=BASIC, path=LOGIN, username=None):
    return await client.post(
        path,
        json={"username": username or client.username, "password": password},
        headers=headers or {},
    )


async def test_login_locks_with_429_and_retry_after(login_app):
    for _ in range(3):
        assert (await _login(login_app)).status == 403
    resp = await _login(login_app, password="good")  # even the right password waits
    assert resp.status == 429
    assert 0 < int(resp.headers["Retry-After"]) <= 30
    assert resp.headers["X-AUTH-CODE"] == "too_many_attempts"
    body = await resp.json()
    assert body["code"] == "too_many_attempts" and body["retry_after"] > 0
    login_app.handler.backends["BasicAuth"].open_session.assert_not_awaited()


async def test_unknown_user_is_counted_too(login_app):
    name = f"ghost-{uuid.uuid4().hex}"
    for _ in range(3):
        assert (await _login(login_app, username=name)).status == 401
    assert (await _login(login_app, username=name)).status == 429


async def test_right_password_resets_and_logs_in(login_app):
    for _ in range(2):
        await _login(login_app)
    assert (await _login(login_app, password="good")).status == 200
    for _ in range(2):
        assert (await _login(login_app)).status == 403
    assert (await _login(login_app, password="good")).status == 200


async def test_backend_loop_counts_one_failure_and_locks(login_app):
    """Without X-Auth-Method every backend is tried: one request is one failure."""
    for _ in range(3):
        assert (await _login(login_app, headers=None)).status == 403
    resp = await _login(login_app, password="good", headers=None)
    assert resp.status == 429 and "Retry-After" in resp.headers


async def test_store_outage_is_503_and_not_counted(login_app):
    _Search.error = RuntimeError("relation missing\nHINT: connect failed 10.0.0.5:5432")
    for _ in range(5):
        resp = await _login(login_app)
        assert resp.status == 503
        assert "10.0.0.5" not in await resp.text()
    _Search.error = None
    assert (await _login(login_app, password="good")).status == 200


async def test_multiline_error_still_gets_a_response(login_app):
    backend = login_app.handler.backends["BasicAuth"]
    backend.validate_user = AsyncMock(
        side_effect=AuthException("first line\r\nInjected: yes", status=400)
    )
    resp = await _login(login_app)
    assert resp.status == 400
    assert "Injected" not in resp.headers
    assert "\n" not in resp.headers["X-AUTH"]


async def test_auth_query_without_troctoken_is_not_a_500(login_app):
    resp = await _login(login_app, headers=None, path=f"{LOGIN}?auth=x")
    assert resp.status == 403


async def test_session_store_failure_is_503(login_app):
    login_app.handler._session.storage.load_session.side_effect = ConnectionError(
        "redis down"
    )
    resp = await _login(login_app, password="good")
    assert resp.status == 503
    assert "redis down" not in await resp.text()


async def test_auth_error_maps_429_and_503():
    handler = object.__new__(AuthHandler)
    handler._json = SimpleNamespace(dumps=json.dumps)
    assert handler.auth_error(reason="x", status=429).status == 429
    assert handler.auth_error(reason="x", status=503).status == 503


async def test_get_user_outage_is_not_user_not_found():
    idp = object.__new__(IdentityProvider)
    idp.logger = logging.getLogger("test.idp")
    idp.app = {"authdb": _DB()}
    idp.user_search = _Search
    _Search.error = ConnectionRefusedError("down")
    try:
        with pytest.raises(IdentityStoreUnavailable):
            await idp.get_user("bob")
        with pytest.raises(IdentityStoreUnavailable):
            await idp.authenticate_credentials(login="bob", password="x")
    finally:
        _Search.error = None


# ---------------------------------------------------------------------------
# OAuth2 login form
# ---------------------------------------------------------------------------
def _provider(guard):
    from navigator_auth.backends.oauth2.backend import Oauth2Provider
    from navigator_auth.exceptions import FailedAuth

    provider = Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
    provider._login_guard = guard
    provider._idp.authenticate_credentials = AsyncMock(side_effect=FailedAuth("bad"))
    provider._render_login_error = AsyncMock(return_value=web.Response(status=429))
    return provider


def _form_request():
    request = MagicMock()
    request.method = "POST"
    request.remote = "203.0.113.7"
    request.headers = {}
    return request


async def test_oauth2_form_shares_the_lock(pool, user):
    guard = _guard(pool)
    provider = _provider(guard)
    provider.get_login_form = AsyncMock(return_value=(user, "pw", {"client_id": "c"}))
    for _ in range(3):
        with pytest.raises(web.HTTPBadRequest):
            await provider.auth_login(_form_request())
    page = await provider.auth_login(_form_request())
    assert page.status == 429 and int(page.headers["Retry-After"]) > 0
    assert provider._idp.authenticate_credentials.await_count == 3
    # The same client is locked on /api/v1/login as well: one counter for both.
    with pytest.raises(TooManyAttempts):
        await guard.check(_req("203.0.113.7"), user)


async def test_oauth2_form_outage_is_503_and_not_counted(pool, user):
    guard = _guard(pool)
    provider = _provider(guard)
    provider.get_login_form = AsyncMock(return_value=(user, "pw", {"client_id": "c"}))
    provider._idp.authenticate_credentials = AsyncMock(
        side_effect=IdentityStoreUnavailable()
    )
    for _ in range(5):
        with pytest.raises(web.HTTPServiceUnavailable):
            await provider.auth_login(_form_request())
    await guard.check(_req("203.0.113.7"), user)
