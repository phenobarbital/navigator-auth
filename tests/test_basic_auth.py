"""
Live integration test for BasicAuth backend.

Starts a real aiohttp server with AuthHandler (BasicAuth only),
inserts a test user into PostgreSQL auth.users, and exercises
the /api/v1/login endpoint for success and failure scenarios.

Requirements:
  - PostgreSQL running with the `navigator` database and `auth` schema.
  - Redis running for session storage.
  - Environment configured (env/.env or equivalent).
"""

import asyncio
import copy
import hashlib
import base64
import json
import secrets
import warnings
from unittest.mock import ANY, AsyncMock, MagicMock, Mock
import jwt
import pytest
import pytest_asyncio
from aiohttp import web
from aiohttp.test_utils import TestServer, TestClient, make_mocked_request
from multidict import CIMultiDict
from redis.exceptions import RedisError
from navigator_session import SESSION_ID, SESSION_KEY
from navigator_auth.backends import abstract, basic
from navigator_auth.backends.abstract import VERIFIED_LOGIN_KEY, mark_verified_login
from navigator_auth.backends.adfs import ADFSAuth
from navigator_auth.backends.basic import BASIC_HEADER_LOGIN, BasicAuth
from navigator_auth.backends import idp as idp_module
from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.backends.troc import TrocToken
from navigator_auth.conf import AUTH_SESSION_OBJECT
from navigator_auth.handlers.recovery.revoke import SessionRevoker, row_owner_id
from navigator_auth.exceptions import (
    FailedAuth,
    IdentityStoreUnavailable,
    InvalidAuth,
    MFARefused,
    TooManyAttempts,
)
from tests.test_credential_envelope import make_envelope

# All tests share one event loop so the server stays alive across tests.
pytestmark = [
    pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning"),
    pytest.mark.filterwarnings("ignore::DeprecationWarning"),
    # Pre-existing environment limitation: the dev/test SECRET_KEY is shorter
    # than PyJWT's recommended HMAC key length. Not in scope for FEAT-096.
    pytest.mark.filterwarnings("ignore::jwt.warnings.InsecureKeyLengthWarning"),
    pytest.mark.asyncio(loop_scope="module"),
]


# ---------------------------------------------------------------------------
# Password helper – mirrors IdentityProvider.set_password
# ---------------------------------------------------------------------------
def make_password(
    password: str,
    algorithm: str = "pbkdf2_sha256",
    digest: str = "sha256",
    iterations: int = 80000,
    dklen: int = 32,
    salt_length: int = 6,
) -> str:
    salt = secrets.token_hex(salt_length)
    key = hashlib.pbkdf2_hmac(
        digest,
        password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
        dklen=dklen,
    )
    hst = base64.b64encode(key).decode("utf-8").strip()
    return f"{algorithm}${iterations}${salt}${hst}"


# ---------------------------------------------------------------------------
# Test user constants
# ---------------------------------------------------------------------------
TEST_USERNAME = "test_basicauth_user"
TEST_PASSWORD = "TestP@ss1234"
TEST_EMAIL = "testbasicauth@example.com"
TEST_FIRST_NAME = "Test"
TEST_LAST_NAME = "BasicAuth"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest_asyncio.fixture(scope="module")
async def live_app():
    """
    Build and start an aiohttp Application with AuthHandler (BasicAuth only).
    Insert a test user into auth.users, yield the TestClient, then clean up.
    """
    from navigator_auth import AuthHandler

    app = web.Application()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        auth = AuthHandler(secure_cookies=False, backends=("navigator_auth.backends.BasicAuth",))
        auth.setup(app)

    server = TestServer(app)
    client = TestClient(server)
    # Close the client even when setup fails: a leaked ClientSession fails unrelated tests.
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            await client.start_server()

        db_pool = app.get("authdb")
        assert db_pool is not None, "PostgreSQL pool ('authdb') was not created"

        hashed = make_password(TEST_PASSWORD)

        await db_pool.execute(
            f"DELETE FROM auth.users WHERE username = '{TEST_USERNAME}'"
        )
        await db_pool.execute(f"""
            INSERT INTO auth.users
                (username, password, email, first_name, last_name,
                 is_active, is_superuser, is_new, is_staff)
            VALUES (
                '{TEST_USERNAME}', '{hashed}', '{TEST_EMAIL}',
                '{TEST_FIRST_NAME}', '{TEST_LAST_NAME}',
                true, false, false, true
            )
            """)

        # FEAT-096 TASK-046: the InsecureKeyLengthWarning filter added below
        # (module-level pytestmark) unblocks the previously-always-failing
        # successful-login tests, which now actually reach
        # AUTH_SUCCESSFUL_CALLBACKS. Those production callbacks (e.g.
        # resources.auth.saving_troc_user) reach an external service that is
        # unavailable in this sandbox and hang the fire-and-forget background
        # task indefinitely, which in turn hangs process/event-loop shutdown
        # after the tests finish (even though every assertion passes). Disabled
        # here (must be after on_startup, which populates `_callbacks`), same
        # fix applied to the synthetic fixtures in test_basic_open_session.py
        # and test_token_exchange_backend.py.
        auth.backends["BasicAuth"]._callbacks = None

        yield client

        # Teardown
        try:
            await db_pool.execute(f"DELETE FROM auth.users WHERE username = '{TEST_USERNAME}'")
        except Exception:
            pass
    finally:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            await client.close()


SECURE_USERNAME = "test_basicauth_secure"


@pytest_asyncio.fixture(scope="module")
async def secure_app():
    """A second application built with AUTH_BASIC_SECURITY on and its own test user.

    The settings are restored as soon as the application has started: the backend
    keeps the values it read, and ``live_app`` (flag off) lives in the same module.
    The handshake limit is off here; the rate-limit test installs its own limiter.
    """
    import navigator_auth.conf as conf
    from navigator_auth import AuthHandler

    overrides = {
        "AUTH_BASIC_SECURITY": True,
        "AUTH_BASIC_HANDSHAKE_RATE": "",
    }
    originals = {name: getattr(conf, name) for name in overrides}
    app = web.Application()
    client = None
    try:
        for name, value in overrides.items():
            setattr(conf, name, value)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            auth = AuthHandler(secure_cookies=False, backends=("navigator_auth.backends.BasicAuth",))
            auth.setup(app)
            client = TestClient(TestServer(app))
            await client.start_server()
    except BaseException:
        if client is not None:
            await client.close()
        raise
    finally:
        for name, value in originals.items():
            setattr(conf, name, value)

    try:
        db_pool = app["authdb"]
        await db_pool.execute(f"DELETE FROM auth.users WHERE username = '{SECURE_USERNAME}'")
        await db_pool.execute(f"""
            INSERT INTO auth.users
                (username, password, email, first_name, last_name,
                 is_active, is_superuser, is_new, is_staff)
            VALUES (
                '{SECURE_USERNAME}', '{make_password(TEST_PASSWORD)}', 'testbasicsecure@example.com',
                '{TEST_FIRST_NAME}', '{TEST_LAST_NAME}',
                true, false, false, true
            )
            """)
        # Same reason as in live_app: the production callbacks reach external services.
        auth.backends["BasicAuth"]._callbacks = None
        client.backend = auth.backends["BasicAuth"]
        yield client
        await db_pool.execute(f"DELETE FROM auth.users WHERE username = '{SECURE_USERNAME}'")
    finally:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            await client.close()


async def _envelope(client: TestClient, password: str = TEST_PASSWORD) -> str:
    """Ask the server for a handshake and encrypt the test credentials with it."""
    resp = await client.post("/auth/basic/handshake")
    assert resp.status == 200, await resp.text()
    assert resp.headers["Cache-Control"] == "no-store"
    return make_envelope(await resp.json(), SECURE_USERNAME, password)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
async def test_successful_login_json(live_app: TestClient):
    """POST JSON credentials returns 200 with token."""
    resp = await live_app.post(
        "/api/v1/login",
        json={"username": TEST_USERNAME, "password": TEST_PASSWORD},
        headers={"X-Auth-Method": "BasicAuth"},
    )
    assert resp.status == 200, f"Expected 200, got {resp.status}: {await resp.text()}"
    data = await resp.json()
    assert "token" in data, f"Response missing 'token': {data}"
    assert data.get("username") == TEST_USERNAME
    # Regression (FEAT-096 TASK-046 open_session factoring): response shape
    # produced by BasicAuth.authenticate()->open_session() must be unchanged.
    for key in (
        "token",
        "username",
        "user_id",
        "auth_method",
        "refresh_token",
        "expires_in",
        "token_type",
    ):
        assert key in data, f"Response missing '{key}': {data}"
    assert data.get("auth_method") == "basic"


async def test_successful_login_form(live_app: TestClient):
    """POST form-encoded credentials returns 200 with token."""
    resp = await live_app.post(
        "/api/v1/login",
        data={"username": TEST_USERNAME, "password": TEST_PASSWORD},
        headers={"X-Auth-Method": "BasicAuth"},
    )
    assert resp.status == 200, f"Expected 200, got {resp.status}: {await resp.text()}"
    data = await resp.json()
    assert "token" in data


async def test_get_plaintext_password_is_refused(live_app: TestClient, caplog):
    """GET with a plaintext password is refused (400), logged once and without any value."""
    with caplog.at_level("WARNING", logger="navigator_auth.security"):
        resp = await live_app.get(
            "/api/v1/login",
            params={"username": TEST_USERNAME, "password": TEST_PASSWORD},
            headers={"X-Auth-Method": "BasicAuth"},
        )
    assert resp.status == 400, f"Expected 400, got {resp.status}: {await resp.text()}"
    assert "token" not in await resp.text()
    records = [r.getMessage() for r in caplog.records if r.name == "navigator_auth.security"]
    assert len(records) == 1
    assert TEST_USERNAME not in records[0] and TEST_PASSWORD not in records[0]


async def test_wrong_password(live_app: TestClient):
    """Wrong password returns 403 (FailedAuth)."""
    resp = await live_app.post(
        "/api/v1/login",
        json={"username": TEST_USERNAME, "password": "WrongPassword!"},
        headers={"X-Auth-Method": "BasicAuth"},
    )
    assert resp.status in (401, 403), (
        f"Expected 401 or 403, got {resp.status}: {await resp.text()}"
    )


async def test_nonexistent_user(live_app: TestClient):
    """Unknown username returns 401/403."""
    resp = await live_app.post(
        "/api/v1/login",
        json={"username": "no_such_user_xyz", "password": "anything"},
        headers={"X-Auth-Method": "BasicAuth"},
    )
    assert resp.status in (401, 403, 404), (
        f"Expected 401/403/404, got {resp.status}: {await resp.text()}"
    )


async def test_missing_credentials(live_app: TestClient):
    """Empty body returns 401 (InvalidAuth: Missing Credentials)."""
    resp = await live_app.post(
        "/api/v1/login",
        json={},
        headers={"X-Auth-Method": "BasicAuth"},
    )
    assert resp.status in (400, 401, 403), (
        f"Expected 400/401/403, got {resp.status}: {await resp.text()}"
    )


async def test_missing_password(live_app: TestClient):
    """Username but no password returns 401."""
    resp = await live_app.post(
        "/api/v1/login",
        json={"username": TEST_USERNAME},
        headers={"X-Auth-Method": "BasicAuth"},
    )
    assert resp.status in (400, 401, 403), (
        f"Expected 400/401/403, got {resp.status}: {await resp.text()}"
    )


async def test_missing_username(live_app: TestClient):
    """Password but no username returns 401."""
    resp = await live_app.post(
        "/api/v1/login",
        json={"password": TEST_PASSWORD},
        headers={"X-Auth-Method": "BasicAuth"},
    )
    assert resp.status in (400, 401, 403), (
        f"Expected 400/401/403, got {resp.status}: {await resp.text()}"
    )


# ---------------------------------------------------------------------------
# FEAT-126 TASK-266 — Basic refresh binding coverage
# ---------------------------------------------------------------------------
async def _login(live_app: TestClient) -> dict:
    """Log in and return the JSON payload."""
    resp = await live_app.post(
        "/api/v1/login",
        json={"username": TEST_USERNAME, "password": TEST_PASSWORD},
        headers={"X-Auth-Method": "BasicAuth"},
    )
    assert resp.status == 200, f"Login failed: {resp.status}: {await resp.text()}"
    return await resp.json()


async def _session_redis(live_app: TestClient):
    """Return a Redis client bound to the session storage pool."""
    import redis.asyncio as aioredis

    app = live_app.server.app
    auth = app["auth"]
    pool = getattr(auth.session.storage, "_redis", None)
    assert pool is not None, "session storage has no Redis pool"
    return aioredis.Redis(connection_pool=pool)


async def test_session_redis_client_uses_session_storage_pool(live_app: TestClient):
    """The shared factory builds a client on the configured session pool."""
    import redis.asyncio as aioredis

    auth = live_app.server.app["auth"]
    pool = getattr(auth.session.storage, "_redis", None)
    assert pool is not None, "session storage has no Redis pool"

    conn = auth._session_redis_client()

    assert isinstance(conn, aioredis.Redis)
    assert conn.connection_pool is pool
    assert await conn.ping() is True


async def test_session_redis_client_without_session_pool_fails():
    """A missing session pool raises the error callers already map."""
    from types import SimpleNamespace

    from navigator_auth.auth import AuthHandler

    auth = AuthHandler.__new__(AuthHandler)
    auth._session = SimpleNamespace(storage=SimpleNamespace(_redis=None))

    with pytest.raises(RuntimeError, match="session storage has no Redis connection pool"):
        auth._session_redis_client()


async def test_basic_login_persists_digest_indexed_binding(live_app: TestClient):
    """A completed Basic login persists a digest-indexed versioned binding
    containing user ID, live SID and generation; the raw credential is not
    stored."""
    data = await _login(live_app)
    refresh_token = data["refresh_token"]
    digest = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
    conn = await _session_redis(live_app)
    raw = await conn.get(f"auth:refresh_binding:{digest}")
    assert raw is not None, "binding was not persisted in the session pool"
    binding = json.loads(raw)
    assert binding["v"] == 1
    assert binding["kind"] == "basic"
    assert binding["user_id"] == str(data["user_id"])
    assert binding["sid"] == data["session_id"]
    assert binding["generation"] == data["login_generation"]
    # The raw refresh secret must not appear in the persisted binding.
    assert refresh_token not in raw
    assert refresh_token not in binding.values()


async def test_basic_login_generations_are_independent(live_app: TestClient):
    """Two logins produce independent generations even when the SID is reused."""
    first = await _login(live_app)
    second = await _login(live_app)
    assert first["login_generation"] != second["login_generation"]
    # The session ID may be reused by storage; the generation must differ.
    assert first["session_id"] == second["session_id"]


async def test_rejected_login_persists_no_binding(live_app: TestClient):
    """A rejected login (wrong password) persists no binding."""
    resp = await live_app.post(
        "/api/v1/login",
        json={"username": TEST_USERNAME, "password": "WrongPassword!"},
        headers={"X-Auth-Method": "BasicAuth"},
    )
    assert resp.status in (401, 403)
    conn = await _session_redis(live_app)
    # No new binding should exist for a token that was never issued.
    # We cannot know the would-be token, so assert the store has no binding
    # whose generation matches a login that never completed: simply check
    # that the only bindings present belong to successful logins in this
    # module (if any). A stronger check is that the rejected response
    # contains no refresh_token at all.
    body = await resp.text()
    assert "refresh_token" not in body


async def test_binding_storage_failure_yields_no_credential(live_app: TestClient, monkeypatch):
    """If the session-pool write fails, the login returns no successful
    bound credential."""
    import redis.asyncio as aioredis

    app = live_app.server.app
    auth = app["auth"]
    storage = auth.session.storage
    real_redis = aioredis.Redis

    class _BindingWriteFails(real_redis):
        async def setex(self, name, *args, **kwargs):
            if str(name).startswith("auth:refresh_binding:"):
                raise RuntimeError("simulated storage failure")
            return await super().setex(name, *args, **kwargs)

    assert storage is not None
    monkeypatch.setattr(aioredis, "Redis", _BindingWriteFails)
    resp = await live_app.post(
        "/api/v1/login",
        json={"username": TEST_USERNAME, "password": TEST_PASSWORD},
        headers={"X-Auth-Method": "BasicAuth"},
    )
    body = await resp.text()
    assert resp.status == 503, f"Expected 503 on storage failure, got {resp.status}: {body}"
    assert "refresh_token" not in body


async def test_login_generation_is_persisted_in_session(live_app: TestClient):
    """The stored session record carries the generation of the latest login."""
    conn = await _session_redis(live_app)
    for _ in range(2):
        data = await _login(live_app)
        record = await conn.get(f"session:{data['session_id']}")
        if isinstance(record, bytes):
            record = record.decode("utf-8")
        assert data["login_generation"] in record


@pytest.mark.parametrize(
    "extra, eligible",
    [
        (None, True),
        ({"auth_method": "basic", "mfa": True}, True),
        ({"auth_method": "basic", "auth_origin": "google"}, False),
        ({"auth_method": "basic", "external_expires_at": "2030-01-01T00:00:00"}, False),
        ({"auth_method": "passkey"}, False),
        ({"auth_method": "oauth2"}, False),
    ],
)
async def test_only_password_logins_are_eligible_for_a_generation(extra, eligible):
    """Externally authenticated, passkey and OAuth2 logins get no Basic generation."""
    backend = BasicAuth.__new__(BasicAuth)
    assert backend._is_password_login(extra) is eligible


# ---------------------------------------------------------------------------
# FEAT-126 TASK-267 — session-bound refresh rotation coverage
# ---------------------------------------------------------------------------
REFRESH_URL = "/api/v1/auth/token"
SESSION_INFO_URL = "/api/v1/user/session"


async def _refresh(live_app: TestClient, refresh_token, **kwargs):
    """POST the refresh exchange and return the response."""
    return await live_app.post(REFRESH_URL, json={"refresh_token": refresh_token}, **kwargs)


async def _shorten_session(live_app: TestClient, sid: str, ttl: int = 2):
    """Age the stored session close to expiry and shorten both TTLs."""
    import time as _time

    conn = await _session_redis(live_app)
    key = f"session:{sid}"
    raw = await conn.get(key)
    assert raw, "session row missing"
    row = json.loads(raw)
    row["created"] = _time.time() - 360000 + ttl
    await conn.set(key, json.dumps(row), ex=ttl)
    # identity index: user:<identity>, where the identity is row[SESSION_KEY]
    identity = row.get(SESSION_KEY)
    assert isinstance(identity, str), f"unexpected session identity: {row!r}"
    await conn.expire(f"user:{identity}", ttl)
    return row


async def test_refresh_requires_json_object(live_app: TestClient):
    """Malformed JSON and non-object payloads answer 400."""
    resp = await live_app.post(REFRESH_URL, data="{not json", headers={"Content-Type": "application/json"})
    assert resp.status == 400, f"Expected 400, got {resp.status}: {await resp.text()}"
    resp = await live_app.post(REFRESH_URL, json=["refresh_token"])
    assert resp.status == 400, f"Expected 400, got {resp.status}: {await resp.text()}"


async def test_refresh_requires_nonempty_string(live_app: TestClient):
    """Missing, empty or non-string refresh_token answers 400."""
    for payload in ({}, {"refresh_token": ""}, {"refresh_token": "   "}, {"refresh_token": 42}):
        resp = await live_app.post(REFRESH_URL, json=payload)
        assert resp.status == 400, f"Expected 400 for {payload!r}, got {resp.status}: {await resp.text()}"


async def test_refresh_unknown_token_is_401(live_app: TestClient):
    """A credential with no binding at all answers 401."""
    resp = await _refresh(live_app, "no-such-token")
    assert resp.status == 401, f"Expected 401, got {resp.status}: {await resp.text()}"


async def test_successful_headless_rotation_after_access_expiry(live_app: TestClient):
    """A live Basic session rotates once after the access token expired and
    the fresh request still reads the same user and session."""
    data = await _login(live_app)
    sid = data["session_id"]
    conn = await _session_redis(live_app)
    await _shorten_session(live_app, sid, ttl=3)
    before = await conn.ttl(f"session:{sid}")

    resp = await _refresh(live_app, data["refresh_token"])
    assert resp.status == 200, f"Expected 200, got {resp.status}: {await resp.text()}"
    body = await resp.json()
    for key in ("token", "refresh_token", "expires_in", "expires_at", "token_type"):
        assert key in body, f"Response missing '{key}': {body}"
    assert body["refresh_token"] != data["refresh_token"]
    # The session deadline and TTL advanced beyond the shortened window.
    after = await conn.ttl(f"session:{sid}")
    assert after > before, f"session TTL did not advance: {before} -> {after}"
    # The old binding is spent; the successor is bound to the same SID.
    old_digest = hashlib.sha256(data["refresh_token"].encode("utf-8")).hexdigest()
    assert await conn.get(f"auth:refresh_binding:{old_digest}") is None
    new_digest = hashlib.sha256(body["refresh_token"].encode("utf-8")).hexdigest()
    binding = json.loads(await conn.get(f"auth:refresh_binding:{new_digest}"))
    assert binding["sid"] == sid and binding["generation"] == data["login_generation"]
    # A fresh request with the new token reads the same user and session.
    resp = await live_app.get(SESSION_INFO_URL, headers={"Authorization": f"Bearer {body['token']}"})
    assert resp.status == 200, f"Expected 200, got {resp.status}: {await resp.text()}"
    session = await resp.json()
    assert session.get("user_id") == data["user_id"]
    assert session.get("login_generation") == data["login_generation"]


async def test_refreshed_session_is_readable_after_the_original_deadline(live_app: TestClient):
    """Refresh extends one session past its original deadline; a control expires."""
    data = await _login(live_app)
    conn = await _session_redis(live_app)
    await _shorten_session(live_app, data["session_id"], ttl=3)
    resp = await _refresh(live_app, data["refresh_token"])
    assert resp.status == 200, await resp.text()
    refreshed = await resp.json()
    await asyncio.sleep(4)
    # The middleware recreates a missing session from the token, so check the row before reading it.
    assert await conn.get(f"session:{data['session_id']}") is not None
    resp = await live_app.get(SESSION_INFO_URL, headers=_bearer(refreshed["token"]))
    assert resp.status == 200, await resp.text()

    # A later login can replace the user's session, so run the control separately.
    live_app.session.cookie_jar.clear()
    control = await _login(live_app)
    await _shorten_session(live_app, control["session_id"], ttl=3)
    await asyncio.sleep(4)
    assert await conn.get(f"session:{control['session_id']}") is None
    resp = await _refresh(live_app, control["refresh_token"])
    assert resp.status == 401, await resp.text()


async def test_replay_of_spent_credential_cannot_extend_ttl(live_app: TestClient):
    """Replaying a consumed credential answers 401 and advances nothing."""
    data = await _login(live_app)
    sid = data["session_id"]
    conn = await _session_redis(live_app)
    resp = await _refresh(live_app, data["refresh_token"])
    assert resp.status == 200, await resp.text()
    ttl_after_rotation = await conn.ttl(f"session:{sid}")
    replay = await _refresh(live_app, data["refresh_token"])
    assert replay.status == 401, f"Expected 401, got {replay.status}: {await replay.text()}"
    assert "token" not in await replay.text()
    assert await conn.ttl(f"session:{sid}") <= ttl_after_rotation


async def test_exactly_one_contender_receives_the_successor(live_app: TestClient):
    """Concurrent exchanges of one credential: exactly one wins."""
    import asyncio

    data = await _login(live_app)
    sid = data["session_id"]
    conn = await _session_redis(live_app)
    ttl_before = await conn.ttl(f"session:{sid}")
    responses = await asyncio.gather(*[_refresh(live_app, data["refresh_token"]) for _ in range(4)])
    statuses = sorted(r.status for r in responses)
    assert statuses.count(200) == 1, f"Expected exactly one winner, got {statuses}"
    assert statuses.count(401) == 3, f"Expected three losers, got {statuses}"
    winner = next(r for r in responses if r.status == 200)
    body = await winner.json()
    assert body["refresh_token"] != data["refresh_token"]
    # Losers cannot set a different browser session cookie.
    for r in responses:
        if r is not winner:
            assert "NAVIGATOR_SESSION" not in r.headers.get("Set-Cookie", "")
    # The successor works; the spent credential stays spent.
    resp = await _refresh(live_app, body["refresh_token"])
    assert resp.status == 200, await resp.text()
    assert await conn.ttl(f"session:{sid}") >= ttl_before - 5


async def test_logout_invalidates_refresh(live_app: TestClient):
    """After logout the bound credential answers 401 and issues nothing."""
    data = await _login(live_app)
    resp = await live_app.get("/api/v1/logout", headers={"Authorization": f"Bearer {data['token']}"})
    assert resp.status in (202, 401), await resp.text()
    resp = await _refresh(live_app, data["refresh_token"])
    assert resp.status == 401, f"Expected 401, got {resp.status}: {await resp.text()}"


async def _cookie_login(live_app: TestClient, monkeypatch) -> tuple[dict, dict]:
    """Log in and return the payload and the cookies of a cookie-only browser."""
    monkeypatch.setattr(live_app.server.app["auth"].session.storage, "_use_cookies", True)
    data = await _login(live_app)
    live_app.session.cookie_jar.clear()
    return data, _session_cookie(live_app, data["session_id"])


def _binding_key(refresh_token: str) -> str:
    """Return the Redis key of the binding of ``refresh_token``."""
    return "auth:refresh_binding:" + hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()


async def test_cookie_logout_drops_body_refresh_binding(live_app: TestClient, monkeypatch):
    """A cookie-only logout deletes the session user's refresh binding."""
    data, cookies = await _cookie_login(live_app, monkeypatch)
    conn = await _session_redis(live_app)
    key = _binding_key(data["refresh_token"])
    assert await conn.get(key) is not None

    resp = await live_app.post("/api/v1/logout", json={"refresh_token": data["refresh_token"]}, cookies=cookies)
    live_app.session.cookie_jar.clear()
    assert resp.status == 202, await resp.text()
    assert await conn.get(key) is None
    assert await conn.get(f"session:{data['session_id']}") is None
    resp = await _refresh(live_app, data["refresh_token"])
    assert resp.status == 401, f"Expected 401, got {resp.status}: {await resp.text()}"


async def test_cookie_logout_ignores_foreign_refresh_token(live_app: TestClient, monkeypatch):
    """A refresh token owned by another user survives the logout."""
    data, cookies = await _cookie_login(live_app, monkeypatch)
    conn = await _session_redis(live_app)
    key = _binding_key("foreign-refresh-token")
    foreign = json.dumps({"v": 1, "user_id": data["user_id"] + 1, "sid": "foreign-sid"})
    await conn.set(key, foreign, ex=60)
    try:
        resp = await live_app.post("/api/v1/logout", json={"refresh_token": "foreign-refresh-token"}, cookies=cookies)
        live_app.session.cookie_jar.clear()
        assert resp.status == 202, await resp.text()
        assert await conn.get(key) is not None
        assert await conn.get(_binding_key(data["refresh_token"])) is not None
        assert await conn.get(f"session:{data['session_id']}") is None
    finally:
        await conn.delete(key)


async def test_cookie_logout_binding_delete_failure_is_503(live_app: TestClient, monkeypatch):
    """A failed binding delete answers 503 and keeps the session."""
    import redis.asyncio as aioredis

    data, cookies = await _cookie_login(live_app, monkeypatch)
    conn = await _session_redis(live_app)
    key = _binding_key(data["refresh_token"])
    original = aioredis.Redis.delete

    async def failing_delete(self, *names):
        if key in names:
            raise ConnectionError("delete failed")
        return await original(self, *names)

    with monkeypatch.context() as patch:
        patch.setattr(aioredis.Redis, "delete", failing_delete)
        resp = await live_app.post("/api/v1/logout", json={"refresh_token": data["refresh_token"]}, cookies=cookies)
    live_app.session.cookie_jar.clear()
    assert resp.status == 503, f"Expected 503, got {resp.status}: {await resp.text()}"
    assert await conn.get(key) is not None
    assert await conn.get(f"session:{data['session_id']}") is not None


async def test_relogin_with_reused_sid_invalidates_old_credential(live_app: TestClient):
    """A fresh password login reusing the SID bumps the generation, so the
    earlier login's credential can never be reactivated."""
    first = await _login(live_app)
    second = await _login(live_app)
    assert first["session_id"] == second["session_id"]
    assert first["login_generation"] != second["login_generation"]
    resp = await _refresh(live_app, first["refresh_token"])
    assert resp.status == 401, f"Expected 401, got {resp.status}: {await resp.text()}"
    resp = await _refresh(live_app, second["refresh_token"])
    assert resp.status == 200, await resp.text()


async def test_disabled_account_gets_403(live_app: TestClient):
    """A disabled account answers 403 and rotates nothing."""
    app = live_app.server.app
    db_pool = app["authdb"]
    data = await _login(live_app)
    await db_pool.execute(f"UPDATE auth.users SET is_active = false WHERE username = '{TEST_USERNAME}'")
    try:
        resp = await _refresh(live_app, data["refresh_token"])
        assert resp.status == 403, f"Expected 403, got {resp.status}: {await resp.text()}"
        assert "token" not in await resp.text()
        assert resp.headers["X-AUTH-CODE"] == "user_disabled"
    finally:
        await db_pool.execute(f"UPDATE auth.users SET is_active = true WHERE username = '{TEST_USERNAME}'")
    # The credential was not consumed by the failed attempt.
    digest = hashlib.sha256(data["refresh_token"].encode("utf-8")).hexdigest()
    conn = await _session_redis(live_app)
    assert await conn.get(f"auth:refresh_binding:{digest}") is not None


def _session_cookie(live_app: TestClient, sid: str) -> dict:
    """Build the session cookie a browser holds for ``sid``."""
    storage = live_app.server.app["auth"].session.storage
    return {storage.__name__: storage._encoder({"session_id": sid})}


async def test_cookie_of_the_same_session_is_reissued(live_app: TestClient, monkeypatch):
    """A cookie client gets its session cookie back; a headless one gets none."""
    # The test app runs with session cookies off; browser clients have them on.
    monkeypatch.setattr(live_app.server.app["auth"].session.storage, "_use_cookies", True)
    data = await _login(live_app)
    name = live_app.server.app["auth"].session.storage.__name__
    live_app.session.cookie_jar.clear()
    resp = await _refresh(live_app, data["refresh_token"])
    assert resp.status == 200, await resp.text()
    assert name not in resp.cookies
    body = await resp.json()
    resp = await _refresh(live_app, body["refresh_token"], cookies=_session_cookie(live_app, data["session_id"]))
    assert resp.status == 200, await resp.text()
    assert name in resp.cookies
    assert int(resp.cookies[name]["max-age"]) > 0


async def test_mismatched_cookie_is_never_rebound(live_app: TestClient, monkeypatch):
    """A cookie identifying another session is neither renewed nor replaced."""
    monkeypatch.setattr(live_app.server.app["auth"].session.storage, "_use_cookies", True)
    data = await _login(live_app)
    name = live_app.server.app["auth"].session.storage.__name__
    conn = await _session_redis(live_app)
    await conn.set("session:unrelated-sid", "{}", ex=50)
    resp = await _refresh(live_app, data["refresh_token"], cookies=_session_cookie(live_app, "unrelated-sid"))
    assert resp.status == 200, await resp.text()
    assert name not in resp.cookies
    assert await conn.ttl("session:unrelated-sid") <= 50
    assert await conn.get("session:unrelated-sid") == "{}"
    await conn.delete("session:unrelated-sid")
    live_app.session.cookie_jar.clear()


async def test_scalar_only_credential_requires_fresh_login(live_app: TestClient):
    """A legacy scalar-only record answers 401, issues nothing and leaves
    session state unchanged — even with a live Basic cookie supplied."""
    import redis.asyncio as aioredis

    data = await _login(live_app)
    sid = data["session_id"]
    app = live_app.server.app
    app_redis = app.get("redis")
    assert app_redis is not None
    legacy_token = "legacy-scalar-token"
    await app_redis.setex(f"auth:refresh_token:{legacy_token}", 7776000, str(data["user_id"]))
    conn = await _session_redis(live_app)
    raw_before = await conn.get(f"session:{sid}")
    ttl_before = await conn.ttl(f"session:{sid}")

    resp = await _refresh(live_app, legacy_token)
    assert resp.status == 401, f"Expected 401, got {resp.status}: {await resp.text()}"
    body = await resp.text()
    assert "token" not in body and "refresh_token" not in body
    # Session state is untouched.
    assert await conn.get(f"session:{sid}") == raw_before
    assert await conn.ttl(f"session:{sid}") <= ttl_before

    # Same result when the request also carries the live Basic cookie.
    resp = await live_app.post(
        REFRESH_URL,
        json={"refresh_token": legacy_token},
        cookies=_session_cookie(live_app, sid),
    )
    assert resp.status == 401, f"Expected 401 with live cookie, got {resp.status}: {await resp.text()}"
    assert await conn.get(f"session:{sid}") == raw_before
    # The scalar was never used as a user ID and no binding was created.
    digest = hashlib.sha256(legacy_token.encode("utf-8")).hexdigest()
    assert await conn.get(f"auth:refresh_binding:{digest}") is None
    assert aioredis is not None  # pool import sanity


async def test_scalar_only_rejection_with_separate_redis_pools(live_app: TestClient):
    """Scalar-only rejection holds when the app Redis pool differs from the
    session pool: the trusted binding is checked in the session pool first."""
    import redis.asyncio as aioredis

    from navigator_auth.conf import REDIS_AUTH_URL

    data = await _login(live_app)
    legacy_token = "legacy-scalar-separate-pool"
    async with aioredis.from_url(REDIS_AUTH_URL, decode_responses=True) as other_pool:
        await other_pool.setex(f"auth:refresh_token:{legacy_token}", 7776000, str(data["user_id"]))
        resp = await _refresh(live_app, legacy_token)
        assert resp.status == 401, f"Expected 401, got {resp.status}: {await resp.text()}"
        # The scalar record is left in place (no rotation, no deletion).
        assert await other_pool.get(f"auth:refresh_token:{legacy_token}") == str(data["user_id"])


async def test_non_basic_tagged_binding_can_be_exchanged_repeatedly(live_app: TestClient):
    """A tagged non-Basic record rotates, keeps its tag and stays unbound."""
    data = await _login(live_app)
    conn = await _session_redis(live_app)
    token = "non-basic-tagged-token"
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    binding = {"v": 1, "kind": "non-basic", "user_id": str(data["user_id"])}
    await conn.setex(f"auth:refresh_binding:{digest}", 7776000, json.dumps(binding))
    for _ in range(2):
        resp = await _refresh(live_app, token)
        assert resp.status == 200, f"Expected 200, got {resp.status}: {await resp.text()}"
        assert (await _refresh(live_app, token)).status == 401
        token = (await resp.json())["refresh_token"]
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        assert json.loads(await conn.get(f"auth:refresh_binding:{digest}")) == binding


async def test_renewed_token_keeps_login_claims(live_app: TestClient):
    """Authentication provenance survives renewal."""
    data = await _login(live_app)
    conn = await _session_redis(live_app)
    key = f"session:{data['session_id']}"
    row = json.loads(await conn.get(key))
    row["amr"] = ["pwd", "otp"]
    await conn.set(key, json.dumps(row), keepttl=True)
    resp = await _refresh(live_app, data["refresh_token"])
    assert resp.status == 200, await resp.text()
    idp = live_app.server.app["auth"]._idp
    _, claims = idp.decode_token((await resp.json())["token"])
    assert claims["amr"] == ["pwd", "otp"]
    assert claims["login_generation"] == data["login_generation"]


async def test_revocation_record_failure_yields_503(live_app: TestClient, monkeypatch):
    """No token is issued, and nothing is consumed, if its jti cannot be recorded."""
    data = await _login(live_app)
    backend = live_app.server.app["auth"].backends["BasicAuth"]

    async def _failing_save(*args, **kwargs):
        raise RuntimeError("simulated storage failure")

    monkeypatch.setattr(backend.access_token_storage, "save", _failing_save)
    resp = await _refresh(live_app, data["refresh_token"])
    assert resp.status == 503, f"Expected 503, got {resp.status}: {await resp.text()}"
    assert "token" not in await resp.text()
    monkeypatch.undo()
    assert (await _refresh(live_app, data["refresh_token"])).status == 200


async def test_identity_store_failure_yields_503(live_app: TestClient, monkeypatch):
    """A user-store outage is not reported as an invalid credential."""
    data = await _login(live_app)

    async def _failing_lookup(*args, **kwargs):
        raise RuntimeError("simulated outage")

    monkeypatch.setattr(live_app.server.app["auth"]._idp, "user_from_id", _failing_lookup)
    resp = await _refresh(live_app, data["refresh_token"])
    assert resp.status == 503, f"Expected 503, got {resp.status}: {await resp.text()}"


async def test_storage_failure_yields_503(live_app: TestClient, monkeypatch):
    """A required storage failure before commit answers 503 with no token."""
    data = await _login(live_app)
    app = live_app.server.app
    auth = app["auth"]
    storage = auth.session.storage

    async def _failing_renew(*args, **kwargs):
        raise RuntimeError("simulated storage failure")

    monkeypatch.setattr(storage, "renew_session", _failing_renew)
    resp = await _refresh(live_app, data["refresh_token"])
    assert resp.status == 503, f"Expected 503, got {resp.status}: {await resp.text()}"
    assert "token" not in await resp.text()


# ---------------------------------------------------------------------------
# FEAT-126 TASK-268 — ephemeral token renews a live Basic session
# ---------------------------------------------------------------------------
CREATE_TOKEN_URL = "/api/v1/token/create"
VAULT_URL = "/api/v1/user/vault"


def _cookie_header(live_app: TestClient, sid: str, csrf_token: str = None) -> str:
    """Build a Cookie header carrying the session and (optionally) CSRF cookies."""
    from http.cookies import SimpleCookie

    from navigator_auth.conf import CSRF_COOKIE_NAME

    storage = live_app.server.app["auth"].session.storage
    cookie = SimpleCookie()
    cookie[storage.cookie_name] = storage._encoder({"session_id": sid})
    if csrf_token is not None:
        cookie[CSRF_COOKIE_NAME] = csrf_token
    return cookie.output(header="", sep="").strip()


def _enable_cookie_auth(live_app: TestClient, monkeypatch):
    """Turn on cookie sessions for a request (the test app has them off)."""
    auth = live_app.server.app["auth"]
    monkeypatch.setattr(auth, "secure_cookies", True)
    monkeypatch.setattr(auth.session.storage, "_use_cookies", True)
    return auth


def _bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


async def _renew_bearer(live_app: TestClient, token: str, **kwargs):
    return await live_app.post(CREATE_TOKEN_URL, headers=_bearer(token), **kwargs)


async def test_bearer_renew_slides_session_and_keeps_refresh(live_app: TestClient):
    """A Basic bearer renews the same SID/user/vault and the outstanding
    refresh credential stays usable."""
    from navigator_auth.vault.integration import VAULT_SESSION_KEY

    data = await _login(live_app)
    sid = data["session_id"]
    conn = await _session_redis(live_app)
    await _shorten_session(live_app, sid, ttl=2)
    before = json.loads(await conn.get(f"session:{sid}"))
    vault_before = await live_app.get(VAULT_URL, headers=_bearer(data["token"]))

    resp = await _renew_bearer(live_app, data["token"])
    assert resp.status == 200, f"Expected 200, got {resp.status}: {await resp.text()}"
    body = await resp.json()
    assert set(body) == {"token", "expires_in", "expires_at", "token_type"}, body
    assert 0 < body["expires_in"] <= 1800
    name = live_app.server.app["auth"].session.storage.__name__
    assert name not in resp.cookies
    idp = live_app.server.app["auth"]._idp
    _, claims = idp.decode_token(body["token"])
    assert claims["session_id"] == sid
    assert claims["login_generation"] == data["login_generation"]
    assert claims["user_id"] == data["user_id"]

    # The outstanding refresh credential is not rotated by ephemeral renew.
    digest = hashlib.sha256(data["refresh_token"].encode("utf-8")).hexdigest()
    assert await conn.get(f"auth:refresh_binding:{digest}") is not None

    # The session deadline and both Redis TTLs advanced beyond the old window.
    await asyncio.sleep(3)
    ttl_session = await conn.ttl(f"session:{sid}")
    ttl_index = await conn.ttl(f"user:{TEST_USERNAME}")
    assert 0 < ttl_session <= live_app.server.app["auth"].session.storage.max_age
    assert abs(ttl_session - ttl_index) <= 2, (ttl_session, ttl_index)
    after = json.loads(await conn.get(f"session:{sid}"))
    assert after["session_id"] == before["session_id"]
    assert after["user_id"] == before["user_id"]
    assert after["login_generation"] == before["login_generation"]
    assert after["created"] == before["created"]
    assert after["renewal_expires_at"] > before["created"]
    assert after.get(VAULT_SESSION_KEY) == before.get(VAULT_SESSION_KEY)

    # An independent request past the original deadline still works with the
    # renewed access token and sees the same user and vault.
    session_resp = await live_app.get(SESSION_INFO_URL, headers=_bearer(body["token"]))
    assert session_resp.status == 200, await session_resp.text()
    session = await session_resp.json()
    assert session["session_id"] == sid
    assert session["user_id"] == data["user_id"]
    vault_after = await live_app.get(VAULT_URL, headers=_bearer(body["token"]))
    assert vault_after.status == vault_before.status
    assert await vault_after.json() == await vault_before.json()

    # The refresh credential itself still exchanges.
    assert (await _refresh(live_app, data["refresh_token"])).status == 200


async def test_cookie_renew_requires_csrf_and_reissues_same_sid(live_app: TestClient, monkeypatch):
    """A cookie client with a valid CSRF proof slides its session and gets
    the same-SID cookie back with a matching Max-Age."""
    from navigator_auth.conf import CSRF_HEADER_NAME, SECRET_KEY
    from navigator_auth.libs.csrf import generate_csrf_token

    auth = _enable_cookie_auth(live_app, monkeypatch)
    storage = auth.session.storage
    data = await _login(live_app)
    sid = data["session_id"]
    await _shorten_session(live_app, sid, ttl=2)
    csrf = generate_csrf_token(SECRET_KEY, sid)
    headers = {
        CSRF_HEADER_NAME: csrf,
        "Cookie": _cookie_header(live_app, sid, csrf),
    }

    resp = await live_app.post(CREATE_TOKEN_URL, headers=headers)
    assert resp.status == 200, f"Expected 200, got {resp.status}: {await resp.text()}"
    body = await resp.json()
    assert set(body) == {"token", "expires_in", "expires_at", "token_type"}
    name = storage.__name__
    assert name in resp.cookies
    assert int(resp.cookies[name]["max-age"]) > 0
    assert resp.cookies[name]["httponly"]
    conn = await _session_redis(live_app)
    ttl_session = await conn.ttl(f"session:{sid}")
    cookie_max_age = int(resp.cookies[name]["max-age"])
    assert abs(cookie_max_age - ttl_session) <= 2, (cookie_max_age, ttl_session)
    # The returned cookie still identifies the same SID.
    decoded = storage._decoder(resp.cookies[name].value)
    assert decoded["session_id"] == sid
    live_app.session.cookie_jar.clear()


async def test_cookie_renew_without_csrf_is_403_and_changes_nothing(live_app: TestClient, monkeypatch):
    """A cookie-only renew without the double-submit proof is rejected."""
    _enable_cookie_auth(live_app, monkeypatch)
    data = await _login(live_app)
    sid = data["session_id"]
    conn = await _session_redis(live_app)
    await _shorten_session(live_app, sid, ttl=2)
    raw_before = await conn.get(f"session:{sid}")

    resp = await live_app.post(CREATE_TOKEN_URL, headers={"Cookie": _cookie_header(live_app, sid)})
    assert resp.status == 403, f"Expected 403, got {resp.status}: {await resp.text()}"
    assert '"token"' not in await resp.text()
    after = json.loads(await conn.get(f"session:{sid}"))
    assert "renewal_expires_at" not in after
    assert after["created"] == json.loads(raw_before)["created"]
    assert after["login_generation"] == data["login_generation"]
    # Any middleware-reissued cookie keeps the same SID and the unchanged
    # storage max_age: CSRF rejection never extends the browser session.
    name = live_app.server.app["auth"].session.storage.__name__
    if name in resp.cookies:
        assert live_app.server.app["auth"].session.storage._decoder(resp.cookies[name].value)["session_id"] == sid
        assert int(resp.cookies[name]["max-age"]) == live_app.server.app["auth"].session.storage.max_age
    live_app.session.cookie_jar.clear()


async def test_non_basic_caller_keeps_ephemeral_behavior(live_app: TestClient):
    """A bearer without a Basic login generation keeps the historical
    ephemeral response and does not slide the session."""
    data = await _login(live_app)
    sid = data["session_id"]
    conn = await _session_redis(live_app)
    await _shorten_session(live_app, sid, ttl=2)
    raw_before = await conn.get(f"session:{sid}")
    idp = live_app.server.app["auth"]._idp
    token, _, _, _ = idp.create_token(
        data={"user_id": data["user_id"], "username": TEST_USERNAME, "user": data["user_id"], "session_id": sid}
    )

    resp = await _renew_bearer(live_app, token)
    assert resp.status == 200, f"Expected 200, got {resp.status}: {await resp.text()}"
    body = await resp.json()
    assert set(body) == {"token", "expires_in", "expires_at", "token_type"}
    assert 0 < body["expires_in"] <= 1800
    after = json.loads(await conn.get(f"session:{sid}"))
    assert "renewal_expires_at" not in after
    assert after["created"] == json.loads(raw_before)["created"]


async def test_renew_rejects_expired_or_deleted_session(live_app: TestClient):
    """An expired or deleted Basic session is never recreated by renew."""
    # Deleted session: the auth middleware synthesizes a replacement from the
    # bearer, but renew must reject it.
    data = await _login(live_app)
    sid = data["session_id"]
    conn = await _session_redis(live_app)
    await conn.delete(f"session:{sid}")
    resp = await _renew_bearer(live_app, data["token"])
    assert resp.status == 401, f"Expected 401, got {resp.status}: {await resp.text()}"
    assert "token" not in await resp.text()
    row = await conn.get(f"session:{sid}")
    if row:
        assert "renewal_expires_at" not in json.loads(row)

    # Expired session: the loader discards it and renewal cannot revive it.
    data = await _login(live_app)
    sid = data["session_id"]
    await _shorten_session(live_app, sid, ttl=1)
    await asyncio.sleep(2)
    resp = await _renew_bearer(live_app, data["token"])
    assert resp.status == 401, f"Expected 401, got {resp.status}: {await resp.text()}"
    assert "token" not in await resp.text()


async def test_renew_disabled_account_gets_403(live_app: TestClient):
    """A disabled account cannot renew; the session deadline is untouched."""
    app = live_app.server.app
    db_pool = app["authdb"]
    data = await _login(live_app)
    sid = data["session_id"]
    conn = await _session_redis(live_app)
    raw_before = await conn.get(f"session:{sid}")
    await db_pool.execute(f"UPDATE auth.users SET is_active = false WHERE username = '{TEST_USERNAME}'")
    try:
        resp = await _renew_bearer(live_app, data["token"])
        assert resp.status == 403, f"Expected 403, got {resp.status}: {await resp.text()}"
        assert '"token"' not in await resp.text()
    finally:
        await db_pool.execute(f"UPDATE auth.users SET is_active = true WHERE username = '{TEST_USERNAME}'")
    after = json.loads(await conn.get(f"session:{sid}"))
    assert "renewal_expires_at" not in after
    assert after["created"] == json.loads(raw_before)["created"]
    assert after["login_generation"] == data["login_generation"]


async def test_renew_storage_failure_yields_503(live_app: TestClient, monkeypatch):
    """A required storage failure answers 503 and returns no token."""
    data = await _login(live_app)
    storage = live_app.server.app["auth"].session.storage
    digest = hashlib.sha256(data["refresh_token"].encode("utf-8")).hexdigest()
    conn = await _session_redis(live_app)

    async def _failing_renew(*args, **kwargs):
        raise RuntimeError("simulated storage failure")

    monkeypatch.setattr(storage, "renew_session", _failing_renew)
    resp = await _renew_bearer(live_app, data["token"])
    assert resp.status == 503, f"Expected 503, got {resp.status}: {await resp.text()}"
    assert "token" not in await resp.text()
    assert await conn.get(f"auth:refresh_binding:{digest}") is not None
    monkeypatch.undo()
    assert (await _renew_bearer(live_app, data["token"])).status == 200


async def test_password_reset_revokes_renewed_access_token(live_app: TestClient):
    """The JTI of the ephemeral renewed token is indexed, so a password reset
    revokes it just like a login token."""
    from types import SimpleNamespace

    from navigator_auth.handlers.recovery.revoke import SessionRevoker

    data = await _login(live_app)
    resp = await _renew_bearer(live_app, data["token"])
    assert resp.status == 200, await resp.text()
    renewed = (await resp.json())["token"]
    app = live_app.server.app
    storage = app["auth"].session.storage
    revoker = SessionRevoker(storage._redis)
    user = SimpleNamespace(user_id=data["user_id"], username=TEST_USERNAME)
    await revoker.revoke_user(SimpleNamespace(app=app), user)

    resp = await live_app.get(SESSION_INFO_URL, headers=_bearer(renewed))
    assert resp.status == 401, f"Expected 401 after reset, got {resp.status}: {await resp.text()}"


@pytest.mark.parametrize("removal", ["logout", "delete"])
async def test_removed_session_cannot_be_revived_by_repeating_renew(live_app: TestClient, removal):
    """A replacement row synthesized from the bearer never becomes renewable."""
    data = await _login(live_app)
    sid = data["session_id"]
    conn = await _session_redis(live_app)
    if removal == "logout":
        resp = await live_app.get("/api/v1/logout", headers=_bearer(data["token"]))
        assert resp.status == 202, await resp.text()
        live_app.session.cookie_jar.clear()
    await conn.delete(f"session:{sid}")

    for attempt in range(3):
        # Any protected request lets the middleware recreate the row.
        await live_app.get(SESSION_INFO_URL, headers=_bearer(data["token"]))
        resp = await _renew_bearer(live_app, data["token"])
        assert resp.status == 401, f"attempt {attempt}: got {resp.status}: {await resp.text()}"
    row = await conn.get(f"session:{sid}")
    assert not row or "renewal_expires_at" not in json.loads(row)


# ---------------------------------------------------------------------------
# FEAT-126 feature review fixes
# ---------------------------------------------------------------------------
def _basic_backend(live_app: TestClient) -> BasicAuth:
    auth = live_app.server.app["auth"]
    return next(b for b in auth.backends.values() if isinstance(b, BasicAuth))


async def test_renewal_follows_configured_username_attribute(live_app: TestClient, monkeypatch):
    """Both renewal paths work when sessions are indexed by e-mail."""
    monkeypatch.setattr(_basic_backend(live_app), "username_attribute", "email")
    monkeypatch.setattr(live_app.server.app["auth"]._idp, "username_attribute", "email")
    resp = await live_app.post(
        "/api/v1/login",
        json={"email": TEST_EMAIL, "password": TEST_PASSWORD},
        headers={"X-Auth-Method": "BasicAuth"},
    )
    assert resp.status == 200, await resp.text()
    data = await resp.json()
    live_app.session.cookie_jar.clear()

    resp = await _refresh(live_app, data["refresh_token"])
    assert resp.status == 200, await resp.text()
    resp = await _renew_bearer(live_app, (await resp.json())["token"])
    assert resp.status == 200, await resp.text()


async def test_externally_capped_login_cannot_refresh(live_app: TestClient, monkeypatch):
    """A login bounded by an external provider gets no exchangeable binding."""
    backend = _basic_backend(live_app)
    original = backend.open_session

    async def capped(request, user, extra=None, expiration=None):
        extra = {"auth_method": "basic", "auth_origin": "provider", "external_expires_at": "2030-01-01T00:00:00"}
        return await original(request, user, extra=extra, expiration=600)

    monkeypatch.setattr(backend, "open_session", capped)
    data = await _login(live_app)
    conn = await _session_redis(live_app)
    digest = hashlib.sha256(data["refresh_token"].encode("utf-8")).hexdigest()
    assert await conn.get(f"auth:refresh_binding:{digest}") is None
    assert (await _refresh(live_app, data["refresh_token"])).status == 401


async def test_parallel_renewals_never_report_an_invalid_session(live_app: TestClient):
    """Contention on a healthy session answers 200 or 503, never 401."""
    data = await _login(live_app)
    live_app.session.cookie_jar.clear()
    responses = await asyncio.gather(*(_renew_bearer(live_app, data["token"]) for _ in range(8)))
    statuses = [resp.status for resp in responses]
    assert 200 in statuses and set(statuses) <= {200, 503}, statuses


async def test_token_is_revoked_asks_each_store_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Each distinct revocation store is consulted at most once per token."""
    import logging
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from navigator_auth.auth import AuthHandler

    def storage(db: int = 0, *, error: Exception | None = None) -> tuple[SimpleNamespace, AsyncMock]:
        """Build a revocation storage double and its lookup mock."""
        lookup = AsyncMock(side_effect=error, return_value=False)
        connection_pool = SimpleNamespace(connection_kwargs={"host": "redis", "port": 6379, "db": db})
        return (
            SimpleNamespace(
                redis=SimpleNamespace(connection_pool=connection_pool),
                revoked_prefix="oauth2:jti:revoked:",
                is_revoked=lookup,
            ),
            lookup,
        )

    def auth_for(*storages: SimpleNamespace) -> SimpleNamespace:
        """Build the minimal handler state for a storage sequence."""
        return SimpleNamespace(
            backends={str(index): SimpleNamespace(access_token_storage=item) for index, item in enumerate(storages)},
            _idp=None,
            logger=logging.getLogger(__name__),
        )

    first, first_lookup = storage()
    duplicate, duplicate_lookup = storage()
    assert await AuthHandler._token_is_revoked(auth_for(first, duplicate), {"jti": "jti"}) is False
    first_lookup.assert_awaited_once_with("jti")
    duplicate_lookup.assert_not_awaited()

    other, other_lookup = storage(db=1)
    assert await AuthHandler._token_is_revoked(auth_for(first, other), {"jti": "jti"}) is False
    assert first_lookup.await_count == 2
    other_lookup.assert_awaited_once_with("jti")

    fallback_one = SimpleNamespace(is_revoked=AsyncMock(return_value=False))
    fallback_two = SimpleNamespace(is_revoked=AsyncMock(return_value=False))
    assert await AuthHandler._token_is_revoked(auth_for(fallback_one, fallback_two), {"jti": "jti"}) is False
    fallback_one.is_revoked.assert_awaited_once_with("jti")
    fallback_two.is_revoked.assert_awaited_once_with("jti")

    failing, failing_lookup = storage(error=RuntimeError("private-store-detail"))
    with caplog.at_level(logging.ERROR), pytest.raises(web.HTTPServiceUnavailable):
        await AuthHandler._token_is_revoked(auth_for(failing), {"jti": "jti"})
    failing_lookup.assert_awaited_once_with("jti")
    assert "RuntimeError" in caplog.text
    assert "private-store-detail" not in caplog.text


async def test_token_create_session_store_down_is_503(live_app: TestClient, monkeypatch):
    """A missing Basic session is 503 only when its store is unavailable."""
    import redis.asyncio as aioredis

    data = await _login(live_app)
    sid = data["session_id"]
    conn = await _session_redis(live_app)
    await conn.delete(f"session:{sid}")
    redis_client = aioredis.Redis

    class _PingFails(redis_client):
        async def ping(self) -> bool:
            """Simulate a failed health check without breaking other Redis I/O."""
            raise RuntimeError("simulated session storage outage")

    monkeypatch.setattr(aioredis, "Redis", _PingFails)
    resp = await _renew_bearer(live_app, data["token"])
    assert resp.status == 503, f"Expected 503, got {resp.status}: {await resp.text()}"
    assert "token" not in await resp.text()

    monkeypatch.undo()
    await conn.delete(f"session:{sid}")
    resp = await _renew_bearer(live_app, data["token"])
    assert resp.status == 401, f"Expected 401, got {resp.status}: {await resp.text()}"
    assert "token" not in await resp.text()


async def test_renewal_claims_same_for_refresh_and_create(live_app: TestClient, monkeypatch):
    """Both HTTP renewal paths pass the same session arguments and mint equal claims."""
    from navigator_auth.auth import AuthHandler

    data = await _login(live_app)
    conn = await _session_redis(live_app)
    session_key = f"session:{data['session_id']}"
    original_row = await conn.get(session_key)
    assert original_row is not None
    calls = []
    original = AuthHandler._basic_session_claims

    def spy(handler, account, identity, username_attribute, sid, generation, snapshot):
        claims = original(handler, account, identity, username_attribute, sid, generation, snapshot)
        calls.append((account, identity, username_attribute, sid, generation, dict(snapshot), dict(claims)))
        return claims

    monkeypatch.setattr(AuthHandler, "_basic_session_claims", spy)
    resp = await _refresh(live_app, data["refresh_token"])
    assert resp.status == 200, await resp.text()
    refreshed = await resp.json()
    # Refresh updates the renewal deadline. Restore the original snapshot so the
    # two call sites are compared with identical session input and the same SID.
    await conn.set(session_key, original_row, keepttl=True)
    resp = await _renew_bearer(live_app, refreshed["token"])
    assert resp.status == 200, await resp.text()
    assert len(calls) == 2
    first, second = calls
    assert first[0].user_id == second[0].user_id
    assert first[0].username == second[0].username
    assert first[1:6] == second[1:6]
    ignored = {"exp", "iat", "jti"}
    assert {k: v for k, v in first[6].items() if k not in ignored} == {
        k: v for k, v in second[6].items() if k not in ignored
    }


# ---------------------------------------------------------------------------
# FEAT-131 TASK-296 — Recover cookie logout ownership from stored session
# ---------------------------------------------------------------------------
async def _corrupt_session_user(live_app: TestClient, sid: str) -> None:
    """Corrupt the serialized user in the session to simulate decoding failure."""
    conn = await _session_redis(live_app)
    key = f"session:{sid}"
    raw = await conn.get(key)
    assert raw is not None, "session row missing"
    row = json.loads(raw)
    # Replace the encoded user with malformed data that will fail decoding
    row["user"] = "corrupted-user-data-not-valid-json"
    await conn.set(key, json.dumps(row), keepttl=True)


async def test_cookie_logout_recovers_owner_from_session_when_user_decoding_fails(live_app: TestClient, monkeypatch):
    """When the serialized user cannot be decoded, logout recovers user_id from
    the stored session row and deletes the matching refresh binding. This is the
    positive control for the foreign-binding owner recovery test."""
    data, cookies = await _cookie_login(live_app, monkeypatch)
    conn = await _session_redis(live_app)
    key = _binding_key(data["refresh_token"])
    assert await conn.get(key) is not None

    # Corrupt the session user to simulate decoding failure
    await _corrupt_session_user(live_app, data["session_id"])

    resp = await live_app.post("/api/v1/logout", json={"refresh_token": data["refresh_token"]}, cookies=cookies)
    live_app.session.cookie_jar.clear()
    assert resp.status == 202, await resp.text()
    # The binding should be deleted even though user decoding failed
    assert await conn.get(key) is None
    assert await conn.get(f"session:{data['session_id']}") is None
    resp = await _refresh(live_app, data["refresh_token"])
    assert resp.status == 401, f"Expected 401, got {resp.status}: {await resp.text()}"


async def test_cookie_logout_ignores_foreign_binding_when_user_decoding_fails(live_app: TestClient, monkeypatch):
    """When user decoding fails, logout still only deletes bindings matching
    the recovered owner from the session row. The matching-binding recovery
    test is the positive control for this scenario."""
    data, cookies = await _cookie_login(live_app, monkeypatch)
    conn = await _session_redis(live_app)
    owner_key = _binding_key(data["refresh_token"])
    foreign_key = _binding_key("foreign-refresh-token")

    # Create a foreign binding owned by a different user
    foreign = json.dumps({"v": 1, "user_id": data["user_id"] + 1, "sid": "foreign-sid"})
    await conn.set(foreign_key, foreign, ex=60)

    # Corrupt the session user to simulate decoding failure
    await _corrupt_session_user(live_app, data["session_id"])

    try:
        resp = await live_app.post("/api/v1/logout", json={"refresh_token": "foreign-refresh-token"}, cookies=cookies)
        live_app.session.cookie_jar.clear()
        assert resp.status == 202, await resp.text()
        # Foreign binding should survive - owner mismatch (foreign user_id != session owner)
        assert await conn.get(foreign_key) is not None
        # Owner's binding should also survive - it wasn't provided in the body
        # and there's no jti to look it up, so only the body token is considered
        assert await conn.get(owner_key) is not None
        # But the session should still be forgotten
        assert await conn.get(f"session:{data['session_id']}") is None
    finally:
        await conn.delete(foreign_key)


async def test_cookie_logout_with_malformed_user_still_forgets_session(live_app: TestClient, monkeypatch):
    """Even when user decoding fails and no binding exists, the session is still
    forgotten to complete logout."""
    data, cookies = await _cookie_login(live_app, monkeypatch)
    conn = await _session_redis(live_app)

    # Delete the binding so there's nothing to drop
    await conn.delete(_binding_key(data["refresh_token"]))

    # Corrupt the session user to simulate decoding failure
    await _corrupt_session_user(live_app, data["session_id"])

    resp = await live_app.post("/api/v1/logout", cookies=cookies)
    live_app.session.cookie_jar.clear()
    assert resp.status == 202, await resp.text()
    # Session should still be forgotten even without binding deletion
    assert await conn.get(f"session:{data['session_id']}") is None


async def test_cookie_logout_survives_unexpected_user_decoding_error(live_app: TestClient, monkeypatch):
    """Any error while reading the session user still recovers the stored owner,
    drops its binding and forgets the session."""
    data, cookies = await _cookie_login(live_app, monkeypatch)
    conn = await _session_redis(live_app)
    key = _binding_key(data["refresh_token"])

    async def _broken_user(session, name="user"):
        raise KeyError(name)

    monkeypatch.setattr(live_app.app["auth"], "get_session_user", _broken_user)

    resp = await live_app.post("/api/v1/logout", json={"refresh_token": data["refresh_token"]}, cookies=cookies)
    live_app.session.cookie_jar.clear()
    assert resp.status == 202, await resp.text()
    assert await conn.get(key) is None
    assert await conn.get(f"session:{data['session_id']}") is None


# ---------------------------------------------------------------------------
# FEAT-135 TASK-320 — plaintext GET cut and encrypted credentials
# ---------------------------------------------------------------------------
LOGIN_URL = "/api/v1/login"
BASIC_HEADERS = {"X-Auth-Method": "BasicAuth"}


def _guard_failures(backend: BasicAuth, monkeypatch) -> list:
    """Record the calls to the failed-login counter of ``backend``."""
    calls = []

    async def _failure(request, login):
        calls.append(login)

    monkeypatch.setattr(backend._login_guard, "failure", _failure)
    return calls


async def test_get_with_envelope_logs_in(secure_app: TestClient):
    """GET with a valid envelope returns the normal login body (AC 4)."""
    resp = await secure_app.get(
        LOGIN_URL,
        params={"credentials": await _envelope(secure_app)},
        headers=BASIC_HEADERS,
    )
    assert resp.status == 200, await resp.text()
    body = await resp.json()
    assert body["username"] == SECURE_USERNAME
    for key in ("token", "user_id", "auth_method", "refresh_token", "expires_in", "token_type"):
        assert key in body, f"Response missing '{key}': {body}"


async def test_get_plaintext_refused_with_flag_off_and_on(live_app: TestClient, secure_app: TestClient):
    """Both flag values refuse a plaintext GET: 400 with the header, 403 without it (AC 1)."""
    for client, username in ((live_app, TEST_USERNAME), (secure_app, SECURE_USERNAME)):
        for headers, status in ((BASIC_HEADERS, 400), ({}, 403)):
            for params in ({"username": username, "password": TEST_PASSWORD}, {"password": ""}):
                resp = await client.get(LOGIN_URL, params=params, headers=headers)
                body = await resp.text()
                assert resp.status == status, f"{params!r} {headers!r}: {resp.status}: {body}"
                assert "token" not in body


async def test_flag_off_has_no_handshake_and_ignores_envelope(live_app: TestClient):
    """With the flag off there is no handshake and the envelope field is ignored (AC 8)."""
    assert "basic_handshake" not in live_app.server.app.router.named_resources()
    resp = await live_app.post("/auth/basic/handshake")
    assert resp.status == 404, await resp.text()
    assert "public_key" not in await resp.text()
    resp = await live_app.get(LOGIN_URL, params={"credentials": "v1.a.b.c.d"}, headers=BASIC_HEADERS)
    assert resp.status == 401, await resp.text()
    resp = await live_app.post(
        LOGIN_URL,
        json={"username": TEST_USERNAME, "password": TEST_PASSWORD, "credentials": "ignored"},
        headers=BASIC_HEADERS,
    )
    assert resp.status == 200, await resp.text()


async def test_get_without_credentials_is_missing_credentials(live_app: TestClient, secure_app: TestClient):
    """A GET with neither a password nor an envelope stays 401."""
    for client in (live_app, secure_app):
        resp = await client.get(LOGIN_URL, params={"username": TEST_USERNAME}, headers=BASIC_HEADERS)
        assert resp.status == 401, await resp.text()


@pytest.mark.parametrize("kind", ["json", "data"])
async def test_post_with_envelope_logs_in(secure_app: TestClient, kind):
    """A POSTed envelope logs in once; its replay is refused (AC 4, AC 5)."""
    payload = {"credentials": await _envelope(secure_app)}
    resp = await secure_app.post(LOGIN_URL, headers=BASIC_HEADERS, **{kind: payload})
    assert resp.status == 200, await resp.text()
    assert (await resp.json())["username"] == SECURE_USERNAME
    replay = await secure_app.post(LOGIN_URL, headers=BASIC_HEADERS, **{kind: payload})
    assert replay.status == 400, await replay.text()
    assert "token" not in await replay.text()


def _basic(user: str, password: str) -> str:
    """Return the Authorization value of a Basic pair."""
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


@pytest_asyncio.fixture(loop_scope="module")
async def header_client():
    """``BasicAuth.get_payload`` alone behind a route; ``opened`` records the envelopes it opens."""
    backend = object.__new__(BasicAuth)
    backend.username_attribute = "login"  # a configured alias, so both names are checked
    backend.pwd_atrribute = "password"
    opened = []

    async def _open(envelope):
        opened.append(envelope)
        return ["inner", "secret"]

    backend._open_envelope = _open

    async def _handler(request: web.Request) -> web.Response:
        if request.path == "/":  # the login dispatcher marks the request; "/resource" is any other route
            request[BASIC_HEADER_LOGIN] = True
        try:
            return web.json_response(await backend.get_payload(request))
        except InvalidAuth as err:
            return web.json_response({"error": err.message}, status=err.status)

    app = web.Application()
    app.router.add_route("*", "/", _handler)
    app.router.add_route("*", "/resource", _handler)
    async with TestClient(TestServer(app)) as client:
        client.backend, client.opened = backend, opened
        yield client


@pytest.mark.parametrize(
    "values, expected",
    [
        (["Basic dGVzdDoxMjM0"], "basic"),
        (["bAsIcEnCrYpTeD x"], "basicencrypted"),
        (["Basic"], "basic"),
        (["BasicEncrypted"], "basicencrypted"),
        (["Basic\tx"], "basic"),
        (["Basic x", "Basic y"], "basic"),
        (["Bearer x", "Basic y"], "basic"),
        (["Basic y", "Bearer x"], "basic"),
        (["Bearer x, Basic y"], "basic"),
        (['Digest username="a, basic b"'], None),
        (['Digest username="a\\", basic b"'], None),
        (['Digest username="a", Basic y'], "basic"),
        (['Digest username="a, Basic y'], "basic"),
        (["BasicOther x"], None),
        (["BasicEncryptedX x"], None),
        (["Bearer Basic"], None),
        (["Bearer x"], None),
        ([""], None),
        ([], None),
    ],
)
async def test_basic_login_scheme(values, expected):
    """Every attempt is recognized, malformed or not, without reading a credential."""
    request = make_mocked_request("POST", "/", headers=CIMultiDict([("Authorization", v) for v in values]))
    assert BasicAuth._basic_login_scheme(request) == expected


async def _expect(client: TestClient, status: int, result, **kwargs):
    """Send one request to ``header_client`` and check its status and body."""
    method = kwargs.pop("method", "POST")
    resp = await client.request(method, kwargs.pop("url", "/"), **kwargs)
    body = await resp.json()
    assert resp.status == status, f"{kwargs!r}: {resp.status}: {body!r}"
    assert body == ({"error": result} if status != 200 else result), f"{kwargs!r}: {body!r}"


@pytest.mark.parametrize("value", ["Basic dGVzdDoxMjM0", "BasicEncrypted v1.x"])
async def test_basic_header_ignored_outside_login(header_client, value):
    """A protected route never takes a password from the header (AC7)."""
    await _expect(header_client, 200, [None, None], url="/resource", headers={"Authorization": value})
    assert header_client.opened == []


async def test_basic_pair_supplied_vector(header_client):
    """The example of the spec decodes to its pair with the flag off (AC1)."""
    await _expect(header_client, 200, ["test", "1234"], headers={"Authorization": "Basic dGVzdDoxMjM0"})
    header_client.backend._credentials_required = True
    await _expect(header_client, 400, "Encrypted credentials required", headers={"Authorization": "Basic dGVzdDoxMjM0"})
    assert header_client.opened == []


@pytest.mark.parametrize(
    "value, expected",
    [
        (_basic("josé", "contraseña ✓"), ["josé", "contraseña ✓"]),
        (_basic("ana", " a:b :c "), ["ana", " a:b :c "]),
        ("bAsIc   " + _basic("ana", "x").split()[1], ["ana", "x"]),
    ],
)
async def test_basic_pair_accepted(header_client, value, expected):
    """UTF-8 names and colons and spaces of the password survive."""
    await _expect(header_client, 200, expected, headers={"Authorization": value})
    assert header_client.opened == []


def _raw_basic(raw: bytes) -> str:
    """Return the Authorization value of arbitrary pair bytes."""
    return "Basic " + base64.b64encode(raw).decode()


@pytest.mark.parametrize(
    "value",
    [
        _basic("", "secret"),
        _basic("ana", ""),
        _raw_basic(b"nocolon"),
        _raw_basic(b"ana:\xff\xfe"),
        _basic("ana", "a\x00b"),
        _basic("a\nna", "b"),
        _basic("ana", "a\x7fb"),
        _basic("ana", "a\x85b"),
        "Basic dGVzdDoxMjM0!",
        "Basic dGVzdDox_jM0",
        "Basic YW5hOng",  # missing padding
        "Basic YW5hOnh=",  # noncanonical trailing bits
        "Basic YW5hOng==",
    ],
)
async def test_basic_pair_refused(header_client, value):
    """Every malformed pair gives the one fixed message."""
    await _expect(header_client, 400, "Invalid Basic credentials", headers={"Authorization": value})
    assert header_client.opened == []


@pytest.mark.parametrize(
    "value",
    [
        "Basic",
        "BasicEncrypted",
        "Basic\tdGVzdDoxMjM0",
        "Basic dGVz dDoxMjM0",
        "Basic dGVzdDoxMjM0,",
        "Basic dGVzdDoxMjM0, Bearer x",
        "Bearer x, Basic dGVzdDoxMjM0",
    ],
)
async def test_basic_header_modes_framing(header_client, value):
    """One field, one scheme, spaces, one token."""
    for required in (False, True):
        header_client.backend._credentials_required = required
        await _expect(header_client, 400, "Invalid Authorization header", headers={"Authorization": value})
    assert header_client.opened == []


async def test_basic_header_modes_repeated_field(header_client):
    """A repeated field is refused in both orders."""
    for values in (["Basic dGVzdDoxMjM0", "Bearer x"], ["Bearer x", "Basic dGVzdDoxMjM0"]):
        headers = CIMultiDict([("Authorization", v) for v in values])
        await _expect(header_client, 400, "Invalid Authorization header", headers=headers)
    assert header_client.opened == []


@pytest.mark.parametrize(
    "required, value, status, result, opened",
    [
        (False, _basic("Encrypted", "v1.x"), 200, ["Encrypted", "v1.x"], []),
        (False, _basic("encrypted", "plain"), 200, ["encrypted", "plain"], []),
        (False, _basic("encrypted", "v1.x"), 400, "Encrypted credentials are not enabled", []),
        (False, "BasicEncrypted v1.x", 400, "Encrypted credentials are not enabled", []),
        (True, _basic("ana", "secret"), 400, "Encrypted credentials required", []),
        (True, _basic("Encrypted", "v1.x"), 400, "Encrypted credentials required", []),
        (True, _basic("encrypted", "v1.x"), 200, ["inner", "secret"], ["v1.x"]),
        (True, _basic("encrypted", "plain"), 200, ["inner", "secret"], ["plain"]),
        (True, _raw_basic(b"encrypted"), 400, "Invalid Basic credentials", []),
        (True, _raw_basic(b"encrypted:"), 400, "Invalid Basic credentials", []),
        (True, "BasicEncrypted v1.a.b.c.d", 200, ["inner", "secret"], ["v1.a.b.c.d"]),
        (True, "basicencrypted v1.x", 200, ["inner", "secret"], ["v1.x"]),
    ],
)
async def test_basic_header_modes_cells(header_client, required, value, status, result, opened):
    """Every cell of the table; the opener gets the envelope exactly once, only when applicable."""
    header_client.backend._credentials_required = required
    await _expect(header_client, status, result, headers={"Authorization": value})
    assert header_client.opened == opened


async def test_basic_header_modes_bounds(header_client):
    """5,476/5,477 encoded characters; the 4,096/4,097 envelope bound belongs to the opener."""
    from navigator_auth.libs.credential_envelope import CredentialHandshake, ENVELOPE_MAX_LENGTH

    header_client.backend._credentials_required = True
    longest = _basic("encrypted", "e" * ENVELOPE_MAX_LENGTH)
    assert len(longest.split()[1]) == 5476
    await _expect(header_client, 200, ["inner", "secret"], headers={"Authorization": longest})
    assert header_client.opened == ["e" * ENVELOPE_MAX_LENGTH]
    header_client.opened.clear()
    # Canonical Base64 one size over the bound, so only the length check can refuse it.
    oversized = _basic("encrypted", "e" * (ENVELOPE_MAX_LENGTH + 2))
    assert len(oversized.split()[1]) == 5480
    await _expect(header_client, 400, "Invalid Basic credentials", headers={"Authorization": oversized})
    assert header_client.opened == []
    # The real opener, which refuses before touching its store.
    store = CredentialHandshake.__new__(CredentialHandshake)
    header_client.backend._handshake = store
    header_client.backend._open_envelope = BasicAuth._open_envelope.__get__(header_client.backend)
    too_long = "v1." + "e" * (ENVELOPE_MAX_LENGTH - 2)
    assert len(too_long) == 4097
    for value in ("BasicEncrypted " + too_long, _basic("encrypted", too_long)):
        await _expect(header_client, 400, "Invalid encrypted credentials", headers={"Authorization": value})


@pytest.mark.parametrize(
    "kwargs",
    [
        {},
        {"data": b"", "headers": {"Content-Type": "application/json"}},
        {"data": b"", "headers": {"Content-Type": "text/plain"}},
        {"json": {}},
        {"json": {"pow": "p", "unlock_code": "u"}},
        {"data": {"pow": "p"}},
        {"data": {"unlock_code": "u"}},
    ],
)
async def test_basic_header_sources_allowed(header_client, kwargs):
    """An empty or proof-only body leaves the header as the single source."""
    headers = {"Authorization": "Basic dGVzdDoxMjM0", **kwargs.get("headers", {})}
    await _expect(header_client, 200, ["test", "1234"], **{**kwargs, "headers": headers})
    header_client.backend._credentials_required = True
    headers["Authorization"] = "BasicEncrypted v1.x"
    await _expect(header_client, 200, ["inner", "secret"], **{**kwargs, "headers": headers})
    assert header_client.opened == ["v1.x"]


_CREDENTIAL_NAMES = ("username", "password", "credentials", "login")


@pytest.mark.parametrize(
    "kwargs",
    [
        *[{"params": {name: ""}} for name in _CREDENTIAL_NAMES],
        *[{"json": {name: "x"}} for name in _CREDENTIAL_NAMES],
        *[{"data": {name: ""}} for name in _CREDENTIAL_NAMES],
        {"json": {"pow": "p", "extra": 1}},
        {"json": ["pow"]},
        {"json": None, "data": b"null", "headers": {"Content-Type": "application/json"}},
        {"data": b"{not json", "headers": {"Content-Type": "application/json"}},
        {"data": b"\xff", "headers": {"Content-Type": "application/json"}},
        {"data": b"pow=p", "headers": {"Content-Type": "text/plain"}},
        {"data": b"pow=p", "headers": {"Content-Type": "application/x-www-form-urlencoded; charset=nope"}},
        {"data": b"--b--\r\n", "headers": {"Content-Type": "multipart/form-data; boundary=b"}},
    ],
)
async def test_basic_header_sources_refused(header_client, kwargs):
    """Any other credential source is refused before the envelope is opened."""
    header_client.backend._credentials_required = True
    headers = {"Authorization": "BasicEncrypted v1.x", **kwargs.get("headers", {})}
    await _expect(header_client, 400, "Conflicting login credentials", **{**kwargs, "headers": headers})
    assert header_client.opened == []


async def test_basic_header_sources_get(header_client):
    """A GET with either scheme is refused."""
    for value in ("Basic dGVzdDoxMjM0", "BasicEncrypted v1.x"):
        await _expect(
            header_client, 400, "Invalid Authorization header", method="GET", headers={"Authorization": value}
        )
    assert header_client.opened == []


def _auth_headers(value: str) -> dict:
    """Login headers carrying ``value`` as Authorization."""
    return {**BASIC_HEADERS, "Authorization": value}


def _envelope_header(kind: str, envelope: str) -> dict:
    """The two header spellings of an envelope."""
    value = f"BasicEncrypted {envelope}" if kind == "scheme" else _basic("encrypted", envelope)
    return _auth_headers(value)


async def test_header_login_matches_body_login(live_app: TestClient):
    """A Basic header login returns the body-login shape, a session and a usable refresh token (AC6)."""
    body_login = await _login(live_app)
    resp = await live_app.post(LOGIN_URL, headers=_auth_headers(_basic(TEST_USERNAME, TEST_PASSWORD)))
    assert resp.status == 200, await resp.text()
    assert resp.headers["Cache-Control"] == "no-store"
    data = await resp.json()
    assert set(data) == set(body_login)
    # Same token lifetime as the body login, a few seconds apart at most.
    assert abs(data["expires_in"] - body_login["expires_in"]) <= 5
    assert 0 <= data["expires_at"] - body_login["expires_at"] <= 60
    assert data["username"] == TEST_USERNAME
    assert data["auth_method"] == "basic"
    conn = await _session_redis(live_app)
    assert await conn.exists(f"session:{data['session_id']}")
    resp = await _refresh(live_app, data["refresh_token"])
    assert resp.status == 200, await resp.text()


@pytest.mark.parametrize("kind", ["scheme", "wrapped"])
async def test_header_envelope_logs_in_once(secure_app: TestClient, kind):
    """Both headers log in with a fresh envelope as the enclosed account; the replay is refused (AC2)."""
    headers = _envelope_header(kind, await _envelope(secure_app))
    resp = await secure_app.post(LOGIN_URL, headers=headers)
    assert resp.status == 200, await resp.text()
    body = await resp.json()
    assert body["username"] == SECURE_USERNAME
    assert "refresh_token" in body and "session_id" in body
    replay = await secure_app.post(LOGIN_URL, headers=headers)
    assert replay.status == 400, await replay.text()
    assert "token" not in await replay.text()


@pytest.mark.parametrize("first, second", [("header", "body"), ("body", "header"), ("header", "get")])
async def test_envelope_replay_across_transports(secure_app: TestClient, first, second):
    """One envelope opens at most once whatever the transport (AC4)."""
    envelope = await _envelope(secure_app)
    send = {
        "header": lambda: secure_app.post(LOGIN_URL, headers=_envelope_header("scheme", envelope)),
        "body": lambda: secure_app.post(LOGIN_URL, json={"credentials": envelope}, headers=BASIC_HEADERS),
        "get": lambda: secure_app.get(LOGIN_URL, params={"credentials": envelope}, headers=BASIC_HEADERS),
    }
    resp = await send[first]()
    assert resp.status == 200, await resp.text()
    resp = await send[second]()
    assert resp.status == 400, await resp.text()


async def test_concurrent_header_envelope_has_one_winner(secure_app: TestClient):
    """Two concurrent posts of one envelope: one 200 and one 400 (AC4)."""
    headers = _envelope_header("scheme", await _envelope(secure_app))
    responses = await asyncio.gather(*[secure_app.post(LOGIN_URL, headers=headers) for _ in range(2)])
    assert sorted(r.status for r in responses) == [200, 400]


async def test_header_source_conflict_keeps_the_key(secure_app: TestClient, monkeypatch):
    """A conflict opens nothing, so the envelope still logs in; a tampered tag spends the key (AC3)."""
    calls = _guard_failures(secure_app.backend, monkeypatch)
    envelope = await _envelope(secure_app)
    headers = _envelope_header("scheme", envelope)
    resp = await secure_app.post(LOGIN_URL, json={"credentials": envelope}, headers=headers)
    assert resp.status == 400, await resp.text()
    assert "session_id" not in await resp.text()
    resp = await secure_app.post(LOGIN_URL, headers=headers)
    assert resp.status == 200, await resp.text()

    envelope = await _envelope(secure_app)
    head, tail = envelope.rsplit(".", 1)
    tampered = f"{head}.{'A' if tail[0] != 'A' else 'B'}{tail[1:]}"
    for attempt in (tampered, envelope):
        resp = await secure_app.post(LOGIN_URL, headers=_envelope_header("scheme", attempt))
        assert resp.status == 400, await resp.text()
    assert calls == []


async def test_header_wrong_password_counts_once(live_app: TestClient, monkeypatch):
    """A wrong password counts once; a refused header counts nothing (AC3, AC6)."""
    calls = _guard_failures(live_app.server.app["auth"].backends["BasicAuth"], monkeypatch)
    resp = await live_app.post(LOGIN_URL, headers=_auth_headers("Basic !!!"))
    assert resp.status == 400, await resp.text()
    resp = await live_app.post(LOGIN_URL, headers=_auth_headers("BasicEncrypted v1.a.b.c.d"))
    assert resp.status == 400, await resp.text()
    assert calls == []
    resp = await live_app.post(LOGIN_URL, headers=_auth_headers(_basic(TEST_USERNAME, "WrongPassword!")))
    assert resp.status == 403, await resp.text()
    assert calls == [TEST_USERNAME]


@pytest.mark.parametrize("kind", ["json", "data"])
async def test_header_proof_reaches_the_guard(live_app: TestClient, monkeypatch, kind):
    """Proof fields reach ``guard.admit``; its refusal stays 429 with Retry-After (AC6)."""
    guard = live_app.server.app["auth"].backends["BasicAuth"]._login_guard
    proofs = []

    async def _admit(request, login, proof):
        proofs.append((login, proof.pow, proof.unlock_code))
        raise TooManyAttempts(retry_after=7)

    monkeypatch.setattr(guard, "admit", _admit)
    resp = await live_app.post(
        LOGIN_URL,
        headers=_auth_headers(_basic(TEST_USERNAME, TEST_PASSWORD)),
        **{kind: {"pow": "work", "unlock_code": "code"}},
    )
    assert resp.status == 429, await resp.text()
    assert resp.headers["Retry-After"] == "7"
    assert proofs == [(TEST_USERNAME, "work", "code")]


async def test_header_login_reaches_second_factor(secure_app: TestClient, monkeypatch):
    """A second factor stays 401 with the challenge and no token (AC6)."""
    import navigator_auth.conf as conf
    from navigator_auth.exceptions import MFARequired

    async def _challenge(request, user):
        raise MFARequired(challenge="test-challenge", providers=["totp"], preferred="totp", expires_in=60)

    envelope = await _envelope(secure_app)
    monkeypatch.setattr(conf, "AUTH_BASIC_2FA_ENABLED", True)
    monkeypatch.setattr(secure_app.backend, "_second_factor", _challenge)
    resp = await secure_app.post(LOGIN_URL, headers=_envelope_header("scheme", envelope))
    body = await resp.text()
    assert resp.status == 401, body
    assert "test-challenge" in body
    assert "refresh_token" not in body


async def test_header_store_outage_is_503(secure_app: TestClient, monkeypatch):
    """A handshake store outage stays 503 for a header login."""
    from redis.exceptions import ConnectionError as RedisConnectionError

    envelope = await _envelope(secure_app)

    async def _down(*args, **kwargs):
        raise RedisConnectionError("simulated outage")

    monkeypatch.setattr(secure_app.backend._handshake, "open", _down)
    for kind in ("scheme", "wrapped"):
        resp = await secure_app.post(LOGIN_URL, headers=_envelope_header(kind, envelope))
        assert resp.status == 503, await resp.text()


async def test_header_secrets_never_logged_or_echoed(live_app: TestClient, secure_app: TestClient, caplog):
    """No record or response carries the header value, the password, the envelope or a proof (AC6)."""
    envelope = await _envelope(secure_app)
    plain = _basic(TEST_USERNAME, TEST_PASSWORD)
    wrong = _basic(TEST_USERNAME, "WrongSecret!42")
    proof = {"unlock_code": "proof-secret-9931"}
    bodies = []
    with caplog.at_level("DEBUG"):
        for client, value, kwargs in (
            (live_app, plain, {"json": proof}),
            (live_app, wrong, {}),
            (live_app, plain, {"json": {"password": TEST_PASSWORD}}),
            (secure_app, plain, {}),
            (secure_app, f"BasicEncrypted {envelope}", {}),
            (secure_app, f"BasicEncrypted {envelope}", {}),
        ):
            resp = await client.post(LOGIN_URL, headers=_auth_headers(value), **kwargs)
            bodies.append(await resp.text())
    secrets_sent = (plain.split()[1], wrong.split()[1], envelope, TEST_PASSWORD, "WrongSecret!42", proof["unlock_code"])
    for text in bodies + [record.getMessage() for record in caplog.records]:
        for secret in secrets_sent:
            assert secret not in text


@pytest.mark.parametrize("kind", ["json", "data"])
async def test_post_plaintext_refused_when_flag_on(secure_app: TestClient, kind):
    """With the flag on a plaintext POST is refused (AC 8)."""
    payload = {"username": SECURE_USERNAME, "password": TEST_PASSWORD}
    resp = await secure_app.post(LOGIN_URL, headers=BASIC_HEADERS, **{kind: payload})
    assert resp.status == 400, await resp.text()
    assert "token" not in await resp.text()


async def test_envelope_plus_plaintext_password_is_refused(secure_app: TestClient):
    """An envelope together with a plaintext password is refused (AC 9)."""
    for kind in ("params", "json", "data"):
        payload = {"credentials": await _envelope(secure_app), "password": TEST_PASSWORD}
        method = "GET" if kind == "params" else "POST"
        resp = await secure_app.request(method, LOGIN_URL, headers=BASIC_HEADERS, **{kind: payload})
        assert resp.status == 400, f"{kind}: {resp.status}: {await resp.text()}"
        assert "token" not in await resp.text()


async def test_handshake_rate_limit_is_429(secure_app: TestClient, monkeypatch):
    """The third handshake of one IP in a 2/minute window is 429; a store failure too (AC 17)."""
    import redis.asyncio as aioredis
    from redis.exceptions import ConnectionError as RedisConnectionError

    import navigator_auth.backends.basic as basic_module
    from navigator_auth.mfa.limiter import StrictRateLimiter

    backend = secure_app.backend
    limiter = StrictRateLimiter(backend._handshake.pool, "2/minute", f"test_{secrets.token_hex(8)}")
    monkeypatch.setattr(backend, "_handshake_limiter", limiter)
    monkeypatch.setattr(backend, "_handshake_window", 60)
    client_ip = {"value": "192.0.2.1"}
    monkeypatch.setattr(basic_module, "limiter_client_ip", lambda request, proxies=None: client_ip["value"])

    for _ in range(2):
        resp = await secure_app.post("/auth/basic/handshake")
        assert resp.status == 200, await resp.text()
    resp = await secure_app.post("/auth/basic/handshake")
    assert resp.status == 429, await resp.text()
    assert resp.headers["Retry-After"] == "60"
    assert resp.headers["Cache-Control"] == "no-store"

    client_ip["value"] = "192.0.2.2"
    resp = await secure_app.post("/auth/basic/handshake")
    assert resp.status == 200, await resp.text()

    async def _broken(self, *args, **kwargs):
        raise RedisConnectionError("simulated outage")

    client_ip["value"] = "192.0.2.3"
    monkeypatch.setattr(aioredis.Redis, "eval", _broken)
    resp = await secure_app.post("/auth/basic/handshake")
    assert resp.status == 429, await resp.text()


async def test_refusals_do_not_count_as_failed_logins(secure_app: TestClient, monkeypatch):
    """A refused plaintext or an unopenable envelope never reaches the failure counter (AC 2)."""
    calls = _guard_failures(secure_app.backend, monkeypatch)
    resp = await secure_app.get(
        LOGIN_URL, params={"username": SECURE_USERNAME, "password": "wrong"}, headers=BASIC_HEADERS
    )
    assert resp.status == 400, await resp.text()
    resp = await secure_app.post(
        LOGIN_URL, json={"username": SECURE_USERNAME, "password": "wrong"}, headers=BASIC_HEADERS
    )
    assert resp.status == 400, await resp.text()
    resp = await secure_app.post(LOGIN_URL, json={"credentials": "v1.a.b.c.d"}, headers=BASIC_HEADERS)
    assert resp.status == 400, await resp.text()
    assert calls == []


async def test_handshake_store_outage_is_503(secure_app: TestClient, monkeypatch):
    """A handshake store outage is 503 on the handshake and on an envelope login (AC 10)."""
    from redis.exceptions import ConnectionError as RedisConnectionError

    envelope = await _envelope(secure_app)

    async def _down(*args, **kwargs):
        raise RedisConnectionError("simulated outage")

    monkeypatch.setattr(secure_app.backend._handshake, "create", _down)
    monkeypatch.setattr(secure_app.backend._handshake, "open", _down)
    resp = await secure_app.post("/auth/basic/handshake")
    assert resp.status == 503, await resp.text()
    for headers in (BASIC_HEADERS, {}):
        resp = await secure_app.post(LOGIN_URL, json={"credentials": envelope}, headers=headers)
        assert resp.status == 503, await resp.text()
        resp = await secure_app.get(LOGIN_URL, params={"credentials": envelope}, headers=headers)
        assert resp.status == 503, await resp.text()


async def test_subclasses_do_not_register_handshake(monkeypatch):
    """Only the backend that owns the password path requires envelopes (AC 11)."""
    import navigator_auth.conf as conf
    from navigator_auth.backends.exchange import TokenExchangeAuth
    from navigator_auth.backends.passkey import PasskeyAuth

    monkeypatch.setattr(conf, "AUTH_BASIC_SECURITY", True)
    assert BasicAuth.__new__(BasicAuth)._owns_handshake() is True
    for cls in (PasskeyAuth, TokenExchangeAuth):
        assert cls.__new__(cls)._owns_handshake() is False


async def test_wrong_password_in_envelope_counts_once(secure_app: TestClient, monkeypatch):
    """A wrong password inside a valid envelope is one failed login (G8)."""
    calls = _guard_failures(secure_app.backend, monkeypatch)
    envelope = await _envelope(secure_app, password="WrongPassword!")
    resp = await secure_app.post(LOGIN_URL, json={"credentials": envelope}, headers=BASIC_HEADERS)
    assert resp.status == 403, await resp.text()
    assert calls == [SECURE_USERNAME]


async def test_encrypted_login_reaches_second_factor(secure_app: TestClient, monkeypatch):
    """An envelope login goes through the second factor like a plaintext one (G8)."""
    import navigator_auth.conf as conf
    from navigator_auth.exceptions import MFARequired

    async def _challenge(request, user):
        raise MFARequired(challenge="test-challenge", providers=["totp"], preferred="totp", expires_in=60)

    envelope = await _envelope(secure_app)
    monkeypatch.setattr(conf, "AUTH_BASIC_2FA_ENABLED", True)
    monkeypatch.setattr(secure_app.backend, "_second_factor", _challenge)
    resp = await secure_app.post(LOGIN_URL, json={"credentials": envelope}, headers=BASIC_HEADERS)
    body = await resp.text()
    assert resp.status == 401, body
    assert "test-challenge" in body
    assert "refresh_token" not in body


async def test_handshake_before_startup_is_unavailable():
    """A handshake on a backend that never started answers 503, not an AttributeError."""
    backend = BasicAuth.__new__(BasicAuth)
    with pytest.raises(web.HTTPServiceUnavailable):
        await backend.handshake(None)


# ---------------------------------------------------------------------------
# Logout with end_session: the bearer caller also deletes its session
# ---------------------------------------------------------------------------
async def _session_keys(live_app: TestClient, data: dict) -> tuple:
    """Return (session row exists, sid the user index points to)."""
    conn = await _session_redis(live_app)
    index = await conn.get(f"user:{data['id']}")
    if isinstance(index, bytes):
        index = index.decode("utf-8")
    return bool(await conn.exists(f"session:{data['session_id']}")), index


async def test_bearer_logout_keeps_the_session_by_default(live_app: TestClient):
    """Without end_session a bearer logout leaves the session row and its index."""
    data = await _login(live_app)
    resp = await live_app.get("/api/v1/logout", headers=_bearer(data["token"]))
    assert resp.status == 202, await resp.text()
    live_app.session.cookie_jar.clear()
    assert await _session_keys(live_app, data) == (True, data["session_id"])


@pytest.mark.parametrize(
    "method, url, body",
    [
        ("GET", "/api/v1/logout?end_session=true", None),
        ("POST", "/api/v1/logout?end_session=1", None),
        ("POST", "/api/v1/logout", {"end_session": True}),
    ],
)
async def test_bearer_logout_with_end_session_deletes_the_session(live_app: TestClient, method, url, body):
    """end_session removes the session row and the index that points to it."""
    data = await _login(live_app)
    kwargs = {"json": body} if body is not None else {}
    resp = await live_app.request(method, url, headers=_bearer(data["token"]), **kwargs)
    assert resp.status == 202, await resp.text()
    live_app.session.cookie_jar.clear()
    assert await _session_keys(live_app, data) == (False, None)
    # The token is revoked as before, and its refresh token is gone with it.
    resp = await live_app.get(SESSION_INFO_URL, headers=_bearer(data["token"]))
    assert resp.status == 401, await resp.text()
    resp = await _refresh(live_app, data["refresh_token"])
    assert resp.status == 401, await resp.text()


@pytest.mark.parametrize(
    "method, url, body",
    [
        ("GET", "/api/v1/logout?end_session=false", None),
        ("POST", "/api/v1/logout", {"end_session": "true"}),
        ("POST", "/api/v1/logout", {"refresh_token": "x"}),
    ],
)
async def test_bearer_logout_ignores_a_false_or_malformed_end_session(live_app: TestClient, method, url, body):
    """Only an explicit true asks for the session to be deleted."""
    data = await _login(live_app)
    kwargs = {"json": body} if body is not None else {}
    resp = await live_app.request(method, url, headers=_bearer(data["token"]), **kwargs)
    assert resp.status == 202, await resp.text()
    live_app.session.cookie_jar.clear()
    assert await _session_keys(live_app, data) == (True, data["session_id"])


async def test_end_session_leaves_a_later_login_alone(live_app: TestClient):
    """A token of a replaced session cannot delete the session of a later login."""
    old = await _login(live_app)
    live_app.session.cookie_jar.clear()
    new = await _login(live_app)
    if new["session_id"] == old["session_id"]:
        pytest.skip("the second login reused the session id")
    resp = await live_app.get("/api/v1/logout?end_session=true", headers=_bearer(old["token"]))
    assert resp.status == 202, await resp.text()
    live_app.session.cookie_jar.clear()
    assert await _session_keys(live_app, new) == (True, new["session_id"])


async def test_end_session_never_deletes_another_users_session(live_app: TestClient):
    """A session row owned by someone else survives, even when the token names it."""
    data = await _login(live_app)
    conn = await _session_redis(live_app)
    storage = live_app.server.app["auth"].session.storage
    key = f"session:{data['session_id']}"
    raw = await conn.get(key)
    row = storage._decoder(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
    row.update({"user_id": -1, "id": "someone-else"})
    await conn.set(key, storage._encoder(row), keepttl=True)
    try:
        resp = await live_app.get("/api/v1/logout?end_session=true", headers=_bearer(data["token"]))
        assert resp.status == 202, await resp.text()
        assert await conn.exists(key) == 1
    finally:
        live_app.session.cookie_jar.clear()
        await conn.delete(key)


async def _check_credentials(live_app: TestClient, token: str):
    """Call the credential check with a bearer and without the session cookie."""
    live_app.session.cookie_jar.clear()
    return await live_app.get("/auth/basic/check_credentials", headers=_bearer(token))


@pytest.mark.parametrize("method", ["passkey", "exchange"])
async def test_check_credentials_after_mixed_login(
    live_app: TestClient, monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    """Check the earlier password bearer against a replaced shared session."""
    first = await _login(live_app)
    backend = _basic_backend(live_app)
    original = backend.open_session

    async def mixed(request, user, extra=None, expiration=None):
        extra = (
            {"auth_method": "passkey"} if method == "passkey" else {"auth_method": "basic", "auth_origin": "provider"}
        )
        extra["_verified_non_password_login"] = False
        return await original(request, user, extra=extra, expiration=600)

    monkeypatch.setattr(backend, "open_session", mixed)
    second = await _login(live_app)
    assert first[SESSION_ID] == second[SESSION_ID]
    redis = await _session_redis(live_app)
    storage = live_app.server.app["auth"].session.storage
    key = f"session:{first[SESSION_ID]}"
    row = storage._decoder(await redis.get(key))
    assert row["_verified_non_password_login"] is True
    assert not row.get("login_generation")
    assert "login_generation" not in second
    assert "_verified_non_password_login" not in json.dumps(second)
    _, claims = live_app.server.app["auth"]._idp.decode_token(second["token"])
    assert "login_generation" not in claims
    assert "_verified_non_password_login" not in claims
    response = await _check_credentials(live_app, first["token"])
    assert response.status == 200, await response.text()
    assert (await response.json())["session"][SESSION_ID] == first[SESSION_ID]
    row.pop("_verified_non_password_login")
    await redis.set(key, storage._encoder(row), keepttl=True)
    assert (await _check_credentials(live_app, first["token"])).status == 401
    row["_verified_non_password_login"] = True
    await redis.set(key, storage._encoder(row), keepttl=True)
    assert (await _refresh(live_app, first["refresh_token"])).status == 401


async def _other_login(backend: BasicAuth, method: str, request: web.Request, user, same_user: bool = True) -> dict:
    """Write the shared session row through the real code of another login backend."""
    username = user["username"]
    if method == "oauth2":
        provider = Oauth2Provider.__new__(Oauth2Provider)
        provider.logger = backend.logger
        provider._session_storage = lambda request: request.app["auth"].session.storage
        session = await provider._create_user_session(request, user)
        return {SESSION_ID: session.session_id}
    record = copy.copy(user)
    record.email = username
    if not same_user:
        record.username = "somebody-else"
    cls = TrocToken if method == "troc" else ADFSAuth
    other = cls(user_model=Mock(), identity=backend._idp)
    other._app, other._callbacks = backend._app, None
    if method == "troc":
        other.get_payload = AsyncMock(return_value="ticket")
        other.get_token = AsyncMock(return_value=({}, user["user_id"]))
        other._authorized_user = AsyncMock(return_value=record)
        other._consume_token = AsyncMock()
        return await other.authenticate(request)
    other._idp = Mock(wraps=backend._idp, get_user=AsyncMock(return_value=record))
    data, uid = other.build_user_info({"upn": username, "email": username}, "provider-token", {"username": "upn"})
    assert uid == username
    result = await other.validate_user_info(request, uid, data, "provider-token")
    return {**result, SESSION_ID: request[SESSION_ID]}


@pytest.mark.parametrize("method", ["adfs", "troc", "oauth2"])
async def test_check_credentials_after_other_backend_login(
    live_app: TestClient, monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    """A login of another backend that replaces the shared row keeps the password bearer valid."""
    first = await _login(live_app)
    backend = _basic_backend(live_app)

    async def other(request, user, extra=None, expiration=None):
        return await _other_login(backend, method, request, user)

    monkeypatch.setattr(backend, "open_session", other)
    second = await _login(live_app)
    assert first[SESSION_ID] == second[SESSION_ID]
    assert VERIFIED_LOGIN_KEY not in json.dumps(second)
    redis = await _session_redis(live_app)
    storage = live_app.server.app["auth"].session.storage
    row = storage._decoder(await redis.get(f"session:{first[SESSION_ID]}"))
    assert row[VERIFIED_LOGIN_KEY] is True
    assert not row.get("login_generation")

    response = await _check_credentials(live_app, first["token"])
    assert response.status == 200, await response.text()
    assert (await _refresh(live_app, first["refresh_token"])).status == 401


@pytest.mark.parametrize("method", ["adfs", "troc"])
async def test_check_credentials_refuses_row_of_another_user(
    live_app: TestClient, monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    """An identity equal to the username of a different local user proves nothing."""
    first = await _login(live_app)
    backend = _basic_backend(live_app)

    async def other(request, user, extra=None, expiration=None):
        return await _other_login(backend, method, request, user, same_user=False)

    monkeypatch.setattr(backend, "open_session", other)
    second = await _login(live_app)
    assert first[SESSION_ID] == second[SESSION_ID]
    assert (await _check_credentials(live_app, first["token"])).status == 401


async def test_mark_verified_login_discards_a_supplied_mark() -> None:
    """The mark never comes from the login data itself."""
    data = {VERIFIED_LOGIN_KEY: True}
    mark_verified_login(data, "provider-id", {"username": "alice"})
    assert VERIFIED_LOGIN_KEY not in data
    mark_verified_login(data, None, {})
    assert VERIFIED_LOGIN_KEY not in data


async def test_check_credentials_after_two_password_logins(live_app: TestClient):
    first = await _login(live_app)
    second = await _login(live_app)
    assert first[SESSION_ID] == second[SESSION_ID]
    assert first["login_generation"] != second["login_generation"]
    assert (await _check_credentials(live_app, first["token"])).status == 200
    assert (await _check_credentials(live_app, second["token"])).status == 200


async def test_check_credentials_reports_the_live_session(live_app: TestClient, monkeypatch):
    """A live session is reported, not rebuilt from the token, and it is not a new login."""
    login = await _login(live_app)
    publish = MagicMock()
    monkeypatch.setattr(abstract, "publish", publish)
    redis = await _session_redis(live_app)
    storage = live_app.server.app["auth"].session.storage
    key = f"session:{login[SESSION_ID]}"
    row = storage._decoder(await redis.get(key))
    row["renewal_expires_at"] = row["created"] + 600
    await redis.set(key, storage._encoder(row), ex=600)
    before = storage._decoder(await redis.get(key))

    response = await _check_credentials(live_app, login["token"])
    assert response.status == 200, await response.text()
    data = await response.json()
    assert data["username"] == TEST_USERNAME
    assert data["session"][SESSION_ID] == login[SESSION_ID]
    after = storage._decoder(await redis.get(key))
    for field in ("created", "login_generation", "renewal_expires_at"):
        assert after[field] == before[field], field
    publish.assert_not_called()


async def test_check_credentials_never_revives_an_ended_session(live_app: TestClient):
    login = await _login(live_app)
    redis = await _session_redis(live_app)
    await redis.delete(f"session:{login[SESSION_ID]}")

    response = await _check_credentials(live_app, login["token"])
    assert response.status == 401
    assert not await redis.exists(f"session:{login[SESSION_ID]}")


async def test_check_credentials_refuses_the_session_of_another_identity(live_app: TestClient):
    login = await _login(live_app)
    redis = await _session_redis(live_app)
    storage = live_app.server.app["auth"].session.storage
    key = f"session:{login[SESSION_ID]}"
    row = storage._decoder(await redis.get(key))
    row[SESSION_KEY] = "somebody-else"
    await redis.set(key, storage._encoder(row), ex=60)

    assert (await _check_credentials(live_app, login["token"])).status == 401
    await redis.delete(key)


async def test_check_credentials_refuses_a_disabled_user(live_app: TestClient, monkeypatch):
    login = await _login(live_app)
    backend = live_app.server.app["auth"].backends["BasicAuth"]
    refusal = AsyncMock(side_effect=FailedAuth("User account is disabled", status=403))
    monkeypatch.setattr(backend, "_reject_disabled", refusal)
    assert (await _check_credentials(live_app, login["token"])).status == 401
    refusal.assert_awaited_once_with(ANY, {"user_id": login["user_id"]}, ANY)


async def test_check_credentials_without_session_storage_is_503(live_app: TestClient, monkeypatch):
    login = await _login(live_app)
    monkeypatch.setattr(basic, "get_session", AsyncMock(side_effect=RuntimeError("down")))
    assert (await _check_credentials(live_app, login["token"])).status == 503


async def test_check_credentials_session_read_outage_is_503(live_app: TestClient, monkeypatch):
    """The storage reports a failed read as no session: that is not an ended session."""
    login = await _login(live_app)
    conn = MagicMock(exists=AsyncMock(side_effect=RedisError("down")))
    monkeypatch.setattr(basic, "get_session", AsyncMock(return_value=None))
    monkeypatch.setattr(live_app.server.app["auth"], "_session_redis_client", lambda: conn)
    assert (await _check_credentials(live_app, login["token"])).status == 503


async def test_check_credentials_identity_store_outage_is_503(live_app: TestClient, monkeypatch):
    login = await _login(live_app)
    backend = live_app.server.app["auth"].backends["BasicAuth"]
    monkeypatch.setattr(backend, "_reject_disabled", AsyncMock(side_effect=IdentityStoreUnavailable()))
    assert (await _check_credentials(live_app, login["token"])).status == 503


async def test_token_stays_refused_after_cookie_logout_and_new_login(live_app: TestClient, monkeypatch):
    """A cookie logout drops the user index, so the next login gets another session id."""
    data, cookies = await _cookie_login(live_app, monkeypatch)
    conn = await _session_redis(live_app)

    response = await live_app.post("/api/v1/logout", json={}, cookies=cookies)
    live_app.session.cookie_jar.clear()
    assert response.status == 202, await response.text()
    assert await conn.get(f"user:{TEST_USERNAME}") is None

    again = await _login(live_app)
    assert again["session_id"] != data["session_id"]
    assert (await _check_credentials(live_app, data["token"])).status == 401
    assert (await _check_credentials(live_app, again["token"])).status == 200


async def test_login_answers_429_when_login_codes_are_limited(live_app: TestClient, monkeypatch):
    backend = live_app.server.app["auth"].backends["BasicAuth"]
    refusal = MFARefused("rate_limited", "Too many login codes requested", status=429)
    monkeypatch.setattr(backend, "authenticate", AsyncMock(side_effect=refusal))
    response = await live_app.post(
        "/api/v1/login",
        json={"username": TEST_USERNAME, "password": "irrelevant"},
        headers={"X-Auth-Method": "BasicAuth"},
    )
    assert response.status == 429
    assert (await response.json())["error"] == "rate_limited"


async def test_middleware_refuses_basic_token_after_cookie_logout(live_app: TestClient, monkeypatch):
    """After cookie logout, an unrevoked Basic bearer cannot revive the session."""
    data, cookies = await _cookie_login(live_app, monkeypatch)
    conn = await _session_redis(live_app)
    old_sid = data[SESSION_ID]

    logout_resp = await live_app.post("/api/v1/logout", json={}, cookies=cookies)
    live_app.session.cookie_jar.clear()
    assert logout_resp.status == 202, await logout_resp.text()

    resp = await live_app.get(SESSION_INFO_URL, headers=_bearer(data["token"]))
    assert resp.status == 401, await resp.text()
    assert (await resp.json()).get("code") == "session_ended"
    assert not await conn.exists(f"session:{old_sid}")


async def test_middleware_refuses_basic_token_after_session_deleted(live_app: TestClient):
    """Deleting a Basic session makes protected routes refuse the bearer."""
    data = await _login(live_app)
    conn = await _session_redis(live_app)
    sid = data[SESSION_ID]
    await conn.delete(f"session:{sid}")

    live_app.session.cookie_jar.clear()
    resp = await live_app.get(SESSION_INFO_URL, headers=_bearer(data["token"]))
    assert resp.status == 401, await resp.text()
    assert (await resp.json()).get("code") == "session_ended"
    assert not await conn.exists(f"session:{sid}")


@pytest.mark.parametrize("failure", ["read", "ping"])
async def test_middleware_basic_token_session_store_outage_is_503(live_app: TestClient, monkeypatch, failure: str):
    """Either a session read exception or a failed Redis probe returns 503."""
    import redis.asyncio as aioredis

    data = await _login(live_app)
    conn = await _session_redis(live_app)
    await conn.delete(f"session:{data[SESSION_ID]}")

    if failure == "read":
        monkeypatch.setattr("navigator_auth.auth.get_session", AsyncMock(side_effect=RuntimeError("simulated outage")))
    else:
        monkeypatch.setattr(aioredis.Redis, "ping", AsyncMock(side_effect=RuntimeError("simulated outage")))

    live_app.session.cookie_jar.clear()
    resp = await live_app.get(SESSION_INFO_URL, headers=_bearer(data["token"]))
    assert resp.status == 503, await resp.text()
    assert resp.reason == "Session storage unavailable"


async def test_middleware_fallback_session_never_reuses_ended_session_id(live_app: TestClient, monkeypatch):
    """A non-Basic bearer creates a fresh fallback session and keeps its claims."""
    auth = live_app.server.app["auth"]
    login = await _login(live_app)
    conn = await _session_redis(live_app)
    old_sid = f"ended-{secrets.token_hex(8)}"
    claims = {
        "user": login["user_id"],
        "username": TEST_USERNAME,
        "user_id": login["user_id"],
        SESSION_KEY: TEST_USERNAME,
        SESSION_ID: old_sid,
    }
    token, _, _, _ = auth._idp.create_token(data=claims)
    _, original_payload = auth._idp.decode_token(code=token)
    storage = auth.session.storage
    get_session = AsyncMock(wraps=storage.get_session)
    monkeypatch.setattr(storage, "get_session", get_session)
    # The user keeps a live session, indexed under their identity: the fallback must not attach to it.
    live_sid = login[SESSION_ID]
    assert await conn.exists(f"user:{TEST_USERNAME}")
    live_row = await conn.get(f"session:{live_sid}")

    live_app.session.cookie_jar.clear()
    resp = await live_app.get(SESSION_INFO_URL, headers=_bearer(token))
    assert resp.status == 200, await resp.text()
    body = await resp.json()
    new_sid = body.get(SESSION_ID)
    assert new_sid and new_sid not in (old_sid, live_sid)
    assert await conn.get(f"session:{live_sid}") == live_row

    live_app.session.cookie_jar.clear()
    again = await live_app.get(SESSION_INFO_URL, headers=_bearer(token))
    assert again.status == 200, await again.text()
    assert (await again.json()).get(SESSION_ID) == new_sid
    try:
        assert not await conn.exists(f"session:{old_sid}")
        stored = storage._decoder(await conn.get(f"session:{new_sid}"))
        assert "login_generation" not in stored
        request = get_session.await_args.args[0]
        assert request["userdata"] == original_payload
    finally:
        await conn.delete(f"session:{new_sid}")


async def test_check_credentials_rejects_fallback_row_without_login_generation(live_app: TestClient):
    """A stored row matching identity and sid but lacking login_generation is rejected for a Basic token."""
    login = await _login(live_app)
    redis = await _session_redis(live_app)
    storage = live_app.server.app["auth"].session.storage
    key = f"session:{login[SESSION_ID]}"
    row = storage._decoder(await redis.get(key))
    row.pop("login_generation", None)
    await redis.set(key, storage._encoder(row), ex=60)

    assert (await _check_credentials(live_app, login["token"])).status == 401
    await redis.delete(key)


async def test_check_credentials_keeps_multi_device_basic_logins(live_app: TestClient):
    """A second Basic login on the shared session_id does not invalidate the first device on check_credentials."""
    first = await _login(live_app)
    second = await _login(live_app)
    assert first[SESSION_ID] == second[SESSION_ID]
    assert first["login_generation"] != second["login_generation"]

    assert (await _check_credentials(live_app, first["token"])).status == 200
    assert (await _check_credentials(live_app, second["token"])).status == 200
# ---------------------------------------------------------------------------
# FEAT-154 TASK-463 — possession logout and one owner rule
# ---------------------------------------------------------------------------
async def _foreign_binding(conn, user_id: int) -> tuple[str, str]:
    """Store a binding owned by another user; return its token and key."""
    token = secrets.token_urlsafe(16)
    key = _binding_key(token)
    await conn.set(key, json.dumps({"v": 1, "user_id": user_id + 1, "sid": "foreign-sid"}), ex=60)
    return token, key


async def test_headless_logout_deletes_refresh_token_by_possession(live_app: TestClient):
    """No usable bearer and no cookie: the body refresh token is deleted (possession is proof)."""
    idp = live_app.server.app["auth"]._idp
    conn = await _session_redis(live_app)
    for kind in ("expired", "garbage", "absent"):
        data = await _login(live_app)
        live_app.session.cookie_jar.clear()
        headers = {}
        if kind == "expired":
            expired = idp.create_token(data={"user_id": data["user_id"]}, expiration=-3600)[0]
            headers = {"Authorization": f"Bearer {expired}"}
        elif kind == "garbage":
            headers = {"Authorization": "Bearer not-a-jwt"}
        key = _binding_key(data["refresh_token"])
        assert await conn.get(key) is not None

        resp = await live_app.post("/api/v1/logout", json={"refresh_token": data["refresh_token"]}, headers=headers)
        live_app.session.cookie_jar.clear()
        assert resp.status == 202, f"{kind}: {await resp.text()}"
        assert await conn.get(key) is None, kind
        resp = await _refresh(live_app, data["refresh_token"])
        assert resp.status == 401, f"{kind}: {resp.status}: {await resp.text()}"


async def test_logged_in_logout_still_ignores_foreign_refresh_token(live_app: TestClient, monkeypatch):
    """A caller with a session or a valid bearer cannot delete another user's binding."""
    idp = live_app.server.app["auth"]._idp
    conn = await _session_redis(live_app)

    # Bearer with jti, then a valid bearer without jti (no cookie).
    data = await _login(live_app)
    live_app.session.cookie_jar.clear()
    claims = {"user_id": data["user_id"]}
    no_jti = jwt.decode(idp.create_token(data=claims)[0], options={"verify_signature": False})
    no_jti.pop("jti")
    no_jti["iat"] = int(no_jti["iat"])
    no_jti_token = jwt.encode(no_jti, idp_module.SECRET_KEY, idp_module.AUTH_JWT_ALGORITHM)
    for bearer in (data["token"], no_jti_token):
        token, key = await _foreign_binding(conn, data["user_id"])
        try:
            resp = await live_app.post(
                "/api/v1/logout", json={"refresh_token": token}, headers={"Authorization": f"Bearer {bearer}"}
            )
            live_app.session.cookie_jar.clear()
            assert resp.status == 202, await resp.text()
            assert await conn.get(key) is not None
        finally:
            await conn.delete(key)

    # Cookie session.
    data, cookies = await _cookie_login(live_app, monkeypatch)
    token, key = await _foreign_binding(conn, data["user_id"])
    try:
        resp = await live_app.post("/api/v1/logout", json={"refresh_token": token}, cookies=cookies)
        live_app.session.cookie_jar.clear()
        assert resp.status == 202, await resp.text()
        assert await conn.get(key) is not None
    finally:
        await conn.delete(key)


async def test_cookie_logout_recovers_owner_from_nested_auth_object(live_app: TestClient, monkeypatch):
    """A session row that names its owner only inside the auth object still loses its binding."""
    data, cookies = await _cookie_login(live_app, monkeypatch)
    conn = await _session_redis(live_app)
    key = _binding_key(data["refresh_token"])
    await _corrupt_session_user(live_app, data["session_id"])
    session_key = f"session:{data['session_id']}"
    row = json.loads(await conn.get(session_key))
    row.pop("user_id", None)
    nested = row.get(AUTH_SESSION_OBJECT)
    row[AUTH_SESSION_OBJECT] = {**(nested if isinstance(nested, dict) else {}), "user_id": data["user_id"]}
    await conn.set(session_key, json.dumps(row), keepttl=True)
    # A foreign token proves the owner match is in force, not the possession rule.
    foreign, foreign_key = await _foreign_binding(conn, data["user_id"])
    try:
        resp = await live_app.post("/api/v1/logout", json={"refresh_token": foreign}, cookies=cookies)
        live_app.session.cookie_jar.clear()
        assert resp.status == 202, await resp.text()
        assert await conn.get(foreign_key) is not None
    finally:
        await conn.delete(foreign_key)

    # The first logout forgot the session: restore the row for the owner's own token.
    await conn.set(session_key, json.dumps(row), ex=60)
    resp = await live_app.post("/api/v1/logout", json={"refresh_token": data["refresh_token"]}, cookies=cookies)
    live_app.session.cookie_jar.clear()
    assert resp.status == 202, await resp.text()
    assert await conn.get(key) is None


async def test_logout_user_claim_keeps_the_owner_match(live_app: TestClient):
    """A valid bearer that names its user only in ``user`` deletes its own refresh token, never another user's."""
    idp = live_app.server.app["auth"]._idp
    conn = await _session_redis(live_app)
    data = await _login(live_app)
    live_app.session.cookie_jar.clear()
    claims = {"user_id": data["user_id"]}
    no_jti = jwt.decode(idp.create_token(data=claims)[0], options={"verify_signature": False})
    no_jti.pop("jti")
    no_jti.pop("user_id")
    no_jti["user"] = data["user_id"]
    no_jti["iat"] = int(no_jti["iat"])
    no_jti_token = jwt.encode(no_jti, idp_module.SECRET_KEY, idp_module.AUTH_JWT_ALGORITHM)

    foreign, foreign_key = await _foreign_binding(conn, data["user_id"])
    try:
        resp = await live_app.post(
            "/api/v1/logout",
            json={"refresh_token": foreign},
            headers={"Authorization": f"Bearer {no_jti_token}"},
        )
        live_app.session.cookie_jar.clear()
        assert resp.status == 202, await resp.text()
        assert await conn.get(foreign_key) is not None
    finally:
        await conn.delete(foreign_key)

    key = _binding_key(data["refresh_token"])
    assert await conn.get(key) is not None
    resp = await live_app.post(
        "/api/v1/logout",
        json={"refresh_token": data["refresh_token"]},
        headers={"Authorization": f"Bearer {no_jti_token}"},
    )
    live_app.session.cookie_jar.clear()
    assert resp.status == 202, await resp.text()
    assert await conn.get(key) is None


async def test_end_session_matches_the_nested_owner(live_app: TestClient):
    """``end_session`` finds the owner of a row that names it only in the auth object."""
    data = await _login(live_app)
    live_app.session.cookie_jar.clear()
    conn = await _session_redis(live_app)
    key = f"session:{data['session_id']}"
    original = json.loads(await conn.get(key))
    try:
        for nested, survives in ((-1, 1), (data["user_id"], 0)):
            row = copy.deepcopy(original)
            row.pop("user_id", None)
            row[SESSION_KEY] = "someone-else"
            auth_session = row.get(AUTH_SESSION_OBJECT)
            row[AUTH_SESSION_OBJECT] = {
                **(auth_session if isinstance(auth_session, dict) else {}),
                "user_id": nested,
            }
            await conn.set(key, json.dumps(row), ex=60)

            resp = await live_app.get("/api/v1/logout?end_session=true", headers=_bearer(data["token"]))
            live_app.session.cookie_jar.clear()
            assert resp.status == 202, await resp.text()
            assert await conn.exists(key) == survives
    finally:
        live_app.session.cookie_jar.clear()
        await conn.delete(key)


async def test_row_owner_id_rules():
    """int and decimal string accepted, top-level first, bool and garbage refused."""
    assert row_owner_id({"user_id": 7}) == 7
    assert row_owner_id({"user_id": "7"}) == 7
    assert row_owner_id({"user_id": 7, AUTH_SESSION_OBJECT: {"user_id": 8}}) == 7
    assert row_owner_id({AUTH_SESSION_OBJECT: {"user_id": "8"}}) == 8
    assert row_owner_id({"user_id": True, AUTH_SESSION_OBJECT: {"user_id": 8}}) == 8
    for row in (None, "7", {}, {"user_id": True}, {"user_id": "abc"}, {"user_id": 7.5}, {AUTH_SESSION_OBJECT: 7}):
        assert row_owner_id(row) is None, row
    # Only the nested id is targeted: the walk does not stop at the first valid one.
    assert SessionRevoker._row_owner({"user_id": 7, AUTH_SESSION_OBJECT: {"user_id": 8}}, {8}) == 8
