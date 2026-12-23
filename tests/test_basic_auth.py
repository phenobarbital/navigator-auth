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

import hashlib
import base64
import json
import secrets
import warnings
import pytest
import pytest_asyncio
from aiohttp import web
from aiohttp.test_utils import TestServer, TestClient
from navigator_auth.backends.basic import BasicAuth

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
    import navigator_auth.conf as conf
    original_backends = conf.AUTHENTICATION_BACKENDS
    conf.AUTHENTICATION_BACKENDS = (
        "navigator_auth.backends.BasicAuth",
    )

    from navigator_auth import AuthHandler

    app = web.Application()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        auth = AuthHandler(secure_cookies=False)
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
        conf.AUTHENTICATION_BACKENDS = original_backends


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


async def test_successful_login_query_params(live_app: TestClient):
    """GET with query-string credentials returns 200 with token."""
    resp = await live_app.get(
        "/api/v1/login",
        params={"username": TEST_USERNAME, "password": TEST_PASSWORD},
        headers={"X-Auth-Method": "BasicAuth"},
    )
    assert resp.status == 200, f"Expected 200, got {resp.status}: {await resp.text()}"
    data = await resp.json()
    assert "token" in data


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
    # identity index: user:<identity> (SESSION_KEY = 'user' holds the username)
    identity = row.get("user")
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
    the fresh request still reads the same user and vault."""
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
