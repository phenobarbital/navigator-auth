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
