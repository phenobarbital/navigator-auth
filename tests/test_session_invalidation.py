"""Tests for the administrative session invalidation (FEAT-127)."""

import inspect
import json
import secrets
import warnings
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
import redis.asyncio as aioredis
from aiohttp import web
from aiohttp.test_utils import TestServer, TestClient, make_mocked_request
from navigator_session import SESSION_KEY
from pydantic import ValidationError

# Filter out the InsecureKeyLengthWarning like test_basic_auth.py does
pytestmark = [
    pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning"),
    pytest.mark.filterwarnings("ignore::DeprecationWarning"),
    pytest.mark.filterwarnings("ignore::jwt.warnings.InsecureKeyLengthWarning"),
]

import navigator_auth.handlers.session_invalidation as session_invalidation
from navigator_auth import AuthHandler, conf as auth_conf
from navigator_auth.exceptions import UserNotFound
from navigator_auth.handlers.recovery.handler import PasswordRecoveryHandler
from navigator_auth.handlers.recovery.revoke import RevocationError, SessionRevoker
from navigator_auth.handlers.session_invalidation import (
    InvalidationRequest,
    SessionInvalidationHandler,
    UserInvalidationResult,
)
from navigator_auth.invitations import mail
from navigator_auth.security_state import impersonation
from navigator_auth.security_state.invalidation import record_invalidation, revoke_api_keys
from navigator_auth.security_state.store import SecurityStateError
from tests.fixtures.mfa import mfa_db  # noqa: F401

# Runs share one database: names unique to this process keep concurrent runs off each other's users.
_RUN = secrets.token_hex(4)
_SUPERUSER, _NORMALUSER = f"feat127_superuser_{_RUN}", f"feat127_normaluser_{_RUN}"


@pytest.mark.asyncio
async def test_revoke_api_keys_missing_table(monkeypatch):
    """Absent tables are skipped, while catalog and shape failures fail closed."""
    monkeypatch.setattr("navigator_auth.security_state.invalidation._KEY_TABLES", ("missing.keys",))

    missing = AsyncMock()
    missing.fetchval.return_value = None
    assert await revoke_api_keys(missing, 7) == 0

    broken = AsyncMock()
    broken.fetchval.side_effect = RuntimeError("catalog unavailable")
    with pytest.raises(SecurityStateError, match="RuntimeError"):
        await revoke_api_keys(broken, 7)

    unsupported = AsyncMock()
    unsupported.fetchval.return_value = ["user_id", "token"]
    with pytest.raises(SecurityStateError, match="ValueError"):
        await revoke_api_keys(unsupported, 7)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("columns", "counts", "expected_total", "expected_fragments"),
    [
        (["user_id", "revoked"], [2], 2, ["SET revoked = TRUE"]),
        (["user_id", "expiration"], [3], 3, ["SET expiration = 1"]),
        (
            ["user_id", "revoked", "expiration"],
            [4, 4],
            4,
            ["SET revoked = TRUE", "SET expiration = 1"],
        ),
    ],
)
@pytest.mark.asyncio
async def test_revoke_api_keys_follows_table_shape(
    monkeypatch,
    columns,
    counts,
    expected_total,
    expected_fragments,
):
    """Each supported table shape uses its disabling columns and counts keys once."""
    monkeypatch.setattr("navigator_auth.security_state.invalidation._KEY_TABLES", ("test.keys",))
    updates = []

    async def fetchval(sql, *args):
        if "pg_attribute" in sql:
            assert args == ("test.keys",)
            return columns
        updates.append(sql)
        assert args == (17,)
        return counts[len(updates) - 1]

    conn = AsyncMock()
    conn.fetchval.side_effect = fetchval
    assert await revoke_api_keys(conn, 17) == expected_total
    assert len(updates) == len(expected_fragments)
    for sql, fragment in zip(updates, expected_fragments, strict=True):
        assert "UPDATE test.keys" in sql
        assert fragment in sql


@pytest.mark.asyncio
async def test_public_api_key_expired(mfa_db, monkeypatch):
    """Expiration-based keys for the target are refused without changing other users."""
    table = "session_invalidation_api_keys"
    async with await mfa_db.acquire() as conn:
        await conn.transaction()
        try:
            result = await conn.execute(
                f"CREATE TEMPORARY TABLE {table} ("
                "user_id bigint NOT NULL, name text NOT NULL, token text NOT NULL, expiration bigint NOT NULL"
                ") ON COMMIT DROP"
            )
            if isinstance(result, (list, tuple)) and len(result) == 2 and result[1]:
                raise result[1]
            for user_id, name, token, expiration in (
                (41, "never", "never-key", 0),
                (41, "future", "future-key", 4_102_444_800),
                (42, "other", "other-key", 4_102_444_800),
            ):
                inserted = await conn.fetchval(
                    f"INSERT INTO {table} (user_id, name, token, expiration) "
                    "VALUES ($1, $2, $3, $4) RETURNING user_id",
                    user_id,
                    name,
                    token,
                    expiration,
                )
                assert inserted == user_id

            monkeypatch.setattr("navigator_auth.security_state.invalidation._KEY_TABLES", (table,))
            assert await revoke_api_keys(conn, 41) == 2
            accepted_target = await conn.fetchval(
                f"SELECT count(*) FROM {table} WHERE user_id = $1 "
                "AND (expiration >= extract(epoch from now()) OR expiration = 0)",
                41,
            )
            accepted_other = await conn.fetchval(
                f"SELECT count(*) FROM {table} WHERE user_id = $1 "
                "AND (expiration >= extract(epoch from now()) OR expiration = 0)",
                42,
            )
            assert accepted_target == 0
            assert accepted_other == 1
        finally:
            await conn.rollback()


@pytest.mark.asyncio
@pytest.mark.parametrize("result", [None, RuntimeError("database unavailable")])
@pytest.mark.asyncio
async def test_record_invalidation_fails_closed(result):
    """An absent audit id and database errors both become SecurityStateError."""
    conn = AsyncMock()
    if isinstance(result, Exception):
        conn.fetchval.side_effect = result
    else:
        conn.fetchval.return_value = result

    with pytest.raises(SecurityStateError):
        await record_invalidation(
            conn,
            actor_user_id=3,
            target_user_id=7,
            reason="security review",
            outcome="revoked",
            detail={"keys": 2},
        )


@pytest.mark.asyncio
async def test_sessions_revoked_mail(monkeypatch, caplog):
    """The notice is escaped in HTML and delivery failures retain safe diagnostics."""
    user = {
        "user_id": 7,
        "username": "alice",
        "first_name": "<Admin>",
        "email": "alice@example.test",
    }
    send = AsyncMock()
    monkeypatch.setattr(mail, "send_mail", send)
    await mail.send_sessions_revoked(user)

    send.assert_awaited_once()
    to, subject, html, text = send.await_args.args
    assert to == "alice@example.test"
    assert subject.strip() == "Your sessions were closed"
    assert "Hello &lt;Admin&gt;" in html
    assert "Hello <Admin>" in text
    assert "raw-secret" not in html
    assert "raw-secret" not in text

    class DeliveryRejected(Exception):
        code = 554

    send.side_effect = DeliveryRejected("raw-secret")
    with pytest.raises(RuntimeError, match="Unable to render or send session notice") as exc_info:
        await mail.send_sessions_revoked(user)
    assert "DeliveryRejected (code 554)" in caplog.text
    assert "user 7" in caplog.text
    assert "raw-secret" not in caplog.text
    assert "raw-secret" not in str(exc_info.value)


# ---------------------------------------------------------------------------
# POST /api/v1/users/sessions/revoke (Module 5)
# ---------------------------------------------------------------------------


class _Acquire:
    """Awaitable async context manager, like asyncdb's pool ``acquire()``."""

    def __init__(self, conn):
        self.conn = conn

    def __await__(self):
        async def _self():
            return self

        return _self().__await__()

    async def __aenter__(self):
        return self.conn

    async def __aexit__(self, exc_type, exc, tb):
        return False


class _FakeIdP:
    """User lookup over a fixed mapping."""

    def __init__(self, users, missing=()):
        self.users = users
        self.missing = set(missing)
        self.calls = []

    async def user_from_id(self, uid, *, conn=None):
        self.calls.append(uid)
        if uid in self.missing or uid not in self.users:
            raise UserNotFound(f"missing {uid}")
        return self.users[uid]


def _app_for(users, *, missing=(), backends=None):
    """Build the application mapping the handler reads."""
    idp = _FakeIdP(users, missing=missing)
    audit_conn = SimpleNamespace(fetchval=AsyncMock(return_value=1))
    app = {
        "auth": SimpleNamespace(_idp=idp, backends=backends or {}),
        "authdb": SimpleNamespace(acquire=lambda: _Acquire(audit_conn)),
    }
    return app, idp


def _handler(app, *, user=None, session=None, payload=None):
    """Build the view with a request double, bypassing the session decorator."""
    request = make_mocked_request("POST", "/api/v1/users/sessions/revoke", app=app)

    async def _json():
        if isinstance(payload, Exception):
            raise payload
        return payload

    request.json = _json
    handler = SessionInvalidationHandler(request)
    handler.user = user
    handler.session = session or {}
    return handler


async def _post(handler):
    """Call the original ``post`` without any decorator wrapper."""
    return await inspect.unwrap(SessionInvalidationHandler.post)(handler)


def _json_body(response):
    """Decode the handler's JSON response."""
    return json.loads(response.body)


def _install_fakes(
    monkeypatch,
    *,
    revoke_count=2,
    purge_counts=None,
    purge_failures=(),
    transition_errors=(),
    revoke_error=None,
):
    """Replace every database/Redis dependency of the handler with fakes."""
    calls = []

    class _Revoker:
        async def revoke_user(self, request, user, *, strict=False):
            calls.append(("revoke_user", user["user_id"]))
            if revoke_error is not None:
                raise revoke_error
            return revoke_count

        async def purge_user_sessions(self, request, user_ids, failures):
            calls.append(("purge", tuple(user_ids)))
            failures.extend(purge_failures)
            counts = purge_counts or {}
            return {uid: counts.get(uid, {"session": 1, "refresh_binding": 0}) for uid in user_ids}

    @asynccontextmanager
    async def _transition(app, uid, event, **kwargs):
        calls.append(("transition", uid))
        if uid in transition_errors:
            raise RuntimeError("transition unavailable")
        yield object()

    async def _increment(conn, uid):
        calls.append(("generation", uid))
        return 1

    async def _revoke_keys(conn, uid):
        calls.append(("api_key", uid))
        return 3

    async def _record(conn, **kwargs):
        calls.append(("audit", kwargs["target_user_id"], kwargs["outcome"], kwargs["detail"]))

    monkeypatch.setattr(session_invalidation, "security_transition", _transition)
    monkeypatch.setattr(session_invalidation, "increment_generation", _increment)
    monkeypatch.setattr(session_invalidation, "revoke_api_keys", _revoke_keys)
    monkeypatch.setattr(session_invalidation, "record_invalidation", _record)
    monkeypatch.setattr(
        PasswordRecoveryHandler,
        "session_revoker",
        classmethod(lambda cls: _Revoker()),
    )
    return calls


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"user_ids": []},
        {"user_ids": [1, "2"]},
        {"user_ids": [1.5]},
        {"user_ids": [True]},
        {"user_ids": [1], "reason": "x" * 501},
        [],
    ],
)
def test_invalid_request_bodies(payload):
    """Malformed, empty, non-integer and over-long bodies are rejected."""
    with pytest.raises(ValidationError):
        InvalidationRequest.model_validate(payload)


def test_request_validation_and_authz(monkeypatch):
    """401/403 are explicit, duplicates count once and the limit is live."""
    assert InvalidationRequest.model_validate({"user_ids": [2, 1, 2, 1]}).user_ids == [2, 1]

    monkeypatch.setattr(auth_conf, "AUTH_SESSION_REVOKE_MAX_USERS", 2)
    with pytest.raises(ValidationError):
        InvalidationRequest.model_validate({"user_ids": [1, 2, 3]})
    # Duplicates are removed before the bound, so this is a two-user call.
    assert InvalidationRequest.model_validate({"user_ids": [1, 2, 1]}).user_ids == [1, 2]

    anonymous = _handler({}, user=None)
    with pytest.raises(web.HTTPUnauthorized):
        anonymous._require_superuser()

    basic = _handler({}, user={"user_id": 3, "is_superuser": False})
    with pytest.raises(web.HTTPForbidden):
        basic._require_superuser()

    # A Basic session can keep the id only in the auth session object.
    session = {auth_conf.AUTH_SESSION_OBJECT: {"user_id": 9}}
    actor = _handler({}, user={"superuser": True}, session=session)
    assert actor._require_superuser() == 9


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"user_ids": []},
        {"user_ids": [1, "2"]},
        {"user_ids": [1], "reason": "x" * 501},
    ],
)
@pytest.mark.asyncio
async def test_post_rejects_bad_bodies(monkeypatch, payload):
    """The endpoint answers 400 before doing any work."""
    _install_fakes(monkeypatch)
    handler = _handler(
        _app_for({1: {"user_id": 1, "username": "one", "email": "one@example.test"}})[0],
        user={"user_id": 7, "superuser": True},
        payload=payload,
    )
    with pytest.raises(web.HTTPBadRequest):
        await _post(handler)


@pytest.mark.asyncio
async def test_partial_failure_is_503_and_retry_succeeds(monkeypatch):
    """One user's transition fails while every later step still runs; retry is 200."""
    users = {
        1: {"user_id": 1, "username": "one", "email": "one@example.test"},
        2: {"user_id": 2, "username": "two", "email": "two@example.test"},
    }
    calls = _install_fakes(monkeypatch, transition_errors={1})
    sent = []

    async def _send(user):
        sent.append(user["user_id"])

    monkeypatch.setattr(mail, "send_sessions_revoked", _send)
    app, _ = _app_for(users)

    first = _handler(app, user={"user_id": 7, "superuser": True}, payload={"user_ids": [1, 2]})
    response = await _post(first)
    assert response.status == 503
    body = _json_body(response)
    assert [entry["status"] for entry in body["results"]] == ["partial", "revoked"]
    assert body["results"][0]["failed"] == ["credentials"]
    assert ("revoke_user", 1) in calls
    assert ("revoke_user", 2) in calls
    assert ("purge", (1, 2)) in calls
    assert sent == [2]
    audit_rows = [call for call in calls if call[0] == "audit"]
    assert [row[1] for row in audit_rows] == [1, 2]
    assert [row[2] for row in audit_rows] == ["partial", "revoked"]

    _install_fakes(monkeypatch)
    app2, _ = _app_for(users)
    second = _handler(app2, user={"user_id": 7, "superuser": True}, payload={"user_ids": [1, 2]})
    retry = await _post(second)
    assert retry.status == 200
    retry_results = _json_body(retry)["results"]
    assert [entry["status"] for entry in retry_results] == ["revoked", "revoked"]
    assert all(entry["notified"] for entry in retry_results)


@pytest.mark.asyncio
async def test_order_tokens_before_purge(monkeypatch):
    """All users' tokens are voided before one purge holding every found id."""
    users = {
        1: {"user_id": 1, "username": "one", "email": "one@example.test"},
        2: {"user_id": 2, "username": "two", "email": "two@example.test"},
    }

    class _Grant:
        def __init__(self, client_id, revoked=False):
            self.client_id = client_id
            self.revoked = revoked

    class _Grants:
        def __init__(self):
            self.revoked = []

        async def list_grants(self, uid):
            return [_Grant("client-a"), _Grant("done", revoked=True)]

        async def revoke_grant(self, uid, client_id):
            self.revoked.append(client_id)
            return True

    grants = _Grants()
    backends = {"oauth2": SimpleNamespace(grant_storage=grants)}
    calls = _install_fakes(monkeypatch)
    monkeypatch.setattr(mail, "send_sessions_revoked", AsyncMock())
    app, _ = _app_for(users, backends=backends)
    handler = _handler(app, user={"user_id": 7, "superuser": True}, payload={"user_ids": [1, 2]})
    response = await _post(handler)
    assert response.status == 200

    assert [call for call in calls if call[0] == "revoke_user"] == [
        ("revoke_user", 1),
        ("revoke_user", 2),
    ]
    purge_calls = [call for call in calls if call[0] == "purge"]
    assert purge_calls == [("purge", (1, 2))]
    assert calls.index(("revoke_user", 2)) < calls.index(("purge", (1, 2)))
    assert grants.revoked == ["client-a", "client-a"]
    assert all(entry["counts"]["oauth2_grant"] == 1 for entry in _json_body(response)["results"])


@pytest.mark.asyncio
async def test_unknown_user_and_mail_failure_are_not_errors(monkeypatch):
    """An unknown user and an SMTP failure leave the response at 200."""
    users = {1: {"user_id": 1, "username": "one", "email": "one@example.test"}}
    calls = _install_fakes(monkeypatch)

    async def _failing_send(user):
        raise RuntimeError("smtp unavailable")

    monkeypatch.setattr(mail, "send_sessions_revoked", _failing_send)
    app, idp = _app_for(users, missing={99})
    handler = _handler(app, user={"user_id": 7, "superuser": True}, payload={"user_ids": [1, 99]})
    response = await _post(handler)

    assert response.status == 200
    assert idp.calls == [1, 99]
    body = _json_body(response)
    assert [entry["status"] for entry in body["results"]] == ["revoked", "not_found"]
    assert [entry["notified"] for entry in body["results"]] == [False, False]
    assert [call[1] for call in calls if call[0] == "audit"] == [1]
    assert ("purge", (1,)) in calls


@pytest.mark.asyncio
async def test_failed_user_lookup_still_revokes_by_id(monkeypatch):
    """A lookup outage must not leave the user's credentials alive."""
    calls = _install_fakes(monkeypatch)
    send = AsyncMock()
    monkeypatch.setattr(mail, "send_sessions_revoked", send)
    app, idp = _app_for({})
    idp.user_from_id = AsyncMock(side_effect=RuntimeError("store down"))
    handler = _handler(app, user={"user_id": 7, "superuser": True}, payload={"user_ids": [1]})
    response = await _post(handler)
    result = _json_body(response)["results"][0]

    assert response.status == 503
    assert result["failed"][0] == "user_lookup"
    for step in ("generation", "api_key", "revoke_user"):
        assert (step, 1) in calls
    assert ("purge", (1,)) in calls
    assert [call[1] for call in calls if call[0] == "audit"] == [1]
    send.assert_not_awaited()


@pytest.mark.asyncio
async def test_audit_failure_is_503_and_no_mail(monkeypatch):
    """A failed audit row names only its step and does not send a notice."""
    users = {1: {"user_id": 1, "username": "one", "email": "one@example.test"}}
    _install_fakes(monkeypatch)
    send = AsyncMock()
    monkeypatch.setattr(mail, "send_sessions_revoked", send)
    app, _ = _app_for(users)

    class _BrokenAcquire(_Acquire):
        async def __aenter__(self):
            raise RuntimeError("audit table unavailable")

    app["authdb"] = SimpleNamespace(acquire=lambda: _BrokenAcquire(None))
    handler = _handler(app, user={"user_id": 7, "superuser": True}, payload={"user_ids": [1]})
    response = await _post(handler)
    result = _json_body(response)["results"][0]
    assert response.status == 503
    assert result["status"] == "partial"
    assert result["failed"] == ["audit"]
    assert result["notified"] is False
    send.assert_not_awaited()


@pytest.mark.asyncio
async def test_purge_failure_is_503_and_later_steps_run(monkeypatch):
    """A purge crash is reported as session_scan and audit still runs."""
    users = {1: {"user_id": 1, "username": "one", "email": "one@example.test"}}
    calls = _install_fakes(monkeypatch)
    monkeypatch.setattr(mail, "send_sessions_revoked", AsyncMock())
    app, _ = _app_for(users)

    class _BrokenRevoker:
        async def revoke_user(self, request, user, *, strict=False):
            return 0

        async def purge_user_sessions(self, request, user_ids, failures):
            raise RuntimeError("redis down")

    monkeypatch.setattr(
        PasswordRecoveryHandler,
        "session_revoker",
        classmethod(lambda cls: _BrokenRevoker()),
    )
    handler = _handler(app, user={"user_id": 7, "superuser": True}, payload={"user_ids": [1]})
    response = await _post(handler)
    result = _json_body(response)["results"][0]
    assert response.status == 503
    assert result["failed"] == ["session_scan"]
    assert [call[1] for call in calls if call[0] == "audit"] == [1]


@pytest.mark.asyncio
async def test_route_precedes_users_view():
    """The literal route resolves before UserManager's catch-all pattern."""
    from navigator_auth.handlers import setup_handlers

    app = web.Application()
    setup_handlers(app, app.router)
    request = make_mocked_request("POST", "/api/v1/users/sessions/revoke", app=app)
    match = await app.router.resolve(request)
    assert match.handler is SessionInvalidationHandler

    resources = [route.resource.canonical for route in app.router.routes()]
    assert resources.index("/api/v1/users/sessions/revoke") < resources.index("/api/v1/users{meta}")


# ---------------------------------------------------------------------------
# Integration tests (FEAT-127 §4)
# ---------------------------------------------------------------------------

REVOKE_URL = "/api/v1/users/sessions/revoke"


@pytest_asyncio.fixture
async def live(monkeypatch):
    """A started application with one superuser and one normal user; both are removed afterwards."""
    # No test may reach an SMTP server.
    monkeypatch.setattr(mail, "send_mail", AsyncMock())

    app = web.Application()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        auth = AuthHandler(secure_cookies=False, backends=("navigator_auth.backends.BasicAuth",))
        auth.setup(app)

    server = TestServer(app)
    client = TestClient(server)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            await client.start_server()

        db_pool = app.get("authdb")
        if db_pool is None:
            pytest.skip("PostgreSQL pool ('authdb') was not created")

        # Create test users using the same pattern as test_basic_auth.py
        def make_password(password: str) -> str:
            import hashlib
            import base64

            salt = secrets.token_hex(6)
            key = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt.encode("utf-8"),
                80000,
                32,
            )
            hst = base64.b64encode(key).decode("utf-8").strip()
            return f"pbkdf2_sha256$80000${salt}${hst}"

        superuser_hash = make_password("SuperP@ss1234")
        normal_hash = make_password("NormalP@ss1234")

        # This run's users, and those a killed run left behind; a live run is never a day old.
        cleanup = (
            f"DELETE FROM auth.users WHERE username IN ('{_SUPERUSER}', '{_NORMALUSER}') "
            "OR (username ~ '^feat127_(superuser|normaluser)_[0-9a-f]{8}$' "
            "AND created_at < now() - interval '1 day')"
        )
        await db_pool.execute(cleanup)

        # Insert superuser - using the same fields as the basic auth test
        await db_pool.execute(
            f"INSERT INTO auth.users "
            f"(username, password, email, first_name, last_name, "
            f"is_active, is_superuser, is_new, is_staff) "
            f"VALUES ('{_SUPERUSER}', '{superuser_hash}', '{_SUPERUSER}@example.test', "
            f"'Super', 'User', true, true, false, true)"
        )

        # Insert normal user
        await db_pool.execute(
            f"INSERT INTO auth.users "
            f"(username, password, email, first_name, last_name, "
            f"is_active, is_superuser, is_new, is_staff) "
            f"VALUES ('{_NORMALUSER}', '{normal_hash}', '{_NORMALUSER}@example.test', "
            f"'Normal', 'User', true, false, false, true)"
        )

        # Disable callbacks to avoid external service calls
        auth.backends["BasicAuth"]._callbacks = None

        yield client

        # Teardown - clean up users
        try:
            await db_pool.execute(cleanup)
        except Exception:
            pass
    finally:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            await client.close()


async def _login(client: TestClient, username: str, password: str):
    """Log in and return the JSON payload."""
    resp = await client.post(
        "/api/v1/login",
        json={"username": username, "password": password},
        headers={"X-Auth-Method": "BasicAuth"},
    )
    assert resp.status == 200, f"Login failed: {resp.status}: {await resp.text()}"
    return await resp.json()


async def _session_redis(client: TestClient):
    """Return a Redis client bound to the session storage pool."""
    app = client.server.app
    auth = app["auth"]
    pool = getattr(auth.session.storage, "_redis", None)
    assert pool is not None, "session storage has no Redis pool"
    return aioredis.Redis(connection_pool=pool)


def _session_cookie(client: TestClient, sid: str) -> dict:
    """Build the session cookie a browser holds for ``sid``."""
    storage = client.server.app["auth"].session.storage
    return {storage.__name__: storage._encoder({"session_id": sid})}


async def _cookie_status(client: TestClient, sid: str) -> int:
    """Status of a request authenticated by the session cookie alone."""
    client.session.cookie_jar.clear()
    resp = await client.get("/api/v1/user/session", cookies=_session_cookie(client, sid))
    client.session.cookie_jar.clear()
    return resp.status


@pytest.mark.asyncio
async def test_revoked_user_gets_401_bearer_and_cookie(live, monkeypatch):
    """Bearer, cookie and refresh are refused; another user's session still works."""
    # The test app runs with session cookies off; browser clients have them on.
    # The middleware falls back to the cookie only when secure_cookies is set.
    monkeypatch.setattr(live.server.app["auth"], "secure_cookies", True)
    monkeypatch.setattr(live.server.app["auth"].session.storage, "_use_cookies", True)
    # Login as normal user
    normal_data = await _login(live, _NORMALUSER, "NormalP@ss1234")
    normal_token = normal_data["token"]
    normal_refresh = normal_data["refresh_token"]

    # Login as superuser
    superuser_data = await _login(live, _SUPERUSER, "SuperP@ss1234")
    superuser_token = superuser_data["token"]

    # The cookie alone authenticates before the revocation.
    assert await _cookie_status(live, normal_data["session_id"]) == 200

    # Revoke normal user's sessions
    resp = await live.post(
        REVOKE_URL,
        json={"user_ids": [normal_data["user_id"]], "reason": "security review"},
        headers={"Authorization": f"Bearer {superuser_token}"},
    )
    assert resp.status == 200, f"Revoke failed: {resp.status}: {await resp.text()}"

    # Normal user's bearer token should be rejected
    resp = await live.get(
        "/api/v1/user/session",
        headers={"Authorization": f"Bearer {normal_token}"},
    )
    assert resp.status == 401, f"Expected 401 for revoked bearer, got {resp.status}"

    assert await _cookie_status(live, normal_data["session_id"]) == 401

    # Normal user's refresh token should be rejected
    resp = await live.post(
        "/api/v1/auth/token",
        json={"refresh_token": normal_refresh},
    )
    assert resp.status == 401, f"Expected 401 for revoked refresh, got {resp.status}"

    # Superuser's token should still work
    resp = await live.get(
        "/api/v1/user/session",
        headers={"Authorization": f"Bearer {superuser_token}"},
    )
    assert resp.status == 200, f"Superuser token should still work: {resp.status}"


@pytest.mark.asyncio
async def test_session_not_recreated(live):
    """Presenting the revoked token does not write a session row again."""
    # Login as normal user
    normal_data = await _login(live, _NORMALUSER, "NormalP@ss1234")
    normal_token = normal_data["token"]
    session_id = normal_data["session_id"]

    # Login as superuser
    superuser_data = await _login(live, _SUPERUSER, "SuperP@ss1234")
    superuser_token = superuser_data["token"]

    # Check session exists before revocation
    conn = await _session_redis(live)
    session_before = await conn.get(f"session:{session_id}")
    assert session_before is not None, "Session should exist before revocation"

    # Revoke normal user's sessions
    resp = await live.post(
        REVOKE_URL,
        json={"user_ids": [normal_data["user_id"]], "reason": "security review"},
        headers={"Authorization": f"Bearer {superuser_token}"},
    )
    assert resp.status == 200

    # Check session is deleted
    session_after = await conn.get(f"session:{session_id}")
    assert session_after is None, "Session should be deleted after revocation"

    # Try to use the revoked token - session should not be recreated
    resp = await live.get(
        "/api/v1/user/session",
        headers={"Authorization": f"Bearer {normal_token}"},
    )
    assert resp.status == 401

    # Verify session is still not present
    session_final = await conn.get(f"session:{session_id}")
    assert session_final is None, "Session should not be recreated after using revoked token"


@pytest.mark.asyncio
async def test_relogin_after_revoke(live):
    """The user logs in at once with the same password; trusted-device rows are unchanged."""
    # Login as normal user
    first_login = await _login(live, _NORMALUSER, "NormalP@ss1234")
    first_token = first_login["token"]

    # Login as superuser
    superuser_data = await _login(live, _SUPERUSER, "SuperP@ss1234")
    superuser_token = superuser_data["token"]

    # Revoke normal user's sessions
    resp = await live.post(
        REVOKE_URL,
        json={"user_ids": [first_login["user_id"]], "reason": "security review"},
        headers={"Authorization": f"Bearer {superuser_token}"},
    )
    assert resp.status == 200

    # Verify first token is revoked
    resp = await live.get(
        "/api/v1/user/session",
        headers={"Authorization": f"Bearer {first_token}"},
    )
    assert resp.status == 401

    # Login again with same password should work
    second_login = await _login(live, _NORMALUSER, "NormalP@ss1234")
    second_token = second_login["token"]
    assert second_login["user_id"] == first_login["user_id"]

    # New token should work
    resp = await live.get(
        "/api/v1/user/session",
        headers={"Authorization": f"Bearer {second_token}"},
    )
    assert resp.status == 200


@pytest.mark.asyncio
async def test_superuser_revokes_self(live):
    """The response arrives with 200, and the caller's own session is gone afterwards."""
    # Login as superuser
    superuser_data = await _login(live, _SUPERUSER, "SuperP@ss1234")
    superuser_token = superuser_data["token"]
    superuser_user_id = superuser_data["user_id"]

    # Superuser revokes themselves
    resp = await live.post(
        REVOKE_URL,
        json={"user_ids": [superuser_user_id], "reason": "self-revocation"},
        headers={"Authorization": f"Bearer {superuser_token}"},
    )
    assert resp.status == 200, f"Self-revocation failed: {resp.status}: {await resp.text()}"

    # Superuser's token should now be revoked
    resp = await live.get(
        "/api/v1/user/session",
        headers={"Authorization": f"Bearer {superuser_token}"},
    )
    assert resp.status == 401, f"Self-revoked token should be rejected, got {resp.status}"

    # The session middleware did not save the caller's session back.
    conn = await _session_redis(live)
    assert await conn.get(f"session:{superuser_data['session_id']}") is None


@pytest.mark.asyncio
async def test_password_reset_deletes_session(live):
    """The revoker built on REDIS_AUTH_URL deletes the session stored at SESSION_URL."""
    from navigator_session.conf import SESSION_URL

    if SESSION_URL == auth_conf.REDIS_AUTH_URL:
        pytest.skip("SESSION_URL and REDIS_AUTH_URL are the same database")

    data = await _login(live, _NORMALUSER, "NormalP@ss1234")
    conn = await _session_redis(live)
    assert await conn.get(f"session:{data['session_id']}") is not None

    # Same pool choice as the password reset handler, without its class-level cache.
    pool = aioredis.ConnectionPool.from_url(auth_conf.REDIS_AUTH_URL, decode_responses=True, encoding="utf-8")
    try:
        user = SimpleNamespace(user_id=data["user_id"], username=_NORMALUSER)
        await SessionRevoker(pool).revoke_user(SimpleNamespace(app=live.server.app), user, strict=True)
    finally:
        await pool.disconnect()

    assert await conn.get(f"session:{data['session_id']}") is None


@pytest.mark.asyncio
async def test_revocation_kills_impersonation(live):
    """Target and actor indexes are revoked through both SessionRevoker entry points."""
    target_login = await _login(live, _NORMALUSER, "NormalP@ss1234")
    actor_login = await _login(live, _SUPERUSER, "SuperP@ss1234")
    target = target_login["user_id"]
    actor = actor_login["user_id"]
    conn = await _session_redis(live)
    revoker = SessionRevoker(conn.connection_pool)
    request = SimpleNamespace(app=live.server.app)
    direct = {
        target: "impersonation-direct-target",
        actor: "impersonation-direct-actor",
    }
    purged = {
        target: "impersonation-purge-target",
        actor: "impersonation-purge-actor",
    }
    untouched = "impersonation-untouched"
    keys = [f"auth:impersonation:{uid}" for uid in (target, actor)]
    try:
        await conn.sadd(keys[0], direct[target], purged[target])
        await conn.sadd(keys[1], direct[actor], purged[actor])
        await conn.set(f"session:{direct[target]}", "target-direct")
        await conn.set(f"session:{direct[actor]}", "actor-direct")
        await conn.set(f"session:{purged[target]}", "target-purge")
        await conn.set(f"session:{purged[actor]}", "actor-purge")
        await conn.set(f"session:{untouched}", "other-user")
        await conn.set(f"user:impersonation:{untouched}", "other-user")

        target_user = SimpleNamespace(user_id=target, username=None)
        actor_user = SimpleNamespace(user_id=actor, username=None)
        assert await revoker.revoke_user(None, target_user) == 2
        assert await revoker.revoke_user(None, actor_user) == 2

        assert await conn.get(f"session:{direct[target]}") is None
        assert await conn.get(f"session:{direct[actor]}") is None
        assert await conn.get(f"session:{purged[target]}") is None
        assert await conn.get(f"session:{purged[actor]}") is None
        assert await conn.get(f"session:{untouched}") == "other-user"
        assert await conn.get(f"user:impersonation:{untouched}") == "other-user"
        assert await conn.get(f"session:{target_login['session_id']}") is not None
        assert await conn.get(f"session:{actor_login['session_id']}") is not None
        assert await conn.smembers(keys[0]) == set()
        assert await conn.smembers(keys[1]) == set()

        await conn.sadd(keys[0], purged[target])
        await conn.sadd(keys[1], purged[actor])
        await conn.set(f"session:{purged[target]}", "target-purge")
        await conn.set(f"session:{purged[actor]}", "actor-purge")
        failures = []
        counts = await revoker.purge_user_sessions(request, [target, actor], failures)
        assert failures == []
        assert counts[target]["session"] == 2
        assert counts[actor]["session"] == 2
        assert await conn.get(f"session:{purged[target]}") is None
        assert await conn.get(f"session:{purged[actor]}") is None
        assert await conn.get(f"session:{target_login['session_id']}") is None
        assert await conn.get(f"session:{actor_login['session_id']}") is None
    finally:
        await conn.delete(
            *keys,
            f"session:{direct[target]}",
            f"session:{direct[actor]}",
            f"session:{purged[target]}",
            f"session:{purged[actor]}",
            f"session:{untouched}",
            f"user:impersonation:{untouched}",
        )


@pytest.mark.asyncio
async def test_revoke_impersonations_failure_is_reported(live, monkeypatch):
    """A failed index read is reported and leaves the index for retry, including strict mode."""
    user_id = (await _login(live, _NORMALUSER, "NormalP@ss1234"))["user_id"]
    conn = await _session_redis(live)
    revoker = SessionRevoker(conn.connection_pool)
    key = f"auth:impersonation:{user_id}"
    sid = "impersonation-failure"

    async def failing_smembers(self, name):
        if name == key:
            raise ConnectionError("session Redis unavailable")
        return await original_smembers(self, name)

    original_smembers = aioredis.Redis.smembers
    monkeypatch.setattr(aioredis.Redis, "smembers", failing_smembers)
    try:
        await conn.sadd(key, sid)
        failures = []
        assert await revoker.revoke_impersonations(None, user_id, failures) == 0
        assert failures == ["session_delete"]
        assert await original_smembers(conn, key) == {sid}

        revoker._mark_refresh_epoch = AsyncMock()
        revoker._revoke_jtis = AsyncMock(return_value=0)
        with pytest.raises(RevocationError, match="session_delete"):
            await revoker.revoke_user(None, SimpleNamespace(user_id=user_id, username="failure"), strict=True)
        assert await original_smembers(conn, key) == {sid}
    finally:
        await conn.delete(key, f"session:{sid}")


@pytest.mark.asyncio
async def test_revoke_impersonations_selectors():
    """Selector and borrowed-connection validation happens before any store access."""
    revoker = SessionRevoker(None)
    request = SimpleNamespace(app={})
    for kwargs in ({}, {"user_id": 1, "impersonation_id": "x"}, {"user_id": 1, "conn": object()}):
        with pytest.raises(ValueError):
            await revoker.revoke_impersonations(request, **kwargs)


@pytest.mark.asyncio
async def test_missing_authdb_is_a_failure(monkeypatch):
    """A request application without authdb reports a record-store failure to strict callers."""
    revoker = SessionRevoker(None)
    request = SimpleNamespace(app={})
    failures = []
    await revoker.revoke_impersonations(request, 7, failures)
    assert "impersonation_records" in failures

    revoker._mark_refresh_epoch = AsyncMock()
    revoker._revoke_jtis = AsyncMock(return_value=0)
    with pytest.raises(RevocationError, match="impersonation_records"):
        await revoker.revoke_user(request, SimpleNamespace(user_id=7, username=None), strict=True)


@pytest.mark.asyncio
async def test_revocation_ends_records(live, monkeypatch):
    """User-wide revocation ends rows for both actor and target and attributes the request actor."""
    app = live.server.app
    actor = (await _login(live, _SUPERUSER, "SuperP@ss1234"))["user_id"]
    target = (await _login(live, _NORMALUSER, "NormalP@ss1234"))["user_id"]
    created = []
    try:
        open_started = await impersonation.open_impersonation(
            app, kind="troctoken", actor_id=actor, target_id=target, ttl=3600
        )
        open_only = await impersonation.open_impersonation(
            app, kind="troctoken", actor_id=target, target_id=actor, ttl=3600
        )
        created.extend((open_started, open_only))
        from datetime import datetime, timedelta, timezone

        await impersonation.start_impersonation(
            app,
            open_started,
            deadline=datetime.now(timezone.utc) + timedelta(minutes=30),
            user={"user_id": target, "username": _NORMALUSER},
        )

        request = make_mocked_request("POST", "/", app=app)
        request["authenticated"] = True
        request.user = SimpleNamespace(user_id=actor)
        revoker = SessionRevoker((await _session_redis(live)).connection_pool)
        first = await revoker.revoke_user(
            request,
            SimpleNamespace(user_id=target, username=None),
        )
        assert isinstance(first, int)

        ended_started = await impersonation.get_impersonation(app, str(open_started.id))
        ended_open = await impersonation.get_impersonation(app, str(open_only.id))
        assert ended_started.ended_at is not None
        assert ended_started.end_reason == "revoked"
        assert ended_started.ended_by == actor
        assert ended_open.ended_at is not None
        assert ended_open.end_reason == "revoked"

        second = await revoker.revoke_user(
            request,
            SimpleNamespace(user_id=target, username=None),
        )
        assert isinstance(second, int)

        pending = []
        published = AsyncMock()
        monkeypatch.setattr(impersonation, "publish_ended", published)
        borrowed = await impersonation.open_impersonation(
            app, kind="troctoken", actor_id=actor, target_id=target, ttl=3600
        )
        created.append(borrowed)
        async with await app["authdb"].acquire() as conn:
            await revoker.revoke_impersonations(
                request,
                target,
                conn=conn,
                pending_ends=pending,
            )
        assert [row.id for row in pending] == [borrowed.id]
        published.assert_not_called()
    finally:
        if created:
            ids = [str(row.id) for row in created]
            await app["authdb"].execute("DELETE FROM auth.impersonations WHERE id = ANY($1::uuid[])", ids)


@pytest.mark.asyncio
async def test_revoke_one_impersonation(live, monkeypatch):
    """The id selector removes one matching ticket session and converges after Redis failure."""
    app = live.server.app
    actor = (await _login(live, _SUPERUSER, "SuperP@ss1234"))["user_id"]
    target = (await _login(live, _NORMALUSER, "NormalP@ss1234"))["user_id"]
    conn = await _session_redis(live)
    rows = []
    sids = ("impersonation-selector-one", "impersonation-selector-two")
    undecodable = "impersonation-selector-undecodable"
    ordinary = "impersonation-selector-ordinary"
    owner_keys = [f"auth:impersonation:{actor}", f"auth:impersonation:{target}"]
    try:
        first = await impersonation.open_impersonation(
            app, kind="troctoken", actor_id=actor, target_id=target, ttl=3600
        )
        second = await impersonation.open_impersonation(
            app, kind="troctoken", actor_id=actor, target_id=target, ttl=3600
        )
        rows.extend((first, second))
        from datetime import datetime, timedelta, timezone

        for row in rows:
            await impersonation.start_impersonation(
                app,
                row,
                deadline=datetime.now(timezone.utc) + timedelta(minutes=30),
                user={"user_id": target, "username": _NORMALUSER},
            )
        for owner_key in owner_keys:
            await conn.sadd(owner_key, *sids, undecodable)
        await conn.set(
            f"session:{sids[0]}",
            json.dumps({SESSION_KEY: f"impersonation:{sids[0]}", "impersonation_id": str(first.id)}),
        )
        await conn.set(
            f"session:{sids[1]}",
            json.dumps({SESSION_KEY: f"impersonation:{sids[1]}", "impersonation_id": str(second.id)}),
        )
        await conn.set(f"session:{undecodable}", b"not-json")
        await conn.set(f"session:{ordinary}", b"ordinary")
        await conn.set(f"user:impersonation:{sids[0]}", sids[0])
        await conn.set(f"user:impersonation:{sids[1]}", sids[1])
        for owner_key in owner_keys:
            await conn.sadd(owner_key, ordinary)

        request = make_mocked_request("DELETE", "/", app=app)
        revoker = SessionRevoker(conn.connection_pool)
        failing_execute = aioredis.Redis.execute_command
        failed = True

        async def fail_first_scan(redis, command, *args, **kwargs):
            nonlocal failed
            if failed and command == "SSCAN":
                failed = False
                raise ConnectionError("session Redis unavailable")
            return await failing_execute(redis, command, *args, **kwargs)

        monkeypatch.setattr(aioredis.Redis, "execute_command", fail_first_scan)
        failures = []
        assert (
            await revoker.revoke_impersonations(
                request,
                impersonation_id=str(first.id),
                failures=failures,
            )
            == 0
        )
        assert failures == ["session_delete"]
        assert await conn.get(f"session:{sids[0]}") is not None

        monkeypatch.setattr(aioredis.Redis, "execute_command", failing_execute)
        failures = []
        assert (
            await revoker.revoke_impersonations(
                request,
                impersonation_id=str(first.id),
                failures=failures,
            )
            == 1
        )
        # The undecodable candidates are incomplete cleanup: reported, and kept for a retry.
        assert failures == ["session_delete"]
        assert await conn.get(f"session:{sids[0]}") is None
        assert await conn.get(f"session:{sids[1]}") is not None
        assert await conn.get(f"session:{undecodable}") is not None
        assert await conn.get(f"session:{ordinary}") is not None
        assert not await conn.sismember(owner_keys[0], sids[0])
        assert not await conn.sismember(owner_keys[1], sids[0])
        assert await conn.sismember(owner_keys[0], sids[1])
        assert await conn.sismember(owner_keys[0], undecodable)
        assert await conn.sismember(owner_keys[1], undecodable)
        assert (
            await revoker.revoke_impersonations(
                request,
                impersonation_id="00000000-0000-0000-0000-000000000000",
            )
            == 0
        )
    finally:
        await conn.delete(
            *owner_keys,
            *(f"session:{sid}" for sid in (*sids, undecodable, ordinary)),
            *(f"user:impersonation:{sid}" for sid in sids),
        )
        if rows:
            await app["authdb"].execute(
                "DELETE FROM auth.impersonations WHERE id = ANY($1::uuid[])",
                [str(row.id) for row in rows],
            )
