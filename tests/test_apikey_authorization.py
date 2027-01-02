"""FEAT-138 — API keys authorize single requests and never open a session."""

import asyncio
import contextlib
import json
import warnings
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio
from aiohttp import DummyCookieJar, web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request

from navigator_auth import AuthHandler
from navigator_auth.abac.context import EvalContext, snapshot_request_credentials
from navigator_auth.abac.guardian import Guardian
from navigator_auth.abac.networks import SOURCE_NETWORKS
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies.evaluator import PolicyEvaluator
from navigator_auth.abac.policies.resource_policy import ResourcePolicy
from navigator_auth.abac.policies.resources import ResourceType
from navigator_auth.authorizations import SubnetAuthzHandler
from navigator_auth.backends import abstract
from navigator_auth.backends.api import _APIKEY_ROW, BEARER_CHALLENGE_KEY, APIKeyAuth
from navigator_auth.conf import (
    AUTH_API_KEY_IDENTITY_KEY,
    AUTH_MECHANISM_APIKEY,
    AUTH_MECHANISM_BEARER,
    AUTH_MECHANISM_KEY,
    AUTH_SESSION_OBJECT,
)
from navigator_auth.decorators import allow_apikeys, apikey_required
from navigator_auth.exceptions import AuthExpired, FailedAuth, InvalidAuth, UserNotFound
from navigator_auth.handlers.apikeys import APIKeyHandler
from navigator_auth.libs.cipher import Cipher

pytestmark = pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning")

SECRET = "0123456789abcdef0123456789abcdef"
DEVICE = "11111111-2222-3333-4444-555555555555"


def make_key(user_id: int = 7, device_id: str = DEVICE) -> str:
    """Encode a key as the platform does; a Cipher instance encodes only once."""
    return Cipher(SECRET, type="AES").encode(json.dumps({"user_id": user_id, "device_id": device_id}))


@pytest.fixture
def api_key_row() -> dict:
    """A live auth.api_keys row."""
    return {
        "user_id": 7,
        "name": "ci",
        "device_id": DEVICE,
        "duration_days": 180,
        "expires_at": datetime.now(timezone.utc) + timedelta(days=180),
        "expired": False,
    }


@pytest.fixture
def expired_api_key_row(api_key_row) -> dict:
    """The same row, past its expiration."""
    return {**api_key_row, "expires_at": datetime.now(timezone.utc) - timedelta(days=1), "expired": True}


@pytest.fixture(autouse=True)
def no_session(monkeypatch) -> AsyncMock:
    """Fail loudly if the backend creates a session."""
    new_session = AsyncMock(side_effect=AssertionError("session created"))
    monkeypatch.setattr(abstract, "new_session", new_session)
    return new_session


def make_backend(user: dict | None = None) -> APIKeyAuth:
    """APIKeyAuth without application wiring."""
    backend = object.__new__(APIKeyAuth)
    backend.logger = MagicMock()
    backend.cipher = Cipher(SECRET, type="AES")
    backend.scheme = "Bearer"
    backend.user_property = "user"
    backend._idp = MagicMock()
    backend._auditlog = None
    backend._proxies = set()
    backend._lookups = set()
    record = user or {
        "user_id": 7,
        "username": "jdoe",
        "first_name": "John",
        "last_name": "Doe",
        "email": "jdoe@example.com",
        "is_active": True,
        "is_superuser": False,
    }
    backend._user_attributes = [lambda: lambda user, userdata: ("groups", ["developers"])]
    backend.validate_user = AsyncMock(return_value=record)
    backend.remember = AsyncMock()
    return backend


def make_request(row, *, handler, headers=None, path="/resource", remote="127.0.0.1") -> web.Request:
    """A request whose app["authdb"] yields a connection with fetch_one -> row (or raising row)."""
    if isinstance(row, Exception):
        fetch_one = AsyncMock(side_effect=row)
    else:
        fetch_one = AsyncMock(return_value=row)
    context = MagicMock()
    context.__aenter__ = AsyncMock(return_value=SimpleNamespace(fetch_one=fetch_one))
    context.__aexit__ = AsyncMock(return_value=False)
    app = web.Application()
    app["authdb"] = SimpleNamespace(acquire=AsyncMock(return_value=context), fetch_one=fetch_one)
    app["abac"] = SimpleNamespace(_auditlog=SimpleNamespace(log=AsyncMock()))
    transport = MagicMock()
    transport.get_extra_info.side_effect = (
        lambda name, default=None: (remote, 0) if name == "peername" else default
    )
    request = make_mocked_request(
        "GET",
        path,
        headers=headers or {},
        app=app,
        transport=transport,
    )
    # make_mocked_request builds its own match_info with a mock route; give that route the handler under test.
    request.match_info._route = MagicMock(handler=handler)
    return request


def plain_handler() -> AsyncMock:
    """A route that did not opt in."""
    handler = AsyncMock(return_value=web.Response())
    handler.__allow_apikeys__ = False
    return handler


def marked_handler() -> AsyncMock:
    """A route opened to API keys."""
    return allow_apikeys(AsyncMock(return_value=web.Response()))


def body(error: web.HTTPException) -> dict:
    """JSON body of a refusal."""
    return json.loads(error.text)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "headers, path",
    [({"X-API-KEY": make_key()}, "/api/v1/login"), (None, f"/api/v1/login?apikey={make_key()}")],
)
async def test_authenticate_refuses_api_key(api_key_row, headers, path, no_session):
    backend = make_backend()
    request = make_request(api_key_row, handler=marked_handler(), headers=headers, path=path)
    with pytest.raises(InvalidAuth) as caught:
        await backend.authenticate(request)
    assert (caught.value.status, caught.value.code) == (403, "apikey_login_disabled")
    backend.remember.assert_not_awaited()
    no_session.assert_not_awaited()


@pytest.mark.asyncio
async def test_authorize_valid_key_no_session(api_key_row, no_session):
    backend = make_backend()
    key = make_key()
    request = make_request(api_key_row, handler=marked_handler(), headers={"X-API-KEY": key})
    userdata = await backend.authorize(request)
    session_data = userdata[AUTH_SESSION_OBJECT]
    assert userdata["user_id"] == 7
    assert userdata["auth_method"] == "apikey"
    assert userdata[backend.session_key_property] == DEVICE
    assert session_data["apikey_name"] == "ci"
    assert session_data["device_id"] == DEVICE
    assert session_data["duration_days"] == 180
    assert session_data["expires_at"] == api_key_row["expires_at"]
    assert session_data.get("name") != "ci"
    assert key not in str(userdata)
    backend.remember.assert_not_awaited()
    no_session.assert_not_awaited()


@pytest.mark.asyncio
async def test_authorize_without_key_returns_none(api_key_row):
    request = make_request(api_key_row, handler=marked_handler())
    assert await make_backend().authorize(request) is None


@pytest.mark.asyncio
async def test_authorize_expired_key(expired_api_key_row):
    backend = make_backend()
    request = make_request(expired_api_key_row, handler=marked_handler(), headers={"X-API-KEY": make_key()})
    with pytest.raises(AuthExpired) as caught:
        await backend.authorize(request)
    assert (caught.value.status, caught.value.code, caught.value.message) == (401, "apikey_expired", "API Key expired")
    backend.validate_user.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("key", [make_key(), "not-a-key", make_key(device_id="nope")])
async def test_authorize_revoked_or_unknown_key(key):
    request = make_request(None, handler=marked_handler(), headers={"X-API-KEY": key})
    with pytest.raises(InvalidAuth) as caught:
        await make_backend().authorize(request)
    assert (caught.value.status, caught.value.code) == (401, "apikey_invalid")


@pytest.mark.asyncio
@pytest.mark.parametrize("failing", ["key", "user"])
async def test_authorize_db_error_fails_closed(api_key_row, failing):
    backend = make_backend()
    row = api_key_row
    if failing == "key":
        row = RuntimeError("private-detail")
    else:
        backend.validate_user = AsyncMock(side_effect=RuntimeError("private-detail"))
    request = make_request(row, handler=marked_handler(), headers={"X-API-KEY": make_key()})
    with pytest.raises(web.HTTPServiceUnavailable) as caught:
        await backend.authorize(request)
    assert "private-detail" not in caught.value.text


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", [UserNotFound(), None, {"user_id": 7, "is_active": False}])
async def test_authorize_disabled_or_missing_user(api_key_row, outcome):
    backend = make_backend()
    if isinstance(outcome, Exception):
        backend.validate_user = AsyncMock(side_effect=outcome)
    else:
        backend.validate_user = AsyncMock(return_value=outcome)
    request = make_request(api_key_row, handler=marked_handler(), headers={"X-API-KEY": make_key()})
    with pytest.raises(FailedAuth) as caught:
        await backend.authorize(request)
    assert (caught.value.status, caught.value.code) == (403, "user_disabled")


@pytest.mark.asyncio
@pytest.mark.parametrize("extra", [{}, {"Cookie": "session=abc", "Authorization": "Bearer token"}])
async def test_middleware_denies_unmarked_route(api_key_row, extra):
    handler = plain_handler()
    request = make_request(api_key_row, handler=handler, headers={"X-API-KEY": make_key(), **extra})
    with pytest.raises(web.HTTPForbidden) as caught:
        await make_backend().auth_middleware(request, handler)
    assert body(caught.value)["code"] == "apikey_not_allowed"
    assert request[_APIKEY_ROW]["user_id"] == 7
    request.app["authdb"].fetch_one.assert_not_awaited()
    handler.assert_not_awaited()


@pytest.mark.asyncio
async def test_middleware_marked_route(api_key_row, no_session):
    handler = marked_handler()
    request = make_request(api_key_row, handler=handler, path=f"/resource?apikey={make_key()}&q=1")
    response = await make_backend().auth_middleware(request, handler)
    assert response.status == 200
    served = handler.await_args.args[0]
    assert dict(served.query) == {"q": "1"}
    assert served["authenticated"] is True
    assert served[AUTH_MECHANISM_KEY] == AUTH_MECHANISM_APIKEY
    assert served["userdata"]["auth_method"] == "apikey"
    assert served.user.is_authenticated is True
    assert served.user.username == "jdoe"
    assert [group.group for group in served.user.groups] == ["developers"]
    assert served.user.superuser is False
    no_session.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("remote,allowed", [("192.0.2.5", True), ("198.51.100.10", False)])
async def test_header_key_network_policy(api_key_row, remote, allowed):
    """Evaluate the actual key owner's groups after APIKeyAuth consumes the header."""
    handler = marked_handler()
    request = make_request(api_key_row, handler=handler, headers={"X-API-KEY": make_key()}, remote=remote)
    request.app[SOURCE_NETWORKS] = {"powerbi": SubnetAuthzHandler(allowed=["192.0.2.0/24"], proxies=[])}
    backend = make_backend()
    backend._user_attributes = [lambda: lambda user, userdata: ("groups", ["powerbi_users"])]
    await backend.auth_middleware(request, handler)
    served = handler.await_args.args[0]
    data = served["userdata"]
    ctx = EvalContext(served, served.user, data[AUTH_SESSION_OBJECT], data)
    evaluator = PolicyEvaluator()
    evaluator.load_policies(
        [
            ResourcePolicy(
                name="report",
                resources=["slug:report"],
                actions=["slug:execute"],
                subjects={"groups": ["powerbi_users"], "auth_methods": ["apikey"]},
                environment={"source_networks": ["powerbi"]},
            )
        ]
    )
    assert evaluator.check_access(ctx, ResourceType.SLUG, "report", "slug:execute").allowed is allowed


@pytest.mark.asyncio
async def test_middleware_expired_key_refused(expired_api_key_row):
    handler = marked_handler()
    request = make_request(expired_api_key_row, handler=handler, headers={"X-API-KEY": make_key()})
    with pytest.raises(web.HTTPUnauthorized) as caught:
        await make_backend().auth_middleware(request, handler)
    assert body(caught.value) == {"reason": "API Key expired", "code": "apikey_expired"}
    handler.assert_not_awaited()


@pytest.mark.asyncio
async def test_bearer_oauth_token_still_declined(api_key_row, no_session):
    handler = plain_handler()
    backend = make_backend()
    backend._idp.decode_token = MagicMock(return_value=(None, {"user_id": 7, "jti": "abc"}))
    request = make_request(None, handler=handler, headers={"Authorization": "Bearer token"})
    assert await backend.authenticate(request) is None
    assert await backend.check_credentials(request) is False
    assert request[BEARER_CHALLENGE_KEY] is True
    response = await backend.auth_middleware(request, handler)
    assert response.status == 200
    assert request.get("authenticated", False) is False
    no_session.assert_not_awaited()


@pytest.mark.asyncio
async def test_device_jwt_refused_by_backend(api_key_row, no_session):
    handler = marked_handler()
    backend = make_backend()
    payload = {"user_id": 7, "device_id": DEVICE}
    backend._idp.decode_token = MagicMock(side_effect=lambda token: (None, dict(payload)))
    request = make_request(api_key_row, handler=handler, headers={"Authorization": "Bearer token"})
    with pytest.raises(InvalidAuth) as caught:
        await backend.authenticate(request)
    assert (caught.value.status, caught.value.code) == (401, "device_token_disabled")
    with pytest.raises(web.HTTPUnauthorized) as refused:
        await backend.auth_middleware(request, handler)
    assert body(refused.value)["code"] == "device_token_disabled"
    handler.assert_not_awaited()
    no_session.assert_not_awaited()


@pytest.mark.asyncio
async def test_usage_record_fields(api_key_row, expired_api_key_row):
    """One record per request, for every outcome, with every field and without the key or the query."""
    allowed_row = {**api_key_row, "name": "ci key"}
    cases = [
        ("allowed", 202, allowed_row, marked_handler(), make_backend(), "ci_key"),
        ("not_allowed", 403, api_key_row, plain_handler(), make_backend(), ""),
        ("invalid", 401, None, marked_handler(), make_backend(), ""),
        ("invalid", 503, RuntimeError("private-detail"), marked_handler(), make_backend(), ""),
        ("expired", 401, expired_api_key_row, marked_handler(), make_backend(), "ci"),
        (
            "user_disabled",
            403,
            api_key_row,
            marked_handler(),
            make_backend({"user_id": 7, "is_active": False}),
            "ci",
        ),
    ]
    cases[0][3].return_value = web.Response(status=202)
    key = make_key()

    for expected_outcome, expected_status, row, handler, backend, key_name in cases:
        backend._remote_host = AsyncMock(return_value="client.example")
        request = make_request(
            row,
            handler=handler,
            headers={
                "Host": "api.example",
                "X-Forwarded-For": "198.51.100.3",
                "User-Agent": "test agent",
            },
            path=f"/resource?apikey={key}&visible=1",
        )
        audit = request.app["abac"]._auditlog.log

        if expected_outcome == "allowed":
            response = await backend.auth_middleware(request, handler)
            assert response.status == expected_status
        else:
            with pytest.raises(web.HTTPException) as caught:
                await backend.auth_middleware(request, handler)
            assert caught.value.status == expected_status

        audit.assert_awaited_once()
        answer, decision, user = audit.await_args.args
        parts = answer.response.split()
        fields = dict(part.split("=", 1) for part in parts[1:])
        assert parts[0] == "apikey_usage"
        assert list(fields) == [
            "outcome",
            "status",
            "transport",
            "user_id",
            "device_id",
            "key_name",
            "method",
            "path",
            "host",
            "client_ip",
            "remote_host",
            "peer",
            "forwarded_for",
            "user_agent",
        ]
        assert fields == {
            "outcome": expected_outcome,
            "status": str(expected_status),
            "transport": "query",
            "user_id": "7",
            "device_id": DEVICE,
            "key_name": key_name,
            "method": "GET",
            "path": "/resource",
            "host": "api.example",
            "client_ip": "127.0.0.1",
            "remote_host": "client.example",
            "peer": "127.0.0.1",
            "forwarded_for": "198.51.100.3",
            "user_agent": "test_agent",
        }
        assert answer.rule == "apikey_usage"
        assert answer.actions == ["apikey:use"]
        assert answer.effect.name == ("ALLOW" if expected_outcome == "allowed" else "DENY")
        assert decision == ("ALLOW" if expected_outcome == "allowed" else "DENY")
        assert user.id == 7
        assert key not in answer.response
        assert "visible=1" not in answer.response
        assert "private-detail" not in answer.response


@pytest.mark.asyncio
async def test_usage_record_never_raises(api_key_row):
    """A failing AuditLog.log leaves the response unchanged."""
    handler = marked_handler()
    handler.return_value = web.Response(status=207)
    backend = make_backend()
    backend._remote_host = AsyncMock(return_value="")
    key = make_key()
    request = make_request(
        api_key_row,
        handler=handler,
        path=f"/resource?apikey={key}",
    )
    audit = request.app["abac"]._auditlog.log
    audit.side_effect = RuntimeError("private-detail")

    response = await backend.auth_middleware(request, handler)

    assert response.status == 207
    audit.assert_awaited_once()
    usage_warnings = [
        call.args[0]
        for call in backend.logger.warning.call_args_list
        if call.args[0].startswith("API Key Auth: usage record failed:")
    ]
    assert usage_warnings == ["API Key Auth: usage record failed: RuntimeError"]
    assert key not in usage_warnings[0]
    assert "private-detail" not in usage_warnings[0]


@pytest.mark.asyncio
async def test_remote_host_lookup(monkeypatch):
    """Resolved, timed out, failing and unsafe names."""
    backend = make_backend()
    loop = asyncio.get_running_loop()
    lookup = AsyncMock(return_value=("client.example", "0"))
    monkeypatch.setattr(loop, "getnameinfo", lookup)

    assert await backend._remote_host("198.51.100.3") == "client.example"
    lookup.return_value = ("unsafe\r\n host!.example", "0")
    assert await backend._remote_host("198.51.100.3") == "unsafehost.example"
    lookup.return_value = ("198.51.100.3", "0")
    assert await backend._remote_host("198.51.100.3") == ""
    lookup.side_effect = OSError("private-detail")
    assert await backend._remote_host("198.51.100.3") == ""

    async def never_resolves(*args):
        await asyncio.sleep(1)

    monkeypatch.setattr(loop, "getnameinfo", never_resolves)
    assert await backend._remote_host("198.51.100.3") == ""
    assert await backend._remote_host(None) == ""


# ---------------------------------------------------------------------------
# Integration: the middlewares, the login route and the endpoint together
# ---------------------------------------------------------------------------

#: auth.api_keys columns in the order the endpoint passes them to its INSERT.
_KEY_COLUMNS = (
    "device_id",
    "user_id",
    "name",
    "issuer",
    "token",
    "api_key",
    "created_at",
    "updated_at",
    "created_by",
    "revoked",
    "duration_days",
    "expires_at",
    "jti",
)
#: The RETURNING list of the endpoint: every column except the credentials.
_RETURNED_COLUMNS = tuple(column for column in _KEY_COLUMNS if column not in ("token", "api_key", "jti"))
_OWNER_USER_ID = 7
_OWNER_RECORD = {
    "user_id": _OWNER_USER_ID,
    "username": "jdoe",
    "first_name": "John",
    "last_name": "Doe",
    "email": "jdoe@example.com",
    "is_active": True,
    "is_superuser": False,
}


class _FakeConnection:
    """Async context manager returned by ``FakeKeyStore.acquire`` (yields the store)."""

    def __init__(self, store: "FakeKeyStore") -> None:
        self._store = store

    async def __aenter__(self) -> "FakeKeyStore":
        return self._store

    async def __aexit__(self, *exc_info: object) -> bool:
        return False


class FakeKeyStore:
    """In-memory auth.api_keys behind the asyncdb calls the feature makes."""

    def __init__(self) -> None:
        self.rows: dict[str, dict] = {}

    async def acquire(self) -> _FakeConnection:
        """Return an async context manager yielding the store, as ``await pool.acquire()`` does."""
        return _FakeConnection(self)

    async def execute(self, sql: str, *args: object) -> None:
        """Accept DDL and statements that have no effect on the fake."""
        return None

    async def fetchval(self, sql: str, *args: object) -> None:
        """No optional table exists, so every ``to_regclass`` probe is NULL."""
        return None

    async def fetch_all(self, sql: str, *args: object) -> list[dict]:
        """Return the keys of one owner, as the listing query does."""
        if "FROM auth.api_keys" in sql and "WHERE user_id = $1" in sql:
            return [self._public(row) for row in self.rows.values() if row["user_id"] == args[0]]
        return []

    async def fetch_one(self, sql: str, *args: object) -> dict | None:
        """Dispatch the single-row statements of ``APIKeyAuth`` and ``APIKeyHandler``."""
        if sql.startswith("INSERT INTO auth.api_keys"):
            row = dict(zip(_KEY_COLUMNS, args))
            self.rows[str(row["device_id"])] = row
            return self._public(row)
        if sql.startswith("UPDATE auth.api_keys SET revoked = TRUE"):
            device_id, owner = args
            row = self.rows.get(str(device_id))
            if row is None or row["user_id"] != owner:
                return None
            row["revoked"] = True
            return self._public(row)
        if "revoked = FALSE" in sql:
            # The lookup of APIKeyAuth._load_key_row: a live row of (user_id, device_id) only.
            user_id, device_id = args
            row = self.rows.get(str(device_id))
            if row is None or row["revoked"] or row["user_id"] != user_id:
                return None
            return {
                "user_id": row["user_id"],
                "name": row["name"],
                "device_id": row["device_id"],
                "duration_days": row["duration_days"],
                "expires_at": row["expires_at"],
                "expired": row["expires_at"] <= datetime.now(timezone.utc),
                "api_key": row["api_key"],
                "jti": row.get("jti"),
            }
        if "WHERE device_id = $1" in sql:
            row = self.rows.get(str(args[0]))
            return self._public(row) if row else None
        return None

    @staticmethod
    def _public(row: dict) -> dict:
        """Return the RETURNING columns of a row."""
        return {column: row[column] for column in _RETURNED_COLUMNS}


class _OwnerSession(dict):
    """Session of the key owner: the guard reads ``session["session"]``."""

    def decode(self, key: str) -> None:
        """No rehydrated user object is needed by the endpoint."""
        return None


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def apikey_app():
    """AuthHandler with APIKeyAuth, one marked route, one unmarked route and the fake store.

    An explicit test cookie authenticates the owner for key creation and revocation. Requests
    without it still exercise the real first-party guard. ``app["authdb"]`` is the fake store and
    is set before startup. The key secret is ``SECRET`` on both sides of the codec.
    """

    store = FakeKeyStore()

    async def marked(request: web.Request) -> web.Response:
        return web.json_response({"user": request.user.username, "mechanism": request.get(AUTH_MECHANISM_KEY)})

    async def plain(request: web.Request) -> web.Response:
        return web.json_response({"served": True})

    @web.middleware
    async def owner_session(request, handler):
        if request.cookies.get("test_session") == "owner":
            request["authenticated"] = True
            request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_BEARER  # not a cookie session: no CSRF token is due
        return await handler(request)

    app = web.Application()
    app["authdb"] = store
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        auth = AuthHandler(secure_cookies=False, enable_authdb=False, backends=("navigator_auth.backends.APIKeyAuth",))
        auth.setup(app)
    # Before the auth middleware, which refuses a request that carries no identity.
    app.middlewares.insert(app.middlewares.index(auth.auth_middleware), owner_session)
    app.router.add_get("/apikey/marked", allow_apikeys(marked))
    app.router.add_get("/apikey/plain", plain)
    app.router.add_view(r"/api/v1/api_keys/{id:.*}", APIKeyHandler)
    app.router.add_view(r"/api/v1/api_keys{meta:\:?.*}", APIKeyHandler)

    client = TestClient(TestServer(app), cookie_jar=DummyCookieJar())
    # The setting itself is patched: the endpoint and the backend must read the same one.
    device_secret = patch("navigator_auth.conf.AUTH_DEVICE_API_KEY", SECRET)
    with device_secret, warnings.catch_warnings():
        warnings.simplefilter("ignore")
        await client.start_server()
    backend = auth.backends["APIKeyAuth"]
    backend.validate_user = AsyncMock(return_value=_OWNER_RECORD)
    owner = _OwnerSession({AUTH_SESSION_OBJECT: {"user_id": _OWNER_USER_ID, "username": "jdoe", "groups": ["developers"]}})
    try:
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch("navigator_auth.handlers.guards.get_session", new=AsyncMock(return_value=owner)))
            stack.enter_context(patch("navigator_auth.handlers.model.get_session", new=AsyncMock(return_value=owner)))
            stack.enter_context(patch("navigator_auth.decorators.get_session", new=AsyncMock(return_value=owner)))
            stack.enter_context(device_secret)
            yield client, auth, store
    finally:
        await client.close()


async def _create_key(client: TestClient, name: str) -> dict:
    """Create a key for the owner through the endpoint; the response carries ``api_key`` once."""
    resp = await client.post("/api/v1/api_keys", json={"name": name}, cookies={"test_session": "owner"})
    assert resp.status == 201, await resp.text()
    return await resp.json()


@pytest.mark.asyncio(loop_scope="module")
async def test_anonymous_cannot_create_key(apikey_app):
    """The owner session double alone cannot authorize an anonymous request."""
    client, _, store = apikey_app
    rows_before = len(store.rows)
    resp = await client.post("/api/v1/api_keys", json={"name": "anonymous"})
    assert resp.status == 401
    assert len(store.rows) == rows_before


@pytest.mark.asyncio(loop_scope="module")
async def test_login_with_apikey_is_refused(apikey_app):
    """Each presentation of a key to the login route is refused by APIKeyAuth, which mints nothing."""
    client, auth, _ = apikey_app
    key = (await _create_key(client, "login"))["api_key"]
    backend = auth.backends["APIKeyAuth"]
    original = backend.authenticate
    refusals: list[str] = []

    async def recording(request: web.Request):
        try:
            return await original(request)
        except InvalidAuth as err:
            refusals.append(err.code)
            raise

    cases = [
        ({"X-API-KEY": key}, "/api/v1/login", "Access Denied"),
        ({}, f"/api/v1/login?apikey={key}", "Access Denied"),
        ({"X-Auth-Method": "APIKeyAuth", "X-API-KEY": key}, "/api/v1/login", "API Keys cannot be used to log in"),
    ]
    with (
        patch.object(backend, "authenticate", recording),
        patch.object(auth, "finalize_login", AsyncMock()) as finalize,
    ):
        for headers, path, reason in cases:
            refusals.clear()
            resp = await client.post(path, headers=headers)
            assert resp.status == 403
            assert (await resp.json())["reason"] == reason
            assert refusals == ["apikey_login_disabled"]
            assert "Set-Cookie" not in resp.headers
            assert not resp.cookies
    finalize.assert_not_awaited()


@pytest.mark.asyncio(loop_scope="module")
async def test_apikey_request_writes_no_session(apikey_app):
    """A key opens one marked request with no session created, loaded or cookied."""
    client, auth, _ = apikey_app
    key = (await _create_key(client, "marked"))["api_key"]
    storage = auth.session.storage
    new_session = AsyncMock(side_effect=AssertionError("session created"))
    load_session = AsyncMock(side_effect=AssertionError("session loaded"))
    with patch.object(storage, "new_session", new_session), patch.object(storage, "load_session", load_session):
        resp = await client.get("/apikey/marked", headers={"X-API-KEY": key})
    assert resp.status == 200
    assert await resp.json() == {"user": "jdoe", "mechanism": AUTH_MECHANISM_APIKEY}
    assert storage.cookie_name not in resp.cookies
    new_session.assert_not_awaited()
    load_session.assert_not_awaited()


@pytest.mark.asyncio(loop_scope="module")
async def test_revoked_key_refused_on_next_request(apikey_app):
    """A key revoked through the endpoint answers 401 apikey_invalid on the next request."""
    client, _, store = apikey_app
    created = await _create_key(client, "revoke")
    key = created["api_key"]
    resp = await client.get("/apikey/marked", headers={"X-API-KEY": key})
    assert resp.status == 200

    resp = await client.delete(f"/api/v1/api_keys/{created['device_id']}", cookies={"test_session": "owner"})
    assert resp.status == 200
    assert (await resp.json())["revoked"] is True
    assert store.rows[created["device_id"]]["revoked"] is True

    resp = await client.get("/apikey/marked", headers={"X-API-KEY": key})
    assert resp.status == 401
    body = await resp.json()
    assert body == {"reason": "API Key: Invalid Token", "code": "apikey_invalid"}


@pytest.mark.asyncio(loop_scope="module")
async def test_apikey_cannot_manage_keys(apikey_app):
    """A valid key on the key endpoint is refused as not allowed; no key row is written."""
    client, _, store = apikey_app
    key = (await _create_key(client, "manager"))["api_key"]
    rows_before = len(store.rows)
    for method, kwargs in (("GET", {}), ("POST", {"json": {"name": "by-key"}})):
        resp = await client.request(method, "/api/v1/api_keys", headers={"X-API-KEY": key}, **kwargs)
        assert resp.status == 403
        assert (await resp.json())["code"] == "apikey_not_allowed"
    assert len(store.rows) == rows_before


@pytest.mark.asyncio(loop_scope="module")
async def test_bearer_does_not_replace_apikey_identity(apikey_app):
    """A bearer token sent with a key is never read: the request stays the key owner's."""
    client, auth, _ = apikey_app
    key = (await _create_key(client, "with-bearer"))["api_key"]
    with patch.object(auth._idp, "get_payload", AsyncMock(return_value="token")) as bearer:
        resp = await client.get("/apikey/marked", headers={"X-API-KEY": key, "Authorization": "Bearer other"})
    assert resp.status == 200
    assert await resp.json() == {"user": "jdoe", "mechanism": AUTH_MECHANISM_APIKEY}
    bearer.assert_not_awaited()


@pytest.mark.asyncio
async def test_key_judged_after_another_backend_authenticated(api_key_row):
    """An earlier backend's `authenticated` does not let a key skip the opt-in check."""
    handler = plain_handler()
    request = make_request(api_key_row, handler=handler, headers={"X-API-KEY": make_key()})
    request["authenticated"] = True
    with pytest.raises(web.HTTPForbidden) as caught:
        await make_backend().auth_middleware(request, handler)
    assert body(caught.value)["code"] == "apikey_not_allowed"
    handler.assert_not_awaited()


@pytest.mark.asyncio
async def test_device_jwt_of_revoked_row_refused_by_backend(api_key_row):
    """The device JWT of a revoked key is refused like a live one: the lookup ignores `revoked`."""
    request = make_request(api_key_row, handler=plain_handler())
    backend = make_backend()
    backend._idp.decode_token.return_value = (None, {"user_id": 7, "device_id": DEVICE})
    with pytest.raises(InvalidAuth) as caught:
        await backend.get_token_info(request, "bearer", "jwt")
    assert caught.value.code == "device_token_disabled"
    assert "revoked = FALSE" not in request.app["authdb"].fetch_one.await_args.args[0]


@pytest.mark.asyncio
async def test_remote_host_lookups_are_bounded(monkeypatch):
    """Lookups that never finish keep their slot, so no more threads are taken."""
    calls = []

    async def hangs(sockaddr, flags=0):
        calls.append(sockaddr)
        await asyncio.Event().wait()

    monkeypatch.setattr(asyncio.get_running_loop(), "getnameinfo", hangs)
    backend = make_backend()
    results = await asyncio.gather(*(backend._remote_host(f"198.51.100.{i}") for i in range(10)))
    assert results == [""] * 10
    assert await backend._remote_host("198.51.100.99") == ""
    assert len(calls) == 4
    for task in list(backend._lookups):
        task.cancel()


@pytest.mark.asyncio
async def test_audit_log_built_at_startup_only(monkeypatch, api_key_row):
    """A failing AuditLog is tried once, at startup, and never inside a request."""
    from navigator_auth.abac import audit

    build = MagicMock(side_effect=OSError("no host name"))
    monkeypatch.setattr(audit, "AuditLog", build)
    backend = make_backend()
    backend._remote_host = AsyncMock(return_value="")
    await backend.on_startup(web.Application())
    request = make_request(api_key_row, handler=marked_handler())
    del request.app["abac"]
    await backend._record_usage(request, "allowed", None, 200)
    await backend._record_usage(request, "allowed", None, 200)
    build.assert_called_once()


@pytest.mark.asyncio
async def test_key_differing_from_stored_one_refused(api_key_row, no_session):
    """A key that decrypts to a live row but is not the issued one is invalid."""
    row = {**api_key_row, "api_key": make_key()}
    request = make_request(row, handler=marked_handler(), headers={"X-API-KEY": make_key()})
    with pytest.raises(InvalidAuth) as caught:
        await make_backend().authorize(request)
    assert caught.value.code == "apikey_invalid"


@pytest.mark.asyncio
async def test_stored_key_accepted(api_key_row, no_session):
    """The issued key is accepted when it matches the stored value."""
    key = make_key()
    row = {**api_key_row, "api_key": key}
    request = make_request(row, handler=marked_handler(), headers={"X-API-KEY": key})
    assert (await make_backend().authorize(request))["auth_method"] == "apikey"


@pytest.mark.asyncio
async def test_key_decoded_once_per_request(api_key_row, no_session):
    """An accepted request decrypts its key a single time."""
    handler = marked_handler()
    request = make_request(api_key_row, handler=handler, headers={"X-API-KEY": make_key()})
    backend = make_backend()
    backend._decode_key = MagicMock(wraps=backend._decode_key)
    assert (await backend.auth_middleware(request, handler)).status == 200
    backend._decode_key.assert_called_once()


@pytest.mark.asyncio
async def test_validated_key_context(api_key_row: dict, no_session: AsyncMock, monkeypatch: pytest.MonkeyPatch) -> None:
    """Trace verified evidence to both evaluators and refuse the next revoked request."""
    policy = ResourcePolicy(
        name="validated-key",
        resources=["uri:/resource"],
        actions=["uri:read"],
        subjects={"api_keys": [{"user_id": 7, "device_id": DEVICE}]},
    )
    audit = SimpleNamespace(log=AsyncMock())
    with patch("navigator_auth.abac.pdp.AuditLog", return_value=audit):
        pdp = PDP(storage=MagicMock())
    pdp.add_policy(policy)

    backend = make_backend()
    auth = AuthHandler(
        secure_cookies=False,
        enable_authdb=False,
        backends=(),
        authz_backends=(),
    )
    handler = marked_handler()
    request = make_request(
        dict(api_key_row),
        handler=handler,
        headers={"X-API-KEY": make_key(), "Authorization": "Bearer other"},
    )

    async def auth_chain(served: web.Request) -> web.StreamResponse:
        return await auth.auth_middleware(served, handler)

    with patch.object(auth._idp, "get_payload", AsyncMock()) as bearer:
        response = await backend.auth_middleware(request, auth_chain)
    assert response.status == 200
    bearer.assert_not_awaited()
    served = handler.await_args.args[0]
    session = served["userdata"]
    userinfo = session[AUTH_SESSION_OBJECT]
    expected_evidence = (AUTH_MECHANISM_APIKEY, (7, DEVICE))
    assert snapshot_request_credentials(served, served.user, userinfo) == expected_evidence
    ctx = EvalContext(served, served.user, userinfo, session)
    assert (ctx.auth_mechanism, ctx.api_key_identity) == expected_evidence
    assert ctx.userinfo == userinfo
    assert (ctx.auth_method, ctx.mfa) == (None, False)

    with patch.object(pdp.evaluator, "check_access", wraps=pdp.evaluator.check_access) as check_access:
        single = await pdp.authorize(served, session=session, user=served.user)
        guardian = Guardian(pdp)
        get_session = AsyncMock(return_value=None)
        monkeypatch.setattr("navigator_auth.abac.guardian.get_session", get_session)
        batch = await guardian.filter_resources(
            ["/resource"], served, resource_type=ResourceType.URI, action="uri:read"
        )
        assert bool(single.effect) is True
        assert batch.allowed == ["/resource"]
        assert batch.denied == []
        get_session.assert_awaited_once_with(served, new=False)
        assert check_access.call_count == 1

        revoked_handler = marked_handler()
        revoked = make_request(
            None,
            handler=revoked_handler,
            headers={"X-API-KEY": make_key(), "Authorization": "Bearer other"},
        )
        with pytest.raises(web.HTTPUnauthorized) as refusal:
            await backend.auth_middleware(revoked, auth_chain)
        assert body(refusal.value)["code"] == "apikey_invalid"
        assert AUTH_API_KEY_IDENTITY_KEY not in revoked
        revoked_handler.assert_not_awaited()
        assert check_access.call_count == 1

    refusal_cases = [
        ("invalid-decode", dict(api_key_row), "not-a-key", True, "default", 401),
        ("unknown", None, make_key(), True, "default", 401),
        ("stored-mismatch", {**api_key_row, "api_key": "different"}, make_key(), True, "default", 401),
        (
            "expired",
            {**api_key_row, "expired": True, "expires_at": datetime.now(timezone.utc) - timedelta(days=1)},
            make_key(),
            True,
            "default",
            401,
        ),
        ("missing-owner", dict(api_key_row), make_key(), True, None, 403),
        ("disabled-owner", dict(api_key_row), make_key(), True, {"user_id": 7, "is_active": False}, 403),
        ("lookup-failure", RuntimeError("private-detail"), make_key(), True, "default", 503),
        ("not-opted-in", dict(api_key_row), make_key(), False, "default", 403),
    ]
    for label, row, key, opted_in, owner, expected_status in refusal_cases:
        candidate_handler = marked_handler() if opted_in else plain_handler()
        candidate_backend = make_backend(owner if isinstance(owner, dict) else None)
        if owner is None:
            candidate_backend.validate_user = AsyncMock(return_value=None)
        candidate = make_request(row, handler=candidate_handler, headers={"X-API-KEY": key})
        with pytest.raises(web.HTTPException) as caught:
            await candidate_backend.auth_middleware(candidate, candidate_handler)
        assert caught.value.status == expected_status, label
        assert AUTH_API_KEY_IDENTITY_KEY not in candidate, label
        assert snapshot_request_credentials(candidate, None, {}) == (None, None), label
        candidate_handler.assert_not_awaited()

    missing_key = make_request(dict(api_key_row), handler=marked_handler())
    assert await make_backend().authorize(missing_key) is None
    assert AUTH_API_KEY_IDENTITY_KEY not in missing_key

    query_handler = marked_handler()
    query_request = make_request(dict(api_key_row), handler=query_handler, path=f"/resource?apikey={make_key()}")
    await make_backend().auth_middleware(query_request, query_handler)
    query_served = query_handler.await_args.args[0]
    assert query_served[AUTH_API_KEY_IDENTITY_KEY] == (7, DEVICE)
    assert not query_served.query

    decorated_handler = apikey_required()(AsyncMock(return_value=web.Response()))
    decorator_request = make_request(dict(api_key_row), handler=decorated_handler, headers={"X-API-KEY": make_key()})
    decorator_request.app["auth"] = SimpleNamespace(backends={"APIKeyAuth": make_backend()})
    await decorated_handler(decorator_request)
    assert decorator_request[AUTH_API_KEY_IDENTITY_KEY] == (7, DEVICE)
    assert snapshot_request_credentials(
        decorator_request,
        None,
        decorator_request["userdata"][AUTH_SESSION_OBJECT],
    ) == (None, None)

    fabricated = make_request(dict(api_key_row), handler=marked_handler())
    fabricated["authenticated"] = True
    fabricated[AUTH_MECHANISM_KEY] = "bearer"
    fabricated[AUTH_API_KEY_IDENTITY_KEY] = (7, DEVICE)
    fabricated[_APIKEY_ROW] = {"user_id": 7, "device_id": DEVICE, "name": "usage"}
    fabricated["userdata"] = {
        "auth_method": "apikey",
        AUTH_SESSION_OBJECT: {"user_id": 7, "username": "jdoe", "auth_method": "password"},
    }
    fabricated.user = SimpleNamespace(user_id=7, username="jdoe", is_authenticated=True)
    fabricated_userinfo = fabricated["userdata"][AUTH_SESSION_OBJECT]
    assert snapshot_request_credentials(fabricated, fabricated.user, fabricated_userinfo) == ("bearer", None)

    def key_rule_allows(candidate: web.Request, user: object, info: dict, state: dict) -> bool:
        candidate_ctx = EvalContext(candidate, user, info, state)
        return pdp.evaluator.check_access(candidate_ctx, ResourceType.URI, "/resource", "uri:read").allowed

    assert not key_rule_allows(
        decorator_request,
        None,
        decorator_request["userdata"][AUTH_SESSION_OBJECT],
        decorator_request["userdata"],
    )
    assert not key_rule_allows(fabricated, fabricated.user, fabricated_userinfo, fabricated["userdata"])

    owner_cases = [
        ({"user_id": "7"}, SimpleNamespace(user_id="7"), (7, DEVICE)),
        ({}, SimpleNamespace(username="jdoe"), (7, DEVICE)),
        ({"user_id": True}, SimpleNamespace(user_id=7), None),
        ({"user_id": "7"}, SimpleNamespace(user_id=8), None),
        ({"user_id": []}, SimpleNamespace(user_id=7), None),
        ({"user_id": "7"}, SimpleNamespace(user_id=object()), None),
    ]
    for owner_info, owner_user, expected_pair in owner_cases:
        owner_request = make_request(dict(api_key_row), handler=marked_handler())
        owner_request["authenticated"] = True
        owner_request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_APIKEY
        owner_request[AUTH_API_KEY_IDENTITY_KEY] = (7, DEVICE)
        assert snapshot_request_credentials(owner_request, owner_user, owner_info) == (
            AUTH_MECHANISM_APIKEY,
            expected_pair,
        )

    no_session.assert_not_awaited()
