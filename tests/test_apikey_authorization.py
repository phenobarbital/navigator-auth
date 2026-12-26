"""FEAT-138 — API keys authorize single requests and never open a session."""

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth.backends import abstract
from navigator_auth.backends.api import APIKEY_ROW, BEARER_CHALLENGE_KEY, APIKeyAuth
from navigator_auth.conf import AUTH_MECHANISM_APIKEY, AUTH_MECHANISM_KEY, AUTH_SESSION_OBJECT
from navigator_auth.decorators import allow_apikeys
from navigator_auth.exceptions import AuthExpired, FailedAuth, InvalidAuth, UserNotFound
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


def make_request(row, *, handler, headers=None, path="/resource") -> web.Request:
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
    request = make_mocked_request("GET", path, headers=headers or {}, app=app)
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
    assert request[APIKEY_ROW]["user_id"] == 7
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
