"""Blank and missing passwords: at login and when a password is set."""

from unittest.mock import AsyncMock, Mock

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from navigator_session import AUTH_SESSION_OBJECT, SESSION_KEY

from navigator_auth.backends.basic import BasicAuth
from navigator_auth.exceptions import FailedAuth, UserNotFound
from navigator_auth.handlers.users.session import UserSession
from navigator_auth.libs.passwords import hash_password
from tests.test_password_hashing import _PASSWORD, _PasswordConnection, _basic_auth, _identity_provider

#: A lone surrogate, which cannot be encoded.
_BLANKS = [None, "", "   ", 123, ["secret"], chr(0xD800)]


def _row(stored: str | None) -> dict:
    """Build a user row with the given stored password."""
    return {"user_id": 7, "username": "alice", "password": stored}


def _backend(stored: str | None) -> BasicAuth:
    """Build BasicAuth over one user row and a recording login guard."""
    row = _row(stored)
    backend = _basic_auth(_identity_provider(row, _PasswordConnection(row)))
    guard = Mock(device_mode=False)
    guard.failure = AsyncMock()
    guard.success = AsyncMock()
    backend._login_guard = guard
    return backend


async def _refusal(backend: BasicAuth, password: str | None) -> FailedAuth:
    """Return the error of a refused password check."""
    with pytest.raises(FailedAuth) as refused:
        await backend._check_password(None, backend._login_guard, None, "alice", password)
    return refused.value


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [None, "", "hash"])
@pytest.mark.parametrize("submitted", [None, "", "   ", "wrong-password"])
async def test_refusals_are_identical_and_counted(stored, submitted) -> None:
    """No stored or submitted value changes the answer or skips the failure count."""
    backend = _backend(hash_password(_PASSWORD) if stored == "hash" else stored)

    error = await _refusal(backend, submitted)

    assert (error.status, error.message) == (403, "Invalid Credentials")
    backend._login_guard.failure.assert_awaited_once()
    backend._login_guard.success.assert_not_awaited()


@pytest.mark.asyncio
async def test_unknown_user_gets_the_same_answer() -> None:
    """An unknown user reads exactly like a wrong password."""
    backend = _backend(hash_password(_PASSWORD))
    backend._idp.get_user = AsyncMock(side_effect=UserNotFound("Invalid Credentials for alice"))

    error = await _refusal(backend, _PASSWORD)

    assert (error.status, error.message) == (403, "Invalid Credentials")
    backend._login_guard.failure.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [None, ""])
async def test_provider_refuses_account_without_password(stored) -> None:
    """The OAuth2 password path raises FailedAuth, which its guard counts."""
    row = _row(stored)
    provider = _identity_provider(row, _PasswordConnection(row))

    with pytest.raises(FailedAuth):
        await provider.authenticate_credentials(login="alice", password=_PASSWORD)


def _handler_request(body: dict, superuser: bool) -> tuple[UserSession, web.Request]:
    """Build a password handler with a session and a database that must stay untouched."""
    session = {AUTH_SESSION_OBJECT: {"user_id": 7, "superuser": superuser}, SESSION_KEY: "sid"}
    handler = UserSession()
    handler.session = AsyncMock(return_value=session)
    handler.get_json = AsyncMock(return_value=body)
    handler.json_data = AsyncMock(return_value=body)
    database = Mock()
    database.acquire = AsyncMock(side_effect=AssertionError("the database was reached"))
    request = make_mocked_request("POST", "/api/v2/user/password", app={"authdb": database})
    request["authenticated"] = True
    return handler, request


@pytest.mark.asyncio
@pytest.mark.parametrize("password", _BLANKS)
async def test_password_change_refuses_blank(password) -> None:
    """A blank or non-text new password is a 400 and nothing is written."""
    handler, request = _handler_request({"password": password, "old_password": _PASSWORD}, False)

    with pytest.raises(web.HTTPException) as refused:
        await handler.password_change(request)

    assert refused.value.status == 400


@pytest.mark.asyncio
@pytest.mark.parametrize("password", _BLANKS)
async def test_password_reset_refuses_blank(password) -> None:
    """A superuser reset with a blank or non-text password is a 400 too."""
    handler, request = _handler_request({"password": password}, True)

    with pytest.raises(web.HTTPException) as refused:
        await handler.password_reset(request)

    assert refused.value.status == 400
