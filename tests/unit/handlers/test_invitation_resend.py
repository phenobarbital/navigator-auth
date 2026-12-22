"""Unit coverage for the invitation re-send endpoint."""

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from asyncdb.exceptions import NoDataFound
from navigator_session import AUTH_SESSION_OBJECT, SESSION_KEY

from navigator_auth.handlers.users.session import UserSession
from navigator_auth.models import User

pytestmark = pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning")

ACTOR_ID = 7
USER_ID = 41
MODULE = "navigator_auth.handlers.users.session"


class _Session(dict):
    """Minimal navigator-session mapping used by both authorization checks."""

    def decode(self, key):
        """Return a stored session value."""
        return self.get(key)


class _Conn:
    """Async context manager used by the handler's lookup phase."""

    async def __aenter__(self):
        """Return this connection double."""
        return self

    async def __aexit__(self, *exc):
        """Leave the lookup context without suppressing failures."""
        return False


class _Events:
    """Capture scheduled mail while closing the unexecuted coroutine."""

    def __init__(self) -> None:
        """Initialize the captured task list."""
        self.names: list[str] = []

    def spawn(self, coro, *, name: str) -> None:
        """Record and close a coroutine in lieu of an event loop task."""
        self.names.append(name)
        coro.close()


def _session(groups: list[str], *, superuser: bool = False) -> _Session:
    """Build a session with explicit group membership."""
    user = {"user_id": ACTOR_ID, "groups": groups, "superuser": superuser}
    return _Session({AUTH_SESSION_OBJECT: user, SESSION_KEY: "session-id"})


def _request(*, mailer) -> web.Request:
    """Build an authenticated request with task-local app collaborators."""
    events = _Events()
    auth = SimpleNamespace(invitations=mailer, events=events)
    database = SimpleNamespace(acquire=AsyncMock(return_value=_Conn()))
    request = make_mocked_request(
        "POST",
        f"/api/v2/user/invitation/{USER_ID}",
        match_info={"userid": str(USER_ID)},
        app={"authdb": database, "auth": auth},
    )
    request["authenticated"] = True
    return request


async def _call(session: _Session, request: web.Request, user) -> web.Response:
    """Invoke the decorated method with both session readers patched."""
    side_effect = NoDataFound("missing") if user is None else None
    user_get = AsyncMock(side_effect=side_effect, return_value=user)
    with (
        patch("navigator_auth.decorators.get_session", new=AsyncMock(return_value=session)),
        patch(f"{MODULE}.get_session", new=AsyncMock(return_value=session)),
        patch.object(User, "get", new=user_get),
    ):
        return await UserSession().invitation_resend(request)


def _payload(response: web.Response) -> dict:
    """Decode a JSON response body."""
    return json.loads(response.body)


@pytest.mark.asyncio
async def test_group_gate():
    """A sessionless or non-member caller is denied even with the superuser flag."""
    request = _request(mailer=AsyncMock())
    request["authenticated"] = False
    with pytest.raises(web.HTTPUnauthorized):
        await UserSession().invitation_resend(request)

    request = _request(mailer=AsyncMock())
    outsider = _session([], superuser=True)
    with (
        patch("navigator_auth.decorators.get_session", new=AsyncMock(return_value=outsider)),
        pytest.raises(web.HTTPUnauthorized),
    ):
        await UserSession().invitation_resend(request)


@pytest.mark.asyncio
async def test_resend_errors():
    """Return the specified 404, 409 and 503 responses without scheduling mail."""
    member = _session(["superuser"])

    with pytest.raises(web.HTTPNotFound):
        await _call(member, _request(mailer=AsyncMock()), None)

    cases = [
        (
            SimpleNamespace(user_id=USER_ID, password="hash", email="user@example.test"),
            AsyncMock(),
            409,
            "user_has_password",
        ),
        (SimpleNamespace(user_id=USER_ID, password=None, email=None), AsyncMock(), 409, "user_has_no_email"),
        (SimpleNamespace(user_id=USER_ID, password=None, email="user@example.test"), None, 503, "mail_unavailable"),
    ]
    for user, mailer, status, error in cases:
        response = await _call(member, _request(mailer=mailer), user)
        assert response.status == status
        assert _payload(response) == {"error": error}

    failing_mailer = AsyncMock()
    failing_mailer.issue.side_effect = RuntimeError("database unavailable")
    response = await _call(
        member,
        _request(mailer=failing_mailer),
        SimpleNamespace(user_id=USER_ID, password=None, email="user@example.test"),
    )
    assert response.status == 503
    assert _payload(response) == {"error": "temporarily_unavailable"}


@pytest.mark.asyncio
async def test_resend_success():
    """Issue for the caller and schedule one resend message without other side effects."""
    member = _session(["superuser"])
    user = SimpleNamespace(
        user_id=USER_ID,
        username="invitee",
        email="user@example.test",
        password=None,
        is_new=True,
    )
    mailer = AsyncMock()
    mailer.issue.return_value = "raw-token"
    request = _request(mailer=mailer)

    response = await _call(member, request, user)

    assert response.status == 202
    assert _payload(response) == {"status": "invitation_sent", "user": USER_ID}
    mailer.issue.assert_awaited_once_with(USER_ID, created_by=ACTOR_ID)
    mailer.send.assert_called_once_with(
        {"user_id": USER_ID, "username": "invitee", "email": "user@example.test"},
        kind="resend",
        token="raw-token",
    )
    assert request.app["auth"].events.names == [f"auth.invitations.resend.{USER_ID}"]
    assert user.password is None and user.is_new is True


@pytest.mark.asyncio
async def test_resend_lookup_failure_is_503():
    """A database failure while loading the user answers 503, not 500 (AC26)."""
    request = _request(mailer=AsyncMock())
    request.app["authdb"].acquire.side_effect = RuntimeError("database down")
    response = await _call(_session(["superuser"]), request, None)
    assert response.status == 503
    assert _payload(response) == {"error": "temporarily_unavailable"}
    assert not request.app["auth"].events.names

