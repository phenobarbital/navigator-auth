"""Status codes of ``UserSession.password_reset`` for the two refusal paths.

* A superuser who resets a user that does not exist gets 404, not 500. The
  handler raises ``HTTPNotFound`` inside a ``try`` whose generic
  ``except Exception`` used to turn it into a 500 "Error getting User: User not
  found" (``password_change`` already re-raises ``web.HTTPException``).
* A signed-in caller who is not a superuser gets 403 with a permission message,
  not 406 "Access Denied, Session Missing": the session is present.

In-process: the request is built with ``make_mocked_request``; the database is
replaced at the ``User.get`` boundary and the security transition is patched so
the test can assert it was never entered.
"""

import json
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from asyncdb.exceptions import NoDataFound
from navigator_session import AUTH_SESSION_OBJECT, SESSION_KEY

from navigator_auth.conf import AUTH_INVITATION_TTL
from navigator_auth.handlers.users.session import UserSession
from navigator_auth.models import User

pytestmark = pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning")

ACTOR_ID, MISSING_ID, VICTIM_ID = 7, 424242, 99
MODULE = "navigator_auth.handlers.users.session"


class FakeSession(dict):
    """Session double exposing ``decode`` like the real one."""

    def decode(self, key):
        return self.get(key)


class _Conn:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def _session(superuser: bool) -> FakeSession:
    info = {"user_id": ACTOR_ID, "username": "actor", "groups": [], "superuser": superuser}
    return FakeSession({AUTH_SESSION_OBJECT: info, SESSION_KEY: "sid"})


def _request(userid: int) -> web.Request:
    request = make_mocked_request(
        "POST",
        f"/api/v2/user/password_reset/{userid}",
        match_info={"userid": str(userid)},
        app={"authdb": MagicMock(acquire=AsyncMock(return_value=_Conn()))},
    )
    request["authenticated"] = True
    return request


def _transition_spy():
    entered = []

    @asynccontextmanager
    async def _transition(app, user_id, event, **kwargs):
        entered.append(user_id)
        yield MagicMock()

    return entered, patch(f"{MODULE}.security_transition", new=_transition)


async def _reset(session: FakeSession, userid: int, user_get: AsyncMock):
    handler = UserSession()
    handler.json_data = AsyncMock(return_value={"password": "reset-789"})
    entered, transition = _transition_spy()
    with (
        patch(f"{MODULE}.get_session", new=AsyncMock(return_value=session)),
        patch.object(User, "get", new=user_get),
        transition,
        pytest.raises(web.HTTPException) as caught,
    ):
        await handler.password_reset(_request(userid))
    return caught.value, entered


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "user_get",
    [AsyncMock(side_effect=NoDataFound("no row")), AsyncMock(return_value=None)],
    ids=["get-raises-NoDataFound", "get-returns-None"],
)
async def test_reset_of_unknown_user_is_404(user_get):
    error, entered = await _reset(_session(superuser=True), MISSING_ID, user_get)
    assert error.status == 404, error.text
    assert isinstance(error, web.HTTPNotFound)
    assert entered == []


@pytest.mark.asyncio
async def test_reset_by_non_superuser_is_403_permission_refusal():
    user_get = AsyncMock()
    error, entered = await _reset(_session(superuser=False), VICTIM_ID, user_get)
    assert error.status == 403, error.text
    assert "Session Missing" not in (error.text or "")
    assert "superuser" in (error.text or "").lower()
    user_get.assert_not_awaited()
    assert entered == []


class _LinkConn:
    """Connection double for the link-mode credential transition."""

    def __init__(self, password: str | None) -> None:
        self.password = password
        self.updated = False

    async def fetchval(self, sql, *args):
        """Return the captured password and accept the password invalidation."""
        if sql.startswith("SELECT"):
            return self.password or ""
        if "SET password = NULL" in sql:
            self.updated = True
            return VICTIM_ID
        raise AssertionError(sql)


class _Events:
    """Capture task names without leaving unawaited mail coroutines."""

    def __init__(self) -> None:
        self.names: list[str] = []

    def spawn(self, coro, *, name: str) -> None:
        """Record and close scheduled mail."""
        self.names.append(name)
        coro.close()


async def _link_reset(user, *, mailer, issue_error: Exception | None = None):
    """Run link mode with isolated transition, invitation and revocation doubles."""
    handler = UserSession()
    handler.json_data = AsyncMock(return_value={})
    conn = _LinkConn(getattr(user, "password", None))
    events = _Events()
    request = make_mocked_request(
        "POST",
        f"/api/v2/user/password_reset/{VICTIM_ID}",
        match_info={"userid": str(VICTIM_ID)},
        app={
            "authdb": MagicMock(acquire=AsyncMock(return_value=_Conn())),
            "auth": SimpleNamespace(invitations=mailer, events=events),
        },
    )
    request["authenticated"] = True

    @asynccontextmanager
    async def transition(app, user_id, event, **kwargs):
        assert (user_id, event, kwargs["actor_user_id"]) == (VICTIM_ID, "password_reset", ACTOR_ID)
        yield conn

    issue = AsyncMock(return_value="raw-token", side_effect=issue_error)
    revoker = AsyncMock()
    with (
        patch(f"{MODULE}.get_session", new=AsyncMock(return_value=_session(superuser=True))),
        patch.object(User, "get", new=AsyncMock(return_value=user)),
        patch(f"{MODULE}.security_transition", new=transition),
        patch(f"{MODULE}.increment_generation", new=AsyncMock()),
        patch(f"{MODULE}.PasswordRecoveryHandler.session_revoker", return_value=SimpleNamespace(revoke_user=revoker)),
        patch("navigator_auth.invitations.store.issue_invitation", new=issue),
    ):
        response = await handler.password_reset(request)
    return response, conn, events, issue, revoker


@pytest.mark.asyncio
async def test_link_mode_status_codes_and_success():
    """Link mode returns 409/503/202 and schedules only a committed reset mail."""
    no_email = SimpleNamespace(user_id=VICTIM_ID, username="victim", email=None, password="old-hash")
    response, conn, events, issue, revoker = await _link_reset(no_email, mailer=AsyncMock())
    assert response.status == 409
    assert json.loads(response.body) == {"error": "user_has_no_email"}
    assert not conn.updated and not events.names
    issue.assert_not_awaited()
    revoker.assert_not_awaited()

    user = SimpleNamespace(user_id=VICTIM_ID, username="victim", email="victim@example.test", password="old-hash")
    response, conn, events, issue, revoker = await _link_reset(user, mailer=None)
    assert response.status == 503
    assert json.loads(response.body) == {"error": "mail_unavailable"}
    assert not conn.updated and not events.names
    issue.assert_not_awaited()
    revoker.assert_not_awaited()

    mailer = AsyncMock()
    response, conn, events, issue, revoker = await _link_reset(
        user,
        mailer=mailer,
        issue_error=RuntimeError("write failed"),
    )
    assert response.status == 503
    assert json.loads(response.body) == {"error": "temporarily_unavailable"}
    assert conn.updated and not events.names
    revoker.assert_not_awaited()

    response, conn, events, issue, revoker = await _link_reset(user, mailer=mailer)
    assert response.status == 202
    assert json.loads(response.body) == {"status": "link_sent", "user": VICTIM_ID}
    assert conn.updated
    issue.assert_awaited_once_with(conn, VICTIM_ID, created_by=ACTOR_ID, ttl=AUTH_INVITATION_TTL)
    revoker.assert_awaited_once()
    mailer.send.assert_called_once()
    assert events.names == [f"auth.invitations.password_reset.{VICTIM_ID}"]


@pytest.mark.asyncio
async def test_link_mode_non_superuser_is_403():
    """Omitting the password does not weaken the existing superuser check."""
    handler = UserSession()
    handler.json_data = AsyncMock(return_value={})
    with (
        patch(f"{MODULE}.get_session", new=AsyncMock(return_value=_session(superuser=False))),
        pytest.raises(web.HTTPForbidden),
    ):
        await handler.password_reset(_request(VICTIM_ID))


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [[], ["password"], "text", 1, None])
async def test_non_object_body_never_selects_link_mode(body):
    """A body that is not a JSON object is refused and changes nothing."""
    handler = UserSession()
    handler.json_data = AsyncMock(return_value=body)
    entered, transition = _transition_spy()
    with (
        patch(f"{MODULE}.get_session", new=AsyncMock(return_value=_session(superuser=True))),
        transition,
    ):
        with pytest.raises(web.HTTPNotAcceptable):
            await handler.password_reset(_request(VICTIM_ID))
    assert not entered


@pytest.mark.asyncio
@pytest.mark.parametrize("value", [None, 0, "", "false", "missing"])
async def test_reset_refuses_anything_but_true_superuser(value):
    """The superuser guard fails closed on unset or non-boolean session values."""
    session = _session(superuser=False)
    info = session[AUTH_SESSION_OBJECT]
    if value == "missing":
        del info["superuser"]
    else:
        info["superuser"] = value
    user_get = AsyncMock()
    error, entered = await _reset(session, VICTIM_ID, user_get)
    assert error.status == 403
    user_get.assert_not_awaited()
