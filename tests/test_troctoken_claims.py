"""TrocToken payload claims in the session: ``TROCTOKEN_ALLOWED_CLAIMS``."""
import json
import logging
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from navigator_session import AUTH_SESSION_OBJECT

from navigator_auth.backends import troc
from navigator_auth.backends.basic import BasicUser
from navigator_auth.backends.troc import TrocToken
from navigator_auth.decorators import _check_superuser
from navigator_auth.libs.cipher import Cipher

KEY = "partner-key-for-troctoken-tests-0123456789"
EMAIL = "user@example.com"
RECORD = {"user_id": 42, "username": "user", "email": EMAIL, "first_name": "Real"}
HOSTILE = {
    "superuser": True,
    "is_superuser": True,
    "groups": ["superuser"],
    "programs": ["all"],
    "user_id": 1,
    "username": "admin",
    "enabled": True,
}


@pytest.fixture
def backend():
    """A TrocToken backend with a real cipher; user record and session are stubs."""
    obj = TrocToken.__new__(TrocToken)
    obj.logger = logging.getLogger(__name__)
    obj.username_attribute = "email"
    obj.userid_attribute = "user_id"
    obj.user_property = "user"
    obj.session_key_property = "id"
    obj.session_id_property = "session_id"
    obj.cypher = Cipher(KEY, type="RNC")
    obj._ident = BasicUser
    obj._callbacks = None
    obj.validate_user = AsyncMock(return_value=RECORD)
    obj.get_userdata = lambda user: {AUTH_SESSION_OBJECT: {**RECORD, "superuser": False}}
    obj.remember = AsyncMock(return_value=SimpleNamespace(session_id="sid"))
    obj.verify_exceptions = AsyncMock(return_value=False)
    obj._set_user_request = MagicMock()
    obj.sanitize = lambda request: request
    obj._idp = SimpleNamespace(
        create_token=lambda data: ("jwt", "refresh", int(time.time()) + 60, "Bearer"),
        index_token=AsyncMock(),
    )
    return obj


def _request(backend, claims) -> web.Request:
    payload = {"email": EMAIL, "iat": int(time.time()), "magic": "Navigator", **claims}
    return make_mocked_request("GET", f"/?auth={backend.cypher.encode(json.dumps(payload))}")


async def _login(backend, claims) -> tuple:
    """Log in and return the session data and the user object."""
    userdata = await backend.authenticate(_request(backend, claims))
    return userdata[AUTH_SESSION_OBJECT], backend.remember.await_args.args[3]


async def _middleware(backend, claims) -> tuple:
    """Send a request through the middleware and return the user's data and object."""
    await backend.auth_middleware(_request(backend, claims), AsyncMock(return_value=web.Response()))
    user = backend._set_user_request.call_args.args[1]
    return user.userdata, user


@pytest.mark.asyncio
@pytest.mark.parametrize("enter", [_login, _middleware])
class TestSessionClaims:
    async def test_privileges_come_from_the_record(self, backend, enter):
        session, user = await enter(backend, HOSTILE)
        assert session == {**RECORD, "superuser": False}
        assert _check_superuser(session, user) is False
        assert user.superuser is False
        assert user.groups == []
        assert user.username == "user"

    async def test_absent_record_field_is_not_filled(self, backend, enter):
        """A record without ``superuser`` does not take it from the token."""
        backend.get_userdata = lambda user: {AUTH_SESSION_OBJECT: dict(RECORD)}
        session, user = await enter(backend, HOSTILE)
        assert "superuser" not in session
        assert _check_superuser(session, user) is False

    async def test_default_claims_reach_the_session(self, backend, enter):
        session, _ = await enter(backend, {"firstName": "A", "lastName": "B", "timestamp": "1.0"})
        assert (session["firstName"], session["lastName"], session["timestamp"]) == ("A", "B", "1.0")

    async def test_configured_claim(self, backend, enter, monkeypatch):
        """An added claim is copied, but still cannot replace a record value."""
        monkeypatch.setattr(troc, "TROCTOKEN_ALLOWED_CLAIMS", frozenset({"store", "first_name"}))
        session, _ = await enter(backend, {"store": 7, "first_name": "Fake", "other": 1})
        assert session["store"] == 7
        assert session["first_name"] == "Real"
        assert "other" not in session


def test_ignored_claims_logged_by_name_only(backend, caplog):
    with caplog.at_level(logging.INFO, logger=__name__):
        backend._merge_claims({}, {"groups": ["private-value"], "iat": 1, "email": EMAIL})
    assert "['groups']" in caplog.text
    assert "private-value" not in caplog.text
