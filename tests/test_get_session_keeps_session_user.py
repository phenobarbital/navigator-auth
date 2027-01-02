"""
Regression test: GET /api/v1/user/session must not remove the user from the session.

``AuthHandler.get_session()`` hides the encoded ``"user"`` from its JSON answer. It used
to delete that key from ``session.session_data()``, which is the live session dict, so
the session itself lost its user and was marked changed; the session middleware then
saved it to storage without the user. The next request that reads the session user
(e.g. the OAuth2 device verification page, which requires ``session["user"]``) saw the
caller as signed out. A Microsoft sign-in followed by one call to this endpoint was
enough to reproduce it.
"""

import json
from types import SimpleNamespace

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from navigator_session.data import SessionData

from navigator_auth.auth import AuthHandler


class _Storage:
    """Storage stub that returns one real, already-saved session."""

    def __init__(self, session: SessionData) -> None:
        self.session = session

    async def get_session(self, request: web.Request):
        return self.session


def _handler(storage) -> AuthHandler:
    handler = object.__new__(AuthHandler)
    handler._session = SimpleNamespace(storage=storage)
    return handler


def _saved_session() -> SessionData:
    session = SessionData(
        id="abc123",
        identity="user@example.com",
        data={
            "user_id": 7,
            "email": "user@example.com",
            "user": '{"py/object": "x", "user_id": 7}',
        },
        new=False,
        max_age=600,
    )
    session.is_changed = False  # as loaded from storage
    return session


@pytest.mark.asyncio
async def test_get_session_hides_user_from_the_answer():
    request = make_mocked_request("GET", "/api/v1/user/session")
    response = await _handler(_Storage(_saved_session())).get_session(request)
    assert response.status == 200
    body = json.loads(response.text)
    assert "user" not in body
    assert body["user_id"] == 7


@pytest.mark.asyncio
async def test_get_session_keeps_the_user_in_the_session():
    session = _saved_session()
    request = make_mocked_request("GET", "/api/v1/user/session")
    await _handler(_Storage(session)).get_session(request)
    assert "user" in session.session_data()
    assert session.is_changed is False  # nothing for the middleware to save


@pytest.mark.asyncio
async def test_get_session_hides_private_keys():
    """Private markers stay in the session and out of the answer."""
    session = _saved_session()
    session.session_data()["_verified_non_password_login"] = True
    session.is_changed = False
    request = make_mocked_request("GET", "/api/v1/user/session")
    response = await _handler(_Storage(session)).get_session(request)
    body = json.loads(response.text)
    assert not [key for key in body if key.startswith("_")]
    assert body["user_id"] == 7
    assert session.session_data()["_verified_non_password_login"] is True
    assert session.is_changed is False
