"""Bearer requests resolve their own user, and fail closed when they cannot."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth import AuthHandler
from navigator_auth.exceptions import IdentityStoreUnavailable


def _auth() -> AuthHandler:
    auth = AuthHandler(enable_authdb=False, backends=(), authz_backends=())
    auth._idp = MagicMock(username_attribute="username", userid_attribute="user_id")
    auth._idp.get_user = AsyncMock(return_value="by-name")
    auth._idp.user_from_id = AsyncMock(return_value="by-id")
    return auth


@pytest.mark.asyncio
async def test_bearer_user_lookup_order():
    auth = _auth()
    assert await auth._bearer_user({"username": "alice", "user_id": 1}) == "by-name"
    auth._idp.get_user.assert_awaited_once_with("alice")

    auth = _auth()
    assert await auth._bearer_user({"user_id": 1}) == "by-id"
    auth._idp.user_from_id.assert_awaited_once_with(1)
    auth._idp.get_user.assert_not_awaited()

    auth = _auth()
    assert await auth._bearer_user({"email": "a@example.test"}) == "by-name"
    assert await _auth()._bearer_user({}) is None


@pytest.mark.asyncio
async def test_session_user_error_never_reaches_the_handler():
    auth = _auth()
    auth._idp.get_payload = AsyncMock(return_value="token")
    auth._idp.decode_token = MagicMock(return_value=("jwt", {"user_id": 1}))
    auth.verify_exceptions = AsyncMock(return_value=False)
    for name in ("_device_token_revoked", "_token_is_revoked"):
        setattr(auth, name, AsyncMock(return_value=False))
    for name in ("_oauth_generation_ok", "_user_enabled"):
        setattr(auth, name, AsyncMock(return_value=True))
    auth.get_session_user = AsyncMock(side_effect=RuntimeError("broken session"))
    handler = AsyncMock(return_value=web.Response())
    request = make_mocked_request("GET", "/private", app=web.Application())
    with patch("navigator_auth.auth.get_session", AsyncMock(return_value=MagicMock())):
        with pytest.raises(web.HTTPUnauthorized):
            await auth._auth_middleware(request, handler)
    handler.assert_not_awaited()


@pytest.mark.asyncio
async def test_user_store_outage_is_a_503():
    auth = _auth()
    auth._idp.get_payload = AsyncMock(return_value="token")
    auth._idp.decode_token = MagicMock(return_value=("jwt", {"user_id": 1}))
    auth.verify_exceptions = AsyncMock(return_value=False)
    for name in ("_device_token_revoked", "_token_is_revoked"):
        setattr(auth, name, AsyncMock(return_value=False))
    for name in ("_oauth_generation_ok", "_user_enabled"):
        setattr(auth, name, AsyncMock(return_value=True))
    auth.get_session_user = AsyncMock(return_value=None)
    auth._idp.user_from_id = AsyncMock(side_effect=IdentityStoreUnavailable())
    handler = AsyncMock(return_value=web.Response())
    request = make_mocked_request("GET", "/private", app=web.Application())
    with patch("navigator_auth.auth.get_session", AsyncMock(return_value=MagicMock())):
        with pytest.raises(web.HTTPServiceUnavailable):
            await auth._auth_middleware(request, handler)
    handler.assert_not_awaited()


@pytest.mark.asyncio
async def test_bearer_user_resolves_a_lone_user_claim():
    auth = _auth()
    assert await auth._bearer_user({"user": 42}) == "by-id"
    auth._idp.user_from_id.assert_awaited_once_with(42)

    for claim in ("alice", True):
        auth = _auth()
        assert await auth._bearer_user({"user": claim}) is None
        auth._idp.user_from_id.assert_not_awaited()
        auth._idp.get_user.assert_not_awaited()
