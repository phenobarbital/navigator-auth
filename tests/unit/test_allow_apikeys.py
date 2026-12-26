"""FEAT-138 — opt-in marker for API keys."""

from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth.conf import AUTH_MECHANISM_APIKEY, AUTH_MECHANISM_KEY
from navigator_auth.decorators import AllowAPIKeysMixin, allow_apikeys, apikey_required
from navigator_auth.exceptions import AuthException

pytestmark = pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning")


def _request(authorize: AsyncMock) -> tuple[web.Request, MagicMock]:
    """Return a request whose app exposes a stub APIKeyAuth backend."""
    backend = MagicMock(authorize=authorize, authenticate=AsyncMock())
    app = web.Application()
    app["auth"] = MagicMock(backends={"APIKeyAuth": backend})
    return make_mocked_request("GET", "/resource", app=app), backend


@pytest.mark.parametrize("decorator", [allow_apikeys, allow_apikeys()])
def test_allow_apikeys_function_and_class(decorator):
    """Both forms mark functions and classes and return the same object."""

    async def handler(request):
        return web.Response()

    class View(web.View):
        async def get(self):
            return web.Response()

    assert decorator(handler) is handler
    assert handler.__allow_apikeys__ is True
    assert decorator(View) is View
    assert View.__allow_apikeys__ is True


def test_allow_apikeys_mixin():
    """A view inheriting the mixin carries the marker; a plain view does not."""

    class MarkedView(AllowAPIKeysMixin, web.View):
        pass

    class PlainView(web.View):
        pass

    assert MarkedView.__allow_apikeys__ is True
    assert not hasattr(PlainView, "__allow_apikeys__")


@pytest.mark.asyncio
async def test_apikey_required_uses_authorize():
    """Authorize decides for function and class views; authenticate is never called."""

    @apikey_required()
    async def handler(request):
        return web.Response()

    @apikey_required()
    class View(web.View):
        async def get(self):
            return web.Response()

    request, backend = _request(AsyncMock(return_value={"user_id": 7}))
    assert (await handler(request)).status == 200
    assert request["userdata"] == {"user_id": 7}
    backend.authorize.assert_awaited_once_with(request)
    backend.authenticate.assert_not_awaited()
    assert handler.__allow_apikeys__ is True

    view_request, view_backend = _request(AsyncMock(return_value={"user_id": 8}))
    assert (await View(view_request).get()).status == 200
    assert view_request["userdata"] == {"user_id": 8}
    view_backend.authorize.assert_awaited_once_with(view_request)
    view_backend.authenticate.assert_not_awaited()
    assert View.__allow_apikeys__ is True

    missing_request, missing_backend = _request(AsyncMock(return_value=None))
    with pytest.raises(web.HTTPUnauthorized):
        await handler(missing_request)
    missing_backend.authenticate.assert_not_awaited()

    unauthorized = AuthException("API Key expired", status=401)
    unauthorized.code = "apikey_expired"
    unauthorized_request, unauthorized_backend = _request(
        AsyncMock(side_effect=unauthorized)
    )
    with pytest.raises(web.HTTPUnauthorized) as unauthorized_response:
        await handler(unauthorized_request)
    assert '"reason":"API Key expired"' in unauthorized_response.value.text
    assert '"code":"apikey_expired"' in unauthorized_response.value.text
    unauthorized_backend.authenticate.assert_not_awaited()

    forbidden = AuthException("User account is disabled", status=403)
    forbidden.code = "user_disabled"
    forbidden_request, forbidden_backend = _request(AsyncMock(side_effect=forbidden))
    with pytest.raises(web.HTTPForbidden) as forbidden_response:
        await handler(forbidden_request)
    assert '"reason":"User account is disabled"' in forbidden_response.value.text
    assert '"code":"user_disabled"' in forbidden_response.value.text
    forbidden_backend.authenticate.assert_not_awaited()

    authorized_request, authorized_backend = _request(
        AsyncMock(side_effect=AssertionError("authorize called twice"))
    )
    authorized_request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_APIKEY
    assert (await handler(authorized_request)).status == 200
    authorized_backend.authorize.assert_not_awaited()
    authorized_backend.authenticate.assert_not_awaited()
