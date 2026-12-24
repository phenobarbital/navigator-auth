"""``first_party_only``: the user in person, not an OAuth2 client."""

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth.conf import AUTH_MECHANISM_KEY
from navigator_auth.decorators import first_party_only


def _request(method="GET", claims=None, authenticated=True, headers=None, mechanism=None):
    request = make_mocked_request(method, "/x", headers=headers or {})
    request["authenticated"] = authenticated
    if claims is not None:
        request["userdata"] = claims
    if mechanism:
        request[AUTH_MECHANISM_KEY] = mechanism
    return request


@first_party_only()
async def func(request):
    return web.Response()


@first_party_only()
class View(web.View):
    async def get(self):
        return web.Response()

    async def options(self):
        return web.Response()


class MethodView(web.View):
    @first_party_only()
    async def get(self):
        return web.Response()


@first_party_only(scope="thing:read")
async def scoped(request):
    return web.Response()


SHAPES = [func, lambda r: View(r).get(), lambda r: MethodView(r).get()]


@pytest.mark.parametrize("call", SHAPES)
@pytest.mark.asyncio
async def test_login_token_and_cookie_pass(call):
    assert (await call(_request(claims={"user_id": 1}))).status == 200
    assert (await call(_request())).status == 200


@pytest.mark.parametrize("call", SHAPES)
@pytest.mark.asyncio
async def test_oauth2_client_is_refused(call):
    with pytest.raises(web.HTTPForbidden):
        await call(_request(claims={"user_id": 1, "client_id": "app", "scope": "admin"}))


@pytest.mark.parametrize("call", SHAPES)
@pytest.mark.asyncio
async def test_unauthenticated_is_401(call):
    with pytest.raises(web.HTTPUnauthorized):
        await call(_request(authenticated=False))


@pytest.mark.asyncio
async def test_unresolved_authorization_header_fails_closed():
    headers = {"Authorization": "Bearer x"}
    with pytest.raises(web.HTTPUnauthorized):
        await func(_request(headers=headers))
    assert (await func(_request(headers=headers, mechanism="apikey"))).status == 200


@pytest.mark.parametrize("scope", ["a thing:read", ["thing:read"]])
@pytest.mark.asyncio
async def test_scope_lets_a_client_through(scope):
    assert (await scoped(_request(claims={"client_id": "app", "scope": scope}))).status == 200


@pytest.mark.parametrize("scope", ["thing:readonly", [], None])
@pytest.mark.asyncio
async def test_missing_scope_is_403(scope):
    with pytest.raises(web.HTTPForbidden):
        await scoped(_request(claims={"client_id": "app", "scope": scope}))


@pytest.mark.asyncio
async def test_options_is_not_checked():
    assert (await View(_request("OPTIONS", authenticated=False)).options()).status == 200
