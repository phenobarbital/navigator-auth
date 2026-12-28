"""A password at ``/api/v1/login`` is checked by a password backend only.

Redirect backends (OAuth2, OIDC, SAML) never receive it, and a refused
password never ends in an anonymous session.
"""

import base64
import io
import json
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request

from navigator_auth.auth import AuthHandler
from navigator_auth.backends.azure import AzureAuth
from navigator_auth.backends.basic import BasicAuth
from navigator_auth.backends.external import ExternalAuth
from navigator_auth.backends.idp import IdentityProvider
from navigator_auth import conf as auth_conf
from navigator_auth.exceptions import MFARequired, TooManyAttempts, UserNotFound

pytestmark = [pytest.mark.asyncio, pytest.mark.filterwarnings("ignore::DeprecationWarning")]

LOGIN = "/api/v1/login"
USER = "user@example.com"


class _Redirect(ExternalAuth):
    """Redirect backend double: answers every login with a redirect."""

    async def authenticate(self, request: web.Request):
        return await self.calls(request)

    async def auth_callback(self, request: web.Request):
        return None

    async def check_credentials(self, request: web.Request):
        return False

    async def logout(self, request: web.Request):
        return None

    async def finish_logout(self, request: web.Request):
        return None


class _Search:
    class Meta:
        connection = None

    @classmethod
    async def get(cls, **kwargs):
        if kwargs.get("username") != USER:
            raise UserNotFound("missing")
        return cls.user


class _Conn:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class _DB:
    async def acquire(self):
        return _Conn()


@pytest_asyncio.fixture
async def client():
    """``api_login`` over a redirect backend, the real BasicAuth and an anonymous backend, in that order."""
    idp = object.__new__(IdentityProvider)
    idp.logger = logging.getLogger("test.idp")
    idp.app = {"authdb": _DB()}
    idp.user_search = _Search
    _Search.user = {"username": USER, "password": idp.set_password("good", iterations=1000), "is_active": True}

    external = object.__new__(_Redirect)
    external.calls = AsyncMock(return_value=web.HTTPFound("https://idp.example.com/authorize"))

    basic = object.__new__(BasicAuth)
    basic._idp = idp
    basic.logger = idp.logger
    basic.username_attribute = "username"
    basic.pwd_atrribute = "password"
    basic.open_session = AsyncMock(return_value={"token": "t", "user_id": 1})

    anonymous = SimpleNamespace(_anonymous_auth=True, authenticate=AsyncMock(return_value={"token": "anonymous"}))

    handler = object.__new__(AuthHandler)
    handler.backends = {"AzureAuth": external, "BasicAuth": basic, "NoAuth": anonymous}
    handler.logger = idp.logger
    handler._json = SimpleNamespace(dumps=lambda obj: json.dumps(obj, default=str))
    handler._session = SimpleNamespace(storage=SimpleNamespace(load_session=AsyncMock()))

    app = web.Application()
    app.router.add_route("*", LOGIN, handler.api_login)
    test_client = TestClient(TestServer(app))
    await test_client.start_server()
    test_client.external = external.calls
    test_client.anonymous = anonymous.authenticate
    test_client.handler = handler
    yield test_client
    await test_client.close()


@pytest.mark.parametrize("body", ["json", "data"])
async def test_password_without_selector_reaches_basic_only(client, body):
    resp = await client.post(LOGIN, **{body: {"username": USER, "password": "good"}}, allow_redirects=False)
    assert resp.status == 200
    assert (await resp.json())["token"] == "t"
    client.external.assert_not_awaited()
    client.anonymous.assert_not_awaited()


async def test_wrong_password_without_selector_is_denied_not_anonymous(client):
    resp = await client.post(LOGIN, json={"username": USER, "password": "bad"}, allow_redirects=False)
    assert resp.status == 403
    assert "token" not in await resp.text()
    client.external.assert_not_awaited()
    client.anonymous.assert_not_awaited()


@pytest.mark.parametrize("field", ["password", "credentials"])
async def test_selected_redirect_backend_refuses_a_password(client, field):
    resp = await client.post(
        LOGIN, json={"username": USER, field: "x"}, headers={"X-Auth-Method": "AzureAuth"}, allow_redirects=False
    )
    assert resp.status == 400
    assert "does not accept a username and password" in (await resp.json())["reason"]
    client.external.assert_not_awaited()


async def test_password_in_query_never_reaches_a_redirect_backend(client):
    resp = await client.get(LOGIN, params={"username": USER, "password": "x"}, allow_redirects=False)
    assert resp.status == 403
    client.external.assert_not_awaited()
    client.anonymous.assert_not_awaited()


@pytest.mark.parametrize("method,headers", [("GET", {}), ("POST", {}), ("GET", {"X-Auth-Method": "AzureAuth"})])
async def test_login_without_password_still_redirects(client, method, headers):
    resp = await client.request(method, LOGIN, headers=headers, allow_redirects=False)
    assert resp.status == 302
    assert resp.headers["Location"] == "https://idp.example.com/authorize"
    client.external.assert_awaited_once()


def _basic(user: str, password: str) -> str:
    """Return the Authorization value of a Basic pair."""
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def _assert_no_fallback(client) -> None:
    """Neither the redirect nor the anonymous backend was tried."""
    client.external.assert_not_awaited()
    client.anonymous.assert_not_awaited()


async def _assert_refused(client, *, method: str, url: str, status: int = 400, **kwargs) -> None:
    """Assert a terminal refusal has ``status``, mints no login token and never falls back."""
    response = await client.request(method, url, allow_redirects=False, **kwargs)
    assert response.status == status
    assert response.headers["Cache-Control"] == "no-store"
    assert "token" not in await response.text()
    _assert_no_fallback(client)


@pytest.mark.parametrize("selector", [{}, {"X-Auth-Method": "BasicAuth"}])
async def test_basic_header_reaches_basic_only(client, selector):
    """A header login needs no selector and is tried once (AC5)."""
    headers = {"Authorization": _basic(USER, "good"), **selector}
    response = await client.post(LOGIN, headers=headers, allow_redirects=False)
    assert response.status == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert (await response.json())["token"] == "t"
    client.handler.backends["BasicAuth"].open_session.assert_awaited_once()
    _assert_no_fallback(client)


@pytest.mark.parametrize(
    "headers",
    [
        {"Authorization": "Basic"},
        {"Authorization": "Basic !!!"},
        {"Authorization": "BasicEncrypted v1.a.b.c.d"},
        [("Authorization", "Bearer other"), ("Authorization", _basic(USER, "good"))],
        {"Authorization": "Bearer other, Basic token"},
    ],
)
async def test_basic_header_selection_malformed_is_terminal(client, headers):
    """Malformed and combined Basic-family attempts fail before backend work."""
    await _assert_refused(client, method="POST", url=LOGIN, headers=headers)
    client.handler.backends["BasicAuth"].open_session.assert_not_awaited()


@pytest.mark.parametrize("scheme", ["Basic", "BasicEncrypted"])
async def test_basic_header_selection_get_is_terminal(client, scheme):
    """Header credentials are never accepted through GET."""
    await _assert_refused(client, method="GET", url=LOGIN, headers={"Authorization": f"{scheme} token"})


@pytest.mark.parametrize(
    "headers,params,hidden",
    [
        ({"Authorization": _basic(USER, "good"), "X-Auth-Method": "AzureAuth"}, None, "AzureAuth"),
        ({"Authorization": _basic(USER, "good"), "X-Auth-Method": "TrocToken"}, None, "TrocToken"),
        ({"Authorization": _basic(USER, "good"), "X-Auth-Method": "Unknown"}, None, "Unknown"),
        (
            [("Authorization", _basic(USER, "good")), ("X-Auth-Method", "BasicAuth"), ("X-Auth-Method", "BasicAuth")],
            None,
            None,
        ),
        ({"Authorization": _basic(USER, "good"), "X-Token": ""}, None, None),
        ({"Authorization": _basic(USER, "good"), "X-API-KEY": ""}, None, None),
        ({"Authorization": _basic(USER, "good")}, {"auth": ""}, None),
        ({"Authorization": _basic(USER, "good")}, {"apikey": ""}, None),
    ],
)
async def test_basic_header_selection_conflicts_are_terminal(client, headers, params, hidden):
    """Selectors and other credential transports conflict before BasicAuth runs."""
    response = await client.post(LOGIN, headers=headers, params=params, allow_redirects=False)
    assert response.status == 400
    assert response.headers["Cache-Control"] == "no-store"
    body = await response.text()
    assert "token" not in body
    if hidden is not None:
        assert hidden not in body
    client.handler.backends["BasicAuth"].open_session.assert_not_awaited()
    _assert_no_fallback(client)


async def test_basic_header_selection_oversized_body_is_413(client):
    """A body over the request-size limit keeps its own status."""
    await _assert_refused(
        client,
        method="POST",
        url=LOGIN,
        status=413,
        headers={"Authorization": _basic(USER, "good")},
        data=io.BytesIO(b"x" * (1024**2 + 1)),
    )
    client.handler.backends["BasicAuth"].open_session.assert_not_awaited()


async def test_basic_header_selection_wrong_and_unknown_user_are_terminal(client):
    """Explicit credential results are preserved without another backend attempt."""
    for user, password, status in ((USER, "bad", 403), ("missing@example.com", "good", 401)):
        response = await client.post(LOGIN, headers={"Authorization": _basic(user, password)}, allow_redirects=False)
        assert response.status == status
        if status != 200:
            assert "token" not in await response.text()
        _assert_no_fallback(client)


async def test_basic_header_selection_missing_or_overriding_backend_is_unauthorized(client):
    """A Basic-family header never selects a missing or subclassed backend."""
    del client.handler.backends["BasicAuth"]
    await _assert_refused(client, method="POST", url=LOGIN, status=401, headers={"Authorization": _basic(USER, "good")})

    class OverridingBasicAuth(BasicAuth):
        authenticate = AsyncMock()

    override = object.__new__(OverridingBasicAuth)
    client.handler.backends["BasicAuth"] = override
    await _assert_refused(client, method="POST", url=LOGIN, status=401, headers={"Authorization": _basic(USER, "good")})
    override.authenticate.assert_not_awaited()


async def test_basic_header_selection_preserves_mfa_and_throttle(client, monkeypatch):
    """MFA and lock outcomes keep their existing terminal responses."""
    basic = client.handler.backends["BasicAuth"]
    monkeypatch.setattr(auth_conf, "AUTH_BASIC_2FA_ENABLED", True)
    basic._second_factor = AsyncMock(side_effect=MFARequired("challenge", ["email"], "email", 300))
    response = await client.post(LOGIN, headers={"Authorization": _basic(USER, "good")}, allow_redirects=False)
    assert response.status == 401
    assert (await response.json())["mfa_required"] is True
    _assert_no_fallback(client)

    monkeypatch.setattr(auth_conf, "AUTH_BASIC_2FA_ENABLED", False)
    basic._login_guard = SimpleNamespace(admit=AsyncMock(side_effect=TooManyAttempts(retry_after=30)))
    response = await client.post(LOGIN, headers={"Authorization": _basic(USER, "good")}, allow_redirects=False)
    assert response.status == 429
    assert response.headers["Retry-After"] == "30"
    _assert_no_fallback(client)


async def test_basic_header_selection_audits_without_credentials(client):
    """Terminal header refusals emit one safe audit record."""
    audit = AsyncMock()
    client.handler._auditlog = SimpleNamespace(log_login_failure=audit)
    secret = "SENTINEL-HEADER-SECRET"
    response = await client.post(LOGIN, headers={"Authorization": f"Basic {secret}"}, allow_redirects=False)
    assert response.status == 400
    audit.assert_awaited_once()
    assert secret not in repr(audit.await_args)
    _assert_no_fallback(client)


async def test_basic_header_selection_unexpected_backend_error_is_service_error(client):
    """Unexpected BasicAuth errors remain service errors after terminal routing."""
    audit = AsyncMock()
    client.handler._auditlog = SimpleNamespace(log_login_failure=audit)
    client.handler.backends["BasicAuth"].authenticate = AsyncMock(side_effect=RuntimeError("unavailable"))
    response = await client.post(LOGIN, headers={"Authorization": _basic(USER, "good")}, allow_redirects=False)
    assert response.status == 400
    assert audit.await_args.kwargs["kind"] == "service_error"
    _assert_no_fallback(client)


async def test_azure_has_no_password_grant():
    """A request body with credentials starts the redirect flow; no password grant exists."""
    msal_app = MagicMock()
    msal_app.initiate_auth_code_flow.return_value = {"state": "s1", "auth_uri": "https://login.example/authorize"}
    backend = AzureAuth(user_model=object)
    backend.get_finish_redirect_url = MagicMock(return_value=None)
    backend.get_redirect_uri = MagicMock(return_value="https://app.example/auth/azure/callback/")
    backend.get_msal_app = MagicMock(return_value=msal_app)
    backend._start_login = AsyncMock()
    backend._bind_login_browser = MagicMock(side_effect=lambda request, response: response)
    backend.redirect = MagicMock(side_effect=lambda url: url)

    response = await backend.authenticate(make_mocked_request("POST", LOGIN))

    assert response == "https://login.example/authorize"
    msal_app.acquire_token_by_username_password.assert_not_called()
    assert not hasattr(AzureAuth, "get_msal_client")
    assert await backend.get_payload(make_mocked_request("POST", LOGIN)) == [None, None]
