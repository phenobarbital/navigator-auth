"""ADFS login: the callback only completes a flow this browser started here.

Regression tests for a login CSRF: ``ADFSAuth.auth_callback`` used to finish the
login when the ``state`` was unknown, replayed or unreadable, and never checked
that the browser finishing the flow was the one that had started it.
"""
import logging
import time
from unittest.mock import AsyncMock, Mock
from urllib.parse import parse_qs, urlencode, urlparse

import jwt
import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from cryptography.hazmat.primitives.asymmetric import rsa

from navigator_auth.backends import adfs, external

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class FakeStore:
    def __init__(self, broken=False):
        self.data, self.broken = {}, broken

    async def set(self, key, value, ttl=None):
        self.data[key] = value

    async def getdel(self, key):
        if self.broken:
            raise ConnectionError("redis down")
        return self.data.pop(key, None)

    async def consume_link(self, state):
        return None


@pytest.fixture
def backend(monkeypatch):
    for k, v in dict(ADFS_AUDIENCE="aud", ADFS_ISSUER="iss", ADFS_CLIENT_ID="cid",
                     ADFS_SAML_RELAY_RP=None).items():
        monkeypatch.setattr(adfs, k, v)
    monkeypatch.setattr(external, "PREFERRED_AUTH_SCHEME", "https")
    monkeypatch.setattr(adfs, "get_public_key", lambda *a, **k: KEY.public_key())
    b = adfs.ADFSAuth(user_model=Mock(), group_model=Mock(), identity=Mock())
    b.tenant_id, b.server = "adfs", "adfs.example.com"
    b.discovery_oid_uri = "https://adfs.example.com/x"
    b.authorize_uri = "https://adfs.example.com/adfs/oauth2/authorize/"
    b._token_uri = "https://adfs.example.com/adfs/oauth2/token"
    b._flow_store = FakeStore()
    now = int(time.time())
    token = jwt.encode({"aud": "aud", "iss": "iss", "iat": now, "exp": now + 600,
                        "upn": "attacker@example.com", "email": "attacker@example.com"},
                       KEY, algorithm="RS256")
    b.post = AsyncMock(return_value={"access_token": token, "token_type": "Bearer"})
    b.validate_user_info = AsyncMock(return_value={"token": "SESSION"})
    return b


def _request(path, cookies=None, **query):
    headers = {"Host": "app.example.com"}
    if cookies:
        headers["Cookie"] = "; ".join(f"{name}={value}" for name, value in cookies.items())
    return make_mocked_request("GET", f"{path}?{urlencode(query)}", headers=headers)


async def _start(backend, **query):
    """Start a login; return its state, the browser's cookies and the response."""
    response = await backend.authenticate(_request("/api/v1/auth/adfs", **query))
    state = parse_qs(urlparse(response.headers["Location"]).query)["state"][0]
    return state, {name: morsel.value for name, morsel in response.cookies.items()}, response


async def _finish(backend, state, cookies=None):
    return await backend._auth_callback_dispatch(
        _request("/auth/adfs/callback/", cookies, code="SECRET_CODE", state=state)
    )


async def _assert_rejected(backend, state, cookies=None, error: type[web.HTTPException] = web.HTTPForbidden):
    backend.post.reset_mock()
    backend.validate_user_info.reset_mock()
    with pytest.raises(error):
        await _finish(backend, state, cookies)
    backend.post.assert_not_awaited()  # the code is never redeemed
    backend.validate_user_info.assert_not_awaited()  # no session


@pytest.mark.asyncio
async def test_same_browser_logs_in_and_cookie_is_cleared(backend):
    state, cookies, started = await _start(backend)
    (morsel,) = started.cookies.values()
    assert morsel["httponly"] and morsel["secure"]
    assert morsel["samesite"] == "Lax"
    assert state not in morsel.key and state not in morsel.value

    response = await _finish(backend, state, cookies)

    assert response.status == 302
    backend.validate_user_info.assert_awaited_once()
    assert response.cookies[morsel.key]["max-age"] == "0"
    # The code is redeemed with the redirect_uri ADFS was given.
    assert backend.post.await_args.kwargs["data"]["redirect_uri"].endswith("/auth/adfs/callback/")


@pytest.mark.asyncio
async def test_two_tabs_finish_in_any_order(backend):
    first, first_cookies, _ = await _start(backend)
    second, second_cookies, _ = await _start(backend)
    jar = {**first_cookies, **second_cookies}
    assert len(jar) == 2
    assert (await _finish(backend, second, jar)).status == 302
    assert (await _finish(backend, first, jar)).status == 302


@pytest.mark.asyncio
async def test_unknown_state_is_rejected(backend):
    await _assert_rejected(backend, "never-issued")


@pytest.mark.asyncio
async def test_replayed_state_is_rejected(backend):
    state, cookies, _ = await _start(backend)
    await _finish(backend, state, cookies)
    await _assert_rejected(backend, state, cookies)


@pytest.mark.asyncio
async def test_state_started_by_another_browser_is_rejected(backend):
    """The attack: a genuine, unused state delivered to a victim's browser."""
    state, _, _ = await _start(backend)
    await _assert_rejected(backend, state)


@pytest.mark.asyncio
async def test_cookie_of_another_flow_is_rejected(backend):
    state, cookies, _ = await _start(backend)
    _, other, _ = await _start(backend)
    (name,), (value,) = cookies, other.values()
    await _assert_rejected(backend, state, {name: value})


@pytest.mark.asyncio
async def test_flow_store_outage_is_503(backend):
    backend._flow_store = FakeStore(broken=True)
    await _assert_rejected(backend, "whatever", error=web.HTTPServiceUnavailable)


@pytest.mark.asyncio
async def test_saml_relay_also_clears_the_cookie(backend, monkeypatch):
    monkeypatch.setattr(adfs, "ADFS_SAML_RELAY_RP", "Some RP")
    state, cookies, _ = await _start(backend)
    response = await _finish(backend, state, cookies)
    assert "IdpInitiatedSignOn.aspx" in response.headers["Location"]
    (name,) = cookies
    assert response.cookies[name]["max-age"] == "0"


@pytest.mark.asyncio
async def test_code_and_tokens_are_not_logged(backend):
    backend.validate_user_info.return_value = {"token": "SECRET_SESSION"}
    backend.logger = Mock(spec=logging.Logger, notice=Mock())
    state, cookies, _ = await _start(backend)
    response = await _finish(backend, state, cookies)
    assert "SECRET_SESSION" in response.headers["Location"]
    logged = repr(backend.logger.mock_calls)
    assert "SECRET_SESSION" not in logged
    assert "SECRET_CODE" not in logged
    assert backend.post.return_value["access_token"] not in logged
