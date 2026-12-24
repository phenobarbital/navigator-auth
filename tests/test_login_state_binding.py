"""External logins are single-use and finish in the browser that started them.

ADFS has its own suite (``test_adfs_login_state.py``); these backends share the
``ExternalAuth._start_login`` / ``_claim_login`` pair with it.
"""
from unittest.mock import AsyncMock, MagicMock, Mock
from urllib.parse import parse_qs, urlencode, urlparse

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth.backends import azure, external, github, google, odoo, okta

BACKENDS = {
    "azure": azure.AzureAuth,
    "github": github.GithubAuth,
    "google": google.GoogleAuth,
    "odoo": odoo.OdooAuth,
    "okta": okta.OktaAuth,
}


class FakeStore:
    """In-memory flow store with single-use reads."""

    def __init__(self):
        self.data = {}

    async def set(self, key, payload, ttl):
        self.data[key] = payload

    async def getdel(self, key):
        return self.data.pop(key, None)

    async def consume_link(self, state):
        return None


def _fake_google(monkeypatch):
    client = MagicMock()
    client.openid_connect.authorization_url = lambda state, **_: f"https://idp.example.com/?state={state}"
    client.openid_connect.build_user_creds = AsyncMock(return_value={"id_token_jwt": "jwt"})
    client.openid_connect.get_user_info = AsyncMock(return_value={"sub": "u1"})
    monkeypatch.setattr(google, "Aiogoogle", lambda **_: client)


def _fake_msal(backend):
    def redeem(auth_code_flow, auth_response):
        # Only MSAL's own keys may reach it.
        assert not [key for key in auth_code_flow if key.startswith("_nav")]
        assert auth_code_flow["state"] == auth_response["state"]
        return {"access_token": "at", "token_type": "Bearer", "expires_in": 3600, "scope": "x"}

    app = MagicMock()
    app.initiate_auth_code_flow.side_effect = lambda **_: {
        "state": "azure-state",
        "auth_uri": "https://idp.example.com/?state=azure-state",
    }
    app.acquire_token_by_auth_code_flow.side_effect = redeem
    backend.get_msal_app = lambda token_cache=None: app
    backend.get_payload = AsyncMock(return_value=(None, None))
    backend.ensure_fresh_login_grant = AsyncMock(side_effect=lambda grant: grant)
    backend.capture_login_credential = AsyncMock()


@pytest.fixture(params=sorted(BACKENDS))
def backend(request, monkeypatch):
    monkeypatch.setattr(external, "PREFERRED_AUTH_SCHEME", "https")
    instance = BACKENDS[request.param](user_model=Mock(), identity=Mock())
    instance._flow_store = FakeStore()
    instance.authorize_uri = "https://idp.example.com/authorize"
    instance._token_uri = instance.userinfo_uri = instance._issuer = "https://idp.example.com/x"
    instance.build_user_info = Mock(return_value=({"id": "u1"}, "u1"))
    instance.validate_user_info = AsyncMock(return_value={"token": "SESSION"})
    instance.token_request = AsyncMock(
        return_value={"access_token": "at", "id_token": "idt", "token_type": "Bearer"}
    )
    instance.get = AsyncMock(return_value={"id": "u1", "email": "u1@example.com"})
    if request.param == "google":
        instance._credentials = {"client_id": "cid", "client_secret": "cs"}
        _fake_google(monkeypatch)
    elif request.param == "okta":
        monkeypatch.setattr(okta, "is_token_valid", AsyncMock(return_value=True))
        monkeypatch.setattr(okta, "is_id_token_valid", AsyncMock(return_value=True))
    elif request.param == "azure":
        _fake_msal(instance)
    return instance


def _request(path, cookies=None, **query):
    headers = {"Host": "app.example.com"}
    if cookies:
        headers["Cookie"] = "; ".join(f"{name}={value}" for name, value in cookies.items())
    return make_mocked_request("GET", f"{path}?{urlencode(query)}", headers=headers)


async def _start(backend):
    response = await backend.authenticate(_request(f"/auth/{backend._service_name}/login"))
    state = parse_qs(urlparse(response.headers["Location"]).query)["state"][0]
    return state, {name: morsel.value for name, morsel in response.cookies.items()}, response


async def _finish(backend, state, cookies=None):
    path = f"/auth/{backend._service_name}/callback/"
    return await backend._auth_callback_dispatch(_request(path, cookies, code="CODE", state=state))


async def _assert_rejected(backend, state, cookies=None):
    backend.validate_user_info.reset_mock()
    response = await _finish(backend, state, cookies)
    # Azure answers with its "try again" redirect, the others with a 403.
    assert response.status == 403 or "error=" in response.headers["Location"]
    backend.validate_user_info.assert_not_awaited()


@pytest.mark.asyncio
async def test_same_browser_logs_in_and_cookie_is_cleared(backend):
    state, cookies, started = await _start(backend)
    (morsel,) = started.cookies.values()
    assert morsel["httponly"] and morsel["secure"] and morsel["samesite"] == "Lax"

    response = await _finish(backend, state, cookies)

    assert "token=SESSION" in response.headers["Location"]
    backend.validate_user_info.assert_awaited_once()
    assert response.cookies[morsel.key]["max-age"] == "0"


@pytest.mark.asyncio
async def test_unknown_state_is_rejected(backend):
    await _assert_rejected(backend, "never-issued")


@pytest.mark.asyncio
async def test_state_started_by_another_browser_is_rejected(backend):
    state, _, _ = await _start(backend)
    await _assert_rejected(backend, state)


@pytest.mark.asyncio
async def test_replayed_state_is_rejected(backend):
    state, cookies, _ = await _start(backend)
    await _finish(backend, state, cookies)
    await _assert_rejected(backend, state, cookies)


@pytest.mark.asyncio
async def test_flow_store_outage_is_503(backend):
    backend._flow_store.getdel = AsyncMock(side_effect=ConnectionError("redis down"))
    with pytest.raises(web.HTTPServiceUnavailable):
        await _finish(backend, "whatever")
    backend.validate_user_info.assert_not_awaited()
