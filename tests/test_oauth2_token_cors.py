"""Browser access to the OAuth token endpoint."""

from unittest.mock import MagicMock

import aiohttp_cors
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from navigator_auth.backends.abstract import BaseAuthBackend
from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.conf import AUTH_EXCLUDE_LIST_KEY


@pytest.mark.asyncio
async def test_token_route_supports_cors(monkeypatch):
    app = web.Application()
    app[AUTH_EXCLUDE_LIST_KEY] = []
    monkeypatch.setattr(BaseAuthBackend, "configure", lambda self, app: None)
    provider = Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
    provider.configure(app)
    origin = "https://dashboard.example.org"
    cors = aiohttp_cors.setup(app, defaults={origin: aiohttp_cors.ResourceOptions()})
    resource = app.router["nav_oauth2_token_request"]
    assert [route.method for route in resource] == ["POST"]
    cors.add(next(iter(resource)))

    async with TestClient(TestServer(app)) as client:
        path = "/oauth2/token"
        preflight = await client.options(path, headers={"Origin": origin, "Access-Control-Request-Method": "POST"})
        assert preflight.status == 200, await preflight.text()
        assert preflight.headers["Access-Control-Allow-Origin"] == origin
        assert "POST" in preflight.headers["Access-Control-Allow-Methods"]
        response = await client.post(path, headers={"Origin": origin}, data={"grant_type": "unknown"})
        assert response.status == 400
        assert response.headers["Access-Control-Allow-Origin"] == origin
        assert (await client.get(path)).status == 405
