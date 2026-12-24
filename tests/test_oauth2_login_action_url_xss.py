"""HOTFIX-OAUTH-XSS-1 — ``GET /oauth2/login`` never reflects ``action_url`` from the query.

Real aiohttp requests (``make_mocked_request`` with a real router) and the real
``TemplateParser`` rendering the shipped ``oauth/login.html``.
"""

import re
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from yarl import URL

from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.templates import TemplateParser

TEMPLATES = Path(__file__).resolve().parents[1] / "navigator_auth" / "assets" / "templates"
LOGIN_PATH = "/oauth2/login"
HOSTILE = '"><script>alert(1)</script>'


async def _noop(request):  # pragma: no cover - route placeholder
    return web.Response()


def _app() -> web.Application:
    app = web.Application()
    app.router.add_route("*", LOGIN_PATH, _noop, name="nav_oauth2_login")
    return app


@pytest.fixture
def provider():
    prov = Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
    prov._parser = TemplateParser(directory=TEMPLATES)
    prov._upstream_providers = lambda: ["azure", "adfs"]
    return prov


async def _get(provider, query: dict):
    url = URL(LOGIN_PATH).with_query(query)
    request = make_mocked_request("GET", str(url), app=_app())
    response = await provider.auth_login(request)
    assert response.status == 200
    return response.text


@pytest.mark.asyncio
@pytest.mark.parametrize("hostile", [HOSTILE, "https://evil.example/steal"])
async def test_query_action_url_is_ignored(provider, hostile):
    html = await _get(provider, {"action_url": hostile, "client_id": "c"})
    assert hostile not in html
    assert "<script>alert(1)</script>" not in html
    assert "evil.example" not in html
    assert f'<form name="authForm" action="{LOGIN_PATH}"' in html
    assert f'href="{LOGIN_PATH}?provider=azure' in html


@pytest.mark.asyncio
async def test_hostile_values_are_escaped_in_inputs(provider):
    query = {
        "client_id": HOSTILE,
        "state": HOSTILE,
        "redirect_uri": HOSTILE,
        "device_user_code": "",
    }
    html = await _get(provider, query)
    assert "<script>alert(1)</script>" not in html
    assert 'name="state" value="&#34;&gt;&lt;script&gt;' in html
    assert 'name="client_id" value="&#34;&gt;&lt;script&gt;' in html


@pytest.mark.asyncio
async def test_provider_link_values_are_urlencoded(provider):
    html = await _get(provider, {"state": "a&b=c\"'<x>", "redirect_uri": "https://app.example/cb?x=1&y=2"})
    link = re.search(r'<a href="([^"]+)"', html).group(1)
    assert "state=a%26b%3Dc%22%27%3Cx%3E" in link
    assert "redirect_uri=https%3A//app.example/cb%3Fx%3D1%26y%3D2" in link
    assert "<x>" not in link and '"' not in link


@pytest.mark.asyncio
async def test_legitimate_authorize_request_renders(provider):
    query = {"response_type": "code", "client_id": "c1", "state": "s-1", "scope": "default"}
    html = await _get(provider, query)
    assert f'action="{LOGIN_PATH}"' in html
    assert 'name="client_id" value="c1"' in html
    assert f'href="{LOGIN_PATH}?provider=azure&amp;response_type=code&amp;client_id=c1' in html


@pytest.mark.asyncio
async def test_device_flow_forms_keep_real_action(provider):
    html = await _get(provider, {"device_user_code": "ABCD-EFGH", "action_url": "https://evil.example/"})
    assert "evil.example" not in html
    assert f'<form method="get" action="{LOGIN_PATH}">' in html
    assert 'name="device_user_code" value="ABCD-EFGH"' in html
    assert 'name="provider" value="azure"' in html
    assert 'name="provider" value="adfs"' in html
