"""Exercise OAuth2 and BasicAuth against the same Redis identity."""

from unittest.mock import AsyncMock

import pytest

from navigator_auth import conf as auth_conf
from navigator_auth.libs.login_device import DEVICE_COOKIE, decode_device_cookie, owner_tag
from navigator_auth.templates import TemplateParser
from tests.test_login_attempts import _guard, _login, login_app, pool, user
from tests.test_mfa_review_fixes_oauth2 import AUTHORIZE_PARAMS, TEMPLATES, _app, _request, provider, gate
from tests.test_login_pow import solve

pytestmark = pytest.mark.asyncio


def _authorize_data(**extra) -> dict:
    """Return a complete browser authorization request for form assertions."""
    return {
        **AUTHORIZE_PARAMS,
        "resource": "https://resource.example",
        **extra,
    }


async def test_render_login_challenge_keeps_authorize_params(provider) -> None:
    """The 401 page carries proof work, every authorize field, and no-store."""
    provider._parser = TemplateParser(directory=TEMPLATES)
    data = _authorize_data(device_user_code="ABCD-EFGH")

    response = await provider._render_login_challenge(
        _request(_app()),
        data,
        {"challenge": "v1.challenge.3.999.signature", "bits": 3},
    )

    assert response.status == 401
    assert response.headers["Cache-Control"] == "no-store"
    for key, value in data.items():
        assert f'name="{key}" value="{value}"' in response.text
    assert 'name="pow" id="login-pow" value=""' in response.text
    assert 'data-challenge="v1.challenge.3.999.signature" data-bits="3"' in response.text
    assert 'value="Sign in" disabled' in response.text
    assert "crypto?.subtle" in response.text
    assert "crypto.subtle.digest" in response.text
    assert "if (!field.value) event.preventDefault()" in response.text
    assert "This browser cannot complete the check." in response.text
    assert 'name="unlock_code"' not in response.text


async def test_oauth2_form_challenge_and_lock_pages(provider, gate, pool, user, monkeypatch) -> None:
    """The form renders proof and unlock pages without a blind session."""
    provider._parser = TemplateParser(directory=TEMPLATES)
    provider._login_guard = _guard(
        pool,
        device_mode=True,
        max_attempts=3,
        challenge_attempts=1,
    )
    monkeypatch.setattr(auth_conf, "AUTH_LOGIN_POW_BITS", 3)
    monkeypatch.setattr(gate, "decide_result", "session")
    data = _authorize_data()
    provider.get_login_form = AsyncMock(return_value=(user, "good", data))
    provider._idp.authenticate_credentials = AsyncMock(return_value={"user_id": 7, "is_active": True, "username": user})

    await provider._login_guard.failure(_request(_app()), user)
    response = await provider.auth_login(_request(_app()))

    assert response.status == 401
    assert response.headers["Cache-Control"] == "no-store"
    assert DEVICE_COOKIE not in response.cookies
    assert 'data-bits="3"' in response.text
    provider._idp.authenticate_credentials.assert_not_awaited()
    provider._create_user_session.assert_not_awaited()

    challenge = response.text.split('data-challenge="', 1)[1].split('"', 1)[0]
    provider.get_login_form = AsyncMock(
        return_value=(user, "good", {**data, "pow": solve({"challenge": challenge, "bits": 3})})
    )
    response = await provider.auth_login(_request(_app()))

    assert response.status == 302
    assert DEVICE_COOKIE in response.cookies
    provider._create_user_session.assert_awaited_once()

    for _ in range(2):
        await provider._login_guard.failure(_request(_app()), user)
    response = await provider.auth_login(_request(_app()))
    assert response.status == 401
    locked_challenge = response.text.split('data-challenge="', 1)[1].split('"', 1)[0]
    locked_bits = int(response.text.split('data-bits="', 1)[1].split('"', 1)[0])
    provider.get_login_form = AsyncMock(
        return_value=(
            user,
            "good",
            {**data, "pow": solve({"challenge": locked_challenge, "bits": locked_bits})},
        )
    )
    response = await provider.auth_login(_request(_app()))

    assert response.status == 429
    assert response.headers["Cache-Control"] == "no-store"
    assert 0 < int(response.headers["Retry-After"]) <= 30
    assert 'name="unlock_code"' in response.text
    assert DEVICE_COOKIE not in response.cookies
    for key, value in data.items():
        assert f'name="{key}" value="{value}"' in response.text
    assert provider._create_user_session.await_count == 1


async def test_oauth2_form_shares_device_mode_counters(provider, pool, user, login_app, monkeypatch) -> None:
    """Failures on the form and API are one per-user counter namespace."""
    provider._parser = TemplateParser(directory=TEMPLATES)
    guard = _guard(
        pool,
        device_mode=True,
        max_attempts=3,
        challenge_attempts=2,
    )
    provider._login_guard = guard
    login_app.handler.backends["BasicAuth"]._login_guard = _guard(
        pool,
        device_mode=True,
        max_attempts=3,
        challenge_attempts=2,
    )
    monkeypatch.setattr(auth_conf, "AUTH_LOGIN_POW_BITS", 3)
    data = _authorize_data()
    provider.get_login_form = AsyncMock(return_value=(user, "bad", data))
    provider._idp.authenticate_credentials = login_app.handler.backends["BasicAuth"]._idp.authenticate_credentials

    assert (await _login(login_app)).status == 403
    with pytest.raises(Exception):
        await provider.auth_login(_request(_app()))

    response = await _login(login_app)
    assert response.status == 401
    assert (await response.json())["code"] == "challenge_required"
    response = await provider.auth_login(_request(_app()))
    assert response.status == 401
    assert 'data-challenge="' in response.text
    provider._create_user_session.assert_not_awaited()


@pytest.mark.parametrize("flow", ["plain", "trusted", "verify"])
async def test_cookie_owner_on_completed_form(provider, gate, pool, user, monkeypatch, flow: str) -> None:
    """Each completed password flow binds its cookie to the verified user."""
    provider._login_guard = _guard(pool, device_mode=True)
    provider._idp.authenticate_credentials = AsyncMock(
        return_value={"user_id": 7, "is_active": True, "username": "bob"}
    )
    provider.get_login_form = AsyncMock(return_value=(f"conflicting-{user}", "good", _authorize_data()))

    if flow == "plain":
        monkeypatch.setattr(auth_conf, "AUTH_BASIC_2FA_ENABLED", False)
        response = await provider.auth_login(_request(_app()))
    elif flow == "trusted":
        monkeypatch.setattr(gate, "decide_result", "trusted")
        response = await provider.auth_login(_request(_app()))
    else:
        response = await provider.auth_login(_request(_app()))
        assert response.status == 200
        assert DEVICE_COOKIE not in response.cookies
        provider.get_payload = AsyncMock(
            return_value={
                **_authorize_data(),
                "challenge": "chal-1",
                "provider": "otp",
                "code": "123456",
            }
        )
        response = await provider.auth_login_mfa(_request(_app(), "/oauth2/login/mfa"))

    assert response.status == 302
    cookie = decode_device_cookie(response.cookies[DEVICE_COOKIE].value)
    assert cookie is not None
    assert cookie.owner == owner_tag("bob")
    assert cookie.owner != owner_tag(f"conflicting-{user}")
