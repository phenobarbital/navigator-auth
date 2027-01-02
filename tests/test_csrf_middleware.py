"""Tests for the CSRF double-submit-cookie protection (navigator_auth/middlewares/csrf.py).

Covers:
- token generation/verification (navigator_auth/libs/csrf.py)
- the cookie-only-session detection used to scope the check
- the middleware's request-side rejection and response-side cookie issuance
"""
import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from unittest.mock import AsyncMock, MagicMock

from types import SimpleNamespace

from navigator_auth.backends.abstract import BaseAuthBackend
from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.backends.oauth2.models import OAuthClient
from navigator_auth.conf import (
    AUTH_MECHANISM_KEY,
    AUTH_MECHANISM_COOKIE,
    AUTH_MECHANISM_BEARER,
    AUTH_MECHANISM_APIKEY,
    AUTH_MECHANISM_PARTNER,
    AUTH_MECHANISM_TOKEN,
    AUTH_MECHANISM_DJANGO,
)
from navigator_auth.libs.csrf import generate_csrf_token, verify_csrf_token
from navigator_auth.middlewares import csrf as csrf_module
from navigator_auth.middlewares.csrf import (
    csrf_form_token,
    csrf_middleware,
    _is_cookie_only_session,
    _valid_csrf_request,
)

SECRET = b"unit-test-secret-key-0123456789"
SESSION_ID = "session-abc-123"


# ---------------------------------------------------------------------------
# Token generation / verification
# ---------------------------------------------------------------------------

def test_generate_and_verify_roundtrip():
    token = generate_csrf_token(SECRET, SESSION_ID)
    assert verify_csrf_token(SECRET, SESSION_ID, token) is True


def test_verify_rejects_wrong_session():
    token = generate_csrf_token(SECRET, SESSION_ID)
    assert verify_csrf_token(SECRET, "other-session", token) is False


def test_verify_rejects_tampered_signature():
    token = generate_csrf_token(SECRET, SESSION_ID)
    nonce, signature = token.split(".", 1)
    tampered = f"{nonce}.{signature[:-1]}{'A' if signature[-1] != 'A' else 'B'}"
    assert verify_csrf_token(SECRET, SESSION_ID, tampered) is False


def test_verify_rejects_malformed_token():
    assert verify_csrf_token(SECRET, SESSION_ID, "not-a-valid-token") is False
    assert verify_csrf_token(SECRET, SESSION_ID, "") is False
    assert verify_csrf_token(SECRET, "", "whatever.sig") is False


def test_str_secret_is_accepted_and_matches_bytes_secret():
    """``AUTH_SECRET_KEY`` from the environment is a ``str`` (bytes only for the
    generated fallback): signing must not raise TypeError, and the token must
    verify with the equivalent bytes key."""
    str_secret = SECRET.decode("utf-8")
    token = generate_csrf_token(str_secret, SESSION_ID)
    assert verify_csrf_token(str_secret, SESSION_ID, token) is True
    assert verify_csrf_token(SECRET, SESSION_ID, token) is True


# ---------------------------------------------------------------------------
# Cookie-only-session detection
# ---------------------------------------------------------------------------

def test_cookie_only_session_true_when_authenticated_without_auth_header():
    request = make_mocked_request("POST", "/")
    request["authenticated"] = True
    assert _is_cookie_only_session(request) is True


def test_cookie_only_session_false_with_authorization_header():
    request = make_mocked_request(
        "POST", "/", headers={"Authorization": "Bearer sometoken"}
    )
    request["authenticated"] = True
    assert _is_cookie_only_session(request) is False


def test_cookie_only_session_false_when_not_authenticated():
    request = make_mocked_request("POST", "/")
    assert _is_cookie_only_session(request) is False


# ---------------------------------------------------------------------------
# _valid_csrf_request
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _patch_secret(monkeypatch):
    monkeypatch.setattr(csrf_module, "SECRET_KEY", SECRET)


def test_valid_csrf_request_accepts_matching_signed_token():
    token = generate_csrf_token(SECRET, SESSION_ID)
    request = make_mocked_request(
        "POST",
        "/",
        headers={csrf_module.CSRF_HEADER_NAME: token, "Cookie": f"{csrf_module.CSRF_COOKIE_NAME}={token}"},
    )
    assert _valid_csrf_request(request, SESSION_ID) is True


def test_valid_csrf_request_rejects_cookie_header_mismatch():
    token = generate_csrf_token(SECRET, SESSION_ID)
    other = generate_csrf_token(SECRET, SESSION_ID)
    request = make_mocked_request(
        "POST",
        "/",
        headers={csrf_module.CSRF_HEADER_NAME: token, "Cookie": f"{csrf_module.CSRF_COOKIE_NAME}={other}"},
    )
    assert _valid_csrf_request(request, SESSION_ID) is False


def test_valid_csrf_request_rejects_missing_header():
    token = generate_csrf_token(SECRET, SESSION_ID)
    request = make_mocked_request(
        "POST", "/", headers={"Cookie": f"{csrf_module.CSRF_COOKIE_NAME}={token}"}
    )
    assert _valid_csrf_request(request, SESSION_ID) is False


def test_valid_csrf_request_rejects_missing_session_id():
    token = generate_csrf_token(SECRET, SESSION_ID)
    request = make_mocked_request(
        "POST",
        "/",
        headers={csrf_module.CSRF_HEADER_NAME: token, "Cookie": f"{csrf_module.CSRF_COOKIE_NAME}={token}"},
    )
    assert _valid_csrf_request(request, None) is False


# ---------------------------------------------------------------------------
# Full middleware behaviour
# ---------------------------------------------------------------------------

async def _ok_handler(_request):
    return web.Response(text="ok")


@pytest.mark.asyncio
async def test_middleware_rejects_unsafe_cookie_only_request_without_token():
    request = make_mocked_request("POST", "/")
    request["authenticated"] = True
    request[csrf_module.SESSION_ID] = SESSION_ID

    with pytest.raises(web.HTTPForbidden):
        await csrf_middleware(request, _ok_handler)


@pytest.mark.asyncio
async def test_middleware_allows_unsafe_request_with_valid_token():
    token = generate_csrf_token(SECRET, SESSION_ID)
    request = make_mocked_request(
        "POST",
        "/",
        headers={csrf_module.CSRF_HEADER_NAME: token, "Cookie": f"{csrf_module.CSRF_COOKIE_NAME}={token}"},
    )
    request["authenticated"] = True
    request[csrf_module.SESSION_ID] = SESSION_ID

    response = await csrf_middleware(request, _ok_handler)
    assert response.status == 200


@pytest.mark.asyncio
async def test_middleware_exempts_bearer_authenticated_requests():
    request = make_mocked_request(
        "POST", "/", headers={"Authorization": "Bearer sometoken"}
    )
    request["authenticated"] = True
    request[csrf_module.SESSION_ID] = SESSION_ID

    # No CSRF cookie/header at all -- must NOT be rejected, since this
    # request cannot be forged cross-site.
    response = await csrf_middleware(request, _ok_handler)
    assert response.status == 200


@pytest.mark.asyncio
async def test_middleware_issues_cookie_when_missing_on_authenticated_response():
    request = make_mocked_request("GET", "/")
    request["authenticated"] = True
    request[csrf_module.SESSION_ID] = SESSION_ID

    response = await csrf_middleware(request, _ok_handler)
    set_cookie = response.cookies.get(csrf_module.CSRF_COOKIE_NAME)
    assert set_cookie is not None
    assert verify_csrf_token(SECRET, SESSION_ID, set_cookie.value) is True


@pytest.mark.asyncio
async def test_middleware_issues_cookie_with_str_secret_key(monkeypatch):
    """Regression: with ``AUTH_SECRET_KEY`` set, every authenticated request
    without an Authorization header (API key via ``?apikey=`` / ``X-API-KEY``,
    cookie sessions) answered 500 ``key: expected bytes or bytearray``."""
    monkeypatch.setattr(csrf_module, "SECRET_KEY", SECRET.decode("utf-8"))
    request = make_mocked_request("GET", "/?apikey=whatever")
    request["authenticated"] = True
    request[csrf_module.SESSION_ID] = SESSION_ID

    response = await csrf_middleware(request, _ok_handler)
    assert response.status == 200
    set_cookie = response.cookies.get(csrf_module.CSRF_COOKIE_NAME)
    assert set_cookie is not None
    assert verify_csrf_token(SECRET, SESSION_ID, set_cookie.value) is True


@pytest.mark.asyncio
async def test_middleware_does_not_reissue_a_still_valid_cookie():
    token = generate_csrf_token(SECRET, SESSION_ID)
    request = make_mocked_request(
        "GET", "/", headers={"Cookie": f"{csrf_module.CSRF_COOKIE_NAME}={token}"}
    )
    request["authenticated"] = True
    request[csrf_module.SESSION_ID] = SESSION_ID

    response = await csrf_middleware(request, _ok_handler)
    assert csrf_module.CSRF_COOKIE_NAME not in response.cookies


@pytest.mark.asyncio
async def test_middleware_noop_when_disabled(monkeypatch):
    monkeypatch.setattr(csrf_module, "ENABLE_CSRF_PROTECTION", False)
    request = make_mocked_request("POST", "/")
    request["authenticated"] = True
    request[csrf_module.SESSION_ID] = SESSION_ID

    response = await csrf_middleware(request, _ok_handler)
    assert response.status == 200


# ---------------------------------------------------------------------------
# Scope by authentication mechanism: API key / partner token are not CSRF
# ---------------------------------------------------------------------------

def _authenticated(method, path, mechanism=None, **kwargs):
    request = make_mocked_request(method, path, **kwargs)
    request["authenticated"] = True
    request[csrf_module.SESSION_ID] = SESSION_ID
    if mechanism is not None:
        request[AUTH_MECHANISM_KEY] = mechanism
    return request


@pytest.mark.parametrize(
    "mechanism",
    [
        AUTH_MECHANISM_APIKEY,
        AUTH_MECHANISM_PARTNER,
        AUTH_MECHANISM_TOKEN,
        AUTH_MECHANISM_DJANGO,
        AUTH_MECHANISM_BEARER,
    ],
)
def test_cookie_only_session_false_for_non_cookie_mechanisms(mechanism):
    # No Authorization header: the header heuristic alone would call this
    # cookie-only. The recorded mechanism must win.
    request = _authenticated("POST", "/?apikey=whatever", mechanism)
    assert _is_cookie_only_session(request) is False


def test_cookie_only_session_true_for_cookie_mechanism():
    request = _authenticated("POST", "/", AUTH_MECHANISM_COOKIE)
    assert _is_cookie_only_session(request) is True


def test_cookie_only_session_falls_back_to_header_heuristic_when_unmarked():
    # A backend that records no mechanism keeps the pre-0.28.5 behaviour.
    assert _is_cookie_only_session(_authenticated("POST", "/")) is True
    with_bearer = _authenticated("POST", "/", headers={"Authorization": "Bearer x"})
    assert _is_cookie_only_session(with_bearer) is False


@pytest.mark.asyncio
async def test_middleware_exempts_api_key_unsafe_requests():
    """Regression: since 0.28.2 a POST authenticated by ``?apikey=`` or
    ``X-API-KEY`` (no Authorization header, no CSRF cookie/header) was 403."""
    for request in (
        _authenticated("POST", "/?apikey=whatever", AUTH_MECHANISM_APIKEY),
        _authenticated("POST", "/", AUTH_MECHANISM_APIKEY, headers={"X-API-KEY": "whatever"}),
    ):
        response = await csrf_middleware(request, _ok_handler)
        assert response.status == 200
        # and no pointless CSRF cookie on an API-key response
        assert csrf_module.CSRF_COOKIE_NAME not in response.cookies


@pytest.mark.asyncio
async def test_middleware_exempts_partner_token_unsafe_request():
    # Partner-token auth leaves no session id on the request at all.
    request = make_mocked_request("POST", "/?auth=partner-token")
    request["authenticated"] = True
    request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_PARTNER

    response = await csrf_middleware(request, _ok_handler)
    assert response.status == 200


@pytest.mark.asyncio
async def test_middleware_still_rejects_cookie_session_with_junk_apikey_param():
    # The exemption keys on the validated mechanism, not on the query string.
    request = _authenticated("POST", "/?apikey=junk", AUTH_MECHANISM_COOKIE)
    with pytest.raises(web.HTTPForbidden):
        await csrf_middleware(request, _ok_handler)


def test_set_user_request_records_mechanism():
    class _Backend:
        user_property = "user"

    request = make_mocked_request("GET", "/")
    user = SimpleNamespace()
    BaseAuthBackend._set_user_request(_Backend(), request, user, mechanism=AUTH_MECHANISM_PARTNER)
    assert request["authenticated"] is True
    assert request[AUTH_MECHANISM_KEY] == AUTH_MECHANISM_PARTNER
    assert user.is_authenticated is True


def test_set_user_request_without_mechanism_records_nothing():
    class _Backend:
        user_property = "user"

    request = make_mocked_request("GET", "/")
    BaseAuthBackend._set_user_request(_Backend(), request, SimpleNamespace())
    assert request["authenticated"] is True
    assert AUTH_MECHANISM_KEY not in request


def _form_request(
    token_field=None,
    cookie=None,
    content_type="application/x-www-form-urlencoded",
):
    """Cookie-mechanism POST whose request.post() returns the given form."""
    headers = {"Content-Type": content_type}
    if cookie is not None:
        headers["Cookie"] = f"{csrf_module.CSRF_COOKIE_NAME}={cookie}"
    request = _authenticated(
        "POST",
        "/oauth2/consent",
        AUTH_MECHANISM_COOKIE,
        headers=headers,
    )
    form = {} if token_field is None else {csrf_module.CSRF_FORM_FIELD: token_field}
    request.post = AsyncMock(return_value=form)
    return request


@pytest.mark.asyncio
async def test_middleware_accepts_form_field_token():
    token = generate_csrf_token(SECRET, SESSION_ID)
    request = _form_request(token_field=token, cookie=token)

    response = await csrf_middleware(request, _ok_handler)

    assert response.status == 200
    request.post.assert_awaited_once_with()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "submitted",
    [
        lambda: generate_csrf_token(SECRET, SESSION_ID),
        lambda: generate_csrf_token(SECRET, "other-session"),
    ],
    ids=["differs-from-cookie", "signed-for-another-session"],
)
async def test_middleware_rejects_form_field_mismatch(submitted):
    cookie = generate_csrf_token(SECRET, SESSION_ID)
    request = _form_request(token_field=submitted(), cookie=cookie)

    with pytest.raises(web.HTTPForbidden):
        await csrf_middleware(request, _ok_handler)


@pytest.mark.asyncio
async def test_middleware_ignores_form_field_for_json():
    token = generate_csrf_token(SECRET, SESSION_ID)
    request = _form_request(
        token_field=token,
        cookie=token,
        content_type="application/json",
    )

    with pytest.raises(web.HTTPForbidden):
        await csrf_middleware(request, _ok_handler)

    request.post.assert_not_awaited()


def test_csrf_form_token_reuses_valid_cookie():
    token = generate_csrf_token(SECRET, SESSION_ID)
    request = _authenticated(
        "GET",
        "/oauth2/consent",
        AUTH_MECHANISM_COOKIE,
        headers={"Cookie": f"{csrf_module.CSRF_COOKIE_NAME}={token}"},
    )

    assert csrf_form_token(request) == token
    assert csrf_module.CSRF_REQUEST_KEY not in request


@pytest.mark.asyncio
async def test_csrf_form_token_minted_value_becomes_cookie():
    request = _authenticated("GET", "/oauth2/consent", AUTH_MECHANISM_COOKIE)

    token = csrf_form_token(request)
    response = await csrf_middleware(request, _ok_handler)

    assert token
    assert request[csrf_module.CSRF_REQUEST_KEY] == token
    assert response.cookies[csrf_module.CSRF_COOKIE_NAME].value == token


def test_csrf_form_token_none_without_session(monkeypatch):
    request = make_mocked_request("GET", "/oauth2/consent")
    assert csrf_form_token(request) is None

    request[csrf_module.SESSION_ID] = SESSION_ID
    monkeypatch.setattr(csrf_module, "ENABLE_CSRF_PROTECTION", False)
    assert csrf_form_token(request) is None


@pytest.mark.asyncio
async def test_consent_get_renders_csrf_token():
    request = make_mocked_request(
        "GET",
        "/oauth2/consent?client_id=client-1&csrf_token=attacker-value",
    )
    request[csrf_module.SESSION_ID] = SESSION_ID
    provider = object.__new__(Oauth2Provider)
    provider._parser = SimpleNamespace(view=AsyncMock(return_value=web.Response(text="consent")))
    client = OAuthClient(
        client_id="client-1",
        client_name="Client One",
        client_type="confidential",
        client_secret="secret",
        redirect_uris=["https://app.example.com/cb"],
    )
    provider.client_storage = SimpleNamespace(get_client=AsyncMock(return_value=client))
    # The review needs an authenticated browser session and its one-use store.
    user = SimpleNamespace(user_id=7)
    provider.logger = MagicMock()
    provider.check_session = AsyncMock(return_value={"user_id": 7})
    provider._decode_session_user = MagicMock(return_value=user)
    provider._resolve_resource_owner = AsyncMock(return_value=user)
    provider._session_auth_context = AsyncMock(return_value={})
    provider._flow_store = SimpleNamespace(set=AsyncMock())
    request["session"] = SimpleNamespace(session_id=SESSION_ID)

    response = await provider.consent(request)

    assert response.headers["Cache-Control"] == "no-store"
    params = provider._parser.view.await_args.kwargs["params"]
    assert params["client_id"] == "client-1"
    assert params["csrf_token"] != "attacker-value"
    assert verify_csrf_token(SECRET, SESSION_ID, params["csrf_token"])
    assert params["csrf_token"] == request[csrf_module.CSRF_REQUEST_KEY]
    assert params["approval_handle"]
    assert provider._flow_store.set.await_args.args[1]["owner"] == 7
