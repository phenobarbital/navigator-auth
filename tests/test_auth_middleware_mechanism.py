"""Integration tests for ``AuthHandler._auth_middleware`` recording the
authentication mechanism (``request[AUTH_MECHANISM_KEY]``) and for the CSRF
middleware acting on it (``navigator_auth/middlewares/csrf.py``).

A real aiohttp server is started with ``AuthHandler(secure_cookies=True,
enable_authdb=False, backends=("...NoAuth",))``, so the only authentication
paths are the two in ``_auth_middleware`` itself: the bearer-token path and the
``elif self.secure_cookies`` session-cookie fallback (``NoAuth`` registers no
middleware of its own). The session lives in the
real Redis-backed storage; a test-only route (excluded from authentication)
creates it, and the tests then present it either as a JWT (``Authorization:
Bearer``) or as the session cookie.

Requirements:
  - Redis running (``navigator_session.conf.SESSION_URL``).
"""

from http.cookies import SimpleCookie
from unittest.mock import AsyncMock, MagicMock
import warnings

import pytest
import pytest_asyncio
from aiohttp import DummyCookieJar, web
from aiohttp.test_utils import TestClient, TestServer
from navigator_session import SESSION_ID, SESSION_KEY

from navigator_auth.conf import (
    AUTH_MECHANISM_BEARER,
    AUTH_MECHANISM_COOKIE,
    AUTH_MECHANISM_KEY,
    AUTHORIZED_KEY,
    AUTHZ_BACKEND_KEY,
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    SECRET_KEY,
)
from navigator_auth.libs.csrf import generate_csrf_token, verify_csrf_token

pytestmark = [
    pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning"),
    pytest.mark.filterwarnings("ignore::DeprecationWarning"),
    pytest.mark.filterwarnings("ignore::jwt.warnings.InsecureKeyLengthWarning"),
    pytest.mark.asyncio(loop_scope="module"),
]

TEST_IDENTITY = "test_auth_mechanism_user"
TEST_EMAIL = "test_auth_mechanism@example.com"


async def _serve_app(secure_cookies: bool):
    """A real ``AuthHandler`` app plus two test-only routes.

    ``POST /_test/session`` (excluded from auth) creates a Redis session holding
    a user and returns its id. ``* /_test/whoami`` (protected) echoes what the
    middlewares left on the request.
    """
    from navigator_auth import AuthHandler
    from navigator_auth.decorators import allow_anonymous
    from navigator_auth.identities import AuthUser

    app = web.Application()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        auth = AuthHandler(
            secure_cookies=secure_cookies, enable_authdb=False, backends=("navigator_auth.backends.NoAuth",)
        )
        auth.setup(app)

    storage = auth.session.storage

    def _stamped(request: web.Request) -> bool:
        return AUTHORIZED_KEY in request or AUTHZ_BACKEND_KEY in request

    async def _create_session(request: web.Request):
        request[SESSION_KEY] = TEST_IDENTITY
        session = await storage.new_session(request, {SESSION_KEY: TEST_IDENTITY})
        user = AuthUser(id=TEST_IDENTITY, username=TEST_IDENTITY, email=TEST_EMAIL, data={"user_id": 7})
        await session.save_encoded_data(request, "user", user)
        return web.json_response({"session_id": request[SESSION_ID], "stamped": _stamped(request)})

    async def _whoami(request: web.Request):
        user = getattr(request, "user", None)
        return web.json_response(
            {
                "authenticated": request.get("authenticated", False),
                "mechanism": request.get(AUTH_MECHANISM_KEY),
                "session_id": request.get(SESSION_ID),
                "user": getattr(user, "username", None),
            }
        )

    @allow_anonymous
    async def _anonymous(request: web.Request):
        return web.json_response(
            {"authenticated": request.get("authenticated", False), "stamped": _stamped(request)}
        )

    class _AnonymousRead(web.View):
        """Only ``GET`` is anonymous."""

        @allow_anonymous
        async def get(self):
            return web.json_response({})

        async def post(self):
            return web.json_response({})

    @allow_anonymous()
    class _AnonymousView(web.View):
        async def post(self):
            return web.json_response({})

    app.router.add_post("/_test/session", _create_session)
    app.router.add_get("/_test/anonymous", _anonymous)
    app.router.add_view("/_test/anonymous_read", _AnonymousRead)
    app.router.add_view("/_test/anonymous_view", _AnonymousView)
    app.router.add_route("*", "/_test/whoami", _whoami)
    auth.add_exclude_list("/_test/session")

    server = TestServer(app)
    # No cookie jar: every test states its credentials explicitly.
    client = TestClient(server, cookie_jar=DummyCookieJar())
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        await client.start_server()

    yield client, auth

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        await client.close()


@pytest_asyncio.fixture(scope="module")
async def mechanism_app():
    """The app of ``_serve_app`` with the session-cookie fallback enabled."""
    async for served in _serve_app(secure_cookies=True):
        yield served


@pytest_asyncio.fixture(scope="module")
async def session_id(mechanism_app):
    client, _ = mechanism_app
    resp = await client.post("/_test/session")
    assert resp.status == 200, await resp.text()
    return (await resp.json())["session_id"]


def _session_cookie(auth, sid: str) -> str:
    """The ``Cookie`` header value the browser would send for this session."""
    storage = auth.session.storage
    cookie = SimpleCookie()
    cookie[storage.cookie_name] = storage._encoder({"session_id": sid})
    return cookie.output(header="", sep="").strip()


def _bearer(auth, sid: str, **claims) -> str:
    token, _, _, scheme = auth._idp.create_token(
        data={SESSION_ID: sid, SESSION_KEY: TEST_IDENTITY, "username": TEST_IDENTITY, **claims}
    )
    return f"{scheme} {token}"


def _csrf_headers(sid: str) -> dict:
    token = generate_csrf_token(SECRET_KEY, sid)
    cookie = SimpleCookie()
    cookie[CSRF_COOKIE_NAME] = token
    return {CSRF_HEADER_NAME: token, "Cookie": cookie.output(header="", sep="").strip()}


# ---------------------------------------------------------------------------
# No credential
# ---------------------------------------------------------------------------


async def test_no_credential_is_unauthorized(mechanism_app):
    client, _ = mechanism_app
    resp = await client.get("/_test/whoami")
    assert resp.status == 401


# ---------------------------------------------------------------------------
# Bearer path
# ---------------------------------------------------------------------------


async def test_bearer_records_bearer_mechanism(mechanism_app, session_id):
    client, auth = mechanism_app
    resp = await client.get("/_test/whoami", headers={"Authorization": _bearer(auth, session_id)})
    assert resp.status == 200, await resp.text()
    body = await resp.json()
    assert body["authenticated"] is True
    assert body["mechanism"] == AUTH_MECHANISM_BEARER
    assert body["session_id"] == session_id
    assert body["user"] == TEST_IDENTITY
    # not a cookie session: no CSRF cookie is issued
    assert CSRF_COOKIE_NAME not in resp.cookies


async def test_bearer_unsafe_request_is_exempt_from_csrf(mechanism_app, session_id):
    client, auth = mechanism_app
    resp = await client.post("/_test/whoami", headers={"Authorization": _bearer(auth, session_id)})
    assert resp.status == 200, await resp.text()
    assert (await resp.json())["mechanism"] == AUTH_MECHANISM_BEARER


# ---------------------------------------------------------------------------
# Cookie path (``elif self.secure_cookies``)
# ---------------------------------------------------------------------------


async def test_cookie_records_cookie_mechanism_and_issues_csrf_cookie(mechanism_app, session_id):
    client, auth = mechanism_app
    resp = await client.get("/_test/whoami", headers={"Cookie": _session_cookie(auth, session_id)})
    assert resp.status == 200, await resp.text()
    body = await resp.json()
    assert body["authenticated"] is True
    assert body["mechanism"] == AUTH_MECHANISM_COOKIE
    assert body["session_id"] == session_id
    assert body["user"] == TEST_IDENTITY
    csrf_cookie = resp.cookies.get(CSRF_COOKIE_NAME)
    assert csrf_cookie is not None
    assert verify_csrf_token(SECRET_KEY, session_id, csrf_cookie.value) is True


async def test_cookie_unsafe_request_without_csrf_is_forbidden(mechanism_app, session_id):
    client, auth = mechanism_app
    resp = await client.post("/_test/whoami", headers={"Cookie": _session_cookie(auth, session_id)})
    assert resp.status == 403
    assert "CSRF" in (resp.reason or "")


async def test_cookie_unsafe_request_with_csrf_is_allowed(mechanism_app, session_id):
    client, auth = mechanism_app
    csrf = _csrf_headers(session_id)
    headers = {
        CSRF_HEADER_NAME: csrf[CSRF_HEADER_NAME],
        "Cookie": f"{_session_cookie(auth, session_id)}; {csrf['Cookie']}",
    }
    resp = await client.post("/_test/whoami", headers=headers)
    assert resp.status == 200, await resp.text()
    assert (await resp.json())["mechanism"] == AUTH_MECHANISM_COOKIE


async def test_cookie_session_cannot_opt_out_with_junk_apikey(mechanism_app, session_id):
    """A cookie session must not skip the CSRF check by appending ``?apikey=``.

    With ``APIKeyAuth`` registered the junk key is rejected even earlier (403, this
    route did not opt in);
    here no API-key backend is loaded, so the request reaches the CSRF
    middleware as a cookie session and is refused there.
    """
    client, auth = mechanism_app
    resp = await client.post("/_test/whoami?apikey=junk", headers={"Cookie": _session_cookie(auth, session_id)})
    assert resp.status == 403


# ---------------------------------------------------------------------------
# Identity vault pages: ``@first_party_only()`` behind the real middleware
# ---------------------------------------------------------------------------

LINK = "/api/v1/user/identities/link/github"
MANAGE = "/api/v1/user/identities/manage"


@pytest.fixture
def vault(mechanism_app, monkeypatch):
    """Stub what lies behind the handlers: provider, database and template."""
    module = "navigator_auth.handlers.user_identities"
    _, auth = mechanism_app
    backend = MagicMock()
    backend.authorize_identity = AsyncMock(
        side_effect=lambda *_: web.Response(status=302, headers={"Location": "https://provider/authorize"})
    )
    store = MagicMock(list_for_user=AsyncMock(return_value=[]))
    parser = MagicMock(view=AsyncMock(side_effect=lambda *_, **__: web.Response(text="page")))
    monkeypatch.setattr(auth, "get_external_backend", lambda _: backend)
    monkeypatch.setattr(auth, "external_backends", lambda: [])
    monkeypatch.setattr(auth, "_parser", parser)
    monkeypatch.setattr(f"{module}.IdentityCipher", MagicMock())
    monkeypatch.setattr(f"{module}.BaseIdentityView._store", lambda _: store)
    return backend, store


@pytest.mark.parametrize("path, status", [(LINK, 302), (MANAGE, 200)])
async def test_vault_pages_accept_the_user(mechanism_app, session_id, vault, path, status):
    client, auth = mechanism_app
    for headers in ({"Cookie": _session_cookie(auth, session_id)}, {"Authorization": _bearer(auth, session_id)}):
        resp = await client.get(path, headers=headers, allow_redirects=False)
        assert resp.status == status, await resp.text()


@pytest.mark.parametrize("path", [LINK, MANAGE])
async def test_vault_pages_refuse_oauth2_clients(mechanism_app, session_id, vault, path):
    client, auth = mechanism_app
    backend, store = vault
    headers = {"Authorization": _bearer(auth, session_id, client_id="app", scope="admin")}
    resp = await client.get(path, headers=headers, allow_redirects=False)
    assert resp.status == 403
    backend.authorize_identity.assert_not_awaited()
    store.list_for_user.assert_not_awaited()


@pytest.mark.parametrize("path", [LINK, MANAGE])
async def test_vault_pages_need_authentication(mechanism_app, path):
    client, _ = mechanism_app
    assert (await client.get(path, allow_redirects=False)).status == 401


# ---------------------------------------------------------------------------
# ``secure_cookies=False``: no cookie fallback, and no anonymous pass-through
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture(scope="module")
async def open_cookie_app():
    """The same app as ``mechanism_app`` built with ``secure_cookies=False``."""
    async for served in _serve_app(secure_cookies=False):
        yield served


async def test_no_credential_is_unauthorized_without_secure_cookies(open_cookie_app):
    """A protected route without a bearer answers 401; the session cookie is not honoured."""
    client, auth = open_cookie_app
    resp = await client.get("/_test/whoami")
    assert resp.status == 401
    created = await client.post("/_test/session")
    sid = (await created.json())["session_id"]
    resp = await client.get("/_test/whoami", headers={"Cookie": _session_cookie(auth, sid)})
    assert resp.status == 401


async def test_bearer_is_served_without_secure_cookies(open_cookie_app):
    """A valid bearer is still served when secure_cookies is False."""
    client, auth = open_cookie_app
    created = await client.post("/_test/session")
    sid = (await created.json())["session_id"]
    resp = await client.get("/_test/whoami", headers={"Authorization": _bearer(auth, sid)})
    assert resp.status == 200, await resp.text()
    body = await resp.json()
    assert body["authenticated"] is True
    assert body["mechanism"] == AUTH_MECHANISM_BEARER


async def test_excluded_route_stays_open_without_secure_cookies(open_cookie_app):
    """An excluded route needs no credentials."""
    client, _ = open_cookie_app
    resp = await client.post("/_test/session")
    assert resp.status == 200, await resp.text()


@pytest.fixture
def served_app(request):
    """One of the two apps, resolved outside the event loop (an async test cannot set up an async fixture)."""
    return request.getfixturevalue(request.param)


@pytest.mark.parametrize("served_app", ["mechanism_app", "open_cookie_app"], indirect=True)
async def test_password_recovery_is_public(served_app):
    """Password recovery needs no credentials: its caller cannot log in."""
    client, _ = served_app
    resp = await client.get("/api/v1/password-recovery")
    assert resp.status == 400, await resp.text()


@pytest.mark.parametrize("served_app", ["mechanism_app", "open_cookie_app"], indirect=True)
@pytest.mark.parametrize(
    ("method", "path"),
    [("GET", "/_test/anonymous"), ("GET", "/_test/anonymous_read"), ("POST", "/_test/anonymous_view")],
)
async def test_allow_anonymous_opens_the_route(served_app, method, path):
    """A handler marked ``@allow_anonymous`` needs no credentials and is not authenticated by it."""
    client, _ = served_app
    resp = await client.request(method, path)
    assert resp.status == 200, await resp.text()
    assert (await resp.json()).get("authenticated", False) is False


@pytest.mark.parametrize("served_app", ["mechanism_app", "open_cookie_app"], indirect=True)
async def test_allow_anonymous_on_one_method_leaves_the_others_closed(served_app):
    """``POST`` of a view whose ``GET`` alone is anonymous still needs credentials."""
    client, _ = served_app
    resp = await client.post("/_test/anonymous_read")
    assert resp.status == 401, await resp.text()


@pytest.mark.parametrize("served_app", ["mechanism_app", "open_cookie_app"], indirect=True)
async def test_allow_anonymous_does_not_stamp_authorization(served_app):
    """An anonymous route is open, not authorized; an excluded route keeps its stamp."""
    client, _ = served_app
    resp = await client.get("/_test/anonymous")
    assert (resp.status, (await resp.json())["stamped"]) == (200, False)
    resp = await client.post("/_test/session")
    assert (resp.status, (await resp.json())["stamped"]) == (200, True)


async def test_allow_anonymous_identifies_a_cookie_session(mechanism_app, session_id):
    """A logged-in browser keeps its identity; a stale cookie is ignored, not refused."""
    client, auth = mechanism_app
    resp = await client.get("/_test/anonymous", headers={"Cookie": _session_cookie(auth, session_id)})
    assert resp.status == 200, await resp.text()
    assert (await resp.json())["authenticated"] is True
    resp = await client.get("/_test/anonymous", headers={"Cookie": _session_cookie(auth, "no-such-session")})
    assert resp.status == 200, await resp.text()
    assert (await resp.json())["authenticated"] is False
