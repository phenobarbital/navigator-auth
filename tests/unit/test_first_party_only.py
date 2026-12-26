"""``first_party_only``: the user in person, not an OAuth2 client."""

import inspect
import re
import secrets
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from aiohttp import hdrs, web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request
from asyncdb.models import Model
from navigator_session import AUTH_SESSION_OBJECT, SESSION_KEY

from navigator_auth import AuthHandler
from navigator_auth.conf import AUTH_EXCLUDE_LIST_KEY, AUTH_MECHANISM_KEY
from navigator_auth.decorators import first_party_only
from navigator_auth.handlers import setup_handlers
from navigator_auth.handlers.clients import ClientManager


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


# ---------------------------------------------------------------------------
# Privileged operation matrix (spec §4 test_privileged_operation_matrix and
# test_admin_http_matrix; AC 1 and AC 2).
# ---------------------------------------------------------------------------

pytestmark = pytest.mark.filterwarnings(
    # navigator's base views return (not raise) HTTPException objects; the middleware path is not under test.
    "ignore:returning HTTPException object is deprecated:DeprecationWarning",
)

PRIVILEGED = (
    "/api/v1/permissions", "/api/v1/groups", "/api/v1/user_groups", "/api/v1/usergroups", "/api/v1/group_permissions",
    "/api/v1/users", "/api/v1/user_accounts", "/api/v1/user_identity", "/api/v1/user/identities",
    "/api/v1/partner/tokens", "/api/v1/oauth2/clients/", "/api/v1/security/",
    "/api/v2/user/set_password", "/api/v2/user/password_reset", "/api/v2/user/invitation", "/api/v2/user/gen_token",
)
OPEN = (
    "/api/v2/user/logout", "/api/v2/user/session", "/api/v2/user/profile", "/api/v2/user/in_session",
    "/api/v1/password-recovery", "/api/v1/forgot-password", "/api/v1/reset-password", "/auth/welcome/",
)
DELEGATED = {"user_id": 1, "client_id": "app", "scope": "default admin", "jti": "j"}
#: Reason phrase of the first-party gate. Other controls also answer 403, so the status alone proves nothing.
GATE_REASON = "Not available to OAuth2 clients"

#: Concrete value for each named segment of a canonical route.
SAMPLE = {
    "id": "1",
    "meta": "",
    "userid": "1",
    "provider": "github",
    "identity_id": "5f1c0b52-6a4e-4f1e-9c0e-2d7b8a9e1f10",
    "client_uid": "client-1",
    "token": "tok",
}
CLIENTS = "/api/v1/clients"
ROOT, ALICE = 1, 2
#: asyncdb Model entry points; a refused request must reach none of them.
DATA_METHODS = ("all", "filter", "get", "insert", "update", "updating", "delete", "save", "fetch")


#: Verbs the API serves. OPTIONS is never gated (the decorator skips it, see
#: test_options_is_not_checked); CONNECT and TRACE are not implemented by any view here.
SERVED_VERBS = (hdrs.METH_GET, hdrs.METH_HEAD, hdrs.METH_POST, hdrs.METH_PUT, hdrs.METH_PATCH, hdrs.METH_DELETE)


def _verbs(handler) -> list:
    """Served HTTP verbs a class-based view implements."""
    if not (inspect.isclass(handler) and issubclass(handler, web.View)):
        return []
    return [verb for verb in SERVED_VERBS if callable(getattr(handler, verb.lower(), None))]


def _routes():
    """Yield (method, canonical path, handler) for every route setup_handlers registers."""
    app = web.Application()
    setup_handlers(app, app.router)
    for route in app.router.routes():
        canonical = route.resource.canonical
        if route.method == "*":
            # A "*" route is an aiohttp view: expand it into the verbs its class implements.
            for verb in _verbs(route.handler):
                yield verb, canonical, route.handler
        elif route.method != hdrs.METH_OPTIONS:
            yield route.method, canonical, route.handler


def _concrete(canonical: str) -> str:
    """Fill each ``{name}`` segment of a canonical route with its sample value."""
    return re.sub(r"\{(\w+)\}", lambda match: SAMPLE[match.group(1)], canonical)


def _matches(prefixes, canonical: str) -> list:
    return [prefix for prefix in prefixes if canonical.startswith(prefix)]


_ROUTE_TABLE = sorted({(verb, canonical) for verb, canonical, _ in _routes()})
PRIVILEGED_CASES = [
    (verb, _concrete(canonical), canonical) for verb, canonical in _ROUTE_TABLE if _matches(PRIVILEGED, canonical)
]


def test_every_registered_route_is_classified():
    """A new route must be added to PRIVILEGED or OPEN on purpose."""
    offenders = []
    for verb, canonical in _ROUTE_TABLE:
        if len(_matches(PRIVILEGED, canonical) + _matches(OPEN, canonical)) != 1:
            offenders.append(f"{verb} {canonical}")
    assert not offenders, f"unclassified or doubly classified routes: {offenders}"


def test_matrix_entries_match_a_route():
    """A stale PRIVILEGED or OPEN entry fails, so the matrix cannot drift silently."""
    canonicals = [canonical for _, canonical in _ROUTE_TABLE]
    stale = [entry for entry in PRIVILEGED + OPEN if not any(c.startswith(entry) for c in canonicals)]
    assert not stale, f"matrix entries with no registered route: {stale}"


class _Session(dict):
    """Session double exposing ``decode`` and ``session_data`` like ``SessionData``."""

    def decode(self, key):
        return self.get(key)

    def session_data(self):
        return dict(self)


class _NoConnection:
    """Connection double: no database is opened."""

    def __init__(self, *args, **kwargs):
        pass

    async def __call__(self, request):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


@pytest.fixture
def gateway(monkeypatch):
    """Return build(clients=False) -> (app, data_calls, tokens).

    The real AuthHandler middleware and the setup_handlers routes run over HTTP.
    Only the revocation, generation and user-state lookups (Redis/DB) and the
    session store are replaced. Every asyncdb Model call is recorded, not run.
    """
    data_calls = []
    # The local AUTH_SECRET_KEY may be shorter than an HMAC-SHA256 key should be.
    monkeypatch.setattr("navigator_auth.backends.idp.SECRET_KEY", secrets.token_bytes(32))
    # Pin the scope baseline to the shipped default, so the local environment cannot refuse the token first.
    monkeypatch.setattr("navigator_auth.conf.OAUTH_UNDECLARED_HANDLER_SCOPES", ["default"])

    def _recorder(name):
        async def _record(*args, **kwargs):
            data_calls.append((name, kwargs))
            return []

        return _record

    for name in DATA_METHODS:
        monkeypatch.setattr(Model, name, _recorder(name))
    monkeypatch.setattr("navigator.views.abstract.ConnectionHandler", _NoConnection)

    def _build(clients: bool = False):
        app = web.Application()
        auth = AuthHandler(
            secure_cookies=True,
            enable_authdb=False,
            backends=("navigator_auth.backends.NoAuth",),
            authz_backends=(),
        )
        auth.setup(app)  # registers setup_handlers() and the middleware
        monkeypatch.setattr(auth, "_token_is_revoked", AsyncMock(return_value=False))
        monkeypatch.setattr(auth, "_device_token_revoked", AsyncMock(return_value=False))
        monkeypatch.setattr(auth, "_oauth_generation_ok", AsyncMock(return_value=True))
        monkeypatch.setattr(auth, "_user_enabled", AsyncMock(return_value=True))
        if clients:
            ClientManager.configure(app, CLIENTS)
        identities = {
            ROOT: {"user_id": ROOT, "username": "root", "groups": ["superuser"], "superuser": True},
            ALICE: {"user_id": ALICE, "username": "alice", "groups": ["users"]},
        }
        sessions = {}
        for user_id, info in identities.items():
            user = SimpleNamespace(username=info["username"], user_id=user_id, is_authenticated=True)
            sessions[user_id] = _Session({AUTH_SESSION_OBJECT: dict(info), SESSION_KEY: f"sid-{user_id}", "user": user})

        async def fake_get_session(request, userdata=None, new=False, ignore_cookie=True, **kwargs):
            # Bearer: the session of the token's subject (decoded here when the
            # caller passes no payload, as the guards do). Cookie: only when a
            # session cookie is presented, and then it is the superuser's session.
            if userdata is None and hdrs.AUTHORIZATION in request.headers:
                try:
                    _, userdata = auth._idp.decode_token(code=request.headers[hdrs.AUTHORIZATION].split(" ", 1)[-1])
                except Exception:
                    return None
            if isinstance(userdata, dict):
                return sessions.get(userdata.get("user_id"))
            if ignore_cookie or "sid" not in request.cookies:
                return None
            return sessions[ROOT]

        for target in (
            "navigator_auth.auth.get_session",
            "navigator_auth.decorators.get_session",
            "navigator_auth.handlers.guards.get_session",
            "navigator_auth.handlers.users.session.get_session",
            "navigator_auth.abac.guardian.get_session",
            "navigator.views.abstract.get_session",
        ):
            monkeypatch.setattr(target, fake_get_session)

        def _token(claims):
            token, _, _, scheme = auth._idp.create_token(data=claims)
            return f"{scheme} {token}"

        tokens = {
            "root": _token({"user_id": ROOT, "username": "root"}),
            "alice": _token({"user_id": ALICE, "username": "alice"}),
            "delegated": _token(dict(DELEGATED)),
        }
        return app, data_calls, tokens

    return _build


async def _call(client, method, path, authorization=None, cookie=False):
    headers = {}
    if authorization:
        headers[hdrs.AUTHORIZATION] = authorization
    if cookie:
        headers[hdrs.COOKIE] = "sid=1"
    return await client.request(method, path, headers=headers)


@pytest.mark.parametrize(
    "method, path, canonical", PRIVILEGED_CASES, ids=[f"{m} {c}" for m, _, c in PRIVILEGED_CASES]
)
@pytest.mark.asyncio
async def test_delegated_admin_is_refused_on_every_privileged_verb(gateway, method, path, canonical):
    """403 for a delegated owner/admin, with no handler side effect."""
    app, data_calls, tokens = gateway()
    async with TestClient(TestServer(app)) as client:
        resp = await _call(client, method, path, tokens["delegated"])
    assert (resp.status, resp.reason) == (403, GATE_REASON), f"{method} {path} ({canonical}) -> {resp.status}"
    assert data_calls == [], f"refused {method} {path} reached the data layer: {data_calls}"


@pytest.mark.parametrize("bearer, status", [("delegated", 403), ("unresolved", 401)])
@pytest.mark.asyncio
async def test_privileged_cookie_does_not_upgrade_a_bearer(gateway, bearer, status):
    """The superuser cookie session is ignored when the request presents a delegated or unresolved bearer."""
    app, data_calls, tokens = gateway()
    authorization = tokens["delegated"] if bearer == "delegated" else "Bearer not-a-valid-token"
    async with TestClient(TestServer(app)) as client:
        resp = await _call(client, "GET", "/api/v1/permissions", authorization, cookie=True)
    assert resp.status == status, f"{bearer} bearer with a superuser cookie -> {resp.status}"
    if bearer == "delegated":
        assert resp.reason == GATE_REASON
    assert data_calls == []


@pytest.mark.asyncio
async def test_first_party_keeps_its_result_and_its_denials(gateway):
    """A login token or cookie reaches the role/ABAC decision, whatever it is."""
    app, data_calls, tokens = gateway()
    async with TestClient(TestServer(app)) as client:
        # A login token passes the first-party gate and reaches the handler. The profile
        # body needs authdb, which this app does not configure, so only the gate is asserted.
        allowed = await _call(client, "GET", "/api/v2/user/profile", tokens["root"])
        assert allowed.status not in (401, 403), f"{allowed.status} {await allowed.text()}"
        # An ordinary login is refused by the role decision, not by the OAuth2 gate.
        denied = await _call(client, "GET", "/api/v1/permissions", tokens["alice"])
    assert denied.status == 403
    assert "OAuth2" not in (denied.reason or "")
    assert data_calls == [], "the refused login reached the data layer"


@pytest.mark.parametrize("path", ["/api/v2/user/profile", "/api/v2/user/session"])
@pytest.mark.asyncio
async def test_open_routes_accept_delegated_tokens(gateway, path):
    """AC 2: OPEN routes are not refused for an OAuth2 client by first_party_only.

    The fixture pins the scope baseline to ``default``, so any refusal here could only
    come from the first-party gate, which must not apply.
    """
    app, _, tokens = gateway()
    async with TestClient(TestServer(app)) as client:
        resp = await _call(client, "GET", path, tokens["delegated"])
    assert resp.status not in (401, 403), f"GET {path} -> {resp.status} {resp.reason}"


@pytest.mark.asyncio
async def test_token_create_is_first_party_only(gateway):
    """/api/v1/token/create is registered by AuthHandler.setup, outside setup_handlers (POST only)."""
    app, data_calls, tokens = gateway()
    async with TestClient(TestServer(app)) as client:
        anonymous = await _call(client, "POST", "/api/v1/token/create")
        delegated = await _call(client, "POST", "/api/v1/token/create", tokens["delegated"])
    assert anonymous.status == 401
    assert (delegated.status, delegated.reason) == (403, GATE_REASON)
    assert data_calls == []


@pytest.mark.parametrize(
    "method, path",
    [
        ("PUT", CLIENTS),
        ("POST", f"{CLIENTS}/1"),
        ("PATCH", f"{CLIENTS}/1"),
        ("HEAD", CLIENTS),
        ("GET", f"{CLIENTS}/1"),
        ("GET", f"{CLIENTS}/:meta"),
    ],
)
@pytest.mark.asyncio
async def test_client_manager_refuses_delegated_verbs(gateway, method, path):
    """ClientManager is registered outside setup_handlers: its gated verbs refuse OAuth2 clients."""
    app, data_calls, tokens = gateway(clients=True)
    async with TestClient(TestServer(app)) as client:
        resp = await _call(client, method, path, tokens["delegated"])
    assert (resp.status, resp.reason) == (403, GATE_REASON), f"{method} {path} -> {resp.status}"
    assert data_calls == []


@pytest.mark.asyncio
async def test_client_collection_get_stays_public(gateway):
    """The anonymous collection GET of ClientManager is public and stays 200."""
    app, _, _ = gateway(clients=True)
    app[AUTH_EXCLUDE_LIST_KEY].append(CLIENTS)
    async with TestClient(TestServer(app)) as client:
        resp = await _call(client, "GET", CLIENTS)
    # Public: never refused. An empty collection is 204 No Content in navigator's base view.
    assert resp.status in (200, 204), resp.status
