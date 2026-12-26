"""ClientManager behind the real authentication and ABAC middlewares."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import hdrs, web
from aiohttp.test_utils import TestClient, TestServer
from navigator_session import AUTH_SESSION_OBJECT

from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies.adapter import PolicyAdapter
from navigator_auth.abac.storages.yaml_storage import YAMLStorage
from navigator_auth.conf import AUTH_EXCLUDE_LIST_KEY
from navigator_auth.handlers.clients import ClientManager
from navigator_auth.models import TenantClient

pytestmark = [
    pytest.mark.asyncio,
    # navigator's base HEAD returns (not raises) HTTPNoContent.
    pytest.mark.filterwarnings("ignore:returning HTTPException object is deprecated:DeprecationWarning"),
    pytest.mark.filterwarnings("ignore::jwt.warnings.InsecureKeyLengthWarning"),
    pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning"),
]

CLIENTS = "/api/v1/clients"
SECRET = "top-secret"
#: Columns that moved to ``oauth_clients``; the tenant endpoint knows none of them.
OAUTH_COLUMNS = (
    "client_secret",
    "client_type",
    "redirect_uris",
    "default_scopes",
    "allowed_grant_types",
    "token_endpoint_auth_method",
    "registration_source",
    "enforce_access_gate",
    "user_id",
    "expiration_date",
    "policy_uri",
    "client_logo_uri",
)
WRITE = {"client_name": "Acme", "subdomain_prefix": "acme"}
PACK = (
    Path(__file__).resolve().parents[1] / "navigator_auth" / "abac" / "default_policies" / "auth_crud_admin_access.yaml"
)

#: The pack plus a route-wide allow: ABAC must never be the reason for a refusal.
#: (the engine maps HTTP verbs to uri:read/uri:write/uri:delete, so those are granted
#: explicitly rather than with a wildcard).
TEST_POLICY = {
    "name": "clients_endpoint_test_uri",
    "policy_type": "resource",
    "effect": "ALLOW",
    # "clients*" covers the collection and ":meta"; item paths need "clients/**".
    "resources": ["uri:/api/v1/clients*", "uri:/api/v1/clients/**"],
    "actions": ["uri:read", "uri:write", "uri:delete"],
    "subjects": {"groups": ["*"]},
    "priority": 100,
    "enforcing": True,
}

IDENTITIES = {
    "alice": {"user_id": 2, "username": "alice", "groups": ["users"]},
    "root": {"user_id": 1, "username": "root", "groups": ["superuser"], "superuser": True},
}


class FakeSession(dict):
    """Session double exposing ``decode`` like ``SessionData``."""

    def decode(self, key):
        return self.get(key)


class FakeConnectionHandler:
    """Connection double: no database is opened."""

    def __init__(self, *args, **kwargs):
        pass

    async def __call__(self, request):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class SessionlessBackend:
    """Authorization backend: every request is authorized, none authenticated."""

    async def check_authorization(self, request) -> bool:
        return True


def _pack_policies() -> list:
    """Parse the shipped pack and append the route-wide test policy."""
    assert PACK.exists(), f"policy pack missing: {PACK}"
    parsed = YAMLStorage._parse_file(PACK)
    parsed.append(dict(TEST_POLICY))
    policies, warnings = PolicyAdapter.adapt_batch(parsed)
    assert not warnings, warnings
    assert len(policies) == 11
    return policies


def _row(**overrides) -> dict:
    """One stored tenant row: platform columns only."""
    row = {
        "client_id": 1,
        "client_uid": "uid-1",
        "client": "acme",
        "client_name": "Acme",
        "client_slug": "acme",
        "subdomain_prefix": "acme",
        "description": "",
        "is_active": True,
        "auth_backends": [],
        "attributes": {},
        "branding": {},
        "slideshow": [],
    }
    row.update(overrides)
    return row


def _no_secret(payload) -> None:
    """Assert neither the credential column nor its value was serialized."""
    text = str(payload)
    assert "client_secret" not in text
    assert SECRET not in text


@pytest.fixture
def make_app(monkeypatch):
    """Return a factory: make_app(pdp=True, excluded=False, sessionless=False) -> (app, calls, tokens)."""
    calls = []
    sessions = {}

    async def fake_all(*, _connection=None, **kwargs):
        calls.append(("all", kwargs))
        return [TenantClient(**_row())]

    async def fake_filter(*args, _connection=None, **kwargs):
        calls.append(("filter", kwargs))
        return [TenantClient(**_row())]

    async def fake_get(*, _connection=None, **kwargs):
        calls.append(("get", kwargs))
        return TenantClient(**_row())

    async def fake_insert(self, *, _connection=None, **kwargs):
        calls.append(("insert", {**self.to_dict(), **kwargs}))
        return _row(**{k: v for k, v in self.to_dict().items() if k in TenantClient.get_columns()})

    async def fake_update(self, *, _connection=None, **kwargs):
        calls.append(("update", {**self.to_dict(), **kwargs}))
        return _row(**{k: v for k, v in self.to_dict().items() if k in TenantClient.get_columns()})

    async def fake_updating(*args, _filter=None, _connection=None, **kwargs):
        calls.append(("updating", {**kwargs, "_filter": _filter}))
        return _row(**{k: v for k, v in kwargs.items() if k in TenantClient.get_columns()})

    for name, fn in (
        ("all", fake_all),
        ("filter", fake_filter),
        ("get", fake_get),
        ("insert", fake_insert),
        ("update", fake_update),
        ("updating", fake_updating),
    ):
        monkeypatch.setattr(TenantClient, name, fn)
    monkeypatch.setattr("navigator.views.abstract.ConnectionHandler", FakeConnectionHandler)
    # AuditLog() resolves the local hostname on construction.
    monkeypatch.setattr("navigator_auth.abac.pdp.AuditLog", MagicMock())

    def _build(pdp: bool = True, excluded: bool = False, sessionless: bool = False):
        from navigator_auth import AuthHandler

        calls.clear()
        app = web.Application()
        auth = AuthHandler(
            secure_cookies=True,
            enable_authdb=False,
            backends=("navigator_auth.backends.NoAuth",),
            authz_backends=(),
        )
        auth.setup(app)
        # No Redis here: no token was ever revoked.
        monkeypatch.setattr(auth, "_token_is_revoked", AsyncMock(return_value=False))
        if sessionless:
            auth._authz_backends = [SessionlessBackend()]
        if excluded:
            app[AUTH_EXCLUDE_LIST_KEY].append(CLIENTS)
        if pdp:
            storage = MagicMock()
            storage.load_policies = AsyncMock(return_value=[])
            storage.close = AsyncMock()
            pdp_instance = PDP(storage=storage, policies=_pack_policies())
            pdp_instance._auditlog = MagicMock(log=AsyncMock())
            pdp_instance.setup(app)
        ClientManager.configure(app, CLIENTS)

        for name, info in IDENTITIES.items():
            user = SimpleNamespace(username=name, user_id=info["user_id"], is_authenticated=True)
            sessions[name] = FakeSession({AUTH_SESSION_OBJECT: dict(info), "user": user})

        async def fake_get_session(request, userdata=None, new=False, ignore_cookie=True, **kwargs):
            payload = userdata if isinstance(userdata, dict) else None
            if payload is None:
                header = request.headers.get(hdrs.AUTHORIZATION)
                if not header:
                    return None
                token = header.split(" ", 1)[-1]
                try:
                    _, payload = auth._idp.decode_token(code=token)
                except Exception:
                    return None
            if not payload:
                return None
            return sessions.get(payload.get("username"))

        for target in (
            "navigator_auth.auth.get_session",
            # policy_allows() builds the guard's ABAC context from this one.
            "navigator_auth.decorators.get_session",
            "navigator_auth.handlers.guards.get_session",
            "navigator_auth.abac.guardian.get_session",
            "navigator.views.abstract.get_session",
        ):
            monkeypatch.setattr(target, fake_get_session)

        tokens = {}
        for name in IDENTITIES:
            token, _, _, scheme = auth._idp.create_token(
                data={"user_id": IDENTITIES[name]["user_id"], "username": name}
            )
            tokens[name] = f"{scheme} {token}"
        return app, calls, tokens

    return _build


async def _request(client, method, path, token=None, body=None):
    headers = {"Authorization": token} if token else None
    kwargs = {"headers": headers}
    if body is not None:
        kwargs["json"] = body
    return await client.request(method, path, **kwargs)


BEHAVIOUR = [
    # method, path, anonymous, authenticated, superuser
    ("GET", CLIENTS, 200, 200, 200),
    ("GET", f"{CLIENTS}/1", 401, 200, 200),
    ("PUT", CLIENTS, 401, 403, 201),
    ("PATCH", f"{CLIENTS}/1", 401, 403, 202),
    ("POST", f"{CLIENTS}/1", 401, 403, 202),
    ("DELETE", f"{CLIENTS}/1", 401, 405, 405),
]

NO_PDP_BEHAVIOUR = [
    # method, path, anonymous, authenticated (superuser or not)
    ("GET", CLIENTS, 200, 200),
    ("GET", f"{CLIENTS}/1", 401, 200),
    ("PUT", CLIENTS, 401, 403),
    ("PATCH", f"{CLIENTS}/1", 401, 403),
    ("POST", f"{CLIENTS}/1", 401, 403),
    ("DELETE", f"{CLIENTS}/1", 401, 405),
]


@pytest.mark.asyncio
async def test_behaviour_with_pdp(make_app):
    app, calls, tokens = make_app(pdp=True)
    async with TestClient(TestServer(app)) as client:
        for method, path, anonymous, authenticated, superuser in BEHAVIOUR:
            body = WRITE if method in ("PUT", "POST", "PATCH") else None
            for label, token, expected in (
                ("anonymous", None, anonymous),
                ("authenticated", tokens["alice"], authenticated),
                ("superuser", tokens["root"], superuser),
            ):
                calls.clear()
                resp = await _request(client, method, path, token, body)
                assert (
                    resp.status == expected
                ), f"{label} {method} {path} -> {resp.status}, expected {expected}: {await resp.text()}"
                if expected >= 400:
                    assert calls == [], f"refused {label} {method} {path} made {calls}"
                if expected in (200, 201, 202):
                    _no_secret(await resp.json())


@pytest.mark.asyncio
async def test_without_pdp(make_app):
    app, calls, tokens = make_app(pdp=False)
    async with TestClient(TestServer(app)) as client:
        for method, path, anonymous, signed_in in NO_PDP_BEHAVIOUR:
            body = WRITE if method in ("PUT", "POST", "PATCH") else None
            for label, token, expected in (
                ("anonymous", None, anonymous),
                ("authenticated", tokens["alice"], signed_in),
                ("superuser", tokens["root"], signed_in),
            ):
                calls.clear()
                resp = await _request(client, method, path, token, body)
                assert (
                    resp.status == expected
                ), f"{label} {method} {path} -> {resp.status}, expected {expected}: {await resp.text()}"
                if expected >= 400:
                    assert calls == [], f"refused {label} {method} {path} made {calls}"
                else:
                    _no_secret(await resp.json())


@pytest.mark.asyncio
async def test_secret_never_returned(make_app):
    app, calls, tokens = make_app(pdp=True)
    async with TestClient(TestServer(app)) as client:
        urls = (
            f"{CLIENTS}?fields=client_id,client_secret",
            f"{CLIENTS}?client_secret={SECRET}",
            f"{CLIENTS}?_filter=client_name=Acme",
        )
        for url in urls:
            for token in (None, tokens["alice"], tokens["root"]):
                resp = await _request(client, "GET", url, token)
                assert resp.status == 200, (url, token, await resp.text())
                _no_secret(await resp.json())

        for method, path in (("PUT", CLIENTS), ("POST", f"{CLIENTS}/1"), ("PATCH", f"{CLIENTS}/1")):
            resp = await _request(client, method, path, tokens["root"], WRITE)
            assert resp.status in (201, 202)
            _no_secret(await resp.json())


def _no_oauth_columns(payload, context: str) -> None:
    """Assert that no OAuth2 column name was serialized."""
    text = str(payload)
    leaked = [name for name in OAUTH_COLUMNS if name in text]
    assert not leaked, f"{context} exposes {leaked}"


async def test_tenant_endpoint_has_no_oauth_columns(make_app) -> None:
    """Check rows, schema projections and refusal before persistence."""
    app, calls, tokens = make_app(pdp=True)
    async with TestClient(TestServer(app)) as client:
        reads = (
            (CLIENTS, None),
            (CLIENTS, tokens["alice"]),
            (CLIENTS, tokens["root"]),
            (f"{CLIENTS}?fields=client_id,client_name,policy_uri,client_logo_uri", tokens["root"]),
            (f"{CLIENTS}/1", tokens["alice"]),
            (f"{CLIENTS}/1", tokens["root"]),
            (f"{CLIENTS}:meta", tokens["root"]),
            (f"{CLIENTS}:info", tokens["root"]),
            (f"{CLIENTS}:sample", tokens["root"]),
        )
        for path, token in reads:
            resp = await _request(client, "GET", path, token)
            assert resp.status == 200, (path, await resp.text())
            payload = await resp.json()
            assert "client_name" in str(payload), path
            _no_oauth_columns(payload, f"GET {path}")

        resp = await _request(client, "HEAD", CLIENTS, tokens["root"])
        assert resp.status < 300, resp.status
        assert "client_name" in resp.headers["X-Columns"]
        _no_oauth_columns(resp.headers["X-Columns"], "HEAD X-Columns")

        for column in ("client_logo_uri", "policy_uri"):
            body = {**WRITE, column: "https://example.test/x"}
            for method, path in (("PUT", CLIENTS), ("POST", f"{CLIENTS}/1"), ("PATCH", f"{CLIENTS}/1")):
                calls.clear()
                resp = await _request(client, method, path, tokens["root"], body)
                assert resp.status == 403, (column, method, resp.status, await resp.text())
                assert calls == [], f"refused {method} with {column} made {calls}"


@pytest.mark.asyncio
async def test_meta_hides_the_credential_column(make_app):
    app, calls, tokens = make_app(pdp=True)
    async with TestClient(TestServer(app)) as client:
        resp = await _request(client, "GET", f"{CLIENTS}:meta", tokens["alice"])
        assert resp.status == 403

        for path in (f"{CLIENTS}:meta", f"{CLIENTS}:sample", f"{CLIENTS}:info"):
            resp = await _request(client, "GET", path, tokens["root"])
            assert resp.status == 200, (path, await resp.text())
            payload = await resp.json()
            assert "client_name" in str(payload), path
            _no_secret(payload)

        resp = await _request(client, "PATCH", f"{CLIENTS}:meta", tokens["alice"], WRITE)
        assert resp.status == 403

        resp = await _request(client, "PATCH", f"{CLIENTS}:meta", tokens["root"], WRITE)
        assert resp.status == 200, await resp.text()
        payload = await resp.json()
        assert "client_name" in payload
        _no_secret(payload)
        assert calls == []

        resp = await _request(client, "HEAD", CLIENTS, tokens["root"])
        assert resp.status < 300, resp.status
        assert "client_name" in resp.headers["X-Columns"]
        _no_secret(dict(resp.headers))


@pytest.mark.asyncio
async def test_filters(make_app):
    app, calls, tokens = make_app(pdp=True)
    async with TestClient(TestServer(app)) as client:
        calls.clear()
        resp = await _request(client, "GET", f"{CLIENTS}?subdomain_prefix=acme")
        assert resp.status == 200
        assert any(name == "filter" and kw.get("subdomain_prefix") == "acme" for name, kw in calls)

        calls.clear()
        resp = await _request(client, "GET", f"{CLIENTS}?subdomain_prefix=invalid@value")
        assert resp.status == 400
        assert calls == []

        calls.clear()
        resp = await _request(client, "GET", f"{CLIENTS}/1abc", tokens["alice"])
        assert resp.status == 400
        assert calls == []


@pytest.mark.asyncio
async def test_sessionless_backend_cannot_write(make_app):
    app, calls, tokens = make_app(pdp=True, sessionless=True)
    async with TestClient(TestServer(app)) as client:
        resp = await _request(client, "GET", CLIENTS)
        assert resp.status == 200
        _no_secret(await resp.json())

        for method, path in (("PUT", CLIENTS), ("POST", f"{CLIENTS}/1"), ("PATCH", f"{CLIENTS}/1")):
            calls.clear()
            resp = await _request(client, method, path, body=WRITE)
            assert resp.status == 401, (method, resp.status, await resp.text())
            assert calls == []


@pytest.mark.asyncio
async def test_path_still_excluded(make_app):
    app, calls, tokens = make_app(pdp=True, excluded=True)
    async with TestClient(TestServer(app)) as client:
        resp = await _request(client, "GET", CLIENTS)
        assert resp.status == 200
        _no_secret(await resp.json())

        calls.clear()
        resp = await _request(client, "PUT", CLIENTS, body=WRITE)
        assert resp.status == 401
        assert calls == []
