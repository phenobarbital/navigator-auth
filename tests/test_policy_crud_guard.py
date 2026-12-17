"""Verify policy CRUD authorization and subtree matching.

A real aiohttp client drives the real router, ``abac_middleware``, PDP and
evaluator loaded with the SHIPPED ``auth_crud_admin_access.yaml``. The only
doubles are the session (a header selects the caller) and the model boundary
(``ModelHandler`` verbs are spied, so "no write reached the model" is observable).
"""

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request
from navigator_session import AUTH_SESSION_OBJECT

from navigator_auth.abac.context import EvalContext
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies import Environment
from navigator_auth.abac.policies.resources import ResourceType
from navigator_auth.abac.storages.yaml_storage import YAMLStorage
from navigator_auth.decorators import policy_allows
from navigator_auth.handlers.model import ModelHandler

pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning"),
]
PACK = Path(__file__).resolve().parents[1] / "navigator_auth/abac/default_policies/auth_crud_admin_access.yaml"

LIST_URL = "/api/v1/abac/policies/"
ITEM_URL = "/api/v1/abac/policies/42"
VERBS = ("PUT", "PATCH", "POST", "DELETE")
BODY = {"name": "p", "effect": "allow"}

PROFILES = {
    "secadmin": {"user_id": 9, "username": "sec", "groups": ["security_admin"]},
    "root": {"user_id": 7, "username": "root", "groups": ["superuser"], "superuser": True},
    "staff": {"user_id": 5, "username": "stf", "groups": ["staff"]},
}

BROAD_URI_GRANT = """
version: "1.0"
defaults:
  effect: deny
policies:
  - name: staff_everything
    effect: allow
    resources: ["uri:/**"]
    actions: ["uri:read", "uri:write", "uri:delete"]
    subjects:
      groups: ["staff"]
    priority: 10
"""

ESCALATION = {
    "policy_type": "resource",
    "name": "users_grant_role",
    "resource": ["uri:/api/v1/users*"],
    "actions": ["users:grant_role"],
    "effect": "allow",
    "groups": ["superuser"],
}


class _Session(dict):
    """Session double exposing ``decode`` like the real one."""

    def decode(self, key):
        return self.get(key)


def _profile_session(name):
    if not name:
        return None
    return _Session({AUTH_SESSION_OBJECT: dict(PROFILES[name])})


async def _fake_get_session(request, *args, **kwargs):
    """Resolve the session from the ``X-Profile`` header of the request."""
    return _profile_session(request.headers.get("X-Profile"))


@web.middleware
async def _session_middleware(request, handler):
    """Test authentication: mark the request authenticated when a profile is set."""
    request["authenticated"] = bool(request.headers.get("X-Profile"))
    return await handler(request)


async def _app(tmp_path: Path, storage: MagicMock, *, pack: bool = True, extra: str = None):
    """Build an isolated app with the actual admin pack."""
    if pack:
        (tmp_path / PACK.name).write_bytes(PACK.read_bytes())
    if extra:
        (tmp_path / "application.yaml").write_text(extra)
    app = web.Application()
    app.middlewares.append(_session_middleware)
    pdp = PDP(storage=storage, yaml_storage=YAMLStorage(tmp_path))
    pdp.setup(app)
    return app, pdp


def _storage() -> MagicMock:
    storage = MagicMock()
    storage.load_policies = AsyncMock(return_value=[])
    storage.close = AsyncMock()
    return storage


@pytest.fixture
def spy(monkeypatch: pytest.MonkeyPatch) -> dict:
    """Replace every ModelHandler verb with a recording stand-in; patch sessions."""
    calls: dict = {}

    def _make(verb):
        async def _verb(self):
            calls.setdefault(verb, []).append(self.request.path)
            return web.json_response({}, status=200)

        return _verb

    for verb in ("head", "get", "put", "patch", "post", "delete"):
        monkeypatch.setattr(ModelHandler, verb, _make(verb), raising=False)
    for target in (
        "navigator_auth.decorators.get_session",
        "navigator_auth.handlers.guards.get_session",
        "navigator_auth.abac.guardian.get_session",
    ):
        monkeypatch.setattr(target, _fake_get_session)
    # AuditLog may resolve the host name; keep the sandbox out of it.
    monkeypatch.setattr("socket.gethostbyname", lambda *_: "127.0.0.1", raising=False)
    return calls


@pytest_asyncio.fixture
async def aiohttp_client():
    """Minimal ``aiohttp_client`` factory: private to this suite."""
    clients: list = []

    async def _factory(app: web.Application) -> TestClient:
        client = TestClient(TestServer(app))
        await client.start_server()
        clients.append(client)
        return client

    yield _factory
    for client in clients:
        await client.close()


def _h(profile):
    return {"X-Profile": profile} if profile else {}


async def _call(client, method, url, profile):
    kwargs = {"headers": _h(profile)}
    if method in ("PUT", "PATCH", "POST"):
        kwargs["json"] = dict(BODY)
    resp = await client.request(method, url, **kwargs)
    return resp.status


def _writes(spy: dict) -> list:
    return [verb for verb in ("put", "patch", "post", "delete") if verb in spy]


async def test_security_admin_reads_and_writes(aiohttp_client, tmp_path: Path, spy: dict) -> None:
    """Security admin reads and writes."""
    app, _ = await _app(tmp_path, _storage())
    client = await aiohttp_client(app)
    for url in (LIST_URL, ITEM_URL):
        assert await _call(client, "GET", url, "secadmin") == 200
        assert await _call(client, "HEAD", url, "secadmin") == 200
        for verb in VERBS:
            assert await _call(client, verb, url, "secadmin") == 200, (verb, url)
    for verb in ("get", "head", "put", "patch", "post", "delete"):
        assert len(spy[verb]) == 2, verb


async def test_policy_grants_are_subtree_only(aiohttp_client, tmp_path: Path, spy: dict) -> None:
    """Policy grants are subtree only."""
    app, pdp = await _app(tmp_path, _storage())
    await pdp.on_startup(app)
    entries = (
        ("abac_policies_admin_access", "superuser", "policy:read"),
        ("abac_policies_write_access", "security_admin", "policy:create"),
        ("abac_policies_uri_access", "security_admin", "uri:write"),
    )
    matching = (LIST_URL, ITEM_URL)
    rejected = ("/api/v1/abac/policies-export", "/api/v1/abac/policies_backup/42")
    for name, group, action in entries:
        userinfo = {"user_id": 3, "username": "u", "groups": [group]}
        session = _Session({AUTH_SESSION_OBJECT: userinfo})
        for path, expected in [(p, True) for p in matching] + [(p, False) for p in rejected]:
            request = make_mocked_request("GET", path, app=app)
            request["authenticated"] = True
            ctx = EvalContext(request, userinfo, userinfo, session)
            result = pdp._evaluator.check_access(ctx, ResourceType.URI, path, action, env=Environment())
            assert result.allowed is expected, (name, path, "evaluator")
            with patch("navigator_auth.decorators.get_session", new=AsyncMock(return_value=session)):
                allowed, _, _ = await policy_allows(name, request, action=action, resource=path)
            assert allowed is expected, (name, path, "policy_allows")


async def test_superuser_reads_but_cannot_write(aiohttp_client, tmp_path: Path, spy: dict) -> None:
    """Superuser reads but cannot write."""
    app, _ = await _app(tmp_path, _storage())
    client = await aiohttp_client(app)
    for url in (LIST_URL, ITEM_URL):
        assert await _call(client, "GET", url, "root") == 200
        for verb in VERBS:
            assert await _call(client, verb, url, "root") == 403, (verb, url)
    assert _writes(spy) == []


async def test_broad_uri_grant_is_not_enough(aiohttp_client, tmp_path: Path, spy: dict) -> None:
    """Broad uri grant is not enough."""
    app, _ = await _app(tmp_path, _storage(), extra=BROAD_URI_GRANT)
    client = await aiohttp_client(app)
    for url in (LIST_URL, ITEM_URL):
        for verb in ("GET", "HEAD", *VERBS):
            assert await _call(client, verb, url, "staff") == 403, (verb, url)
    assert spy == {}


async def test_no_uri_grant_is_refused(aiohttp_client, tmp_path: Path, spy: dict) -> None:
    """No uri grant is refused."""
    app, _ = await _app(tmp_path, _storage())
    client = await aiohttp_client(app)
    for url in (LIST_URL, ITEM_URL):
        for verb in ("GET", *VERBS):
            assert await _call(client, verb, url, "staff") == 428, (verb, url)
            assert await _call(client, verb, url, None) == 401, (verb, url)
    assert spy == {}


async def test_superuser_cannot_escalate(aiohttp_client, tmp_path: Path, spy: dict) -> None:
    """Superuser cannot escalate."""
    app, pdp = await _app(tmp_path, _storage())
    client = await aiohttp_client(app)
    resp = await client.put(ITEM_URL, json=ESCALATION, headers=_h("root"))
    assert resp.status == 403
    assert _writes(spy) == []
    await pdp.reload_policies()
    session = _profile_session("root")
    request = make_mocked_request("PUT", "/api/v1/users/1", app=app)
    request["authenticated"] = True
    with patch("navigator_auth.decorators.get_session", new=AsyncMock(return_value=session)):
        allowed, _, _ = await policy_allows(
            "users_grant_role", request, action="users:grant_role", resource=request.path
        )
    assert allowed is False


async def test_fails_closed_without_pack(aiohttp_client, tmp_path: Path, spy: dict) -> None:
    """Fails closed without pack."""
    app, pdp = await _app(tmp_path, _storage(), pack=False, extra=BROAD_URI_GRANT)
    client = await aiohttp_client(app)
    for verb in ("GET", *VERBS):
        assert await _call(client, verb, ITEM_URL, "staff") == 403, verb
    assert spy == {}
    missing = pdp.missing_required_policies(app)
    assert missing["abac_policies_admin_access"] == {
        "/api/v1/abac/policies",
        "/api/v1/abac/reload",
    }
    assert missing["abac_policies_write_access"] == {"/api/v1/abac/policies (writes)"}


async def test_privileged_columns_refused(aiohttp_client, tmp_path: Path, spy: dict) -> None:
    """Privileged columns refused."""
    app, _ = await _app(tmp_path, _storage())
    client = await aiohttp_client(app)
    for column in ("policy_id", "created_at", "updated_at"):
        resp = await client.put(ITEM_URL, json={"name": "p", column: 1}, headers=_h("secadmin"))
        assert resp.status == 403, column
    assert _writes(spy) == []


async def test_non_object_body_400(aiohttp_client, tmp_path: Path, spy: dict) -> None:
    """Non object body 400."""
    app, _ = await _app(tmp_path, _storage())
    client = await aiohttp_client(app)
    resp = await client.put(ITEM_URL, json=["not", "an", "object"], headers=_h("secadmin"))
    assert resp.status == 400
    assert _writes(spy) == []
