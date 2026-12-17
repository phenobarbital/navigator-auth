"""Verify reload HTTP outcomes and recovery.

A real aiohttp client drives the real router, ``abac_middleware``, PDP and
evaluator loaded with the shipped admin pack. Only the session is a double.
"""

from datetime import datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from navigator_session import AUTH_SESSION_OBJECT

from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.storages.yaml_storage import YAMLStorage

pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning"),
]
PACK = Path(__file__).resolve().parents[1] / "navigator_auth/abac/default_policies/auth_crud_admin_access.yaml"
URL = "/api/v1/abac/reload"

PROFILES = {
    "secadmin": {"user_id": 9, "username": "sec", "groups": ["security_admin"]},
    "root": {"user_id": 7, "username": "root", "groups": ["superuser"], "superuser": True},
    "staff": {"user_id": 5, "username": "stf", "groups": ["staff"]},
}


class _Session(dict):
    """Session double exposing ``decode`` like the real one."""

    def decode(self, key):
        return self.get(key)


async def _fake_get_session(request, *args, **kwargs):
    name = request.headers.get("X-Profile")
    if not name:
        return None
    return _Session({AUTH_SESSION_OBJECT: dict(PROFILES[name])})


@web.middleware
async def _session_middleware(request, handler):
    request["authenticated"] = bool(request.headers.get("X-Profile"))
    return await handler(request)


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


@pytest.fixture(autouse=True)
def _sessions(monkeypatch: pytest.MonkeyPatch) -> None:
    for target in (
        "navigator_auth.decorators.get_session",
        "navigator_auth.handlers.guards.get_session",
        "navigator_auth.abac.guardian.get_session",
    ):
        monkeypatch.setattr(target, _fake_get_session)
    monkeypatch.setattr("socket.gethostbyname", lambda *_: "127.0.0.1", raising=False)


async def _app(tmp_path: Path, storage: MagicMock) -> tuple[web.Application, PDP]:
    """Build an isolated app with the actual admin pack."""
    (tmp_path / PACK.name).write_bytes(PACK.read_bytes())
    app = web.Application()
    app.middlewares.append(_session_middleware)
    pdp = PDP(storage=storage, yaml_storage=YAMLStorage(tmp_path))
    pdp.setup(app)
    await pdp.on_startup(app)
    return app, pdp


def _storage() -> MagicMock:
    storage = MagicMock()
    storage.load_policies = AsyncMock(return_value=[])
    storage.close = AsyncMock()
    return storage


def _wrap(monkeypatch: pytest.MonkeyPatch, pdp: PDP) -> AsyncMock:
    """Count reload_policies calls while keeping the real implementation."""
    wrapper = AsyncMock(side_effect=pdp.reload_policies)
    monkeypatch.setattr(pdp, "reload_policies", wrapper)
    return wrapper


def _h(profile):
    return {"X-Profile": profile} if profile else {}


async def test_reload_by_group(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Reload by group."""
    app, pdp = await _app(tmp_path, _storage())
    spy = _wrap(monkeypatch, pdp)
    client = await aiohttp_client(app)
    for profile in ("root", "secadmin"):
        resp = await client.post(URL, headers=_h(profile))
        assert resp.status == 200, profile
        body = await resp.json()
        assert body["status"] == "ok"
        assert isinstance(body["reloaded"], int) and body["reloaded"] >= 1
    assert spy.await_count == 2
    resp = await client.post(URL, headers=_h("staff"))
    assert resp.status == 403
    resp = await client.post(URL)
    assert resp.status == 401
    assert spy.await_count == 2


async def test_reload_other_methods_405(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Reload other methods 405."""
    app, pdp = await _app(tmp_path, _storage())
    spy = _wrap(monkeypatch, pdp)
    client = await aiohttp_client(app)
    for method in ("GET", "HEAD"):
        resp = await client.request(method, URL, headers=_h("root"))
        assert resp.status == 405, method
    assert spy.await_count == 0


async def test_reload_failure_503_stale(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Reload failure 503 stale."""
    storage = _storage()
    app, pdp = await _app(tmp_path, storage)
    spy = _wrap(monkeypatch, pdp)
    client = await aiohttp_client(app)

    # A first success establishes last_success_at.
    resp = await client.post(URL, headers=_h("root"))
    assert resp.status == 200
    success_at = pdp.reload_status.last_success_at
    assert success_at is not None

    storage.load_policies = AsyncMock(side_effect=RuntimeError("db down"))
    resp = await client.post(URL, headers=_h("root"))
    assert resp.status == 503
    body = await resp.json()
    assert body["status"] == "stale"
    assert "db down" in body["error"]
    assert datetime.fromisoformat(body["last_success_at"]) == success_at
    assert spy.await_count == 2

    # Prior index keeps authorizing: authorization still passes, and recovery works.
    storage.load_policies = AsyncMock(return_value=[])
    resp = await client.post(URL, headers=_h("secadmin"))
    assert resp.status == 200
    assert (await resp.json())["status"] == "ok"
    assert spy.await_count == 3
    assert (await client.post(URL, headers=_h("staff"))).status == 403


async def test_reload_failure_before_any_success_null_timestamp(
    aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failure with no prior success reports a null last_success_at."""
    storage = _storage()
    app, pdp = await _app(tmp_path, storage)
    monkeypatch.setattr(pdp, "_reload_status", type(pdp.reload_status)())
    storage.load_policies = AsyncMock(side_effect=RuntimeError("boom"))
    client = await aiohttp_client(app)
    resp = await client.post(URL, headers=_h("root"))
    assert resp.status == 503
    body = await resp.json()
    assert body["status"] == "stale"
    assert body["last_success_at"] is None
