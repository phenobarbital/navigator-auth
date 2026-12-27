"""Owner-or-superuser access on the vault surface (/api/v1/user/identities)."""

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import navigator_auth
import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth.abac.policies import Policy, PolicyEffect
from navigator_auth.handlers.user_identities import UserIdentitiesHandler

pytestmark = pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning")

OWNER, OTHER = 42, 99
IDENTITY_ID = "11111111-1111-1111-1111-111111111111"
BASE = "/api/v1/user/identities"


class FakeSession(dict):
    def decode(self, key):
        return self.get(key)


class FakePDP:
    _evaluator = None
    _auditlog = None

    def __init__(self):
        self.policies = [
            Policy(
                "user_identities_admin_access",
                description="d",
                effect=PolicyEffect.ALLOW,
                actions=["identity:read", "identity:delete", "identity:renew"],
                groups=["superuser"],
                priority=1,
            )
        ]


@pytest.fixture
def call():
    """Run one verb as ``OTHER`` against an identity owned by ``OWNER``."""
    patchers = []

    def _enter(patcher):
        patchers.append(patcher)
        return patcher.start()

    async def _call(verb, *, superuser=False, pdp=True, exists=True, query="", by_id=True, user_id=OTHER):
        groups = ["superuser"] if superuser else ["users"]
        info = {"user_id": user_id, "username": "u", "groups": groups}
        session = FakeSession({"session": info, "user": info})
        identity = MagicMock(identity_id=IDENTITY_ID, user_id=OWNER, auth_provider="github")
        store = MagicMock()
        store.get_one = AsyncMock(return_value=identity if user_id == OWNER else None)
        store.get_by_id = AsyncMock(return_value=identity if exists else None)
        store.list_for_user = AsyncMock(return_value=[])
        store.delete = AsyncMock(return_value=True)
        store.masked = MagicMock(return_value={"auth_provider": "github"})
        module = "navigator_auth.handlers.user_identities"
        for target in ("navigator_auth.decorators", "navigator_auth.handlers.guards", module):
            _enter(patch(f"{target}.get_session", new=AsyncMock(return_value=session)))
        _enter(patch(f"{module}.IdentityStore", return_value=store))
        _enter(patch(f"{module}.IdentityCipher"))
        invalidate = _enter(patch(f"{module}.invalidate_cached", new=AsyncMock()))
        app = {"auth": MagicMock(), "authdb": MagicMock()}
        if pdp:
            app["abac"] = FakePDP()
        path = f"{BASE}/{IDENTITY_ID}" if by_id else BASE + query
        request = make_mocked_request(verb.upper(), path, app=app)
        request["authenticated"] = True
        if by_id:
            request.match_info["identity_id"] = IDENTITY_ID
        try:
            response = await getattr(UserIdentitiesHandler(request), verb)()
        except web.HTTPException as exc:
            response = exc
        return response, store, invalidate

    yield _call
    for patcher in reversed(patchers):
        patcher.stop()


@pytest.mark.parametrize("verb", ["get", "put", "delete"])
@pytest.mark.asyncio
async def test_foreign_identity_looks_nonexistent(call, verb):
    foreign, store, _ = await call(verb)
    missing, _, _ = await call(verb, exists=False)
    assert foreign.status == missing.status == 404
    assert foreign.text == missing.text
    store.delete.assert_not_awaited()


@pytest.mark.asyncio
async def test_superuser_reads_and_deletes_for_the_owner(call):
    response, _, _ = await call("get", superuser=True)
    assert response.status == 200
    response, store, invalidate = await call("delete", superuser=True)
    assert response.status == 200
    store.delete.assert_awaited_once_with(OWNER, IDENTITY_ID)
    invalidate.assert_not_awaited()  # the superuser's own cache is untouched


@pytest.mark.asyncio
async def test_superuser_cannot_renew(call):
    response, store, _ = await call("put", superuser=True)
    assert response.status == 404
    store.decrypt_credential.assert_not_called()


@pytest.mark.asyncio
async def test_superuser_without_policy_is_denied(call):
    response, _, _ = await call("get", superuser=True, pdp=False)
    assert response.status == 404
    response, _, _ = await call("get", superuser=True, pdp=False, by_id=False, query=f"?user_id={OWNER}")
    assert response.status == 403


@pytest.mark.asyncio
async def test_list_by_user_id(call):
    query = f"?user_id={OWNER}"
    response, store, _ = await call("get", by_id=False, query=query)
    assert response.status == 403
    store.list_for_user.assert_not_awaited()
    response, store, _ = await call("get", superuser=True, by_id=False, query=query)
    assert response.status == 200
    store.list_for_user.assert_awaited_once_with(OWNER)
    response, _, _ = await call("get", superuser=True, by_id=False, query="?user_id=abc")
    assert response.status == 400


@pytest.mark.asyncio
async def test_owner_needs_no_policy(call):
    response, store, _ = await call("get", user_id=OWNER, pdp=False)
    assert response.status == 200
    store.get_by_id.assert_not_awaited()
    response, _, invalidate = await call("delete", user_id=OWNER, pdp=False)
    assert response.status == 200
    invalidate.assert_awaited_once()


def test_policy_pack_covers_the_vault_surface():
    pack = Path(navigator_auth.__file__).parent / "abac/default_policies/auth_model_admin_access.yaml"
    assert "uri:/api/v1/user/identities*" in pack.read_text()
