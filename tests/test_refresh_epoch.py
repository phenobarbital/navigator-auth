"""FEAT-128 M1: SessionRevoker.revoke_user revokes non-Basic refresh bindings through a refresh epoch."""

import hashlib
import json
import time
from types import SimpleNamespace

import pytest
import pytest_asyncio
import redis.asyncio as aioredis
from aiohttp.test_utils import TestClient

from navigator_auth import auth as auth_module
from navigator_auth.handlers.recovery.revoke import (
    REFRESH_EPOCH_PREFIX,
    REFRESH_EPOCH_TTL,
    RevocationError,
    SessionRevoker,
)
from tests.test_basic_auth import (  # noqa: F401
    TEST_PASSWORD,
    TEST_USERNAME,
    _login,
    _refresh,
    _session_redis,
    live_app,
)

pytestmark = [
    pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning"),
    pytest.mark.filterwarnings("ignore::DeprecationWarning"),
    pytest.mark.filterwarnings("ignore::jwt.warnings.InsecureKeyLengthWarning"),
    pytest.mark.asyncio(loop_scope="module"),
]


async def test_refresh_epoch_ttl_covers_refresh_binding_lifetime():
    """The revocation marker outlives every refresh binding it must reject."""
    assert REFRESH_EPOCH_TTL >= auth_module.REFRESH_BINDING_TTL


async def _seed(conn, user_id, token: str, **extra) -> str:
    """Store a non-Basic binding for ``token`` and return its Redis key."""
    key = f"auth:refresh_binding:{hashlib.sha256(token.encode('utf-8')).hexdigest()}"
    binding = {"v": 1, "kind": "non-basic", "user_id": str(user_id), **extra}
    await conn.setex(key, 600, json.dumps(binding))
    return key


async def _revoke(client: TestClient, user_id) -> None:
    """Revoke the test user as password reset does."""
    app = client.server.app
    revoker = SessionRevoker(app["auth"].session.storage._redis)
    user = SimpleNamespace(user_id=user_id, username=TEST_USERNAME)
    await revoker.revoke_user(SimpleNamespace(app=app), user, strict=True)


@pytest_asyncio.fixture(loop_scope="module")
async def session_user(live_app: TestClient):
    """(session Redis client, user_id) of the test user, with no refresh epoch before or after."""
    data = await _login(live_app)
    conn = await _session_redis(live_app)
    key = f"{REFRESH_EPOCH_PREFIX}{data['user_id']}"
    await conn.delete(key)
    yield conn, data["user_id"]
    await conn.delete(key)


@pytest_asyncio.fixture(loop_scope="module")
async def epoch_redis(live_app: TestClient):
    """Session Redis client and a synthetic user whose epoch key is removed around the test."""
    conn = await _session_redis(live_app)
    user = SimpleNamespace(user_id=928001, username="epoch_test_user")
    key = f"{REFRESH_EPOCH_PREFIX}{user.user_id}"
    await conn.delete(key)
    yield conn, user, key
    await conn.delete(key)


async def test_revoke_user_marks_refresh_epoch(live_app: TestClient, epoch_redis, monkeypatch):
    """The epoch is written with a TTL before anything is deleted and is not counted."""
    conn, user, key = epoch_redis
    revoker = SessionRevoker(live_app.server.app["auth"].session.storage._redis)
    original = revoker._revoke_session
    seen = []

    async def _spy(*args, **kwargs):
        seen.append(await conn.get(key))
        return await original(*args, **kwargs)

    monkeypatch.setattr(revoker, "_revoke_session", _spy)
    before = time.time()
    assert await revoker.revoke_user(None, user) == 0
    after = time.time()
    value = await conn.get(key)
    assert seen == [value]
    assert before <= float(value) <= after
    assert REFRESH_EPOCH_TTL == 7776000
    assert REFRESH_EPOCH_TTL - 5 <= await conn.ttl(key) <= REFRESH_EPOCH_TTL


async def test_revoke_user_strict_reports_refresh_epoch(live_app: TestClient, epoch_redis, monkeypatch):
    """A failing epoch write raises in strict mode only."""
    conn, user, key = epoch_redis
    revoker = SessionRevoker(live_app.server.app["auth"].session.storage._redis)

    async def _failing_set(*args, **kwargs):
        raise ConnectionError("simulated storage failure")

    with monkeypatch.context() as patch:
        patch.setattr(aioredis.Redis, "set", _failing_set)
        with pytest.raises(RevocationError, match="refresh_epoch"):
            await revoker.revoke_user(None, user, strict=True)
        assert await revoker.revoke_user(None, user) == 0
    assert await conn.get(key) is None


async def test_non_basic_refresh_refused_after_revoke(live_app: TestClient, session_user, monkeypatch):
    """An older binding is refused and deleted, also when the revocation lands mid-rotation."""
    conn, user_id = session_user
    auth = live_app.server.app["auth"]
    assert auth_module.REFRESH_EPOCH_PREFIX == REFRESH_EPOCH_PREFIX
    key = await _seed(conn, user_id, "epoch-old", iat=time.time() - 10)
    await _revoke(live_app, user_id)
    epoch_key = f"{auth_module.REFRESH_EPOCH_PREFIX}{user_id}"
    assert epoch_key.startswith(REFRESH_EPOCH_PREFIX)
    assert await conn.get(epoch_key) is not None

    minted = []

    async def _no_record(*args, **kwargs):
        minted.append("jti")

    with monkeypatch.context() as patch:
        patch.setattr(auth._idp, "create_token", lambda *a, **kw: minted.append("token"))
        patch.setattr(auth, "_record_refresh_jti", _no_record)
        assert (await _refresh(live_app, "epoch-old")).status == 401
    assert minted == []
    assert await conn.get(key) is None

    # Revocation between the first check and the commit: first before the
    # watched re-check (call 1), then after it, where only WATCH can see it (call 2).
    original = auth._refresh_revoked
    for revoke_after_call in (1, 2):
        await conn.delete(f"{REFRESH_EPOCH_PREFIX}{user_id}")
        token = f"epoch-race-{revoke_after_call}"
        key = await _seed(conn, user_id, token, iat=time.time() - 10)
        calls = []

        async def _racing(client, binding):
            result = await original(client, binding)
            calls.append(result)
            if len(calls) == revoke_after_call:
                await _revoke(live_app, user_id)
            return result

        with monkeypatch.context() as patch:
            patch.setattr(auth, "_refresh_revoked", _racing)
            resp = await _refresh(live_app, token)
        assert resp.status == 401, await resp.text()
        assert len(calls) == 2
        # Aborted rotation: nothing was consumed or issued.
        assert await conn.get(key) is not None
        await conn.delete(key)


async def test_non_basic_refresh_without_iat_refused_after_revoke(live_app: TestClient, session_user):
    """A binding without ``iat`` works until the first revocation of its user."""
    conn, user_id = session_user
    await _seed(conn, user_id, "epoch-no-iat")
    resp = await _refresh(live_app, "epoch-no-iat")
    assert resp.status == 200, await resp.text()
    successor = (await resp.json())["refresh_token"]
    await _revoke(live_app, user_id)
    assert (await _refresh(live_app, successor)).status == 401


async def test_non_basic_refresh_after_new_login_works(live_app: TestClient, session_user, monkeypatch):
    """A login made after the revocation is exchangeable and its successor keeps ``iat``."""
    conn, user_id = session_user
    auth = live_app.server.app["auth"]
    await _revoke(live_app, user_id)

    basic = await _login(live_app)
    digest = hashlib.sha256(basic["refresh_token"].encode("utf-8")).hexdigest()
    assert json.loads(await conn.get(f"auth:refresh_binding:{digest}"))["iat"] <= time.time()

    original = auth.finalize_login

    async def _non_basic_login(request, userdata):
        userdata.pop("login_generation", None)
        return await original(request, userdata)

    monkeypatch.setattr(auth, "finalize_login", _non_basic_login)
    data = await _login(live_app)
    digest = hashlib.sha256(data["refresh_token"].encode("utf-8")).hexdigest()
    binding = json.loads(await conn.get(f"auth:refresh_binding:{digest}"))
    assert binding["kind"] == "non-basic"
    assert binding["iat"] > float(await conn.get(f"{REFRESH_EPOCH_PREFIX}{user_id}"))

    resp = await _refresh(live_app, data["refresh_token"])
    assert resp.status == 200, await resp.text()
    successor = (await resp.json())["refresh_token"]
    digest = hashlib.sha256(successor.encode("utf-8")).hexdigest()
    assert json.loads(await conn.get(f"auth:refresh_binding:{digest}")) == binding


async def test_non_basic_refresh_epoch_unparseable_fails_closed(live_app: TestClient, session_user):
    """A garbage epoch value refuses the binding."""
    conn, user_id = session_user
    for index, garbage in enumerate(("garbage", "nan")):
        await conn.setex(f"{REFRESH_EPOCH_PREFIX}{user_id}", 600, garbage)
        key = await _seed(conn, user_id, f"epoch-garbage-{index}", iat=time.time())
        assert (await _refresh(live_app, f"epoch-garbage-{index}")).status == 401
        assert await conn.get(key) is None


async def test_non_basic_refresh_epoch_store_error_is_503(live_app: TestClient, session_user):
    """A Redis error while reading the epoch answers 503 and consumes nothing."""
    conn, user_id = session_user
    epoch_key = f"{REFRESH_EPOCH_PREFIX}{user_id}"
    key = await _seed(conn, user_id, "epoch-store-error", iat=time.time())
    # A hash under the epoch key makes GET fail with WRONGTYPE.
    await conn.hset(epoch_key, "field", "value")
    resp = await _refresh(live_app, "epoch-store-error")
    assert resp.status == 503, await resp.text()
    assert await conn.get(key) is not None
    await conn.delete(epoch_key, key)
