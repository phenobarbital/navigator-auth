import base64
import json
import logging
import threading
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
import redis.asyncio as aioredis
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from navigator_session import AUTH_SESSION_OBJECT, SESSION_ID, SESSION_KEY
from navigator_session.conf import SESSION_URL

from navigator_auth.conf import REDIS_AUTH_URL
from navigator_auth.handlers.users import session
from navigator_auth.handlers.recovery import handler as recovery
from navigator_auth.invitations import handler as invitations
from navigator_auth.libs import passwords
from navigator_auth.handlers.users.passwd import set_basic_password
from navigator_auth.handlers.recovery.policy import PasswordPolicy
from navigator_auth.handlers.recovery.store import (
    RecoveryTokenStore,
    RECOVERY_KEY_PREFIX,
    CONFIRM_KEY_PREFIX,
    _hash_token,
)
from navigator_auth.handlers.recovery.limiter import RateLimiter
from navigator_auth.handlers.recovery.revoke import RevocationError, SessionRevoker
from navigator_auth.libs.json import json_encoder, json_decoder
from navigator_auth.models import User

TEST_SECRET = b"test-secret-key"


def _records_db():
    """Return a fake auth database with no impersonation rows to end."""
    conn = SimpleNamespace(fetchval=AsyncMock(return_value=[]))

    class _Acquire:
        async def __aenter__(self):
            return conn

        async def __aexit__(self, *exc):
            return False

    async def acquire():
        return _Acquire()

    return SimpleNamespace(acquire=acquire)


class TestRecoveryConfig:
    def test_defaults(self):
        from navigator_auth import conf

        assert conf.AUTH_RECOVERY_TTL == 3600
        assert conf.AUTH_RECOVERY_CONFIRM_TTL == 900
        assert conf.AUTH_RECOVERY_RATE_EMAIL == "3/hour"
        assert conf.AUTH_RECOVERY_RATE_IP == "10/hour"
        assert conf.AUTH_RECOVERY_PWD_MIN_LENGTH == 8

    def test_secret_falls_back_to_secret_key(self):
        from navigator_auth import conf

        assert conf.AUTH_RECOVERY_SECRET
        assert isinstance(conf.AUTH_RECOVERY_SECRET, bytes)


class TestUserPasswordWidth:
    def test_user_password_column_fits_hash(self):
        """A default Argon2id hash (97 chars) must fit the declared max."""
        h = set_basic_password("correct horse battery staple")
        assert len(h) == 97
        col = User.get_columns()["password"]
        assert col.metadata.get("max", 0) >= len(h)

    def test_hash_roundtrips_through_model(self):
        h = set_basic_password("correct horse battery staple")
        u = User(user_id=1, username="t", password=h)
        assert u.password == h
        assert u.is_valid()


_WRITER_USER_ID = 1
_WRITER_ADMIN_ID = 99
_WRITER_OLD_PASSWORD = "Old-passw0rd-value"
_WRITER_NEW_PASSWORD = "Fresh-passw0rd-value"
_WRITER_PHC_PREFIX = "$argon2id$v=19$m=47104,t=1,p=1$"
_WRITER_EXPECTED = {
    # flow: (status, transition event, worker callables in call order)
    "change": (202, "password_change", ["check_password", "set_basic_password"]),
    "reset": (202, "password_reset", ["set_basic_password"]),
    "recovery": (202, "recovery_completion", ["validate", "set_basic_password"]),
    "invitation": (303, "invitation_completion", ["_validate", "set_basic_password"]),
}


def _b64_decode(value: str) -> bytes:
    """Decode an unpadded PHC base64 field."""
    return base64.b64decode(value + "=" * (-len(value) % 4), validate=True)


class _ReadConnection:
    """Pooled read connection double that records when it is released."""

    def __init__(self, row: SimpleNamespace) -> None:
        self.row = row
        self.released = False

    async def __aenter__(self) -> "_ReadConnection":
        return self

    async def __aexit__(self, *exc_info) -> bool:
        self.released = True
        return False


class _Pool:
    """Pool double whose ``acquire`` hands out the single read connection."""

    def __init__(self, conn: _ReadConnection) -> None:
        self._conn = conn

    async def acquire(self) -> _ReadConnection:
        return self._conn


class _TransactionConnection:
    """Transaction double: serves the locked read and captures the UPDATE."""

    def __init__(self, row: SimpleNamespace) -> None:
        self.row = row
        self.updates: list[tuple[str, tuple]] = []

    async def fetchval(self, sql: str, *args):
        if sql.lstrip().upper().startswith("UPDATE"):
            self.updates.append((sql, args))
            self.row.password = args[1]
            return args[0]
        # COALESCE semantics: a never-set password reads as the empty string.
        return self.row.password if self.row.password is not None else ""


class _WorkerProbe:
    """Wraps the real ``run_password_work`` to observe each callable at run time."""

    def __init__(self, read_conn: _ReadConnection) -> None:
        self.read_conn = read_conn
        self.calls: list[tuple[str, int, bool]] = []

    def wrap(self, real_worker):
        probe = self

        async def _observed(func, *args, **kwargs):
            def _callable(*a, **kw):
                # Runs inside the worker thread: record identity and read state.
                probe.calls.append((func.__name__, threading.get_ident(), probe.read_conn.released))
                return func(*a, **kw)

            return await real_worker(_callable, *args, **kwargs)

        return _observed


def _assert_argon2id_phc(stored: str) -> None:
    """Assert the stored value is an Argon2id PHC string with the expected parameters."""
    assert stored.startswith(_WRITER_PHC_PREFIX), stored[:20]
    salt_field, hash_field = stored[len(_WRITER_PHC_PREFIX) :].split("$")
    assert len(_b64_decode(salt_field)) == 16
    assert len(_b64_decode(hash_field)) == 32


async def _writer_change(request):
    return await session.UserSession().password_change(request)


async def _writer_reset(request):
    return await session.UserSession().password_reset(request)


async def _writer_confirm(request):
    return await recovery.PasswordRecoveryHandler(request)._step3_confirm()


async def _writer_invitation(request):
    return await invitations.InvitationHandler(request)._complete(request.match_info["token"])


def _writer_app(pool: _Pool) -> web.Application:
    """Real aiohttp app that routes each writer to its real handler method."""
    app = web.Application()
    app["authdb"] = pool
    app["auth"] = SimpleNamespace(invitations=None, events=None)

    @web.middleware
    async def _first_party(request, handler):
        request["authenticated"] = True
        return await handler(request)

    app.middlewares.append(_first_party)
    app.router.add_patch("/api/v1/users/password", _writer_change)
    app.router.add_put("/api/v1/users/{userid}/password", _writer_reset)
    app.router.add_post("/api/v1/password-recovery/confirm", _writer_confirm)
    app.router.add_post("/invitations/{token}", _writer_invitation)
    return app


@pytest.mark.asyncio
@pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning")
@pytest.mark.parametrize("flow", ["change", "reset", "recovery", "invitation"])
async def test_password_writers_store_argon2id(flow: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Check the stored password and the scheduling of each real writer."""
    loop_thread = threading.get_ident()
    expected_status, expected_event, expected_workers = _WRITER_EXPECTED[flow]
    # Reset and invitation are first-access writes: the stored value is NULL.
    stored_old = None if flow in ("reset", "invitation") else passwords.hash_password(_WRITER_OLD_PASSWORD)
    row = SimpleNamespace(
        user_id=_WRITER_USER_ID,
        username="writer-user",
        email="writer@example.test",
        password=stored_old,
    )
    read_conn = _ReadConnection(row)
    tx = _TransactionConnection(row)
    transitions: list[tuple[str, int]] = []
    probe = _WorkerProbe(read_conn)

    async def _user_get(**kwargs):
        if read_conn.released:
            raise RuntimeError("user lookup ran after the pooled connection was released")
        return read_conn.row

    @asynccontextmanager
    async def _transition(app, user_id, event, **kwargs):
        transitions.append((event, int(user_id)))
        yield tx

    async def _get_session(request):
        actor = _WRITER_USER_ID if flow == "change" else _WRITER_ADMIN_ID
        return {SESSION_KEY: actor, AUTH_SESSION_OBJECT: {"user_id": actor, "superuser": True}}

    revoker = SimpleNamespace(revoke_user=AsyncMock(return_value=0))
    store = SimpleNamespace(
        peek_confirmation=AsyncMock(return_value=SimpleNamespace(user_id=_WRITER_USER_ID)),
        current_confirmation=AsyncMock(
            return_value=SimpleNamespace(
                user_id=_WRITER_USER_ID, issued_at=1_800_000_000.0, recovery_key="recovery-key"
            )
        ),
        drop_pair=AsyncMock(),
    )

    monkeypatch.setattr(User, "get", _user_get)
    monkeypatch.setattr(User.Meta, "connection", None, raising=False)
    monkeypatch.setattr(session, "get_session", _get_session)
    for module in (session, recovery, invitations):
        monkeypatch.setattr(module, "security_transition", _transition)
        monkeypatch.setattr(module, "run_password_work", probe.wrap(passwords.run_password_work))
    monkeypatch.setattr(session, "increment_generation", AsyncMock())
    monkeypatch.setattr(recovery, "increment_generation", AsyncMock())
    monkeypatch.setattr(recovery, "record_confirmation", AsyncMock(return_value=True))
    monkeypatch.setattr(invitations, "increment_generation", AsyncMock())
    monkeypatch.setattr(invitations, "invitation_user", AsyncMock(return_value=_WRITER_USER_ID))
    monkeypatch.setattr(invitations, "consume_invitation", AsyncMock(return_value=_WRITER_USER_ID))
    monkeypatch.setattr(recovery.PasswordRecoveryHandler, "session_revoker", classmethod(lambda cls: revoker))
    # A non-None sentinel stops _ensure_resources() from building a live Redis pool.
    monkeypatch.setattr(recovery.PasswordRecoveryHandler, "_pool", object())
    monkeypatch.setattr(recovery.PasswordRecoveryHandler, "_store", store)
    monkeypatch.setattr(
        recovery.PasswordRecoveryHandler,
        "_policy",
        PasswordPolicy(min_length=8, require_letter=True, require_digit=True),
    )

    app = _writer_app(_Pool(read_conn))
    async with TestClient(TestServer(app)) as client:
        if flow == "change":
            resp = await client.patch(
                "/api/v1/users/password",
                json={"password": _WRITER_NEW_PASSWORD, "old_password": _WRITER_OLD_PASSWORD},
            )
        elif flow == "reset":
            resp = await client.put(
                f"/api/v1/users/{_WRITER_USER_ID}/password", json={"password": _WRITER_NEW_PASSWORD}
            )
        elif flow == "recovery":
            resp = await client.post(
                "/api/v1/password-recovery/confirm",
                json={
                    "token": "confirm-token",
                    "password": _WRITER_NEW_PASSWORD,
                    "confirm_password": _WRITER_NEW_PASSWORD,
                },
            )
        else:
            resp = await client.post(
                "/invitations/invite-token",
                data={"password": _WRITER_NEW_PASSWORD, "confirm_password": _WRITER_NEW_PASSWORD},
                allow_redirects=False,
            )
    assert resp.status == expected_status, await resp.text()

    # Worker scheduling: each callable runs off the loop and after the read is released.
    assert [name for name, _, _ in probe.calls] == expected_workers
    assert all(thread != loop_thread for _, thread, _ in probe.calls)
    assert all(released for _, _, released in probe.calls)

    # Exactly one transition, and exactly one committed UPDATE carrying the new hash.
    assert transitions == [(expected_event, _WRITER_USER_ID)]
    assert len(tx.updates) == 1
    _, update_args = tx.updates[0]
    assert update_args[0] == _WRITER_USER_ID
    stored = update_args[1]
    _assert_argon2id_phc(stored)
    assert tx.row.password == stored
    assert passwords.verify_password(stored, _WRITER_NEW_PASSWORD)
    assert not passwords.verify_password(stored, _WRITER_OLD_PASSWORD)
    if flow == "recovery":
        store.drop_pair.assert_awaited_once()


class TestPasswordPolicy:
    def test_policy_accepts_valid(self):
        assert PasswordPolicy().validate("abc12345") == []

    def test_policy_min_length(self):
        v = PasswordPolicy().validate("abc1234")  # 7 chars
        assert [x.rule for x in v] == ["min_length"]

    def test_policy_requires_letter_and_digit(self):
        assert "needs_letter" in [x.rule for x in PasswordPolicy().validate("12345678")]
        assert "needs_digit" in [x.rule for x in PasswordPolicy().validate("abcdefgh")]

    def test_policy_returns_all_violations(self):
        rules = {x.rule for x in PasswordPolicy().validate("abc")}
        assert rules == {"min_length", "needs_digit"}

    def test_policy_rejects_current_password(self):
        h = set_basic_password("abc12345")
        v = PasswordPolicy().validate("abc12345", current_hash=h)
        assert [x.rule for x in v] == ["same_as_current"]

    def test_policy_no_current_hash_is_fine(self):
        assert PasswordPolicy().validate("abc12345", current_hash=None) == []

    def test_policy_malformed_current_hash_does_not_raise(self):
        assert PasswordPolicy().validate("abc12345", current_hash="garbage") == []

    def test_policy_message_never_echoes_password(self):
        for v in PasswordPolicy().validate("a"):
            assert "a" not in v.message.replace("at least", "")  # no echo of the input


@pytest_asyncio.fixture
async def redis_pool():
    pool = aioredis.ConnectionPool.from_url(REDIS_AUTH_URL, decode_responses=True, encoding="utf-8")
    yield pool
    await pool.disconnect()


@pytest_asyncio.fixture
async def redis(redis_pool):
    async with aioredis.Redis(connection_pool=redis_pool) as r:
        yield r


@pytest.fixture
def recovery_user():
    return SimpleNamespace(
        user_id=424242,
        username="recovery_test_user",
        email="recovery_test@example.com",
    )


@pytest_asyncio.fixture
async def broken_redis_pool():
    """A pool pointing nowhere, so every command raises a connection error.

    Used to exercise RateLimiter's fail-open behaviour without mocking.
    """
    pool = aioredis.ConnectionPool.from_url(
        "redis://recovery-test-unreachable-host.invalid:6379/0",
        decode_responses=True,
        encoding="utf-8",
        socket_connect_timeout=1,
    )
    yield pool
    await pool.disconnect()


@pytest.fixture
def recovery_store(redis_pool):
    return RecoveryTokenStore(redis_pool, secret=TEST_SECRET)


class TestRecoveryTokenStore:
    """Module 3 — RecoveryTokenStore, against a real Redis instance."""

    @pytest_asyncio.fixture(autouse=True)
    async def _clean(self, redis_pool):
        async def _purge():
            async with aioredis.Redis(connection_pool=redis_pool) as r:
                keys = await r.keys(f"{RECOVERY_KEY_PREFIX}*")
                if keys:
                    await r.delete(*keys)

        await _purge()
        yield
        await _purge()

    @pytest.mark.asyncio
    async def test_store_key_is_hashed(self, recovery_store, redis, recovery_user):
        token, _ = await recovery_store.issue_recovery(recovery_user)
        await recovery_store.issue_confirmation(token)
        keys = await redis.keys(f"{RECOVERY_KEY_PREFIX}*")
        assert not any(token in k for k in keys)
        for k in keys:
            value = await redis.get(k)
            assert token not in (value or "")

    @pytest.mark.asyncio
    async def test_store_recovery_survives_validate(self, recovery_store, recovery_user):
        token, _ = await recovery_store.issue_recovery(recovery_user)
        assert await recovery_store.validate_recovery(token) is not None
        assert await recovery_store.validate_recovery(token) is not None  # D4

    @pytest.mark.asyncio
    async def test_store_confirmation_rotates(self, recovery_store, recovery_user):
        token, _ = await recovery_store.issue_recovery(recovery_user)
        c1, _ = await recovery_store.issue_confirmation(token)
        c2, _ = await recovery_store.issue_confirmation(token)
        assert await recovery_store.consume_confirmation(c1) is None
        assert await recovery_store.consume_confirmation(c2) is not None

    @pytest.mark.asyncio
    async def test_rotation_preserves_stage1_ttl(self, recovery_store, redis, recovery_user):
        token, _ = await recovery_store.issue_recovery(recovery_user)
        key = f"{RECOVERY_KEY_PREFIX}{_hash_token(token)}"
        before = await redis.ttl(key)
        await recovery_store.issue_confirmation(token)
        after = await redis.ttl(key)
        assert after <= before

    @pytest.mark.asyncio
    async def test_store_confirmation_single_use(self, recovery_store, recovery_user):
        token, _ = await recovery_store.issue_recovery(recovery_user)
        c, _ = await recovery_store.issue_confirmation(token)
        assert await recovery_store.consume_confirmation(c) is not None
        assert await recovery_store.consume_confirmation(c) is None

    @pytest.mark.asyncio
    async def test_store_signature_roundtrip(self, recovery_store, redis, recovery_user):
        token, _ = await recovery_store.issue_recovery(recovery_user)
        assert await recovery_store.validate_recovery(token) is not None
        # Tamper with the payload directly in Redis.
        key = f"{RECOVERY_KEY_PREFIX}{_hash_token(token)}"
        raw = await redis.get(key)
        data = json_decoder(raw)
        data["username"] = "tampered"
        await redis.set(key, json_encoder(data), keepttl=True)
        assert await recovery_store.validate_recovery(token) is None

    @pytest.mark.asyncio
    async def test_store_wrong_secret_rejected(self, redis_pool, recovery_user):
        store_a = RecoveryTokenStore(redis_pool, secret=b"secret-a")
        store_b = RecoveryTokenStore(redis_pool, secret=b"secret-b")
        token, _ = await store_a.issue_recovery(recovery_user)
        assert await store_b.validate_recovery(token) is None

    @pytest.mark.asyncio
    async def test_store_ttls(self, recovery_store, redis, recovery_user):
        token, _ = await recovery_store.issue_recovery(recovery_user)
        key = f"{RECOVERY_KEY_PREFIX}{_hash_token(token)}"
        ttl = await redis.ttl(key)
        assert 0 < ttl <= 3600

        c, _ = await recovery_store.issue_confirmation(token)
        ckey = f"{CONFIRM_KEY_PREFIX}{_hash_token(c)}"
        cttl = await redis.ttl(ckey)
        assert 0 < cttl <= 900

    @pytest.mark.asyncio
    async def test_store_expired_returns_none(self, redis_pool, recovery_user):
        store = RecoveryTokenStore(redis_pool, secret=TEST_SECRET)
        token, _ = await store.issue_recovery(recovery_user)
        key = f"{RECOVERY_KEY_PREFIX}{_hash_token(token)}"
        async with aioredis.Redis(connection_pool=redis_pool) as r:
            await r.delete(key)  # simulate expiry
        assert await store.validate_recovery(token) is None

    @pytest.mark.asyncio
    async def test_drop_pair_deletes_both_records(self, recovery_store, redis, recovery_user):
        token, _ = await recovery_store.issue_recovery(recovery_user)
        c, confirmation = await recovery_store.issue_confirmation(token)
        recovery_key_hash = confirmation.recovery_key
        confirm_key_hash = _hash_token(c)
        await recovery_store.drop_pair(recovery_key_hash, confirm_key_hash)
        assert await redis.get(f"{RECOVERY_KEY_PREFIX}{recovery_key_hash}") is None
        assert await redis.get(f"{CONFIRM_KEY_PREFIX}{confirm_key_hash}") is None


class TestRateLimiter:
    """Module 4 — RateLimiter, against a real Redis instance."""

    @pytest_asyncio.fixture(autouse=True)
    async def _clean(self, redis_pool):
        from navigator_auth.handlers.recovery.limiter import RATE_KEY_PREFIX

        async def _purge():
            async with aioredis.Redis(connection_pool=redis_pool) as r:
                keys = await r.keys(f"{RATE_KEY_PREFIX}*")
                if keys:
                    await r.delete(*keys)

        await _purge()
        yield
        await _purge()

    @pytest.mark.asyncio
    async def test_limiter_allows_under_limit(self, redis_pool):
        rl = RateLimiter(redis_pool, "3/hour", "email")
        assert all([await rl.check("a@b.c") for _ in range(3)])

    @pytest.mark.asyncio
    async def test_limiter_blocks_over_limit(self, redis_pool):
        rl = RateLimiter(redis_pool, "3/hour", "email")
        for _ in range(3):
            await rl.check("a@b.c")
        assert await rl.check("a@b.c") is False

    @pytest.mark.asyncio
    async def test_limiter_fails_open(self, broken_redis_pool, caplog):
        import logging

        caplog.set_level(logging.WARNING)
        rl = RateLimiter(broken_redis_pool, "3/hour", "email")
        assert await rl.check("a@b.c") is True
        assert "WARNING" in caplog.text

    @pytest.mark.asyncio
    async def test_limiter_malformed_spec_disables(self, redis_pool):
        rl = RateLimiter(redis_pool, "garbage", "email")
        assert all([await rl.check("a@b.c") for _ in range(50)])

    @pytest.mark.asyncio
    async def test_limiter_prefixes_independent(self, redis_pool):
        e = RateLimiter(redis_pool, "3/hour", "email")
        i = RateLimiter(redis_pool, "3/hour", "ip")
        for _ in range(3):
            await e.check("x")
        assert await i.check("x") is True

    @pytest.mark.asyncio
    async def test_no_raw_email_in_keys(self, redis_pool, redis):
        rl = RateLimiter(redis_pool, "3/hour", "email")
        await rl.check("user@example.com")
        assert not any("user@example.com" in k for k in await redis.keys("*"))

    @pytest.mark.asyncio
    async def test_window_expires_and_reallows(self, redis_pool):
        rl = RateLimiter(redis_pool, "1/second", "email")
        assert await rl.check("expiring@b.c") is True
        assert await rl.check("expiring@b.c") is False
        import asyncio

        await asyncio.sleep(1.1)
        assert await rl.check("expiring@b.c") is True


@pytest.fixture
def idp():
    from navigator_auth.backends.idp import IdentityProvider

    provider = IdentityProvider()
    # Reset the class-level registry cache between tests (mirrors the
    # pattern in tests/test_oauth2_jwks.py).
    IdentityProvider._key_registry = None
    yield provider
    IdentityProvider._key_registry = None


@pytest.fixture
def revoker(redis_pool):
    return SessionRevoker(redis_pool)


@pytest_asyncio.fixture
async def access_token_storage():
    """A real AccessTokenStorage, closed at teardown.

    AccessTokenStorage opens its own redis.asyncio client independent of
    the `redis_pool` fixture's ConnectionPool; leaving it unclosed hangs
    pytest-asyncio's per-test asyncio.Runner.close() at teardown.
    """
    from navigator_auth.backends.oauth2.code_backend import AccessTokenStorage

    storage = AccessTokenStorage()
    yield storage
    await storage.redis.aclose()


class TestJTI:
    """Module 5 — jti emission on Basic/OAuth2 JWTs."""

    # Pre-existing environment limitation (see tests/test_basic_open_session.py):
    # the dev/test SECRET_KEY is shorter than PyJWT's recommended HMAC key
    # length. Not in scope for FEAT-098.
    pytestmark = pytest.mark.filterwarnings("ignore::jwt.warnings.InsecureKeyLengthWarning")

    def test_create_token_emits_jti(self, idp):
        tok, _, _, _ = idp.create_token(data={"user_id": 1})
        _, payload = idp.decode_token(tok)
        assert "jti" in payload
        tok2, _, _, _ = idp.create_token(data={"user_id": 1})
        assert idp.decode_token(tok2)[1]["jti"] != payload["jti"]

    def test_caller_cannot_inject_jti(self, idp):
        tok, _, _, _ = idp.create_token(data={"user_id": 1, "jti": "attacker"})
        assert idp.decode_token(tok)[1]["jti"] != "attacker"

    @pytest.mark.asyncio
    async def test_jti_absent_token_still_valid(self):
        """A pre-upgrade JWT with no jti must keep working."""
        import logging
        from navigator_auth.auth import AuthHandler

        fake_self = SimpleNamespace(backends={}, logger=logging.getLogger("test"))
        payload = {"user_id": 1}  # minted the old way, no jti
        assert await AuthHandler._token_is_revoked(fake_self, payload) is False


class TestSessionRevoker:
    """Module 5 — SessionRevoker, against a real Redis instance."""

    @pytest.mark.asyncio
    async def test_revoker_kills_session_and_index(self, revoker, redis):
        username = "revoker_test_user"
        session_id = "revoker-test-session-id"
        await redis.set(f"session:{session_id}", "opaque-session-data")
        await redis.set(f"user:{username}", session_id)

        user = SimpleNamespace(user_id=None, username=username)
        count = await revoker.revoke_user(None, user)

        assert count == 2
        assert await redis.get(f"session:{session_id}") is None
        assert await redis.get(f"user:{username}") is None

    @pytest.mark.asyncio
    async def test_revoker_revokes_jwt(self, revoker, redis_pool, access_token_storage):
        from datetime import datetime, timedelta
        from uuid import uuid4
        from navigator_auth.backends.oauth2.models import OauthAccessTokenRecord

        storage = access_token_storage
        user_id = 837465
        jti = str(uuid4())
        record = OauthAccessTokenRecord(
            jti=jti,
            user_id=user_id,
            client_id="basic",
            expires_at=datetime.now() + timedelta(hours=1),
        )
        await storage.save(record)

        key = f"auth:user:jti:{user_id}"
        async with aioredis.Redis(connection_pool=redis_pool) as r:
            await r.sadd(key, jti)

        fake_backend = SimpleNamespace(access_token_storage=storage)
        fake_auth = SimpleNamespace(backends={"BasicAuth": fake_backend})
        fake_request = SimpleNamespace(app={"auth": fake_auth, "authdb": _records_db()})
        user = SimpleNamespace(user_id=user_id, username=None)

        count = await revoker.revoke_user(fake_request, user)
        assert count == 1
        assert await storage.is_revoked(jti) is True

    @pytest.mark.asyncio
    async def test_revocation_marker_outlives_token(self, redis, access_token_storage):
        """TTL comes from the saved record, not the 3600s fallback."""
        from datetime import datetime, timedelta
        from uuid import uuid4
        from navigator_auth.backends.oauth2.models import OauthAccessTokenRecord

        storage = access_token_storage
        jti = str(uuid4())
        record = OauthAccessTokenRecord(
            jti=jti,
            user_id=1,
            client_id="basic",
            expires_at=datetime.now() + timedelta(hours=2),
        )
        await storage.save(record)
        await storage.revoke(jti)
        ttl = await redis.ttl(f"oauth2:jti:revoked:{jti}")
        assert ttl > 3600  # not the flat fallback

    @pytest.mark.asyncio
    async def test_revoker_partial_failure(self, revoker, redis_pool, access_token_storage):
        """One failing delete does not abort the rest; count reflects reality."""
        from unittest.mock import AsyncMock

        storage = access_token_storage
        storage.revoke = AsyncMock(side_effect=[Exception("boom"), True])

        user_id = 918273
        jti1, jti2 = "jti-fail-case", "jti-ok-case"
        key = f"auth:user:jti:{user_id}"
        async with aioredis.Redis(connection_pool=redis_pool) as r:
            await r.sadd(key, jti1, jti2)

        fake_backend = SimpleNamespace(access_token_storage=storage)
        fake_auth = SimpleNamespace(backends={"BasicAuth": fake_backend})
        fake_request = SimpleNamespace(app={"auth": fake_auth, "authdb": _records_db()})
        user = SimpleNamespace(user_id=user_id, username=None)

        count = await revoker.revoke_user(fake_request, user)
        assert count == 1  # only the successful one counted
        assert storage.revoke.call_count == 2


class TestPurgeUserSessions:
    """FEAT-127 Module 2 — sessions live in the session Redis, not the auth one."""

    USER_ID = 771901
    OTHER_ID = 771902
    TOKEN_USER_ID = 771903
    PATTERNS = (
        "session:purge-test-*",
        "user:purge_test_*",
        "auth:refresh_binding:purge-test-*",
    )

    @staticmethod
    def _request(pool):
        storage = SimpleNamespace(_redis=pool)
        auth = SimpleNamespace(_session=SimpleNamespace(storage=storage))
        return SimpleNamespace(app={"auth": auth, "authdb": _records_db()})

    @staticmethod
    async def _put_session(redis, sid, identity, user_id, *, nested=False, index_sid=None):
        row = {SESSION_KEY: identity, SESSION_ID: sid}
        if nested:
            row[AUTH_SESSION_OBJECT] = {"user_id": user_id}
        else:
            row["user_id"] = user_id
        await redis.set(f"session:{sid}", json_encoder(row))
        await redis.set(f"user:{identity}", sid if index_sid is None else index_sid)

    @staticmethod
    async def _put_binding(redis, digest, user_id):
        await redis.set(
            f"auth:refresh_binding:{digest}",
            json_encoder({"v": 1, "kind": "basic", "user_id": user_id, "sid": "purge-test-sid"}),
        )

    @classmethod
    async def _clean(cls, pool):
        async with aioredis.Redis(connection_pool=pool) as redis:
            keys = []
            for pattern in cls.PATTERNS:
                keys.extend([key async for key in redis.scan_iter(match=pattern, count=100)])
            if keys:
                await redis.delete(*keys)

    @pytest_asyncio.fixture
    async def purge_pools(self, redis_pool):
        """(auth pool, session pool) on the two configured Redis databases."""
        session_pool = aioredis.ConnectionPool.from_url(SESSION_URL, decode_responses=True, encoding="utf-8")
        await self._clean(redis_pool)
        await self._clean(session_pool)
        yield redis_pool, session_pool
        await self._clean(session_pool)
        await self._clean(redis_pool)
        await session_pool.disconnect()

    @pytest.mark.asyncio
    async def test_purge_uses_session_database(self, purge_pools):
        """Rows are deleted from SESSION_URL even when the constructor pool is REDIS_AUTH_URL."""
        auth_pool, session_pool = purge_pools
        request = self._request(session_pool)
        sid, identity, digest = "purge-test-db-sid", "purge_test_db_user", "purge-test-db-binding"
        revoke_sid, revoke_identity = "purge-test-revoke-sid", "purge_test_db_revoker"

        async with (
            aioredis.Redis(connection_pool=session_pool) as session_db,
            aioredis.Redis(connection_pool=auth_pool) as auth_db,
        ):
            await self._put_session(session_db, sid, identity, self.USER_ID)
            await self._put_binding(session_db, digest, self.USER_ID)
            # Belongs to another user, so purge_user_sessions above leaves it.
            await self._put_session(session_db, revoke_sid, revoke_identity, self.OTHER_ID)
            # Decoys with the same keys in the auth database must survive.
            await self._put_session(auth_db, sid, identity, self.USER_ID)
            await self._put_binding(auth_db, digest, self.USER_ID)
            await self._put_session(auth_db, revoke_sid, revoke_identity, self.OTHER_ID)

            revoker = SessionRevoker(auth_pool)
            failures = []
            counts = await revoker.purge_user_sessions(request, [self.USER_ID], failures)

            assert failures == []
            assert counts == {self.USER_ID: {"session": 1, "refresh_binding": 1}}
            assert await session_db.get(f"session:{sid}") is None
            assert await session_db.get(f"user:{identity}") is None
            assert await session_db.get(f"auth:refresh_binding:{digest}") is None
            assert await auth_db.get(f"session:{sid}") is not None
            assert await auth_db.get(f"user:{identity}") is not None
            assert await auth_db.get(f"auth:refresh_binding:{digest}") is not None

            user = SimpleNamespace(user_id=self.USER_ID, username=revoke_identity)
            assert await revoker.revoke_user(request, user) == 2
            assert await session_db.get(f"session:{revoke_sid}") is None
            assert await session_db.get(f"user:{revoke_identity}") is None
            assert await auth_db.get(f"session:{revoke_sid}") is not None
            assert await auth_db.get(f"user:{revoke_identity}") is not None

    @pytest.mark.asyncio
    async def test_purge_matches_only_targets(self, purge_pools):
        """Top-level and nested user_id match as int or string; other users are untouched."""
        _, session_pool = purge_pools
        request = self._request(session_pool)
        target, other = self.USER_ID, self.OTHER_ID
        async with aioredis.Redis(connection_pool=session_pool) as redis:
            await self._put_session(redis, "purge-test-int", "purge_test_target_a", target)
            await self._put_session(redis, "purge-test-str-nested", "purge_test_target_b", str(target), nested=True)
            # The index now points at a newer sid: delete the old row, keep the index.
            await self._put_session(
                redis,
                "purge-test-old",
                "purge_test_target_c",
                str(target),
                index_sid="purge-test-newer-sid",
            )
            await self._put_binding(redis, "purge-test-target-binding", target)
            await self._put_session(redis, "purge-test-other", "purge_test_other", other)
            await self._put_binding(redis, "purge-test-other-binding", other)

            failures = []
            counts = await SessionRevoker(session_pool).purge_user_sessions(request, [target], failures)

            assert failures == []
            assert counts == {target: {"session": 3, "refresh_binding": 1}}
            for sid in ("purge-test-int", "purge-test-str-nested", "purge-test-old"):
                assert await redis.get(f"session:{sid}") is None
            assert await redis.get("user:purge_test_target_a") is None
            assert await redis.get("user:purge_test_target_b") is None
            assert await redis.get("user:purge_test_target_c") == "purge-test-newer-sid"
            assert await redis.get("auth:refresh_binding:purge-test-target-binding") is None
            # The other user's records survive.
            assert await redis.get("session:purge-test-other") is not None
            assert await redis.get("user:purge_test_other") == "purge-test-other"
            assert await redis.get("auth:refresh_binding:purge-test-other-binding") is not None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("bad", ["hash_value", "non_utf8_value", "non_utf8_key", "not_json"])
    async def test_purge_survives_bad_rows(self, purge_pools, bad):
        """issue:99b1fcec19f0 — one unreadable key neither stops the scan nor reports a failure."""
        _, session_pool = purge_pools
        bad_key = b"session:purge-test-\xff" if bad == "non_utf8_key" else b"session:purge-test-bad"
        async with aioredis.Redis(connection_pool=session_pool) as redis:
            try:
                await self._put_session(redis, "purge-test-good", "purge_test_good", self.USER_ID)
                await self._put_binding(redis, "purge-test-good-binding", self.USER_ID)
                if bad == "hash_value":
                    await redis.hset(bad_key, "field", "value")
                else:
                    await redis.set(bad_key, b"\xff\xfe" if bad == "non_utf8_value" else b"not json")

                failures = []
                counts = await SessionRevoker(session_pool).purge_user_sessions(
                    self._request(session_pool), [self.USER_ID], failures
                )

                assert failures == []
                assert counts == {self.USER_ID: {"session": 1, "refresh_binding": 1}}
                assert await redis.get("session:purge-test-good") is None
                assert await redis.get("user:purge_test_good") is None
                assert await redis.exists(bad_key) == 1
            finally:
                # The fixture cleanup scans with decoding on, so it cannot see this key.
                await redis.delete(bad_key)

    @pytest.mark.asyncio
    async def test_purge_uses_the_storage_decoder(self, purge_pools):
        """issue:e8b73eb9b49c — a session encoding other than JSON is still matched and deleted.

        The decoder receives text (str), not raw bytes.
        """
        _, session_pool = purge_pools
        request = self._request(session_pool)

        def _text_only_decoder(text):
            if not isinstance(text, str):
                raise TypeError("decoder expects text")
            return json.loads(text[::-1])

        request.app["auth"]._session.storage._decoder = _text_only_decoder
        async with aioredis.Redis(connection_pool=session_pool) as redis:
            row = json.dumps({SESSION_KEY: "purge_test_enc", "user_id": self.USER_ID})
            await redis.set("session:purge-test-enc", row[::-1])
            await redis.set("user:purge_test_enc", "purge-test-enc")
            # Bindings are plain JSON whatever the session encoding is.
            await self._put_binding(redis, "purge-test-enc-binding", self.USER_ID)

            failures = []
            counts = await SessionRevoker(session_pool).purge_user_sessions(request, [self.USER_ID], failures)

            assert failures == []
            assert counts == {self.USER_ID: {"session": 1, "refresh_binding": 1}}
            assert await redis.get("session:purge-test-enc") is None
            assert await redis.get("user:purge_test_enc") is None

    @pytest.mark.asyncio
    async def test_purge_reads_pages_not_keys(self, purge_pools, monkeypatch):
        """issue:0201c7c6b579 — rows of other users cost one MGET per SCAN page and no GET."""
        _, session_pool = purge_pools
        commands = []
        original = aioredis.Redis.execute_command

        async def recording(self, *args, **options):
            commands.append(args[0])
            return await original(self, *args, **options)

        async with aioredis.Redis(connection_pool=session_pool) as redis:
            for number in range(25):
                await self._put_binding(redis, f"purge-test-page-{number}", self.OTHER_ID)
        monkeypatch.setattr(aioredis.Redis, "execute_command", recording)
        failures = []
        await SessionRevoker(session_pool).purge_user_sessions(self._request(session_pool), [self.USER_ID], failures)

        assert failures == []
        assert "GET" not in commands
        assert 1 <= commands.count("MGET") <= commands.count("SCAN")

    @pytest.mark.asyncio
    async def test_purge_reports_scan_failure(self, broken_redis_pool, caplog):
        """An unreachable session Redis appends session_scan and returns zero counts."""
        caplog.set_level(logging.WARNING)
        failures = []
        counts = await SessionRevoker(broken_redis_pool).purge_user_sessions(
            None, [self.USER_ID, self.OTHER_ID], failures
        )

        assert failures == ["session_delete", "session_scan"]
        assert counts == {
            self.USER_ID: {"session": 0, "refresh_binding": 0},
            self.OTHER_ID: {"session": 0, "refresh_binding": 0},
        }
        assert "recovery-test-unreachable-host.invalid" not in caplog.text
        assert "Name or service not known" not in caplog.text
        assert "session:" not in caplog.text

    @pytest.mark.asyncio
    async def test_revoke_user_uses_provider_storage(self, revoker, access_token_storage):
        """With no backend storage, the identity provider's storage is still used."""
        from datetime import datetime, timedelta

        from navigator_auth.backends.oauth2.models import OauthAccessTokenRecord

        storage = access_token_storage
        user_id = self.TOKEN_USER_ID
        jti = str(uuid4())
        key = f"auth:user:jti:{user_id}"
        try:
            await storage.save(
                OauthAccessTokenRecord(
                    jti=jti,
                    user_id=user_id,
                    client_id="basic",
                    expires_at=datetime.now() + timedelta(hours=1),
                )
            )
            await storage.redis.sadd(key, jti)
            fake_auth = SimpleNamespace(backends={}, _idp=SimpleNamespace(access_token_storage=storage))
            request = SimpleNamespace(app={"auth": fake_auth, "authdb": _records_db()})
            user = SimpleNamespace(user_id=user_id, username="purge_test_provider_user")

            count = await revoker.revoke_user(request, user, strict=True)

            assert count == 1
            assert await storage.is_revoked(jti) is True
            assert await storage.redis.smembers(key) == set()
        finally:
            await storage.redis.delete(key, f"oauth2:jti:{jti}", f"oauth2:jti:revoked:{jti}")


class TestStrictSessionRevoker:
    """FEAT-106 review fixes (spec M4, AC31): strict revocation propagates every failure."""

    @staticmethod
    def _request(storage):
        backend = SimpleNamespace(access_token_storage=storage)
        return SimpleNamespace(app={"auth": SimpleNamespace(backends={"BasicAuth": backend}), "authdb": _records_db()})

    @pytest.mark.asyncio
    async def test_strict_raises_on_token_revoke_failure_after_attempting_all(
        self, revoker, redis_pool, access_token_storage
    ):
        """One failing jti revoke -> RevocationError, but the other jti is still revoked and pruned."""
        storage = access_token_storage
        storage.revoke = AsyncMock(side_effect=[Exception("boom"), True])
        user_id = 918274
        key = f"auth:user:jti:{user_id}"
        async with aioredis.Redis(connection_pool=redis_pool) as r:
            await r.delete(key)
            await r.sadd(key, "jti-a", "jti-b")
        user = SimpleNamespace(user_id=user_id, username="strict_user_1")
        with pytest.raises(RevocationError) as ei:
            await revoker.revoke_user(self._request(storage), user, strict=True)
        assert "jti_revoke" in str(ei.value)
        assert "jti-a" not in str(ei.value) and "jti-b" not in str(ei.value)
        assert storage.revoke.call_count == 2
        async with aioredis.Redis(connection_pool=redis_pool) as r:
            remaining = await r.smembers(key)
            await r.delete(key)
        assert len(remaining) == 1

    @pytest.mark.asyncio
    async def test_strict_retry_converges(self, revoker, redis_pool, access_token_storage):
        """After a partial failure, a retry with a healthy storage revokes the rest and returns normally."""
        storage = access_token_storage
        user_id = 918275
        key = f"auth:user:jti:{user_id}"
        async with aioredis.Redis(connection_pool=redis_pool) as r:
            await r.delete(key)
            await r.sadd(key, "jti-c", "jti-d")
        user = SimpleNamespace(user_id=user_id, username="strict_user_2")
        storage.revoke = AsyncMock(side_effect=[Exception("boom"), True])
        with pytest.raises(RevocationError):
            await revoker.revoke_user(self._request(storage), user, strict=True)
        storage.revoke = AsyncMock(return_value=True)
        count = await revoker.revoke_user(self._request(storage), user, strict=True)
        assert count == 1
        async with aioredis.Redis(connection_pool=redis_pool) as r:
            assert await r.smembers(key) == set()

    @pytest.mark.asyncio
    async def test_strict_raises_when_jti_index_unreadable(self, revoker, access_token_storage):
        storage = access_token_storage
        storage.redis.smembers = AsyncMock(side_effect=ConnectionError("down"))
        user = SimpleNamespace(user_id=918276, username="strict_user_3")
        with pytest.raises(RevocationError, match="jti_index_unreadable"):
            await revoker.revoke_user(self._request(storage), user, strict=True)

    @pytest.mark.asyncio
    async def test_strict_raises_when_session_store_unreachable(self, broken_redis_pool, access_token_storage):
        broken = SessionRevoker(broken_redis_pool)
        user = SimpleNamespace(user_id=918277, username="strict_user_4")
        with pytest.raises(RevocationError, match="session_store_unreachable"):
            await broken.revoke_user(self._request(access_token_storage), user, strict=True)

    @pytest.mark.asyncio
    async def test_strict_raises_without_required_backend(self, revoker):
        """request None / no auth handler / no access_token_storage are failures in strict mode only."""
        user = SimpleNamespace(user_id=918278, username="strict_user_5")
        requests = [
            None,
            SimpleNamespace(app={}),
            SimpleNamespace(app={"auth": SimpleNamespace(backends={"b": SimpleNamespace()})}),
        ]
        for req in requests:
            with pytest.raises(RevocationError, match="jti_backend_missing"):
                await revoker.revoke_user(req, user, strict=True)
            assert isinstance(await revoker.revoke_user(req, user), int)
            if req is not None and not req.app:
                failures = []
                await revoker.revoke_impersonations(req, user.user_id, failures)
                assert "impersonation_records" in failures

    def test_session_revoker_is_the_process_wide_instance(self):
        from navigator_auth.handlers.recovery.handler import PasswordRecoveryHandler

        names = ("_pool", "_store", "_policy", "_email_limiter", "_ip_limiter", "_revoker")
        saved = {n: getattr(PasswordRecoveryHandler, n) for n in names}
        try:
            revoker = PasswordRecoveryHandler.session_revoker()
            assert isinstance(revoker, SessionRevoker)
            assert revoker is PasswordRecoveryHandler.session_revoker() is PasswordRecoveryHandler._revoker
        finally:
            # Resources built here use unpatched settings; later live tests must build their own.
            for n, v in saved.items():
                setattr(PasswordRecoveryHandler, n, v)


class TestNotificationPayloadSecrecy:
    def test_repr_hides_token(self):
        from navigator_auth.handlers.recovery.types import NotificationPayload
        import datetime

        p = NotificationPayload(
            email="a@b.c",
            display_name="A",
            username="a",
            token="SUPERSECRETTOKEN",
            url="https://x/?token=SUPERSECRETTOKEN",
            expires_at=datetime.datetime.now(),
            found=True,
        )
        assert "SUPERSECRETTOKEN" not in repr(p)


# ---------------------------------------------------------------------------
# Module 6 — PasswordRecoveryHandler, live integration (real Postgres +
# Redis, real aiohttp server). Mirrors the `live_app` pattern used in
# tests/test_basic_auth.py.
# ---------------------------------------------------------------------------
import warnings  # noqa: E402
from aiohttp import web  # noqa: E402
from aiohttp.test_utils import TestServer, TestClient  # noqa: E402

RECOVERY_TEST_USERNAME = "test_recovery_user"
RECOVERY_TEST_PASSWORD = "OldP@ssw0rd1"
RECOVERY_TEST_EMAIL = "test_recovery_user@example.com"
RECOVERY_UNKNOWN_EMAIL = "no_such_recovery_user@example.com"
RECOVERY_DUP_EMAIL = "dup_recovery_user@example.com"

# Captured NotificationPayloads / failure toggle for the test callback,
# configured onto handler.AUTH_RECOVERY_CALLBACK below.
_CAPTURED_NOTIFICATIONS: list = []
_RAISE_ON_CALLBACK: list = [False]


async def _test_recovery_callback(payload):
    if _RAISE_ON_CALLBACK[0]:
        raise RuntimeError("callback boom (test)")
    _CAPTURED_NOTIFICATIONS.append(payload)


async def _request_and_confirm_token(client, email=RECOVERY_TEST_EMAIL):
    """Drive steps 1 -> 2, return (recovery_token, confirmation_token)."""
    _CAPTURED_NOTIFICATIONS.clear()
    resp = await client.post("/api/v1/password-recovery", json={"email": email})
    assert resp.status == 200, await resp.text()
    assert len(_CAPTURED_NOTIFICATIONS) == 1
    recovery_token = _CAPTURED_NOTIFICATIONS[0].token
    resp2 = await client.get(f"/api/v1/password-recovery/{recovery_token}")
    assert resp2.status == 200, await resp2.text()
    data = await resp2.json()
    return recovery_token, data["token"]


@pytest_asyncio.fixture(scope="module")
async def recovery_app():
    """Real AuthHandler(BasicAuth) app with the FEAT-098 routes wired in."""
    from navigator_auth.handlers.recovery import handler as handler_module

    # PasswordRecoveryHandler reads these as module globals at call time,
    # so patching the handler module's attributes (not conf's) before the
    # first request takes effect for every request through this app.
    original_callback = handler_module.AUTH_RECOVERY_CALLBACK
    original_template = handler_module.AUTH_RECOVERY_URL_TEMPLATE
    original_rate_email = handler_module.AUTH_RECOVERY_RATE_EMAIL
    original_rate_ip = handler_module.AUTH_RECOVERY_RATE_IP
    handler_module.AUTH_RECOVERY_CALLBACK = "tests.test_password_recovery._test_recovery_callback"
    handler_module.AUTH_RECOVERY_URL_TEMPLATE = "https://app.example/reset?token={token}"
    # Generous: many tests in this class hit step 1 for the same address.
    handler_module.AUTH_RECOVERY_RATE_EMAIL = "1000/hour"
    handler_module.AUTH_RECOVERY_RATE_IP = "1000/hour"

    from navigator_auth import AuthHandler

    app = web.Application()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        auth = AuthHandler(secure_cookies=False, backends=("navigator_auth.backends.BasicAuth",))
        auth.setup(app)

    server = TestServer(app)
    client = TestClient(server)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        await client.start_server()

    db_pool = app.get("authdb")
    assert db_pool is not None, "PostgreSQL pool ('authdb') was not created"

    hashed = set_basic_password(RECOVERY_TEST_PASSWORD)
    usernames = (RECOVERY_TEST_USERNAME, "dup_recovery_a", "dup_recovery_b")

    async def _cleanup():
        for uname in usernames:
            try:
                await db_pool.execute(f"DELETE FROM auth.users WHERE username = '{uname}'")
            except Exception:  # pylint: disable=W0703
                pass

    await _cleanup()
    await db_pool.execute(f"""
        INSERT INTO auth.users
            (username, password, email, first_name, last_name,
             is_active, is_superuser, is_new, is_staff)
        VALUES (
            '{RECOVERY_TEST_USERNAME}', '{hashed}', '{RECOVERY_TEST_EMAIL}',
            'Recovery', 'Test', true, false, false, true
        )
        """)
    # Two active users sharing one e-mail, for the ambiguous-lookup test.
    await db_pool.execute(f"""
        INSERT INTO auth.users
            (username, password, email, first_name, last_name,
             is_active, is_superuser, is_new, is_staff)
        VALUES
            ('dup_recovery_a', '{hashed}', '{RECOVERY_DUP_EMAIL}', 'Dup', 'A',
             true, false, false, true),
            ('dup_recovery_b', '{hashed}', '{RECOVERY_DUP_EMAIL}', 'Dup', 'B',
             true, false, false, true)
        """)

    # Same hang-avoidance as FEAT-096 TASK-046 (see test_basic_auth.py):
    # production AUTH_SUCCESSFUL_CALLBACKS reach an external service that
    # is unavailable here.
    auth.backends["BasicAuth"]._callbacks = None

    yield client, db_pool

    await _cleanup()

    # Pre-existing gap (backends/oauth2/backend.py, out of TASK-067's file
    # scope): Oauth2Provider.on_startup gives itself its own
    # AccessTokenStorage (a *second*, separate redis.from_url() client
    # from BasicAuth's) but Oauth2Provider.on_cleanup is a no-op — it
    # never closes it. BasicAuth.on_cleanup (TASK-066) only closes its
    # own. SessionRevoker.revoke_user() (step 3) walks every backend's
    # access_token_storage, including Oauth2Provider's, and is the first
    # thing in this test suite to actually use that particular
    # connection; left open, it hangs pytest-asyncio's per-test
    # asyncio.Runner.close() the same way an unclosed AccessTokenStorage
    # did in TASK-066. Close every backend's access_token_storage here,
    # defensively, rather than widen this task's file list to patch
    # Oauth2Provider.on_cleanup.
    for backend in auth.backends.values():
        storage = getattr(backend, "access_token_storage", None)
        if storage is not None:
            try:
                await storage.redis.aclose()
            except Exception:  # pylint: disable=W0703
                pass

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        await client.close()

    # PasswordRecoveryHandler's ConnectionPool is a class-level singleton
    # (see handler.py — one pool for the process, never per-request); left
    # open it hangs pytest-asyncio's per-test asyncio.Runner.close() the
    # same way an unclosed AccessTokenStorage did in TASK-066.
    if handler_module.PasswordRecoveryHandler._pool is not None:
        await handler_module.PasswordRecoveryHandler._pool.disconnect()
        handler_module.PasswordRecoveryHandler._pool = None
        handler_module.PasswordRecoveryHandler._store = None
        handler_module.PasswordRecoveryHandler._policy = None
        handler_module.PasswordRecoveryHandler._email_limiter = None
        handler_module.PasswordRecoveryHandler._ip_limiter = None
        handler_module.PasswordRecoveryHandler._revoker = None

    handler_module.AUTH_RECOVERY_CALLBACK = original_callback
    handler_module.AUTH_RECOVERY_URL_TEMPLATE = original_template
    handler_module.AUTH_RECOVERY_RATE_EMAIL = original_rate_email
    handler_module.AUTH_RECOVERY_RATE_IP = original_rate_ip


class TestRecoveryEndpoints:
    """Module 6 — the three endpoints, live against Postgres + Redis."""

    pytestmark = [
        pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning"),
        pytest.mark.filterwarnings("ignore::DeprecationWarning"),
        pytest.mark.filterwarnings("ignore::jwt.warnings.InsecureKeyLengthWarning"),
        pytest.mark.asyncio(loop_scope="module"),
    ]

    async def test_step1_never_returns_token(self, recovery_app):
        client, _ = recovery_app
        resp = await client.post("/api/v1/password-recovery", json={"email": RECOVERY_TEST_EMAIL})
        assert resp.status == 200
        body = await resp.json()
        assert "token" not in body
        assert "refresh_token" not in body

    async def test_step1_unknown_email_same_body(self, recovery_app):
        client, _ = recovery_app
        known = await client.post("/api/v1/password-recovery", json={"email": RECOVERY_TEST_EMAIL})
        unknown = await client.post("/api/v1/password-recovery", json={"email": RECOVERY_UNKNOWN_EMAIL})
        assert known.status == unknown.status == 200
        assert await known.json() == await unknown.json()

    async def test_step1_invokes_callback_with_url(self, recovery_app):
        client, _ = recovery_app
        _CAPTURED_NOTIFICATIONS.clear()
        resp = await client.post("/api/v1/password-recovery", json={"email": RECOVERY_TEST_EMAIL})
        assert resp.status == 200
        assert len(_CAPTURED_NOTIFICATIONS) == 1
        notif = _CAPTURED_NOTIFICATIONS[0]
        assert notif.found is True
        assert notif.token in notif.url
        assert notif.url.startswith("https://app.example/reset?token=")

    async def test_callback_failure_does_not_leak(self, recovery_app):
        from navigator_auth.handlers.recovery.handler import _GENERIC_STEP1_BODY

        client, _ = recovery_app
        _RAISE_ON_CALLBACK[0] = True
        try:
            resp = await client.post("/api/v1/password-recovery", json={"email": RECOVERY_TEST_EMAIL})
            assert resp.status == 200
            assert await resp.json() == _GENERIC_STEP1_BODY
        finally:
            _RAISE_ON_CALLBACK[0] = False

    async def test_step2_refresh_is_safe(self, recovery_app):
        client, _ = recovery_app
        _CAPTURED_NOTIFICATIONS.clear()
        resp = await client.post("/api/v1/password-recovery", json={"email": RECOVERY_TEST_EMAIL})
        assert resp.status == 200
        recovery_token = _CAPTURED_NOTIFICATIONS[0].token

        r1 = await client.get(f"/api/v1/password-recovery/{recovery_token}")
        c1 = (await r1.json())["token"]
        r2 = await client.get(f"/api/v1/password-recovery/{recovery_token}")
        c2 = (await r2.json())["token"]
        assert c1 != c2  # rotated

        r3 = await client.get(f"/api/v1/password-recovery/{recovery_token}")
        assert r3.status == 200  # D4 — stage-1 survives repeat validation

    async def test_step3_password_mismatch(self, recovery_app):
        client, _ = recovery_app
        _, confirm_token = await _request_and_confirm_token(client)
        resp = await client.post(
            "/api/v1/password-recovery/confirm",
            json={
                "password": "NewPassw0rd1!",
                "confirm_password": "Different1!",
                "token": confirm_token,
            },
        )
        assert resp.status == 400

    async def test_step3_policy_violation_keeps_tokens(self, recovery_app):
        client, _ = recovery_app
        _, confirm_token = await _request_and_confirm_token(client)
        weak = "short"
        resp = await client.post(
            "/api/v1/password-recovery/confirm",
            json={
                "password": weak,
                "confirm_password": weak,
                "token": confirm_token,
            },
        )
        assert resp.status == 422
        body = await resp.json()
        assert "violations" in body

        # 422 must NOT have consumed the confirmation token: retry with a
        # strong password on the SAME token succeeds.
        strong = "Str0ngPassword!"
        resp2 = await client.post(
            "/api/v1/password-recovery/confirm",
            json={
                "password": strong,
                "confirm_password": strong,
                "token": confirm_token,
            },
        )
        assert resp2.status == 202

    async def test_step3_success(self, recovery_app):
        client, db_pool = recovery_app
        _, confirm_token = await _request_and_confirm_token(client)
        new_pw = "AnotherStr0ng!"
        resp = await client.post(
            "/api/v1/password-recovery/confirm",
            json={
                "password": new_pw,
                "confirm_password": new_pw,
                "token": confirm_token,
            },
        )
        assert resp.status == 202
        body = await resp.json()
        assert body["status"] == "OK"

        async with await db_pool.acquire() as conn:
            User.Meta.connection = conn
            row = await User.get(username=RECOVERY_TEST_USERNAME)
        assert row.is_new is False  # D17

    async def test_step3_replay_rejected(self, recovery_app):
        client, _ = recovery_app
        _, confirm_token = await _request_and_confirm_token(client)
        pw = "ReplayTest1!"
        resp1 = await client.post(
            "/api/v1/password-recovery/confirm",
            json={"password": pw, "confirm_password": pw, "token": confirm_token},
        )
        assert resp1.status == 202
        resp2 = await client.post(
            "/api/v1/password-recovery/confirm",
            json={"password": pw, "confirm_password": pw, "token": confirm_token},
        )
        assert resp2.status == 400

    async def test_no_autologin(self, recovery_app):
        client, _ = recovery_app
        _, confirm_token = await _request_and_confirm_token(client)
        pw = "NoAutoLogin1!"
        resp = await client.post(
            "/api/v1/password-recovery/confirm",
            json={"password": pw, "confirm_password": pw, "token": confirm_token},
        )
        assert resp.status == 202
        body = await resp.json()
        assert "token" not in body
        assert "refresh_token" not in body

    async def test_duplicate_email_takes_generic_path(self, recovery_app, caplog):
        import logging

        client, _ = recovery_app
        _CAPTURED_NOTIFICATIONS.clear()
        caplog.set_level(logging.WARNING)
        resp = await client.post("/api/v1/password-recovery", json={"email": RECOVERY_DUP_EMAIL})
        assert resp.status == 200
        assert len(_CAPTURED_NOTIFICATIONS) == 1
        assert _CAPTURED_NOTIFICATIONS[0].found is False
        assert any("multiple users match" in rec.message for rec in caplog.records)

    async def test_legacy_routes_aliased(self, recovery_app):
        client, _ = recovery_app
        _CAPTURED_NOTIFICATIONS.clear()
        resp = await client.post("/api/v1/forgot-password", json={"email": RECOVERY_UNKNOWN_EMAIL})
        assert resp.status == 200

        resp2 = await client.post(
            "/api/v1/reset-password",
            json={
                "password": "x",
                "confirm_password": "x",
                "token": "not-a-real-token",
            },
        )
        # Reaches step-3 logic (invalid token -> 400), proving the alias
        # dispatches to the confirm branch rather than step 1.
        assert resp2.status == 400

    async def test_token_never_logged(self, recovery_app, caplog):
        client, _ = recovery_app
        _CAPTURED_NOTIFICATIONS.clear()
        caplog.set_level("DEBUG")
        resp = await client.post("/api/v1/password-recovery", json={"email": RECOVERY_TEST_EMAIL})
        assert resp.status == 200
        token = _CAPTURED_NOTIFICATIONS[0].token
        resp2 = await client.get(f"/api/v1/password-recovery/{token}")
        assert resp2.status == 200
        for rec in caplog.records:
            assert token not in rec.getMessage()


# ---------------------------------------------------------------------------
# Module 7 — full-flow, enumeration/timing and token-secrecy end-to-end
# tests. Reuses the module-scoped `recovery_app` fixture (same live
# Postgres + Redis + aiohttp server as TestRecoveryEndpoints).
# ---------------------------------------------------------------------------
import secrets as _secrets  # noqa: E402
import statistics  # noqa: E402
import time as _time  # noqa: E402


@pytest_asyncio.fixture(loop_scope="module")
async def e2e_user(recovery_app):
    """A fresh, isolated user per test (own username/email), so E2E tests
    that mutate password/is_new/sessions never interfere with each other
    or with TestRecoveryEndpoints's shared RECOVERY_TEST_USERNAME."""
    _, db_pool = recovery_app
    suffix = _secrets.token_hex(4)
    username = f"e2e_recovery_{suffix}"
    email = f"e2e_recovery_{suffix}@example.com"
    password = "OldE2EPassw0rd1!"
    hashed = set_basic_password(password)
    await db_pool.execute(f"""
        INSERT INTO auth.users
            (username, password, email, first_name, last_name,
             is_active, is_superuser, is_new, is_staff)
        VALUES (
            '{username}', '{hashed}', '{email}', 'E2E', 'Recovery',
            true, false, false, true
        )
        """)
    yield {"username": username, "email": email, "password": password}
    try:
        await db_pool.execute(f"DELETE FROM auth.users WHERE username = '{username}'")
    except Exception:  # pylint: disable=W0703
        pass


class TestRecoveryEndToEnd:
    """Module 7 — the two properties no single module owns end to end:
    non-enumerability (identical body/status/latency) and token secrecy
    (never in a response, never in Redis, never in a log)."""

    pytestmark = [
        pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning"),
        pytest.mark.filterwarnings("ignore::DeprecationWarning"),
        pytest.mark.filterwarnings("ignore::jwt.warnings.InsecureKeyLengthWarning"),
        pytest.mark.asyncio(loop_scope="module"),
    ]

    async def test_full_recovery_flow(self, recovery_app, e2e_user):
        """1 -> 2 -> 3, then the user logs in with the new password."""
        client, _ = recovery_app
        _, confirm_token = await _request_and_confirm_token(client, email=e2e_user["email"])
        new_password = "NewE2EPassw0rd1!"
        resp = await client.post(
            "/api/v1/password-recovery/confirm",
            json={
                "password": new_password,
                "confirm_password": new_password,
                "token": confirm_token,
            },
        )
        assert resp.status == 202

        login_resp = await client.post(
            "/api/v1/login",
            json={"username": e2e_user["username"], "password": new_password},
            headers={"X-Auth-Method": "BasicAuth"},
        )
        assert login_resp.status == 200, await login_resp.text()
        login_data = await login_resp.json()
        assert "token" in login_data
        assert login_data.get("username") == e2e_user["username"]

    async def test_step1_unknown_email_identical(self, recovery_app):
        """D9 — body, status and median latency indistinguishable."""
        client, _ = recovery_app

        async def timed_post(email: str) -> float:
            start = _time.monotonic()
            resp = await client.post("/api/v1/password-recovery", json={"email": email})
            elapsed = _time.monotonic() - start
            assert resp.status == 200
            return elapsed

        known_samples = [await timed_post(RECOVERY_TEST_EMAIL) for _ in range(5)]
        unknown_samples = [await timed_post(RECOVERY_UNKNOWN_EMAIL) for _ in range(5)]
        known_median = statistics.median(known_samples)
        unknown_median = statistics.median(unknown_samples)
        # 50ms tolerance against a ~250ms floor (task's own guidance).
        assert abs(known_median - unknown_median) < 0.05

    async def test_token_never_leaks(self, recovery_app, caplog, e2e_user):
        """Not in any response, log record, or Redis key/value."""
        import logging
        from navigator_auth.handlers.recovery import handler as handler_module
        from navigator_auth.handlers.recovery.store import RECOVERY_KEY_PREFIX

        client, _ = recovery_app
        caplog.set_level(logging.DEBUG)
        recovery_token, confirm_token = await _request_and_confirm_token(client, email=e2e_user["email"])
        new_password = "TokenLeakTest1!"
        resp = await client.post(
            "/api/v1/password-recovery/confirm",
            json={
                "password": new_password,
                "confirm_password": new_password,
                "token": confirm_token,
            },
        )
        assert resp.status == 202
        body_text = await resp.text()
        assert recovery_token not in body_text
        assert confirm_token not in body_text

        for rec in caplog.records:
            msg = rec.getMessage()
            assert recovery_token not in msg
            assert confirm_token not in msg

        pool = handler_module.PasswordRecoveryHandler._pool
        async with aioredis.Redis(connection_pool=pool) as r:
            keys = await r.keys(f"{RECOVERY_KEY_PREFIX}*")
            for k in keys:
                assert recovery_token not in k
                assert confirm_token not in k
                val = await r.get(k)
                if val:
                    assert recovery_token not in val
                    assert confirm_token not in val

    async def test_step3_revokes_sessions(self, recovery_app, e2e_user):
        """A JWT and session issued before the reset are dead after it."""
        import jwt as pyjwt
        from navigator_auth.handlers.recovery.handler import PasswordRecoveryHandler
        from navigator_auth.backends.oauth2.code_backend import AccessTokenStorage

        client, _ = recovery_app
        login_resp = await client.post(
            "/api/v1/login",
            json={
                "username": e2e_user["username"],
                "password": e2e_user["password"],
            },
            headers={"X-Auth-Method": "BasicAuth"},
        )
        assert login_resp.status == 200, await login_resp.text()
        old_token = (await login_resp.json())["token"]
        old_payload = pyjwt.decode(old_token, options={"verify_signature": False})
        old_jti = old_payload["jti"]

        _, confirm_token = await _request_and_confirm_token(client, email=e2e_user["email"])
        new_password = "RevokeSessTest1!"
        resp = await client.post(
            "/api/v1/password-recovery/confirm",
            json={
                "password": new_password,
                "confirm_password": new_password,
                "token": confirm_token,
            },
        )
        assert resp.status == 202

        storage = AccessTokenStorage()
        try:
            assert await storage.is_revoked(old_jti) is True
        finally:
            await storage.redis.aclose()

        pool = PasswordRecoveryHandler._pool
        async with aioredis.Redis(connection_pool=pool) as r:
            assert await r.get(f"user:{e2e_user['username']}") is None

    async def test_federated_user_can_recover(self, recovery_app):
        """D10 — a user with no local password completes the flow."""
        client, db_pool = recovery_app
        username = "e2e_federated_user"
        email = "e2e_federated_user@example.com"
        await db_pool.execute(f"DELETE FROM auth.users WHERE username = '{username}'")
        await db_pool.execute(f"""
            INSERT INTO auth.users
                (username, password, email, first_name, last_name,
                 is_active, is_superuser, is_new, is_staff)
            VALUES (
                '{username}', '', '{email}', 'Federated', 'User',
                true, false, false, true
            )
            """)
        try:
            _, confirm_token = await _request_and_confirm_token(client, email=email)
            new_password = "FederatedPass1!"
            resp = await client.post(
                "/api/v1/password-recovery/confirm",
                json={
                    "password": new_password,
                    "confirm_password": new_password,
                    "token": confirm_token,
                },
            )
            assert resp.status == 202
        finally:
            await db_pool.execute(f"DELETE FROM auth.users WHERE username = '{username}'")

    async def test_step3_sets_is_new_false(self, recovery_app, e2e_user):
        client, db_pool = recovery_app
        _, confirm_token = await _request_and_confirm_token(client, email=e2e_user["email"])
        new_password = "IsNewFalseTest1!"
        resp = await client.post(
            "/api/v1/password-recovery/confirm",
            json={
                "password": new_password,
                "confirm_password": new_password,
                "token": confirm_token,
            },
        )
        assert resp.status == 202
        async with await db_pool.acquire() as conn:
            User.Meta.connection = conn
            row = await User.get(username=e2e_user["username"])
        assert row.is_new is False

    async def test_rate_limit_per_email(self, recovery_app):
        """4th request for one address within the hour is refused."""
        from navigator_auth.handlers.recovery.limiter import RateLimiter
        from navigator_auth.handlers.recovery.handler import PasswordRecoveryHandler

        client, _ = recovery_app
        # A never-before-touched address, so its Redis counter starts at 0
        # (the shared recovery_app fixture's generous "1000/hour" limiter
        # has already incremented RECOVERY_TEST_EMAIL/RECOVERY_UNKNOWN_EMAIL
        # many times across the other tests in this module).
        email = "e2e_rate_limit_only@example.com"
        original_limiter = PasswordRecoveryHandler._email_limiter
        strict_limiter = RateLimiter(PasswordRecoveryHandler._pool, "3/hour", "email")
        PasswordRecoveryHandler._email_limiter = strict_limiter
        try:
            for _ in range(3):
                _CAPTURED_NOTIFICATIONS.clear()
                resp = await client.post("/api/v1/password-recovery", json={"email": email})
                assert resp.status == 200
                assert len(_CAPTURED_NOTIFICATIONS) == 1  # allowed -> lookup ran

            _CAPTURED_NOTIFICATIONS.clear()
            resp4 = await client.post("/api/v1/password-recovery", json={"email": email})
            assert resp4.status == 200  # same generic body (D9), not 429
            assert len(_CAPTURED_NOTIFICATIONS) == 0  # blocked -> no lookup at all
        finally:
            PasswordRecoveryHandler._email_limiter = original_limiter

    async def test_step3_recovery_token_dead_after_success(self, recovery_app, e2e_user):
        client, _ = recovery_app
        recovery_token, confirm_token = await _request_and_confirm_token(client, email=e2e_user["email"])
        new_password = "DeadTokenTest1!"
        resp = await client.post(
            "/api/v1/password-recovery/confirm",
            json={
                "password": new_password,
                "confirm_password": new_password,
                "token": confirm_token,
            },
        )
        assert resp.status == 202

        resp2 = await client.get(f"/api/v1/password-recovery/{recovery_token}")
        assert resp2.status == 400


# ---------------------------------------------------------------------------
# FEAT-106 review fixes — transactional recovery completion (spec §3 M4)
# ---------------------------------------------------------------------------
import asyncio  # noqa: E402
import contextlib  # noqa: E402
import json as _json_mod  # noqa: E402


@pytest_asyncio.fixture(loop_scope="module")
async def single_connection_authdb():
    """One-connection authdb on the module event loop (the recovery_app loop), recording nested acquires."""
    from tests.fixtures.mfa import _LockAwarePool, default_dsn, ensure_mfa_tables

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            import asyncdb

            pool = asyncdb.AsyncPool("pg", dsn=default_dsn, max_clients=1, min_size=1)
        await pool.connect()
        await ensure_mfa_tables(pool)
    except Exception as err:  # pylint: disable=W0703
        pytest.skip(f"Postgres unavailable: {type(err).__name__}: {err}")
    wrapped = _LockAwarePool(pool)
    wrapped.strict = True
    yield wrapped
    await pool.close()


async def _fetchval(db_pool, sql, *args):
    async with await db_pool.acquire() as conn:
        return await conn.fetchval(sql, *args)


async def _recovery_state(db_pool, username):
    """Return (password_hash, generation, marker_count) for ``username``."""
    user_id = await _fetchval(db_pool, "SELECT user_id FROM auth.users WHERE username = $1", username)
    pwd = await _fetchval(db_pool, "SELECT password FROM auth.users WHERE user_id = $1", user_id)
    gen = await _fetchval(
        db_pool, "SELECT COALESCE(MAX(generation), 0) FROM auth.oauth_user_generation WHERE user_id = $1", user_id
    )
    marks = await _fetchval(
        db_pool, "SELECT count(*) FROM auth.recovery_confirm_consumptions WHERE user_id = $1", user_id
    )
    return pwd, int(gen), int(marks)


async def _post_confirm(client, token, password):
    return await client.post(
        "/api/v1/password-recovery/confirm",
        json={"password": password, "confirm_password": password, "token": token},
    )


class TestRecoveryTransactional:
    """FEAT-106 review fixes — transactional recovery completion (spec §3 M4)."""

    pytestmark = [
        pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning"),
        pytest.mark.filterwarnings("ignore::DeprecationWarning"),
        pytest.mark.filterwarnings("ignore::jwt.warnings.InsecureKeyLengthWarning"),
        pytest.mark.asyncio(loop_scope="module"),
    ]

    async def test_recovery_success_records_marker_and_generation(self, recovery_app, e2e_user):
        """AC15: success changes the password, records the digest, increments the generation, revokes sessions/jtis."""
        import jwt as pyjwt

        client, db_pool = recovery_app
        login = await client.post(
            "/api/v1/login",
            json={"username": e2e_user["username"], "password": e2e_user["password"]},
            headers={"X-Auth-Method": "BasicAuth"},
        )
        assert login.status == 200, await login.text()
        old_jti = pyjwt.decode((await login.json())["token"], options={"verify_signature": False})["jti"]
        before = await _recovery_state(db_pool, e2e_user["username"])

        _, confirm_token = await _request_and_confirm_token(client, email=e2e_user["email"])
        resp = await _post_confirm(client, confirm_token, "TxSuccessPw1!")
        assert resp.status == 202
        after = await _recovery_state(db_pool, e2e_user["username"])
        assert after[0] != before[0]
        assert after[1] == before[1] + 1
        assert after[2] == before[2] + 1

        from navigator_auth.backends.oauth2.code_backend import AccessTokenStorage
        from navigator_auth.handlers.recovery.handler import PasswordRecoveryHandler

        storage = AccessTokenStorage()
        try:
            assert await storage.is_revoked(old_jti) is True
        finally:
            await storage.redis.aclose()
        async with aioredis.Redis(connection_pool=PasswordRecoveryHandler._pool) as r:
            assert await r.get(f"user:{e2e_user['username']}") is None

    async def test_recovery_revocation_failure_rolls_back(self, recovery_app, e2e_user, monkeypatch):
        """AC15/AC31/AC32: a strict revoke_user failure -> 503; nothing changes; same confirmation retries OK."""
        from navigator_auth.handlers.recovery.revoke import RevocationError, SessionRevoker

        client, db_pool = recovery_app
        before = await _recovery_state(db_pool, e2e_user["username"])
        _, confirm_token = await _request_and_confirm_token(client, email=e2e_user["email"])

        original = SessionRevoker.revoke_user

        async def failing(self, request, user, *, strict=False, **kwargs):
            if strict:
                assert kwargs["conn"] is not None
                assert kwargs["ended_by"] == user.user_id
                assert kwargs["pending_ends"] == []
                raise RevocationError("injected")
            return await original(self, request, user, strict=strict, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(SessionRevoker, "revoke_user", failing)
            resp = await _post_confirm(client, confirm_token, "TxRollbackPw1!")
        assert resp.status == 503
        assert (await resp.json()) == {"error": "temporarily_unavailable"}
        assert await _recovery_state(db_pool, e2e_user["username"]) == before

        retry = await _post_confirm(client, confirm_token, "TxRollbackPw1!")
        assert retry.status == 202
        after = await _recovery_state(db_pool, e2e_user["username"])
        assert after[1] == before[1] + 1 and after[2] == before[2] + 1

    async def test_recovery_hash_drift_409(self, recovery_app, e2e_user, monkeypatch):
        """AC15: a hash change between phase 1 and phase 2 answers 409 and consumes nothing."""
        from navigator_auth.handlers.recovery import handler as handler_module

        client, db_pool = recovery_app
        _, confirm_token = await _request_and_confirm_token(client, email=e2e_user["email"])
        real_transition = handler_module.security_transition
        drifted = set_basic_password("DriftedByOther1!")

        @contextlib.asynccontextmanager
        async def drifting(*args, **kwargs):
            await db_pool.execute(
                f"UPDATE auth.users SET password = '{drifted}' WHERE username = '{e2e_user['username']}'"
            )
            async with real_transition(*args, **kwargs) as conn:
                yield conn

        with monkeypatch.context() as patch:
            patch.setattr(handler_module, "security_transition", drifting)
            resp = await _post_confirm(client, confirm_token, "TxDriftPw1!")
        assert resp.status == 409
        assert (await resp.json()) == {"error": "credentials_changed"}
        pwd, _gen, marks = await _recovery_state(db_pool, e2e_user["username"])
        assert pwd == drifted and marks == 0
        # Nothing was consumed: the same confirmation still completes.
        assert (await _post_confirm(client, confirm_token, "TxDriftPw1!")).status == 202

    async def test_recovery_confirmation_transactional(self, recovery_app, e2e_user, monkeypatch):
        """AC32: concurrent reuse succeeds exactly once; a committed marker rejects replay even if drop_pair fails."""
        from navigator_auth.handlers.recovery.store import RecoveryTokenStore

        client, _db_pool = recovery_app
        _, confirm_token = await _request_and_confirm_token(client, email=e2e_user["email"])
        resps = await asyncio.gather(
            _post_confirm(client, confirm_token, "TxConcurrent1!"),
            _post_confirm(client, confirm_token, "TxConcurrent1!"),
        )
        statuses = sorted(r.status for r in resps)
        assert statuses.count(202) == 1
        assert all(s in (400, 409) for s in statuses if s != 202)

        async def broken_drop(self, recovery_key, confirm_key):
            raise ConnectionError("redis cleanup down")

        with monkeypatch.context() as patch:
            patch.setattr(RecoveryTokenStore, "drop_pair", broken_drop)
            _, confirm2 = await _request_and_confirm_token(client, email=e2e_user["email"])
            assert (await _post_confirm(client, confirm2, "TxFirstPw1!")).status == 202
            replay = await _post_confirm(client, confirm2, "TxReplayPw2!")
        assert replay.status == 400

    async def test_recovery_mfa_failures_503(self, recovery_app, e2e_user, monkeypatch):
        """AC13/AC14 (recovery): MFA unavailable -> 503 mfa_unavailable; audit fault -> 503; nothing changes."""
        from types import SimpleNamespace

        from navigator_auth.mfa import events as events_module
        from navigator_auth.mfa.exceptions import MfaStorageError
        from navigator_auth.mfa.security import advisory_user_lock

        client, db_pool = recovery_app
        before = await _recovery_state(db_pool, e2e_user["username"])
        _, confirm_token = await _request_and_confirm_token(client, email=e2e_user["email"])

        @contextlib.asynccontextmanager
        async def unavailable(_app):
            yield SimpleNamespace(available=False)

        class _AuditFails:
            @contextlib.asynccontextmanager
            async def user_lock(self, uid):
                async with advisory_user_lock(db_pool, uid) as conn:
                    yield conn

            async def bump_version(self, conn, uid):
                return 1

            async def write_audit(self, conn, entry):
                raise MfaStorageError("audit write failed")

        async def _revoke_all(*_args, **_kwargs):
            return 0

        @contextlib.asynccontextmanager
        async def audit_fails(_app):
            yield SimpleNamespace(
                available=True,
                security=_AuditFails(),
                trusted_devices=SimpleNamespace(revoke_all=_revoke_all),
            )

        with monkeypatch.context() as patch:
            patch.setattr(events_module, "mfa_services_lease", unavailable)
            resp = await _post_confirm(client, confirm_token, "TxMfaPw1!x")
        assert resp.status == 503
        assert (await resp.json()) == {"error": "mfa_unavailable"}
        assert await _recovery_state(db_pool, e2e_user["username"]) == before

        with monkeypatch.context() as patch:
            patch.setattr(events_module, "mfa_services_lease", audit_fails)
            resp = await _post_confirm(client, confirm_token, "TxMfaPw1!x")
        assert resp.status == 503
        assert (await resp.json()) == {"error": "temporarily_unavailable"}
        assert await _recovery_state(db_pool, e2e_user["username"]) == before

        assert (await _post_confirm(client, confirm_token, "TxMfaPw1!x")).status == 202

    async def test_recovery_single_connection(self, recovery_app, e2e_user, single_connection_authdb):
        """AC10: recovery completion finishes on a one-connection authdb within 10 s; no acquire under the lock."""
        from aiohttp.test_utils import make_mocked_request

        from navigator_auth.handlers.recovery.handler import PasswordRecoveryHandler

        client, db_pool = recovery_app
        _CAPTURED_NOTIFICATIONS.clear()
        resp = await client.post("/api/v1/password-recovery", json={"email": e2e_user["email"]})
        assert resp.status == 200
        recovery_token = _CAPTURED_NOTIFICATIONS[0].token

        app = web.Application()
        app["authdb"] = single_connection_authdb
        app["auth"] = client.server.app["auth"]

        async def run(method, path, handler_name, body=None, match_info=None):
            request = make_mocked_request(method, path, app=app, match_info=match_info or {})
            view = PasswordRecoveryHandler(request)

            async def _body():
                return body

            view.json_data = _body
            return await asyncio.wait_for(getattr(view, handler_name)(), 10)

        step2 = await run(
            "GET",
            f"/api/v1/password-recovery/{recovery_token}",
            "_step2_validate",
            match_info={"token": recovery_token},
        )
        assert step2.status == 200
        confirm_token = _json_mod.loads(step2.text)["token"]
        pw = "TxSingleConn1!"
        step3 = await run(
            "POST",
            "/api/v1/password-recovery/confirm",
            "_step3_confirm",
            body={"password": pw, "confirm_password": pw, "token": confirm_token},
        )
        assert step3.status == 202, step3.text
        assert single_connection_authdb.acquires_inside_lock == []
        _pwd, gen, marks = await _recovery_state(db_pool, e2e_user["username"])
        assert gen >= 1 and marks == 1
