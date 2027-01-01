"""TrocToken single use at login and the v2 hard cut.

The replay tests run on the live Redis at ``REDIS_AUTH_URL``.
"""
import asyncio
import copy
import json
import logging
import os
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import jwt
import pytest
import pytest_asyncio
import redis.asyncio as aioredis
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from multidict import CIMultiDict
from navigator_auth import conf
from navigator_auth.auth import AuthHandler
from navigator_session import AUTH_SESSION_OBJECT, SESSION_KEY, SessionData

from navigator_auth.backends import troc
from navigator_auth.backends.troc import TrocToken
from navigator_auth.conf import REDIS_AUTH_URL
from navigator_auth.exceptions import IdentityStoreUnavailable, InvalidAuth, UserNotFound
from navigator_auth.handlers import setup_handlers
from navigator_auth.handlers.users import session as session_module
from navigator_auth.handlers.users.session import UserSession
from navigator_auth.libs.cipher import Cipher
from navigator_auth.libs.token_replay import JTI_MAX_LENGTH, JTI_TTL_MARGIN, claim_jti, get_jti
from navigator_auth.libs.troc_keys import TrocKeyRing, _b64url_decode, _b64url_encode
from navigator_auth.libs.troctoken import TrocTokenCodec
from navigator_auth.security_state.impersonation import Impersonation
from navigator_auth.middlewares import troc as troc_middleware
from navigator_auth.middlewares.strategies import TrocTokenStrategy

LOGIN_KEY = bytes(range(32))
ACCESS_KEY = bytes(range(32, 64))
ROTATED_LOGIN_KEY = bytes(range(64, 96))
EMAIL = "user@example.com"
KEY = "0123456789abcdef0123456789abcdef"


def _jti() -> str:
    return _b64url_encode(os.urandom(16))


def _keyring_document(*, rotated=False) -> str:
    keys = [
        {
            "kid": "test-login-1",
            "issuer": "navigator-test",
            "purpose": "login",
            "state": "active" if not rotated else "retiring",
            "key": _b64url_encode(LOGIN_KEY),
        },
        {
            "kid": "test-access-1",
            "issuer": "partner-test",
            "purpose": "access",
            "state": "active",
            "key": _b64url_encode(ACCESS_KEY),
            "subjects": [42],
        },
    ]
    if rotated:
        now = int(time.time())
        keys[0].update({"issue_cutoff": now + 30, "accept_until": now + 300})
        keys.append(
            {
                "kid": "test-login-2",
                "issuer": "navigator-test",
                "purpose": "login",
                "state": "active",
                "key": _b64url_encode(ROTATED_LOGIN_KEY),
            }
        )
    return json.dumps({"audience": "navigator-auth-test", "local_issuer": "navigator-test", "keys": keys})


def _seal(backend, *, purpose="login", jti=None, kid=None, key=None, subject="42", **overrides) -> str:
    if purpose == "login":
        kid = kid or "test-login-1"
        key = key or LOGIN_KEY
        issuer = "navigator-test"
    else:
        kid = kid or "test-access-1"
        key = key or ACCESS_KEY
        issuer = "partner-test"
    now = int(time.time())
    claims = {
        "iss": issuer,
        "aud": "navigator-auth-test",
        "purpose": purpose,
        "sub": subject,
        "iat": now,
        "exp": now + 300,
        "jti": jti or _b64url_encode(os.urandom(16)),
        **overrides,
    }
    protected = _b64url_encode(
        json.dumps({"alg": "dir", "enc": "A256GCM", "typ": "troctoken-v2", "kid": kid}, separators=(",", ":")).encode()
    )
    iv = os.urandom(12)
    sealed = AESGCM(key).encrypt(iv, json.dumps(claims, separators=(",", ":")).encode(), protected.encode())
    return ".".join(
        (
            protected,
            "",
            _b64url_encode(iv),
            _b64url_encode(sealed[:-16]),
            _b64url_encode(sealed[-16:]),
        )
    )


def _request(backend, *, purpose="login", method=None, path=None, headers=None, query="", **claims) -> web.Request:
    token = _seal(backend, purpose=purpose, **claims)
    method = method or ("POST" if purpose == "login" else "GET")
    path = path or ("/api/v1/login" if purpose == "login" else "/resource")
    request_headers = {"Authorization": f"TrocToken {token}"}
    if headers:
        request_headers.update(headers)
    return make_mocked_request(method, f"{path}{query}", headers=request_headers)


@pytest_asyncio.fixture
async def pool():
    """A pool on the live Redis; the keys created by the test are removed."""
    pool = aioredis.ConnectionPool.from_url(REDIS_AUTH_URL, decode_responses=True, encoding="utf-8")
    created: set = set()
    original = aioredis.Redis.set

    async def tracking(self, name, *args, **kwargs):
        created.add(name)
        return await original(self, name, *args, **kwargs)

    aioredis.Redis.set = tracking
    try:
        yield pool
    finally:
        aioredis.Redis.set = original
        async with aioredis.Redis(connection_pool=pool) as redis:
            if created:
                await redis.delete(*created)
        await pool.disconnect()


@pytest.fixture
def backend(pool, monkeypatch):
    """A TrocToken backend with a real v2 codec and Redis; user and session are stubs."""
    from navigator_auth import conf

    monkeypatch.setattr(conf, "TROCTOKEN_KEYRING", _keyring_document())
    monkeypatch.setattr(conf, "TROCTOKEN_ISSUE_BUDGET", 10)
    obj = TrocToken.__new__(TrocToken)
    obj.logger = logging.getLogger(__name__)
    obj.username_attribute = "email"
    obj.userid_attribute = "user_id"
    obj.user_property = "user"
    obj.session_key_property = "id"
    obj.session_id_property = "session_id"
    obj.codec = TrocTokenCodec(TrocKeyRing.from_config(), 300)
    obj._pool = pool
    obj._callbacks = None
    obj.validate_user = AsyncMock(return_value={"email": EMAIL, "user_id": 42})
    obj._reject_disabled = AsyncMock()
    obj.get_userdata = lambda user: {AUTH_SESSION_OBJECT: {"email": EMAIL}}
    obj.create_user = AsyncMock(return_value=MagicMock())
    obj.remember = AsyncMock(return_value=SimpleNamespace(session_id="sid"))
    obj._idp = SimpleNamespace(
        create_token=lambda data: ("jwt", "refresh", int(time.time()) + 60, "Bearer"),
        index_token=AsyncMock(),
    )
    obj.verify_exceptions = AsyncMock(return_value=False)
    obj._set_user_request = MagicMock()
    obj.sanitize = lambda request: request
    return obj


class TestGetJti:
    def test_returned(self):
        assert get_jti({"jti": "abc"}) == "abc"

    def test_absent_is_optional(self):
        assert get_jti({}) is None

    def test_absent_but_required(self):
        with pytest.raises(InvalidAuth):
            get_jti({}, required=True)

    @pytest.mark.parametrize("bad", [None, "", "  ", 7, True, ["a"], "x" * (JTI_MAX_LENGTH + 1)])
    def test_malformed_always_rejected(self, bad):
        with pytest.raises(InvalidAuth):
            get_jti({"jti": bad})


@pytest.mark.asyncio
async def test_record_outlives_the_token(pool):
    jti, now = uuid4().hex, time.time()
    assert await claim_jti(pool, jti, now - 40, 100, now=now) is True
    async with aioredis.Redis(connection_pool=pool) as redis:
        keys = [key async for key in redis.scan_iter("auth:troctoken:jti:*")]
        ttls = [await redis.ttl(key) for key in keys]
    assert not any(jti in key for key in keys)
    assert any(60 < ttl <= 60 + JTI_TTL_MARGIN for ttl in ttls)


class TestLogin:
    @pytest.mark.asyncio
    async def test_second_use_rejected(self, backend):
        request = _request(backend, jti=_jti())
        assert (await backend.authenticate(request))["token"] == "jwt"
        with pytest.raises(InvalidAuth):
            await backend.authenticate(request)
        backend.remember.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_same_jti_in_another_token_rejected(self, backend):
        jti = _jti()
        await backend.authenticate(_request(backend, jti=jti))
        with pytest.raises(InvalidAuth):
            await backend.authenticate(_request(backend, jti=jti))

    @pytest.mark.asyncio
    async def test_concurrent_uses_open_one_session(self, backend):
        request = _request(backend, jti=_jti())
        second = copy.copy(backend)
        results = await asyncio.gather(
            *(instance.authenticate(request) for instance in (backend, second) for _ in range(4)),
            return_exceptions=True,
        )
        assert sum(isinstance(r, dict) for r in results) == 1
        assert sum(isinstance(r, InvalidAuth) for r in results) == 7

    @pytest.mark.asyncio
    async def test_jti_not_stored_in_session(self, backend):
        userdata = await backend.authenticate(_request(backend, jti=_jti()))
        assert "jti" not in userdata[AUTH_SESSION_OBJECT]

    @pytest.mark.asyncio
    async def test_unknown_user_does_not_spend_token(self, backend):
        request = _request(backend, jti=_jti())
        backend.validate_user.side_effect = UserNotFound()
        with pytest.raises(InvalidAuth):
            await backend.authenticate(request)
        backend.validate_user.side_effect = None
        assert await backend.authenticate(request)

    @pytest.mark.asyncio
    async def test_inactive_user_does_not_spend_token(self, backend):
        request = _request(backend, jti=_jti())
        backend.validate_user.return_value = {"email": EMAIL, "user_id": 42, "is_active": False}
        with pytest.raises(InvalidAuth):
            await backend.authenticate(request)
        backend.validate_user.return_value = {"email": EMAIL, "user_id": 42}
        assert await backend.authenticate(request)

    @pytest.mark.asyncio
    async def test_mismatched_user_does_not_spend_token(self, backend):
        request = _request(backend, jti=_jti())
        backend.validate_user.return_value = {"email": EMAIL, "user_id": 43}
        with pytest.raises(InvalidAuth):
            await backend.authenticate(request)
        backend.validate_user.return_value = {"email": EMAIL, "user_id": 42}
        assert await backend.authenticate(request)

    @pytest.mark.asyncio
    async def test_identity_store_down_fails_closed_without_consuming(self, backend):
        request = _request(backend, jti=_jti())
        backend.validate_user.side_effect = IdentityStoreUnavailable()
        with pytest.raises(web.HTTPServiceUnavailable):
            await backend.authenticate(request)
        backend.remember.assert_not_awaited()
        backend.validate_user.side_effect = None
        assert await backend.authenticate(request)

    @pytest.mark.asyncio
    async def test_redis_down_fails_closed(self, backend):
        """The 503 also survives the login handler."""
        backend._pool = aioredis.ConnectionPool.from_url("redis://127.0.0.1:1/0")
        with pytest.raises(web.HTTPServiceUnavailable):
            await backend.authenticate(_request(backend, jti=_jti()))
        backend.remember.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_failure_after_consumption_leaves_ticket_spent(self, backend):
        request = _request(backend, jti=_jti())
        backend.remember.side_effect = RuntimeError("session backend failed")
        with pytest.raises(web.HTTPServiceUnavailable):
            await backend.authenticate(request)
        backend.remember.side_effect = None
        with pytest.raises(InvalidAuth):
            await backend.authenticate(request)


@pytest.mark.asyncio
@pytest.mark.parametrize(("method", "path"), [("GET", "/static/deco"), ("POST", "/resource"), ("GET", "/api/v1/login")])
async def test_login_ticket_is_spent_only_at_login(backend, method, path):
    """A route outside the login endpoint neither accepts nor consumes a login ticket."""
    jti = _jti()
    with pytest.raises((InvalidAuth, web.HTTPForbidden)):
        await backend.authenticate(_request(backend, method=method, path=path, jti=jti))
    backend.remember.assert_not_awaited()
    assert (await backend.authenticate(_request(backend, jti=jti)))["token"] == "jwt"


def _query_request(backend, *, purpose="login", method="GET", path=None, query="", headers=None, **claims):
    """A request that carries its token in ``?auth=``."""
    token = _seal(backend, purpose=purpose, **claims)
    path = path or ("/api/v1/login" if purpose == "login" else "/resource")
    return make_mocked_request(method, f"{path}?auth={token}{query}", headers=headers or {})


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_query_ticket_logs_in_once(backend, method):
    """``/api/v1/login?auth=<ticket>`` opens a session, by GET or POST, exactly once."""
    jti = _jti()
    assert (await backend.authenticate(_query_request(backend, method=method, jti=jti)))["token"] == "jwt"
    with pytest.raises(InvalidAuth):
        await backend.authenticate(_query_request(backend, method=method, jti=jti))


@pytest.mark.asyncio
@pytest.mark.parametrize("target, expected", [("/home", "/home"), ("", None), ("https://evil.example/x", None)])
async def test_link_login_redirects_with_the_session_token(backend, target, expected):
    """``?auth=<ticket>&redirect_uri=`` answers a redirect; an empty or untrusted target falls back."""
    backend.uri_redirect = TrocToken.uri_redirect.__get__(backend)
    response = await backend.authenticate(_query_request(backend, query=f"&redirect_uri={target}"))
    assert isinstance(response, web.HTTPFound) or response.status == 302
    location = urlsplit(response.headers["Location"])
    assert parse_qs(location.query)["token"] == ["jwt"]
    assert "evil.example" not in response.headers["Location"]
    if expected:
        assert location.path == expected
    backend.remember.assert_awaited_once()


@pytest.mark.asyncio
async def test_query_ticket_is_spent_only_at_login(backend):
    """A query ticket outside the login endpoint is neither accepted nor consumed."""
    jti = _jti()
    with pytest.raises(InvalidAuth):
        await backend.authenticate(_query_request(backend, path="/resource", jti=jti))
    backend.remember.assert_not_awaited()
    assert (await backend.authenticate(_query_request(backend, jti=jti)))["token"] == "jwt"


@pytest.mark.asyncio
async def test_query_transport_rejects_ambiguous_credentials(backend):
    token = _seal(backend)
    cases = [
        _query_request(backend, query=f"&auth={token}"),
        _query_request(backend, headers={"X-Token": "legacy"}),
        _query_request(backend, headers={"X-Auth-Method": "BasicAuth"}),
        _query_request(backend, method="PUT"),
        make_mocked_request("GET", "/api/v1/login?auth="),
    ]
    for request in cases:
        with pytest.raises(web.HTTPForbidden):
            await backend.get_payload(request)
    # Another scheme owns the request: ``?auth=`` is not read as a TrocToken.
    bearer = _query_request(backend, purpose="access", headers={"Authorization": "Bearer other"})
    assert await backend.get_payload(bearer) is None


@pytest.mark.asyncio
async def test_middleware_accepts_query_access_token_and_strips_it(backend):
    """A protected route accepts ``?auth=<access token>``; the handler never sees the credential."""
    backend.verify_exceptions = AsyncMock(return_value=False)
    backend._set_user_request = MagicMock()
    backend.sanitize = TrocToken.sanitize.__get__(backend)
    handler = AsyncMock(return_value=web.Response())
    await backend.auth_middleware(_query_request(backend, purpose="access", query="&page=2"), handler)
    assert backend._set_user_request.call_count == 1
    seen = handler.await_args.args[0]
    assert "auth" not in seen.query
    assert seen.query["page"] == "2"

    with pytest.raises(web.HTTPUnauthorized):
        await backend.auth_middleware(_query_request(backend, purpose="login", path="/resource"), handler)


@pytest.mark.asyncio
async def test_middleware_does_not_spend_token(backend):
    """An access token authenticates repeatedly without touching the replay store."""
    backend.verify_exceptions = AsyncMock(return_value=False)
    backend._set_user_request = MagicMock()
    backend.sanitize = lambda request: request
    claim = AsyncMock(return_value=True)
    original_claim = troc.claim_jti
    troc.claim_jti = claim
    request = _request(backend, purpose="access", jti=_jti())
    handler = AsyncMock(return_value=web.Response())
    try:
        for _ in range(2):
            await backend.auth_middleware(request, handler)
    finally:
        troc.claim_jti = original_claim
    assert backend._set_user_request.call_count == 2
    claim.assert_not_awaited()


@pytest.fixture(autouse=True)
def _no_group_superuser(monkeypatch):
    """The issuer tests stub the identity store, so they have no membership table either."""
    monkeypatch.setattr(session_module, "impersonation_allowed", AsyncMock(return_value=True))
    row = Impersonation(
        id=str(uuid4()),
        kind="troctoken",
        actor_user_id=7,
        target_user_id=42,
        expires_at=datetime.now(timezone.utc) + timedelta(seconds=300),
        started_at=None,
        ended_at=None,
        ended_by=None,
        end_reason=None,
        live=False,
    )
    monkeypatch.setattr(session_module, "open_impersonation", AsyncMock(return_value=row))


def _issuer_session() -> SessionData:
    """Build the real dict-like session object used by the issuer."""
    return SessionData(
        data={SESSION_KEY: "issuer-session", AUTH_SESSION_OBJECT: {"user_id": 7}}
    )


def _issuer_handler(*, userid="42", gate=True) -> UserSession:
    """Build the narrowly configured handler used by issuer-boundary tests."""
    handler = UserSession.__new__(UserSession)
    handler.logger = logging.getLogger("tests.troctoken_issuer")
    handler.session = AsyncMock(return_value=_issuer_session())
    handler.match_parameters = MagicMock(return_value={"userid": userid})
    if gate:
        handler._impersonation_issuer = AsyncMock(return_value=7)
    return handler


def _issuer_request(backend):
    mapper = backend or MagicMock(userid_attribute="user_id", username_attribute="email")

    async def user_from_id(uid: int) -> dict:
        if uid == 7 or backend is None:
            return {"email": EMAIL, "user_id": uid}
        return await backend.validate_user(userid=uid)

    auth = SimpleNamespace(
        get_token_backend=MagicMock(return_value=backend),
        _impersonation_mapper=MagicMock(return_value=mapper),
        _idp=SimpleNamespace(user_from_id=user_from_id),
    )
    request = make_mocked_request("POST", "/api/v2/user/gen_token/42", app={"auth": auth})
    request["authenticated"] = True
    return request


@pytest.mark.asyncio
@pytest.mark.parametrize("delegated, error", [(False, web.HTTPUnauthorized), (True, web.HTTPForbidden)])
async def test_issuer_requires_first_party_before_session_lookup(delegated, error):
    """Anonymous and delegated callers cannot use a superuser session to issue a ticket."""
    handler = _issuer_handler(gate=False)
    request = _issuer_request(None)
    if delegated:
        request["userdata"] = {"user_id": 1, "client_id": "app", "scope": "admin"}
    else:
        del request["authenticated"]
    with pytest.raises(error) as caught:
        await handler.gen_token(request)
    assert caught.value.headers["Cache-Control"] == "no-store"
    handler.session.assert_not_awaited()


@pytest.mark.asyncio
async def test_issuer_ticket_logs_in_once_without_leaking(caplog, backend):
    """An issued local ticket keeps the response boundary; its login is in test_troctoken_impersonation."""
    handler = _issuer_handler()
    response = await handler.gen_token(_issuer_request(backend))
    payload = json.loads(response.body)

    assert set(payload) == {"impersonation_id", "token", "token_type", "expires_at", "duration", "actor", "subject"}
    assert payload["token_type"] == "TrocToken"
    assert isinstance(payload["expires_at"], int)
    assert "uri" not in payload
    assert response.headers["Cache-Control"] == "no-store"
    assert payload["token"] not in caplog.text


@pytest.mark.asyncio
async def test_issuer_route_is_post_only():
    """The real handler registration leaves no GET or HEAD issuer route."""
    app = web.Application()
    setup_handlers(app, app.router)

    post = await app.router.resolve(make_mocked_request("POST", "/api/v2/user/gen_token/42", app=app))
    assert post.http_exception is None
    assert post.handler.__name__ == "gen_token"

    for method in ("GET", "HEAD"):
        match = await app.router.resolve(make_mocked_request(method, "/api/v2/user/gen_token/42", app=app))
        assert isinstance(match.http_exception, web.HTTPMethodNotAllowed)
    delete = await app.router.resolve(make_mocked_request("DELETE", "/api/v2/user/gen_token/42", app=app))
    assert delete.http_exception is None
    assert delete.handler.__name__ == "end_token"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case,userid",
    [
        ("non_superuser", "42"),
        ("no_session", "42"),
        ("unknown", "42"),
        ("inactive", "42"),
        ("mismatched", "42"),
        ("zero", "0"),
        ("leading_zero", "042"),
        ("non_numeric", "abc"),
    ],
)
async def test_issuer_rejects_untrusted_subjects(backend, case, userid):
    """Every denial is a no-store 403 and never spends an issuance reservation."""
    handler = _issuer_handler(userid=userid)
    issue = MagicMock(wraps=backend.codec.issue_impersonation)
    backend.codec.issue_impersonation = issue
    if case == "non_superuser":
        handler._impersonation_issuer.side_effect = web.HTTPForbidden(reason="Access Denied")
    elif case == "no_session":
        handler._impersonation_issuer.side_effect = web.HTTPForbidden(reason="Unauthorized")
    elif case == "unknown":
        backend.validate_user.side_effect = UserNotFound()
    elif case == "inactive":
        backend.validate_user.return_value = {"email": EMAIL, "user_id": 42, "is_active": False}
    elif case == "mismatched":
        backend.validate_user.return_value = {"email": EMAIL, "user_id": 43}

    with pytest.raises(web.HTTPForbidden) as caught:
        await handler.gen_token(_issuer_request(backend))

    assert caught.value.headers["Cache-Control"] == "no-store"
    if case != "no_session":
        assert caught.value.reason == "Access Denied"
    issue.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["no_backend", "no_codec", "spent_budget", "store_outage"])
async def test_issuer_unavailable_is_no_store(backend, monkeypatch, case):
    """Configuration, codec, and identity-store outages are explicit 503s."""
    from navigator_auth import conf

    handler = _issuer_handler()
    request = _issuer_request(backend)
    if case == "no_backend":
        request = _issuer_request(None)
    elif case == "no_codec":
        backend.codec = None
    elif case == "spent_budget":
        monkeypatch.setattr(conf, "TROCTOKEN_ISSUE_BUDGET", 1)
        backend.codec = TrocTokenCodec(TrocKeyRing.from_config(), 300)
        await handler.gen_token(request)
    elif case == "store_outage":
        backend.validate_user.side_effect = IdentityStoreUnavailable()

    with pytest.raises(web.HTTPServiceUnavailable) as caught:
        await handler.gen_token(request)

    assert caught.value.headers["Cache-Control"] == "no-store"


@pytest.mark.asyncio
async def test_login_and_access_credentials_are_mutually_exclusive(backend):
    with pytest.raises(InvalidAuth):
        await backend.authenticate(_request(backend, purpose="access"))
    with pytest.raises(web.HTTPUnauthorized):
        await backend.auth_middleware(
            _request(backend, purpose="login", method="GET", path="/resource"),
            AsyncMock(return_value=web.Response()),
        )


@pytest.mark.asyncio
async def test_replay_is_scoped_across_key_rotation(backend, monkeypatch):
    jti = _jti()
    await backend.authenticate(_request(backend, jti=jti))
    from navigator_auth import conf

    monkeypatch.setattr(conf, "TROCTOKEN_KEYRING", _keyring_document(rotated=True))
    backend.codec = TrocTokenCodec(TrocKeyRing.from_config(), 300)
    rotated = make_mocked_request(
        "POST",
        "/api/v1/login",
        headers={"Authorization": f"TrocToken {_seal(backend, jti=jti, kid='test-login-2', key=ROTATED_LOGIN_KEY)}"},
    )
    with pytest.raises(InvalidAuth):
        await backend.authenticate(rotated)


def _replica(backend, monkeypatch, document: str) -> TrocToken:
    """A freshly started instance holding ``document``; it shares only the replay store."""
    from navigator_auth import conf

    monkeypatch.setattr(conf, "TROCTOKEN_KEYRING", document)
    replica = copy.copy(backend)
    replica.codec = TrocTokenCodec(TrocKeyRing.from_config(), 300)
    return replica


def _present(token: str) -> web.Request:
    return make_mocked_request("POST", "/api/v1/login", headers={"Authorization": f"TrocToken {token}"})


def _planned_document(*, cutoff: int, accept_until: int) -> str:
    """The rotated snapshot with the retiring window of ``test-login-1`` set to the given instants."""
    document = json.loads(_keyring_document(rotated=True))
    document["keys"][0].update({"issue_cutoff": cutoff, "accept_until": accept_until})
    return json.dumps(document)


def _emergency_document() -> str:
    """The snapshot after an emergency: both compromised keys are gone, with no overlap."""
    document = json.loads(_keyring_document(rotated=True))
    new_login = document["keys"][2]
    new_access = {**document["keys"][1], "kid": "test-access-2", "key": _b64url_encode(bytes(range(96, 128)))}
    return json.dumps({**document, "keys": [new_login, new_access]})


@pytest.mark.asyncio
async def test_planned_rotation_drill(backend, monkeypatch):
    """Bounded overlap, active-only issue and cold restart across a planned rotation."""
    old = _replica(backend, monkeypatch, _keyring_document())
    in_flight, unused = _seal(old), _seal(old)
    now = int(time.time())
    new = _replica(backend, monkeypatch, _planned_document(cutoff=now, accept_until=now + 300))

    assert await new.authenticate(_present(in_flight))
    issued, _ = new.codec.issue_troc_login(42)
    header = json.loads(_b64url_decode(issued.split(".")[0]))
    assert header["kid"] == "test-login-2"
    with pytest.raises(InvalidAuth):  # the old snapshot has never seen the new key
        await old.authenticate(_present(issued))
    with pytest.raises(InvalidAuth):  # minted by the retiring key after its cutoff
        await new.authenticate(_present(_seal(new, iat=now + 120, exp=now + 420)))

    restarted = _replica(backend, monkeypatch, _planned_document(cutoff=now, accept_until=now + 300))
    with pytest.raises(InvalidAuth):  # spent before the restart, stays spent
        await restarted.authenticate(_present(in_flight))

    closed = _replica(backend, monkeypatch, _planned_document(cutoff=now - 400, accept_until=now - 100))
    with pytest.raises(InvalidAuth):  # the window is over, even for a ticket never used
        await closed.authenticate(_present(unused))
    assert await closed.authenticate(_present(issued))


@pytest.mark.asyncio
async def test_emergency_rotation_drill(backend, monkeypatch):
    """Immediate withdrawal of login and access keys; a stale replica must be fenced."""
    old = _replica(backend, monkeypatch, _keyring_document())
    login, access = _seal(old), _seal(old, purpose="access")
    new = _replica(backend, monkeypatch, _emergency_document())

    with pytest.raises(InvalidAuth):
        await new.authenticate(_present(login))
    with pytest.raises(InvalidAuth):
        new.codec.open(access, purpose="access")
    issued, _ = new.codec.issue_troc_login(42)
    assert await new.authenticate(_present(issued))
    # A replica left on the old snapshot still honors the withdrawn keys: fencing it is mandatory.
    assert old.codec.open(access, purpose="access")["sub"] == "42"
    assert await old.authenticate(_present(login))


@pytest.mark.asyncio
async def test_login_transport_rejects_ambiguous_credentials(backend):
    token = _seal(backend)
    cases = [
        make_mocked_request("GET", "/api/v1/login", headers={"Authorization": f"TrocToken {token}"}),
        make_mocked_request("POST", "/resource?auth=legacy", headers={"Authorization": f"TrocToken {token}"}),
        make_mocked_request("POST", "/resource", headers={"Authorization": f"TrocToken {token}", "X-Token": "legacy"}),
        make_mocked_request("POST", "/api/v1/login?redirect_uri=/", headers={"Authorization": f"TrocToken {token}"}),
        make_mocked_request(
            "POST",
            "/resource",
            headers=CIMultiDict([("Authorization", f"TrocToken {token}"), ("Authorization", f"TrocToken {token}")]),
        ),
        make_mocked_request(
            "POST",
            "/resource",
            headers=CIMultiDict(
                [("Authorization", f"TrocToken {token}"), ("X-Auth-Method", "TrocToken"), ("X-Auth-Method", "Bearer")]
            ),
        ),
    ]
    for request in cases:
        with pytest.raises(web.HTTPForbidden):
            await backend.get_payload(request)


def _legacy_token(legacy):
    payload = json.dumps({"sub": "42"})
    if legacy == "rnc":
        return Cipher(KEY, type="RNC").encode(payload)
    if legacy == "cfb":
        return Cipher(KEY, type="AES").encode(payload)
    return jwt.encode({"sub": "42"}, KEY, algorithm="HS256")


@pytest.mark.asyncio
@pytest.mark.parametrize("legacy", ["rnc", "cfb", "jwt"])
@pytest.mark.parametrize("reader", ["api_login", "backend_middleware", "standalone"])
async def test_hard_cut(backend, monkeypatch, legacy, reader):
    """No v1 input, however recent, is accepted or decoded by any reader."""
    monkeypatch.setattr(conf, "PARTNER_KEY", KEY)
    token = _legacy_token(legacy)
    request = make_mocked_request(
        "POST" if reader == "api_login" else "GET",
        "/api/v1/login" if reader == "api_login" else "/resource",
        headers={"Authorization": f"TrocToken {token}"},
    )

    jwt_decode = MagicMock(wraps=jwt.decode)
    monkeypatch.setattr(jwt, "decode", jwt_decode)
    create_token = MagicMock(wraps=backend._idp.create_token)
    backend._idp.create_token = create_token
    secondary = SimpleNamespace(authenticate=AsyncMock())

    assert not hasattr(troc, "Cipher")
    assert not hasattr(troc_middleware, "Cipher")

    if reader == "api_login":
        auth = AuthHandler(secure_cookies=False, enable_authdb=False, backends=(), authz_backends=[])
        auth.backends = {"TrocToken": backend, "Secondary": secondary}
        with pytest.raises(web.HTTPUnauthorized) as caught:
            await auth.api_login(request)
    elif reader == "backend_middleware":
        with pytest.raises(web.HTTPUnauthorized) as caught:
            await backend.auth_middleware(request, AsyncMock(return_value=web.Response()))
    else:
        strategy = TrocTokenStrategy(backend.codec)
        extracted, scheme = strategy.extract(request)
        with pytest.raises(web.HTTPUnauthorized) as caught:
            await strategy.validate(extracted, scheme, None)

    assert caught.value.status == 401
    jwt_decode.assert_not_called()
    secondary.authenticate.assert_not_awaited()
    backend.validate_user.assert_not_awaited()
    backend.remember.assert_not_awaited()
    backend.create_user.assert_not_awaited()
    backend._idp.index_token.assert_not_awaited()
    create_token.assert_not_called()
