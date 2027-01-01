"""TrocToken impersonation (FEAT-146)."""

import asyncio
import base64
import contextlib
import hashlib
import json
import logging
import os
import secrets
import time
import warnings
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import jwt
import pytest
import pytest_asyncio
import redis.asyncio as aioredis
from aiohttp import web
from aiohttp.streams import StreamReader
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from navigator_session import AUTH_SESSION_OBJECT, SESSION_ID, SESSION_KEY, SESSION_OBJECT, SESSION_STORAGE, SessionData
from navigator_session.middleware import session_middleware
from navigator_session.storages.abstract import AbstractStorage

from navigator_auth import AuthHandler, auth as auth_module, conf
from navigator_auth.backends import abstract, idp as idp_module, troc
from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.backends.saml.idp import AbstractSAMLIdentityProvider
from navigator_auth.backends.troc import TrocToken
from navigator_auth.events.types import EVENT_TYPES, ImpersonationStarted
from navigator_auth.exceptions import IdentityStoreUnavailable, InvalidAuth, InvalidIssuer
from navigator_auth.handlers.recovery.revoke import SessionRevoker
from navigator_auth.handlers.users import session as session_module
from navigator_auth.handlers.users.session import UserSession
from navigator_auth.libs.csrf import generate_csrf_token
from navigator_auth.libs.troc_keys import TrocKeyRing, _b64url_decode, _b64url_encode
from navigator_auth.libs.troctoken import TrocTokenCodec
from navigator_auth.security_state import impersonation
from navigator_auth.security_state.store import SecurityStateError

# Synthetic keys, used by tests only.
LOGIN_KEY = bytes(range(32))
ACCESS_KEY = bytes(range(32, 64))
EXTERNAL_LOGIN_KEY = bytes(range(64, 96))
ACTOR_ID, TARGET_ID = 7, 42
IMP_ID = "2b715c9a-7fea-4631-8b47-c00599fc985a"


def _row(kind: str, **fields):
    """An Impersonation row double for the issuer tests."""
    values = {
        "id": IMP_ID,
        "kind": kind,
        "actor_user_id": ACTOR_ID,
        "target_user_id": TARGET_ID,
        "expires_at": datetime.now(timezone.utc) + timedelta(seconds=300),
        "started_at": None,
        "ended_at": None,
        "ended_by": None,
        "end_reason": None,
        "live": False,
    }
    return impersonation.Impersonation(**{**values, **fields})


def _keyring_document() -> str:
    """A local login key, an external login key and an external access key."""
    entries = (
        ("test-login-1", "navigator-test", "login", LOGIN_KEY, None),
        ("test-external-1", "partner-test", "login", EXTERNAL_LOGIN_KEY, [TARGET_ID]),
        ("test-access-1", "partner-test", "access", ACCESS_KEY, [TARGET_ID]),
    )
    keys = []
    for kid, issuer, purpose, key, subjects in entries:
        record = {"kid": kid, "issuer": issuer, "purpose": purpose, "state": "active", "key": _b64url_encode(key)}
        if subjects:
            record["subjects"] = subjects
        keys.append(record)
    return json.dumps({"audience": "navigator-auth-test", "local_issuer": "navigator-test", "keys": keys})


def _seal(*, typ="troctoken-v2-imp", kid="test-login-1", key=LOGIN_KEY, issuer="navigator-test", **claims) -> str:
    """Seal a ticket by hand, so that claims the codec never issues can be presented."""
    now = int(time.time())
    payload = {
        "iss": issuer,
        "aud": "navigator-auth-test",
        "purpose": "login",
        "sub": str(TARGET_ID),
        "iat": now,
        "exp": now + 300,
        "jti": _b64url_encode(os.urandom(16)),
        "act": str(ACTOR_ID),
        "dur": 1800,
        "imp": IMP_ID,
        **claims,
    }
    if payload["imp"] is None:
        del payload["imp"]  # so that a ticket without the claim can be presented
    header = {"alg": "dir", "enc": "A256GCM", "typ": typ, "kid": kid}
    protected = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    iv = os.urandom(12)
    sealed = AESGCM(key).encrypt(iv, json.dumps(payload, separators=(",", ":")).encode(), protected.encode())
    return ".".join((protected, "", _b64url_encode(iv), _b64url_encode(sealed[:-16]), _b64url_encode(sealed[-16:])))


@pytest.fixture
def codec(monkeypatch) -> TrocTokenCodec:
    """A v2 codec over the synthetic key ring."""
    monkeypatch.setattr(conf, "TROCTOKEN_KEYRING", _keyring_document())
    monkeypatch.setattr(conf, "TROCTOKEN_ISSUE_BUDGET", 10)
    return TrocTokenCodec(TrocKeyRing.from_config(), 300)


def _record(**fields) -> dict:
    """A stored user record as the identity store returns it."""
    return {"user_id": TARGET_ID, "email": "user@example.com", "is_superuser": False, **fields}


@pytest.fixture
def backend(codec, monkeypatch) -> TrocToken:
    """A TrocToken backend with the real user mapping and a stubbed identity store."""
    monkeypatch.setattr(troc, "impersonation_allowed", AsyncMock(return_value=True))
    monkeypatch.setattr(troc, "get_impersonation", AsyncMock(return_value=_row("troctoken")))
    monkeypatch.setattr(troc, "start_impersonation", AsyncMock(return_value=None))
    monkeypatch.setattr(session_module, "impersonation_allowed", AsyncMock(return_value=True))
    monkeypatch.setattr(
        session_module, "open_impersonation", AsyncMock(side_effect=lambda app, **kwargs: _row(kwargs["kind"]))
    )
    obj = TrocToken.__new__(TrocToken)
    obj.logger = logging.getLogger(__name__)
    obj.userid_attribute = "user_id"
    obj.password_attribute = "password"
    obj.username_attribute = "email"
    obj.user_property = "user"
    obj._user_attributes = []
    obj.codec = codec
    obj.validate_user = AsyncMock(return_value=_record())
    return obj


def _handler(*, superuser=True) -> UserSession:
    """The issuer handler with the session of the calling user."""
    handler = UserSession.__new__(UserSession)
    handler.logger = logging.getLogger("tests.troctoken_impersonation")
    userinfo = {"superuser": superuser, "user_id": ACTOR_ID}
    refusal = None if superuser else web.HTTPForbidden(reason="Access Denied")
    handler._impersonation_issuer = AsyncMock(return_value=ACTOR_ID, side_effect=refusal)
    handler.session = AsyncMock(
        return_value=SessionData(data={SESSION_KEY: "actor-session", AUTH_SESSION_OBJECT: userinfo})
    )
    handler.match_parameters = MagicMock(return_value={"userid": str(TARGET_ID)})
    return handler


def _pool() -> SimpleNamespace:
    """An ``authdb`` double whose connection answers every statement with True."""
    conn = SimpleNamespace(fetchval=AsyncMock(return_value=True))
    return SimpleNamespace(acquire=AsyncMock(return_value=contextlib.nullcontext(conn)))


def _issuer_request(backend, body: bytes = None) -> web.Request:
    """An authenticated ``gen_token`` request, with an optional raw body."""

    async def user_from_id(uid: int) -> dict:
        return _record(user_id=ACTOR_ID) if uid == ACTOR_ID else await backend.validate_user(userid=uid)

    signed = ("signed.jwt.value", "unused-refresh", time.time() + 900, "Bearer")
    auth = SimpleNamespace(
        get_token_backend=MagicMock(return_value=backend),
        _impersonation_mapper=MagicMock(return_value=backend),
        _impersonation_claims=AuthHandler._impersonation_claims,
        _idp=SimpleNamespace(user_from_id=user_from_id, create_token=MagicMock(return_value=signed)),
    )
    kwargs = {}
    if body is not None:
        reader = StreamReader(MagicMock(), 2**16, loop=asyncio.get_running_loop())
        reader.feed_data(body)
        reader.feed_eof()
        kwargs["payload"] = reader
    app = {"auth": auth, "authdb": _pool()}
    request = make_mocked_request("POST", f"/api/v2/user/gen_token/{TARGET_ID}", app=app, **kwargs)
    request["authenticated"] = True
    return request


def test_ticket_carries_actor_and_duration(codec):
    token, _ = codec.issue_impersonation(TARGET_ID, ACTOR_ID, 1800, IMP_ID)
    assert json.loads(_b64url_decode(token.split(".")[0]))["typ"] == "troctoken-v2-imp"
    claims = codec.open(token, purpose="login")
    assert (claims["sub"], claims["act"], claims["dur"]) == (str(TARGET_ID), str(ACTOR_ID), 1800)

    plain = codec.open(codec.issue_troc_login(TARGET_ID)[0], purpose="login")
    assert "act" not in plain and "dur" not in plain


@pytest.mark.parametrize("actor, duration", [(0, 1800), (True, 1800), ("7", 1800), (7, 59), (7, 28801), (7, True)])
def test_issue_impersonation_refuses_bad_values(codec, actor, duration):
    with pytest.raises(InvalidAuth):
        codec.issue_impersonation(TARGET_ID, actor, duration, IMP_ID)


@pytest.mark.parametrize(
    "claims",
    [{"act": 7}, {"act": "07"}, {"act": str(2**63)}, {"dur": "1800"}, {"dur": True}, {"dur": 59}, {"dur": 28801}],
)
def test_imp_ticket_with_bad_claims_rejected(codec, claims):
    with pytest.raises(InvalidAuth):
        codec.open(_seal(**claims), purpose="login")


def test_hand_sealed_ticket_is_accepted(codec):
    """Control for the refusals below: the helper builds tickets that open."""
    assert codec.open(_seal(), purpose="login")["act"] == str(ACTOR_ID)


def test_imp_ticket_rejected_from_external_issuer(codec):
    external = {"kid": "test-external-1", "key": EXTERNAL_LOGIN_KEY, "issuer": "partner-test"}
    assert codec.open(_seal(typ="troctoken-v2", **external), purpose="login")["sub"] == str(TARGET_ID)
    with pytest.raises(InvalidAuth):
        codec.open(_seal(**external), purpose="login")


def test_imp_ticket_rejected_for_access_purpose(codec):
    access = {"kid": "test-access-1", "key": ACCESS_KEY, "issuer": "partner-test", "purpose": "access"}
    assert codec.open(_seal(typ="troctoken-v2", **access), purpose="access")["sub"] == str(TARGET_ID)
    with pytest.raises(InvalidAuth):
        codec.open(_seal(**access), purpose="access")
    with pytest.raises(InvalidAuth):
        codec.open(codec.issue_impersonation(TARGET_ID, ACTOR_ID, 1800, IMP_ID)[0], purpose="access")


def test_external_act_claim_is_dropped(codec):
    external = {"kid": "test-external-1", "key": EXTERNAL_LOGIN_KEY, "issuer": "partner-test"}
    for token in (_seal(typ="troctoken-v2"), _seal(typ="troctoken-v2", **external)):
        claims = codec.open(token, purpose="login")
        assert "act" not in claims and "dur" not in claims


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body, expected",
    [
        (None, 3600),
        (b"", 3600),
        (b"  ", 3600),
        (b"{}", 3600),
        (b'{"duration": 60}', 60),
        (b'{"duration": 28800}', 28800),
    ],
)
async def test_gen_token_duration_accepted(backend, body, expected):
    response = await _handler().gen_token(_issuer_request(backend, body))
    payload = json.loads(response.body)
    assert payload["duration"] == expected
    claims = backend.codec.open(payload["token"], purpose="login")
    assert (claims["act"], claims["dur"]) == (str(ACTOR_ID), expected)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    [
        b'{"duration": 59}',
        b'{"duration": 28801}',
        b'{"duration": "1h"}',
        b'{"duration": true}',
        b'{"duration": 1800.0}',
        b'{"duration": null}',
        b"{not json",
        b"[1800]",
        b"null",
        b"\xff",
    ],
)
async def test_gen_token_duration_bounds(backend, body):
    backend.codec.issue_impersonation = MagicMock()
    with pytest.raises(web.HTTPBadRequest) as caught:
        await _handler().gen_token(_issuer_request(backend, body))
    assert caught.value.headers["Cache-Control"] == "no-store"
    backend.codec.issue_impersonation.assert_not_called()


@pytest.mark.asyncio
async def test_caller_is_checked_before_the_body(backend):
    with pytest.raises(web.HTTPForbidden):
        await _handler(superuser=False).gen_token(_issuer_request(backend, b"{not json"))
    backend.validate_user.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("target", [{"is_superuser": True}, {"groups": ["superuser"]}], ids=["flag", "group"])
async def test_gen_token_refuses_superuser_target(backend, monkeypatch, target):
    monkeypatch.setattr(abstract, "USER_MAPPING", {**abstract.USER_MAPPING, "groups": "groups"})
    # The real rule: the stored half says yes, so the veto on the mapped target must refuse.
    monkeypatch.setattr(session_module, "impersonation_allowed", impersonation.impersonation_allowed)
    backend.validate_user.return_value = _record(**{"groups": [], **target})
    remaining = backend.codec._ring._remaining

    with pytest.raises(web.HTTPForbidden) as caught:
        await _handler().gen_token(_issuer_request(backend))

    assert caught.value.headers["Cache-Control"] == "no-store"
    assert backend.codec._ring._remaining == remaining


@pytest.mark.asyncio
async def test_gen_token_logs_actor_target_duration_only(backend, caplog):
    with caplog.at_level(logging.INFO):
        response = await _handler().gen_token(_issuer_request(backend, b'{"duration": 1800}'))
    assert f"actor={ACTOR_ID} target={TARGET_ID} duration=1800" in caplog.text
    assert json.loads(response.body)["token"] not in caplog.text


@pytest.mark.parametrize("imp", [None, IMP_ID.upper(), IMP_ID.replace("-", ""), 7, ""])
def test_ticket_requires_imp(codec, imp):
    """An impersonation ticket names its record canonically; a login ticket never carries one."""
    with pytest.raises(InvalidAuth):
        codec.open(_seal(imp=imp), purpose="login")
    with pytest.raises(InvalidAuth):
        codec.issue_impersonation(TARGET_ID, ACTOR_ID, 1800, imp)
    assert "imp" not in codec.open(_seal(typ="troctoken-v2"), purpose="login")
    assert codec.open(_seal(), purpose="login")["imp"] == IMP_ID


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body, kind, duration",
    [
        (None, "troctoken", 3600),
        (b'{"kind": "troctoken", "duration": 60}', "troctoken", 60),
        (b'{"kind": "jwt"}', "jwt", 900),
        (b'{"kind": "jwt", "duration": 3600}', "jwt", 3600),
    ],
)
async def test_gen_token_kinds(backend, monkeypatch, caplog, body, kind, duration):
    started = _row("jwt", started_at=datetime.now(timezone.utc))
    start = AsyncMock(return_value=started)
    monkeypatch.setattr(session_module, "start_impersonation", start)
    request = _issuer_request(backend, body)
    create_token = request.app["auth"]._idp.create_token

    with caplog.at_level(logging.DEBUG):
        response = await _handler().gen_token(request)

    payload = json.loads(response.body)
    assert response.headers["Cache-Control"] == "no-store"
    assert set(payload) == {"impersonation_id", "token", "token_type", "expires_at", "duration", "actor", "subject"}
    assert (payload["impersonation_id"], payload["duration"]) == (IMP_ID, duration)
    assert payload["actor"] == {"user_id": ACTOR_ID, "username": "user@example.com"}
    assert payload["subject"] == {"user_id": TARGET_ID, "username": "user@example.com"}
    assert payload["token"] not in caplog.text
    opened = session_module.open_impersonation.await_args.kwargs
    assert opened["ttl"] == (conf.TROCTOKEN_MAX_AGE if kind == "troctoken" else duration)
    if kind == "troctoken":
        assert payload["token_type"] == "TrocToken"
        assert backend.codec.open(payload["token"], purpose="login")["imp"] == IMP_ID
        create_token.assert_not_called()
        start.assert_not_awaited()
        return
    assert (payload["token"], payload["token_type"]) == ("signed.jwt.value", "Bearer")
    assert b"unused-refresh" not in response.body
    signed = create_token.call_args.kwargs
    assert (signed["issuer"], signed["expiration"]) == (conf.IMPERSONATION_ISSUER, duration)
    assert signed["data"]["impersonation_id"] == IMP_ID
    assert signed["data"]["act"] == {"sub": str(ACTOR_ID)}
    assert start.await_args.kwargs["deadline"].tzinfo is not None
    exp = create_token.return_value[2]
    assert payload["expires_at"] == int(min(exp, started.expires_at.timestamp()))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    [
        b'{"kind": "jwt", "duration": 3601}',
        b'{"kind": "jwt", "duration": 59}',
        b'{"kind": "other"}',
        b'{"kind": "JWT"}',
        b'{"kind": null}',
        b'{"kind": ["jwt"]}',
        b'{"kind": "jwt", "kind": "troctoken"}',
        b'{"actor_id": 1}',
        b"\xff",
        b'{"duration": true}',
    ],
)
async def test_gen_token_kinds_refuses_bad_input(backend, body):
    with pytest.raises(web.HTTPBadRequest) as caught:
        await _handler().gen_token(_issuer_request(backend, body))
    assert caught.value.headers["Cache-Control"] == "no-store"
    session_module.open_impersonation.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["troctoken", "jwt"])
async def test_no_record_no_token(backend, monkeypatch, kind):
    """Nothing is signed when the row cannot be written."""
    monkeypatch.setattr(session_module, "open_impersonation", AsyncMock(side_effect=SecurityStateError("down")))
    backend.codec.issue_impersonation = MagicMock()
    request = _issuer_request(backend, json.dumps({"kind": kind}).encode())

    with pytest.raises(web.HTTPServiceUnavailable) as caught:
        await _handler().gen_token(request)

    assert caught.value.headers["Cache-Control"] == "no-store"
    backend.codec.issue_impersonation.assert_not_called()
    request.app["auth"]._idp.create_token.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["codec", "not_started", "start_error", "cleanup"])
async def test_failed_issuance_ends_the_row(backend, monkeypatch, caplog, failure):
    """A failure after the insert returns no credential and ends exactly this row."""
    start = AsyncMock(return_value=None)
    if failure == "start_error":
        start.side_effect = SecurityStateError("down")
    monkeypatch.setattr(session_module, "start_impersonation", start)
    end = AsyncMock(return_value=[])
    if failure == "cleanup":
        end.side_effect = SecurityStateError("down")
    monkeypatch.setattr(session_module, "end_impersonations", end)
    if failure == "codec":
        backend.codec.issue_impersonation = MagicMock(side_effect=InvalidAuth("budget"))
    kind = "troctoken" if failure == "codec" else "jwt"

    with pytest.raises(web.HTTPServiceUnavailable) as caught:
        await _handler().gen_token(_issuer_request(backend, json.dumps({"kind": kind}).encode()))

    assert caught.value.headers["Cache-Control"] == "no-store"
    assert "signed.jwt.value" not in (caught.value.text or "") + caplog.text
    end.assert_awaited_once()
    assert end.await_args.kwargs == {"reason": "issue_failed", "ended_by": None, "impersonation_id": IMP_ID}
    if failure == "cleanup":
        assert f"Impersonation cleanup failed: id={IMP_ID}: SecurityStateError" in caplog.text


def _gate_session(*, new: bool = False) -> SessionData:
    data = {SESSION_ID: "sid-1", "login_generation": "gen-1", AUTH_SESSION_OBJECT: {"user_id": ACTOR_ID}}
    return SessionData(data=data, new=new)


def _gate_request(*, session, mechanism="bearer", claims=None, headers=None, user_id=ACTOR_ID, query=""):
    """A request as the authentication middleware leaves it, for the issuer gate."""
    auth = SimpleNamespace(_require_session_store=AsyncMock())
    url = f"/api/v2/user/gen_token/{TARGET_ID}{query}"
    request = make_mocked_request("POST", url, headers=headers or {}, app={"auth": auth})
    request[conf.AUTH_MECHANISM_KEY] = mechanism
    if claims is not None:
        request["userdata"] = claims
    if session is not None:
        request[SESSION_OBJECT] = session
    request.user = SimpleNamespace(user_id=user_id)
    return request


def _gate_handler(session) -> UserSession:
    handler = UserSession.__new__(UserSession)
    handler.logger = logging.getLogger("tests.troctoken_gate")
    handler.session = AsyncMock(return_value=session)
    return handler


@pytest.mark.asyncio
@pytest.mark.parametrize("mechanism", ["bearer", "cookie"])
async def test_issuer_gate_accepts_a_live_first_party_member(monkeypatch, mechanism):
    member = AsyncMock(return_value=True)
    monkeypatch.setattr(session_module, "is_stored_member", member)
    session = _gate_session()
    claims = {"user_id": ACTOR_ID, SESSION_ID: "sid-1", "login_generation": "gen-1"} if mechanism == "bearer" else None
    request = _gate_request(session=session, mechanism=mechanism, claims=claims)

    assert await _gate_handler(session)._impersonation_issuer(request) == ACTOR_ID
    assert member.await_args.args[1:] == (ACTOR_ID, conf.AUTH_IMPERSONATION_GROUPS)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case, status",
    [
        ({"mechanism": "apikey"}, 403),
        ({"mechanism": None}, 403),
        ({"query": "?apikey=x"}, 403),
        ({"headers": [("Authorization", "Bearer a"), ("Authorization", "Bearer b")]}, 403),
        ({"claims": {"client_id": "app"}}, 403),
        ({"claims": {"scope": "admin"}}, 403),
        ({"claims": {"act": {"sub": "1"}}}, 403),
        ({"claims": {"impersonation_id": IMP_ID}}, 403),
        ({"claims": {"user_id": 1}}, 403),
        ({"claims": {SESSION_ID: "other"}}, 403),
        ({"claims": {"login_generation": "old"}}, 403),
        ({"user_id": 1}, 403),
        ({"synthesized": True}, 401),
        ({"no_session": True}, 401),
    ],
)
async def test_issuer_gate_refuses(monkeypatch, case, status):
    monkeypatch.setattr(session_module, "is_stored_member", AsyncMock(return_value=True))
    case = dict(case)
    session = _gate_session(new=case.pop("synthesized", False))
    attached = None if case.pop("no_session", False) else session
    request = _gate_request(session=attached, **case)

    with pytest.raises(web.HTTPException) as caught:
        await _gate_handler(session)._impersonation_issuer(request)

    assert caught.value.status == status


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "member, status",
    [(AsyncMock(return_value=False), 403), (AsyncMock(side_effect=IdentityStoreUnavailable()), 503)],
    ids=["outsider", "outage"],
)
async def test_issuer_gate_reads_stored_membership(monkeypatch, member, status):
    """A stale superuser flag of the session decides nothing."""
    monkeypatch.setattr(session_module, "is_stored_member", member)
    session = _gate_session()
    session[AUTH_SESSION_OBJECT]["superuser"] = True

    with pytest.raises(web.HTTPException) as caught:
        await _gate_handler(session)._impersonation_issuer(_gate_request(session=session))

    assert caught.value.status == status


# ---------------------------------------------------------------------------
# Redemption: refusals (stubbed identity store)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "actor, target",
    [
        ({"is_superuser": False}, {}),
        ({"is_superuser": True, "is_active": False}, {}),
        ({"is_superuser": True}, {"is_superuser": True}),
    ],
    ids=["demoted-actor", "disabled-actor", "promoted-target"],
)
async def test_redeem_rechecks_actor(backend, monkeypatch, actor, target):
    """The refusal comes before the ticket is spent."""
    monkeypatch.setattr(troc, "impersonation_allowed", AsyncMock(return_value=False))
    records = {ACTOR_ID: _record(user_id=ACTOR_ID, **actor), TARGET_ID: _record(**target)}
    backend.validate_user = AsyncMock(side_effect=lambda login=None, userid=None: records[userid])
    backend._reject_disabled = AsyncMock()
    backend.remember = AsyncMock()
    claim = AsyncMock(return_value=True)
    monkeypatch.setattr(troc, "claim_jti", claim)
    backend._pool = None
    ticket, _ = backend.codec.issue_impersonation(TARGET_ID, ACTOR_ID, 1800, IMP_ID)
    request = make_mocked_request("POST", "/api/v1/login", headers={"Authorization": f"TrocToken {ticket}"})

    with pytest.raises(InvalidAuth):
        await backend.authenticate(request)

    claim.assert_not_awaited()
    backend.remember.assert_not_awaited()


def _redemption(backend, monkeypatch) -> tuple[web.Request, AsyncMock]:
    """A ticket login over the stubbed identity store, and the single-use recorder."""
    records = {ACTOR_ID: _record(user_id=ACTOR_ID, is_superuser=True), TARGET_ID: _record()}
    backend.validate_user = AsyncMock(side_effect=lambda login=None, userid=None: records[userid])
    backend._reject_disabled = AsyncMock()
    backend.remember = AsyncMock()
    backend._pool = None
    claim = AsyncMock(return_value=True)
    monkeypatch.setattr(troc, "claim_jti", claim)
    ticket, _ = backend.codec.issue_impersonation(TARGET_ID, ACTOR_ID, 1800, IMP_ID)
    headers = {"Authorization": f"TrocToken {ticket}"}
    request = make_mocked_request("POST", "/api/v1/login", headers=headers, app={"authdb": _pool()})
    request[SESSION_STORAGE] = SimpleNamespace(max_age=3600, invalidate=AsyncMock(), _redis=None)
    return request, claim


def _opened_login(backend, monkeypatch, *, reread) -> tuple[web.Request, SimpleNamespace]:
    """A redemption that wins the start, with the session, token and store layers stubbed."""
    started = _row("troctoken", started_at=datetime.now(timezone.utc), live=True)
    spies = SimpleNamespace(
        started=started,
        redis=AsyncMock(),
        end=AsyncMock(return_value=[]),
        publish_ended=MagicMock(),
    )
    monkeypatch.setattr(troc, "get_impersonation", AsyncMock(side_effect=[_row("troctoken"), reread]))
    monkeypatch.setattr(troc, "start_impersonation", AsyncMock(return_value=started))
    monkeypatch.setattr(troc, "end_impersonations", spies.end)
    monkeypatch.setattr(troc, "publish_ended", spies.publish_ended)
    monkeypatch.setattr(troc.aioredis, "Redis", MagicMock(return_value=contextlib.nullcontext(spies.redis)))
    request, _ = _redemption(backend, monkeypatch)
    backend.session_key_property = SESSION_KEY
    backend.session_id_property = SESSION_ID
    backend.remember = AsyncMock(return_value=SimpleNamespace(session_id="sid"))
    backend.create_user = AsyncMock(return_value=MagicMock())
    backend._cap_session = AsyncMock()
    signed = ("signed.jwt.value", "unused-refresh", int(time.time()) + 200, "Bearer")
    backend._idp = SimpleNamespace(create_token=MagicMock(return_value=signed), index_token=AsyncMock())
    return request, spies


def _assert_aborted(request, spies) -> None:
    """The session, both owner indexes and the record of a failed login are gone."""
    spies.redis.delete.assert_awaited_once()
    assert {call.args[0] for call in spies.redis.srem.await_args_list} == {
        f"auth:impersonation:{ACTOR_ID}",
        f"auth:impersonation:{TARGET_ID}",
    }
    request[SESSION_STORAGE].invalidate.assert_awaited_once()
    assert spies.end.await_args.kwargs == {"reason": "login_failed", "ended_by": None, "impersonation_id": IMP_ID}
    spies.publish_ended.assert_called_once()


@pytest.mark.asyncio
async def test_redeem_binds_the_record(backend, monkeypatch):
    live_row = _row("troctoken", started_at=datetime.now(timezone.utc), live=True)
    request, spies = _opened_login(backend, monkeypatch, reread=live_row)

    data = await backend.authenticate(request)

    assert (data["token"], data["impersonation_id"]) == ("signed.jwt.value", IMP_ID)
    assert "refresh_token" not in data
    signed = backend._idp.create_token.call_args.kwargs
    assert signed["data"]["impersonation_id"] == IMP_ID
    assert 0 < signed["expiration"] <= spies.started.expires_at.timestamp() - time.time() + 1
    assert backend._cap_session.await_args.args[4] <= spies.started.expires_at.timestamp()
    assert [call.args[1] for call in backend._idp.index_token.await_args_list] == [ACTOR_ID, TARGET_ID]
    spies.end.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "reread",
    [None, _row("troctoken", live=False), SecurityStateError("down")],
    ids=["absent", "ended", "outage"],
)
async def test_redeem_rereads_the_row(backend, monkeypatch, reread):
    request, spies = _opened_login(backend, monkeypatch, reread=reread)

    with pytest.raises(web.HTTPServiceUnavailable):
        await backend.authenticate(request)

    _assert_aborted(request, spies)


@pytest.mark.asyncio
async def test_redeem_cleanup_steps_are_independent(backend, monkeypatch, caplog):
    request, spies = _opened_login(backend, monkeypatch, reread=None)
    request[SESSION_STORAGE].invalidate.side_effect = RuntimeError("private-detail")
    spies.redis.delete.side_effect = RuntimeError("private-detail")
    spies.redis.srem.side_effect = RuntimeError("private-detail")

    with pytest.raises(web.HTTPServiceUnavailable):
        await backend.authenticate(request)

    assert spies.redis.srem.await_count == 2
    spies.end.assert_awaited_once()
    assert "private-detail" not in caplog.text


@pytest.mark.asyncio
async def test_redeem_cancellation_propagates(backend, monkeypatch):
    request, _ = _opened_login(backend, monkeypatch, reread=None)
    backend._idp.index_token.side_effect = asyncio.CancelledError()

    with pytest.raises(asyncio.CancelledError):
        await backend.authenticate(request)


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", [None, RuntimeError("down")], ids=["not-loaded", "raises"])
async def test_finalize_refuses_an_impersonation_without_session(outcome):
    load = AsyncMock(return_value=None) if outcome is None else AsyncMock(side_effect=outcome)
    abort = AsyncMock()
    auth = AuthHandler.__new__(AuthHandler)
    auth.logger = logging.getLogger("tests.troctoken_finalize")
    auth._session = SimpleNamespace(storage=SimpleNamespace(load_session=load))
    auth.get_token_backend = MagicMock(return_value=SimpleNamespace(_abort_impersonation=abort))
    request = make_mocked_request("POST", "/api/v1/login")
    userdata = {"token": "signed.jwt.value", "impersonator": {"user_id": ACTOR_ID}}

    with pytest.raises(web.HTTPServiceUnavailable):
        await auth.finalize_login(request, userdata)

    abort.assert_awaited_once_with(request, userdata, None)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "row",
    [
        None,
        _row("jwt"),
        _row("troctoken", started_at=datetime.now(timezone.utc)),
        _row("troctoken", ended_at=datetime.now(timezone.utc)),
        _row("troctoken", actor_user_id=ACTOR_ID + 1),
        _row("troctoken", target_user_id=TARGET_ID + 1),
    ],
    ids=["absent", "jwt", "started", "ended", "other-actor", "other-target"],
)
async def test_redeem_refuses_a_row_mismatch(backend, monkeypatch, row):
    monkeypatch.setattr(troc, "get_impersonation", AsyncMock(return_value=row))
    request, claim = _redemption(backend, monkeypatch)

    with pytest.raises(InvalidAuth):
        await backend.authenticate(request)

    claim.assert_not_awaited()
    backend.remember.assert_not_awaited()


@pytest.mark.asyncio
async def test_redeem_lost_start_opens_nothing(backend, monkeypatch):
    end = AsyncMock()
    monkeypatch.setattr(troc, "end_impersonations", end)
    request, claim = _redemption(backend, monkeypatch)

    with pytest.raises(InvalidAuth):
        await backend.authenticate(request)

    claim.assert_awaited_once()
    backend.remember.assert_not_awaited()
    end.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "name, error",
    [
        ("impersonation_allowed", IdentityStoreUnavailable()),
        ("get_impersonation", SecurityStateError("down")),
        ("start_impersonation", SecurityStateError("down")),
    ],
)
async def test_redeem_store_outage(backend, monkeypatch, name, error):
    request, _ = _redemption(backend, monkeypatch)
    monkeypatch.setattr(troc, name, AsyncMock(side_effect=error))

    with pytest.raises(web.HTTPServiceUnavailable):
        await backend.authenticate(request)

    backend.remember.assert_not_awaited()


def test_impersonation_event_is_registered():
    assert "UserImpersonated" not in EVENT_TYPES
    assert EVENT_TYPES["ImpersonationStarted"] is ImpersonationStarted


# ---------------------------------------------------------------------------
# Redemption: live application (PostgreSQL and Redis)
# ---------------------------------------------------------------------------

_ACTOR_NAME, _TARGET_NAME = "feat146_actor", "feat146_target"
_PASSWORD = "Feat146P@ss1234"
_LOGIN_URL = "/api/v1/login"
_PROTECTED, _OPTIONAL = "/feat149/protected", "/feat149/optional"


async def _probe_route(request: web.Request) -> web.Response:
    """Tell whether the middleware authenticated the request, and as whom."""
    session = request.get(SESSION_OBJECT)
    authenticated = request.get("authenticated") is True
    user_id = session[AUTH_SESSION_OBJECT]["user_id"] if authenticated and session is not None else None
    return web.json_response({"authenticated": authenticated, "user_id": user_id})


def _password_hash(password: str) -> str:
    salt = secrets.token_hex(6)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 80000, 32)
    return f"pbkdf2_sha256$80000${salt}${base64.b64encode(key).decode()}"


@pytest_asyncio.fixture
async def live(monkeypatch):
    """A started application with BasicAuth and TrocToken, one superuser and one normal user."""
    monkeypatch.setattr(conf, "TROCTOKEN_KEYRING", _keyring_document())
    monkeypatch.setattr(conf, "TROCTOKEN_ISSUE_BUDGET", 50)
    app = web.Application()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        # secure_cookies also turns the session cookie on.
        auth = AuthHandler(
            secure_cookies=True,
            backends=("navigator_auth.backends.BasicAuth", "navigator_auth.backends.TrocToken"),
        )
        auth.setup(app)
    app.router.add_get(_PROTECTED, _probe_route)
    app.router.add_get(_OPTIONAL, _probe_route)
    auth.add_exclude_list(_OPTIONAL)
    client = TestClient(TestServer(app))
    cleanup = "DELETE FROM auth.users WHERE username IN ('feat146_actor', 'feat146_target')"
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            await client.start_server()
        db_pool = app.get("authdb")
        if db_pool is None:
            pytest.skip("PostgreSQL pool ('authdb') was not created")
        await db_pool.execute(cleanup)
        for name, superuser in ((_ACTOR_NAME, "true"), (_TARGET_NAME, "false")):
            await db_pool.execute(
                "INSERT INTO auth.users (username, password, email, first_name, last_name, "
                "is_active, is_superuser, is_new, is_staff) "
                f"VALUES ('{name}', '{_password_hash(_PASSWORD)}', '{name}@example.test', "
                f"'Feat', '146', true, {superuser}, false, true)"
            )
        for backend in auth.backends.values():
            backend._callbacks = None

        actor = await _password_login(client, _ACTOR_NAME)
        target_id = None
        async with await db_pool.acquire() as conn:
            target_id = await conn.fetchval("SELECT user_id FROM auth.users WHERE username = $1", _TARGET_NAME)
        env = SimpleNamespace(
            client=client,
            auth=auth,
            storage=auth.session.storage,
            actor=actor,
            actor_id=jwt.decode(actor["token"], options={"verify_signature": False})["user_id"],
            target_id=target_id,
        )
        try:
            yield env
        finally:
            await _purge(env)
            await db_pool.execute(cleanup)
    finally:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            await client.close()


async def _purge(env) -> None:
    """Remove the Redis keys of the two test users."""
    ids = {env.actor_id, env.target_id}
    request = SimpleNamespace(app=env.client.server.app)
    await SessionRevoker(env.storage._redis).purge_user_sessions(request, ids, [])
    async with _redis(env) as redis:
        await redis.delete(f"user:{_ACTOR_NAME}", f"user:{_TARGET_NAME}")
        for uid in ids:
            await redis.delete(f"auth:impersonation:{uid}", f"auth:user:jti:{uid}")
    async with await env.client.server.app["authdb"].acquire() as conn:
        await conn.fetchval(
            "WITH d AS (DELETE FROM auth.impersonations WHERE actor_user_id = ANY($1) "
            "OR target_user_id = ANY($1) RETURNING 1) SELECT count(*) FROM d",
            list(ids),
        )


def _redis(env) -> aioredis.Redis:
    return aioredis.Redis(connection_pool=env.storage._redis)


def _bearer(data: dict) -> dict:
    return {"Authorization": f"Bearer {data['token']}"}


async def _password_login(client: TestClient, username: str) -> dict:
    response = await client.post(
        _LOGIN_URL, json={"username": username, "password": _PASSWORD}, headers={"X-Auth-Method": "BasicAuth"}
    )
    assert response.status == 200, await response.text()
    client.session.cookie_jar.clear()
    return await response.json()


async def _ticket(env, duration: int = 1800) -> str:
    response = await env.client.post(
        f"/api/v2/user/gen_token/{env.target_id}", json={"duration": duration}, headers=_bearer(env.actor)
    )
    assert response.status == 200, await response.text()
    return (await response.json())["token"]


async def _redeem(env, ticket: str):
    env.client.session.cookie_jar.clear()
    response = await env.client.post(_LOGIN_URL, headers={"Authorization": f"TrocToken {ticket}"})
    env.client.session.cookie_jar.clear()
    return response


async def _impersonate(env, duration: int = 1800) -> dict:
    response = await _redeem(env, await _ticket(env, duration))
    assert response.status == 200, await response.text()
    return await response.json()


async def _bearer_status(env, data: dict) -> int:
    env.client.session.cookie_jar.clear()
    response = await env.client.get("/api/v1/user/session", headers=_bearer(data))
    env.client.session.cookie_jar.clear()
    return response.status


def _cookie_max_age(env, response) -> int:
    return int(response.cookies[env.storage.__name__]["max-age"])


async def _keys(env, pattern: str) -> set:
    async with _redis(env) as redis:
        return {key async for key in redis.scan_iter(pattern)}


@pytest.mark.asyncio
async def test_no_refresh_token_no_vault(live, monkeypatch):
    """The session names the actor, is capped, and has no refresh token, binding or vault."""
    vault = AsyncMock(return_value=None)
    monkeypatch.setattr(auth_module, "load_vault_for_session", vault)
    publish = MagicMock()
    monkeypatch.setattr(impersonation, "publish", publish)
    login_publish = MagicMock()
    monkeypatch.setattr(abstract, "publish", login_publish)
    log = MagicMock()
    monkeypatch.setattr(live.auth.backends["TrocToken"].logger, "info", log)
    ticket = await _ticket(live)
    bindings = await _keys(live, "auth:refresh_binding:*")

    response = await _redeem(live, ticket)
    assert response.status == 200, await response.text()
    data = await response.json()
    sid = data[SESSION_ID]

    claims = jwt.decode(data["token"], options={"verify_signature": False})
    assert claims["act"] == {"sub": str(live.actor_id)}
    assert claims["user_id"] == live.target_id
    assert claims[SESSION_KEY] == f"impersonation:{sid}"
    assert claims["exp"] <= time.time() + 1800
    assert data["impersonator"] == {"user_id": live.actor_id, "username": f"{_ACTOR_NAME}@example.test"}
    assert data[AUTH_SESSION_OBJECT]["user_id"] == live.target_id
    assert not data[AUTH_SESSION_OBJECT]["superuser"]
    assert "refresh_token" not in data
    assert _cookie_max_age(live, response) <= 1800
    async with _redis(live) as redis:
        assert 0 < await redis.ttl(f"session:{sid}") <= 1800
        assert await redis.sismember(f"auth:impersonation:{live.actor_id}", sid)
        assert await redis.sismember(f"auth:impersonation:{live.target_id}", sid)
    assert await _keys(live, "auth:refresh_binding:*") <= bindings
    vault.assert_not_awaited()
    login_publish.assert_not_called()
    event = publish.call_args.args[1]
    assert isinstance(event, ImpersonationStarted)
    assert (event.actor_user_id, event.user_id) == (live.actor_id, live.target_id)
    assert event.impersonation_id == data["impersonation_id"] == claims["impersonation_id"]
    record = await impersonation.get_impersonation(live.client.server.app, data["impersonation_id"])
    assert record.live
    assert claims["exp"] <= record.expires_at.timestamp()
    assert _cookie_max_age(live, response) <= record.expires_at.timestamp() - time.time() + 1
    async with _redis(live) as redis:
        stored = live.storage._decoder(await redis.get(f"session:{sid}"))
    assert stored["impersonation_id"] == data["impersonation_id"]
    expected = f"actor={live.actor_id} target={live.target_id} duration="
    assert any(expected in str(call.args[0]) for call in log.call_args_list)
    assert await _bearer_status(live, data) == 200

    # A replay is refused and leaves the first session working.
    assert (await _redeem(live, ticket)).status == 401
    assert await _bearer_status(live, data) == 200


@pytest.mark.asyncio
async def test_gen_token_jwt_is_started_and_usable(live):
    """The record is committed and started, and the returned bearer authenticates as the target."""
    response = await live.client.post(
        f"/api/v2/user/gen_token/{live.target_id}", json={"kind": "jwt"}, headers=_bearer(live.actor)
    )
    live.client.session.cookie_jar.clear()
    assert response.status == 200, await response.text()
    data = await response.json()

    assert response.headers["Cache-Control"] == "no-store"
    assert "refresh_token" not in data
    claims = jwt.decode(data["token"], options={"verify_signature": False})
    assert claims["iss"] == conf.IMPERSONATION_ISSUER
    assert claims["impersonation_id"] == data["impersonation_id"]
    assert (claims["user_id"], claims["impersonated_by"]) == (live.target_id, live.actor_id)
    record = await impersonation.get_impersonation(live.client.server.app, data["impersonation_id"])
    assert record.live and record.kind == "jwt"
    assert data["expires_at"] <= int(claims["exp"])
    assert await _bearer_status(live, data) == 200


@pytest.mark.asyncio
async def test_user_session_untouched(live):
    await _password_login(live.client, _TARGET_NAME)
    index = f"user:{_TARGET_NAME}"
    async with _redis(live) as redis:
        sid = await redis.get(index)
        row, ttl = await redis.get(f"session:{sid}"), await redis.ttl(f"session:{sid}")

    data = await _impersonate(live, 60)

    assert data[SESSION_ID] != sid
    async with _redis(live) as redis:
        assert await redis.get(index) == sid
        assert await redis.get(f"session:{sid}") == row
        assert ttl - 30 <= await redis.ttl(f"session:{sid}") <= ttl


@pytest.mark.asyncio
async def test_session_expires_at_deadline(live):
    """A later save of the session does not move the deadline."""
    data = await _impersonate(live, 60)
    sid = data[SESSION_ID]
    request = make_mocked_request("GET", "/")
    request[SESSION_STORAGE] = live.storage
    session = await live.storage.load_session(request, {SESSION_ID: sid})
    session["extra"] = "changed"
    assert await live.storage.save_session(request, None, session) is not False

    async with _redis(live) as redis:
        assert 0 < await redis.ttl(f"session:{sid}") <= 60
    assert jwt.decode(data["token"], options={"verify_signature": False})["exp"] <= time.time() + 60


@pytest.mark.asyncio
async def test_redirect_form_keeps_session(live):
    ticket = await _ticket(live, 600)
    live.client.session.cookie_jar.clear()
    response = await live.client.get(f"{_LOGIN_URL}?auth={ticket}&redirect_uri=/", allow_redirects=False)
    live.client.session.cookie_jar.clear()

    assert response.status == 302
    assert 0 < _cookie_max_age(live, response) <= 600
    cookie = response.cookies[live.storage.__name__].value
    sid = live.storage._decoder(cookie)["session_id"]
    async with _redis(live) as redis:
        row = live.storage._decoder(await redis.get(f"session:{sid}"))
        assert 0 < await redis.ttl(f"session:{sid}") <= 600
    assert row["user"] and row["impersonator"]["user_id"] == live.actor_id
    assert "renewal_expires_at" in row
    reply = await live.client.get("/api/v1/user/session", cookies={live.storage.__name__: cookie})
    live.client.session.cookie_jar.clear()
    assert reply.status == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("ending", ["delete", "logout"])
async def test_bearer_after_session_delete(live, ending):
    """The token dies with its session: nothing is rebuilt, for the sid or for the target."""
    data = await _impersonate(live)
    sid = data[SESSION_ID]
    if ending == "logout":
        response = await live.client.get("/api/v1/logout?end_session=true", headers=_bearer(data))
        assert response.status == 202
    else:
        async with _redis(live) as redis:
            await redis.delete(f"session:{sid}")

    assert await _bearer_status(live, data) == 401
    async with _redis(live) as redis:
        assert not await redis.exists(f"session:{sid}", f"user:{_TARGET_NAME}")
    if ending == "logout":
        record = await _stored_record(live, data)
        assert (record.end_reason, record.ended_by, record.live) == ("logout", live.actor_id, False)


async def _stored_record(env, data: dict):
    return await impersonation.get_impersonation(env.client.server.app, data["impersonation_id"])


def _keep_recovery_resources(monkeypatch) -> None:
    """Restore the process-wide recovery resources that ``session_revoker()`` builds."""
    handler = session_module.PasswordRecoveryHandler
    for name in ("_pool", "_store", "_policy", "_email_limiter", "_ip_limiter", "_revoker"):
        monkeypatch.setattr(handler, name, None)


async def _delete_token(env, impersonation_id: str, headers: dict):
    env.client.session.cookie_jar.clear()
    response = await env.client.delete(f"/api/v2/user/gen_token/{impersonation_id}", headers=headers)
    env.client.session.cookie_jar.clear()
    return response


@pytest.mark.asyncio
async def test_end_token_status_codes(live, monkeypatch):
    _keep_recovery_resources(monkeypatch)
    data = await _impersonate(live)
    record_id = data["impersonation_id"]
    unknown = "00000000-0000-4000-8000-000000000000"
    target = await _password_login(live.client, _TARGET_NAME)

    for headers, status in ((_bearer(target), 403), (_bearer(data), 403), ({}, 401)):
        for some_id in (record_id, unknown):
            assert (await _delete_token(live, some_id, headers)).status == status
    assert (await _stored_record(live, data)).live

    for some_id in (unknown, record_id.upper(), "abc"):
        missing = await _delete_token(live, some_id, _bearer(live.actor))
        assert (missing.status, missing.headers["Cache-Control"]) == (404, "no-store")

    async def failing(self, request, user_id=None, failures=None, **kwargs):
        failures.append("session_delete")
        return 0

    with monkeypatch.context() as patched:
        patched.setattr(SessionRevoker, "revoke_impersonations", failing)
        failed = await _delete_token(live, record_id, _bearer(live.actor))
    assert (failed.status, failed.headers["Cache-Control"]) == (503, "no-store")

    for _ in range(2):
        ended = await _delete_token(live, record_id, _bearer(live.actor))
        assert (ended.status, ended.headers["Cache-Control"]) == (200, "no-store")
        assert await ended.json() == {"impersonation_id": record_id, "status": "ended"}
    record = await _stored_record(live, data)
    assert (record.end_reason, record.ended_by) == ("deleted", live.actor_id)
    assert await _bearer_status(live, data) == 401


@pytest.mark.asyncio
@pytest.mark.parametrize("query", ["", "?end_session=true"])
async def test_ticket_bearer_logout(live, query):
    target = await _password_login(live.client, _TARGET_NAME)
    data = await _impersonate(live)
    mine = "auth:refresh_binding:*"
    bindings = await _keys(live, mine)

    for _ in range(2):
        live.client.session.cookie_jar.clear()
        response = await live.client.post(f"/api/v1/logout{query}", headers=_bearer(data))
        assert response.status == 202
        assert live.storage.__name__ not in response.cookies  # a bearer brought no cookie to expire

    record = await _stored_record(live, data)
    assert (record.end_reason, record.ended_by) == ("logout", live.actor_id)
    assert await _bearer_status(live, data) == 401
    assert await _bearer_status(live, target) == 200
    assert await _bearer_status(live, live.actor) == 200
    assert await _keys(live, mine) == bindings


@pytest.mark.asyncio
async def test_v2_logout_with_ticket_cookie(live):
    cookies = await _cookie_of(live, await _ticket(live, 600))
    sid = live.storage._decoder(cookies[live.storage.__name__])["session_id"]
    async with _redis(live) as redis:
        record_id = live.storage._decoder(await redis.get(f"session:{sid}"))["impersonation_id"]

    live.client.session.cookie_jar.clear()
    response = await live.client.get(
        "/api/v2/user/logout", cookies={**cookies, "unrelated": "keep"}, allow_redirects=False
    )
    live.client.session.cookie_jar.clear()

    assert response.status == 302
    assert response.headers["Location"] == _LOGIN_URL
    assert _cookie_max_age(live, response) == 0
    assert "unrelated" not in response.cookies
    record = await impersonation.get_impersonation(live.client.server.app, record_id)
    assert (record.end_reason, record.ended_by) == ("logout", live.actor_id)
    async with _redis(live) as redis:
        assert not await redis.exists(f"session:{sid}")


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/api/v1/logout", "/api/v2/user/logout"])
async def test_logout_unconfirmed_end_is_503(live, monkeypatch, path):
    data = await _impersonate(live)
    monkeypatch.setattr(auth_module, "get_impersonation", AsyncMock(side_effect=SecurityStateError("down")))
    live.client.session.cookie_jar.clear()

    response = await live.client.get(path, headers=_bearer(data), allow_redirects=False)
    live.client.session.cookie_jar.clear()

    assert response.status == 503


# ---------------------------------------------------------------------------
# Logout routes over a stubbed store (no PostgreSQL or Redis)
# ---------------------------------------------------------------------------

_SID = "ticket-sid"


class _MemoryStorage(AbstractStorage):
    """Cookie session storage over a dict."""

    def __init__(self) -> None:
        super().__init__(use_cookies=True)
        self._redis = None
        self.rows: dict = {}

    async def on_startup(self, app: web.Application) -> None:
        """Nothing to open."""

    async def on_cleanup(self, app: web.Application) -> None:
        """Nothing to close."""

    async def load_session(self, request, userdata=None, new=False, ignore_cookie=True, **kwargs):
        cookie = None if ignore_cookie else self.load_cookie(request)
        sid = cookie["session_id"] if cookie else None
        if sid not in self.rows:
            return None
        return SessionData(id=sid, data=dict(self.rows[sid]), new=False, max_age=3600)

    async def get_session(self, request, userdata=None):
        return await self.load_session(request, userdata, ignore_cookie=False)

    async def new_session(self, request, data=None):
        raise NotImplementedError

    async def save_session(self, request, response, session) -> None:
        """An ended row is never written back, as RedisStorage does."""

    async def invalidate(self, request, session) -> None:
        self.rows.pop(session.session_id, None)

    def cookie(self, sid: str) -> dict:
        return {self.__name__: self._encoder({"session_id": sid})}


def _session_row(sid: str, identity: str, user_id: int, **extra) -> dict:
    now = time.time()
    return {
        SESSION_ID: sid,
        SESSION_KEY: identity,
        AUTH_SESSION_OBJECT: {"user_id": user_id},
        "created": now,
        "last_visit": now,
        **extra,
    }


@pytest_asyncio.fixture
async def stubbed(monkeypatch):
    """The real logout and DELETE routes; record, revoker and session store are doubles."""
    storage = _MemoryStorage()
    storage.rows[_SID] = _session_row(
        _SID, f"impersonation:{_SID}", TARGET_ID, impersonation_id=IMP_ID, impersonator={"user_id": ACTOR_ID}
    )
    storage.rows["own-sid"] = _session_row("own-sid", "own-user", TARGET_ID)
    claims = {
        "ticket": {
            "act": {"sub": str(ACTOR_ID)},
            "impersonation_id": IMP_ID,
            "user_id": TARGET_ID,
            SESSION_ID: _SID,
            SESSION_KEY: f"impersonation:{_SID}",
        }
    }

    async def get_payload(request):
        header = request.headers.get("Authorization")
        return header.split(" ", 1)[1] if header else None

    def decode_token(code=None, issuer=None):
        if code == "jwt" and issuer is None:
            raise InvalidIssuer("Invalid issuer")
        if code not in claims:
            raise InvalidAuth("Invalid token")
        return None, claims[code]

    auth = AuthHandler.__new__(AuthHandler)
    auth.logger = logging.getLogger("tests.troctoken_logout")
    auth._idp = SimpleNamespace(get_payload=get_payload, decode_token=decode_token)
    auth._session = SimpleNamespace(storage=storage)
    record = _row("troctoken", started_at=datetime.now(timezone.utc), live=True)
    env = SimpleNamespace(
        storage=storage,
        claims=claims,
        record=AsyncMock(return_value=record),
        revoke=AsyncMock(return_value=1),
    )
    monkeypatch.setattr(auth_module, "get_impersonation", env.record)
    monkeypatch.setattr(session_module, "get_impersonation", env.record)

    async def revoke(self, *args, **kwargs):
        return await env.revoke(*args, **kwargs)

    monkeypatch.setattr(SessionRevoker, "revoke_impersonations", revoke)
    monkeypatch.setattr(session_module.PasswordRecoveryHandler, "session_revoker", lambda: SessionRevoker(None))

    @web.middleware
    async def authenticated(request, handler):
        request["authenticated"] = True
        return await handler(request)

    async def login(request):
        return web.Response()

    app = web.Application(middlewares=[session_middleware(app=None, storage=storage), authenticated])
    app["auth"] = auth
    users = UserSession()
    users._impersonation_issuer = AsyncMock(return_value=ACTOR_ID)
    env.users = users
    app.router.add_get("/api/v1/login", login, name="api_login")
    app.router.add_get("/api/v1/logout", auth.api_logout)
    app.router.add_get("/api/v2/user/logout", users.logout)
    app.router.add_delete("/api/v2/user/gen_token/{impersonation_id}", users.end_token)
    env.app = app
    async with TestClient(TestServer(app)) as client:
        env.client = client
        yield env


async def _get(env, path: str, **kwargs):
    env.client.session.cookie_jar.clear()
    return await env.client.get(path, allow_redirects=False, **kwargs)


@pytest.mark.asyncio
@pytest.mark.parametrize("path, status", [("/api/v2/user/logout", 302), ("/api/v1/logout", 202)])
async def test_ticket_cookie_logout_expires_only_its_cookie(stubbed, path, status):
    cookies = {**stubbed.storage.cookie(_SID), "unrelated": "keep"}

    response = await _get(stubbed, path, cookies=cookies)

    assert response.status == status
    if status == 302:
        assert response.headers["Location"] == "/api/v1/login"
    assert list(response.cookies) == [stubbed.storage.__name__]
    assert response.cookies[stubbed.storage.__name__]["max-age"] == "0"
    assert stubbed.revoke.await_args.kwargs == {
        "impersonation_id": IMP_ID,
        "reason": "logout",
        "ended_by": ACTOR_ID,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("cookie_sid", [_SID, "own-sid"], ids=["same-session", "another-session"])
async def test_ticket_bearer_logout_cookie_match(stubbed, cookie_sid):
    response = await _get(
        stubbed,
        "/api/v2/user/logout",
        cookies=stubbed.storage.cookie(cookie_sid),
        headers={"Authorization": "Bearer ticket"},
    )

    assert response.status == 302
    assert (stubbed.storage.__name__ in response.cookies) is (cookie_sid == _SID)
    assert "own-sid" in stubbed.storage.rows
    stubbed.revoke.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("path, status", [("/api/v1/logout", 202), ("/api/v2/user/logout", 302)])
async def test_dedicated_jwt_logout_owns_no_cookie(stubbed, path, status):
    stubbed.claims["jwt"] = {
        "act": {"sub": str(ACTOR_ID)},
        "impersonation_id": IMP_ID,
        "user_id": TARGET_ID,
        SESSION_KEY: f"impersonation:{IMP_ID}",
    }
    stubbed.record.return_value = _row("jwt", started_at=datetime.now(timezone.utc), live=True)

    response = await _get(
        stubbed, path, cookies=stubbed.storage.cookie("own-sid"), headers={"Authorization": "Bearer jwt"}
    )

    assert response.status == status
    assert stubbed.storage.__name__ not in response.cookies
    assert "own-sid" in stubbed.storage.rows
    stubbed.revoke.assert_awaited_once()


@pytest.mark.asyncio
async def test_v2_logout_prefers_a_route_named_login(stubbed):
    app = web.Application()
    app.router.add_get("/signin", AsyncMock(), name="login")
    app.router.add_get("/api/v1/login", AsyncMock(), name="api_login")
    app["auth"] = SimpleNamespace(_logout_impersonation=AsyncMock(return_value=True))

    response = await stubbed.users.logout(make_mocked_request("GET", "/api/v2/user/logout", app=app))

    assert (response.status, response.headers["Location"]) == (302, "/signin")


@pytest.mark.asyncio
# The ordinary path still sets app["session"] on the started app; aiohttp only warns about that.
@pytest.mark.filterwarnings("ignore:Changing state of started or joined application:DeprecationWarning")
async def test_v2_logout_of_an_ordinary_cookie_session(stubbed):
    response = await _get(stubbed, "/api/v2/user/logout", cookies=stubbed.storage.cookie("own-sid"))

    assert (response.status, response.headers["Location"]) == (302, "/api/v1/login")
    stubbed.record.assert_not_awaited()
    stubbed.revoke.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/api/v1/logout", "/api/v2/user/logout"])
@pytest.mark.parametrize("failure", ["record", "cleanup"])
async def test_unconfirmed_end_is_503(stubbed, path, failure):
    if failure == "record":
        stubbed.record.side_effect = SecurityStateError("down")
    else:
        stubbed.revoke.side_effect = lambda request, user_id, failures, **kwargs: failures.append("session_delete")

    response = await _get(stubbed, path, cookies=stubbed.storage.cookie(_SID))

    assert response.status == 503
    assert stubbed.storage.__name__ not in response.cookies


@pytest.mark.asyncio
@pytest.mark.parametrize("path, status", [("/api/v1/logout", 202), ("/api/v2/user/logout", 401)])
@pytest.mark.parametrize("change", [{"act": {"sub": "1"}}, {"user_id": 1}, {SESSION_ID: "other"}])
async def test_mismatching_bearer_ends_nothing(stubbed, path, status, change):
    stubbed.claims["ticket"].update(change)

    response = await _get(
        stubbed, path, cookies=stubbed.storage.cookie("own-sid"), headers={"Authorization": "Bearer ticket"}
    )

    assert response.status == status
    assert stubbed.storage.__name__ not in response.cookies
    assert "own-sid" in stubbed.storage.rows
    stubbed.revoke.assert_not_awaited()


@pytest.mark.asyncio
async def test_end_token_route_statuses(stubbed):
    url = f"/api/v2/user/gen_token/{IMP_ID}"
    ended = await stubbed.client.delete(url)
    assert (ended.status, ended.headers["Cache-Control"]) == (200, "no-store")
    assert await ended.json() == {"impersonation_id": IMP_ID, "status": "ended"}
    assert stubbed.revoke.await_args.kwargs == {
        "impersonation_id": IMP_ID,
        "reason": "deleted",
        "ended_by": ACTOR_ID,
    }

    stubbed.revoke.side_effect = lambda request, user_id, failures, **kwargs: failures.append("session_delete")
    failed = await stubbed.client.delete(url)
    assert (failed.status, failed.headers["Cache-Control"]) == (503, "no-store")

    stubbed.record.return_value = None
    missing = await stubbed.client.delete(url)
    assert (missing.status, missing.headers["Cache-Control"]) == (404, "no-store")

    stubbed.users._impersonation_issuer.side_effect = web.HTTPForbidden(reason="Access Denied")
    stubbed.record.reset_mock()
    refused = await stubbed.client.delete(url)
    assert (refused.status, refused.headers["Cache-Control"]) == (403, "no-store")
    stubbed.record.assert_not_awaited()


@pytest.mark.asyncio
async def test_revoking_actor_ends_impersonation(live):
    data = await _impersonate(live)
    actor = {"user_id": live.actor_id, "username": _ACTOR_NAME}

    await SessionRevoker(live.storage._redis).revoke_user(SimpleNamespace(app=live.client.server.app), actor)

    async with _redis(live) as redis:
        assert not await redis.exists(f"session:{data[SESSION_ID]}", f"user:impersonation:{data[SESSION_ID]}")
    assert await _bearer_status(live, data) == 401


@pytest.mark.asyncio
async def test_no_credential_escalation(live):
    data = await _impersonate(live)

    created = await live.client.post("/api/v1/token/create", headers=_bearer(data))
    assert created.status == 403
    issued = await live.client.post(f"/api/v2/user/gen_token/{live.target_id}", headers=_bearer(data))
    assert issued.status == 403
    exchanged = await live.client.post("/api/v1/auth/token", json={"refresh_token": data["token"]})
    assert exchanged.status == 401


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["remember", "cap", "index"])
async def test_failed_cap_leaves_no_session(live, monkeypatch, failure):
    """A failure after the ticket is spent answers 503 and leaves no session."""
    ticket = await _ticket(live)
    before = await _keys(live, "session:*"), await _keys(live, "user:impersonation:*")
    members = await _owner_members(live)
    if failure == "remember":
        monkeypatch.setattr(SessionData, "save_encoded_data", AsyncMock(side_effect=ValueError("boom")))
    elif failure == "cap":
        monkeypatch.setattr(live.storage, "renew_session", AsyncMock(return_value=False))
    else:
        outage = web.HTTPServiceUnavailable(reason="Token storage unavailable")
        monkeypatch.setattr(live.auth._idp, "index_token", AsyncMock(side_effect=outage))

    response = await _redeem(live, ticket)

    assert response.status == 503
    assert await _keys(live, "session:*") <= before[0]
    assert await _keys(live, "user:impersonation:*") <= before[1]
    assert await _owner_members(live) <= members
    assert await _end_reasons(live) == ["login_failed"]
    assert (await _redeem(live, ticket)).status == 401


async def _owner_members(env) -> set:
    """The session ids of both owner sets."""
    async with _redis(env) as redis:
        sets = [await redis.smembers(f"auth:impersonation:{uid}") for uid in (env.actor_id, env.target_id)]
    return set().union(*sets)


async def _end_reasons(env) -> list:
    """The end reason of every record of the target."""
    async with await env.client.server.app["authdb"].acquire() as conn:
        value = await conn.fetchval(
            "SELECT coalesce(json_agg(end_reason), '[]'::json)::text FROM auth.impersonations "
            "WHERE target_user_id = $1",
            env.target_id,
        )
    return json.loads(value)


@pytest.mark.asyncio
@pytest.mark.parametrize("form", ["json", "redirect"])
async def test_failed_ticket_finalization(live, monkeypatch, form):
    """A login whose session does not load answers 503 with no cookie and no token."""
    ticket = await _ticket(live, 600)
    sessions, members = await _keys(live, "session:*"), await _owner_members(live)
    load = AsyncMock(return_value=None)
    monkeypatch.setattr(live.storage, "load_session", load)
    live.client.session.cookie_jar.clear()
    if form == "json":
        response = await live.client.post(_LOGIN_URL, headers={"Authorization": f"TrocToken {ticket}"})
    else:
        response = await live.client.get(f"{_LOGIN_URL}?auth={ticket}&redirect_uri=/", allow_redirects=False)
    live.client.session.cookie_jar.clear()

    assert response.status == 503
    load.assert_awaited()
    assert "Set-Cookie" not in response.headers and "Location" not in response.headers
    assert "eyJ" not in await response.text()
    assert await _keys(live, "session:*") <= sessions
    assert await _owner_members(live) <= members
    assert await _end_reasons(live) == ["login_failed"]


@pytest.mark.asyncio
@pytest.mark.parametrize("moment", ["before-redemption", "after-start"])
async def test_end_during_redemption(live, monkeypatch, moment):
    """A concurrent ending wins: no session and no token."""
    app = live.client.server.app
    ticket = await _ticket(live, 600)
    sessions, members = await _keys(live, "session:*"), await _owner_members(live)

    async def end(record_id: str) -> None:
        async with await app["authdb"].acquire() as conn:
            await impersonation.end_impersonations(conn, reason="deleted", ended_by=None, impersonation_id=record_id)

    if moment == "before-redemption":
        await end(live.auth.backends["TrocToken"].codec.open(ticket, purpose="login")["imp"])
    else:
        start = troc.start_impersonation

        async def start_then_end(*args, **kwargs):
            started = await start(*args, **kwargs)
            await end(str(started.id))
            return started

        monkeypatch.setattr(troc, "start_impersonation", start_then_end)

    response = await _redeem(live, ticket)

    assert response.status == (401 if moment == "before-redemption" else 503)
    assert "Set-Cookie" not in response.headers
    assert await _keys(live, "session:*") <= sessions
    assert await _owner_members(live) <= members
    assert await _end_reasons(live) == ["deleted"]


async def _cookie_of(env, ticket: str) -> dict:
    """Redeem a ticket through the redirect form and return its session cookie."""
    env.client.session.cookie_jar.clear()
    response = await env.client.get(f"{_LOGIN_URL}?auth={ticket}&redirect_uri=/", allow_redirects=False)
    env.client.session.cookie_jar.clear()
    assert response.status == 302
    return {env.storage.__name__: response.cookies[env.storage.__name__].value}


@pytest.mark.asyncio
async def test_cookie_cannot_drop_the_impersonator(live, monkeypatch):
    monkeypatch.setattr(conf, "AUTH_SESSION_WRITABLE_KEYS", frozenset({"impersonator", "theme"}))
    cookies = await _cookie_of(live, await _ticket(live, 600))
    # The holder of the cookies can always send a valid CSRF token, so CSRF is not the control here.
    sid = live.storage._decoder(cookies[live.storage.__name__])["session_id"]
    csrf = generate_csrf_token(conf.SECRET_KEY, sid)
    cookies[conf.CSRF_COOKIE_NAME] = csrf
    headers = {conf.CSRF_HEADER_NAME: csrf}

    written = await live.client.put("/api/v2/user/in_session", json={"theme": "dark"}, cookies=cookies, headers=headers)
    live.client.session.cookie_jar.clear()
    assert written.status == 403
    assert "impersonating" in written.reason + await written.text()
    created = await live.client.post("/api/v1/token/create", cookies=cookies, headers=headers)
    live.client.session.cookie_jar.clear()
    assert created.status == 403
    assert "impersonating" in created.reason + await created.text()


async def _probe(env, path: str, **kwargs) -> tuple:
    """(status, refusal code, probe body) of one request with only the given credential."""
    env.client.session.cookie_jar.clear()
    response = await env.client.get(path, allow_redirects=False, **kwargs)
    env.client.session.cookie_jar.clear()
    body = await response.json() if response.status == 200 else None
    return response.status, response.headers.get("X-AUTH-CODE"), body


async def _assert_refused(env, credentials: list, *, code: str | None = "session_ended") -> None:
    """Each credential is denied on a protected route and stays anonymous on an excluded one."""
    for credential in credentials:
        status, refused, _ = await _probe(env, _PROTECTED, **credential)
        assert status == 401
        if code:
            assert refused == code
        status, _, body = await _probe(env, _OPTIONAL, **credential)
        assert (status, body["authenticated"]) == (200, False)


async def _assert_target(env, bearer: dict, cookie: dict) -> None:
    """Both credentials authenticate as the target."""
    expected = {"authenticated": True, "user_id": env.target_id}
    assert await _probe(env, _PROTECTED, **bearer) == (200, None, expected)
    assert await _probe(env, _PROTECTED, **cookie) == (200, None, expected)
    assert await _probe(env, _OPTIONAL, **bearer) == (200, None, expected)


@pytest.mark.asyncio
async def test_request_revalidation(live, monkeypatch):
    """A ticket bearer and a ticket cookie are checked against the record on every request."""
    app = live.client.server.app
    pool = app["authdb"]
    data = await _impersonate(live)
    cookies = await _cookie_of(live, await _ticket(live))
    sid = data[SESSION_ID]
    cookie_sid = live.storage._decoder(cookies[live.storage.__name__])["session_id"]
    bearer, cookie = {"headers": _bearer(data)}, {"cookies": cookies}
    both = [bearer, cookie]
    await _assert_target(live, bearer, cookie)

    async def set_user(user_id: int, column: str, value: str) -> None:
        await pool.execute(f"UPDATE auth.users SET {column} = {value} WHERE user_id = {int(user_id)}")

    # A demoted actor, a promoted or a disabled target deny the next request.
    for user_id, column, bad, good, code in (
        (live.actor_id, "is_superuser", "false", "true", "session_ended"),
        (live.target_id, "is_superuser", "true", "false", "session_ended"),
        (live.target_id, "is_active", "false", "true", None),  # the cached liveness check may answer first
    ):
        await set_user(user_id, column, bad)
        try:
            await _assert_refused(live, both, code=code)
        finally:
            await set_user(user_id, column, good)

    # An ordinary bearer of the target cannot use the ticket session.
    login = await _password_login(live.client, _TARGET_NAME)
    claims = jwt.decode(login["token"], options={"verify_signature": False})
    claims[SESSION_ID] = sid
    forged = jwt.encode(claims, idp_module.SECRET_KEY, algorithm=idp_module.AUTH_JWT_ALGORITHM)
    await _assert_refused(live, [{"headers": _bearer({"token": forged})}])

    # An unreadable record is an outage, on excluded routes too.
    with monkeypatch.context() as patch:
        patch.setattr(auth_module, "get_impersonation", AsyncMock(side_effect=SecurityStateError("down")))
        for path, credential in ((_PROTECTED, bearer), (_PROTECTED, cookie), (_OPTIONAL, bearer)):
            assert (await _probe(live, path, **credential))[0] == 503

    # A session row that lost a marker is refused.
    async with _redis(live) as redis:
        keys = (f"session:{sid}", f"session:{cookie_sid}")
        rows = [await redis.get(key) for key in keys]
        for key, row in zip(keys, rows):
            stored = live.storage._decoder(row)
            del stored["impersonation_id"]
            await redis.set(key, live.storage._encoder(stored), keepttl=True)
    await _assert_refused(live, both)
    async with _redis(live) as redis:
        for key, row in zip(keys, rows):
            await redis.set(key, row, keepttl=True)
    await _assert_target(live, bearer, cookie)

    # A committed end denies both while the Redis sessions still exist.
    cookie_record = live.storage._decoder(rows[1])["impersonation_id"]
    async with await pool.acquire() as conn:
        for record_id in (data["impersonation_id"], cookie_record):
            await impersonation.end_impersonations(conn, reason="deleted", ended_by=None, impersonation_id=record_id)
    async with _redis(live) as redis:
        assert await redis.exists(*keys) == 2
    await _assert_refused(live, both)

    # A ticket bearer without its session: ended, or unavailable when the session Redis does not answer.
    async with _redis(live) as redis:
        await redis.delete(f"session:{sid}")
    await _assert_refused(live, [bearer])
    # The class, not an instance: a raised HTTPException is a response and serves one request only.
    monkeypatch.setattr(live.auth, "_require_session_store", AsyncMock(side_effect=web.HTTPServiceUnavailable))
    assert (await _probe(live, _PROTECTED, **bearer))[0] == 503
    assert (await _probe(live, _OPTIONAL, **bearer))[0] == 503


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [
        {AUTH_SESSION_OBJECT: {"superuser": True, "user_id": 1}},
        {"user_id": 1},
        {"impersonator": None},
        {"created": 9999999999},
        {"_vault": "x"},
        {"mfa": True},
        {"not_listed": "x"},
    ],
    ids=["userinfo", "user-id", "impersonator", "lifetime", "private", "assurance", "unlisted"],
)
async def test_in_session_refuses_reserved_keys(live, monkeypatch, payload):
    """A login cannot write trusted or unlisted keys, even when the setting names a trusted one."""
    listed = frozenset(payload) - {"not_listed"} | {"theme"}
    monkeypatch.setattr(conf, "AUTH_SESSION_WRITABLE_KEYS", listed)
    login = await _password_login(live.client, _TARGET_NAME)

    written = await live.client.put("/api/v2/user/in_session", json=payload, headers=_bearer(login))
    live.client.session.cookie_jar.clear()
    assert written.status == 403
    assert "cannot be written" in written.reason + await written.text()
    issued = await live.client.post(f"/api/v2/user/gen_token/{live.actor_id}", headers=_bearer(login))
    live.client.session.cookie_jar.clear()
    assert issued.status == 403


@pytest.mark.asyncio
async def test_in_session_writes_listed_keys(live, monkeypatch):
    monkeypatch.setattr(conf, "AUTH_SESSION_WRITABLE_KEYS", frozenset({"theme"}))
    login = await _password_login(live.client, _TARGET_NAME)

    written = await live.client.put("/api/v2/user/in_session", json={"theme": "dark"}, headers=_bearer(login))
    live.client.session.cookie_jar.clear()
    assert written.status == 200, await written.text()
    read = await live.client.get("/api/v2/user/session", headers=_bearer(login))
    live.client.session.cookie_jar.clear()
    assert (await read.json())["theme"] == "dark"
    empty = await live.client.put("/api/v2/user/in_session", data="not json", headers=_bearer(login))
    live.client.session.cookie_jar.clear()
    assert empty.status == 406


@pytest.mark.asyncio
async def test_check_credentials_refuses_impersonation(live, monkeypatch):
    """The route rewrites the session from the token, which would drop the actor and the deadline."""
    # With the username attribute in the token, the route would otherwise reach remember().
    monkeypatch.setattr(live.auth.backends["BasicAuth"], "username_attribute", "email")
    response = await _redeem(live, await _ticket(live, 600))
    data = await response.json()

    checked = await live.client.get("/auth/basic/check_credentials", headers=_bearer(data))
    live.client.session.cookie_jar.clear()
    assert checked.status == 401
    async with _redis(live) as redis:
        row = live.storage._decoder(await redis.get(f"session:{data[SESSION_ID]}"))
    assert row["impersonator"]["user_id"] == live.actor_id
    assert row["renewal_expires_at"] <= time.time() + 600


@pytest.mark.asyncio
async def test_check_credentials_refuses_a_revoked_token(live, monkeypatch):
    login = await _password_login(live.client, _TARGET_NAME)
    monkeypatch.setattr(live.auth.backends["BasicAuth"], "username_attribute", "email")
    jti = jwt.decode(login["token"], options={"verify_signature": False})["jti"]
    await live.auth.backends["BasicAuth"].access_token_storage.revoke(jti, ttl=60)

    checked = await live.client.get("/auth/basic/check_credentials", headers=_bearer(login))
    live.client.session.cookie_jar.clear()
    assert checked.status == 401


@pytest.mark.asyncio
async def test_superuser_flag_counts_without_a_mapping(live, monkeypatch):
    """A custom AUTH_USER_MAPPING without ``superuser`` must not open superusers to impersonation."""
    mapping = {key: value for key, value in abstract.USER_MAPPING.items() if key != "superuser"}
    monkeypatch.setattr(abstract, "USER_MAPPING", mapping)
    await live.client.server.app["authdb"].execute(
        f"UPDATE auth.users SET is_superuser = true WHERE user_id = {int(live.target_id)}"
    )

    issued = await live.client.post(f"/api/v2/user/gen_token/{live.target_id}", headers=_bearer(live.actor))
    live.client.session.cookie_jar.clear()
    assert issued.status == 403


@pytest.mark.asyncio
async def test_group_only_superuser_cannot_be_impersonated(live):
    """The default user mapping carries no groups: the stored membership still counts."""
    pool = live.client.server.app["authdb"]
    ticket = await _ticket(live, 600)
    async with await pool.acquire() as conn:
        group_id = await conn.fetchval("SELECT group_id FROM auth.groups WHERE group_name = 'superuser'")
    created = group_id is None
    if created:
        async with await pool.acquire() as conn:
            group_id = await conn.fetchval(
                "INSERT INTO auth.groups (group_name) VALUES ('superuser') RETURNING group_id"
            )
    try:
        await pool.execute(
            f"INSERT INTO auth.user_groups (user_id, group_id) VALUES ({int(live.target_id)}, {int(group_id)})"
        )
        async with await pool.acquire() as conn:
            assert await conn.fetchval("SELECT count(*) FROM auth.user_groups WHERE user_id = $1", live.target_id)
        issued = await live.client.post(f"/api/v2/user/gen_token/{live.target_id}", headers=_bearer(live.actor))
        live.client.session.cookie_jar.clear()
        assert issued.status == 403
        redeemed = await live.client.get("/api/v1/login", params={"auth": ticket}, allow_redirects=False)
        live.client.session.cookie_jar.clear()
        assert redeemed.status == 401
    finally:
        await pool.execute(f"DELETE FROM auth.user_groups WHERE user_id = {int(live.target_id)}")
        if created:
            await pool.execute("DELETE FROM auth.groups WHERE group_name = 'superuser'")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method, path",
    [("GET", "/api/v1/oauth2/grants"), ("DELETE", "/api/v1/oauth2/grants/client-1")],
)
async def test_grants_refuse_impersonation(method, path):
    provider = object.__new__(Oauth2Provider)
    provider._error_response = lambda error, message, status: web.json_response({"message": message}, status=status)
    request = make_mocked_request(method, path)
    request["userdata"] = {"user_id": TARGET_ID, "act": {"sub": str(ACTOR_ID)}}
    handler = provider.list_grants if method == "GET" else provider.revoke_grant

    response = await handler(request)

    assert response.status == 403
    assert "impersonating" in response.text


@pytest.mark.asyncio
async def test_saml_assertion_refuses_impersonation():
    provider = SimpleNamespace(ForbiddenAccess=lambda reason: web.HTTPForbidden(reason=reason))
    request = make_mocked_request("GET", "/auth/saml-idp/initiate/acme")
    request["userdata"] = {"user_id": TARGET_ID, "act": {"sub": str(ACTOR_ID)}}

    with pytest.raises(web.HTTPForbidden) as refused:
        await AbstractSAMLIdentityProvider.issue_assertion(provider, request, MagicMock(), MagicMock())

    assert refused.value.reason == "SAML_IMPERSONATION"


# ---------------------------------------------------------------------------
# Request revalidation over a stubbed store (no PostgreSQL or Redis)
# ---------------------------------------------------------------------------


class _BearerStorage(_MemoryStorage):
    """A memory store that also loads the session a bearer names."""

    async def load_session(self, request, userdata=None, new=False, ignore_cookie=True, **kwargs):
        sid = (userdata or {}).get(SESSION_ID)
        if ignore_cookie and sid in self.rows:
            return SessionData(id=sid, data=dict(self.rows[sid]), new=False, max_age=3600)
        return await super().load_session(request, userdata, new=new, ignore_cookie=ignore_cookie)


@pytest_asyncio.fixture
async def revalidated(monkeypatch):
    """The real authentication middleware and record check; store, identity and rule are doubles."""
    storage = _BearerStorage()
    identity = f"impersonation:{_SID}"
    storage.rows[_SID] = _session_row(
        _SID,
        identity,
        TARGET_ID,
        impersonation_id=IMP_ID,
        impersonator={"user_id": ACTOR_ID},
        auth_method="impersonation",
    )
    storage.rows["own-sid"] = _session_row("own-sid", "own-user", TARGET_ID)
    claims = {
        "ticket": {
            "act": {"sub": str(ACTOR_ID)},
            "impersonation_id": IMP_ID,
            "user_id": TARGET_ID,
            SESSION_ID: _SID,
            SESSION_KEY: identity,
        },
        "own": {"user_id": TARGET_ID, SESSION_ID: "own-sid", SESSION_KEY: "own-user"},
    }

    async def get_payload(request):
        header = request.headers.get("Authorization")
        return header.split(" ", 1)[1] if header else None

    auth = AuthHandler.__new__(AuthHandler)
    auth.logger = logging.getLogger("tests.troctoken_revalidation")
    auth._json = json
    auth.secure_cookies = True
    auth._session = SimpleNamespace(storage=storage)
    auth._idp = SimpleNamespace(
        get_payload=get_payload,
        decode_token=lambda code=None, issuer=None: (None, claims.get(code)),
        userid_attribute="user_id",
        username_attribute="email",
        user_from_id=AsyncMock(return_value={"user_id": TARGET_ID, "is_active": True}),
    )
    auth.verify_exceptions = AsyncMock(side_effect=lambda request: request.path == _OPTIONAL)
    auth.bearer_challenge = lambda request: {}
    auth._token_is_revoked = AsyncMock(return_value=False)
    auth._device_token_revoked = AsyncMock(return_value=False)
    auth._oauth_generation_ok = AsyncMock(return_value=True)
    auth._user_enabled = AsyncMock(return_value=True)
    auth._require_session_store = AsyncMock()
    auth.get_session_user = AsyncMock(return_value=SimpleNamespace(user_id=TARGET_ID))
    auth._impersonation_mapper = lambda: SimpleNamespace(get_userdata=lambda user: {AUTH_SESSION_OBJECT: {}})
    env = SimpleNamespace(
        auth=auth,
        storage=storage,
        claims=claims,
        target_id=TARGET_ID,
        record=AsyncMock(return_value=_row("troctoken", started_at=datetime.now(timezone.utc), live=True)),
        allowed=AsyncMock(return_value=True),
    )
    monkeypatch.setattr(auth_module, "get_impersonation", env.record)
    monkeypatch.setattr(auth_module, "impersonation_allowed", env.allowed)
    app = web.Application(middlewares=[session_middleware(app=None, storage=storage), auth.auth_middleware])
    app.router.add_get(_PROTECTED, _probe_route)
    app.router.add_get(_OPTIONAL, _probe_route)
    async with TestClient(TestServer(app)) as client:
        env.client = client
        yield env


def _credentials(env) -> tuple[dict, dict]:
    """The ticket bearer and the ticket cookie of the stubbed impersonation."""
    return {"headers": {"Authorization": "Bearer ticket"}}, {"cookies": env.storage.cookie(_SID)}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "broken",
    [
        lambda env: env.record.__setattr__("return_value", _row("troctoken", live=False)),
        lambda env: env.record.__setattr__("return_value", _row("jwt", live=True)),
        lambda env: env.allowed.__setattr__("return_value", False),
        lambda env: env.storage.rows[_SID].pop("impersonation_id"),
        lambda env: env.storage.rows[_SID].pop("impersonator"),
        lambda env: env.storage.rows[_SID].pop("auth_method"),
        lambda env: env.storage.rows[_SID].update({SESSION_KEY: "own-user"}),
        lambda env: env.storage.rows[_SID].update({AUTH_SESSION_OBJECT: {"user_id": 1}}),
        lambda env: env.auth.get_session_user.__setattr__("return_value", None),
    ],
    ids=["ended", "kind", "rule", "no-id", "no-actor", "no-method", "identity", "target", "no-user"],
)
async def test_stubbed_revalidation_refuses(revalidated, broken):
    bearer, cookie = _credentials(revalidated)
    await _assert_target(revalidated, bearer, cookie)

    broken(revalidated)

    await _assert_refused(revalidated, [bearer, cookie])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [{"act": {"sub": "1"}}, {"impersonation_id": None}, {"user_id": 1}, {SESSION_KEY: "x"}, {"act": None}],
    ids=["actor", "record-id", "target", "identity", "no-act"],
)
async def test_stubbed_revalidation_binds_the_token(revalidated, change):
    revalidated.claims["ticket"].update(change)

    await _assert_refused(revalidated, [_credentials(revalidated)[0]])


@pytest.mark.asyncio
async def test_stubbed_ordinary_requests_keep_their_own_session(revalidated):
    own = {"headers": {"Authorization": "Bearer own"}}
    expected = (200, None, {"authenticated": True, "user_id": TARGET_ID})
    for credential in (own, {"cookies": revalidated.storage.cookie("own-sid")}):
        assert await _probe(revalidated, _PROTECTED, **credential) == expected
    revalidated.record.assert_not_awaited()

    # The same bearer naming the ticket session inherits nothing.
    revalidated.claims["own"][SESSION_ID] = _SID
    await _assert_refused(revalidated, [own])


@pytest.mark.asyncio
@pytest.mark.parametrize("missing", [False, True], ids=["record-store", "session-store"])
async def test_stubbed_revalidation_outage_is_503(revalidated, missing):
    bearer, cookie = _credentials(revalidated)
    credentials = [bearer, cookie]
    if missing:
        del revalidated.storage.rows[_SID]
        revalidated.auth._require_session_store.side_effect = web.HTTPServiceUnavailable  # one instance each
        credentials = [bearer]  # a cookie without a session names no impersonation
    else:
        revalidated.record.side_effect = SecurityStateError("down")

    for path in (_PROTECTED, _OPTIONAL):
        for credential in credentials:
            if path == _OPTIONAL and credential is cookie:
                continue  # an excluded route never authenticates a cookie
            assert (await _probe(revalidated, path, **credential))[0] == 503


@pytest.mark.asyncio
async def test_stubbed_missing_ticket_session_is_not_rebuilt(revalidated):
    del revalidated.storage.rows[_SID]

    await _assert_refused(revalidated, [_credentials(revalidated)[0]])

    assert _SID not in revalidated.storage.rows
    revalidated.auth._require_session_store.assert_awaited()
