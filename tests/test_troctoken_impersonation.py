"""TrocToken impersonation (FEAT-146)."""

import asyncio
import json
import logging
import os
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from aiohttp.streams import StreamReader
from aiohttp.test_utils import make_mocked_request
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from navigator_session import AUTH_SESSION_OBJECT, SESSION_KEY, SessionData

from navigator_auth import conf
from navigator_auth.backends import abstract
from navigator_auth.backends.troc import TrocToken
from navigator_auth.exceptions import InvalidAuth
from navigator_auth.handlers.users.session import UserSession
from navigator_auth.libs.troc_keys import TrocKeyRing, _b64url_decode, _b64url_encode
from navigator_auth.libs.troctoken import TrocTokenCodec

# Synthetic keys, used by tests only.
LOGIN_KEY = bytes(range(32))
ACCESS_KEY = bytes(range(32, 64))
EXTERNAL_LOGIN_KEY = bytes(range(64, 96))
ACTOR_ID, TARGET_ID = 7, 42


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
        **claims,
    }
    header = {"alg": "dir", "enc": "A256GCM", "typ": typ, "kid": kid}
    protected = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    iv = os.urandom(12)
    sealed = AESGCM(key).encrypt(iv, json.dumps(payload, separators=(",", ":")).encode(), protected.encode())
    return ".".join(
        (protected, "", _b64url_encode(iv), _b64url_encode(sealed[:-16]), _b64url_encode(sealed[-16:]))
    )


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
def backend(codec) -> TrocToken:
    """A TrocToken backend with the real user mapping and a stubbed identity store."""
    obj = TrocToken.__new__(TrocToken)
    obj.logger = logging.getLogger(__name__)
    obj.userid_attribute = "user_id"
    obj.password_attribute = "password"
    obj._user_attributes = []
    obj.codec = codec
    obj.validate_user = AsyncMock(return_value=_record())
    return obj


def _handler(*, superuser=True) -> UserSession:
    """The issuer handler with the session of the calling user."""
    handler = UserSession.__new__(UserSession)
    handler.logger = logging.getLogger("tests.troctoken_impersonation")
    userinfo = {"superuser": superuser, "user_id": ACTOR_ID}
    handler.session = AsyncMock(
        return_value=SessionData(data={SESSION_KEY: "actor-session", AUTH_SESSION_OBJECT: userinfo})
    )
    handler.match_parameters = MagicMock(return_value={"userid": str(TARGET_ID)})
    return handler


def _issuer_request(backend, body: bytes = None) -> web.Request:
    """An authenticated ``gen_token`` request, with an optional raw body."""
    auth = SimpleNamespace(get_token_backend=MagicMock(return_value=backend))
    kwargs = {}
    if body is not None:
        reader = StreamReader(MagicMock(), 2**16, loop=asyncio.get_running_loop())
        reader.feed_data(body)
        reader.feed_eof()
        kwargs["payload"] = reader
    request = make_mocked_request("POST", f"/api/v2/user/gen_token/{TARGET_ID}", app={"auth": auth}, **kwargs)
    request["authenticated"] = True
    return request


def test_ticket_carries_actor_and_duration(codec):
    token, _ = codec.issue_impersonation(TARGET_ID, ACTOR_ID, 1800)
    assert json.loads(_b64url_decode(token.split(".")[0]))["typ"] == "troctoken-v2-imp"
    claims = codec.open(token, purpose="login")
    assert (claims["sub"], claims["act"], claims["dur"]) == (str(TARGET_ID), str(ACTOR_ID), 1800)

    plain = codec.open(codec.issue_troc_login(TARGET_ID)[0], purpose="login")
    assert "act" not in plain and "dur" not in plain


@pytest.mark.parametrize("actor, duration", [(0, 1800), (True, 1800), ("7", 1800), (7, 59), (7, 28801), (7, True)])
def test_issue_impersonation_refuses_bad_values(codec, actor, duration):
    with pytest.raises(InvalidAuth):
        codec.issue_impersonation(TARGET_ID, actor, duration)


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
        codec.open(codec.issue_impersonation(TARGET_ID, ACTOR_ID, 1800)[0], purpose="access")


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
