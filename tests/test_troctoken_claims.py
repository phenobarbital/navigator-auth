"""TrocToken payload claims in the session: ``TROCTOKEN_ALLOWED_CLAIMS``."""
import json
import logging
import os
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from navigator_session import AUTH_SESSION_OBJECT

from navigator_auth.backends import troc
from navigator_auth.backends.basic import BasicUser
from navigator_auth.backends.troc import TrocToken
from navigator_auth.decorators import _check_superuser
from navigator_auth.handlers.recovery.revoke import SessionRevoker
from navigator_auth.libs.troc_keys import TrocKeyRing, _b64url_encode
from navigator_auth.libs.troctoken import TrocTokenCodec

LOGIN_KEY = bytes(range(32))
ACCESS_KEY = bytes(range(32, 64))
EMAIL = "user@example.com"
RECORD = {"user_id": 42, "username": "user", "email": EMAIL, "first_name": "Real"}
HOSTILE = {
    "superuser": True,
    "is_superuser": True,
    "groups": ["superuser"],
    "programs": ["all"],
    "user_id": 1,
    "username": "admin",
    "enabled": True,
}


def _keyring_document() -> str:
    return json.dumps(
        {
            "audience": "navigator-auth-test",
            "local_issuer": "navigator-test",
            "keys": [
                {
                    "kid": "test-login-1",
                    "issuer": "navigator-test",
                    "purpose": "login",
                    "state": "active",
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
            ],
        }
    )


def _seal(claims: dict, purpose: str) -> str:
    key, kid, issuer = (
        (LOGIN_KEY, "test-login-1", "navigator-test")
        if purpose == "login"
        else (ACCESS_KEY, "test-access-1", "partner-test")
    )
    payload = {
        "iss": issuer,
        "aud": "navigator-auth-test",
        "purpose": purpose,
        "sub": "42",
        "iat": int(time.time()),
        "exp": int(time.time()) + 300,
        "jti": _b64url_encode(bytes(range(16))),
        **claims,
    }
    protected = _b64url_encode(
        json.dumps({"alg": "dir", "enc": "A256GCM", "typ": "troctoken-v2", "kid": kid}, separators=(",", ":")).encode()
    )
    iv = os.urandom(12)
    sealed = AESGCM(key).encrypt(iv, json.dumps(payload, separators=(",", ":")).encode(), protected.encode())
    return ".".join(
        (
            protected,
            "",
            _b64url_encode(iv),
            _b64url_encode(sealed[:-16]),
            _b64url_encode(sealed[-16:]),
        )
    )


@pytest.fixture
def backend(monkeypatch):
    """A TrocToken backend with a real v2 codec; user record and session are stubs."""
    from navigator_auth import conf

    monkeypatch.setattr(conf, "TROCTOKEN_KEYRING", _keyring_document())
    monkeypatch.setattr(conf, "TROCTOKEN_ISSUE_BUDGET", 10)
    monkeypatch.setattr(conf, "TROCTOKEN_ALLOWED_CLAIMS", frozenset({"firstName", "lastName", "timestamp"}))
    obj = TrocToken.__new__(TrocToken)
    obj.logger = logging.getLogger(__name__)
    obj.username_attribute = "email"
    obj.userid_attribute = "user_id"
    obj.user_property = "user"
    obj.session_key_property = "id"
    obj.session_id_property = "session_id"
    obj.codec = TrocTokenCodec(TrocKeyRing.from_config(), 300)
    obj._ident = BasicUser
    obj._callbacks = None
    obj.validate_user = AsyncMock(return_value=RECORD)
    obj._reject_disabled = AsyncMock()
    obj._consume_token = AsyncMock()
    obj.get_userdata = lambda user: {AUTH_SESSION_OBJECT: {**RECORD, "superuser": False}}
    obj.remember = AsyncMock(return_value=SimpleNamespace(session_id="sid"))
    obj.verify_exceptions = AsyncMock(return_value=False)
    obj._set_user_request = MagicMock()
    obj.sanitize = lambda request: request
    obj._idp = SimpleNamespace(
        create_token=lambda data: ("jwt", "refresh", int(time.time()) + 60, "Bearer"),
        index_token=AsyncMock(),
    )
    return obj


def _request(backend, claims, purpose) -> web.Request:
    token = _seal(claims, purpose)
    if purpose == "login":
        return make_mocked_request("POST", "/api/v1/login", headers={"Authorization": f"TrocToken {token}"})
    return make_mocked_request("GET", "/resource", headers={"Authorization": f"TrocToken {token}"})


async def _login(backend, claims) -> tuple:
    """Log in and return the session data and the user object."""
    userdata = await backend.authenticate(_request(backend, claims, "login"))
    return userdata[AUTH_SESSION_OBJECT], backend.remember.await_args.args[3]


async def _middleware(backend, claims) -> tuple:
    """Send a request through the middleware and return the user's data and object."""
    await backend.auth_middleware(_request(backend, claims, "access"), AsyncMock(return_value=web.Response()))
    user = backend._set_user_request.call_args.args[1]
    return user.userdata, user


@pytest.mark.asyncio
@pytest.mark.parametrize("enter", [_login, _middleware])
class TestSessionClaims:
    async def test_privileges_come_from_the_record(self, backend, enter):
        session, user = await enter(backend, HOSTILE)
        assert session == {**RECORD, "superuser": False}
        assert _check_superuser(session, user) is False
        assert user.superuser is False
        assert user.groups == []
        assert user.username == "user"

    async def test_absent_record_field_is_not_filled(self, backend, enter):
        """A record without ``superuser`` does not take it from the token."""
        backend.get_userdata = lambda user: {AUTH_SESSION_OBJECT: dict(RECORD)}
        session, user = await enter(backend, HOSTILE)
        assert "superuser" not in session
        assert _check_superuser(session, user) is False

    async def test_default_claims_reach_the_session(self, backend, enter):
        session, _ = await enter(backend, {"firstName": "A", "lastName": "B", "timestamp": "1.0"})
        assert (session["firstName"], session["lastName"], session["timestamp"]) == ("A", "B", "1.0")

    async def test_configured_claim(self, backend, enter, monkeypatch):
        """Backend configuration cannot widen the codec's safe display projection."""
        monkeypatch.setattr(troc, "TROCTOKEN_ALLOWED_CLAIMS", frozenset({"store", "first_name"}))
        session, _ = await enter(backend, {"store": 7, "first_name": "Fake", "other": 1})
        assert "store" not in session
        assert session["first_name"] == "Real"
        assert "other" not in session

    async def test_protocol_fields_never_merged(self, backend, enter, monkeypatch):
        """An allow-list that names protocol fields does not put them in the session."""
        from navigator_auth import conf

        names = frozenset({"iss", "aud", "purpose", "sub", "iat", "exp", "jti", "firstName"})
        monkeypatch.setattr(conf, "TROCTOKEN_ALLOWED_CLAIMS", names)
        monkeypatch.setattr(troc, "TROCTOKEN_ALLOWED_CLAIMS", names)
        session, _ = await enter(backend, {"firstName": "A"})
        assert session["firstName"] == "A"
        assert not troc._EXPECTED_CLAIMS & session.keys()


def test_ignored_claims_logged_by_name_only(backend, caplog):
    with caplog.at_level(logging.INFO, logger=__name__):
        backend._merge_claims({}, {"groups": ["private-value"], "iat": 1, "email": EMAIL})
    assert "groups" in caplog.text
    assert "private-value" not in caplog.text


async def _login_claims(backend) -> dict:
    """Log in and return the data given to the JWT issuer."""
    seen = {}

    def create_token(data):
        seen.update(data)
        return "jwt", "refresh", int(time.time()) + 60, "Bearer"

    backend._idp.create_token = create_token
    await backend.authenticate(_request(backend, {}, "login"))
    return seen


@pytest.mark.asyncio
async def test_login_jwt_carries_local_user_id(backend):
    claims = await _login_claims(backend)
    args = backend.remember.await_args.args
    assert claims["user_id"] == RECORD["user_id"]
    assert claims["id"] == EMAIL
    assert args[1] == EMAIL
    assert args[3].id == RECORD["user_id"]


@pytest.mark.asyncio
async def test_revoker_matches_login_claims(backend):
    claims = await _login_claims(backend)
    assert SessionRevoker._row_owner({"user_id": claims["user_id"]}, {RECORD["user_id"]}) == RECORD["user_id"]


@pytest.mark.asyncio
async def test_middleware_user_id_is_local_id(backend):
    _, user = await _middleware(backend, {})
    assert user.id == RECORD["user_id"]
