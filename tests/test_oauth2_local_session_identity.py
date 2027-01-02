"""FEAT-152 identity regressions: the verified local account id of a session."""

import logging
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import jsonpickle
import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from navigator_session import AUTH_SESSION_OBJECT

from navigator_auth.backends import token as token_module
from navigator_auth.backends.basic import BasicAuth, BasicUser
from navigator_auth.backends.external import ExternalAuth
from navigator_auth.backends.noauth import NoAuth
from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.backends.saml.sp import AbstractSAMLBackend
from navigator_auth.backends.token import TokenAuth, TokenUser
from navigator_auth.backends.troc import TrocToken
from navigator_auth.exceptions import FailedAuth, UserNotFound
from navigator_auth.identities import local_user_id

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")

LOCAL_ID = 35
PROVIDER_ID = 9001
RECORD = {"user_id": LOCAL_ID, "username": "user", "email": "user@example.com", "display_name": "User"}
SPOOFED = {
    "user_id": PROVIDER_ID,
    "local_user_resolved": True,
    AUTH_SESSION_OBJECT: {"user_id": PROVIDER_ID, "local_user_resolved": True},
}


class _Session(dict):
    """Session stub with the attributes the backends touch."""

    session_id = "sid"


def _idp() -> SimpleNamespace:
    return SimpleNamespace(
        create_token=MagicMock(return_value=("jwt", "refresh", int(time.time()) + 60, "Bearer")),
        index_token=AsyncMock(),
        get_user=AsyncMock(return_value=dict(RECORD)),
    )


def _wire(backend):
    backend.logger = logging.getLogger("test.local_identity")
    backend.username_attribute = "username"
    backend.userid_attribute = "user_id"
    backend.user_attribute = "user"
    backend.user_property = "user"
    backend.session_key_property = "id"
    backend.session_id_property = "session_id"
    backend._callbacks = None
    backend._idp = _idp()
    backend.remember = AsyncMock(return_value=_Session())
    return backend


def _restore(value):
    return jsonpickle.decode(jsonpickle.encode(value))


def _basic() -> BasicAuth:
    backend = _wire(BasicAuth.__new__(BasicAuth))
    backend._ident = BasicUser
    backend.get_userdata = lambda user: {AUTH_SESSION_OBJECT: {"user_id": user["user_id"], "username": "user"}}
    return backend


def _external(local: dict, cls=None) -> ExternalAuth:
    backend = _wire(MagicMock(spec=cls or ExternalAuth))
    backend._service_name = "provider"
    backend.scheme = "Bearer"
    backend.get_userdata = lambda user, mapping=None: {AUTH_SESSION_OBJECT: dict(local)}
    backend.create_user = AsyncMock(side_effect=lambda data: BasicUser(data={**data, "id": data["id"]}))
    return backend


async def _external_login(backend, provider: dict) -> tuple:
    """Run the external resolution; return the session mapping, user object and response."""
    request = make_mocked_request("GET", "/x")
    result = await ExternalAuth.validate_user_info(backend, request, provider["id"], provider, "token")
    args = backend.remember.await_args.args
    return args[2], args[3], result


def test_accessor_accepts_only_marked_positive_integers() -> None:
    """Booleans, strings, unmarked legacy sessions and plain ids are unresolved."""
    assert local_user_id({"user_id": 7, "local_user_resolved": True}) == 7
    assert local_user_id(SimpleNamespace(user_id=7, local_user_resolved=True)) == 7
    for session in (
        {"user_id": True, "local_user_resolved": True},
        {"user_id": "7", "local_user_resolved": True},
        {"user_id": "partner-name", "local_user_resolved": True},
        {"user_id": 0, "local_user_resolved": True},
        {"user_id": -1, "local_user_resolved": True},
        {"user_id": 7},
        {"user_id": 7, "local_user_resolved": 1},
        {"user_id": 7, "local_user_resolved": "True"},
        {"id": 7, "local_user_resolved": True},
        SimpleNamespace(id=7),
        None,
    ):
        assert local_user_id(session) is None


@pytest.mark.asyncio
async def test_resolved_session_round_trip() -> None:
    """A Basic session keeps the local id through serialization, whatever ``extra`` says."""
    backend = _basic()
    result = await backend.open_session(
        make_mocked_request("POST", "/x"), dict(RECORD), extra={**SPOOFED, "auth_method": "sso"}
    )
    _, userdata, usr = backend.remember.await_args.args[1:4]
    for value in (userdata, userdata[AUTH_SESSION_OBJECT], usr, result):
        assert local_user_id(value) == LOCAL_ID
        assert local_user_id(_restore(value)) == LOCAL_ID
    assert usr.id == LOCAL_ID
    payload = backend._idp.create_token.call_args.kwargs["data"]
    assert payload["user_id"] == LOCAL_ID
    assert "local_user_resolved" not in payload


@pytest.mark.asyncio
async def test_disabled_basic_login_still_denied() -> None:
    """A disabled account opens no session."""
    backend = _basic()
    with pytest.raises(FailedAuth):
        await backend.open_session(make_mocked_request("POST", "/x"), {**RECORD, "is_active": False})
    backend.remember.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("cls", [ExternalAuth, AbstractSAMLBackend])
async def test_spoofed_provider_fields(cls) -> None:
    """Provider fields and nested overrides never replace the resolved account (SAML included)."""
    backend = _external({"user_id": LOCAL_ID}, cls)
    provider = {"id": PROVIDER_ID, "username": "user", **SPOOFED}
    userdata, usr, result = await _external_login(backend, provider)
    for value in (userdata, userdata[AUTH_SESSION_OBJECT], usr):
        assert local_user_id(value) == LOCAL_ID
        assert local_user_id(_restore(value)) == LOCAL_ID
    assert userdata["id"] == PROVIDER_ID
    assert "user_id" not in result
    payload = backend._idp.create_token.call_args.kwargs["data"]
    assert payload["user_id"] == LOCAL_ID
    assert "local_user_resolved" not in payload


@pytest.mark.asyncio
@pytest.mark.parametrize("local", [{}, {"user_id": "35"}, {"user_id": True}])
async def test_unresolved_provider_id_never_substitutes(local) -> None:
    """Without a local integer the login succeeds but stays unresolved."""
    backend = _external(local)
    userdata, usr, _ = await _external_login(backend, {"id": PROVIDER_ID, "username": "user", **SPOOFED})
    assert local_user_id(userdata) is None
    assert local_user_id(usr) is None
    assert local_user_id(userdata[AUTH_SESSION_OBJECT]) is None
    assert userdata.get("user_id") == local.get("user_id")
    assert backend._idp.create_token.call_args.kwargs["data"]["user_id"] == local.get("user_id")


@pytest.mark.asyncio
async def test_unknown_external_account_still_fails(monkeypatch) -> None:
    """A failed lookup stays a failed login."""
    monkeypatch.setattr("navigator_auth.backends.external.AUTH_MISSING_ACCOUNT", "raise")
    backend = _external({})
    backend._idp.get_user = AsyncMock(side_effect=UserNotFound("missing"))
    with pytest.raises(UserNotFound):
        await _external_login(backend, {"id": PROVIDER_ID, "username": "ghost"})
    backend.remember.assert_not_awaited()


def _troc() -> TrocToken:
    backend = _wire(TrocToken.__new__(TrocToken))
    backend.username_attribute = "email"
    backend._ident = BasicUser
    backend.get_userdata = lambda user: {AUTH_SESSION_OBJECT: dict(user)}
    return backend


@pytest.mark.asyncio
async def test_troc_login_and_claims() -> None:
    """A Troc login is resolved and no claim supplies the local fields."""
    backend = _troc()
    backend.get_payload = AsyncMock(return_value="ticket")
    backend.get_token = AsyncMock(return_value=({}, LOCAL_ID))
    backend._authorized_user = AsyncMock(return_value=dict(RECORD))
    backend._consume_token = AsyncMock()
    userdata = await backend.authenticate(make_mocked_request("POST", "/api/v1/login"))
    usr = backend.remember.await_args.args[3]
    assert local_user_id(userdata) == LOCAL_ID
    assert local_user_id(_restore(usr)) == LOCAL_ID
    assert "local_user_resolved" not in backend._idp.create_token.call_args.kwargs["data"]
    assert "local_user_resolved" not in backend._merge_claims({}, dict(SPOOFED))


@pytest.mark.asyncio
async def test_impersonation_and_guests(monkeypatch) -> None:
    """The impersonated subject owns the session; the actor and guests do not."""
    actor = {"user_id": 1, "email": "root@example.com", "username": "root"}
    target = {**RECORD}
    backend = _troc()
    backend._app = None
    backend._authorized_user = AsyncMock(side_effect=[actor, target])
    backend._consume_token = AsyncMock()
    backend._cap_session = AsyncMock()
    monkeypatch.setattr("navigator_auth.decorators._check_superuser", lambda data, *a: data.get("user_id") == 1)
    monkeypatch.setattr("navigator_auth.backends.troc.is_stored_superuser", AsyncMock(return_value=False))
    monkeypatch.setattr(TrocToken, "_login_fields", staticmethod(lambda *a: None))
    request = make_mocked_request("POST", "/api/v1/login")
    request["navigator_session_storage"] = SimpleNamespace(max_age=3600)
    monkeypatch.setattr("navigator_auth.backends.troc.SESSION_STORAGE", "navigator_session_storage")
    userdata = await backend._impersonate(request, {"act": "1", "dur": 60}, LOCAL_ID)
    usr = backend.remember.await_args.args[3]
    assert local_user_id(userdata) == LOCAL_ID
    assert local_user_id(usr) == LOCAL_ID
    assert userdata["impersonator"]["user_id"] == 1

    guest = _wire(NoAuth.__new__(NoAuth))
    guest._ident = BasicUser
    response = await guest.authenticate(make_mocked_request("GET", "/x"))
    _, session, user = guest.remember.await_args.args[1:4]
    for value in (response, session, session[AUTH_SESSION_OBJECT], user):
        assert local_user_id(value) is None


@pytest.mark.asyncio
async def test_partner_sessions_stay_unresolved(monkeypatch) -> None:
    """Partner rows and token claims that look local are removed on creation and restoration."""
    backend = _wire(TokenAuth.__new__(TokenAuth))
    backend._ident = TokenUser
    backend.get_payload = AsyncMock(return_value=["tenant", "jwt"])
    row = {"name": "35", "partner": "p", "grants": [], "programs": [], **SPOOFED}
    backend.check_token_info = AsyncMock(return_value=row)
    monkeypatch.setattr(token_module.jwt, "decode", lambda *a, **k: {"name": "35", **SPOOFED})
    result = await backend.authenticate(make_mocked_request("POST", "/api/v1/login"))
    _, userdata, usr = backend.remember.await_args.args[1:4]
    assert local_user_id(userdata) is None
    assert local_user_id(userdata[AUTH_SESSION_OBJECT]) is None
    assert local_user_id(usr) is None
    assert result["id"] == "35"

    stale = BasicUser(data={"id": 1, "user_id": PROVIDER_ID, "local_user_resolved": True})
    restored = _Session(SPOOFED)
    restored.decode = lambda key: stale
    created_with = {}

    async def _get_session(request, claims, **kwargs):
        created_with.update(claims)
        return restored

    monkeypatch.setattr(token_module, "get_session", _get_session)
    backend.verify_exceptions = AsyncMock(return_value=False)
    request = make_mocked_request("GET", "/resource")
    await backend.auth_middleware(request, AsyncMock(return_value=web.Response()))
    assert "user_id" not in created_with and "local_user_resolved" not in created_with
    assert local_user_id(restored) is None
    assert local_user_id(restored[AUTH_SESSION_OBJECT]) is None
    assert local_user_id(request.user) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("user_id, expected", [(LOCAL_ID, LOCAL_ID), ("35", None), (True, None)])
async def test_oauth_owner_session(user_id, expected) -> None:
    """The directly serialized OAuth owner is marked only for a positive local integer."""
    provider = _wire(Oauth2Provider.__new__(Oauth2Provider))
    storage = SimpleNamespace(new_session=AsyncMock(return_value=_Session(created=True)))
    provider._session_storage = lambda request: storage
    owner = BasicUser(data={"id": PROVIDER_ID, "user_id": user_id, "username": "user"})
    await provider._create_user_session(make_mocked_request("GET", "/x"), owner)
    session = storage.new_session.await_args.args[1]
    assert local_user_id(session) == expected
    assert local_user_id(jsonpickle.decode(session["user"])) == expected
    assert owner.id == PROVIDER_ID
