"""Who may read ``GET /api/v1/user/identities/{provider}/credential``.

The app fixture runs the real ``AuthHandler`` middleware, so every token is
minted, validated and bound to a session as in production (needs Redis). Only
the user store, the identity rows and their decryption are doubles.
"""
import warnings
from types import SimpleNamespace
from uuid import uuid4

import pytest
import pytest_asyncio
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request

from navigator_session import SESSION_ID, SESSION_KEY, new_session

from navigator_auth.conf import AUTH_MECHANISM_KEY, IDENTITY_CREDENTIAL_SCOPE, OAUTH_SCOPES
from navigator_auth.handlers import user_identities as module
from navigator_auth.identity.store import IdentityStore
from navigator_auth.identity.types import TokenResponse

pytestmark = [
    pytest.mark.filterwarnings("ignore::FutureWarning"),
    pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning"),
    pytest.mark.filterwarnings("ignore::DeprecationWarning"),
    pytest.mark.filterwarnings("ignore::jwt.warnings.InsecureKeyLengthWarning"),
]

URL = "/api/v1/user/identities/azure/credential"
ALICE, BOB, CAROL = 910001, 910002, 910003


class FakeStore(IdentityStore):
    """The real owner lookup over in-memory rows."""

    #: Carol has no linked identity.
    rows = {ALICE: "alice-at", BOB: "bob-at"}

    def __init__(self):  # pylint: disable=W0231
        self._pool = SimpleNamespace(acquire=self._acquire)

    async def _acquire(self):
        store = self

        class _Conn:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def fetch_all(self, sql, *params):
                assert "user_id = $1" in sql and "auth_provider = $2" in sql
                user_id, provider = params
                return [
                    {"user_id": uid, "auth_provider": "azure", "access_token": at.encode(), "enabled": True}
                    for uid, at in store.rows.items()
                    if uid == int(user_id) and provider == "azure"
                ]

        return _Conn()

    def decrypt_credential(self, identity):
        return TokenResponse(
            access_token=bytes(identity.access_token).decode(), refresh_token="secret-rt", expires_in=3600
        )


@pytest_asyncio.fixture
async def api(monkeypatch):
    """``(client, mint)`` over a real AuthHandler app."""
    from navigator_auth import AuthHandler

    app = web.Application()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        auth = AuthHandler(secure_cookies=False, enable_authdb=False, backends=("navigator_auth.backends.NoAuth",))
        auth.setup(app)
    suffix = uuid4().hex
    names = {uid: f"{uid}-{suffix}" for uid in (ALICE, BOB, CAROL)}
    ids = {name: uid for uid, name in names.items()}

    async def get_user(login):
        return SimpleNamespace(user_id=ids[login], username=login, is_active=True)

    async def generation_ok(request, payload):
        return True

    auth._idp.get_user = get_user
    monkeypatch.setattr(auth, "_oauth_generation_ok", generation_ok)
    monkeypatch.setattr(module.BaseIdentityView, "_store", lambda self: FakeStore())

    async def open_session(request):
        """Store a session for the caller, as a login does."""
        request[SESSION_KEY] = names[ALICE]
        session = await new_session(request, {SESSION_ID: request.match_info["sid"]})
        await session.save_encoded_data(request, "user", await get_user(names[ALICE]))
        return web.json_response({})

    app.router.add_get("/_test/alice-session/{sid}", open_session)

    def mint(user_id, **claims):
        """A bearer header for user_id."""
        data = {"user_id": user_id, "username": names[user_id], **claims}
        token, *_ = auth._idp.create_token(data=data)
        return {"Authorization": f"Bearer {token}"}

    async with TestClient(TestServer(app)) as client:
        yield client, mint


@pytest.mark.asyncio
async def test_each_user_gets_only_their_own_credential(api):
    client, mint = api
    for uid, expected in ((ALICE, "alice-at"), (BOB, "bob-at")):
        resp = await client.get(URL, headers=mint(uid))
        assert resp.status == 200, await resp.text()
        assert (await resp.json())["access_token"] == expected
    resp = await client.get(f"{URL}?user_id={ALICE}", headers=mint(CAROL))
    assert resp.status == 404


@pytest.mark.asyncio
async def test_refresh_token_is_never_returned(api):
    client, mint = api
    resp = await client.get(URL, headers=mint(ALICE))
    assert resp.status == 200
    body = await resp.json()
    assert "refresh_token" not in body
    assert "secret-rt" not in await resp.text()
    assert {"access_token", "id_token", "expires_at", "scopes"} <= body.keys()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "scope, status",
    [
        (None, 403),
        ("", 403),
        ("default profile", 403),
        (f"{IDENTITY_CREDENTIAL_SCOPE}:other", 403),
        (f"profile {IDENTITY_CREDENTIAL_SCOPE}", 200),
    ],
)
async def test_oauth2_client_token_needs_the_scope(api, scope, status):
    client, mint = api
    claims = {"client_id": "third-party"} | ({} if scope is None else {"scope": scope})
    resp = await client.get(URL, headers=mint(ALICE, **claims))
    assert resp.status == status, await resp.text()
    if status == 403:
        assert "insufficient_scope" in await resp.text()


@pytest.mark.asyncio
async def test_token_of_another_user_than_the_session_is_401(api):
    client, mint = api
    sid = uuid4().hex
    assert (await client.get(f"/_test/alice-session/{sid}", headers=mint(ALICE))).status == 200
    own = await client.get(URL, headers=mint(ALICE, **{SESSION_ID: sid}))
    assert own.status == 200, await own.text()
    resp = await client.get(URL, headers=mint(BOB, **{SESSION_ID: sid}))
    assert resp.status == 401
    assert "does not belong to the session user" in await resp.text()
    assert "alice-at" not in await resp.text()


@pytest.mark.asyncio
async def test_no_token_is_401(api):
    client, _ = api
    assert (await client.get(URL)).status == 401


def _view(headers=None, **state):
    request = make_mocked_request("GET", URL, headers=headers or {})
    for key, value in state.items():
        request[key] = value
    return module.IdentityCredentialHandler(request)


def test_unresolved_authorization_header_fails_closed():
    with pytest.raises(web.HTTPUnauthorized):
        _view({"Authorization": "Bearer x"})._authorize_bearer(ALICE)


def test_cookie_and_api_key_requests_need_no_scope():
    _view()._authorize_bearer(ALICE)
    _view({"Authorization": "Bearer key"}, **{AUTH_MECHANISM_KEY: "apikey"})._authorize_bearer(ALICE)


def test_scope_is_registered():
    # an OAUTH_SCOPES override may drop it on purpose; the default must not
    from navigator_auth.conf import config

    if config.get("OAUTH_SCOPES") is None:
        assert IDENTITY_CREDENTIAL_SCOPE in OAUTH_SCOPES
