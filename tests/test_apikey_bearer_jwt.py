"""FEAT-153 — an API-key Bearer JWT follows the rules of its row's opaque key."""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import jwt
import pytest
from aiohttp import web

from navigator_auth import conf
from navigator_auth.backends.api import _APIKEY_ROW, RESOURCE_AUTH_DONE, APIKeyAuth
from navigator_auth.conf import AUTH_API_KEY_IDENTITY_KEY, AUTH_MECHANISM_APIKEY
from navigator_auth.libs.apikey_jwt import APIKEY_JWT_TYP, encode_apikey_jwt
from tests.test_apikey_authorization import (  # noqa: F401 (fixtures are used by name)
    DEVICE,
    SECRET,
    _create_key,
    api_key_row,
    apikey_app,
    body,
    expired_api_key_row,
    make_backend,
    make_key,
    make_request,
    marked_handler,
    no_session,
    plain_handler,
)
from tests.test_apikey_basic_transport import KEY, _basic, _row, env, resource_app  # noqa: F401
from tests.test_apikey_rotation import OLD_ID, RotationStore, _key, _rotate

pytestmark = [
    pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning"),
    pytest.mark.asyncio(loop_scope="module"),
]

JTI = "issued-jti"


@pytest.fixture(autouse=True)
def device_secret():
    """Sign with the secret the fakes use. The codec reads it at call time."""
    with patch("navigator_auth.conf.AUTH_DEVICE_API_KEY", SECRET):
        yield


def make_jwt(*, user_id=7, device_id=DEVICE, jti=JTI, expires_in=timedelta(days=30)) -> str:
    """Issue a test API-key JWT for the provided row identity."""
    return encode_apikey_jwt(
        user_id=user_id,
        device_id=device_id,
        jti=jti,
        expires_at=datetime.now(timezone.utc) + expires_in,
    )


def bearer(token: str) -> dict:
    """Present the token in an Authorization header."""
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def session_jwt() -> str:
    """Return a bearer signed with the session key and the default JWT type."""
    claims = {"user_id": 7, "exp": datetime.now(timezone.utc) + timedelta(days=1)}
    return jwt.encode(claims, conf.SECRET_KEY, algorithm="HS256")


@pytest.fixture
def wrong_signature_jwt() -> str:
    """Return a typed API-key JWT signed with the session key."""
    claims = {
        "user_id": 7,
        "device_id": DEVICE,
        "jti": JTI,
        "aud": "apikey",
        "exp": datetime.now(timezone.utc) + timedelta(days=1),
    }
    return jwt.encode(claims, conf.SECRET_KEY, algorithm="HS256", headers={"typ": APIKEY_JWT_TYP})


@pytest.mark.parametrize(
    "headers, path, expected",
    [
        pytest.param([("Authorization", "Bearer {token}")], "/resource", ("bearer", "{token}"), id="bearer"),
        pytest.param([("Authorization", "bearer {token}")], "/resource", ("bearer", "{token}"), id="lowercase"),
        pytest.param([("Authorization", "BEARER {token}")], "/resource", ("bearer", "{token}"), id="uppercase"),
        pytest.param([("Authorization", "Bearer {session}")], "/resource", (None, None), id="session"),
        pytest.param([("Authorization", "Bearer garbage")], "/resource", (None, None), id="malformed"),
        pytest.param([("Authorization", "Basic YTpi")], "/resource", (None, None), id="basic"),
        pytest.param(
            [("Authorization", "Bearer {token}"), ("Authorization", "Bearer {token}")],
            "/resource",
            (None, None),
            id="duplicate",
        ),
        pytest.param(
            [("Authorization", "Bearer {token}"), ("X-API-KEY", "header-key")],
            "/resource?apikey=query-key",
            ("header", "header-key"),
            id="header-first",
        ),
        pytest.param(
            [("Authorization", "Bearer {token}")],
            "/resource?apikey=query-key",
            ("query", "query-key"),
            id="query-first",
        ),
    ],
)
async def test_explicit_key_bearer(headers, path, expected, session_jwt):
    """Only a single typed bearer is selected, after the header and query keys."""
    token = make_jwt()
    request = make_request(
        None,
        handler=plain_handler(),
        headers=[(name, value.format(token=token, session=session_jwt)) for name, value in headers],
        path=path,
    )
    expected_transport, expected_key = expected
    assert APIKeyAuth._explicit_key(request) == (
        expected_transport,
        token if expected_key == "{token}" else expected_key,
    )


@pytest.mark.asyncio
async def test_authorize_jwt_allowed(api_key_row, no_session):
    """Bind the JWT to the issued row and return its owner's request identity."""
    row = {**api_key_row, "jti": JTI, "api_key": make_key()}
    request = make_request(row, handler=marked_handler(), headers=bearer(make_jwt()))
    userdata = await make_backend().authorize(request)
    assert userdata["auth_method"] == "apikey"
    assert request[AUTH_API_KEY_IDENTITY_KEY] == (7, DEVICE)
    assert request[_APIKEY_ROW]["name"] == row["name"]
    sql, user_id, device_id = request.app["authdb"].fetch_one.await_args.args
    assert "api_key, jti," in sql
    assert (user_id, device_id) == (7, DEVICE)
    assert "jti" not in userdata and "jti" not in str(userdata)
    no_session.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case, status, code",
    [
        ("wrong-jti", 401, "apikey_invalid"),
        ("null-jti", 401, "apikey_invalid"),
        ("missing-row", 401, "apikey_invalid"),
        ("expired-row", 401, "apikey_expired"),
        ("expired-token", 401, "apikey_expired"),
        ("lookup-error", 503, "unavailable"),
        ("wrong-signature", 401, "apikey_invalid"),
    ],
)
async def test_authorize_jwt_refused(case, status, code, api_key_row, expired_api_key_row, wrong_signature_jwt):
    """Refuse invalid, expired or unavailable credentials through the API-key verifier."""
    token = make_jwt()
    opaque_key = make_key()
    row = {**api_key_row, "jti": JTI, "api_key": opaque_key}
    if case == "wrong-jti":
        row["jti"] = "another-jti"
    elif case == "null-jti":
        row["jti"] = None
    elif case == "missing-row":
        row = None
    elif case == "expired-row":
        row.update(expired_api_key_row)
    elif case == "expired-token":
        token = make_jwt(expires_in=-timedelta(days=1))
    elif case == "lookup-error":
        row = RuntimeError("key lookup failed")
    elif case == "wrong-signature":
        token = wrong_signature_jwt

    backend = make_backend()
    request = make_request(row, handler=marked_handler(), headers=bearer(token))
    if case == "lookup-error":
        with pytest.raises(web.HTTPServiceUnavailable) as caught:
            await backend.authorize(request)
        assert (caught.value.status, body(caught.value)["code"]) == (status, code)
    else:
        with pytest.raises(Exception) as caught:
            await backend.authorize(request)
        assert (caught.value.status, caught.value.code) == (status, code)
    backend.validate_user.assert_not_awaited()
    backend._idp.decode_token.assert_not_called()
    if case == "wrong-signature":
        request.app["authdb"].fetch_one.assert_not_awaited()
    if case == "null-jti":
        opaque = make_request(row, handler=marked_handler(), headers={"X-API-KEY": opaque_key})
        assert (await backend.authorize(opaque))["auth_method"] == "apikey"
        assert opaque[AUTH_API_KEY_IDENTITY_KEY] == (7, DEVICE)


async def test_bearer_jwt_routes(env):
    """Apply the same route opt-in, identity and usage accounting as for the opaque key."""
    env.store.row = _row(jti=JTI)
    jwt_headers = bearer(make_jwt())
    opaque_headers = {"X-API-KEY": KEY}
    for path in ("/res/header", "/res/both", "/res/plain", "/res/basic"):
        env.audit.records.clear()
        with patch.object(env.auth, "_auth_middleware", wraps=env.auth._auth_middleware) as auth:
            response = await env.client.get(path, headers=jwt_headers)
        opaque = await env.client.get(path, headers=opaque_headers)
        payload = await response.json()
        assert (response.status, payload) == (opaque.status, await opaque.json())
        assert len(env.audit.records) == 2
        jwt_record, opaque_record = env.audit.records
        assert "transport=bearer" in jwt_record
        assert jwt_record.replace("transport=bearer", "transport=header", 1) == opaque_record
        assert jwt_headers["Authorization"].split()[1] not in jwt_record
        assert JTI not in jwt_record
        if path in ("/res/header", "/res/both"):
            assert response.status == 200
            assert payload["mechanism"] == AUTH_MECHANISM_APIKEY
            assert payload["identity"] == [7, DEVICE]
            assert "outcome=allowed" in jwt_record
            assert env.auth.session.storage.cookie_name not in response.cookies
            auth.assert_awaited_once()
            assert auth.await_args.args[0].get(RESOURCE_AUTH_DONE, False) is (path == "/res/both")
        else:
            assert (response.status, payload["code"]) == (403, "apikey_not_allowed")
            assert "outcome=not_allowed" in jwt_record
            auth.assert_not_awaited()
    assert env.app["calls"] == ["/res/header", "/res/header", "/res/both", "/res/both"]


async def test_explicit_key_keeps_identity_over_jwt(env):
    """Judge the explicit key even when a bearer is also present."""
    env.store.row = _row(jti=JTI)
    other_device = "22222222-3333-4444-5555-666666666666"
    other_jwt = make_jwt(device_id=other_device, jti="another-jti")
    response = await env.client.get("/res/header", headers={"X-API-KEY": KEY, **bearer(other_jwt)})
    assert response.status == 200
    assert (await response.json())["identity"] == [7, DEVICE]

    response = await env.client.get("/res/header", headers={"X-API-KEY": "garbage", **bearer(make_jwt())})
    assert (response.status, (await response.json())["code"]) == (401, "apikey_invalid")
    assert env.app["calls"] == ["/res/header"]


async def test_forged_typ_with_session_key(env, wrong_signature_jwt):
    """A typed bearer refused by APIKeyAuth ends the request."""
    env.store.row = _row(jti=JTI)
    with patch.object(env.auth._idp, "decode_token", wraps=env.auth._idp.decode_token) as decode:
        response = await env.client.get("/res/header", headers=bearer(wrong_signature_jwt))
    assert (response.status, (await response.json())["code"]) == (401, "apikey_invalid")
    assert env.app["calls"] == []
    decode.assert_not_called()


async def test_other_bearers_unchanged(env, session_jwt):
    """Malformed, session, OAuth2 and legacy device bearers keep their outcome and leave no API-key usage record."""
    for token in ("garbage", session_jwt):
        response = await env.client.get("/res/header", headers=bearer(token))
        assert (response.status, (await response.json()).get("code")) == (401, None)

    scope = " ".join(conf.OAUTH_UNDECLARED_HANDLER_SCOPES)
    oauth_token = env.auth._idp.create_token(
        {"user_id": 7, "client_id": "client-uid", "scope": scope}, audience="user"
    )[0]
    response = await env.client.get("/res/header", headers=bearer(oauth_token))
    state = await response.json()
    assert (response.status, state["mechanism"], state["identity"]) == (200, "bearer", None)
    assert state["userdata"]["client_id"] == "client-uid"
    assert env.app["calls"] == ["/res/header"]

    # A legacy device JWT names a live key row, is signed with the session key and has neither ``typ`` nor ``jti``.
    device_claims = {
        "user_id": 7,
        "device_id": DEVICE,
        "iss": conf.AUTH_TOKEN_ISSUER,
        "exp": datetime.now(timezone.utc) + timedelta(days=1),
    }
    device_jwt = jwt.encode(device_claims, conf.SECRET_KEY, algorithm="HS256")
    response = await env.client.get("/res/header", headers=bearer(device_jwt))
    assert (response.status, (await response.json())["code"]) == (401, "device_token_disabled")
    assert env.app["calls"] == ["/res/header"]
    assert env.audit.records == []


async def test_apikey_jwt_transports(env):
    """The JWT is accepted as header, Basic password and bearer, and refused in the URL."""
    env.store.row = _row(jti=JTI)
    token = make_jwt()
    for headers in ({"X-API-KEY": token}, _basic(token), bearer(token)):
        response = await env.client.get("/res/both", headers=headers)
        assert response.status == 200, headers
    assert (await env.client.get("/res/both", params={"apikey": KEY})).status == 200

    for path in ("/res/both", "/res/header"):
        env.app["calls"].clear()
        env.audit.records.clear()
        response = await env.client.get(path, params={"apikey": token})
        assert (response.status, (await response.json())["code"]) == (401, "apikey_invalid")
        assert env.app["calls"] == []
        (record,) = env.audit.records
        assert "transport=query" in record and "outcome=invalid" in record and "user_id=7" in record
        assert token not in record


@pytest.mark.parametrize("revoked", [False, True])
async def test_device_jwt_refused_on_resource_routes(env, monkeypatch, revoked):
    """The device JWT of an API-key row is refused regardless of row state."""
    env.store.row = _row(revoked=revoked, expired=revoked)

    async def fetchval(sql: str, *args: object):
        """Report the API-key table and its row, which the fixture hides."""
        if "to_regclass" in sql:
            return args[0] if args[0] == "auth.api_keys" else None
        if "auth.api_keys" not in sql:
            return None
        # Honour a revoked filter, so that adding one to the production query fails a case.
        hidden = "revoked = FALSE" if revoked else "revoked = TRUE"
        return None if hidden in sql else 1

    monkeypatch.setattr(env.store, "fetchval", fetchval)
    device_claims = {
        "user_id": 7,
        "device_id": DEVICE,
        "iss": conf.AUTH_TOKEN_ISSUER,
        "exp": datetime.now(timezone.utc) + timedelta(days=1),
    }
    device_jwt = jwt.encode(device_claims, conf.SECRET_KEY, algorithm="HS256")
    for path, code in (
        ("/res/basic", "token_revoked"),
        ("/res/both", "token_revoked"),
        ("/res/view", "token_revoked"),
        ("/res/header", "device_token_disabled"),
        ("/res/plain", "device_token_disabled"),
    ):
        response = await env.client.get(path, headers=bearer(device_jwt))
        assert (response.status, (await response.json())["code"]) == (401, code)
    assert env.app["calls"] == []


@pytest.mark.asyncio(loop_scope="module")
async def test_created_jwt_authorizes_and_dies_with_the_key(apikey_app):
    """Use a JWT returned by issuance and check login refusal, revocation and expiry."""
    client, auth, store = apikey_app
    created = await _create_key(client, "bearer")
    jwt_headers = bearer(created["jwt"])
    response = await client.get("/apikey/marked", headers=jwt_headers)
    opaque = await client.get("/apikey/marked", headers={"X-API-KEY": created["api_key"]})
    assert response.status == opaque.status == 200
    assert await response.json() == await opaque.json()
    response = await client.get("/apikey/plain", headers=jwt_headers)
    assert (response.status, (await response.json())["code"]) == (403, "apikey_not_allowed")

    backend = auth.backends["APIKeyAuth"]
    authenticate = backend.authenticate
    refusals = []

    async def record_refusal(request: web.Request):
        try:
            return await authenticate(request)
        except Exception as error:
            refusals.append(getattr(error, "code", None))
            raise

    with patch.object(backend, "authenticate", record_refusal), patch.object(auth, "finalize_login") as finalize:
        for extra_headers, reason in (
            ({}, "Access Denied"),
            ({"X-Auth-Method": "APIKeyAuth"}, "API Keys cannot be used to log in"),
        ):
            refusals.clear()
            response = await client.post("/api/v1/login", headers={**jwt_headers, **extra_headers})
            assert (response.status, (await response.json())["reason"]) == (403, reason)
            assert refusals == ["apikey_login_disabled"]
            assert "Set-Cookie" not in response.headers
        finalize.assert_not_called()

    response = await client.delete(f"/api/v1/api_keys/{created['device_id']}", cookies={"test_session": "owner"})
    assert response.status == 200
    assert (await response.json())["revoked"] is True
    response = await client.get("/apikey/marked", headers=jwt_headers)
    assert (response.status, (await response.json())["code"]) == (401, "apikey_invalid")

    expired = await _create_key(client, "expired bearer")
    store.rows[expired["device_id"]]["expires_at"] = datetime.now(timezone.utc) - timedelta(days=1)
    response = await client.get("/apikey/marked", headers=bearer(expired["jwt"]))
    assert (response.status, (await response.json())["code"]) == (401, "apikey_expired")


@pytest.mark.parametrize(
    "request_body, grace_left",
    [pytest.param(b"", True, id="default-grace"), pytest.param(b'{"grace_hours": 0}', False, id="no-grace")],
)
async def test_rotation_ends_the_old_jwt_with_its_row(request_body, grace_left):
    """The predecessor's JWT lasts as long as its row: through the grace period and no longer."""
    store = RotationStore(_key(jti=JTI))
    old_jwt = make_jwt(device_id=str(OLD_ID))
    assert (await _rotate(store, request_body)).status == 201

    async def judge(expired: bool = False):
        row = store.rows[OLD_ID]
        # The live lookup never returns a revoked row; the database computes ``expired``.
        found = None if row["revoked"] else {**row, "expired": expired}
        request = make_request(found, handler=marked_handler(), headers=bearer(old_jwt))
        return await make_backend().authorize(request)

    if not grace_left:
        with pytest.raises(Exception) as caught:
            await judge()
        assert (caught.value.status, caught.value.code) == (401, "apikey_invalid")
        return
    assert (await judge())["auth_method"] == "apikey"
    # The grace period is over.
    with pytest.raises(Exception) as caught:
        await judge(expired=True)
    assert (caught.value.status, caught.value.code) == (401, "apikey_expired")
