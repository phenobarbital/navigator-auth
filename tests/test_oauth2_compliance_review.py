"""OAuth2 endpoint regressions for the review of PR 697."""

import base64
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
import json
import os
import secrets
from unittest.mock import AsyncMock, MagicMock

from aiohttp import web
from aiohttp.test_utils import make_mocked_request
import pytest
from yarl import URL

from navigator_auth import AuthHandler
from navigator_auth.backends.idp import IdentityProvider
from navigator_auth.backends.oauth2 import backend, dcr
from navigator_auth.backends.oauth2.client_backend import MemoryClientStorage
from navigator_auth.backends.oauth2.code_backend import AccessTokenStorage, RefreshTokenStorage
from navigator_auth.backends.oauth2.models import (
    OAuthClient,
    OauthAccessTokenRecord,
    OauthAuthorizationCode,
    OauthRefreshToken,
)
from navigator_auth.scopes import ScopeRequiredMixin

pytestmark = pytest.mark.asyncio
CALLBACK = "https://example.test/return?version=1"
FORM = "application/x-www-form-urlencoded"


def post(data, authorization=None, content_type=FORM):
    request = MagicMock(method="POST", content_type=content_type)
    request.headers = {"Content-Type": content_type}
    if authorization:
        request.headers["Authorization"] = authorization
    request.post = AsyncMock(return_value=data)
    return request


@pytest.fixture
def provider(monkeypatch):
    monkeypatch.setattr("navigator_auth.backends.idp.SECRET_KEY", secrets.token_bytes(32))
    provider = backend.Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
    provider._idp = IdentityProvider()
    provider.client_storage = MemoryClientStorage()
    provider.access_token_storage = AsyncMock(spec=AccessTokenStorage)
    provider.refresh_token_storage = AsyncMock(spec=RefreshTokenStorage)
    provider.refresh_token_storage.get_token.return_value = None
    provider.device_code_storage = AsyncMock()
    provider.code_storage = AsyncMock()
    for name in ("app", "other", "spa"):
        provider.client_storage._clients[name] = OAuthClient(
            client_id=name,
            client_name=name,
            client_type="public" if name == "spa" else "confidential",
            client_secret=None if name == "spa" else "test-secret",
            redirect_uris=[CALLBACK],
            allowed_grant_types=[
                "authorization_code",
                "refresh_token",
                "client_credentials",
                backend.DEVICE_CODE_GRANT,
            ],
        )

    @asynccontextmanager
    async def generation(request, user_id):
        yield None, 0

    provider._user_generation = generation
    return provider


def credentials(**extra):
    return {"client_id": "app", "client_secret": "test-secret", **extra}


@pytest.mark.parametrize("hint", ["refresh_token", "access_token", "unknown", ""])
async def test_revoke_signed_machine_token(provider, hint):
    response = await provider.token_request(post(credentials(grant_type="client_credentials")))
    assert response.status == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Pragma"] == "no-cache"
    token = json.loads(response.body)["access_token"]
    claims = provider._idp.decode_token(token)[1]
    store = provider.access_token_storage
    assert str(store.save.await_args.args[0].jti) == claims["jti"]
    basic = base64.b64encode(b"app:test-secret").decode()
    response = await provider.revoke(post({"token": token, "token_type_hint": hint}, f"basic {basic}"))
    assert response.status == 200
    assert store.revoke.await_args.args == (claims["jti"],)
    assert store.revoke.await_args.kwargs["ttl"] >= backend.OAUTH_ACCESS_TOKEN_TTL + 28


@pytest.mark.parametrize("token", ["unrecognized", "invalid.jwt.value", "not:a:token"])
async def test_unknown_token_is_idempotent(provider, token):
    response = await provider.revoke(post(credentials(token=token)))
    assert response.status == 200
    provider.access_token_storage.revoke.assert_not_awaited()
    provider.refresh_token_storage.revoke_chain.assert_not_awaited()


async def test_invalid_requests_do_not_touch_tokens(provider):
    for request, status in (
        (post({"token": "abc"}), 400),
        (post({"token": "abc", "client_id": "app"}), 400),
        (post(credentials()), 400),
        (post(credentials(token="abc"), content_type="application/json"), 415),
        (post({"token": "abc"}, "Basic " + base64.b64encode(b"app:bad").decode()), 401),
        (post(credentials(token="abc"), "Basic " + base64.b64encode(b"app:test-secret").decode()), 400),
    ):
        response = await provider.revoke(request)
        assert response.status == status
    provider.refresh_token_storage.get_token.assert_not_awaited()
    provider.access_token_storage.revoke.assert_not_awaited()


async def test_revoke_refuses_other_client(provider):
    foreign = provider.client_storage._clients["other"]
    access = provider._idp.create_token({"client_id": "other", "scope": "default"}, audience="app")[0]
    provider.refresh_token_storage.get_token.return_value = OauthRefreshToken(
        user_id=7, client=foreign, refresh_token="opaque", scope="default"
    )
    for token in (access, "opaque"):
        response = await provider.revoke(post(credentials(token=token)))
        assert response.status == 400
        assert json.loads(response.body)["error"] == "invalid_grant"
    provider.refresh_token_storage.revoke_chain.assert_not_awaited()
    provider.access_token_storage.revoke.assert_not_awaited()


async def test_revoke_storage_errors_are_retryable(provider):
    store = provider.refresh_token_storage
    store.get_token.side_effect = RuntimeError("internal detail")
    response = await provider.revoke(post(credentials(token="opaque")))
    assert response.status == 503
    assert b"internal detail" not in response.body
    provider.access_token_storage.revoke.side_effect = RuntimeError("internal detail")
    token = provider._idp.create_token({"client_id": "app", "scope": "default"}, audience="app")[0]
    response = await provider.revoke(post(credentials(token=token)))
    assert response.status == 503
    assert b"internal detail" not in response.body


async def test_public_refresh_revocation_cascades_and_retries(provider):
    store = provider.refresh_token_storage
    store.get_token.return_value = OauthRefreshToken(
        user_id=7, client=provider.client_storage._clients["spa"], refresh_token="opaque", scope="default"
    )
    data = {"client_id": "spa", "token": "opaque", "token_type_hint": "access_token"}
    cascade = provider.access_token_storage.revoke_grant_tokens
    cascade.side_effect = [RuntimeError(), None]
    assert (await provider.revoke(post(data))).status == 503
    store.revoke_chain.assert_not_awaited()
    assert (await provider.revoke(post(data))).status == 200
    cascade.assert_awaited_with(7, "spa")
    store.revoke_chain.assert_awaited_once_with("opaque")


async def test_redis_revocation_is_scoped_to_user_and_client(provider):
    url = os.environ.get("OAUTH_TEST_REDIS_URL")
    if not url:
        pytest.skip("Set OAUTH_TEST_REDIS_URL to an isolated test Redis")
    access = provider.access_token_storage = AccessTokenStorage(url)
    refresh = provider.refresh_token_storage = RefreshTokenStorage(url)
    uid = secrets.randbelow(2**30)
    tokens = []
    try:
        for user, name in [(uid, "app"), (uid, "app"), (uid, "other"), (uid + 1, "app")]:
            rt = OauthRefreshToken(
                user_id=user,
                client=provider.client_storage._clients[name],
                refresh_token=secrets.token_urlsafe(48),
                scope="default",
            )
            rec = OauthAccessTokenRecord(
                user_id=user, client_id=name, expires_at=datetime.now() + timedelta(seconds=90)
            )
            await refresh.save_token(rt)
            await access.save_grant_token(rec)
            tokens.append((rt.refresh_token, str(rec.jti)))
        token = tokens[0][0]
        for _ in range(2):
            assert (await provider.revoke(post(credentials(token=token, token_type_hint="access_token")))).status == 200
        for index, (rt, jti) in enumerate(tokens):
            assert (await refresh.get_token(rt)).revoked is (index < 2)
            assert await access.is_revoked(jti) is (index < 2)
            if index < 2:
                assert await access.redis.ttl(access.revoked_prefix + jti) > 90
    finally:
        await access.redis.aclose()
        await refresh.redis.aclose()


@pytest.mark.parametrize("endpoint", ["token_request", "introspect", "revoke", "device_authorization"])
async def test_duplicate_form_fields_rejected(provider, endpoint):
    data = URL("/?client_id=app&client_id=app&token=token").query
    response = await getattr(provider, endpoint)(post(data))
    assert json.loads(response.body)["error"] == "invalid_request"


async def test_authorize_validates_target_before_redirecting(provider):
    query = {"client_id": "spa", "state": "a+b c", "response_type": "code"}
    request = make_mocked_request("GET", "/authorize?client_id=spa&client_id=spa")
    assert (await provider.authorize(request)).status == 400
    for extra, error in [
        ({}, "invalid_request"),
        ({"response_type": "token"}, "unsupported_response_type"),
        ({"scope": "admin"}, "invalid_scope"),
        ({"code_challenge": "bad", "code_challenge_method": "plain"}, "invalid_request"),
    ]:
        response = await provider.authorize(post({**query, **extra}))
        assert response.status == 302
        assert dict(URL(response.headers["Location"]).query) == {"version": "1", "state": "a+b c", "error": error}
    response = await provider.authorize(post({**query, "redirect_uri": "https://other.test/"}))
    assert response.status == 400
    assert "Location" not in response.headers
    reviews = {}

    async def store(key, payload, ttl):
        reviews[key] = payload

    async def take(key):
        return reviews.pop(key, None)

    user = MagicMock(user_id=7)
    provider._flow_store = MagicMock(set=store, getdel=take)
    provider.check_session = AsyncMock(return_value={"user_id": 7})
    provider._decode_session_user = MagicMock(return_value=user)
    provider._resolve_resource_owner = AsyncMock(return_value=user)
    provider._session_auth_context = AsyncMock(return_value={})
    provider._parser = MagicMock(view=AsyncMock(return_value=web.Response(text="consent")))
    session = MagicMock(session_id="sid-1")

    def browser(data, method="POST"):
        request = post(data) if method == "POST" else MagicMock(method="GET", query=data, content_type=FORM)
        request.get = lambda key, default=None: session if key == "session" else default
        return request

    reviewed = {**query, "redirect_uri": CALLBACK, "code_challenge": "A" * 43, "code_challenge_method": "S256"}
    assert (await provider.consent(browser(reviewed, "GET"))).status == 200
    handle = provider._parser.view.await_args.kwargs["params"]["approval_handle"]
    for extra in ({}, {"approval_handle": handle, "state": "altered"}):
        response = await provider.consent(browser({**reviewed, "action": "approve", **extra}))
        assert response.status == 400
        assert "Location" not in response.headers
    provider.code_storage.save_code.assert_not_awaited()

    assert (await provider.consent(browser(reviewed, "GET"))).status == 200
    with pytest.raises(web.HTTPFound) as denied:
        await provider.consent(browser({**query, "action": "deny"}))
    assert dict(URL(denied.value.location).query) == {"version": "1", "state": "a+b c", "error": "access_denied"}
    response = await provider.consent(browser({**query, "action": "deny", "redirect_uri": "https://other.test/"}))
    assert response.status == 400
    assert "Location" not in response.headers


async def test_can_only_omit_redirect_if_originally_omitted(provider):
    code = OauthAuthorizationCode(
        client=provider.client_storage._clients["app"],
        user_id=7,
        redirect_uri=CALLBACK,
        code="one",
        scope="default",
        state="xyz",
    )
    provider.code_storage.get_code.return_value = code
    response = await provider.token_request(post(credentials(grant_type="authorization_code", code="one")))
    assert json.loads(response.body)["error"] == "invalid_grant"
    provider.code_storage.mark_used.assert_not_awaited()


async def test_device_secret_required_before_poll(provider):
    for endpoint in (provider.token_request, provider.device_authorization):
        response = await endpoint(
            post({"client_id": "app", "grant_type": backend.DEVICE_CODE_GRANT, "device_code": "x"})
        )
        assert json.loads(response.body)["error"] == "invalid_client"
    provider.device_code_storage.get_by_device_code.assert_not_awaited()
    provider.device_code_storage.save.assert_not_awaited()


async def test_dcr_defaults_and_preexisting_clients(provider, monkeypatch):
    metadata = {"redirect_uris": [CALLBACK]}
    assert dcr.validate_registration(metadata, "open", []).grant_types == ["authorization_code"]
    for grants in ([], ["client_credentials"]):
        with pytest.raises(dcr.DCRError):
            dcr.validate_registration({**metadata, "grant_types": grants}, "open", [])
    monkeypatch.setattr(backend, "OAUTH_DCR_ALLOWED_SCOPES", ["default"])
    client = provider.client_storage._clients["app"]
    client.registration_source = "dcr"
    client.default_scopes = ["default", "admin"]
    assert provider._validate_scopes(client, ["admin"]).status == 400
    assert not provider._client_allows_grant(client, "client_credentials")
    client.allowed_grant_types = []
    assert not provider._client_allows_grant(client, "refresh_token")


async def test_signed_user_token_obeys_auth_handler_baseline(provider, monkeypatch):
    class Reports(ScopeRequiredMixin, web.View):
        method_scopes = {"POST": ("write",)}

    assert Reports.scope_requirement("GET") is None
    auth = AuthHandler.__new__(AuthHandler)
    auth._idp = provider._idp
    auth.logger = MagicMock()
    auth.verify_exceptions = AsyncMock(return_value=False)
    auth._user_enabled = auth._oauth_generation_ok = AsyncMock(return_value=True)
    auth._token_is_revoked = auth._device_token_revoked = AsyncMock(return_value=False)
    auth.get_session_user = AsyncMock(return_value=MagicMock())
    monkeypatch.setattr(
        "navigator_auth.auth.get_session", AsyncMock(return_value={"user_id": 7, "scopes": ["default"]})
    )
    monkeypatch.setattr("navigator_auth.conf.OAUTH_UNDECLARED_HANDLER_SCOPES", ["default"])
    token = provider._idp.create_token({"user_id": 7, "client_id": "spa", "scope": "profile"}, audience="user")[0]
    request = make_mocked_request("GET", "/reports", headers={"Authorization": f"{auth._idp.scheme} {token}"})
    handler = AsyncMock()
    with pytest.raises(web.HTTPForbidden) as denied:
        await auth._auth_middleware(request, handler)
    assert "insufficient_scope" in denied.value.headers["WWW-Authenticate"]
    handler.assert_not_awaited()


async def test_public_refresh_rotates_with_global_rotation_disabled(provider, monkeypatch):
    monkeypatch.setattr(backend, "OAUTH_REFRESH_ROTATION", False)
    client = provider.client_storage._clients["spa"]
    refresh = OauthRefreshToken(client=client, user_id=7, refresh_token="opaque", scope="default")
    provider.refresh_token_storage.get_token.return_value = refresh
    provider._token_session_claims = AsyncMock(return_value={})
    provider._gate_permits = AsyncMock(return_value=True)
    data = {"client_id": "spa", "refresh_token": "opaque", "grant_type": "refresh_token"}
    response = await provider.token_request(post(data))
    assert response.status == 200
    assert json.loads(response.body)["refresh_token"] != "opaque"
    provider.refresh_token_storage.revoke_token.assert_awaited_once_with("opaque", "rotated")
    client.allowed_grant_types = ["authorization_code"]
    assert json.loads((await provider.token_request(post(data))).body)["error"] == "unauthorized_client"


async def test_metadata_and_registration_follow_policy(provider, monkeypatch):
    monkeypatch.setattr(backend, "OAUTH_ALLOW_PUBLIC_CLIENTS", False)
    monkeypatch.setattr(backend, "OAUTH_DCR_POLICY", "open")
    monkeypatch.setattr(backend, "OAUTH_DCR_ALLOWED_SCOPES", ["default"])
    provider._check_dcr_rate_limit = AsyncMock(return_value=True)
    document = provider._build_metadata_documents("https://issuer.test")["as"]
    for endpoint in ("token", "revocation"):
        assert "none" not in document[f"{endpoint}_endpoint_auth_methods_supported"]
    request = MagicMock()
    request.json = AsyncMock(return_value={"redirect_uris": [CALLBACK], "scope": "admin"})
    response = await provider.register(request)
    assert json.loads(response.body)["error"] == "invalid_client_metadata"
    request.json.return_value["scope"] = "default"
    response = await provider.register(request)
    assert response.status == 201
    assert response.headers["Cache-Control"] == "no-store"
    assert json.loads(response.body)["grant_types"] == ["authorization_code"]


async def test_single_implicit_redirect_survives_exchange(provider):
    client = provider.client_storage._clients["app"]
    code = OauthAuthorizationCode(
        client=client,
        user_id=7,
        redirect_uri=CALLBACK,
        redirect_uri_supplied=False,
        code="two",
        scope="default",
        state="xyz",
    )
    provider.code_storage.get_code.return_value = code
    provider._resolve_resource_owner = AsyncMock(return_value={"user_id": 7})
    provider._token_session_claims = AsyncMock(return_value={})
    response = await provider.token_request(post(credentials(grant_type="authorization_code", code="two")))
    assert response.status == 200
    client.redirect_uris.append("https://example.test/other")
    assert provider._registered_redirect(client, None) is None
