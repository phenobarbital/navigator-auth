"""Scope enforcement for requests authenticated by an OAuth2 access token.

An access token is a delegated credential. Before this module existed, any
valid token made a request "authenticated" and so reached every handler that
asked for nothing more. These tests cover the pieces that close that:
``navigator_auth.scopes`` (decorator, mixin, baseline), the request-local
scopes of the bearer context, and the ``OAUTH_ALLOW_PUBLIC_CLIENTS`` switch.
"""
import json
import time
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request

from navigator_auth import conf, scopes
from navigator_auth.abac.context import bearer_context_from_claims, effective_userinfo
from navigator_auth.abac.decorators import scope_required
from navigator_auth.backends.oauth2 import backend as oauth2_backend
from navigator_auth.backends.oauth2 import dcr
from navigator_auth.backends.oauth2.backend import DEVICE_CODE_GRANT, Oauth2Provider
from navigator_auth.backends.oauth2.client_backend import MemoryClientStorage
from navigator_auth.backends.oauth2.models import OAuthClient
from navigator_auth.scopes import (
    ScopeRequiredMixin,
    ScopeRequirement,
    declared_scopes,
    enforce_baseline,
    enforce_scopes,
    has_scopes,
    request_token_scopes,
    requires_scopes,
    scope_exempt,
    scopes_from_claims,
)

OAUTH_CLAIMS = {"user_id": 7, "client_id": "app-1", "jti": "j-1", "client_type": "confidential"}


def _request(claims=None, method="GET", path="/thing"):
    """A request authenticated by a token with ``claims`` (None: session cookie)."""
    request = make_mocked_request(method, path, app=web.Application())
    request["authenticated"] = True
    if claims is None:
        request[conf.AUTH_MECHANISM_KEY] = conf.AUTH_MECHANISM_COOKIE
    else:
        request[conf.AUTH_MECHANISM_KEY] = conf.AUTH_MECHANISM_BEARER
        request[conf.AUTH_BEARER_CONTEXT_KEY] = bearer_context_from_claims(claims)
    return request


def _token(scope, **extra):
    return {**OAUTH_CLAIMS, "scope": scope, **extra}


# ---------------------------------------------------------------------------
# Reading the scopes of a token
# ---------------------------------------------------------------------------


class TestScopesFromClaims:
    def test_first_party_token_has_no_scopes(self):
        assert scopes_from_claims({"user_id": 7, "jti": "j", "username": "alice"}) is None
        assert scopes_from_claims({}) is None
        assert scopes_from_claims(None) is None

    def test_scope_string_and_scopes_list(self):
        assert scopes_from_claims({"scope": "default read"}) == ("default", "read")
        assert scopes_from_claims({"scopes": ["a", "b"]}) == ("a", "b")
        assert scopes_from_claims({"scope": ""}) == ()

    def test_oauth_token_without_scope_claim_is_empty_not_unrestricted(self):
        assert scopes_from_claims({"client_id": "app-1", "jti": "j-1", "user_id": 7}) == ()

    def test_malformed_scope_claim_grants_nothing(self):
        assert scopes_from_claims({"scope": 42}) == ()

    def test_bearer_context_carries_scopes_and_client(self):
        context = bearer_context_from_claims(_token("default read", client_type="Public"))
        assert context["scopes"] == ("default", "read")
        assert context["client_id"] == "app-1"
        assert context["client_type"] == "public"

    def test_request_token_scopes(self):
        assert request_token_scopes(_request()) is None
        assert request_token_scopes(_request({"user_id": 7, "jti": "j"})) is None
        assert request_token_scopes(_request(_token("default read"))) == frozenset({"default", "read"})
        assert request_token_scopes(_request(_token(""))) == frozenset()


class TestTokenScopesBeatTheSession:
    def test_token_scopes_replace_session_scopes(self):
        """The session is shared by every token of the identity; it must not lend scopes."""
        request = _request(_token("profile"))
        effective = effective_userinfo(request, {"username": "alice", "scopes": ["admin", "default"]})
        assert effective["scopes"] == ["profile"]

    def test_token_scopes_are_added_when_the_session_has_none(self):
        effective = effective_userinfo(_request(_token("default read")), {"username": "alice"})
        assert effective["scopes"] == ["default", "read"]

    def test_first_party_bearer_keeps_what_the_session_says(self):
        request = _request({"user_id": 7, "jti": "j"})
        assert effective_userinfo(request, {"scopes": ["items:read"]})["scopes"] == ["items:read"]


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


class TestHasAndEnforce:
    def test_all_scopes_are_needed_by_default(self):
        request = _request(_token("default read"))
        assert has_scopes(request, "read") is True
        assert has_scopes(request, "read", "write") is False
        assert has_scopes(request, "read", "write", any_of=True) is True

    def test_first_party_request(self):
        assert has_scopes(_request(), "admin") is True
        assert has_scopes(_request(), "admin", first_party=False) is False

    def test_enforce_raises_rfc6750_insufficient_scope(self):
        with pytest.raises(web.HTTPForbidden) as error:
            enforce_scopes(_request(_token("default")), "write", "read")
        assert error.value.reason == "insufficient_scope"
        challenge = error.value.headers["WWW-Authenticate"]
        assert 'error="insufficient_scope"' in challenge
        assert 'scope="read write"' in challenge

    def test_enforce_passes(self):
        enforce_scopes(_request(_token("default write")), "write")
        enforce_scopes(_request(), "write")

    def test_requirement_without_scopes_accepts_any_token(self):
        assert ScopeRequirement().satisfied_by([]) is True


# ---------------------------------------------------------------------------
# Decorator
# ---------------------------------------------------------------------------


class TestRequiresScopesDecorator:
    @pytest.mark.asyncio
    async def test_function_handler(self):
        @requires_scopes("reports:read")
        async def handler(request):
            return web.Response(text="ok")

        assert (await handler(_request(_token("default reports:read")))).text == "ok"
        assert (await handler(_request())).text == "ok"
        with pytest.raises(web.HTTPForbidden):
            await handler(_request(_token("default")))

    @pytest.mark.asyncio
    async def test_scoped_token_only(self):
        @requires_scopes("reports:read", first_party=False)
        async def handler(request):
            return web.Response(text="ok")

        with pytest.raises(web.HTTPForbidden):
            await handler(_request())
        assert (await handler(_request(_token("reports:read")))).text == "ok"

    @pytest.mark.asyncio
    async def test_any_of(self):
        @requires_scopes("read", "admin", any_of=True)
        async def handler(request):
            return web.Response(text="ok")

        assert (await handler(_request(_token("admin")))).text == "ok"
        with pytest.raises(web.HTTPForbidden):
            await handler(_request(_token("default")))

    @pytest.mark.asyncio
    async def test_view_method(self):
        class Reports(web.View):
            @requires_scopes("reports:write")
            async def post(self):
                return web.Response(text="written")

        assert (await Reports(_request(_token("reports:write"), "POST")).post()).text == "written"
        with pytest.raises(web.HTTPForbidden):
            await Reports(_request(_token("reports:read"), "POST")).post()

    @pytest.mark.asyncio
    async def test_view_class(self):
        @requires_scopes("reports:read")
        class Reports(web.View):
            async def get(self):
                return web.Response(text="ok")

        with pytest.raises(web.HTTPForbidden):
            await Reports(_request(_token("default"))).get()
        assert (await Reports(_request(_token("reports:read"))).get()).text == "ok"

    @pytest.mark.asyncio
    async def test_options_is_not_checked(self):
        @requires_scopes("reports:read")
        async def handler(request):
            return web.Response(text="ok")

        assert (await handler(_request(_token(""), "OPTIONS"))).text == "ok"


# ---------------------------------------------------------------------------
# Mixin
# ---------------------------------------------------------------------------


class _Reports(ScopeRequiredMixin, web.View):
    required_scopes = ("reports:read",)
    method_scopes = {"post": ("reports:write",), "DELETE": ("admin",)}

    async def get(self):
        return web.Response(text="read")

    async def post(self):
        return web.Response(text="written")

    async def delete(self):
        return web.Response(text="deleted")


class TestScopeRequiredMixin:
    @pytest.mark.asyncio
    async def test_class_scopes_apply_to_every_method(self):
        assert (await _Reports(_request(_token("reports:read")))).text == "read"
        with pytest.raises(web.HTTPForbidden):
            await _Reports(_request(_token("default")))

    @pytest.mark.asyncio
    async def test_method_scopes_replace_class_scopes(self):
        assert (await _Reports(_request(_token("reports:write"), "POST"))).text == "written"
        with pytest.raises(web.HTTPForbidden):
            await _Reports(_request(_token("reports:read"), "POST"))
        with pytest.raises(web.HTTPForbidden):
            await _Reports(_request(_token("reports:read reports:write"), "DELETE"))
        assert (await _Reports(_request(_token("admin"), "DELETE"))).text == "deleted"

    @pytest.mark.asyncio
    async def test_first_party_session(self):
        assert (await _Reports(_request())).text == "read"

        class TokenOnly(_Reports):
            scopes_first_party = False

        with pytest.raises(web.HTTPForbidden):
            await TokenOnly(_request())

    def test_requirement_lookup(self):
        assert _Reports.scope_requirement("GET").scopes == frozenset({"reports:read"})
        assert _Reports.scope_requirement("post").scopes == frozenset({"reports:write"})

        class Plain(ScopeRequiredMixin, web.View):
            pass

        assert Plain.scope_requirement("GET") is None


# ---------------------------------------------------------------------------
# What a handler declares
# ---------------------------------------------------------------------------


class TestDeclaredScopes:
    def test_undeclared_handler(self):
        async def handler(request):
            return web.Response()

        class Plain(web.View):
            async def get(self):
                return web.Response()

        assert declared_scopes(handler, "GET") is None
        assert declared_scopes(Plain, "GET") is None
        assert declared_scopes(None, "GET") is None

    def test_decorated_function_and_outer_wrappers(self):
        from functools import wraps

        @requires_scopes("a")
        async def handler(request):
            return web.Response()

        @wraps(handler)
        async def outer(request):
            return await handler(request)

        assert declared_scopes(handler, "GET").scopes == frozenset({"a"})
        assert declared_scopes(outer, "GET").scopes == frozenset({"a"})

    def test_view_method_and_mixin(self):
        class Mixed(web.View):
            @requires_scopes("w")
            async def post(self):
                return web.Response()

            async def get(self):
                return web.Response()

        assert declared_scopes(Mixed, "POST").scopes == frozenset({"w"})
        assert declared_scopes(Mixed, "GET") is None
        assert declared_scopes(_Reports, "DELETE").scopes == frozenset({"admin"})

    def test_legacy_scope_required_counts_as_declared(self):
        @scope_required("items:read")
        async def handler(request):
            return web.Response()

        requirement = declared_scopes(handler, "GET")
        assert requirement.scopes == frozenset({"items:read"})
        assert requirement.first_party is False

    def test_exempt_handler(self):
        @scope_exempt
        async def handler(request):
            return web.Response()

        assert declared_scopes(handler, "GET") == ScopeRequirement()
        assert declared_scopes(Oauth2Provider.userinfo, "GET") == ScopeRequirement()


# ---------------------------------------------------------------------------
# Baseline applied by the authentication layer
# ---------------------------------------------------------------------------


async def _plain(request):
    return web.Response(text="plain")


@requires_scopes("reports:read")
async def _declared(request):
    return web.Response(text="declared")


class TestBaseline:
    def test_first_party_is_untouched(self):
        enforce_baseline(_request(), _plain)
        enforce_baseline(_request({"user_id": 7, "jti": "j"}), _plain)

    def test_token_without_the_baseline_scope_is_refused(self):
        """Authenticated is not enough: a profile-only token must not reach the API."""
        with pytest.raises(web.HTTPForbidden) as error:
            enforce_baseline(_request(_token("profile email")), _plain)
        assert error.value.reason == "insufficient_scope"
        assert 'scope="default"' in error.value.headers["WWW-Authenticate"]

    def test_token_with_the_baseline_scope_passes(self):
        enforce_baseline(_request(_token("default profile")), _plain)

    def test_declared_handler_is_left_to_its_own_check(self):
        enforce_baseline(_request(_token("reports:read")), _declared)
        enforce_baseline(_request(_token("reports:read")), _Reports)

    def test_baseline_can_be_changed_or_switched_off(self, monkeypatch):
        monkeypatch.setattr(conf, "OAUTH_UNDECLARED_HANDLER_SCOPES", ["api"])
        with pytest.raises(web.HTTPForbidden):
            enforce_baseline(_request(_token("default")), _plain)
        enforce_baseline(_request(_token("api")), _plain)
        monkeypatch.setattr(conf, "OAUTH_UNDECLARED_HANDLER_SCOPES", [])
        enforce_baseline(_request(_token("profile")), _plain)

    def test_public_client_tokens_can_be_switched_off(self, monkeypatch):
        public = _request(_token("default", client_type="public"))
        enforce_baseline(public, _plain)
        monkeypatch.setattr(conf, "OAUTH_ALLOW_PUBLIC_CLIENTS", False)
        with pytest.raises(web.HTTPUnauthorized) as error:
            enforce_baseline(public, _plain)
        assert 'error="invalid_token"' in error.value.headers["WWW-Authenticate"]
        with pytest.raises(web.HTTPUnauthorized):
            enforce_baseline(public, _declared)
        enforce_baseline(_request(_token("default")), _plain)

    @pytest.mark.asyncio
    async def test_resolves_the_route_handler_of_a_real_request(self):
        """Through a real router: the baseline looks at the matched handler."""

        @web.middleware
        async def authenticate(request, handler):
            scope = request.headers.get("X-Test-Scope")
            if scope is not None:
                request[conf.AUTH_BEARER_CONTEXT_KEY] = bearer_context_from_claims(_token(scope))
            enforce_baseline(request)
            return await handler(request)

        app = web.Application(middlewares=[authenticate])
        app.router.add_get("/plain", _plain)
        app.router.add_get("/declared", _declared)
        app.router.add_view("/reports", _Reports)
        async with TestClient(TestServer(app)) as client:

            async def status(path, scope=None, method="GET"):
                headers = {} if scope is None else {"X-Test-Scope": scope}
                async with client.request(method, path, headers=headers) as response:
                    return response.status

            assert await status("/plain") == 200
            assert await status("/plain", "profile") == 403
            assert await status("/plain", "default") == 200
            assert await status("/declared", "default") == 403
            assert await status("/declared", "reports:read") == 200
            assert await status("/reports", "reports:read") == 200
            assert await status("/reports", "default", "POST") == 403
            assert await status("/reports", "reports:write", "POST") == 200


# ---------------------------------------------------------------------------
# OAUTH_ALLOW_PUBLIC_CLIENTS on the authorization server
# ---------------------------------------------------------------------------


def _client(client_id, **overrides):
    values = {
        "client_id": client_id,
        "client_name": client_id,
        "client_secret": None,
        "client_type": "public",
        "redirect_uris": ["https://app.example.com/callback"],
        "default_scopes": ["default", "read"],
        "allowed_grant_types": ["authorization_code", "refresh_token", DEVICE_CODE_GRANT],
    }
    values.update(overrides)
    return OAuthClient(**values)


@pytest.fixture
def provider():
    prov = Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
    prov.client_storage = MemoryClientStorage()
    for client in (
        _client("spa"),
        _client("service", client_secret="s3cr3t", client_type="confidential", allowed_grant_types=["client_credentials"]),
    ):
        prov.client_storage._clients[client.client_id] = client
    return prov


class TestPublicClientsSwitch:
    def test_public_clients_are_allowed_by_default(self, provider):
        assert provider._public_client_refused(_client("spa")) is None
        assert provider._validate_client_grant(_client("spa"), "https://app.example.com/callback", "default") is None

    def test_authorize_refuses_a_public_client(self, provider, monkeypatch):
        monkeypatch.setattr(oauth2_backend, "OAUTH_ALLOW_PUBLIC_CLIENTS", False)
        rejected = provider._validate_client_grant(_client("spa"), "https://app.example.com/callback", "default")
        assert json.loads(rejected.body)["error"] == "unauthorized_client"
        confidential = _client("web", client_secret="x", client_type="confidential")
        assert provider._validate_client_grant(confidential, "https://app.example.com/callback", "default") is None

    @pytest.mark.asyncio
    async def test_refresh_refuses_a_public_client(self, provider, monkeypatch):
        monkeypatch.setattr(oauth2_backend, "OAUTH_ALLOW_PUBLIC_CLIENTS", False)
        provider.refresh_token_storage = MagicMock()
        provider.refresh_token_storage.get_token = AsyncMock()
        response = await provider._handle_refresh_token({"client_id": "spa", "refresh_token": "rt"}, MagicMock())
        assert json.loads(response.body)["error"] == "unauthorized_client"
        provider.refresh_token_storage.get_token.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_device_authorization_refuses_a_public_client(self, provider, monkeypatch):
        monkeypatch.setattr(oauth2_backend, "OAUTH_ALLOW_PUBLIC_CLIENTS", False)
        provider.get_payload = AsyncMock(return_value={"client_id": "spa", "scope": "default"})
        response = await provider.device_authorization(MagicMock())
        assert json.loads(response.body)["error"] == "unauthorized_client"

    def test_registration_refuses_a_public_client(self):
        body = {"redirect_uris": ["https://app.example.com/callback"], "token_endpoint_auth_method": "none"}
        assert dcr.validate_registration(body, "open", []).token_endpoint_auth_method == "none"
        with pytest.raises(dcr.DCRError) as error:
            dcr.validate_registration(body, "open", [], allow_public=False)
        assert error.value.error == "invalid_client_metadata"

    @pytest.mark.asyncio
    async def test_tokens_carry_the_client_type(self, provider):
        minted = {}

        def create_token(data, expiration=None, audience=None):
            minted.update(data)
            return ("TOKEN", None, time.time() + 3600, "Bearer")

        provider._idp.create_token = create_token
        request = MagicMock()
        request.method = "POST"
        request.headers = {"Content-Type": "application/x-www-form-urlencoded"}
        provider.get_payload = AsyncMock(
            return_value={"grant_type": "client_credentials", "client_id": "service", "client_secret": "s3cr3t"}
        )
        response = await provider.token_request(request)
        assert response.status == 200
        assert minted["client_type"] == "confidential"
        assert provider._client_type_claim(_client("spa")) == "public"
