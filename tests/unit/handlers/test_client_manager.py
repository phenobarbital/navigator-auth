"""Tenant client model and ClientManager."""

from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID, uuid4

import pytest
from aiohttp import hdrs, web

from navigator_auth.abac.required_policies import REQUIRED_POLICIES_KEY
from navigator_auth.conf import AUTH_TENANT_CLIENT_MODEL, AUTH_EXCLUDE_METHODS_KEY
from navigator_auth.handlers.clients import ClientManager, _CLIENT_ID, _FILTER_VALUE
from navigator_auth.handlers.handler import ModelHandler
from navigator_auth.models import Client, TenantClient


class TestTenantClientModel:
    @pytest.mark.parametrize("uid", ["client_7_abc", uuid4()], ids=["str", "uuid"])
    def test_tenant_client_model(self, uid):
        assert TenantClient(client_name="Acme Corp", client_uid=uid).client_uid == uid

    def test_tenant_client_generated_client_uid(self):
        """client_uid is generated when not provided."""
        tc = TenantClient(client_name="Test Corp")
        assert isinstance(tc.client_uid, str)
        assert len(tc.client_uid) > 0

    def test_tenant_client_client_from_client_name(self):
        """client is filled from client_name when missing."""
        tc = TenantClient(client_name="Test Corp")
        assert tc.client == "test-corp"

    def test_tenant_client_client_slug_from_client(self):
        """client_slug is filled from client when missing."""
        tc = TenantClient(client_name="Test Corp")
        assert tc.client_slug == "test-corp"

    def test_tenant_client_keeps_given_values(self):
        """Given values are kept when provided."""
        uid = uuid4()
        tc = TenantClient(
            client_name="Test Corp",
            client_uid=uid,
            client="custom-client",
            client_slug="custom-slug",
        )
        assert tc.client_uid == uid
        assert tc.client == "custom-client"
        assert tc.client_slug == "custom-slug"

    def test_tenant_client_default_client_type(self):
        """client_type defaults to 'public'."""
        tc = TenantClient(client_name="Test Corp")
        assert tc.client_type == "public"

    def test_tenant_client_default_is_active(self):
        """is_active defaults to True."""
        tc = TenantClient(client_name="Test Corp")
        assert tc.is_active is True

    def test_tenant_client_default_registration_source(self):
        """registration_source defaults to 'static'."""
        tc = TenantClient(client_name="Test Corp")
        assert tc.registration_source == "static"

    def test_tenant_client_default_enforce_access_gate(self):
        """enforce_access_gate defaults to False."""
        tc = TenantClient(client_name="Test Corp")
        assert tc.enforce_access_gate is False

    def test_tenant_client_default_auth_backends(self):
        """auth_backends defaults to empty list."""
        tc = TenantClient(client_name="Test Corp")
        assert tc.auth_backends == []

    def test_tenant_client_default_attributes(self):
        """attributes defaults to empty dict."""
        tc = TenantClient(client_name="Test Corp")
        assert tc.attributes == {}

    def test_tenant_client_default_slideshow(self):
        """slideshow defaults to empty list."""
        tc = TenantClient(client_name="Test Corp")
        assert tc.slideshow == []

    def test_tenant_client_default_branding(self):
        """branding defaults to empty dict."""
        tc = TenantClient(client_name="Test Corp")
        assert tc.branding == {}

    def test_tenant_client_default_redirect_uris(self):
        """redirect_uris defaults to empty list."""
        tc = TenantClient(client_name="Test Corp")
        assert tc.redirect_uris == []

    def test_tenant_client_default_default_scopes(self):
        """default_scopes defaults to empty list."""
        tc = TenantClient(client_name="Test Corp")
        assert tc.default_scopes == []

    def test_tenant_client_default_allowed_grant_types(self):
        """allowed_grant_types defaults to empty list."""
        tc = TenantClient(client_name="Test Corp")
        assert tc.allowed_grant_types == []

    def test_tenant_client_branding_not_in_client_get_columns(self):
        """branding is not in Client.get_columns() — bounded by AC4."""
        assert "branding" not in Client.get_columns()


class TestClientManager:
    """Handler tests for ClientManager — bounded by AC5–AC12."""

    def test_configuration(self):
        """configure() on a bare web.Application: exclusion {GET} and required policy."""
        app = web.Application()
        ClientManager.configure(app, "/api/v1/clients")
        # Check method-limited exclusion was registered
        assert app[AUTH_EXCLUDE_METHODS_KEY]["/api/v1/clients"] == {"GET"}
        # Check policy was declared
        assert "clients_admin_access" in app[REQUIRED_POLICIES_KEY]

    def test_class_attributes(self):
        """ClientManager has the expected class attributes."""
        assert ClientManager.pk == "client_id"
        assert ClientManager.action_object == "client"
        assert ClientManager.owner_column is None
        assert ClientManager.policy_name == "clients_admin_access"
        assert "client:read" in ClientManager.superuser_actions
        assert "client:create" in ClientManager.superuser_actions
        assert "client:update" in ClientManager.superuser_actions
        assert "client_secret" in ClientManager.credential_columns
        assert "client_id" in ClientManager.public_columns
        assert "client_name" in ClientManager.public_columns
        assert "subdomain_prefix" in ClientManager.public_filters
        assert "client_slug" in ClientManager.public_filters

    def test_public_projection_model_row(self):
        """redact_rows projects model rows to public_columns."""
        from navigator_auth.handlers.redaction import redact_rows

        tc = TenantClient(client_name="Test Corp", client_id=1, client_secret="secret123")
        result = redact_rows(tc, ClientManager.public_columns)
        assert "client_secret" not in result
        assert "client_name" in result
        assert result["client_name"] == "Test Corp"
        assert result["client_id"] == 1

    def test_public_projection_dict_row(self):
        """redact_rows projects dict rows to public_columns."""
        from navigator_auth.handlers.redaction import redact_rows

        row = {"client_id": 1, "client_name": "Test", "client_secret": "secret", "subdomain_prefix": "test"}
        result = redact_rows(row, ClientManager.public_columns)
        assert "client_secret" not in result
        assert "client_name" in result
        assert result["subdomain_prefix"] == "test"

    def test_public_projection_with_fields(self):
        """redact_rows respects fields parameter."""
        from navigator_auth.handlers.redaction import redact_rows

        tc = TenantClient(client_name="Test Corp", client_id=1, subdomain_prefix="test")
        # Request only specific fields
        result = redact_rows(tc, ClientManager.public_columns, fields=["client_name", "subdomain_prefix"])
        assert set(result.keys()) == {"client_name", "subdomain_prefix"}
        assert "client_id" not in result

    def test_public_projection_fields_excludes_non_public(self):
        """fields cannot expose non-public columns."""
        from navigator_auth.handlers.redaction import redact_rows

        tc = TenantClient(client_name="Test", client_secret="secret")
        result = redact_rows(tc, ClientManager.public_columns, fields=["client_secret"])
        # client_secret is not in public_columns, so it should be excluded
        assert "client_secret" not in result
        assert result == {}

    def test_filter_value_regex(self):
        """_FILTER_VALUE accepts valid filter values."""
        assert _FILTER_VALUE.fullmatch("abc123")
        assert _FILTER_VALUE.fullmatch("test-client")
        assert _FILTER_VALUE.fullmatch("test_client")
        assert _FILTER_VALUE.fullmatch("test.client")
        assert _FILTER_VALUE.fullmatch("a" * 254)

    def test_filter_value_regex_rejects_invalid(self):
        """_FILTER_VALUE rejects invalid filter values."""
        assert not _FILTER_VALUE.fullmatch("")  # empty
        assert not _FILTER_VALUE.fullmatch("a" * 255)  # too long
        assert not _FILTER_VALUE.fullmatch("test client")  # space
        assert not _FILTER_VALUE.fullmatch("test/client")  # slash
        assert not _FILTER_VALUE.fullmatch("test\\client")  # backslash
        assert not _FILTER_VALUE.fullmatch("test@client")  # special char

    def test_client_id_regex(self):
        """_CLIENT_ID accepts valid IDs."""
        assert _CLIENT_ID.fullmatch("123")
        assert _CLIENT_ID.fullmatch("0")
        assert _CLIENT_ID.fullmatch("999999")

    def test_client_id_regex_rejects_invalid(self):
        """_CLIENT_ID rejects invalid IDs."""
        assert not _CLIENT_ID.fullmatch("")
        assert not _CLIENT_ID.fullmatch("abc")
        assert not _CLIENT_ID.fullmatch("12a")
        assert not _CLIENT_ID.fullmatch("1.2")
        assert not _CLIENT_ID.fullmatch("1/2")
        assert not _CLIENT_ID.fullmatch(" 1")

    def _make_view(self, args=None, qp=None, fields=None):
        """Build a bare ClientManager instance with mocked request."""
        view = object.__new__(ClientManager)
        view._request = MagicMock()
        view._request.path = "/api/v1/clients"
        view._request.method = "GET"
        view._request.app = web.Application()
        view._request.get = {"authenticated": True}.get
        view.get_args = MagicMock(return_value=args or {})
        view.error = MagicMock(side_effect=web.HTTPBadRequest)
        # Mock parent's get_parameters result
        view._parent_params = [args or {}, None, qp or {}, fields]
        return view

    def test_get_parameters_validates_id(self):
        """get_parameters validates id format."""
        view = self._make_view(args={"id": "123"}, qp={})
        # Patch super().get_parameters to return controlled values
        with patch.object(ModelHandler, "get_parameters", return_value=[{"id": "123"}, None, {}, None]):
            result = view.get_parameters()
        assert result[0]["id"] == "123"

    def test_get_parameters_rejects_invalid_id(self):
        """get_parameters raises 400 for invalid id."""
        view = self._make_view(args={"id": "abc"}, qp={})
        with patch.object(ModelHandler, "get_parameters", return_value=[{"id": "abc"}, None, {}, None]):
            with pytest.raises(web.HTTPBadRequest):
                view.get_parameters()

    def test_get_parameters_rejects_id_with_slash(self):
        """get_parameters raises 400 for id containing slash."""
        view = self._make_view(args={"id": "1/branding"}, qp={})
        with patch.object(ModelHandler, "get_parameters", return_value=[{"id": "1/branding"}, None, {}, None]):
            with pytest.raises(web.HTTPBadRequest):
                view.get_parameters()

    def test_get_parameters_drops_empty_id(self):
        """get_parameters drops empty id from args."""
        view = self._make_view(args={"id": ""}, qp={})
        with patch.object(ModelHandler, "get_parameters", return_value=[{"id": ""}, None, {}, None]):
            result = view.get_parameters()
        assert "id" not in result[0]

    def test_get_parameters_filters_unknown_qp(self):
        """get_parameters filters out unknown query parameters."""
        view = self._make_view(args={}, qp={"subdomain_prefix": "test", "unknown": "value"})
        with patch.object(
            ModelHandler,
            "get_parameters",
            return_value=[{}, None, {"subdomain_prefix": "test", "unknown": "value"}, None],
        ):
            result = view.get_parameters()
        assert "subdomain_prefix" in result[2]
        assert "unknown" not in result[2]

    def test_get_parameters_validates_filter_value(self):
        """get_parameters raises 400 for invalid filter value."""
        view = self._make_view(args={}, qp={"subdomain_prefix": "test value"})
        with patch.object(
            ModelHandler, "get_parameters", return_value=[{}, None, {"subdomain_prefix": "test value"}, None]
        ):
            with pytest.raises(web.HTTPBadRequest):
                view.get_parameters()

    def test_get_parameters_accepts_valid_filter_value(self):
        """get_parameters accepts valid filter values."""
        view = self._make_view(args={}, qp={"client_slug": "test-client"})
        with patch.object(
            ModelHandler, "get_parameters", return_value=[{}, None, {"client_slug": "test-client"}, None]
        ):
            result = view.get_parameters()
        assert result[2]["client_slug"] == "test-client"

    @pytest.mark.asyncio
    async def test_pre_get_collection_is_public(self):
        """_pre_get for collection (no id) returns True without auth."""
        view = self._make_view(args={})
        view.acting_user = AsyncMock()
        result = await view._pre_get()
        assert result is True
        view.acting_user.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_pre_get_by_id_requires_auth(self):
        """_pre_get with id requires authenticated user."""
        view = self._make_view(args={"id": "123"})
        view.acting_user = AsyncMock(return_value=(1, False))
        result = await view._pre_get()
        assert result is True
        view.acting_user.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_pre_get_meta_requires_superuser(self):
        """_pre_get with :meta uses superuser rule."""
        from navigator_auth.handlers.guard_hooks import GuardedModelViewHooks

        view = self._make_view(args={"meta": ":meta"})
        with patch.object(GuardedModelViewHooks, "_pre_get", new=AsyncMock(return_value=True)) as super_pre_get:
            result = await view._pre_get()
        assert result is True
        super_pre_get.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_delete_raises_method_not_allowed(self):
        """delete raises HTTPMethodNotAllowed."""
        view = self._make_view()
        with pytest.raises(web.HTTPMethodNotAllowed) as exc_info:
            await view.delete()
        assert exc_info.value.method == hdrs.METH_DELETE

    @pytest.mark.asyncio
    async def test_patch_created_by_raises_not_set(self):
        """_patch_created_by raises NotSet."""
        from navigator.views.model import NotSet

        view = self._make_view()
        with pytest.raises(NotSet):
            await view._patch_created_by("value", None)

    def test_privileged_columns_include_oauth2(self):
        """privileged_columns includes OAuth2 columns that should not be writable."""
        assert "client_id" in ClientManager.privileged_columns
        assert "client_uid" in ClientManager.privileged_columns
        assert "client_secret" in ClientManager.privileged_columns
        assert "user_id" in ClientManager.privileged_columns
        assert "created_at" in ClientManager.privileged_columns
        assert "created_by" in ClientManager.privileged_columns

    def test_writable_by_admin_columns(self):
        """writable_by_admin includes expected columns."""
        assert "client_name" in ClientManager.writable_by_admin
        assert "description" in ClientManager.writable_by_admin
        assert "client_slug" in ClientManager.writable_by_admin
        assert "subdomain_prefix" in ClientManager.writable_by_admin
        assert "is_active" in ClientManager.writable_by_admin
        assert "auth_backends" in ClientManager.writable_by_admin
        assert "attributes" in ClientManager.writable_by_admin
        assert "branding" in ClientManager.writable_by_admin
        assert "slideshow" in ClientManager.writable_by_admin
        assert "client_logo_uri" in ClientManager.writable_by_admin
        assert "policy_uri" in ClientManager.writable_by_admin

    def test_creatable_by_admin_includes_client(self):
        """creatable_by_admin includes writable plus 'client'."""
        assert ClientManager.creatable_by_admin == ClientManager.writable_by_admin | {"client"}

    @pytest.mark.asyncio
    async def test_model_response_redacts_rows(self):
        """_model_response redacts rows to public columns."""
        view = self._make_view()
        view.json_response = MagicMock(return_value=web.Response())
        tc = TenantClient(client_name="Test", client_id=1, client_secret="secret")
        await view._model_response(tc)
        call_args = view.json_response.call_args
        result = call_args[0][0]
        assert "client_secret" not in result
        assert "client_name" in result

    @pytest.mark.asyncio
    async def test_model_response_empty_uses_base(self):
        """_model_response with empty response uses base behavior."""
        view = self._make_view()
        with patch.object(ModelHandler, "_model_response", new=AsyncMock(return_value=web.Response())) as base_response:
            result = await view._model_response(None)
        base_response.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_put_response_redacts(self):
        """_put_response redacts result before base response."""
        view = self._make_view()
        tc = TenantClient(client_name="Test", client_id=1, client_secret="secret")
        with patch.object(ModelHandler, "_put_response", new=AsyncMock(return_value=web.Response())) as base_response:
            await view._put_response(tc)
        call_args = base_response.call_args
        result = call_args[0][0]
        # Result should be redacted (dict with only public columns)
        assert isinstance(result, dict)
        assert "client_secret" not in result

    @pytest.mark.asyncio
    async def test_post_response_redacts(self):
        """_post_response redacts result before base response."""
        view = self._make_view()
        tc = TenantClient(client_name="Test", client_id=1, client_secret="secret")
        with patch.object(ModelHandler, "_post_response", new=AsyncMock(return_value=web.Response())) as base_response:
            await view._post_response(tc)
        call_args = base_response.call_args
        result = call_args[0][0]
        assert isinstance(result, dict)
        assert "client_secret" not in result

    @pytest.mark.asyncio
    async def test_patch_response_redacts(self):
        """_patch_response redacts result before base response."""
        view = self._make_view()
        tc = TenantClient(client_name="Test", client_id=1, client_secret="secret")
        with patch.object(ModelHandler, "_patch_response", new=AsyncMock(return_value=web.Response())) as base_response:
            await view._patch_response(tc)
        call_args = base_response.call_args
        result = call_args[0][0]
        assert isinstance(result, dict)
        assert "client_secret" not in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize("column", ["id", "client_id", "client_uid", "client_secret", "redirect_uris", "user_id"])
    @pytest.mark.parametrize("hook", ["_pre_put", "_pre_post", "_pre_patch"])
    async def test_write_envelope(self, hook, column):
        """A superuser allowed by the policy still gets 403 for a column outside the envelope."""
        view = self._make_view()
        view.error = MagicMock(side_effect=web.HTTPForbidden)
        view.acting_user = AsyncMock(return_value=(1, True))
        view.audit_decision = AsyncMock()
        view.json_data = AsyncMock(return_value={"client_name": "Acme", column: "x"})
        view.query_parameters = MagicMock(return_value={})
        allow = AsyncMock(return_value=(True, "allowed", None))
        with patch("navigator_auth.handlers.guards.policy_allows", new=allow):
            with pytest.raises(web.HTTPForbidden):
                await getattr(view, hook)()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("hook", ["_pre_put", "_pre_post", "_pre_patch"])
    async def test_write_envelope_allows_public_write(self, hook):
        """The same write without a refused column passes the pre-hook."""
        view = self._make_view()
        view.acting_user = AsyncMock(return_value=(1, True))
        view.audit_decision = AsyncMock()
        view.json_data = AsyncMock(return_value={"client_name": "Acme", "branding": {}})
        view.query_parameters = MagicMock(return_value={})
        allow = AsyncMock(return_value=(True, "allowed", None))
        with patch("navigator_auth.handlers.guards.policy_allows", new=allow):
            assert await getattr(view, hook)() is True
