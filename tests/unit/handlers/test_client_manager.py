"""Tenant client model and ClientManager."""

from uuid import UUID, uuid4

import pytest

from navigator_auth.conf import AUTH_TENANT_CLIENT_MODEL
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
