"""Resource credential marker and configuration contracts."""

import pytest

from navigator_auth import conf
from navigator_auth.decorators import (
    AllowBasicAPIKeysMixin,
    AllowEntraBearerMixin,
    allow_apikeys,
    allow_basic_apikeys,
    allow_entra_bearer,
)
from navigator_auth.exceptions import ConfigError

TENANT = "11111111-1111-1111-1111-111111111111"
SECOND_TENANT = "22222222-2222-2222-2222-222222222222"
V2_AUDIENCE = "33333333-3333-3333-3333-333333333333"


def test_markers_set_attributes():
    """Each marker form returns its target and sets only its own attribute."""
    markers = (
        (allow_apikeys, "__allow_apikeys__"),
        (allow_basic_apikeys, "__allow_basic_apikeys__"),
        (allow_entra_bearer, "__allow_entra_bearer__"),
    )
    marker_attributes = {attribute for _, attribute in markers}

    def assert_only_marker(target, expected_attribute):
        assert getattr(target, expected_attribute) is True
        for attribute in marker_attributes - {expected_attribute}:
            assert not hasattr(target, attribute)

    for decorator, attribute in markers:
        for marker in (decorator, decorator()):

            async def handler(request):
                return request

            class View:
                pass

            class MethodView:
                async def get(self):
                    return None

            assert marker(handler) is handler
            assert_only_marker(handler, attribute)
            assert marker(View) is View
            assert_only_marker(View, attribute)
            method = MethodView.get
            assert marker(method) is method
            assert_only_marker(MethodView.get, attribute)

    class BasicView(AllowBasicAPIKeysMixin):
        pass

    class EntraView(AllowEntraBearerMixin):
        pass

    assert_only_marker(BasicView, "__allow_basic_apikeys__")
    assert_only_marker(EntraView, "__allow_entra_bearer__")


def test_resource_settings(monkeypatch):
    """Resource settings reject unsafe combinations without disclosing values."""
    assert conf.AUTH_MECHANISM_ENTRA == "entra"
    assert conf.ENTRA_RESOURCE_AUDIENCES == []
    assert conf.ENTRA_RESOURCE_AUDIENCES_V1 == []
    assert conf.ENTRA_RESOURCE_AUDIENCES_V2 == []
    assert conf.JWKS_CACHE_TTL == 3600
    assert conf.JWKS_KID_REFRESH_MIN_SECONDS == 60
    assert conf.APIKEY_ROTATION_GRACE_HOURS == 168
    assert conf._validate_resource_settings([], ["common"], "x", []) == ([], [])

    def assert_invalid(args, setting, offending_value=None):
        with pytest.raises(ConfigError) as error:
            conf._validate_resource_settings(*args)
        message = str(error.value)
        assert setting in message
        if offending_value:
            assert offending_value not in message

    for tenant in ("common", "organizations", "consumers", "example.com"):
        assert_invalid(
            (["api://app"], [tenant], "user_impersonation", []),
            "ENTRA_RESOURCE_TENANTS",
            tenant,
        )
    assert_invalid(
        (["api://app"], [], "user_impersonation", []),
        "ENTRA_RESOURCE_TENANTS",
    )
    assert_invalid(
        (["api://app"], [TENANT, SECOND_TENANT], "user_impersonation", []),
        "ENTRA_RESOURCE_TENANTS",
        SECOND_TENANT,
    )
    assert_invalid(
        (["api://app"], [TENANT], "user_impersonation", ["not-a-guid"]),
        "ENTRA_RESOURCE_CLIENT_IDS",
        "not-a-guid",
    )
    for audience in ("not-an-audience", "1api://app", "api://", "api://bad audience"):
        assert_invalid(
            ([audience], [TENANT], "user_impersonation", []),
            "ENTRA_RESOURCE_AUDIENCES",
            audience,
        )
    assert_invalid(
        (["api://app"], [TENANT], "", []),
        "ENTRA_RESOURCE_SCOPE",
    )
    assert_invalid(
        (["api://app"], [TENANT], "scope extra", []),
        "ENTRA_RESOURCE_SCOPE",
        "scope extra",
    )

    assert conf._validate_resource_settings(
        ["api://app", V2_AUDIENCE],
        [TENANT],
        "user_impersonation",
        [SECOND_TENANT],
    ) == (["api://app"], [V2_AUDIENCE])

    # A real raw value: config.getint() would swallow these and return the fallback.
    for bad in ("private-invalid-value", "1.5", "0h"):
        monkeypatch.setattr(conf.config, "get", lambda name, fallback=None, bad=bad: bad)
        with pytest.raises(ConfigError) as non_integer:
            conf._resource_int_setting("JWKS_CACHE_TTL", 3600, minimum=1)
        assert "JWKS_CACHE_TTL" in str(non_integer.value)
        assert bad not in str(non_integer.value)

    monkeypatch.setattr(conf.config, "get", lambda name, fallback=None: " ")
    assert conf._resource_int_setting("JWKS_CACHE_TTL", 3600, minimum=1) == 3600

    monkeypatch.setattr(conf.config, "get", lambda name, fallback=None: "0")
    with pytest.raises(ConfigError, match="JWKS_KID_REFRESH_MIN_SECONDS"):
        conf._resource_int_setting("JWKS_KID_REFRESH_MIN_SECONDS", 60, minimum=1)

    monkeypatch.setattr(conf.config, "get", lambda name, fallback=None: "721")
    with pytest.raises(ConfigError, match="APIKEY_ROTATION_GRACE_HOURS"):
        conf._resource_int_setting("APIKEY_ROTATION_GRACE_HOURS", 168, minimum=0, maximum=720)
