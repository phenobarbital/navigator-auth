"""Resource-server introspection of foreign tokens (FEAT-142, RFC 7662 authorization policy)."""

import json

import pytest

from navigator_auth.backends.oauth2.backend import Oauth2Provider, _introspection_registry
from navigator_auth.exceptions import ConfigError

RESOURCE = "https://mcp.example.com/"
ENTRY = {"client_uid": "rs_client", "tenant_id": 1, "resource": RESOURCE}


def test_resource_registration():
    """Validate the empty policy and every invalid registry rule."""
    assert _introspection_registry("[]") == {}
    assert _introspection_registry(json.dumps([ENTRY])) == {"rs_client": (1, RESOURCE)}
    assert _introspection_registry([ENTRY]) == {"rs_client": (1, RESOURCE)}

    with pytest.raises(ConfigError, match=r"invalid JSON"):
        _introspection_registry("{not json")
    with pytest.raises(ConfigError, match=r"value must be a list"):
        _introspection_registry("{}")
    with pytest.raises(ConfigError, match=r"entry must contain exactly"):
        _introspection_registry(
            [{"client_uid": "rs_client", "tenant_id": 1, "resource": RESOURCE, "extra": "secret"}]
        )
    with pytest.raises(ConfigError, match=r"entry must contain exactly"):
        _introspection_registry([{"client_uid": "rs_client", "tenant_id": 1}])
    with pytest.raises(ConfigError, match=r"client_uid"):
        _introspection_registry([{**ENTRY, "client_uid": ""}])
    with pytest.raises(ConfigError, match=r"tenant_id"):
        _introspection_registry([{**ENTRY, "tenant_id": 0}])
    with pytest.raises(ConfigError, match=r"tenant_id"):
        _introspection_registry([{**ENTRY, "tenant_id": -1}])
    with pytest.raises(ConfigError, match=r"tenant_id"):
        _introspection_registry([{**ENTRY, "tenant_id": True}])
    with pytest.raises(ConfigError, match=r"tenant_id"):
        _introspection_registry([{**ENTRY, "tenant_id": "1"}])
    with pytest.raises(ConfigError, match=r"resource"):
        _introspection_registry([{**ENTRY, "resource": "http://mcp.example.com/"}])
    with pytest.raises(ConfigError, match=r"resource"):
        _introspection_registry([{**ENTRY, "resource": "https://user@mcp.example.com/"}])
    with pytest.raises(ConfigError, match=r"resource") as query_error:
        _introspection_registry([{**ENTRY, "resource": "https://mcp.example.com/?token=secret"}])
    assert "secret" not in str(query_error.value)
    with pytest.raises(ConfigError, match=r"resource"):
        _introspection_registry([{**ENTRY, "resource": "https://mcp.example.com/#fragment"}])
    with pytest.raises(ConfigError, match=r"resource"):
        _introspection_registry([{**ENTRY, "resource": "https://mcp.example.com/*"}])
    with pytest.raises(ConfigError, match=r"duplicate client_uid"):
        _introspection_registry([ENTRY, {**ENTRY, "resource": "https://other.example.com/"}])
    with pytest.raises(ConfigError, match=r"duplicate tenant/resource"):
        _introspection_registry([ENTRY, {**ENTRY, "client_uid": "other_client"}])

    assert _introspection_registry([{**ENTRY, "resource": "https://mcp.example.com"}]) == {
        "rs_client": (1, "https://mcp.example.com")
    }


def test_provider_exposes_resource_registry(monkeypatch):
    """Provider construction validates and exposes the parsed registry."""
    monkeypatch.setattr(
        "navigator_auth.backends.oauth2.backend.OAUTH_INTROSPECTION_RESOURCES",
        [ENTRY],
    )

    provider = Oauth2Provider(user_model=object())

    assert provider._introspection_resources == {"rs_client": (1, RESOURCE)}
