"""Outbound OAuth2 descriptor and transport helper tests (FEAT-142)."""

import pytest

from navigator_auth.oauth2 import (
    OAuth2ClientError,
    OAuth2ProviderDescriptor,
    _json_path,
    _normalize_token,
    _post_form,
    _token_form,
)

VALID = {
    "provider_id": "acme-tools",
    "display_name": "Acme",
    "authorization_url": "https://idp.example.com/authorize",
    "token_url": "https://idp.example.com/token",
    "default_scopes": ["read"],
}


def test_outbound_descriptor():
    """Strict mapping refuses secrets and invalid descriptor configuration."""
    descriptor = OAuth2ProviderDescriptor.model_validate(VALID)
    assert descriptor.pkce == "required"
    assert descriptor.default_scopes == ("read",)

    with pytest.raises(ValueError) as excinfo:
        OAuth2ProviderDescriptor.model_validate({**VALID, "client_secret": "s3cret-value"})
    assert "s3cret-value" not in str(excinfo.value)

    for invalid in (
        {"unknown_value": "not-allowed"},
        {"authorization_url": "http://idp.example.com/authorize"},
        {"authorization_url": "https://user@idp.example.com/authorize"},
        {"authorization_url": "https://idp.example.com/authorize#fragment"},
        {"provider_id": "   "},
        {"default_scopes": []},
        {"extra_authorize_params": {"state": "override"}},
        {"client_type": "public", "pkce": "none"},
        {"revoke_url": "http://idp.example.com/revoke"},
        {"device_authorization_url": "https://user@idp.example.com/device"},
        {
            "identity_probe": {
                "url": "https://idp.example.com/probe#fragment",
                "account_id_path": "id",
            }
        },
    ):
        with pytest.raises(ValueError):
            OAuth2ProviderDescriptor.model_validate({**VALID, **invalid})

    with pytest.raises(ValueError):
        descriptor.provider_id = "other"


def test_token_form_matches_external_auth_exchange_shape():
    """Authorization-code forms retain the exact existing ExternalAuth keys."""
    form = _token_form(
        "authorization_code",
        client_id="client-id",
        client_secret=None,
        code="code",
        redirect_uri="https://app.example.com/callback",
        ignored=None,
    )

    assert form == {
        "grant_type": "authorization_code",
        "code": "code",
        "redirect_uri": "https://app.example.com/callback",
        "client_id": "client-id",
        "client_secret": None,
    }
    assert "client_secret" not in _token_form(
        "refresh_token",
        client_id="client-id",
        client_secret=None,
        include_secret=False,
        refresh_token="refresh",
    )


def test_json_path_handles_list_indexes_and_missing_values():
    """The donor JSON-path behavior accepts non-negative list indexes only."""
    document = {"a": [{"b": 1}]}

    assert _json_path(document, "a.0.b") == 1
    assert _json_path(document, "a.-1.b") is None
    assert _json_path(document, "a.one.b") is None
    assert _json_path(document, None) is None


def test_normalize_token_rejects_unusable_responses_and_preserves_refresh_token():
    """Token validation precedes normalization and keeps unrotated refresh tokens."""
    for payload in (
        {},
        {"access_token": ""},
        {"access_token": 1},
        {"access_token": "access", "token_type": "MAC"},
    ):
        with pytest.raises(OAuth2ClientError) as excinfo:
            _normalize_token(payload)
        assert excinfo.value.code == "invalid_response"

    token = _normalize_token(
        {"access_token": "access", "token_type": "bearer"},
        previous_refresh_token="previous-refresh",
    )
    assert token.refresh_token == "previous-refresh"
    assert token.token_type == "bearer"


def test_oauth2_client_error_has_stable_attributes():
    """Supported error codes retain their caller-visible retryability."""
    error = OAuth2ClientError("temporary", retryable=True)

    assert error.code == "temporary"
    assert error.retryable is True
    with pytest.raises(ValueError):
        OAuth2ClientError("unknown")


class _Response:
    """Minimal asynchronous response fixture for transport helper tests."""

    def __init__(self, status, payload=None, error=None):
        self.status = status
        self._payload = payload
        self._error = error

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, traceback):
        return False

    async def json(self):
        if self._error is not None:
            raise self._error
        return self._payload


class _Session:
    """Minimal asynchronous session fixture that records outbound arguments."""

    def __init__(self, response):
        self.response = response
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.response


@pytest.mark.asyncio
async def test_post_form_enforces_transport_and_body_contract():
    """Token transport disables redirects and classifies unusable response bodies."""
    session = _Session(_Response(200, {"access_token": "access"}))

    assert await _post_form(session, "https://idp.example.com/token", {"code": "code"}) == (
        200,
        {"access_token": "access"},
    )
    _, kwargs = session.calls[0]
    assert kwargs["allow_redirects"] is False
    assert kwargs["headers"] == {"Accept": "application/json"}

    with pytest.raises(OAuth2ClientError) as excinfo:
        await _post_form(_Session(_Response(200, ["not-an-object"])), "https://idp.example.com/token", {})
    assert excinfo.value.code == "invalid_response"

    with pytest.raises(OAuth2ClientError) as excinfo:
        await _post_form(
            _Session(_Response(503, error=ValueError("invalid JSON"))),
            "https://idp.example.com/token",
            {},
        )
    assert excinfo.value.code == "temporary"
    assert excinfo.value.retryable is True
