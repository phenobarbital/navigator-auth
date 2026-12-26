"""Client authentication, grant, scope and state policy of the OAuth2 provider.

Regression tests for a token endpoint that issued ``client_credentials``
tokens to any client without a stored secret (an empty presented secret
matched an empty stored one), ignored ``allowed_grant_types`` and accepted
any requested scope.

Covers RFC 6749 §2.1 (client types), §2.3/§3.2.1 (client authentication),
§3.3 (scope), §4.4 (client credentials), §5.2 (errors) and §10.12 (state).
"""
import base64
import json
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from navigator_auth.backends.oauth2 import dcr
from navigator_auth.backends.oauth2.backend import DEVICE_CODE_GRANT, Oauth2Provider
from navigator_auth.backends.oauth2.client_backend import MemoryClientStorage
from navigator_auth.backends.oauth2.models import OAuthClient

BACKEND = "navigator_auth.backends.oauth2.backend"
SECRET = "s3cr3t-value"


def _client(client_id: str, **overrides) -> OAuthClient:
    """Build a confidential client allowed to use ``client_credentials``."""
    values = {
        "client_id": client_id,
        "client_name": client_id,
        "client_secret": SECRET,
        "client_type": "confidential",
        "redirect_uris": ["https://app.example.com/callback"],
        "default_scopes": ["default", "read"],
        "allowed_grant_types": ["client_credentials"],
    }
    values.update(overrides)
    return OAuthClient(**values)


@pytest.fixture
def minted():
    """Claims of the last token the provider signed."""
    return {}


@pytest.fixture
def provider(minted):
    """A provider over in-memory clients, with a recording token signer."""
    prov = Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
    prov.client_storage = MemoryClientStorage()

    def create_token(data, expiration=None, audience=None):
        minted.clear()
        minted.update(data, aud=audience)
        return ("TOKEN", None, time.time() + 3600, "Bearer")

    prov._idp.create_token = create_token
    for client in (
        _client("service"),
        _client("public_spa", client_secret=None, client_type="public", allowed_grant_types=["authorization_code"]),
        _client("public_cc", client_secret=None, client_type="public"),
        _client("no_secret", client_secret=None),
        _client("blank_secret", client_secret=""),
        _client("code_only", allowed_grant_types=["authorization_code"]),
        _client("legacy_grants", allowed_grant_types=[]),
        _client("no_scopes", default_scopes=[]),
        _client("odd_type", client_secret=None, client_type="Public "),
    ):
        prov.client_storage._clients[client.client_id] = client
    return prov


async def _token(prov, payload, headers=None):
    """POST ``payload`` to the token endpoint; return (status, body, response)."""
    request = MagicMock()
    request.method = "POST"
    request.headers = {"Content-Type": "application/x-www-form-urlencoded", **(headers or {})}
    prov.get_payload = AsyncMock(return_value=dict(payload))
    response = await prov.token_request(request)
    return response.status, json.loads(response.body), response


def _cc(client_id, **extra):
    return {"grant_type": "client_credentials", "client_id": client_id, **extra}


# ---------------------------------------------------------------------------
# Empty secrets
# ---------------------------------------------------------------------------


class TestEmptySecretNeverAuthenticates:
    @pytest.mark.parametrize("stored", ["", None])
    @pytest.mark.parametrize("payload", [{}, {"client_secret": ""}, {"client_secret": None}])
    def test_empty_stored_secret_matches_nothing(self, stored, payload):
        assert Oauth2Provider._secret_matches(stored, payload) is False

    def test_stored_secret_still_matches(self):
        assert Oauth2Provider._secret_matches(SECRET, {"client_secret": SECRET}) is True
        assert Oauth2Provider._secret_matches(SECRET, {"client_secret": "other"}) is False
        assert Oauth2Provider._secret_matches(SECRET, {}) is False

    @pytest.mark.asyncio
    @pytest.mark.parametrize("client_id", ["no_secret", "blank_secret"])
    @pytest.mark.parametrize("extra", [{}, {"client_secret": ""}])
    async def test_confidential_client_without_secret_gets_no_token(self, provider, minted, client_id, extra):
        status, body, _ = await _token(provider, _cc(client_id, **extra))
        assert status == 400
        assert body["error"] == "invalid_client"
        assert not minted

    @pytest.mark.parametrize("grant", ["authorization_code", "refresh_token"])
    def test_other_grants_reject_a_confidential_client_without_secret(self, provider, grant):
        client = _client("x", client_secret=None, allowed_grant_types=[grant])
        rejected = provider._authenticate_client(client, {"client_id": "x"}, MagicMock())
        assert rejected is not None
        assert json.loads(rejected.body)["error"] == "invalid_client"


# ---------------------------------------------------------------------------
# Client type and client_credentials
# ---------------------------------------------------------------------------


class TestClientCredentialsNeedsAConfidentialClient:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("client_id", ["public_spa", "public_cc", "odd_type"])
    async def test_public_client_is_refused(self, provider, minted, client_id):
        """Knowing a public client_id must never be enough for a token."""
        status, body, _ = await _token(provider, _cc(client_id))
        assert status == 400
        assert body["error"] == "unauthorized_client"
        assert not minted

    @pytest.mark.asyncio
    @pytest.mark.parametrize("extra", [{}, {"client_secret": "wrong"}])
    async def test_missing_or_wrong_secret_is_invalid_client(self, provider, minted, extra):
        status, body, _ = await _token(provider, _cc("service", **extra))
        assert status == 400
        assert body["error"] == "invalid_client"
        assert not minted

    @pytest.mark.asyncio
    async def test_basic_auth_failure_is_401_with_challenge(self, provider):
        """RFC 6749 §5.2: 401 + WWW-Authenticate when the header was used."""
        basic = base64.b64encode(b"service:wrong").decode()
        status, body, response = await _token(
            provider, {"grant_type": "client_credentials"}, headers={"Authorization": f"Basic {basic}"}
        )
        assert status == 401
        assert body["error"] == "invalid_client"
        assert response.headers["WWW-Authenticate"].startswith("Basic")

    @pytest.mark.asyncio
    async def test_valid_secret_mints_an_app_token(self, provider, minted):
        status, body, _ = await _token(provider, _cc("service", client_secret=SECRET))
        assert status == 200
        assert body["scope"] == "default read"
        assert minted["client_id"] == "service"
        assert minted["aud"] == "app"

    @pytest.mark.asyncio
    async def test_valid_secret_through_basic_auth(self, provider, minted):
        basic = base64.b64encode(f"service:{SECRET}".encode()).decode()
        status, _, _ = await _token(
            provider, {"grant_type": "client_credentials"}, headers={"Authorization": f"Basic {basic}"}
        )
        assert status == 200
        assert minted["client_id"] == "service"

    def test_client_type_is_normalised_and_fails_closed(self):
        assert Oauth2Provider._is_public_client(_client("a", client_type="public")) is True
        assert Oauth2Provider._is_public_client(_client("a", client_type=" PUBLIC ")) is True
        for other in ("confidential", "", "web", "native"):
            assert Oauth2Provider._is_public_client(_client("a", client_type=other)) is False


# ---------------------------------------------------------------------------
# Grant types
# ---------------------------------------------------------------------------


class TestGrantTypesAreEnforced:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("client_id", ["code_only", "legacy_grants"])
    async def test_client_credentials_must_be_registered(self, provider, minted, client_id):
        status, body, _ = await _token(provider, _cc(client_id, client_secret=SECRET))
        assert status == 400
        assert body["error"] == "unauthorized_client"
        assert not minted

    def test_unregistered_grants_default_to_the_code_flow(self):
        legacy = _client("a", allowed_grant_types=[])
        assert Oauth2Provider._client_allows_grant(legacy, "authorization_code") is True
        assert Oauth2Provider._client_allows_grant(legacy, "refresh_token") is True
        assert Oauth2Provider._client_allows_grant(legacy, "client_credentials") is False
        assert Oauth2Provider._client_allows_grant(legacy, DEVICE_CODE_GRANT) is False

    def test_registered_grants_are_exact(self):
        client = _client("a", allowed_grant_types=["client_credentials"])
        assert Oauth2Provider._client_allows_grant(client, "client_credentials") is True
        assert Oauth2Provider._client_allows_grant(client, "authorization_code") is False

    def test_authorize_refuses_a_client_without_the_code_grant(self, provider):
        client = _client("a", allowed_grant_types=["client_credentials"])
        rejected = provider._validate_client_grant(client, "https://app.example.com/callback", "default")
        assert json.loads(rejected.body)["error"] == "unauthorized_client"

    @pytest.mark.asyncio
    async def test_device_authorization_needs_the_device_grant(self, provider):
        provider.get_payload = AsyncMock(return_value={"client_id": "code_only", "scope": "default"})
        response = await provider.device_authorization(MagicMock())
        assert response.status == 400
        assert json.loads(response.body)["error"] == "unauthorized_client"


# ---------------------------------------------------------------------------
# Scopes
# ---------------------------------------------------------------------------


class TestScopesAreNeverArbitrary:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("scope", ["admin", "default admin", "anything:goes"])
    async def test_scope_outside_the_client_is_invalid_scope(self, provider, minted, scope):
        status, body, _ = await _token(provider, _cc("service", client_secret=SECRET, scope=scope))
        assert status == 400
        assert body["error"] == "invalid_scope"
        assert not minted

    @pytest.mark.asyncio
    async def test_scope_can_be_narrowed(self, provider, minted):
        status, body, _ = await _token(provider, _cc("service", client_secret=SECRET, scope="read"))
        assert status == 200
        assert body["scope"] == "read"
        assert minted["scope"] == "read"

    @pytest.mark.asyncio
    async def test_client_without_scopes_cannot_request_one(self, provider, minted):
        status, body, _ = await _token(provider, _cc("no_scopes", client_secret=SECRET, scope="read"))
        assert status == 400
        assert body["error"] == "invalid_scope"
        assert not minted

    def test_client_without_scopes_only_gets_default(self, provider):
        client = _client("a", default_scopes=[])
        assert provider._validate_scopes(client, ["default"]) is None
        assert provider._validate_scopes(client, []) is None
        assert provider._validate_scopes(client, ["profile"]) is not None

    def test_registered_scope_unknown_to_the_registry_is_refused(self, provider):
        client = _client("a", default_scopes=["default", "made:up"])
        with patch(f"{BACKEND}.OAUTH_SCOPES", ["default", "read"]):
            assert provider._validate_scopes(client, ["default"]) is None
            rejected = provider._validate_scopes(client, ["made:up"])
        assert json.loads(rejected.body)["error"] == "invalid_scope"


# ---------------------------------------------------------------------------
# state
# ---------------------------------------------------------------------------


class TestAuthorizationRequestState:
    @pytest.mark.parametrize("state", ["bad\nstate", "tab\tstate", "ñandú", "nul\x00"])
    def test_non_printable_state_is_invalid_request(self, provider, state):
        rejected = provider._validate_state({"state": state, "code_challenge": "c"})
        assert json.loads(rejected.body)["error"] == "invalid_request"

    @pytest.mark.parametrize("state", ["xyz", "a b~c!", "eyJhIjoxfQ.sig-_="])
    def test_printable_state_is_accepted(self, provider, state):
        assert provider._validate_state({"state": state}) is None

    def test_state_is_required_without_pkce(self, provider):
        rejected = provider._validate_state({})
        assert json.loads(rejected.body)["error"] == "invalid_request"

    def test_pkce_makes_state_optional(self, provider):
        assert provider._validate_state({"code_challenge": "challenge"}) is None

    def test_requirement_can_be_switched_off(self, provider):
        with patch(f"{BACKEND}.OAUTH_REQUIRE_STATE", False):
            assert provider._validate_state({}) is None


# ---------------------------------------------------------------------------
# Dynamic client registration
# ---------------------------------------------------------------------------


class TestRegistrationClientType:
    def test_public_client_cannot_register_client_credentials(self):
        with pytest.raises(dcr.DCRError) as excinfo:
            dcr.validate_registration(
                {
                    "redirect_uris": ["https://app.example.com/callback"],
                    "grant_types": ["client_credentials"],
                    "token_endpoint_auth_method": "none",
                },
                policy="open",
                allowlist=[],
            )
        assert excinfo.value.error == "invalid_client_metadata"
