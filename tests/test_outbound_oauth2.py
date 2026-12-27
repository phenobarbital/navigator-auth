"""Outbound OAuth2 descriptor and transport helper tests (FEAT-142)."""

import asyncio
from urllib.parse import parse_qs, urlsplit

import pytest

from navigator_auth.oauth2 import (
    OAuth2ClientError,
    OAuth2ProviderDescriptor,
    StandardOAuth2Manager,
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


class _FlowStore:
    """In-memory equivalent of the single-use flow-store operations."""

    def __init__(self):
        self.records = {}

    async def set(self, key, payload, ttl):
        self.records[key] = dict(payload)

    async def getdel(self, key):
        record = self.records.pop(key, None)
        await asyncio.sleep(0)
        return record


class _ManagerResponse:
    """Async response double for token and identity-probe calls."""

    def __init__(self, status, payload):
        self.status = status
        self.payload = payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, traceback):
        return False

    async def json(self):
        return self.payload


class _ManagerSession:
    """Recording session double that exercises both manager network legs."""

    def __init__(self, token_payload=None, probe_payload=None):
        self.token_payload = token_payload or {"access_token": "access-secret", "scope": "read"}
        self.probe_payload = probe_payload or {
            "id": "external-account",
            "name": "Alice",
            "email": "alice@example.com",
        }
        self.post_calls = []
        self.get_calls = []

    def post(self, url, **kwargs):
        self.post_calls.append((url, kwargs))
        return _ManagerResponse(200, self.token_payload)

    def get(self, url, **kwargs):
        self.get_calls.append((url, kwargs))
        return _ManagerResponse(200, self.probe_payload)


class _ManagerStore:
    """Grant-store double retaining the exact token and metadata passed to it."""

    def __init__(self, fail=False):
        self.fail = fail
        self.saved = []

    async def save_delegated_grant(self, user_id, provider, token, *, metadata):
        if self.fail:
            raise RuntimeError("database is unavailable")
        self.saved.append((user_id, provider, token, dict(metadata)))
        return object()

    def masked(self, identity):
        return {
            "provider_user_id": "external-account",
            "scopes": ["read"],
            "expires_at": None,
        }


def _manager(*, client_type="public", session=None, store=None):
    descriptor = OAuth2ProviderDescriptor.model_validate(
        {
            **VALID,
            "client_type": client_type,
            "identity_probe": {
                "url": "https://idp.example.com/me",
                "account_id_path": "id",
                "display_name_path": "name",
                "email_path": "email",
            },
            "extra_authorize_params": {"prompt": "consent"},
        }
    )
    return StandardOAuth2Manager(
        descriptor,
        client_id="client-id",
        client_secret=None if client_type == "public" else "client-secret",
        redirect_uri="https://app.example.com/callback",
        session=session or _ManagerSession(),
        flows=_FlowStore(),
        store=store or _ManagerStore(),
    )


@pytest.mark.asyncio
async def test_outbound_code_binding(caplog):
    """Authorization-code callbacks enforce ownership, binding, PKCE and one-use state."""
    session = _ManagerSession()
    store = _ManagerStore()
    manager = _manager(session=session, store=store)

    url, state = await manager.create_authorization_url(
        user_id=41,
        binding="browser-secret",
        scopes=["read"],
        resource="https://resource.example.com/api",
    )
    query = parse_qs(urlsplit(url).query)
    assert query["code_challenge_method"] == ["S256"]
    assert query["resource"] == ["https://resource.example.com/api"]
    assert query["prompt"] == ["consent"]

    second_url, second_state = await manager.create_authorization_url(user_id=41, binding="browser-secret", scopes=[])
    assert parse_qs(urlsplit(second_url).query, keep_blank_values=True)["scope"] == [""]
    assert manager._flows.records[f"oauth2out:code:{state}"]["scopes"] == ["read"]
    assert manager._flows.records[f"oauth2out:code:{second_state}"]["scopes"] == []

    result = await manager.handle_callback(user_id=41, binding="browser-secret", state=state, code="authorization-code")
    assert result == {
        "provider": "acme-tools",
        "account_id": "external-account",
        "display_name": "Alice",
        "email": "alice@example.com",
        "scopes": ["read"],
        "expires_at": None,
    }
    form = session.post_calls[0][1]["data"]
    assert "client_secret" not in form
    assert form["resource"] == "https://resource.example.com/api"
    assert form["code_verifier"]
    assert len(store.saved) == 1

    with pytest.raises(OAuth2ClientError) as excinfo:
        await manager.handle_callback(user_id=41, binding="browser-secret", state=state, code="authorization-code")
    assert excinfo.value.code == "invalid_state"
    assert len(session.post_calls) == 1
    assert "authorization-code" not in str(excinfo.value)

    for wrong_user, wrong_binding in ((42, "browser-secret"), (41, "other-browser")):
        _, bad_state = await manager.create_authorization_url(user_id=41, binding="browser-secret", scopes=["read"])
        with pytest.raises(OAuth2ClientError) as excinfo:
            await manager.handle_callback(
                user_id=wrong_user,
                binding=wrong_binding,
                state=bad_state,
                code="unused-code",
            )
        assert excinfo.value.code == "invalid_state"
    with pytest.raises(OAuth2ClientError) as excinfo:
        await manager.handle_callback(user_id=41, binding="browser-secret", state="unknown", code="unused")
    assert excinfo.value.code == "invalid_state"

    _, expired_state = await manager.create_authorization_url(user_id=41, binding="browser-secret")
    manager._flows.records.pop(f"oauth2out:code:{expired_state}")
    with pytest.raises(OAuth2ClientError) as excinfo:
        await manager.handle_callback(user_id=41, binding="browser-secret", state=expired_state, code="expired-code")
    assert excinfo.value.code == "invalid_state"

    _, denied_state = await manager.create_authorization_url(user_id=41, binding="browser-secret")
    with pytest.raises(OAuth2ClientError) as excinfo:
        await manager.handle_callback(user_id=41, binding="browser-secret", state=denied_state, code=None)
    assert excinfo.value.code == "access_denied"
    assert len(session.post_calls) == 1

    _, concurrent_state = await manager.create_authorization_url(user_id=41, binding="browser-secret")
    outcomes = await asyncio.gather(
        manager.handle_callback(user_id=41, binding="browser-secret", state=concurrent_state, code="one"),
        manager.handle_callback(user_id=41, binding="browser-secret", state=concurrent_state, code="two"),
        return_exceptions=True,
    )
    assert sum(isinstance(outcome, dict) for outcome in outcomes) == 1
    assert sum(getattr(outcome, "code", None) == "invalid_state" for outcome in outcomes) == 1
    assert len(session.post_calls) == 2

    missing_account_session = _ManagerSession(probe_payload={"name": "No ID"})
    missing_account_manager = _manager(session=missing_account_session)
    _, missing_account_state = await missing_account_manager.create_authorization_url(
        user_id=41, binding="browser-secret"
    )
    with pytest.raises(OAuth2ClientError) as excinfo:
        await missing_account_manager.handle_callback(
            user_id=41, binding="browser-secret", state=missing_account_state, code="code"
        )
    assert excinfo.value.code == "invalid_response"

    failing_store = _ManagerStore(fail=True)
    failing_manager = _manager(store=failing_store)
    _, failing_state = await failing_manager.create_authorization_url(user_id=41, binding="browser-secret")
    with pytest.raises(OAuth2ClientError) as excinfo:
        await failing_manager.handle_callback(user_id=41, binding="browser-secret", state=failing_state, code="code")
    assert excinfo.value.code == "persistence"

    confidential_session = _ManagerSession()
    confidential_manager = _manager(client_type="confidential", session=confidential_session)
    _, confidential_state = await confidential_manager.create_authorization_url(user_id=41, binding="browser-secret")
    await confidential_manager.handle_callback(
        user_id=41, binding="browser-secret", state=confidential_state, code="confidential-code"
    )
    assert confidential_session.post_calls[0][1]["data"]["client_secret"] == "client-secret"
    for secret in ("access-secret", "authorization-code", "confidential-code"):
        assert secret not in caplog.text


@pytest.mark.asyncio
async def test_outbound_requires_a_binding():
    """A state is never issued without a session or channel binding."""
    manager = _manager()
    for binding in ("", "   ", None):
        with pytest.raises(OAuth2ClientError) as excinfo:
            await manager.create_authorization_url(user_id=41, binding=binding)
        assert excinfo.value.code == "configuration"
        assert "binding" in str(excinfo.value)
    assert manager._flows.records == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("account_id", [{"id": "nested"}, ["external-account"], True, 1.5, "  "])
async def test_outbound_rejects_non_scalar_account_id(account_id):
    """Only a non-empty string or an integer identifies the external account."""
    store = _ManagerStore()
    manager = _manager(session=_ManagerSession(probe_payload={"id": account_id}), store=store)
    _, state = await manager.create_authorization_url(user_id=41, binding="browser-secret")

    with pytest.raises(OAuth2ClientError) as excinfo:
        await manager.handle_callback(user_id=41, binding="browser-secret", state=state, code="code")

    assert excinfo.value.code == "invalid_response"
    assert "account id" in str(excinfo.value)
    assert store.saved == []
