"""Outbound OAuth2 descriptor and transport helper tests (FEAT-142)."""

import asyncio
import json
import logging
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
import redis.asyncio as aioredis

import navigator_auth.oauth2 as outbound
from navigator_auth.backends.external import ExternalAuth
from navigator_auth.identity.crypto import IdentityCipher
from navigator_auth.identity.flow_store import IdentityFlowStore
from navigator_auth.identity.refresh import refresh_linked_identity
from navigator_auth.identity.store import IdentityStore
from navigator_auth.identity.types import TokenResponse
from navigator_auth.models import UserIdentity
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

    async def get(self, key):
        return self.records.get(key)

    async def getdel(self, key):
        record = self.records.pop(key, None)
        await asyncio.sleep(0)
        return record

    async def delete(self, key):
        self.records.pop(key, None)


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

    def __init__(self, token_payload=None, probe_payload=None, responses=None):
        self.token_payload = token_payload or {"access_token": "access-secret", "scope": "read"}
        self.probe_payload = probe_payload or {
            "id": "external-account",
            "name": "Alice",
            "email": "alice@example.com",
        }
        self.responses = list(responses or [])
        self.post_calls = []
        self.get_calls = []

    def post(self, url, **kwargs):
        self.post_calls.append((url, kwargs))
        if self.responses:
            response = self.responses.pop(0)
            if isinstance(response, BaseException):
                raise response
            return response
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


def _manager(*, client_type="public", session=None, store=None, device_authorization_url=None, device_pkce=False):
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
            "device_authorization_url": device_authorization_url,
            "device_pkce": device_pkce,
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


@pytest.mark.asyncio
async def test_outbound_device_poll(monkeypatch):
    """Use a virtual clock for pending, terminal, concurrent, and cancelled device polls."""
    clock = {"now": 1_000.0}
    monkeypatch.setattr(outbound, "_now", lambda: clock["now"])
    device_url = "https://idp.example.com/device"
    start_payload = {
        "device_code": "provider-device-secret",
        "user_code": "USER-CODE",
        "verification_uri": "https://idp.example.com/activate",
        "verification_uri_complete": "https://idp.example.com/activate?code=USER-CODE",
        "expires_in": 900,
        "interval": 5,
    }

    with pytest.raises(OAuth2ClientError) as excinfo:
        await _manager().start_device_authorization(user_id=41, binding="channel-binding")
    assert excinfo.value.code == "configuration"

    malformed_session = _ManagerSession(responses=[_ManagerResponse(200, {"user_code": "USER-CODE", "expires_in": 30})])
    with pytest.raises(OAuth2ClientError) as excinfo:
        await _manager(session=malformed_session, device_authorization_url=device_url).start_device_authorization(
            user_id=41,
            binding="channel-binding",
        )
    assert excinfo.value.code == "invalid_response"

    session = _ManagerSession(
        responses=[
            _ManagerResponse(200, start_payload),
            _ManagerResponse(400, {"error": "authorization_pending"}),
            _ManagerResponse(400, {"error": "slow_down"}),
            _ManagerResponse(400, {"error": "slow_down"}),
            asyncio.TimeoutError(),
            _ManagerResponse(400, {"error": "access_denied"}),
        ]
    )
    manager = _manager(session=session, device_authorization_url=device_url)
    started = await manager.start_device_authorization(user_id=41, binding="channel-binding")
    assert set(started) == {
        "handle",
        "verification_uri",
        "verification_uri_complete",
        "user_code",
        "expires_in",
        "interval",
    }
    assert started["expires_in"] == 600
    assert "device_code" not in started
    assert "provider-device-secret" not in str(started)
    start_form = session.post_calls[0][1]["data"]
    assert "client_secret" not in start_form
    assert "code_challenge" not in start_form

    handle = started["handle"]
    assert await manager.complete_device_authorization(handle, user_id=41, binding="channel-binding") == {
        "status": "pending",
        "interval": 5,
    }
    assert len(session.post_calls) == 1

    clock["now"] += 5
    assert await manager.complete_device_authorization(handle, user_id=41, binding="channel-binding") == {
        "status": "pending",
        "interval": 5,
    }
    assert manager._flows.records[f"oauth2out:device:{handle}"]["next_poll_at"] == 1_010.0
    assert "code_verifier" not in session.post_calls[1][1]["data"]

    clock["now"] += 5
    assert await manager.complete_device_authorization(handle, user_id=41, binding="channel-binding") == {
        "status": "pending",
        "interval": 10,
    }
    assert manager._flows.records[f"oauth2out:device:{handle}"]["next_poll_at"] == 1_020.0

    clock["now"] += 10
    assert await manager.complete_device_authorization(handle, user_id=41, binding="channel-binding") == {
        "status": "pending",
        "interval": 15,
    }
    assert manager._flows.records[f"oauth2out:device:{handle}"]["next_poll_at"] == 1_035.0

    clock["now"] += 15
    assert await manager.complete_device_authorization(handle, user_id=41, binding="channel-binding") == {
        "status": "pending",
        "interval": 15,
    }
    assert manager._flows.records[f"oauth2out:device:{handle}"]["next_poll_at"] == 1_055.0

    clock["now"] += 20
    assert await manager.complete_device_authorization(handle, user_id=41, binding="channel-binding") == {
        "status": "denied"
    }
    assert await manager.complete_device_authorization(handle, user_id=41, binding="channel-binding") == {
        "status": "expired"
    }

    mismatch_session = _ManagerSession(responses=[_ManagerResponse(200, start_payload)])
    mismatch_manager = _manager(session=mismatch_session, device_authorization_url=device_url)
    mismatch = await mismatch_manager.start_device_authorization(user_id=41, binding="channel-binding")
    for wrong_user, wrong_binding in ((42, "channel-binding"), (41, "other-channel")):
        with pytest.raises(OAuth2ClientError) as excinfo:
            await mismatch_manager.complete_device_authorization(
                mismatch["handle"], user_id=wrong_user, binding=wrong_binding
            )
        assert excinfo.value.code == "invalid_state"
    assert await mismatch_manager.complete_device_authorization(
        mismatch["handle"], user_id=41, binding="channel-binding"
    ) == {"status": "pending", "interval": 5}

    confidential_session = _ManagerSession(responses=[_ManagerResponse(200, start_payload)])
    confidential_manager = _manager(
        client_type="confidential",
        session=confidential_session,
        device_authorization_url=device_url,
    )
    await confidential_manager.start_device_authorization(user_id=41, binding="channel-binding")
    assert confidential_session.post_calls[0][1]["data"]["client_secret"] == "client-secret"

    expiry_session = _ManagerSession(responses=[_ManagerResponse(200, {**start_payload, "expires_in": 1})])
    expiry_manager = _manager(session=expiry_session, device_authorization_url=device_url)
    expiring = await expiry_manager.start_device_authorization(user_id=41, binding="channel-binding")
    clock["now"] += 601
    assert await expiry_manager.complete_device_authorization(
        expiring["handle"], user_id=41, binding="channel-binding"
    ) == {"status": "expired"}

    clock["now"] += 1
    pkce_session = _ManagerSession(
        responses=[
            _ManagerResponse(200, start_payload),
            _ManagerResponse(200, {"access_token": "access-secret", "scope": "read"}),
        ]
    )
    pkce_store = _ManagerStore()
    pkce_manager = _manager(
        session=pkce_session,
        store=pkce_store,
        device_authorization_url=device_url,
        device_pkce=True,
    )
    pkce = await pkce_manager.start_device_authorization(user_id=41, binding="channel-binding")
    assert pkce_session.post_calls[0][1]["data"]["code_challenge_method"] == "S256"
    clock["now"] += 5
    completed = await pkce_manager.complete_device_authorization(pkce["handle"], user_id=41, binding="channel-binding")
    assert completed["status"] == "completed"
    assert completed["account_id"] == "external-account"
    assert pkce_session.post_calls[1][1]["data"]["code_verifier"]
    assert len(pkce_store.saved) == 1
    assert await pkce_manager.complete_device_authorization(pkce["handle"], user_id=41, binding="channel-binding") == {
        "status": "expired"
    }
    assert len(pkce_store.saved) == 1

    persistence_session = _ManagerSession(
        responses=[
            _ManagerResponse(200, start_payload),
            _ManagerResponse(200, {"access_token": "access-secret", "scope": "read"}),
        ]
    )
    persistence_manager = _manager(
        session=persistence_session,
        store=_ManagerStore(fail=True),
        device_authorization_url=device_url,
    )
    persistence = await persistence_manager.start_device_authorization(user_id=41, binding="channel-binding")
    clock["now"] += 5
    with pytest.raises(OAuth2ClientError) as excinfo:
        await persistence_manager.complete_device_authorization(
            persistence["handle"], user_id=41, binding="channel-binding"
        )
    assert excinfo.value.code == "persistence"
    assert await persistence_manager.complete_device_authorization(
        persistence["handle"], user_id=41, binding="channel-binding"
    ) == {"status": "expired"}

    concurrent_session = _ManagerSession(
        responses=[
            _ManagerResponse(200, start_payload),
            _ManagerResponse(200, {"access_token": "access-secret", "scope": "read"}),
        ]
    )
    concurrent_store = _ManagerStore()
    concurrent_manager = _manager(
        session=concurrent_session,
        store=concurrent_store,
        device_authorization_url=device_url,
    )
    concurrent = await concurrent_manager.start_device_authorization(user_id=41, binding="channel-binding")
    clock["now"] += 5
    outcomes = await asyncio.gather(
        concurrent_manager.complete_device_authorization(concurrent["handle"], user_id=41, binding="channel-binding"),
        concurrent_manager.complete_device_authorization(concurrent["handle"], user_id=41, binding="channel-binding"),
    )
    assert sum(outcome["status"] == "completed" for outcome in outcomes) == 1
    assert sum(outcome["status"] == "pending" for outcome in outcomes) == 1
    assert len(concurrent_session.post_calls) == 2
    assert len(concurrent_store.saved) == 1

    class _BlockingResponse:
        """Block the token response until the test cancels the device poll."""

        def __init__(self):
            self.entered = asyncio.Event()
            self.release = asyncio.Event()
            self.status = 200

        async def __aenter__(self):
            self.entered.set()
            await self.release.wait()
            return self

        async def __aexit__(self, exc_type, exc, traceback):
            return False

        async def json(self):
            return {"error": "authorization_pending"}

    blocking = _BlockingResponse()
    cancel_session = _ManagerSession(responses=[_ManagerResponse(200, start_payload), blocking])
    cancel_manager = _manager(session=cancel_session, device_authorization_url=device_url)
    cancellable = await cancel_manager.start_device_authorization(user_id=41, binding="channel-binding")
    clock["now"] += 5
    polling = asyncio.create_task(
        cancel_manager.complete_device_authorization(cancellable["handle"], user_id=41, binding="channel-binding")
    )
    await blocking.entered.wait()
    polling.cancel()
    with pytest.raises(asyncio.CancelledError):
        await polling
    assert f"oauth2out:device:{cancellable['handle']}" in cancel_manager._flows.records
    assert f"oauth2out:device-claim:{cancellable['handle']}" not in cancel_manager._flows.records


@pytest.mark.asyncio
async def test_outbound_probe_outage_after_exchange_is_terminal(monkeypatch):
    """A spent code or device code is never reported as retryable, and its poll claim is released."""
    clock = {"now": 1_000.0}
    monkeypatch.setattr(outbound, "_now", lambda: clock["now"])

    class _DownProbeSession(_ManagerSession):
        def get(self, url, **kwargs):
            return _ManagerResponse(503, {})

    store = _ManagerStore()
    manager = _manager(session=_DownProbeSession(), store=store)
    _, state = await manager.create_authorization_url(user_id=41, binding="browser-secret")
    with pytest.raises(OAuth2ClientError) as excinfo:
        await manager.handle_callback(user_id=41, binding="browser-secret", state=state, code="code")
    assert (excinfo.value.code, excinfo.value.retryable) == ("temporary", False)

    session = _DownProbeSession(
        responses=[
            _ManagerResponse(
                200,
                {
                    "device_code": "device-secret",
                    "user_code": "USER-CODE",
                    "verification_uri": "https://idp.example.com/activate",
                    "expires_in": 600,
                },
            ),
            _ManagerResponse(200, {"access_token": "access-secret", "scope": "read"}),
        ]
    )
    device = _manager(session=session, store=store, device_authorization_url="https://idp.example.com/device")
    started = await device.start_device_authorization(user_id=41, binding="channel-binding")
    clock["now"] += 5
    with pytest.raises(OAuth2ClientError) as excinfo:
        await device.complete_device_authorization(started["handle"], user_id=41, binding="channel-binding")
    assert (excinfo.value.code, excinfo.value.retryable) == ("temporary", False)
    assert await device.complete_device_authorization(started["handle"], user_id=41, binding="channel-binding") == {
        "status": "expired"
    }
    assert store.saved == []


# --- Delegated round trip (TASK-390; spec §4 test_delegated_round_trip, AC 4-6) ---------------------

LIVE = bool(os.environ.get("NAVAUTH_TEST_REDIS_URL") and os.environ.get("NAVAUTH_TEST_PG_DSN"))
MASTER_KEYS = {1: b"\x00" * 32}
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
DELEGATED_DESCRIPTOR = {
    **VALID,
    "client_type": "public",
    "revoke_url": "https://idp.example.com/revoke",
    "device_authorization_url": "https://idp.example.com/device",
    "identity_probe": {
        "url": "https://idp.example.com/me",
        "account_id_path": "id",
        "display_name_path": "name",
        "email_path": "email",
    },
}


class _LegacyRefresher:
    """An existing ExternalAuth-style caller: same guard, same store, same account."""

    refresh_guard = ExternalAuth._refresh_guard
    _service_name = "acme-tools"

    def __init__(self, manager: StandardOAuth2Manager) -> None:
        self._manager = manager

    async def refresh_identity_tokens(self, refresh_token: str):
        return await self._manager.refresh_identity_tokens(refresh_token)


class _Connection:
    """One pooled connection. It answers the statements IdentityStore issues, from the vault."""

    def __init__(self, vault: "_Vault") -> None:
        self._vault = vault

    def is_connected(self) -> bool:
        return True

    async def fetchval(self, sql: str, key: str):
        if "pg_try_advisory_lock" in sql:
            return self._vault.try_lock(key, self)
        return self._vault.unlock(key, self)

    async def fetch_all(self, sql: str, *params):
        return self._vault.select(sql, params)

    async def fetch_one(self, sql: str, *params):
        return self._vault.update(sql, params)

    async def _get_(self, *, _model, **criteria):
        return self._vault.get(criteria)

    async def _insert_(self, *, _model, **kwargs):
        return self._vault.insert(_model)


class _Acquired:
    """Async context manager returned by ``_Pool.acquire`` (the shape asyncdb uses)."""

    def __init__(self, conn: _Connection) -> None:
        self._conn = conn

    async def __aenter__(self):
        return self._conn

    async def __aexit__(self, exc_type, exc, traceback):
        return False


class _Pool:
    def __init__(self, vault: "_Vault") -> None:
        self._vault = vault

    async def acquire(self):
        return _Acquired(_Connection(self._vault))


class _Vault:
    """The shared database: identity rows plus the advisory-lock table every worker shares.

    Statements are matched by shape: equality WHERE clauses, keyed UPDATE with
    RETURNING, and the try/unlock advisory-lock calls. Each connection that
    takes a lock is its owner; a lock held by another connection is refused.
    """

    def __init__(self) -> None:
        self.rows: dict[str, dict] = {}
        self.locks: dict[str, object] = {}

    def try_lock(self, key: str, conn: object) -> bool:
        if self.locks.get(key, conn) is conn:
            self.locks[key] = conn
            return True
        return False

    def unlock(self, key: str, conn: object) -> bool:
        if self.locks.get(key) is conn:
            del self.locks[key]
            return True
        return False

    def select(self, sql: str, params: tuple) -> list[dict]:
        conditions = re.findall(r"(\w+) = \$(\d+)", sql.split(" WHERE ", 1)[1]) if " WHERE " in sql else []
        return [
            dict(row)
            for row in self.rows.values()
            if all(row.get(column) == params[int(index) - 1] for column, index in conditions)
        ]

    def update(self, sql: str, params: tuple) -> dict | None:
        where = sql.split(" WHERE ", 1)[1].split(" RETURNING", 1)[0]
        identity_id = params[int(re.search(r"identity_id = \$(\d+)", where).group(1)) - 1]
        puid = params[int(re.search(r"provider_user_id IS NOT DISTINCT FROM \$(\d+)", where).group(1)) - 1]
        row = self.rows.get(identity_id)
        if row is None or row["provider_user_id"] != puid:
            return None
        set_clause = sql.split(" SET ", 1)[1].split(" WHERE ", 1)[0]
        for column, index, jsonb in re.findall(r"(\w+) = \$(\d+)(::text::jsonb)?", set_clause):
            value = params[int(index) - 1]
            row[column] = json.loads(value) if jsonb else value
        return {"identity_id": identity_id}

    def get(self, criteria: dict) -> dict | None:
        for row in self.rows.values():
            if all(row.get(column) == value for column, value in criteria.items()):
                return dict(row)
        return None

    def insert(self, model: UserIdentity) -> UserIdentity:
        row = {field: getattr(model, field, None) for field in UserIdentity.get_fields(UserIdentity)}
        given = row.get("identity_id")
        # the model hydrates identity_id as a UUID, so the vault keys rows by UUID as well
        row["identity_id"] = uuid.uuid4() if given in (None, "auto") else uuid.UUID(str(given))
        self.rows[row["identity_id"]] = row
        model.identity_id = row["identity_id"]
        return model


class _VaultHarness:
    """Real IdentityStore and IdentityCipher over the in-memory vault; dict-backed flow store."""

    def __init__(self) -> None:
        self.vault = _Vault()
        self.flows = _FlowStore()

    def store(self) -> IdentityStore:
        return IdentityStore(_Pool(self.vault), cipher=IdentityCipher(master_keys=MASTER_KEYS))

    async def rows(self, user_id: int) -> list[dict]:
        return [dict(row) for row in self.vault.rows.values() if row["user_id"] == user_id]

    async def expire(self, user_id: int, account_id: str) -> None:
        for row in self.vault.rows.values():
            if row["user_id"] == user_id and row["provider_user_id"] == account_id:
                row["expires_at"] = datetime.now(timezone.utc) - timedelta(seconds=1)


class _ProviderResponse(_ManagerResponse):
    """Async response double whose round trip can be held open for ``delay`` seconds."""

    def __init__(self, status: int, payload: dict, *, delay: float = 0.0) -> None:
        super().__init__(status, payload)
        self.delay = delay

    async def __aenter__(self):
        if self.delay:
            await asyncio.sleep(self.delay)
        return self


class _Provider:
    """Scripted provider: token, device, probe and revoke endpoints that count requests.

    Every token it mints is recorded in ``minted`` so the test can prove none of
    them reached storage or a log line in plaintext. Refresh grants are held
    open for ``refresh_delay`` so concurrent callers really overlap.
    """

    def __init__(self, *, refresh_delay: float = 0.05) -> None:
        self.refresh_delay = refresh_delay
        self.minted: list[str] = []
        self.refreshes: dict[str, int] = {}
        self.revoked: list[str] = []
        self._owner: dict[str, str] = {}
        self._pending_device_polls = 1
        self._serial = 0

    def _issue(self, account: str) -> dict:
        self._serial += 1
        access = f"access-{account}-{self._serial}"
        refresh = f"refresh-{account}-{self._serial}"
        self._owner[access] = account
        self._owner[refresh] = account
        self.minted += [access, refresh]
        return {
            "access_token": access,
            "refresh_token": refresh,
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "read",
        }

    def post(self, url, **kwargs):
        form = dict(kwargs.get("data", {}))
        if url == DELEGATED_DESCRIPTOR["device_authorization_url"]:
            return _ManagerResponse(
                200,
                {
                    "device_code": "device-B",
                    "user_code": "USER-B",
                    "verification_uri": "https://idp.example.com/activate",
                    "expires_in": 900,
                    "interval": 5,
                },
            )
        if url == DELEGATED_DESCRIPTOR["revoke_url"]:
            self.revoked.append(form["token"])
            return _ManagerResponse(200, {})
        grant = form.get("grant_type")
        if grant == "authorization_code" and form.get("code_verifier") and str(form.get("code")).startswith("code-"):
            return _ManagerResponse(200, self._issue(form["code"].removeprefix("code-")))
        if grant == DEVICE_GRANT and form.get("device_code") == "device-B":
            if self._pending_device_polls:
                self._pending_device_polls -= 1
                return _ManagerResponse(400, {"error": "authorization_pending"})
            return _ManagerResponse(200, self._issue("B"))
        if grant == "refresh_token" and form.get("refresh_token") in self._owner:
            account = self._owner[form["refresh_token"]]
            self.refreshes[account] = self.refreshes.get(account, 0) + 1
            return _ProviderResponse(200, self._issue(account), delay=self.refresh_delay)
        return _ManagerResponse(400, {"error": "invalid_grant"})

    def get(self, url, **kwargs):
        access = kwargs["headers"]["Authorization"].removeprefix("Bearer ")
        account = self._owner[access]
        return _ManagerResponse(
            200,
            {"id": account, "name": f"Name {account}", "email": f"{account.lower()}@example.com"},
        )


def _delegated_manager(harness, provider: _Provider) -> StandardOAuth2Manager:
    return StandardOAuth2Manager(
        OAuth2ProviderDescriptor.model_validate(DELEGATED_DESCRIPTOR),
        client_id="client-id",
        client_secret=None,
        redirect_uri="https://app.example.com/callback",
        session=provider,
        flows=harness.flows,
        store=harness.store(),
    )


async def _round_trip(harness, monkeypatch, caplog, users: tuple[int, int]) -> None:
    """Code and device entry, restart, one refresh across three callers, disconnect."""
    user, other = users
    clock = {"now": 1_000.0}
    monkeypatch.setattr(outbound, "_now", lambda: clock["now"])
    provider = _Provider()
    manager = _delegated_manager(harness, provider)

    # 1. link account A for the user through the code flow, and B through the device flow
    _, state = await manager.create_authorization_url(user_id=user, binding="browser-binding")
    linked = await manager.handle_callback(user_id=user, binding="browser-binding", state=state, code="code-A")
    assert linked["account_id"] == "A"
    started = await manager.start_device_authorization(user_id=user, binding="device-binding")
    clock["now"] += started["interval"]
    pending = await manager.complete_device_authorization(started["handle"], user_id=user, binding="device-binding")
    assert pending == {"status": "pending", "interval": started["interval"]}
    clock["now"] += started["interval"]
    device = await manager.complete_device_authorization(started["handle"], user_id=user, binding="device-binding")
    assert device["status"] == "completed"
    assert device["account_id"] == "B"

    # 2. restart: a NEW manager over the same vault reads A with no provider call
    restarted = _delegated_manager(harness, provider)
    live = await restarted.get_valid_token(user_id=user, account_id="A")
    assert live.access_token == provider.minted[0]
    assert provider.refreshes == {}

    # 3. expire A; two managers and one refresh_linked_identity caller race on the same account
    await harness.expire(user, "A")
    store = harness.store()
    row_a = await store.get_for_provider_account(user, "acme-tools", "A")
    results = await asyncio.gather(
        restarted.get_valid_token(user_id=user, account_id="A"),
        manager.get_valid_token(user_id=user, account_id="A"),
        refresh_linked_identity(store, _LegacyRefresher(restarted), row_a, leeway=60),
    )
    assert provider.refreshes == {"A": 1}
    assert len({results[0].access_token, results[1].access_token, results[2][1].access_token}) == 1

    # 4. disconnect A: local rows lose their tokens; B and the other user are untouched
    assert await restarted.revoke(user_id=user, account_id="A") == {"local": "disconnected", "remote": "confirmed"}
    assert provider.revoked[-1].startswith("refresh-A-")
    stored_a = [row for row in await harness.rows(user) if row["provider_user_id"] == "A"]
    assert len(stored_a) == 1
    assert stored_a[0]["enabled"] is False
    assert stored_a[0]["access_token"] is None
    assert stored_a[0]["refresh_token"] is None
    assert stored_a[0]["id_token"] is None
    with pytest.raises(OAuth2ClientError) as excinfo:
        await restarted.get_valid_token(user_id=user, account_id="A")
    assert excinfo.value.code == "relink_required"
    assert (await restarted.get_valid_token(user_id=user, account_id="B")).provider_user_id == "B"
    assert provider.refreshes == {"A": 1}
    assert await store.list_for_user(other) == []
    with pytest.raises(OAuth2ClientError) as excinfo:
        await restarted.get_valid_token(user_id=other, account_id="A")
    assert excinfo.value.code == "relink_required"

    # 5. no stored value and no captured log line contains a plaintext token
    observed = repr(await harness.rows(user)) + caplog.text
    for token in provider.minted:
        assert token not in observed


@pytest.mark.asyncio
async def test_delegated_round_trip(monkeypatch, caplog):
    """Code and device entry, restart, one refresh across two workers, disconnect."""
    caplog.set_level(logging.DEBUG)
    await _round_trip(_VaultHarness(), monkeypatch, caplog, users=(41, 42))


class _LiveHarness:
    """The same operations over a real PostgreSQL pool and Redis; statements touch one user only."""

    def __init__(self, pool, flows: IdentityFlowStore) -> None:
        self.pool = pool
        self.flows = flows

    def store(self) -> IdentityStore:
        return IdentityStore(self.pool, cipher=IdentityCipher(master_keys=MASTER_KEYS))

    async def rows(self, user_id: int) -> list[dict]:
        async with await self.pool.acquire() as conn:
            found = await conn.fetch_all("SELECT * FROM auth.user_identities WHERE user_id = $1", user_id)
        return [dict(row) for row in found]

    async def expire(self, user_id: int, account_id: str) -> None:
        async with await self.pool.acquire() as conn:
            await conn.fetch_one(
                "UPDATE auth.user_identities SET expires_at = $1 WHERE user_id = $2 "
                "AND provider_user_id = $3 RETURNING identity_id",
                datetime.now(timezone.utc) - timedelta(seconds=1),
                user_id,
                account_id,
            )

    async def create_user(self) -> int:
        """Insert a throwaway user: user_identities.user_id references auth.users."""
        name = f"feat142-{uuid.uuid4().hex}"
        async with await self.pool.acquire() as conn:
            row = await conn.fetch_one("INSERT INTO auth.users (username) VALUES ($1) RETURNING user_id", name)
        return row["user_id"]

    async def cleanup(self, user_id: int) -> None:
        """Delete a user made by create_user; its identities cascade."""
        async with await self.pool.acquire() as conn:
            await conn.fetch_one("DELETE FROM auth.users WHERE user_id = $1 RETURNING user_id", user_id)


@pytest.mark.skipif(not LIVE, reason="needs NAVAUTH_TEST_REDIS_URL and NAVAUTH_TEST_PG_DSN")
@pytest.mark.asyncio
async def test_delegated_round_trip_live(monkeypatch, caplog):
    """Same scenario on real Redis and PostgreSQL: the advisory lock serializes the refreshers."""
    asyncdb = pytest.importorskip("asyncdb")
    caplog.set_level(logging.DEBUG)
    pool = asyncdb.AsyncPool("pg", dsn=os.environ["NAVAUTH_TEST_PG_DSN"])
    await pool.connect()
    redis_pool = aioredis.ConnectionPool.from_url(os.environ["NAVAUTH_TEST_REDIS_URL"])
    harness = _LiveHarness(pool, IdentityFlowStore(redis_pool))
    users: list[int] = []
    try:
        for _ in range(2):
            users.append(await harness.create_user())
        await _round_trip(harness, monkeypatch, caplog, users=(users[0], users[1]))
    finally:
        for owner in users:
            await harness.cleanup(owner)
        await pool.close()
        await redis_pool.aclose()


@pytest.mark.asyncio
async def test_delegated_read_without_refresh_token_until_expiry(monkeypatch):
    """A credential inside the leeway with no refresh token is still usable until it expires."""
    manager = _delegated_manager(_VaultHarness(), _Provider())
    stored = TokenResponse(access_token="short-lived", expires_at=datetime.now(timezone.utc) + timedelta(seconds=30))

    async def get_for_provider_account(*args):
        return SimpleNamespace(auth_data={"delegated_grant": True})

    monkeypatch.setattr(manager._store, "get_for_provider_account", get_for_provider_account)
    monkeypatch.setattr(manager._store, "decrypt_credential", lambda identity: stored)

    assert await manager.get_valid_token(user_id=41, account_id="A", leeway=60) is stored
