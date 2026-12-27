"""Regressions for the defects the FEAT-142 review filed in the SDD ledger."""

import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from asyncdb.exceptions import NoDataFound
from pydantic import ValidationError

from navigator_auth.identity.refresh import _broader_scopes, _refresh_locked
from navigator_auth.identity.store import is_delegated_grant
from navigator_auth.identity.types import TokenResponse
from navigator_auth.oauth2 import (
    OAuth2ClientError,
    OAuth2ProviderDescriptor,
    StandardOAuth2Manager,
    _normalize_token,
    load_descriptors,
)

from .test_delegated_grants import OWNER_1, PROVIDER, _save, grant, lifecycle, memory_store  # noqa: F401

VALID = {
    "provider_id": "acme",
    "display_name": "Acme",
    "authorization_url": "https://idp.example.com/authorize",
    "token_url": "https://idp.example.com/token",
    "default_scopes": ["read"],
    "device_authorization_url": "https://idp.example.com/device",
    "identity_probe": {"url": "https://idp.example.com/me", "account_id_path": "id"},
}


# issue:d076fba061f4
@pytest.mark.asyncio
async def test_delegated_and_linked_rows_stay_apart(lifecycle):  # noqa: F811
    store, rows, _ = lifecycle
    saved = await _save(store, "A")
    assert is_delegated_grant(saved)
    assert await store.get_by_provider(OWNER_1, PROVIDER) is None
    assert "delegated_grant" not in store.masked(saved)["profile"]
    with pytest.raises(NoDataFound, match="delegated grant"):
        await store.save_linked_identity(OWNER_1, PROVIDER, grant("A", access="login-token"))

    linked = await _save(store, "B")
    linked.auth_data = {"email": "b@example.test"}  # what a login/link row looks like
    with pytest.raises(NoDataFound, match="linked identity"):
        await _save(store, "B")
    assert await store.disconnect_grant(OWNER_1, PROVIDER, "B") is False
    assert linked.access_token is not None
    assert (await store.get_by_provider(OWNER_1, PROVIDER)) is linked


# issue:eb679547c38a
@pytest.mark.parametrize(
    "bad",
    [{"client_secret": "s3cr3t"}, {"token_url": "https://user:s3cr3t@idp.example.com/token"}, {"extra": "s3cr3t"}],
)
def test_descriptor_errors_carry_no_input(bad):
    for build in (OAuth2ProviderDescriptor.model_validate, lambda data: OAuth2ProviderDescriptor(**data)):
        with pytest.raises(ValidationError) as excinfo:
            build({**VALID, **bad})
        error = excinfo.value
        assert "s3cr3t" not in str(error) + repr(error.errors()) + error.json()


# issue:ee3a39cfd186
def test_load_descriptors_rejects_duplicates_and_empty_fragment():
    assert list(load_descriptors([VALID])) == ["acme"]
    with pytest.raises(OAuth2ClientError, match="duplicate provider_id"):
        load_descriptors([VALID, VALID])
    with pytest.raises(ValidationError):
        load_descriptors([{**VALID, "token_url": "https://idp.example.com/token#"}])


# issue:1551db5f7ddb
@pytest.mark.asyncio
async def test_cancelled_refresh_still_stores_the_rotated_token():
    row = SimpleNamespace(
        auth_provider="acme", user_id=1, identity_id="i", provider_user_id="A", refreshed_at=None, scopes=["read"]
    )
    spent, release, written = asyncio.Event(), asyncio.Event(), []

    class Store:
        async def get_one(self, *args):
            return row

        def decrypt_credential(self, identity):
            return TokenResponse(
                access_token="old", refresh_token="r1", expires_at=datetime.now(timezone.utc), scopes=["read"]
            )

        async def update_tokens(self, identity, token):
            written.append(token.refresh_token)
            return identity

    async def refresher(_):
        spent.set()
        await release.wait()
        return TokenResponse(access_token="new", refresh_token="r2", scopes=["read"])

    task = asyncio.ensure_future(_refresh_locked(Store(), refresher, row, leeway=60))
    await spent.wait()
    task.cancel()
    await asyncio.sleep(0)
    assert not task.done()  # the caller's lock stays held until the write lands
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert written == ["r2"]


# issue:2322b9021fb6
@pytest.mark.parametrize(
    ("granted", "stored", "broader"),
    [
        (["https://graph.microsoft.com/Mail.Read", "openid", "profile"], ["mail.read"], False),
        (["Mail.Read"], ["https://graph.microsoft.com/Mail.Read"], False),
        (["repo,gist"], ["repo", "gist"], False),
        (["read", "write"], ["read"], True),
        (["https://other.example/Mail.Read"], ["https://graph.microsoft.com/Mail.Read"], True),
    ],
)
def test_broader_scopes_compares_normalised_names(granted, stored, broader):
    assert _broader_scopes(granted, stored) is broader


# issue:6a3c0dd06341 and issue:5b4c074ce7e4
@pytest.mark.asyncio
async def test_update_tokens_renews_a_stale_expiry_and_guards_the_write(lifecycle):  # noqa: F811
    store, _, _ = lifecycle
    row = await _save(store, "A")
    now = datetime.now(timezone.utc)
    row.refreshed_at, row.expires_at = now - timedelta(hours=2), now - timedelta(hours=1)
    updated = await store.update_tokens(row, TokenResponse(access_token="next"))
    assert updated.expires_at > now + timedelta(minutes=59)


# issue:174405586274
@pytest.mark.asyncio
async def test_device_start_maps_429_to_temporary():
    class Response:
        status = 429

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def json(self):
            return {"error": "slow_down"}

    manager = StandardOAuth2Manager(
        OAuth2ProviderDescriptor.model_validate(VALID),
        client_id="id",
        client_secret="secret",
        redirect_uri="https://app.example.com/callback",
        session=SimpleNamespace(post=lambda *args, **kwargs: Response()),
        flows=None,
        store=None,
    )
    with pytest.raises(OAuth2ClientError) as excinfo:
        await manager.start_device_authorization(user_id=1, binding="b")
    assert (excinfo.value.code, excinfo.value.retryable) == ("temporary", True)


# issue:da0a9a8fe078
def test_non_bearer_tokens_are_accepted_for_linked_identities_only():
    payload = {"access_token": "a", "token_type": "bot"}
    assert _normalize_token(payload, require_bearer=False).token_type == "bot"
    with pytest.raises(OAuth2ClientError):
        _normalize_token(payload)
