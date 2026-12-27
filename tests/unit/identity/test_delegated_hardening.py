"""Regressions for the defects the FEAT-142 review filed in the SDD ledger."""

import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp.test_utils import make_mocked_request
from asyncdb.exceptions import NoDataFound
from pydantic import ValidationError

import navigator_auth.oauth2 as outbound
from navigator_auth.backends.oauth2.backend import _introspection_registry
from navigator_auth.exceptions import ConfigError
from navigator_auth.identity.refresh import _broader_scopes, _refresh_locked, _run_to_completion
from navigator_auth.identity.store import is_delegated_grant
from navigator_auth.identity.types import TokenResponse
from navigator_auth.oauth2 import (
    OAuth2ClientError,
    OAuth2ProviderDescriptor,
    StandardOAuth2Manager,
    _normalize_token,
    load_descriptors,
)

from tests.test_outbound_oauth2 import _FlowStore, _ManagerResponse, _ManagerSession, _ManagerStore
from tests.test_outbound_oauth2 import _manager as _outbound_manager

from .test_delegated_grants import OWNER_1, PROVIDER, _save, grant, lifecycle, memory_store  # noqa: F401
from .test_delegated_grants import _manager as _manager_on
from .test_external_token_capture import FakeSession, _make, _patched, _store_double

VALID = {
    "provider_id": "acme",
    "display_name": "Acme",
    "authorization_url": "https://idp.example.com/authorize",
    "token_url": "https://idp.example.com/token",
    "default_scopes": ["read"],
    "device_authorization_url": "https://idp.example.com/device",
    "identity_probe": {"url": "https://idp.example.com/me", "account_id_path": "id"},
}


MARKED = {"delegated_grant": True}


def _device_manager(session, **kwargs):
    return _outbound_manager(session=session, device_authorization_url="https://idp.example.com/device", **kwargs)


def _manager_over(store):
    return _manager_on(store, _ManagerSession())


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


# I1: nothing of a disconnected-but-not-wiped delegated grant moves into a linked identity
@pytest.mark.asyncio
async def test_disabled_delegated_row_gives_no_secrets_to_a_linked_identity(lifecycle):  # noqa: F811
    store, _, _ = lifecycle
    saved = await _save(store, "A")
    saved.enabled = False  # a CRUD revoke keeps the token columns
    token = grant("A", access="login-access", refresh=None)
    linked = await store.save_linked_identity(OWNER_1, PROVIDER, token)
    assert not is_delegated_grant(linked)
    assert linked.refresh_token is None and linked.id_token is None


# C2: the login session never reads or spends a delegated grant
@pytest.mark.asyncio
async def test_live_provider_token_skips_delegated_rows():
    backend = _make()
    backend.refresh_provider_tokens = AsyncMock()
    session = FakeSession(user_id=35, auth_method="testprovider", external_provider_user_id="acct-A")
    request = make_mocked_request("GET", "/")
    request.app["authdb"] = MagicMock()
    store = _store_double(get_for_provider_account=AsyncMock(return_value=SimpleNamespace(auth_data=MARKED)))
    with _patched(session, store):
        assert await backend.get_live_provider_token(request, 35) is None
    store.decrypt_credential.assert_not_called()
    backend.refresh_provider_tokens.assert_not_awaited()


# I2: a second cancellation must not abandon the write either
@pytest.mark.asyncio
async def test_run_to_completion_survives_repeated_cancellation():
    release, done = asyncio.Event(), []

    async def work():
        await release.wait()
        done.append(True)

    task = asyncio.ensure_future(_run_to_completion(work()))
    for _ in range(3):
        await asyncio.sleep(0)
        task.cancel()
    await asyncio.sleep(0)
    assert not task.done()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert done == [True]


# I3: cancelled while taking the record: the flow stays usable and unclaimed
@pytest.mark.asyncio
async def test_device_poll_cancelled_before_the_exchange_keeps_the_flow(monkeypatch):
    clock = {"now": 1_000.0}
    monkeypatch.setattr(outbound, "_now", lambda: clock["now"])
    entered = asyncio.Event()

    class Flows(_FlowStore):
        async def getdel(self, key):
            record = self.records.pop(key, None)
            entered.set()
            await asyncio.sleep(3600)
            return record

    start = {"device_code": "d", "user_code": "u", "verification_uri": "https://idp.example.com/a", "expires_in": 600}
    manager = _device_manager(_ManagerSession(responses=[_ManagerResponse(200, start)]))
    manager._flows = Flows()
    handle = (await manager.start_device_authorization(user_id=41, binding="b"))["handle"]
    before = dict(manager._flows.records)
    clock["now"] += 5
    poll = asyncio.ensure_future(manager.complete_device_authorization(handle, user_id=41, binding="b"))
    await entered.wait()
    poll.cancel()
    with pytest.raises(asyncio.CancelledError):
        await poll
    assert set(manager._flows.records) == set(before)


# cancelled after the provider issued the token: the grant is stored anyway
@pytest.mark.asyncio
async def test_device_poll_cancelled_after_the_exchange_stores_the_grant(monkeypatch):
    clock = {"now": 1_000.0}
    monkeypatch.setattr(outbound, "_now", lambda: clock["now"])
    entered, release = asyncio.Event(), asyncio.Event()

    class Store(_ManagerStore):
        async def save_delegated_grant(self, *args, **kwargs):
            entered.set()
            await release.wait()
            return await super().save_delegated_grant(*args, **kwargs)

    start = {"device_code": "d", "user_code": "u", "verification_uri": "https://idp.example.com/a", "expires_in": 600}
    session = _ManagerSession(
        responses=[_ManagerResponse(200, start), _ManagerResponse(200, {"access_token": "a", "scope": "read"})]
    )
    store = Store()
    manager = _device_manager(session, store=store)
    handle = (await manager.start_device_authorization(user_id=41, binding="b"))["handle"]
    clock["now"] += 5
    poll = asyncio.ensure_future(manager.complete_device_authorization(handle, user_id=41, binding="b"))
    await entered.wait()
    poll.cancel()
    await asyncio.sleep(0)
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await poll
    assert len(store.saved) == 1


# a poll that finds the record taken re-reads it, and the claim, before saying "expired"
@pytest.mark.asyncio
@pytest.mark.parametrize("returned", [True, False], ids=["record-back", "claimed-again"])
async def test_device_poll_does_not_report_a_false_expiry(returned):
    record = {"user_id": 41, "binding": "b", "expires_at": outbound._now() + 600, "next_poll_at": 0, "interval": 5}
    key, claim = "oauth2out:device:h", "oauth2out:device-claim:h"
    answers = {key: [None, record if returned else None], claim: [None, None if returned else {"claimed": True}]}

    class Flows(_FlowStore):
        async def get(self, name):
            return answers[name].pop(0)

    manager = _device_manager(_ManagerSession())
    manager._flows = Flows()
    result = await manager.complete_device_authorization("h", user_id=41, binding="b")
    assert result["status"] == "pending"


@pytest.mark.asyncio
async def test_manager_ignores_rows_it_did_not_write(lifecycle):  # noqa: F811
    store, _, _ = lifecycle
    row = await _save(store, "A", expiring=False)
    row.auth_data = {}
    manager = _manager_over(store)
    with pytest.raises(OAuth2ClientError, match="no grant"):
        await manager.get_valid_token(user_id=OWNER_1, account_id="A")
    assert (await manager.revoke(user_id=OWNER_1, account_id="A"))["local"] == "already_disconnected"
    assert row.access_token is not None


@pytest.mark.asyncio
async def test_login_matching_skips_delegated_rows(lifecycle):  # noqa: F811
    store, _, _ = lifecycle
    await _save(store, "A")
    assert await store.find_user_by_provider_account(PROVIDER, "A") is None


@pytest.mark.asyncio
async def test_login_provider_grants_keep_their_token_type():
    backend = _make(_token_uri="https://idp.example.com/token")
    backend.get_identity_client = lambda: ("id", "secret")
    backend.token_request = AsyncMock(return_value={"access_token": "a", "token_type": "bot"})
    assert (await backend.refresh_identity_tokens("r")).token_type == "bot"


@pytest.mark.parametrize("suffix", ["?", "#", "?a=1"])
def test_introspection_registry_refuses_query_and_fragment(suffix):
    entry = {"client_uid": "rs", "tenant_id": 1, "resource": "https://mcp.example.com/" + suffix}
    with pytest.raises(ConfigError):
        _introspection_registry([entry])
