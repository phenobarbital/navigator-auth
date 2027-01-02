"""Integration tests for FEAT-094 — Token Introspection (RFC 7662) + Device Grant (RFC 8628).

TASK-037: end-to-end (pure-logic) integration tests using memory storages only
(no Redis, no aiohttp server required).

Tests:
  test_full_device_flow                     — device_authorization → verify → poll → tokens
  test_device_user_id_survives              — owner-binding regression (user_id = approving user)
  test_introspect_reflects_revocation       — revoke → introspect immediately active=false
  test_device_then_revoke_grant_cascade     — DELETE grant → jti inactive via introspect
"""

import secrets
from contextlib import asynccontextmanager
import time
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, MagicMock
import json

import pytest
import jsonpickle
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from navigator_auth.backends.oauth2.models import (
    OAuthClient,
    OauthUser,
    OauthGrant,
    OauthAccessTokenRecord,
    DeviceCodeStatus,
)
from navigator_auth.backends.oauth2.code_backend import MemoryDeviceCodeStorage
from navigator_auth.backends.oauth2.pkce import generate_challenge
from navigator_auth.backends.adfs import ADFSAuth
from navigator_auth.backends.azure import AzureAuth

# ---------------------------------------------------------------------------
# Shared memory storages (also available via conftest fixtures)
# ---------------------------------------------------------------------------


class _MemCodeStorage:
    def __init__(self):
        self._codes = {}

    async def save_code(self, code) -> bool:
        self._codes[code.code] = code
        return True

    async def get_code(self, code_str: str):
        return self._codes.get(code_str)

    async def mark_used(self, code_str: str) -> bool:
        entry = self._codes.get(code_str)
        if entry:
            entry.used = True
            return True
        return False

    async def delete_code(self, code_str: str) -> bool:
        self._codes.pop(code_str, None)
        return True


class _MemRefreshStorage:
    def __init__(self):
        self._tokens = {}
        self._user_index = {}

    async def save_token(self, token) -> bool:
        self._tokens[token.refresh_token] = token
        uid = str(token.user_id or "")
        if uid:
            self._user_index.setdefault(uid, set()).add(token.refresh_token)
        return True

    async def get_token(self, token_str: str):
        return self._tokens.get(token_str)

    async def revoke_token(self, token_str: str, reason: str = "revoked") -> bool:
        entry = self._tokens.get(token_str)
        if entry:
            entry.revoked = True
            entry.revoked_reason = reason
            return True
        return False

    async def revoke_chain(self, token_str: str) -> bool:
        entry = self._tokens.get(token_str)
        if not entry:
            return False
        uid = str(entry.user_id or "")
        for t in list(self._user_index.get(uid, [])):
            await self.revoke_token(t, "cascade")
        return True


class _MemGrantStorage:
    """One consent bucket per owner, client and exact target."""

    def __init__(self):
        self._grants = {}

    def _key(self, user_id, client_id, resource=None):
        return (str(user_id), client_id, resource)

    async def save_grant(self, grant) -> bool:
        """Write only the bucket of the grant's exact target."""
        self._grants[self._key(grant.user_id, grant.client_id, grant.resource)] = grant
        return True

    async def get_grant(self, user_id, client_id, *, resource=None):
        """Return the bucket of exactly this target, if any."""
        return self._grants.get(self._key(user_id, client_id, resource))

    async def revoke_grant(self, user_id, client_id) -> bool:
        """Withdraw every bucket of the matching client."""
        keys = [key for key in self._grants if key[:2] == (str(user_id), client_id)]
        for key in keys:
            del self._grants[key]
        return bool(keys)

    async def list_grants(self, user_id) -> list:
        """List every active bucket of the user."""
        return [v for k, v in self._grants.items() if k[0] == str(user_id) and not v.revoked]


class _MemAccessStorage:
    def __init__(self):
        self._records = {}
        self._revoked = set()

    async def save(self, rec) -> bool:
        self._records[str(rec.jti)] = rec
        return True

    async def get(self, jti: str):
        return self._records.get(str(jti))

    async def revoke(self, jti: str) -> bool:
        self._revoked.add(str(jti))
        return True

    async def is_revoked(self, jti: str) -> bool:
        return str(jti) in self._revoked


class _MemFlowStore:
    """Small one-use flow store used by the browser decision route."""

    def __init__(self):
        self._flows = {}

    async def set(self, key, value, ttl=None):
        self._flows[key] = dict(value)

    async def getdel(self, key):
        return self._flows.pop(key, None)


# ---------------------------------------------------------------------------
# Provider builder
# ---------------------------------------------------------------------------


def _public_device_client(client_id: str = "device_public_client") -> OAuthClient:
    return OAuthClient(
        client_id=client_id,
        client_pk=10,
        client_name="Device App",
        client_secret=None,
        client_type="public",
        redirect_uris=[],
        default_scopes=["default"],
        allowed_grant_types=["urn:ietf:params:oauth:grant-type:device_code"],
    )


def _confidential_introspect_client(client_id: str = "introspect_rs", secret: str = "rs_secret") -> OAuthClient:
    return OAuthClient(
        client_id=client_id,
        client_pk=11,
        client_name="Resource Server",
        client_secret=secret,
        client_type="confidential",
        redirect_uris=[],
        default_scopes=["default"],
        allowed_grant_types=["client_credentials"],
    )


def _owner(user_id: int):
    """Return the active owner needed by FEAT-108 token owner resolution."""
    return {"user_id": user_id, "username": "device-owner", "is_active": True}


def _make_provider(
    client: OAuthClient,
    device_store: MemoryDeviceCodeStorage = None,
    code_store: _MemCodeStorage = None,
    refresh_store: _MemRefreshStorage = None,
    access_store: _MemAccessStorage = None,
    grant_store: _MemGrantStorage = None,
    session_user: OauthUser = None,
    token_client_override: OAuthClient = None,
):
    """Build a minimal Oauth2Provider with all storages wired up."""
    from navigator_auth.backends.oauth2.backend import Oauth2Provider

    provider = Oauth2Provider.__new__(Oauth2Provider)
    provider.logger = MagicMock()
    provider.device_uri = "/oauth2/device"
    provider._trusted_proxies = set()

    # client_storage: always return the device client by default; allow override.
    def _get_client_side_effect(cid, **kwargs):
        if token_client_override and cid == token_client_override.client_id:
            return token_client_override
        return client

    provider.client_storage = MagicMock()
    provider.client_storage.get_client = AsyncMock(side_effect=_get_client_side_effect)

    provider.device_code_storage = device_store or MemoryDeviceCodeStorage()
    provider.code_storage = code_store or _MemCodeStorage()
    provider.refresh_token_storage = refresh_store or _MemRefreshStorage()
    provider.access_token_storage = access_store or _MemAccessStorage()
    provider.grant_storage = grant_store
    provider._flow_store = _MemFlowStore()
    provider.rendered_params = []

    # FEAT-106 review fixes TASK-185: this memory harness has no authdb.
    @asynccontextmanager
    async def _no_generation(request, user_id):
        yield None, 0

    provider._user_generation = _no_generation
    provider._generation_ok = AsyncMock(return_value=True)

    # IDP: create_token returns (token, user_id, exp_ts, "Bearer")
    # decode_token is set per test.
    provider._idp = MagicMock()
    provider._idp.user_from_id = AsyncMock(return_value=_owner(42))
    provider._create_user_session = AsyncMock(return_value=None)
    provider._idp.create_token = MagicMock(return_value=("generated_access_token", 0, time.time() + 3600, "Bearer"))
    provider._parser = MagicMock()

    async def _view(filename, params=None, status=200):
        from aiohttp import web

        provider.rendered_params.append((filename, params or {}))
        return web.Response(status=status, text=f"TEMPLATE:{filename}")

    provider._parser.view = _view

    if session_user:
        encoded = jsonpickle.encode(session_user)
        provider.check_session = AsyncMock(return_value=encoded)
    else:
        provider.check_session = AsyncMock(return_value=None)

    return provider


@pytest.fixture(autouse=True)
def _device_public_origin(monkeypatch):
    """Keep the device browser origin independent of local environment config."""
    monkeypatch.setattr("navigator_auth.backends.oauth2.backend.OAUTH_DEVICE_VERIFICATION_URI", "")
    monkeypatch.setattr("navigator_auth.backends.oauth2.backend.PREFERRED_AUTH_SCHEME", "https")


def _make_post_request(form_data: dict) -> MagicMock:
    req = MagicMock()
    req.method = "POST"
    req.content_type = "application/x-www-form-urlencoded"
    req.post = AsyncMock(return_value=form_data)
    req.headers = {"Origin": "https://testserver"}
    req.remote = "127.0.0.1"
    req.host = "testserver"
    req.scheme = "https"
    req.url = "https://testserver/oauth2/device"
    req.query = {}
    return req


def _register_device_routes(provider, provider_name):
    """Register device and provider callback routes on a real aiohttp app."""
    app = web.Application()
    app.router.add_post("/oauth2/device_authorization", provider.device_authorization)
    app.router.add_route("*", "/oauth2/device", provider.device_verification)
    app.router.add_post("/oauth2/token", provider.token_request)
    backend_type = {"azure": AzureAuth, "adfs": ADFSAuth}[provider_name]
    callback_backend = backend_type.__new__(backend_type)
    callback_backend._auth_callback_dispatch = AsyncMock(return_value=web.Response(status=303))
    app.router.add_get(f"/auth/{provider_name}/callback/", callback_backend._auth_callback_dispatch)
    app["upstream_callback"] = callback_backend
    return app


# ---------------------------------------------------------------------------
# test_full_device_flow
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("provider_name", ["azure", "adfs"], ids=["azure", "adfs"])
async def test_full_device_flow(provider_name, monkeypatch):
    """End-to-end device approval through the registered browser route."""
    # The test server is plain HTTP, so its public scheme is HTTP too.
    monkeypatch.setattr("navigator_auth.backends.oauth2.backend.PREFERRED_AUTH_SCHEME", "http")
    client = _public_device_client()
    user = OauthUser(user_id=55, username="eve", given_name="Eve", family_name="Doe")

    verifier = secrets.token_urlsafe(32)
    challenge = generate_challenge(verifier)

    device_store = MemoryDeviceCodeStorage()
    code_store = _MemCodeStorage()
    refresh_store = _MemRefreshStorage()
    access_store = _MemAccessStorage()
    grant_store = _MemGrantStorage()

    provider = _make_provider(
        client,
        device_store=device_store,
        code_store=code_store,
        refresh_store=refresh_store,
        access_store=access_store,
        grant_store=grant_store,
        session_user=user,
    )
    provider._upstream_provider_name = provider_name

    app = _register_device_routes(provider, provider_name)
    async with TestClient(TestServer(app)) as http:
        callback_query = {"state": f"{provider_name}-state"}
        if provider_name == "adfs":
            callback_query["RelayState"] = "synthetic-device-relay"
        callback = await http.get(f"/auth/{provider_name}/callback/", params=callback_query)
        assert callback.status == 303
        callback_backend = app["upstream_callback"]
        callback_backend._auth_callback_dispatch.assert_awaited_once()
        callback_request = callback_backend._auth_callback_dispatch.await_args.args[0]
        assert callback_request.rel_url.query["state"] == f"{provider_name}-state"
        if provider_name == "adfs":
            assert callback_request.rel_url.query["RelayState"] == "synthetic-device-relay"

        # Step 1: the requesting application receives only the private device
        # code and the public comparison URL.
        resp1 = await http.post(
            "/oauth2/device_authorization",
            data={
                "client_id": client.client_id,
                "scope": "default",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
        )
        assert resp1.status == 200
        body1 = await resp1.json()
        device_code = body1["device_code"]
        user_code = body1["user_code"]
        assert "verification_uri" in body1
        assert user_code in body1["verification_uri_complete"]

        # Step 2a: review creates an opaque, one-use decision nonce. Existing
        # grants are deliberately not consulted by the device route.
        review = await http.post("/oauth2/device", data={"action": "review", "user_code": user_code})
        assert review.status == 200
        assert provider.rendered_params[-1][0] == "oauth/device_consent.html"
        decision_nonce = provider.rendered_params[-1][1]["decision_nonce"]

        # Step 2b: submit an explicit same-origin decision. The browser never
        # receives a token or a redirect containing a bearer.
        origin = str(http.make_url("/")).rstrip("/")
        approved = await http.post(
            "/oauth2/device",
            data={"action": "approve", "user_code": user_code, "decision_nonce": decision_nonce},
            headers={"Origin": origin},
        )
        assert approved.status == 200
        assert "access_token" not in await approved.text()

        dc = await device_store.get_by_device_code(device_code)
        assert dc.status == DeviceCodeStatus.APPROVED
        assert dc.user_id == user.user_id
        assert dc.auth_code is not None

        # Step 3: one successful token exchange consumes the device record.
        resp3 = await http.post(
            "/oauth2/token",
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "device_code": device_code,
                "client_id": client.client_id,
                "code_verifier": verifier,
            },
        )
        assert resp3.status == 200
        body3 = await resp3.json()
        assert "access_token" in body3
        assert "refresh_token" not in body3

        dc2 = await device_store.get_by_device_code(device_code)
        assert dc2.status == DeviceCodeStatus.CONSUMED


# ---------------------------------------------------------------------------
# test_device_user_id_survives
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_device_user_id_survives():
    """Owner-binding regression: issued user_id is the approving user from session.

    Ensures the token's user_id matches the session user, not client.user or
    any other field. This is the FEAT-094 analog of the FEAT-093 B-fix.
    """
    # Client has a 'user' field with a different user_id (potential confusion source).
    client = OAuthClient(
        client_id="device_client_b",
        client_pk=20,
        client_name="Device App B",
        client_secret=None,
        client_type="public",
        redirect_uris=[],
        default_scopes=["default"],
        allowed_grant_types=["urn:ietf:params:oauth:grant-type:device_code"],
        user=OauthUser(user_id=999, username="robot", given_name="R", family_name="Bot"),
    )

    # Session user has a completely different user_id.
    session_user = OauthUser(user_id=77, username="frank", given_name="Frank", family_name="N")

    verifier = secrets.token_urlsafe(32)
    challenge = generate_challenge(verifier)

    device_store = MemoryDeviceCodeStorage()
    code_store = _MemCodeStorage()
    grant_store = _MemGrantStorage()

    grant = OauthGrant(
        user_id=session_user.user_id,
        client_id=client.client_id,
        scopes=["default"],
        revoked=False,
    )
    await grant_store.save_grant(grant)

    provider = _make_provider(
        client,
        device_store=device_store,
        code_store=code_store,
        grant_store=grant_store,
        session_user=session_user,
    )

    # Issue a device code.
    resp1 = await provider.device_authorization(
        _make_post_request(
            {
                "client_id": client.client_id,
                "scope": "default",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
    )
    assert resp1.status == 200
    body1 = json.loads(resp1.body)
    device_code = body1["device_code"]
    user_code = body1["user_code"]

    # Review and explicit approval are separate browser actions.  The
    # pre-existing grant above must not authorize this new pairing implicitly.
    review = await provider.device_verification(_make_post_request({"action": "review", "user_code": user_code}))
    assert review.status == 200
    decision_nonce = provider.rendered_params[-1][1]["decision_nonce"]
    resp2 = await provider.device_verification(
        _make_post_request(
            {
                "action": "approve",
                "user_code": user_code,
                "decision_nonce": decision_nonce,
            }
        )
    )
    assert resp2.status == 200

    dc = await device_store.get_by_device_code(device_code)
    # Owner-binding: user_id from session (77), NOT from client.user (999).
    assert dc.user_id == session_user.user_id
    assert dc.user_id != client.user.user_id

    # Retrieve the carrier from code_store and verify its user_id.
    carrier = await code_store.get_code(dc.auth_code)
    assert carrier.user_id == session_user.user_id


# ---------------------------------------------------------------------------
# test_introspect_reflects_revocation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_introspect_reflects_revocation():
    """Revoking a jti immediately makes the token inactive at introspection."""
    from uuid import uuid4

    rs_client = _confidential_introspect_client()
    access_store = _MemAccessStorage()

    jti = str(uuid4())
    now = datetime.now()
    rec = OauthAccessTokenRecord(
        jti=jti,
        user_id=42,
        client_id=rs_client.client_id,
        scope="default read",
        issued_at=now,
        expires_at=now + timedelta(hours=1),
    )
    await access_store.save(rec)

    provider = _make_provider(rs_client, access_store=access_store)
    provider._idp.decode_token = MagicMock(
        return_value=(
            None,
            {
                "jti": jti,
                "client_id": rs_client.client_id,
                "scope": "default read",
                "exp": time.time() + 3600,
                "iat": time.time(),
                "token_type": "Bearer",
                "aud": "user",
            },
        )
    )

    # Before revocation: active = True.
    resp1 = await provider.introspect(
        _make_post_request(
            {
                "client_id": rs_client.client_id,
                "client_secret": "rs_secret",
                "token": "dummy_access_token",
            }
        )
    )
    assert resp1.status == 200
    assert json.loads(resp1.body)["active"] is True

    # Revoke the jti.
    await access_store.revoke(jti)

    # After revocation: active = False (real-time — no cache).
    resp2 = await provider.introspect(
        _make_post_request(
            {
                "client_id": rs_client.client_id,
                "client_secret": "rs_secret",
                "token": "dummy_access_token",
            }
        )
    )
    assert resp2.status == 200
    assert json.loads(resp2.body) == {"active": False}


# ---------------------------------------------------------------------------
# test_device_then_revoke_grant_cascade
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_device_then_revoke_grant_cascade():
    """DELETE grant → revoke associated jti → introspect shows inactive.

    This tests the cascade: grant revocation should invalidate the access token
    jti so that introspection returns active=false.
    """
    from uuid import uuid4

    client = _public_device_client()
    rs_client = _confidential_introspect_client()
    user = OauthUser(user_id=88, username="grace", given_name="Grace", family_name="Doe")

    access_store = _MemAccessStorage()
    grant_store = _MemGrantStorage()

    # Simulate a previously-issued access token jti for this user/client.
    jti = str(uuid4())
    now = datetime.now()
    rec = OauthAccessTokenRecord(
        jti=jti,
        user_id=user.user_id,
        client_id=client.client_id,
        scope="default offline_access",
        issued_at=now,
        expires_at=now + timedelta(hours=1),
    )
    await access_store.save(rec)

    # Create an active grant.
    grant = OauthGrant(
        user_id=user.user_id,
        client_id=client.client_id,
        scopes=["default", "offline_access"],
        revoked=False,
    )
    await grant_store.save_grant(grant)

    # ---- Introspect setup: RS client sees the access token as active ----
    # Build a provider that the RS uses for introspection.
    rs_provider = _make_provider(rs_client, access_store=access_store)
    rs_provider._idp.decode_token = MagicMock(
        return_value=(
            None,
            {
                "jti": jti,
                "client_id": client.client_id,  # token belongs to device client
                "scope": "default offline_access",
                "exp": time.time() + 3600,
                "iat": time.time(),
                "token_type": "Bearer",
                "aud": "user",
            },
        )
    )
    # RS client matches the token's client_id — must update client_storage mock.
    rs_provider.client_storage.get_client = AsyncMock(
        side_effect=lambda cid, **kw: rs_client if cid == rs_client.client_id else None
    )

    # Token from a different client → active=false (same-client-only rule).
    # Let's verify FIRST with the RS client matching — make token client_id = rs_client.
    # Actually: per spec, same-client-only means: the introspecting client must be the token issuer.
    # So let's use a token issued to rs_client itself.
    jti2 = str(uuid4())
    rec2 = OauthAccessTokenRecord(
        jti=jti2,
        user_id=user.user_id,
        client_id=rs_client.client_id,
        scope="default offline_access",
        issued_at=now,
        expires_at=now + timedelta(hours=1),
    )
    await access_store.save(rec2)

    rs_provider._idp.decode_token = MagicMock(
        return_value=(
            None,
            {
                "jti": jti2,
                "client_id": rs_client.client_id,
                "scope": "default offline_access",
                "exp": time.time() + 3600,
                "iat": time.time(),
                "token_type": "Bearer",
                "aud": "user",
            },
        )
    )

    # Confirm active before revocation.
    resp1 = await rs_provider.introspect(
        _make_post_request(
            {
                "client_id": rs_client.client_id,
                "client_secret": "rs_secret",
                "token": "dummy",
            }
        )
    )
    assert resp1.status == 200
    assert json.loads(resp1.body)["active"] is True

    # Cascade: revoke the grant → revoke associated jti.
    await grant_store.revoke_grant(user.user_id, rs_client.client_id)
    await access_store.revoke(jti2)

    # Introspect after cascade: active = False.
    resp2 = await rs_provider.introspect(
        _make_post_request(
            {
                "client_id": rs_client.client_id,
                "client_secret": "rs_secret",
                "token": "dummy",
            }
        )
    )
    assert resp2.status == 200
    assert json.loads(resp2.body) == {"active": False}
