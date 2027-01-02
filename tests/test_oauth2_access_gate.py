"""Tests for FEAT-095 TASK-042 — per-client access gate + approval queue.

Covers spec §4:
  test_gate_blocks_before_consent, test_gate_disabled_by_default,
  test_gate_revoke_cascade, test_gate_device_flow, test_gate_pending_queue
  + test_gate_lifecycle (activate → works → deactivate → revoked everywhere)
"""

from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web

from navigator_auth.backends.oauth2.client_access import (
    STATUS_ACTIVE,
    STATUS_PENDING,
    STATUS_REVOKED,
    MemoryClientAccessStorage,
    get_client_access_storage,
)
from navigator_auth.backends.oauth2.models import OAuthClient

USER_ID = 42
CLIENT_UID = "cli_mcp_9f3a"
REDIRECT_URI = "https://claude.ai/api/mcp/auth_callback"
STATE = "csrfSTATE123"


def _client(gated: bool = True) -> OAuthClient:
    return OAuthClient(
        client_id=CLIENT_UID,
        client_name="Claude",
        client_type="public",
        redirect_uris=[REDIRECT_URI],
        enforce_access_gate=gated,
        registration_source="dcr",
        allowed_grant_types=["authorization_code", "refresh_token"],
    )


@pytest.fixture
def storage():
    return MemoryClientAccessStorage()


@pytest.fixture
def provider(storage):
    from navigator_auth.backends.oauth2.backend import Oauth2Provider

    prov = Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
    prov.client_access_storage = storage

    # FEAT-106 review fixes TASK-185: this memory harness has no authdb.
    @asynccontextmanager
    async def _no_generation(request, user_id):
        yield None, 0

    prov._user_generation = _no_generation
    prov._generation_ok = AsyncMock(return_value=True)
    return prov


def _request():
    request = MagicMock()
    request.app = {}
    return request


class _Reviews:
    """Dict-backed consent review store with single-use reads."""

    def __init__(self):
        self.records = {}

    async def set(self, key, payload, ttl):
        assert 0 < ttl <= 600
        self.records[key] = dict(payload)

    async def getdel(self, key):
        return self.records.pop(key, None)


def _browser_session(request, session_id="sid-1"):
    session = SimpleNamespace(session_id=session_id)
    request.get = lambda key, default=None: session if key == "session" else default


async def _review(provider, request):
    """GET the review of the pending approval and put its handle in the POST."""
    approval = provider.get_payload.return_value
    provider.get_payload.return_value = {k: v for k, v in approval.items() if k != "action"}
    provider._parser = SimpleNamespace(view=AsyncMock(return_value=web.Response(text="consent")))
    request.method = "GET"
    response = await provider.consent(request)
    assert response.status == 200, response.body
    params = provider._parser.view.await_args.kwargs["params"]
    provider.get_payload.return_value = {**approval, "approval_handle": params["approval_handle"]}
    request.method = "POST"
    return params


# ---------------------------------------------------------------------------
# Storage semantics
# ---------------------------------------------------------------------------


class TestGateStorage:
    @pytest.mark.asyncio
    async def test_check_fails_closed_for_unknown_user(self, storage):
        assert await storage.check(USER_ID, CLIENT_UID) is False

    @pytest.mark.asyncio
    async def test_grant_then_check(self, storage):
        row = await storage.grant(USER_ID, CLIENT_UID, granted_by=1)
        assert row.status == STATUS_ACTIVE
        assert await storage.check(USER_ID, CLIENT_UID) is True

    @pytest.mark.asyncio
    async def test_revoke_then_check(self, storage):
        await storage.grant(USER_ID, CLIENT_UID, granted_by=1)
        assert await storage.revoke(USER_ID, CLIENT_UID) is True
        assert await storage.check(USER_ID, CLIENT_UID) is False

    @pytest.mark.asyncio
    async def test_access_is_per_client(self, storage):
        await storage.grant(USER_ID, CLIENT_UID, granted_by=1)
        assert await storage.check(USER_ID, "other_client") is False

    @pytest.mark.asyncio
    async def test_access_is_per_user(self, storage):
        await storage.grant(USER_ID, CLIENT_UID, granted_by=1)
        assert await storage.check(999, CLIENT_UID) is False

    @pytest.mark.asyncio
    async def test_list_for_client(self, storage):
        await storage.grant(1, CLIENT_UID, granted_by=1)
        await storage.grant(2, CLIENT_UID, granted_by=1)
        await storage.grant(3, "other", granted_by=1)
        rows = await storage.list_for_client(CLIENT_UID)
        assert {r.user_id for r in rows} == {1, 2}

    def test_factory_returns_expected_tiers(self):
        from navigator_auth.backends.oauth2.client_access import (
            MemoryClientAccessStorage as Mem,
            PostgresClientAccessStorage as Pg,
        )

        assert isinstance(get_client_access_storage("memory"), Mem)
        assert isinstance(get_client_access_storage("postgres"), Pg)


# ---------------------------------------------------------------------------
# Approval queue (D7)
# ---------------------------------------------------------------------------


class TestApprovalQueue:
    @pytest.mark.asyncio
    async def test_gate_pending_queue_no_duplicates(self, storage):
        """Repeated denied attempts upsert exactly one pending row."""
        for _ in range(5):
            await storage.request_access(USER_ID, CLIENT_UID)

        rows = await storage.list_for_client(CLIENT_UID)
        assert len(rows) == 1
        assert rows[0].status == STATUS_PENDING
        assert await storage.check(USER_ID, CLIENT_UID) is False

    @pytest.mark.asyncio
    async def test_approve_activates(self, storage):
        await storage.request_access(USER_ID, CLIENT_UID)
        row = await storage.approve(USER_ID, CLIENT_UID, granted_by=7)
        assert row.status == STATUS_ACTIVE
        assert row.granted_by == 7
        assert await storage.check(USER_ID, CLIENT_UID) is True

    @pytest.mark.asyncio
    async def test_reject_keeps_user_denied(self, storage):
        await storage.request_access(USER_ID, CLIENT_UID)
        assert await storage.reject(USER_ID, CLIENT_UID) is True
        assert await storage.check(USER_ID, CLIENT_UID) is False
        row = await storage.get(USER_ID, CLIENT_UID)
        assert row.status == STATUS_REVOKED

    @pytest.mark.asyncio
    async def test_list_pending_is_the_queue(self, storage):
        await storage.request_access(1, CLIENT_UID)
        await storage.request_access(2, CLIENT_UID)
        await storage.grant(3, CLIENT_UID, granted_by=1)
        pending = await storage.list_pending(CLIENT_UID)
        assert {r.user_id for r in pending} == {1, 2}

    @pytest.mark.asyncio
    async def test_request_never_downgrades_active(self, storage):
        await storage.grant(USER_ID, CLIENT_UID, granted_by=1)
        await storage.request_access(USER_ID, CLIENT_UID)
        assert await storage.check(USER_ID, CLIENT_UID) is True

    @pytest.mark.asyncio
    async def test_request_never_reopens_revoked(self, storage):
        """A revoked user cannot re-queue themselves back into pending."""
        await storage.grant(USER_ID, CLIENT_UID, granted_by=1)
        await storage.revoke(USER_ID, CLIENT_UID)
        await storage.request_access(USER_ID, CLIENT_UID)
        row = await storage.get(USER_ID, CLIENT_UID)
        assert row.status == STATUS_REVOKED

    @pytest.mark.asyncio
    async def test_approve_requires_a_pending_row(self, storage):
        assert await storage.approve(USER_ID, CLIENT_UID, granted_by=1) is None

    @pytest.mark.asyncio
    async def test_reject_requires_a_pending_row(self, storage):
        await storage.grant(USER_ID, CLIENT_UID, granted_by=1)
        assert await storage.reject(USER_ID, CLIENT_UID) is False
        assert await storage.check(USER_ID, CLIENT_UID) is True


# ---------------------------------------------------------------------------
# Enforcement
# ---------------------------------------------------------------------------


class TestGateEnforcement:
    @pytest.mark.asyncio
    async def test_gate_disabled_by_default(self, provider, monkeypatch):
        """Global switch off + client flag off ⇒ FEAT-093 behaviour."""
        monkeypatch.setattr(
            "navigator_auth.backends.oauth2.backend.OAUTH_ACCESS_GATE_ENABLED",
            False,
        )
        result = await provider._enforce_access_gate(_request(), _client(gated=False), USER_ID, REDIRECT_URI, STATE)
        assert result is None
        # Nothing was queued either — the gate is entirely inert.
        assert await provider.client_access_storage.list_for_client(CLIENT_UID) == []

    @pytest.mark.asyncio
    async def test_gate_blocks_before_consent(self, provider, monkeypatch):
        """Non-activated user ⇒ access_denied redirect carrying state."""
        monkeypatch.setattr(
            "navigator_auth.backends.oauth2.backend.OAUTH_ACCESS_GATE_ENABLED",
            False,
        )
        response = await provider._enforce_access_gate(_request(), _client(gated=True), USER_ID, REDIRECT_URI, STATE)

        assert response is not None
        # A returned redirect (RedirectResponse), never a returned HTTPException.
        assert response.status == 302
        assert not isinstance(response, web.HTTPException)
        location = response.headers["Location"]
        assert location.startswith(REDIRECT_URI)
        assert "error=access_denied" in location
        assert f"state={STATE}" in location

    @pytest.mark.asyncio
    async def test_denied_attempt_queues_pending_row(self, provider, monkeypatch):
        monkeypatch.setattr(
            "navigator_auth.backends.oauth2.backend.OAUTH_ACCESS_GATE_QUEUE",
            True,
        )
        await provider._enforce_access_gate(_request(), _client(gated=True), USER_ID, REDIRECT_URI, STATE)
        rows = await provider.client_access_storage.list_for_client(CLIENT_UID)
        assert len(rows) == 1
        assert rows[0].status == STATUS_PENDING

    @pytest.mark.asyncio
    async def test_queue_can_be_switched_off(self, provider, monkeypatch):
        monkeypatch.setattr(
            "navigator_auth.backends.oauth2.backend.OAUTH_ACCESS_GATE_QUEUE",
            False,
        )
        await provider._enforce_access_gate(_request(), _client(gated=True), USER_ID, REDIRECT_URI, STATE)
        assert await provider.client_access_storage.list_for_client(CLIENT_UID) == []

    @pytest.mark.asyncio
    async def test_activated_user_passes(self, provider):
        await provider.client_access_storage.grant(USER_ID, CLIENT_UID, 1)
        result = await provider._enforce_access_gate(_request(), _client(gated=True), USER_ID, REDIRECT_URI, STATE)
        assert result is None

    @pytest.mark.asyncio
    async def test_global_switch_gates_every_client(self, provider, monkeypatch):
        monkeypatch.setattr(
            "navigator_auth.backends.oauth2.backend.OAUTH_ACCESS_GATE_ENABLED",
            True,
        )
        response = await provider._enforce_access_gate(_request(), _client(gated=False), USER_ID, REDIRECT_URI, STATE)
        assert response is not None

    @pytest.mark.asyncio
    async def test_gate_fails_closed_when_storage_missing(self, provider, monkeypatch):
        monkeypatch.setattr(
            "navigator_auth.backends.oauth2.backend.OAUTH_ACCESS_GATE_ENABLED",
            True,
        )
        provider.client_access_storage = None
        response = await provider._enforce_access_gate(_request(), _client(gated=True), USER_ID, REDIRECT_URI, STATE)
        assert response is not None

    @pytest.mark.asyncio
    async def test_gate_fails_closed_when_storage_errors(self, provider):
        provider.client_access_storage = MagicMock()
        provider.client_access_storage.check = AsyncMock(side_effect=RuntimeError("redis down"))
        provider.client_access_storage.request_access = AsyncMock()
        response = await provider._enforce_access_gate(_request(), _client(gated=True), USER_ID, REDIRECT_URI, STATE)
        assert response is not None

    @pytest.mark.asyncio
    async def test_denial_without_redirect_uri_renders_error(self, provider):
        """No validated redirect_uri ⇒ render, never emit a bare redirect."""
        response = await provider._enforce_access_gate(_request(), _client(gated=True), USER_ID, None, "")
        assert response.status == 403
        assert "Location" not in response.headers
        assert b"access_denied" in response.body

    @pytest.mark.asyncio
    async def test_denial_omits_state_when_absent(self, provider):
        response = await provider._enforce_access_gate(_request(), _client(gated=True), USER_ID, REDIRECT_URI, "")
        assert "state=" not in response.headers["Location"]


# ---------------------------------------------------------------------------
# Every issuance path must be gated
# ---------------------------------------------------------------------------


class TestConsentEndpointIsGated:
    """Regression: /oauth2/consent minted codes without consulting the gate.

    The gate was enforced in `authorize` and in device verification, but the
    consent POST handler calls `_issue_code` on its own.  An authenticated but
    non-activated user could therefore skip `/oauth2/authorize` entirely,
    POST straight to `/oauth2/consent`, and receive a valid authorization
    code — defeating the gate completely.  With the default
    AUTH_MISSING_ACCOUNT="create", any upstream login self-provisions an
    account, so this was reachable by anyone.
    """

    @staticmethod
    def _consent_provider(provider, gated=True):
        from navigator_auth.backends.oauth2.pkce import generate_challenge

        user = MagicMock()
        user.user_id = USER_ID
        provider._idp.user_from_id = AsyncMock(return_value=user)
        provider.check_session = AsyncMock(return_value={"user_id": USER_ID})
        provider._decode_session_user = MagicMock(return_value=user)
        provider.get_payload = AsyncMock(
            return_value={
                "action": "approve",
                "client_id": CLIENT_UID,
                "redirect_uri": REDIRECT_URI,
                "scope": "default",
                "state": STATE,
                "code_challenge": generate_challenge("v" * 50),
                "code_challenge_method": "S256",
            }
        )
        provider._flow_store = getattr(provider, "_flow_store", None) or _Reviews()
        request = MagicMock()
        request.method = "POST"
        _browser_session(request)
        return request

    @pytest.fixture
    def consent_provider(self, provider):
        """Provider with the storages `consent` touches."""
        from navigator_auth.backends.oauth2.client_backend import (
            MemoryClientStorage,
        )

        class _Codes:
            def __init__(self):
                self.codes = {}

            async def save_code(self, code_obj):
                self.codes[code_obj.code] = code_obj
                return True

        class _Grants:
            def __init__(self):
                self.grants = {}

            async def save_grant(self, grant):
                self.grants[(grant.user_id, grant.client_id, grant.resource)] = grant
                return True

            async def get_grant(self, user_id, client_id, *, resource=None):
                return self.grants.get((user_id, client_id, resource))

        provider.client_storage = MemoryClientStorage()
        provider.code_storage = _Codes()
        provider.grant_storage = _Grants()
        return provider

    @pytest.mark.asyncio
    async def test_consent_denies_a_non_activated_user(self, consent_provider):
        # Genuine review first, so only the gate can be what refuses the approval.
        await consent_provider.client_storage.save_client(_client(gated=False))
        request = self._consent_provider(consent_provider)
        await _review(consent_provider, request)
        await consent_provider.client_storage.save_client(_client(gated=True))

        response = await consent_provider.consent(request)

        assert consent_provider.code_storage.codes == {}, (
            "the gate was bypassed: /oauth2/consent issued a code to a " "non-activated user"
        )
        assert response.status == 302
        location = response.headers["Location"]
        assert "error=access_denied" in location
        assert f"state={STATE}" in location

    @pytest.mark.asyncio
    async def test_consent_queues_the_denied_attempt(self, consent_provider):
        await consent_provider.client_storage.save_client(_client(gated=False))
        request = self._consent_provider(consent_provider)
        await _review(consent_provider, request)
        await consent_provider.client_storage.save_client(_client(gated=True))
        await consent_provider.consent(request)

        pending = await consent_provider.client_access_storage.list_pending(CLIENT_UID)
        assert [p.user_id for p in pending] == [USER_ID]

    @pytest.mark.asyncio
    async def test_consent_allows_an_activated_user(self, consent_provider):
        await consent_provider.client_storage.save_client(_client(gated=True))
        await consent_provider.client_access_storage.grant(USER_ID, CLIENT_UID, 1)

        request = self._consent_provider(consent_provider)
        await _review(consent_provider, request)
        # A successful issuance redirects by raising HTTPFound.
        with pytest.raises(web.HTTPFound) as issued:
            await consent_provider.consent(request)

        assert len(consent_provider.code_storage.codes) == 1
        assert "code=" in issued.value.location

    @pytest.mark.asyncio
    async def test_consent_unaffected_when_the_gate_is_off(self, consent_provider, monkeypatch):
        monkeypatch.setattr(
            "navigator_auth.backends.oauth2.backend.OAUTH_ACCESS_GATE_ENABLED",
            False,
        )
        await consent_provider.client_storage.save_client(_client(gated=False))
        request = self._consent_provider(consent_provider)
        await _review(consent_provider, request)

        with pytest.raises(web.HTTPFound):
            await consent_provider.consent(request)

        assert len(consent_provider.code_storage.codes) == 1

    def test_every_issue_code_call_site_is_gated(self):
        """Structural guard: no new ungated path to _issue_code creeps in."""
        import inspect
        from navigator_auth.backends.oauth2.backend import Oauth2Provider

        for method in (Oauth2Provider.authorize, Oauth2Provider.consent):
            source = inspect.getsource(method)
            if "_issue_code" in source:
                assert "_enforce_access_gate" in source, f"{method.__name__} issues codes without a gate check"


# ---------------------------------------------------------------------------
# Device-flow parity
# ---------------------------------------------------------------------------


class TestDeviceFlowGate:
    def test_gate_device_flow_is_wired(self):
        """The gate must cover device verification or it is bypassable."""
        import inspect
        from navigator_auth.backends.oauth2.backend import Oauth2Provider

        source = inspect.getsource(Oauth2Provider.device_verification)
        assert "_enforce_access_gate" in source

    def test_gate_authorize_is_wired_before_consent(self):
        import inspect
        from navigator_auth.backends.oauth2.backend import Oauth2Provider

        source = inspect.getsource(Oauth2Provider.authorize)
        assert "_enforce_access_gate" in source
        # The gate must run before the consent-skip / consent handoff.
        assert source.index("_enforce_access_gate") < source.index("nav_oauth2_consent")

    @pytest.mark.asyncio
    async def test_device_denial_renders_not_redirects(self, provider):
        """The device flow has no redirect_uri to send the user to."""
        owner = MagicMock()
        owner.user_id = USER_ID
        provider._idp.user_from_id = AsyncMock(return_value=owner)
        response = await provider._enforce_access_gate(
            _request(), _client(gated=True), USER_ID, redirect_uri=None, state=""
        )
        assert response.status == 403


# ---------------------------------------------------------------------------
# Deactivation cascade
# ---------------------------------------------------------------------------


class _Grants:
    def __init__(self):
        self.revoked = []

    async def revoke_grant(self, user_id, client_id):
        self.revoked.append((user_id, client_id))
        return True


class _RefreshTokens:
    def __init__(self, tokens):
        self._tokens = tokens
        self.chains = []

    async def list_tokens(self, user_id):
        return self._tokens

    async def revoke_chain(self, refresh_token):
        self.chains.append(refresh_token)


class _FakeJtiRedis:
    def __init__(self, records):
        self.records = records

    async def scan_iter(self, match=None):
        for key in list(self.records):
            yield key

    async def get(self, key):
        import json as _json

        value = self.records.get(key)
        return _json.dumps(value) if value else None


class _AccessTokens:
    prefix = "oauth2:jti:"
    revoked_prefix = "oauth2:jti:revoked:"

    def __init__(self, records):
        self.redis = _FakeJtiRedis(records)
        self.revoked = []

    async def revoke(self, jti):
        self.revoked.append(jti)
        return True


def _refresh(token, client_uid, revoked=False):
    rt = MagicMock()
    rt.refresh_token = token
    rt.revoked = revoked
    rt.client = MagicMock()
    rt.client.client_id = client_uid
    return rt


class TestRevocationCascade:
    @pytest.mark.asyncio
    async def test_gate_revoke_cascade(self, provider):
        """Grants, refresh chains and live jtis all go."""
        provider.grant_storage = _Grants()
        provider.refresh_token_storage = _RefreshTokens(
            [
                _refresh("rt-mine-1", CLIENT_UID),
                _refresh("rt-mine-2", CLIENT_UID),
                _refresh("rt-other", "another_client"),
                _refresh("rt-already", CLIENT_UID, revoked=True),
            ]
        )
        provider.access_token_storage = _AccessTokens(
            {
                "oauth2:jti:aaa": {
                    "jti": "aaa",
                    "user_id": USER_ID,
                    "client_id": CLIENT_UID,
                    "revoked": False,
                },
                "oauth2:jti:bbb": {
                    "jti": "bbb",
                    "user_id": USER_ID,
                    "client_id": "another_client",
                    "revoked": False,
                },
                "oauth2:jti:ccc": {
                    "jti": "ccc",
                    "user_id": 999,
                    "client_id": CLIENT_UID,
                    "revoked": False,
                },
                "oauth2:jti:ddd": {
                    "jti": "ddd",
                    "user_id": USER_ID,
                    "client_id": CLIENT_UID,
                    "revoked": True,
                },
            }
        )

        result = await provider.cascade_access_revocation(USER_ID, CLIENT_UID)

        assert result["grants"] == 1
        assert provider.grant_storage.revoked == [(USER_ID, CLIENT_UID)]
        # Only this client's live chains.
        assert set(provider.refresh_token_storage.chains) == {"rt-mine-1", "rt-mine-2"}
        # Only this (user, client)'s live jtis.
        assert provider.access_token_storage.revoked == ["aaa"]
        assert result["access_tokens"] == 1

    @pytest.mark.asyncio
    async def test_cascade_skips_revocation_markers(self, provider):
        provider.grant_storage = None
        provider.refresh_token_storage = None
        provider.access_token_storage = _AccessTokens(
            {
                "oauth2:jti:revoked:aaa": {
                    "jti": "aaa",
                    "user_id": USER_ID,
                    "client_id": CLIENT_UID,
                    "revoked": False,
                },
            }
        )
        result = await provider.cascade_access_revocation(USER_ID, CLIENT_UID)
        assert result["access_tokens"] == 0
        assert provider.access_token_storage.revoked == []

    @pytest.mark.asyncio
    async def test_cascade_survives_storage_failures(self, provider):
        """A partial failure must not abort the rest of the cascade."""
        provider.grant_storage = MagicMock()
        provider.grant_storage.revoke_grant = AsyncMock(side_effect=RuntimeError("boom"))
        provider.refresh_token_storage = _RefreshTokens([_refresh("rt-1", CLIENT_UID)])
        provider.access_token_storage = None

        result = await provider.cascade_access_revocation(USER_ID, CLIENT_UID)

        assert result["grants"] == 0
        assert provider.refresh_token_storage.chains == ["rt-1"]


# ---------------------------------------------------------------------------
# End-to-end lifecycle
# ---------------------------------------------------------------------------


class TestGateLifecycle:
    @pytest.mark.asyncio
    async def test_gate_lifecycle(self, provider):
        """denied → queued → approved → works → revoked → denied again."""
        client = _client(gated=True)
        request = _request()
        storage = provider.client_access_storage

        # 1. First attempt is denied and queued.
        denied = await provider._enforce_access_gate(request, client, USER_ID, REDIRECT_URI, STATE)
        assert denied is not None
        queue = await storage.list_pending(CLIENT_UID)
        assert [r.user_id for r in queue] == [USER_ID]

        # 2. An admin approves.
        await storage.approve(USER_ID, CLIENT_UID, granted_by=1)

        # 3. Authorization now proceeds.
        assert await provider._enforce_access_gate(request, client, USER_ID, REDIRECT_URI, STATE) is None

        # 4. Deactivation cascades.
        provider.grant_storage = _Grants()
        provider.refresh_token_storage = _RefreshTokens([_refresh("rt-live", CLIENT_UID)])
        provider.access_token_storage = _AccessTokens(
            {
                "oauth2:jti:live": {
                    "jti": "live",
                    "user_id": USER_ID,
                    "client_id": CLIENT_UID,
                    "revoked": False,
                }
            }
        )
        assert await storage.revoke(USER_ID, CLIENT_UID) is True
        cascade = await provider.cascade_access_revocation(USER_ID, CLIENT_UID)
        assert cascade == {"grants": 1, "refresh_chains": 1, "access_tokens": 1}

        # 5. A new authorize is denied again.
        assert await provider._enforce_access_gate(request, client, USER_ID, REDIRECT_URI, STATE) is not None
        # And the revoked row was not silently re-queued as pending.
        assert (await storage.get(USER_ID, CLIENT_UID)).status == STATUS_REVOKED


# ---------------------------------------------------------------------------
# Gate enforcement on the refresh grant
# ---------------------------------------------------------------------------


class TestRefreshGrantIsGated:
    """Regression: refresh tokens outlived a gate policy change.

    `cascade_access_revocation` handles the admin revoke path, but an
    operator who simply turns `OAUTH_ACCESS_GATE_ENABLED` on (or sets
    `enforce_access_gate` on an existing client) does not walk existing
    tokens.  Without a check on the refresh grant, tokens minted while the
    client was ungated kept working indefinitely.
    """

    @pytest.fixture
    def refresh_provider(self, provider):
        from navigator_auth.backends.oauth2.client_backend import (
            MemoryClientStorage,
        )

        class _Refresh:
            def __init__(self):
                self.tokens = {}
                self.chains = []

            async def get_token(self, token):
                return self.tokens.get(token)

            async def revoke_chain(self, token):
                self.chains.append(token)

        provider.client_storage = MemoryClientStorage()
        provider.refresh_token_storage = _Refresh()
        return provider

    @staticmethod
    def _token(client, revoked=False):
        from datetime import datetime, timedelta

        rt = MagicMock()
        rt.refresh_token = "rt-live"
        rt.public_device = False
        rt.resource = None
        rt.revoked = revoked
        rt.revoked_reason = None
        rt.user_id = USER_ID
        rt.generation = 0
        rt.client = client
        rt.scope = "default"
        # Real datetimes: past the gate the handler runs genuine expiry checks.
        now = datetime.now()
        rt.issued_at = now
        rt.expires_at = now + timedelta(days=30)
        rt.absolute_expires_at = now + timedelta(days=90)
        return rt

    async def _refresh(self, provider, client):
        """Drive the refresh grant; returns the gate's response, or None.

        Past the gate the handler goes on to mint a token, which needs a real
        IdP.  These tests only care whether the gate let the request through,
        so anything raised beyond it is reported as "permitted".
        """
        await provider.client_storage.save_client(client)
        provider.refresh_token_storage.tokens["rt-live"] = self._token(client)
        try:
            return await provider._handle_refresh_token(
                {"refresh_token": "rt-live", "client_id": CLIENT_UID}, MagicMock()
            )
        except Exception:
            # Got past the gate and failed while minting — that is a pass here.
            return None

    @pytest.mark.asyncio
    async def test_refresh_denied_for_a_non_activated_user(self, refresh_provider):
        import json

        response = await self._refresh(refresh_provider, _client(gated=True))

        assert response.status == 400
        assert json.loads(response.body)["error"] == "invalid_grant"

    @pytest.mark.asyncio
    async def test_denied_refresh_kills_the_chain(self, refresh_provider):
        """A withdrawn user should not keep a live family of tokens."""
        await self._refresh(refresh_provider, _client(gated=True))
        assert refresh_provider.refresh_token_storage.chains == ["rt-live"]

    @pytest.mark.asyncio
    async def test_refresh_proceeds_for_an_activated_user(self, refresh_provider):
        """An activated user gets past the gate."""
        await refresh_provider.client_access_storage.grant(USER_ID, CLIENT_UID, 1)

        response = await self._refresh(refresh_provider, _client(gated=True))

        # The gate neither denied nor killed the chain.
        assert refresh_provider.refresh_token_storage.chains == []
        assert response is None or response.status != 400

    @pytest.mark.asyncio
    async def test_refresh_unaffected_when_gate_is_off(self, refresh_provider, monkeypatch):
        monkeypatch.setattr(
            "navigator_auth.backends.oauth2.backend.OAUTH_ACCESS_GATE_ENABLED",
            False,
        )
        response = await self._refresh(refresh_provider, _client(gated=False))
        assert refresh_provider.refresh_token_storage.chains == []
        assert response is None or response.status != 400


# ---------------------------------------------------------------------------
# Rate-limit source identity
# ---------------------------------------------------------------------------


class TestRateLimitSourceIsNotSpoofable:
    """Regression: X-Forwarded-For was trusted unconditionally.

    Taking the LEFTMOST X-Forwarded-For value from any caller let an attacker
    reset the DCR rate-limit counter on every request, making the limit on the
    unauthenticated, open-by-default /oauth2/register endpoint meaningless.
    """

    @staticmethod
    def _request(remote, xff=None):
        request = MagicMock()
        request.remote = remote
        request.headers = {"X-Forwarded-For": xff} if xff else {}
        return request

    def test_untrusted_peer_cannot_spoof_its_identity(self, provider):
        provider._trusted_proxies = set()
        identities = {provider._client_source_ip(self._request("203.0.113.5", f"9.9.9.{i}")) for i in range(50)}
        # All 50 spoofing attempts collapse to the one real peer.
        assert identities == {"203.0.113.5"}

    def test_trusted_proxy_xff_is_honoured(self, provider):
        from navigator_auth.authorizations._client_ip import parse_proxies

        provider._trusted_proxies = parse_proxies(["10.0.0.1"])
        assert provider._client_source_ip(self._request("10.0.0.1", "198.51.100.7")) == "198.51.100.7"

    def test_left_side_injection_behind_a_trusted_proxy_is_ignored(self, provider):
        """The proxy appends what it observed on the RIGHT; the left is untrusted."""
        from navigator_auth.authorizations._client_ip import parse_proxies

        provider._trusted_proxies = parse_proxies(["10.0.0.1"])
        identities = {
            provider._client_source_ip(self._request("10.0.0.1", f"{i}.9.9.9, 198.51.100.7")) for i in range(50)
        }
        assert identities == {"198.51.100.7"}

    def test_falls_back_to_the_peer_when_no_headers(self, provider):
        provider._trusted_proxies = set()
        assert provider._client_source_ip(self._request("203.0.113.9")) == "203.0.113.9"


class TestConsentValidatesTheClientRequest:
    """consent mints codes and redirects on its own, so it checks what authorize checks."""

    @pytest.fixture
    def consent_provider(self, provider):
        return TestConsentEndpointIsGated.consent_provider.__wrapped__(self, provider)

    @staticmethod
    def _request(provider, method="POST", **overrides):
        request = TestConsentEndpointIsGated._consent_provider(provider)
        request.method = method
        provider.get_payload.return_value = {**provider.get_payload.return_value, **overrides}
        return request

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "method, overrides",
        [
            ("GET", {"redirect_uri": "https://evil.example/cb"}),
            ("GET", {"scope": "admin superuser"}),
            ("GET", {"client_id": "nobody"}),
            ("POST", {"redirect_uri": "https://evil.example/cb"}),
            ("POST", {"scope": "admin superuser"}),
            ("POST", {"action": "deny", "redirect_uri": "https://evil.example/cb"}),
            ("POST", {"action": "deny", "client_id": "nobody"}),
        ],
    )
    async def test_unregistered_values_are_rejected(self, consent_provider, method, overrides):
        await consent_provider.client_storage.save_client(_client(gated=False))

        response = await consent_provider.consent(self._request(consent_provider, method, **overrides))

        assert response.status == 400
        assert "Location" not in response.headers
        assert consent_provider.code_storage.codes == {}
        assert consent_provider.grant_storage.grants == {}

    @pytest.mark.asyncio
    async def test_deny_redirects_to_the_registered_uri(self, consent_provider):
        await consent_provider.client_storage.save_client(_client(gated=False))

        request = self._request(consent_provider)
        await _review(consent_provider, request)
        consent_provider.get_payload.return_value["action"] = "deny"

        with pytest.raises(web.HTTPFound) as denied:
            await consent_provider.consent(request)

        assert denied.value.location.startswith(REDIRECT_URI)
        assert "error=access_denied" in denied.value.location


class TestConsentReviewIsBound:
    """An approval mints only for the exact review shown, once."""

    @pytest.fixture
    def consent_provider(self, provider):
        return TestConsentEndpointIsGated.consent_provider.__wrapped__(self, provider)

    async def _reviewed(self, consent_provider, **overrides):
        await consent_provider.client_storage.save_client(_client(gated=False))
        request = TestConsentEndpointIsGated._consent_provider(consent_provider)
        consent_provider.get_payload.return_value.update(overrides)
        params = await _review(consent_provider, request)
        return request, params

    @staticmethod
    def _assert_refused(consent_provider, response):
        assert response.status == 400
        assert "Location" not in response.headers
        assert consent_provider.code_storage.codes == {}
        assert consent_provider.grant_storage.grants == {}

    async def _approve(self, consent_provider, request):
        with pytest.raises(web.HTTPFound):
            await consent_provider.consent(request)

    @pytest.mark.asyncio
    async def test_direct_post_without_a_review_is_refused(self, consent_provider):
        await consent_provider.client_storage.save_client(_client(gated=False))
        request = TestConsentEndpointIsGated._consent_provider(consent_provider)
        self._assert_refused(consent_provider, await consent_provider.consent(request))

    @pytest.mark.asyncio
    async def test_review_is_single_use(self, consent_provider):
        request, _ = await self._reviewed(consent_provider)
        await self._approve(consent_provider, request)
        response = await consent_provider.consent(request)
        assert response.status == 400
        assert len(consent_provider.code_storage.codes) == 1

    @pytest.mark.asyncio
    async def test_expired_review_is_refused(self, consent_provider):
        request, _ = await self._reviewed(consent_provider)
        consent_provider._flow_store.records.clear()
        self._assert_refused(consent_provider, await consent_provider.consent(request))

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "changed",
        [
            {"approval_handle": "forged"},
            {"scope": "default extra"},
            {"state": "other"},
            {"nonce": "added"},
            {"response_type": "code"},
            {"code_challenge": "A" * 43},
            {"resource": "https://api.example/x"},
            {"resource": ""},
        ],
        ids=["handle", "scope", "state", "nonce", "response_type", "pkce", "new_target", "empty_target"],
    )
    async def test_changed_submission_is_refused(self, consent_provider, changed):
        client = _client(gated=False)
        client.default_scopes = ["default", "extra"]
        request = TestConsentEndpointIsGated._consent_provider(consent_provider)
        await consent_provider.client_storage.save_client(client)
        await _review(consent_provider, request)
        consent_provider.get_payload.return_value.update(changed)
        self._assert_refused(consent_provider, await consent_provider.consent(request))

    @pytest.mark.asyncio
    async def test_dropped_target_is_refused(self, consent_provider):
        request, _ = await self._reviewed(consent_provider, resource="https://api.example/x")
        del consent_provider.get_payload.return_value["resource"]
        self._assert_refused(consent_provider, await consent_provider.consent(request))

    @pytest.mark.asyncio
    async def test_other_session_cannot_use_the_review(self, consent_provider):
        request, _ = await self._reviewed(consent_provider)
        _browser_session(request, "sid-2")
        self._assert_refused(consent_provider, await consent_provider.consent(request))

    @pytest.mark.asyncio
    async def test_other_owner_cannot_use_the_review(self, consent_provider):
        request, _ = await self._reviewed(consent_provider)
        consent_provider._decode_session_user.return_value = MagicMock(user_id=USER_ID + 1)
        self._assert_refused(consent_provider, await consent_provider.consent(request))

    @pytest.mark.asyncio
    async def test_missing_session_id_fails_closed(self, consent_provider):
        request, _ = await self._reviewed(consent_provider)
        request.get = lambda key, default=None: SimpleNamespace() if key == "session" else default
        self._assert_refused(consent_provider, await consent_provider.consent(request))

    @pytest.mark.asyncio
    async def test_two_tabs_keep_distinct_reviews(self, consent_provider):
        request, first = await self._reviewed(consent_provider)
        approval = dict(consent_provider.get_payload.return_value)
        consent_provider.get_payload.return_value = {**approval, "state": "tab-2"}
        second = await _review(consent_provider, request)
        assert first["approval_handle"] != second["approval_handle"]
        await self._approve(consent_provider, request)
        consent_provider.get_payload.return_value = approval
        await self._approve(consent_provider, request)
        assert len(consent_provider.code_storage.codes) == 2

    @pytest.mark.asyncio
    async def test_target_is_bound_to_grant_and_code(self, consent_provider):
        target = "https://api.example/x"
        request, params = await self._reviewed(consent_provider, resource=target)
        assert params["resource"] == target
        assert params["resource_name"] is None
        await self._approve(consent_provider, request)
        assert list(consent_provider.grant_storage.grants) == [(USER_ID, CLIENT_UID, target)]
        (code,) = consent_provider.code_storage.codes.values()
        assert code.resource == target
        assert code.resource_consent is True

    @pytest.mark.asyncio
    async def test_omitted_target_renders_no_field(self, consent_provider):
        request, params = await self._reviewed(consent_provider)
        assert params["resource"] is None
        await self._approve(consent_provider, request)
        (code,) = consent_provider.code_storage.codes.values()
        assert code.resource is None
        assert code.resource_consent is False

    @pytest.mark.asyncio
    @pytest.mark.parametrize("target", ["https://api.example/a b", "https://api.example/\u202e", "not-a-uri"])
    async def test_unreadable_target_is_never_reviewed(self, consent_provider, target):
        await consent_provider.client_storage.save_client(_client(gated=False))
        request = TestConsentEndpointIsGated._consent_provider(consent_provider)
        request.method = "GET"
        consent_provider.get_payload.return_value["resource"] = target
        self._assert_refused(consent_provider, await consent_provider.consent(request))
        assert consent_provider._flow_store.records == {}

    @pytest.mark.asyncio
    async def test_template_shows_target_and_omits_absent_one(self):
        from navigator_auth.templates import TEMPLATES_DIR, TemplateParser

        parser = TemplateParser(directory=TEMPLATES_DIR)
        base = {"client_name": "c", "scope": "default", "approval_handle": "h", "csrf_token": "t"}
        absent = await parser.render_async("oauth/consent.html", {**base, "resource": None})
        assert 'name="resource"' not in absent
        assert 'name="approval_handle" value="h"' in absent
        target = "https://api.example/?a=<b>"
        shown = await parser.render_async("oauth/consent.html", {**base, "resource": target, "resource_name": None})
        assert "Unregistered resource" in shown
        assert "https://api.example/?a=&lt;b&gt;</code>" in shown
        assert target not in shown

    @pytest.mark.asyncio
    async def test_cleanup_disconnects_the_flow_store_pool(self, provider):
        """An open flow-store pool would hang event-loop shutdown against Redis."""
        pool = SimpleNamespace(disconnect=AsyncMock())
        provider._flow_store = SimpleNamespace(_pool=pool)

        await provider.on_cleanup(app=MagicMock())

        pool.disconnect.assert_awaited_once()
        assert provider._flow_store is None

    @pytest.mark.asyncio
    async def test_cleanup_tolerates_a_flow_store_that_cannot_close(self, provider):
        pool = SimpleNamespace(disconnect=AsyncMock(side_effect=RuntimeError("boom")))
        provider._flow_store = SimpleNamespace(_pool=pool)
        await provider.on_cleanup(app=MagicMock())
        assert provider._flow_store is None

        provider._flow_store = _Reviews()
        await provider.on_cleanup(app=MagicMock())
        assert provider._flow_store is None
