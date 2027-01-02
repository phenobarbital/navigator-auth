"""FEAT-152 evidence regressions: signed proof, live checks and withdrawal ordering.

The in-process tests run the real token endpoint, the real Redis storage classes over an
in-memory Redis and really signed tokens. ``test_withdrawal_under_load`` needs disposable
PostgreSQL (``NAVAUTH_MIGRATIONS_TEST_DSN``) and Redis (``OAUTH_TEST_REDIS_URL``) and skips
without them; a skipped run is missing evidence.
"""

import asyncio
import json
import os
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import asyncpg
import pytest
from asyncdb import AsyncPool

from navigator_auth import conf
from navigator_auth.abac import audit as audit_module
from navigator_auth.abac.context import bearer_context_from_claims
from navigator_auth.backends import idp as idp_module
from navigator_auth.backends.idp import IdentityProvider
from navigator_auth.backends.oauth2 import backend, resource_admin, resources
from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.backends.oauth2.code_backend import (
    AccessTokenStorage,
    AuthorizationCodeStorage,
    MemoryDeviceCodeStorage,
    RefreshTokenStorage,
    _issuance_keys,
    _target_key,
)
from navigator_auth.backends.oauth2.models import (
    DeviceCodeStatus,
    OAuthClient,
    OauthAuthorizationCode,
    OauthDeviceCode,
)
from navigator_auth.backends.oauth2.pkce import generate_challenge
from navigator_auth.conf import AUTH_DB_SCHEMA
from navigator_auth.exceptions import FailedAuth
from navigator_auth.migrations import cli
from navigator_auth.migrations.checks import qualified
from navigator_auth.migrations.runner import upgrade
from navigator_auth.security_state.migrations import ensure_security_state_tables
from tests.test_oauth2_grant_serialization import _code_storage, _Redis, _refresh_storage
from tests.test_oauth2_resource_admin import AdminDB, AuditSpy, navauth
from tests.test_oauth2_resource_consent import (
    TARGET_B,
    _approval,
    _browser_decide,
    _browser_review,
    _device_decide,
    _device_review,
    _harness,
    _request,
)
from tests.test_oauth2_resource_introspection import _request as _introspection_request
from tests.test_oauth2_resource_policy import URI, FakeConn
from tests.unit.migrations._live import provision_base_tables, runtime_role, throwaway_database

OTHER = "https://other.example/api"
CALLBACK = "https://a.example/cb"
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
PROOF = {"tenant_id": 1, "resource": URI}
SECRET = "resource-evidence-test-secret-at-least-32-bytes"
SCOPE = "read offline_access"
MODES = ("off", "audit", "enforce")


@pytest.fixture(autouse=True)
def policy(monkeypatch):
    """Enforce mode, no gate, no ceiling and a test signing key, all restored afterwards."""
    monkeypatch.setattr(resources, "OAUTH_RESOURCE_ENFORCEMENT", "enforce")
    monkeypatch.setattr(resources, "OAUTH_DCR_ALLOWED_RESOURCES", frozenset())
    monkeypatch.setattr(resources, "OAUTH_ACCESS_GATE_ENABLED", False)
    monkeypatch.setattr(backend, "OAUTH_ACCESS_GATE_ENABLED", False)
    monkeypatch.setattr(backend, "OAUTH_ALLOW_PUBLIC_CLIENTS", True)
    monkeypatch.setattr(idp_module, "SECRET_KEY", SECRET)
    return monkeypatch


class _Conn(FakeConn):
    """The policy registry plus the transaction calls of the machine grant."""

    async def transaction(self):
        return self

    async def rollback(self):
        return None


class _Pool:
    def __init__(self, conn):
        self.conn = conn

    async def acquire(self):
        @asynccontextmanager
        async def held():
            yield self.conn

        return held()


def _client(uid: str = "uid", pk: int = 10, tenant_id: int = 1, client_type: str = "confidential") -> OAuthClient:
    return OAuthClient(
        client_id=uid,
        client_pk=pk,
        client_name=uid,
        client_type=client_type,
        client_secret=None if client_type == "public" else "s",
        tenant_id=tenant_id,
        redirect_uris=[CALLBACK],
        default_scopes=["read", "offline_access"],
        allowed_grant_types=["authorization_code", "refresh_token", "client_credentials", DEVICE_GRANT],
    )


def _stores(redis):
    """The real storage classes over one in-memory Redis."""
    refresh = _refresh_storage(redis)
    access = AccessTokenStorage.__new__(AccessTokenStorage)
    access.redis = redis
    access.prefix = "oauth2:jti:"
    access.revoked_prefix = "oauth2:jti:revoked:"
    access._refresh_store = refresh
    return _code_storage(redis), refresh, access


def _provider(client_lookup, codes, refresh, access) -> Oauth2Provider:
    provider = Oauth2Provider(user_model=MagicMock(), identity=MagicMock())
    provider.logger = MagicMock()
    provider.client_storage = SimpleNamespace(get_client=AsyncMock(side_effect=client_lookup))
    provider.code_storage, provider.refresh_token_storage, provider.access_token_storage = codes, refresh, access
    provider.device_code_storage = MemoryDeviceCodeStorage()
    provider._idp = IdentityProvider()
    provider._idp.logger = MagicMock()
    provider._resolve_resource_owner = AsyncMock(return_value={"user_id": 7})
    # A forged reserved claim from the session must never survive a mint.
    provider._token_session_claims = AsyncMock(
        return_value={"resource_authorization": {"tenant_id": 9, "resource": OTHER}}
    )
    return provider


def _setup(client_type: str = "confidential") -> SimpleNamespace:
    client = _client(client_type=client_type)
    clients = {client.client_id: client}

    async def lookup(client_id, request=None):
        return clients.get(client_id)

    conn = _Conn()
    conn.targets[(1, URI)] = FakeConn.target(100, allow_device=True)
    provider = _provider(lookup, *_stores(_Redis()))

    @asynccontextmanager
    async def generation(request, user_id):
        yield conn, 0

    provider._user_generation = generation
    provider._generation_ok = AsyncMock(return_value=True)
    audit = AsyncMock()
    app = {"authdb": _Pool(conn), "auth": SimpleNamespace(audit_oauth=audit)}
    request = SimpleNamespace(app=app, headers={}, method="POST")
    return SimpleNamespace(
        provider=provider, client=client, clients=clients, conn=conn, app=app, request=request, audit=audit
    )


def _form(**values) -> dict:
    return {"client_id": "uid", "client_secret": "s", **values}


async def _token(env, **values):
    env.provider.get_payload = AsyncMock(return_value=_form(**values))
    response = await env.provider.token_request(env.request)
    return response.status, json.loads(response.body)


async def _save_code(env, name: str, *, resource=URI, consent=True, device=False):
    code = OauthAuthorizationCode(
        client=env.client,
        user_id=7,
        code=name,
        redirect_uri="" if device else CALLBACK,
        scope=SCOPE,
        state="",
        resource=resource,
        tenant_id=1 if resource else None,
        resource_consent=consent and resource is not None,
        device_origin=device,
        response_type="device_code" if device else "code",
        expires_at=datetime.now() + timedelta(minutes=2),
    )
    await env.provider.code_storage.save_code(code)


async def _exchange(env, name: str = "c1", **values):
    return await _token(env, grant_type="authorization_code", code=name, redirect_uri=CALLBACK, **values)


async def _refresh(env, token: str, **values):
    return await _token(env, grant_type="refresh_token", refresh_token=token, **values)


async def _machine(env, **values):
    return await _token(env, grant_type="client_credentials", scope="read", **values)


async def _device(env, *, resource=URI, **values) -> None:
    await _save_code(env, "carrier", resource=resource, device=True)
    now = datetime.now()
    record = OauthDeviceCode(
        device_code="device-1",
        user_code="BCDFGHJK",
        client_id="uid",
        status=DeviceCodeStatus.APPROVED,
        tenant_id=1 if resource else None,
        resource=resource,
        user_id=7,
        auth_code="carrier",
        issued_at=now,
        expires_at=now + timedelta(minutes=5),
        **values,
    )
    await env.provider.device_code_storage.save(record)


async def _poll(env, **values):
    return await _token(env, grant_type=DEVICE_GRANT, device_code="device-1", **values)


def _claims(env, body) -> dict:
    return env.provider._idp.decode_token(body["access_token"])[1]


async def _live(env, claims, *, tenant_id=1, resource=URI) -> bool:
    return await env.provider.check_resource_token(env.request, claims, tenant_id=tenant_id, resource=resource)


async def _mint_all(env) -> dict:
    """Code, refresh, device and machine issuance for one target."""
    await _save_code(env, "c1")
    status, code_body = await _exchange(env)
    assert status == 200, code_body
    status, refreshed = await _refresh(env, code_body["refresh_token"])
    assert status == 200, refreshed
    await _device(env)
    status, device_body = await _poll(env)
    assert status == 200, device_body
    status, machine_body = await _machine(env, resource=URI)
    assert status == 200, machine_body
    return {"code": code_body, "refresh": refreshed, "device": device_body, "machine": machine_body}


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", MODES)
async def test_mint_and_refresh_matrix(policy, mode) -> None:
    """Every mint site signs proof only under enforce and always indexes the target by signed JTI."""
    policy.setattr(resources, "OAUTH_RESOURCE_ENFORCEMENT", mode)
    env = _setup()
    bodies = await _mint_all(env)
    enforced = mode == "enforce"

    for kind, body in bodies.items():
        claims = _claims(env, body)
        marker = "app" if kind == "machine" else "user"
        assert claims["aud"] == [marker, URI], kind
        assert claims.get("resource_authorization") == (PROOF if enforced else None), kind
        assert ("user_id" in claims) is (kind != "machine"), kind

        context = bearer_context_from_claims(claims)
        expected = (True, 1, URI) if enforced else (False, None, None)
        assert (context["resource_authorized"], context["tenant_id"], context["resource"]) == expected, kind
        with pytest.raises(TypeError):
            context["resource_authorized"] = True

        record = await env.provider.access_token_storage.get(claims["jti"])
        assert (record.tenant_id, record.resource, record.client_id) == (1, URI, "uid"), kind
        assert record.device_origin is (kind == "device"), kind
        assert record.user_id == (None if kind == "machine" else 7), kind
        assert await _live(env, claims) is enforced, kind

    for body in (bodies["refresh"], bodies["device"]):
        grant = await env.provider.refresh_token_storage.get_token(body["refresh_token"])
        assert (grant.tenant_id, grant.resource, grant.resource_consent) == (1, URI, True)


@pytest.mark.asyncio
async def test_target_refusals() -> None:
    """Targets are inherited, never introduced or swapped, and another tenant's binding grants nothing."""
    env = _setup()
    await _save_code(env, "c1")
    for supplied in (OTHER, "", "not-a-uri"):
        status, body = await _exchange(env, resource=supplied)
        assert (status, body["error"]) == (400, "invalid_target"), supplied
    await _save_code(env, "plain", resource=None)
    status, body = await _exchange(env, "plain", resource=URI)
    assert (status, body["error"]) == (400, "invalid_target")
    await _save_code(env, "legacy", consent=False)
    status, body = await _exchange(env, "legacy")
    assert (status, body["error"]) == (400, "invalid_grant")

    # Omitting the target keeps the code's own.
    status, body = await _exchange(env)
    assert status == 200 and _claims(env, body)["resource_authorization"] == PROOF
    for supplied in (OTHER, ""):
        status, refused = await _refresh(env, body["refresh_token"], resource=supplied)
        assert (status, refused["error"]) == (400, "invalid_target"), supplied

    # Only the binding of the client's own tenant counts.
    env.conn.bindings = {(2, 10, 200): "granted"}
    status, refused = await _refresh(env, body["refresh_token"])
    assert (status, refused["error"]) == (400, "invalid_target")
    status, refused = await _machine(env, resource=URI)
    assert (status, refused["error"]) == (400, "invalid_target")
    await _save_code(env, "c2")
    status, refused = await _exchange(env, "c2")
    assert (status, refused["error"]) == (400, "invalid_target")

    # No target: no proof, and no context evidence.
    status, plain = await _machine(env)
    assert status == 200 and "resource_authorization" not in _claims(env, plain)
    assert bearer_context_from_claims(_claims(env, plain))["resource_authorized"] is False


def _proof_claims(**changes) -> dict:
    claims = {"client_id": "uid", "jti": "j1", "user_id": 7, "aud": ["user", URI], "resource_authorization": PROOF}
    return {**claims, **changes}


def test_context_rejects_malformed_and_forged_evidence() -> None:
    """Evidence needs the exact claim shape, strict types, the token kind and the exact audience."""
    assert bearer_context_from_claims(_proof_claims())["resource_authorized"] is True
    machine = _proof_claims(aud=["app", URI])
    del machine["user_id"]
    assert bearer_context_from_claims(machine)["resource_authorized"] is True

    bad_proofs = (
        None,
        "proof",
        [1, URI],
        {"tenant_id": 1},
        {**PROOF, "extra": 1},
        {**PROOF, "tenant_id": True},
        {**PROOF, "tenant_id": "1"},
        {**PROOF, "tenant_id": 0},
        {**PROOF, "resource": URI + "/"},
        {**PROOF, "resource": None},
    )
    forged = [_proof_claims(resource_authorization=proof) for proof in bad_proofs]
    forged += [
        _proof_claims(aud=aud)
        for aud in ("user", URI, ["user"], [URI, "user"], ["app", URI], ["user", OTHER], ["user", URI, OTHER])
    ]
    forged += [_proof_claims(user_id=None), _proof_claims(client_id=""), _proof_claims(jti=None)]
    # A session, header or route value is never read.
    forged.append({"client_id": "uid", "jti": "j1", "user_id": 7, "aud": ["user", URI], "tenant_id": 1})
    for claims in forged:
        context = bearer_context_from_claims(claims)
        assert (context["resource_authorized"], context["tenant_id"], context["resource"]) == (False, None, None)
    first_party = bearer_context_from_claims({"user_id": 7, "amr": ["pwd"], "mfa": True, "scopes": ["a"]})
    assert first_party["resource_authorized"] is False and first_party["mfa"] and first_party["amr"] == ("pwd",)


async def _introspect(env, token: str) -> dict:
    caller = env.clients["rs"]
    request = _introspection_request(caller, token=token)
    request.app = env.app
    # Drop the token-endpoint payload stub so the caller's own form is read.
    env.provider.__dict__.pop("get_payload", None)
    response = await env.provider.introspect(request)
    return json.loads(response.body)


def _audited(env) -> list[tuple[str, int, dict]]:
    return [
        (call.args[1].event, call.args[1].tenant_id, dict(call.args[1].fields)) for call in env.audit.await_args_list
    ]


@pytest.mark.asyncio
async def test_live_proof_and_outage(policy) -> None:
    """The live check refuses every mismatch, withdrawal and unavailable store."""
    env = _setup()
    env.clients["rs"] = _client("rs", pk=30)
    env.provider._introspection_resources = {"rs": (1, URI)}
    await _save_code(env, "c1")
    status, body = await _exchange(env)
    assert status == 200, body
    claims = _claims(env, body)
    assert await _live(env, claims) is True

    assert not await _live(env, claims, tenant_id=2)
    assert not await _live(env, claims, tenant_id=True)
    assert not await _live(env, claims, resource=OTHER)
    for changes in (
        {"client_id": "rs"},
        {"user_id": 8},
        {"scope": "read"},
        {"jti": secrets.token_hex(16)},
        {"aud": ["app", URI]},
        {"exp": 1},
        {"resource_authorization": {"tenant_id": 2, "resource": URI}},
    ):
        assert not await _live(env, {**claims, **changes}), changes

    conn = env.conn
    for break_it, repair in (
        (
            lambda: conn.bindings.update({(1, 10, 100): "denied"}),
            lambda: conn.bindings.update({(1, 10, 100): "granted"}),
        ),
        (
            lambda: conn.bindings.update({(1, 10, 100): "revoking"}),
            lambda: conn.bindings.update({(1, 10, 100): "granted"}),
        ),
        (
            lambda: conn.targets[(1, URI)].update(cleanup_pending=True),
            lambda: conn.targets[(1, URI)].update(cleanup_pending=False),
        ),
        (
            lambda: conn.targets[(1, URI)].update(is_active=False),
            lambda: conn.targets[(1, URI)].update(is_active=True),
        ),
        (lambda: conn.registrations[("uid", 1)].update(gate=True), lambda: conn.active.add((7, "uid"))),
        (lambda: setattr(conn, "fail_on", "oauth_resources"), lambda: setattr(conn, "fail_on", None)),
    ):
        break_it()
        assert not await _live(env, claims)
        repair()
        assert await _live(env, claims)

    # A DCR client is held to the current ceiling.
    conn.registrations[("uid", 1)].update(source="dcr", gate=True)
    assert not await _live(env, claims)
    policy.setattr(resources, "OAUTH_DCR_ALLOWED_RESOURCES", frozenset({(1, URI)}))
    assert await _live(env, claims)
    conn.registrations[("uid", 1)].update(source="static", gate=False)

    pool = env.app.pop("authdb")
    assert not await _live(env, claims)
    env.app["authdb"] = pool
    for name in ("is_revoked", "get"):
        original = getattr(env.provider.access_token_storage, name)
        setattr(env.provider.access_token_storage, name, AsyncMock(side_effect=ConnectionError("secret")))
        assert not await _live(env, claims), name
        setattr(env.provider.access_token_storage, name, original)
    env.provider._resolve_resource_owner = AsyncMock(side_effect=FailedAuth("disabled"))
    assert not await _live(env, claims)
    env.provider._resolve_resource_owner = AsyncMock(return_value={"user_id": 7})
    env.provider._generation_ok = AsyncMock(return_value=False)
    assert not await _live(env, claims)
    env.provider._generation_ok = AsyncMock(return_value=True)
    assert "secret" not in str(env.provider.logger.mock_calls)

    # Audit mode evaluates the policy for real; off evaluates nothing, so nothing passes.
    policy.setattr(resources, "OAUTH_RESOURCE_ENFORCEMENT", "audit")
    assert await _live(env, claims)
    conn.bindings[(1, 10, 100)] = "denied"
    assert not await _live(env, claims)
    conn.bindings[(1, 10, 100)] = "granted"
    policy.setattr(resources, "OAUTH_RESOURCE_ENFORCEMENT", "off")
    assert not await _live(env, claims)
    policy.setattr(resources, "OAUTH_RESOURCE_ENFORCEMENT", "enforce")

    # Foreign introspection applies the same live check and stays restricted.
    env.audit.reset_mock()
    projection = await _introspect(env, body["access_token"])
    assert set(projection) == {"active", "iss", "aud", "sub", "client_id", "tenant_id", "scope", "exp", "token_type"}
    conn.bindings[(1, 10, 100)] = "denied"
    assert await _introspect(env, body["access_token"]) == {"active": False}
    conn.bindings[(1, 10, 100)] = "granted"
    await env.provider.access_token_storage.revoke(claims["jti"])
    assert await _introspect(env, body["access_token"]) == {"active": False}
    assert not await _live(env, claims)

    events = _audited(env)
    assert [fields["outcome"] for _, _, fields in events] == ["success", "refused", "refused"]
    for event, tenant_id, fields in events:
        assert (event, tenant_id) == ("oauth.introspection.foreign", 1)
        assert (fields["caller_uid"], fields["token_client_uid"]) == ("rs", "uid")
        assert body["access_token"] not in str(fields) and claims["jti"] not in str(fields)


@pytest.mark.asyncio
async def test_enforce_introspection_requires_proof(policy) -> None:
    """A foreign token minted without evidence is inactive under enforce."""
    env = _setup()
    env.clients["rs"] = _client("rs", pk=30)
    env.provider._introspection_resources = {"rs": (1, URI)}
    policy.setattr(resources, "OAUTH_RESOURCE_ENFORCEMENT", "audit")
    await _save_code(env, "c1")
    _, body = await _exchange(env)
    assert (await _introspect(env, body["access_token"]))["active"] is True
    policy.setattr(resources, "OAUTH_RESOURCE_ENFORCEMENT", "enforce")
    assert await _introspect(env, body["access_token"]) == {"active": False}


@pytest.mark.asyncio
async def test_outage_before_each_consumption() -> None:
    """A registry outage consumes no code, parent refresh token or device approval."""
    env = _setup()
    await _save_code(env, "c1")
    env.conn.fail_on = "oauth_resources"
    status, _ = await _exchange(env)
    assert status == 503 and await env.provider.code_storage.get_code("c1")
    env.conn.fail_on = None
    status, body = await _exchange(env)
    assert status == 200, body
    assert await env.provider.code_storage.get_code("c1") is None

    env.conn.fail_on = "oauth_clients"
    status, _ = await _refresh(env, body["refresh_token"])
    assert status == 503
    assert not (await env.provider.refresh_token_storage.get_token(body["refresh_token"])).revoked
    status, _ = await _machine(env, resource=URI)
    assert status == 503
    env.conn.fail_on = None
    assert (await _refresh(env, body["refresh_token"]))[0] == 200

    await _device(env)
    env.conn.fail_on = "oauth_resources"
    status, _ = await _poll(env)
    assert status == 503
    stored = await env.provider.device_code_storage.get_by_device_code("device-1")
    assert stored.status == DeviceCodeStatus.APPROVED
    assert await env.provider.code_storage.get_code("carrier")
    env.conn.fail_on = None
    assert (await _poll(env))[0] == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("client_type", ["confidential", "public"])
async def test_device_single_winner_and_permission(policy, client_type) -> None:
    """One poll wins; withdrawn device permission stops the poll, the rotation and the live check."""
    policy.setattr(backend, "OAUTH_DEVICE_REFRESH_CLIENT_ID", "uid")
    env = _setup(client_type)
    verifier = secrets.token_urlsafe(48)
    pkce = {}
    if client_type == "public":
        pkce = {"code_challenge": generate_challenge(verifier), "code_challenge_method": "S256"}
    await _device(env, **pkce)
    if pkce:
        carrier = await env.provider.code_storage.get_code("carrier")
        await env.provider.code_storage.save_code(carrier.model_copy(update=pkce))
    extra = {"code_verifier": verifier} if pkce else {}

    # Withdrawn between approval and poll: refused before consumption.
    env.conn.targets[(1, URI)] = FakeConn.target(100, allow_device=False)
    status, body = await _poll(env, **extra)
    assert (status, body["error"]) == (400, "invalid_target")
    assert (await env.provider.device_code_storage.get_by_device_code("device-1")).status == DeviceCodeStatus.APPROVED
    env.conn.targets[(1, URI)] = FakeConn.target(100, allow_device=True)

    results = await asyncio.gather(_poll(env, **extra), _poll(env, **extra))
    assert sorted(status for status, _ in results) == [200, 400], results
    body = next(body for status, body in results if status == 200)
    issued = [fields for event, _, fields in _audited(env) if event == "oauth.token.issued"]
    assert len(issued) == 1 and issued[0]["grant_type"] == DEVICE_GRANT
    status, rotated = await _refresh(env, body["refresh_token"])
    assert status == 200, rotated
    claims = _claims(env, rotated)
    assert (await env.provider.access_token_storage.get(claims["jti"])).device_origin is True
    assert await _live(env, claims)

    # Device permission is rechecked after rotation, for confidential clients too.
    env.conn.targets[(1, URI)] = FakeConn.target(100, allow_device=False)
    assert not await _live(env, claims)
    assert not await _live(env, _claims(env, body))
    status, refused = await _refresh(env, rotated["refresh_token"])
    assert (status, refused["error"]) == (400, "invalid_target")


def _consent_issuer():
    """The consent harness with real token storage and really signed tokens."""
    provider, app = _harness()
    codes, refresh, access = _stores(_Redis())
    provider.code_storage, provider.refresh_token_storage, provider.access_token_storage = codes, refresh, access
    provider._idp = IdentityProvider()
    provider._idp.logger = MagicMock()
    provider._resolve_resource_owner = AsyncMock(return_value={"user_id": 7})
    provider._token_session_claims = AsyncMock(return_value={})
    return provider, app


async def _redeem(provider, app, payload: dict) -> dict:
    provider.get_payload = AsyncMock(return_value=payload)
    response = await provider.token_request(_request(app, payload))
    assert response.status == 200, response.body
    return provider._idp.decode_token(json.loads(response.body)["access_token"])[1]


@pytest.mark.asyncio
async def test_browser_approval_to_evidence() -> None:
    """A rendered browser approval yields a code whose tokens carry proof for that target only."""
    provider, app = _consent_issuer()
    verifier = secrets.token_urlsafe(48)
    data = _approval(code_challenge=generate_challenge(verifier))

    callback = await _browser_decide(provider, app, data, await _browser_review(provider, app, data))
    payload = {
        "grant_type": "authorization_code",
        "client_id": "uid",
        "code": callback.query["code"],
        "redirect_uri": data["redirect_uri"],
        "code_verifier": verifier,
    }
    claims = await _redeem(provider, app, payload)
    assert claims["resource_authorization"] == PROOF and claims["aud"] == ["user", URI]


@pytest.mark.asyncio
async def test_device_approval_to_evidence(policy) -> None:
    """Request, review and approval in one bound session give proof for the device target."""
    policy.setattr(backend, "OAUTH_DEVICE_VERIFICATION_URI", "")
    policy.setattr(backend, "PREFERRED_AUTH_SCHEME", "https")
    provider, app = _consent_issuer()
    verifier = secrets.token_urlsafe(48)
    form = {
        "client_id": "uid",
        "scope": "write",
        "resource": TARGET_B,
        "code_challenge": generate_challenge(verifier),
        "code_challenge_method": "S256",
    }
    response = await provider.device_authorization(_request(app, form))
    assert response.status == 200, response.body
    device_code = json.loads(response.body)["device_code"]
    record = await provider.device_code_storage.get_by_device_code(device_code)
    approved = await _device_decide(provider, app, record, await _device_review(provider, app, record))
    assert approved.status == 200, approved.text

    payload = {"grant_type": DEVICE_GRANT, "client_id": "uid", "device_code": device_code, "code_verifier": verifier}
    claims = await _redeem(provider, app, payload)
    assert claims["resource_authorization"] == {"tenant_id": 1, "resource": TARGET_B}
    assert claims["aud"] == ["user", TARGET_B]
    assert (await provider.access_token_storage.get(claims["jti"])).device_origin is True


async def _sync_binding(env, admin: AdminDB) -> None:
    """The issuer reads what the CLI committed."""
    env.conn.bindings[(1, 10, 100)] = admin.binding("uid", URI)


@pytest.mark.asyncio
async def test_withdrawal_receipts_retry_and_rebind(policy) -> None:
    """CLI unbind denies before cleanup; a retry drains the rotated family and spares the sibling."""
    env = _setup()
    sibling = _client("sibling", pk=11)
    env.clients["sibling"] = sibling
    env.conn.registrations[("sibling", 1)] = {"pk": 11, "source": "static", "gate": False}
    env.conn.bindings[(1, 11, 100)] = "granted"
    bodies = await _mint_all(env)
    status, other = await _token(env, grant_type="client_credentials", scope="read", resource=URI, client_id="sibling")
    assert status == 200, other

    admin = AdminDB()
    admin.add_client("uid", pk=10)
    admin.add_resource(URI)
    storage = env.provider.access_token_storage
    storage.redis.aclose = AsyncMock()
    policy.setattr(resource_admin, "AccessTokenStorage", lambda: storage)
    policy.setattr(audit_module, "AuditLog", AuditSpy)
    policy.setattr(AuditSpy, "events", [])
    policy.setattr(AuditSpy, "closed", 0)
    policy.setattr(conf, "ENABLE_AUDIT_LOG", True)
    policy.setattr(conf, "OAUTH_AUDIT_FINGERPRINT_KEY", "audit-key")
    pair = ("--tenant", "1", "--client-uid", "uid", "--resource", URI)
    drain = storage.revoke_resource_tokens
    storage.revoke_resource_tokens = AsyncMock(side_effect=RuntimeError("cleanup down"))

    # Denial is committed although cleanup failed: online checks refuse at once.
    assert await navauth(admin, "client", "unbind-resource", *pair) == cli.EXIT_FAILED
    assert admin.binding("uid", URI) == "revoking"
    await _sync_binding(env, admin)
    minted = {kind: _claims(env, body) for kind, body in bodies.items()}
    for kind, claims in minted.items():
        assert not await storage.is_revoked(claims["jti"]), kind
        assert not await _live(env, claims), kind
        # Offline verification only attests to issuance time.
        assert bearer_context_from_claims(claims)["resource_authorized"] is True
    assert await _live(env, _claims(env, other))

    storage.revoke_resource_tokens = drain
    assert await navauth(admin, "client", "unbind-resource", *pair) == cli.EXIT_OK
    assert admin.binding("uid", URI) == "denied"
    await _sync_binding(env, admin)
    for kind, claims in minted.items():
        assert await storage.is_revoked(claims["jti"]), kind
    for body in (bodies["refresh"], bodies["device"]):
        status, refused = await _refresh(env, body["refresh_token"])
        assert (status, refused["error"]) == (400, "invalid_grant")
    assert await _live(env, _claims(env, other))

    # A rebind allows new issuance without reviving anything drained.
    assert await navauth(admin, "client", "bind-resource", *pair) == cli.EXIT_OK
    await _sync_binding(env, admin)
    status, fresh = await _machine(env, resource=URI)
    assert status == 200 and await _live(env, _claims(env, fresh))
    for claims in minted.values():
        assert not await _live(env, claims)
    assert [event.event for event in AuditSpy.events].count("oauth.binding.removed") == 2


# ---------------------------------------------------------------------------
# Live PostgreSQL + Redis race
# ---------------------------------------------------------------------------


class _Barrier:
    """Hold issuers after their policy decision until the test releases them."""

    def __init__(self, parties: int) -> None:
        self.parties = parties
        self.arrived = 0
        self.full = asyncio.Event()
        self.release = asyncio.Event()

    def wrap(self, call):
        async def held(*args, **kwargs):
            self.arrived += 1
            if self.arrived == self.parties:
                self.full.set()
            await self.release.wait()
            return await call(*args, **kwargs)

        return held


class _LiveStores:
    """Namespaced stores on a shared disposable Redis; removes only the keys this test made."""

    def __init__(self, url: str) -> None:
        self.url = url
        self.namespace = f"test:{secrets.token_hex(8)}"
        self.opened: list = []

    def _scoped(self, storage):
        self.opened.append(storage)
        return storage

    def codes(self) -> AuthorizationCodeStorage:
        storage = self._scoped(AuthorizationCodeStorage(self.url))
        storage.prefix = f"{self.namespace}:code:"
        return storage

    def refresh(self) -> RefreshTokenStorage:
        storage = self._scoped(RefreshTokenStorage(self.url))
        storage.prefix = f"{self.namespace}:refresh:"
        storage.user_index_prefix = f"{self.namespace}:user:"
        return storage

    def access(self, refresh: RefreshTokenStorage) -> AccessTokenStorage:
        storage = self._scoped(AccessTokenStorage(self.url))
        storage.prefix = f"{self.namespace}:jti:"
        storage.revoked_prefix = f"{self.namespace}:revoked:"
        storage._refresh_store = refresh
        return storage

    async def cleanup(self, targets, owners, codes) -> None:
        redis = self.refresh().redis
        keys = [key async for key in redis.scan_iter(match=f"{self.namespace}:*")]
        for key in list(keys):
            if key.startswith(f"{self.namespace}:jti:"):
                issuance_id = json.loads(await redis.get(key) or "{}").get("issuance_id")
                if issuance_id:
                    keys.extend(_issuance_keys(issuance_id))
        for tenant_id, resource, uid in targets:
            base = _target_key(tenant_id, resource, uid)
            keys.extend((_target_key(tenant_id, resource), f"{base}:jtis", f"{base}:refresh"))
        keys.extend(f"oauth2:grant-jtis:{user_id}:{uid}" for user_id, uid in owners)
        keys.extend(AuthorizationCodeStorage._receipt_key(code) for code in codes)
        if keys:
            await redis.delete(*keys)
        for storage in self.opened:
            await storage.redis.aclose()


@pytest.mark.asyncio
async def test_withdrawal_under_load(policy) -> None:
    """Two issuers, a refresh and CLI unbind: every success predates the denial and is then refused."""
    redis_url = os.environ.get("OAUTH_TEST_REDIS_URL")
    if not redis_url:
        pytest.skip("Set OAUTH_TEST_REDIS_URL to an isolated test Redis")

    async with throwaway_database() as dsn:
        admin = await asyncpg.connect(dsn)
        try:
            await provision_base_tables(admin)
            async with runtime_role(admin) as (role, _):
                result = await upgrade(admin, sets=["oauth2"], runtime_role=role, fail_fast=True)
                assert not result.failed
                pool = AsyncPool("pg", dsn=dsn)
                await pool.connect()
                try:
                    await ensure_security_state_tables(pool)
                    await _race(policy, admin, dsn, pool, redis_url)
                finally:
                    await asyncio.wait_for(pool.close(), timeout=30)
        finally:
            await admin.close()


async def _race(policy, admin, dsn, pool, redis_url) -> None:
    policy.setattr(conf, "ENABLE_AUDIT_LOG", False)  # the CLI must not reach a configured audit backend
    stores = _LiveStores(redis_url)
    suffix = secrets.token_hex(8)
    target, second = (f"https://race.example/{suffix}/{name}" for name in ("a", "b"))
    clients: dict = {}
    targets: list = []
    owners: list = []
    codes: list = []

    async def connect(_: str):
        return await asyncpg.connect(dsn)

    async def command(*argv: str) -> int:
        return await cli.run(cli.build_parser().parse_args(["oauth2", *argv, "--dsn", dsn]), connect=connect)

    async def tenant(name: str) -> int:
        return await admin.fetchval(
            f"INSERT INTO {qualified(AUTH_DB_SCHEMA, 'clients')} (client, client_name, client_uid) "
            "VALUES ($1, $1, $1) RETURNING client_id",
            f"{name}-{suffix}",
        )

    async def register(name: str, tenant_id: int, *uris: str) -> None:
        argv = ["client", "create", "--tenant", str(tenant_id), "--name", name, "--scope", "read"]
        argv += ["--grant-type", "client_credentials"]
        for uri in uris:
            argv += ["--resource", uri]
        assert await command(*argv) == cli.EXIT_OK
        row = await admin.fetchrow(
            f"SELECT client_uid, oauth_client_id FROM {qualified(AUTH_DB_SCHEMA, 'oauth_clients')} "
            "WHERE client_name = $1",
            name,
        )
        uid = str(row["client_uid"])
        clients[name] = _client(uid, pk=row["oauth_client_id"], tenant_id=tenant_id)
        targets.extend((tenant_id, uri, uid) for uri in uris)
        owners.extend((user_id, uid) for user_id in (7, 8))

    async def lookup(client_id, request=None):
        return next((client for client in clients.values() if client.client_id == client_id), None)

    def issuer() -> SimpleNamespace:
        refresh = stores.refresh()
        provider = _provider(lookup, stores.codes(), refresh, stores.access(refresh))
        provider._token_session_claims = AsyncMock(return_value={})
        app = {"authdb": pool, "auth": SimpleNamespace(audit_oauth=AsyncMock())}
        return SimpleNamespace(provider=provider, request=SimpleNamespace(app=app, headers={}, method="POST"))

    async def token(env, name: str, **values):
        client = clients[name]
        return await _token(env, client_id=client.client_id, **values)

    async def machine(env, name: str, uri: str):
        return await token(env, name, grant_type="client_credentials", scope="read", resource=uri)

    async def save_code(env, name: str, code: str, user_id: int) -> None:
        client = clients[name]
        codes.append(code)
        await env.provider.code_storage.save_code(
            OauthAuthorizationCode(
                client=client,
                user_id=user_id,
                code=code,
                redirect_uri=CALLBACK,
                scope=SCOPE,
                state="",
                resource=target,
                tenant_id=client.tenant_id,
                resource_consent=True,
                expires_at=datetime.now() + timedelta(minutes=5),
            )
        )

    async def delegated(env, name: str, user_id: int):
        code = secrets.token_urlsafe(16)
        await save_code(env, name, code, user_id)
        return await token(env, name, grant_type="authorization_code", code=code, redirect_uri=CALLBACK)

    async def live(env, body, name: str, uri: str) -> bool:
        return await env.provider.check_resource_token(
            env.request, _claims(env, body), tenant_id=clients[name].tenant_id, resource=uri
        )

    policy.setattr(
        resource_admin, "AccessTokenStorage", lambda: stores.access(stores.refresh())
    )  # the CLI drains the same namespace
    try:
        first_tenant, other_tenant = await tenant("first"), await tenant("other")
        for tenant_id, uri in ((first_tenant, target), (first_tenant, second), (other_tenant, target)):
            assert (
                await command("resource", "create", "--tenant", str(tenant_id), "--resource", uri, "--name", "R") == 0
            )
        await register(f"a-{suffix}", first_tenant, target, second)
        await register(f"b-{suffix}", first_tenant, target)
        await register(f"c-{suffix}", other_tenant, target)
        a, b, c = (f"{name}-{suffix}" for name in "abc")
        pair = ("--tenant", str(first_tenant), "--client-uid", clients[a].client_id)

        one, two = issuer(), issuer()
        status, parent = await delegated(two, a, 8)
        assert status == 200, parent
        survivors = []
        for name, uri in ((b, target), (a, second), (c, target)):
            status, body = await machine(one, name, uri)
            assert status == 200, body
            survivors.append((body, name, uri))

        # Code, refresh and machine issuances for A all stop after their policy decision.
        barrier = _Barrier(3)
        one.provider._token_session_claims = barrier.wrap(one.provider._token_session_claims)
        two.provider._token_session_claims = barrier.wrap(two.provider._token_session_claims)
        three = issuer()
        three.provider.access_token_storage.save = barrier.wrap(three.provider.access_token_storage.save)
        issuances = [
            asyncio.create_task(delegated(one, a, 7)),
            asyncio.create_task(token(two, a, grant_type="refresh_token", refresh_token=parent["refresh_token"])),
            asyncio.create_task(machine(three, a, target)),
        ]
        unbind = None
        try:
            await asyncio.wait_for(barrier.full.wait(), timeout=30)
            unbind = asyncio.create_task(command("client", "unbind-resource", *pair, "--resource", target))
            # The denial cannot commit while an issuer holds the shared target lock.
            for _ in range(300):
                waiting = await admin.fetchval(
                    "SELECT count(*) FROM pg_locks l JOIN pg_database d ON d.oid = l.database "
                    "WHERE l.locktype = 'advisory' AND NOT l.granted AND d.datname = current_database()"
                )
                if waiting:
                    break
                await asyncio.sleep(0.05)
            assert waiting and not unbind.done()
        finally:
            # Nothing may outlive the pool, even when the barrier assertions fail.
            barrier.release.set()
            await asyncio.wait([task for task in (*issuances, unbind) if task is not None], timeout=30)
        results = await asyncio.wait_for(asyncio.gather(*issuances), timeout=30)
        assert await asyncio.wait_for(unbind, timeout=30) == cli.EXIT_OK

        assert [status for status, _ in results] == [200, 200, 200], results
        checker = issuer()
        for body in (parent, *(body for _, body in results)):
            assert await checker.provider.access_token_storage.is_revoked(_claims(checker, body)["jti"])
            assert not await live(checker, body, a, target)
            if "refresh_token" in body:
                status, refused = await token(
                    checker, a, grant_type="refresh_token", refresh_token=body["refresh_token"]
                )
                assert (status, refused["error"]) == (400, "invalid_grant")
        for body, name, uri in survivors:
            assert await live(checker, body, name, uri), (name, uri)
        status, refused = await machine(checker, a, target)
        assert (status, refused["error"]) == (400, "invalid_target")

        # Cleanup crash: the denial holds before the retry drains the credentials.
        body_second = survivors[1][0]
        second_pair = ("client", "unbind-resource", *pair, "--resource", second)
        factory = resource_admin.AccessTokenStorage

        def broken():
            storage = factory()
            storage.revoke_resource_tokens = AsyncMock(side_effect=RuntimeError("cleanup down"))
            return storage

        with pytest.MonkeyPatch.context() as crash:
            crash.setattr(resource_admin, "AccessTokenStorage", broken)
            assert await command(*second_pair) == cli.EXIT_FAILED
        assert not await live(checker, body_second, a, second)
        assert await command(*second_pair) == cli.EXIT_OK
        assert await checker.provider.access_token_storage.is_revoked(_claims(checker, body_second)["jti"])

        assert await command("client", "bind-resource", *pair, "--resource", target) == cli.EXIT_OK
        status, fresh = await machine(checker, a, target)
        assert status == 200 and await live(checker, fresh, a, target)
        assert not await live(checker, results[2][1], a, target)

        # Deactivating the resource drains every remaining pair of that tenant only.
        assert await command("resource", "deactivate", "--tenant", str(first_tenant), "--resource", target) == 0
        assert not await live(checker, fresh, a, target)
        assert not await live(checker, survivors[0][0], b, target)
        assert await live(checker, survivors[2][0], c, target)
    finally:
        await stores.cleanup(targets, owners, codes)
