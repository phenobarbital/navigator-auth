"""Migration, lookup and resource-token controls for Microsoft Entra (FEAT-144)."""

import base64
import json
import time
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID

import asyncpg
import jwt
import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from multidict import CIMultiDict
from asyncdb.exceptions import NoDataFound, ProviderError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from navigator_auth.auth import AuthHandler
from navigator_auth.abac.guardian import Guardian
from navigator_auth.backends import entra_resource as entra_module
from navigator_auth.backends.azure import AzureAuth
from navigator_auth.backends.entra_resource import (
    MICROSOFT_ISSUER_HOSTS,
    EntraResourceAuth,
    is_microsoft_issuer,
)
from navigator_auth import conf
from navigator_auth.backends.api import identity_or_session
from navigator_auth.backends import jwksutils as jwks_module
from navigator_auth.conf import AUTH_MECHANISM_ENTRA, AUTH_MECHANISM_KEY, AUTH_SESSION_OBJECT
from navigator_auth.decorators import allow_basic_apikeys, allow_entra_bearer, allowed_groups, is_superuser
from navigator_auth.exceptions import IdentityStoreUnavailable, InvalidAuth
from navigator_auth.handlers.userattrs import UserIdentityHandler
from navigator_auth.identity import store as store_module
from navigator_auth.identity.crypto import IdentityCipher
from navigator_auth.identity.store import AzureResourceLinkNotFound, IdentityStore
from navigator_auth.identity.types import TokenResponse
from navigator_auth.migrations.catalog import MigrationFile, discover
from navigator_auth.migrations.checks import check_postconditions
from navigator_auth.models import UserIdentity

from tests.unit.identity.conftest import make_backend
from tests.unit.handlers.test_user_identity_handler_access import (
    OTHER_ID,
    _Capture,
    _Row,
    _audit_pdp,
    _handler,
    _patch_sessions,
    _session,
    _wh,
)
from tests.unit.migrations._live import live_admin_dsn, throwaway_database

FILENAME = "011_azure_identity_tenant.sql"
SQL = Path(__file__).resolve().parents[1] / "navigator_auth/migrations/sql/identity" / FILENAME
INDEX = "idx_user_identities_azure_resource"


def test_tenant_column_is_protected():
    """The tenant binding uses the handler's role-independent protection hooks."""
    assert "azure_tenant_id" in UserIdentityHandler.readonly_columns
    assert "azure_tenant_id" in UserIdentityHandler.credential_columns
    assert "azure_tenant_id" not in UserIdentityHandler.public_columns


@pytest.mark.asyncio
async def test_tenant_column_cannot_be_written_by_owner_or_superuser():
    """PUT and PATCH reject the tenant binding before any role-specific branch."""
    owner = _wh()
    with (
        _patch_sessions(_session()),
        patch(
            "navigator.views.ModelView._post_data",
            new=AsyncMock(return_value={"azure_tenant_id": "00000000-0000-0000-0000-000000000001"}),
        ),
        pytest.raises(web.HTTPBadRequest),
    ):
        await owner._post_data()

    pdp, _ = _audit_pdp()
    superuser = _wh(pdp=pdp)
    with _patch_sessions(_session(groups=["superuser"])), pytest.raises(web.HTTPBadRequest):
        await superuser._set_update(
            _Row(OTHER_ID),
            {"azure_tenant_id": "00000000-0000-0000-0000-000000000001"},
        )


@pytest.mark.asyncio
async def test_tenant_column_is_absent_from_rows_and_metadata():
    """Scalar, list and metadata responses do not expose the tenant binding."""
    handler = _handler()
    capture = _Capture()
    row = {
        "identity_id": "abc",
        "user_id": OTHER_ID,
        "email": "e@example.test",
        "azure_tenant_id": "00000000-0000-0000-0000-000000000001",
    }
    with patch("navigator.views.ModelView._model_response", new=capture):
        await handler._model_response(row)
        assert "azure_tenant_id" not in capture.payload
        await handler._model_response([row])
        assert "azure_tenant_id" not in capture.payload[0]

    handler.get_model = UserIdentity
    metadata = json.loads((await handler._get_meta_info(":meta", None)).text)
    assert "azure_tenant_id" not in metadata["properties"]


def _migration() -> MigrationFile:
    """Return the catalog entry of identity 011."""
    return next(file for file in discover(["identity"]) if file.filename == FILENAME)


async def _apply(conn: asyncpg.Connection) -> None:
    """Run 011 and its postcondition in one transaction, as the runner does."""
    async with conn.transaction():
        await conn.execute(SQL.read_text())
        await check_postconditions(conn, _migration())


async def _schema_state(conn: asyncpg.Connection) -> tuple[list[tuple], list[str]]:
    """Return the identity columns and index definitions."""
    columns = await conn.fetch(
        "SELECT attname, atttypid::regtype::text AS type, attnotnull FROM pg_attribute "
        "WHERE attrelid = 'auth.user_identities'::regclass AND attnum > 0 AND NOT attisdropped ORDER BY attnum"
    )
    indexes = await conn.fetch(
        "SELECT indexdef FROM pg_indexes "
        "WHERE schemaname = 'auth' AND tablename = 'user_identities' ORDER BY indexname"
    )
    return [tuple(row) for row in columns], [row["indexdef"] for row in indexes]


@pytest.mark.asyncio
async def test_resource_migrations_011_live():
    """Legacy rows survive unbound and a second migration run is a no-op."""
    live_admin_dsn()
    async with throwaway_database() as dsn:
        conn = await asyncpg.connect(dsn)
        try:
            await conn.execute("CREATE SCHEMA auth")
            await conn.execute(
                "CREATE TABLE auth.user_identities ("
                "identity_id uuid PRIMARY KEY, user_id integer NOT NULL, "
                "auth_provider varchar(255), provider_user_id varchar(255))"
            )
            identity_id = UUID("00000000-0000-0000-0000-000000000001")
            await conn.execute(
                "INSERT INTO auth.user_identities "
                "(identity_id, user_id, auth_provider, provider_user_id) VALUES ($1, $2, $3, $4)",
                identity_id,
                7,
                "azure",
                "legacy-object-id",
            )

            await _apply(conn)
            applied = await _schema_state(conn)
            assert ("azure_tenant_id", "uuid", False) in applied[0]
            assert any(INDEX in definition for definition in applied[1])
            legacy = await conn.fetchrow(
                "SELECT identity_id::text, user_id, auth_provider, provider_user_id, azure_tenant_id "
                "FROM auth.user_identities WHERE identity_id = $1",
                identity_id,
            )
            assert tuple(legacy) == (str(identity_id), 7, "azure", "legacy-object-id", None)

            await _apply(conn)
            assert await _schema_state(conn) == applied
            assert await conn.fetchval("SELECT count(*) FROM auth.user_identities") == 1
        finally:
            await conn.close()


TID, OID = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
OTHER_TID = "33333333-3333-3333-3333-333333333333"
EVIDENCE = (UUID(TID), UUID(OID))


def _pool(conn):
    """Fake asyncdb pool handing out ``conn``."""
    context = MagicMock()
    context.__aenter__ = AsyncMock(return_value=conn)
    context.__aexit__ = AsyncMock(return_value=False)

    async def _acquire():
        return context

    pool = MagicMock()
    pool.acquire = MagicMock(side_effect=lambda: _acquire())
    return pool


def _identity_store(conn=None) -> IdentityStore:
    return IdentityStore(_pool(conn or AsyncMock()), cipher=IdentityCipher(master_keys={1: bytes(32)}))


@pytest.fixture
def memory_store(monkeypatch):
    """IdentityStore over in-memory rows."""
    # the store assigns this class-level slot; restore it after the test
    monkeypatch.setattr(UserIdentity.Meta, "connection", UserIdentity.Meta.connection)
    rows: list[UserIdentity] = []

    def matching(criteria):
        return [row for row in rows if all(getattr(row, key, None) == value for key, value in criteria.items())]

    async def get_row(**criteria):
        found = matching(criteria)
        if not found:
            raise NoDataFound("missing")
        return found[0]

    async def filter_rows(connection, **criteria):
        return matching(criteria)

    async def update_row(connection, identity_id, provider_user_id, changes, **kwargs):
        for row in matching({"identity_id": identity_id, "provider_user_id": provider_user_id}):
            for column, value in changes.items():
                setattr(row, column, value)
            return True
        return False

    async def insert_row(identity):
        identity.identity_id = UUID(int=len(rows) + 1)
        rows.append(identity)
        return identity

    async def delete_row(identity):
        rows.remove(identity)

    monkeypatch.setattr(store_module, "_filter_identities", filter_rows)
    monkeypatch.setattr(store_module, "_update_identity_row", update_row)
    monkeypatch.setattr(UserIdentity, "get", get_row)
    monkeypatch.setattr(UserIdentity, "insert", insert_row)
    monkeypatch.setattr(UserIdentity, "delete", delete_row)
    store = _identity_store()

    @asynccontextmanager
    async def no_lock(*args, **kwargs):
        yield

    monkeypatch.setattr(store, "refresh_lock", no_lock)
    return store, rows


def _grant(evidence=None, account=OID) -> TokenResponse:
    return TokenResponse(
        access_token="access", refresh_token="refresh", provider_user_id=account, verified_tenant=evidence
    )


def test_tenant_evidence_requires_matching_profile():
    assert AzureAuth._tenant_evidence({"tid": TID, "oid": OID}, {"id": OID}) == EVIDENCE
    assert AzureAuth._tenant_evidence({"tid": TID, "oid": OID}, {"id": TID}) is None
    assert AzureAuth._tenant_evidence({"tid": "common", "oid": OID}, {"id": OID}) is None
    assert AzureAuth._tenant_evidence({"tid": TID.replace("-", ""), "oid": OID}, {"id": OID}) is None
    assert AzureAuth._tenant_evidence({"tid": TID, "oid": OID}, {"userPrincipalName": OID}) is None
    assert AzureAuth._tenant_evidence(None, {"id": OID}) is None
    token = _grant(EVIDENCE)
    assert "verified_tenant" not in repr(token)
    assert TID not in repr(token)
    assert TID not in json.dumps(token.credential())
    assert token.raw == {}


@pytest.mark.asyncio
async def test_entra_binding_lifecycle(memory_store):
    """Only verified evidence binds; unproven saves never create, move or keep a stale binding."""
    store, rows = memory_store

    # unproven captures and foreign evidence create no binding
    await store.save_linked_identity(1, "azure", _grant())
    await store.save_linked_identity(2, "azure", _grant(EVIDENCE, account=OTHER_TID))
    await store.save_linked_identity(3, "github", _grant(EVIDENCE))
    assert [row.azure_tenant_id for row in rows] == [None, None, None]
    rows.clear()

    # verified sign-in or link binds; a later unproven save of the same account keeps it
    row = await store.save_linked_identity(1, "azure", _grant(EVIDENCE))
    assert row.azure_tenant_id == UUID(TID)
    await store.save_linked_identity(1, "azure", _grant(), {"id": OTHER_TID, "tid": OTHER_TID})
    await store.save_linked_identity(1, "azure", _grant((UUID(OTHER_TID), UUID(OTHER_TID))))
    assert row.azure_tenant_id == UUID(TID)
    assert TID not in json.dumps(row.auth_data)

    # the same external account on another user does not receive the binding
    other = await store.save_linked_identity(2, "azure", _grant())
    assert other.azure_tenant_id is None
    assert row.azure_tenant_id == UUID(TID)

    # conversion to a delegated grant clears it
    row.enabled = False
    await store.save_delegated_grant(1, "azure", _grant(EVIDENCE), metadata={})
    assert row.azure_tenant_id is None

    # re-linking a disconnected grant without evidence stays unbound
    row.enabled = False
    row.azure_tenant_id = UUID(TID)
    await store.save_linked_identity(1, "azure", _grant())
    assert row.azure_tenant_id is None

    # unlink removes the binding with the row; a new row starts unbound
    await store.save_linked_identity(1, "azure", _grant(EVIDENCE))
    assert await store.delete(1, row.identity_id) is True
    relinked = await store.save_linked_identity(1, "azure", _grant())
    assert relinked.azure_tenant_id is None


@pytest.mark.asyncio
async def test_entra_binding_cleared_on_account_replacement(monkeypatch):
    """A row whose account changes loses its binding unless the new one is proven."""
    # the store assigns this class-level slot; restore it after the test
    monkeypatch.setattr(UserIdentity.Meta, "connection", UserIdentity.Meta.connection)
    existing = UserIdentity(identity_id=UUID(int=1), user_id=1, auth_provider="azure", provider_user_id=OTHER_TID)
    existing.azure_tenant_id = UUID(TID)
    update = AsyncMock(return_value=True)
    monkeypatch.setattr(UserIdentity, "get", AsyncMock(return_value=existing))
    monkeypatch.setattr(store_module, "_update_identity_row", update)
    await _identity_store().save_linked_identity(1, "azure", _grant())
    assert update.await_args.args[3]["azure_tenant_id"] is None


@pytest.mark.asyncio
@pytest.mark.parametrize("evidence_matches", [True, False])
async def test_entra_link_flow_evidence(evidence_matches):
    """Explicit link produces evidence only from validated claims and a matching Graph id."""
    backend = make_backend(AzureAuth)
    result = {"access_token": "access", "id_token": "id.jwt"}
    app = MagicMock()
    app.acquire_token_by_auth_code_flow = MagicMock(return_value=result)
    backend.get_msal_app = MagicMock(return_value=app)
    backend._verify_id_token = AsyncMock(return_value={"tid": TID, "oid": OID})
    backend.get_identity_userinfo = AsyncMock(return_value={"id": OID if evidence_matches else OTHER_TID})
    request = make_mocked_request("GET", "/cb?code=c&state=s")
    token = await backend.exchange_code_for_tokens(request, {"extra": {"msal_flow": {}}})
    assert token.verified_tenant == (EVIDENCE if evidence_matches else None)

    backend._verify_id_token = AsyncMock(side_effect=InvalidAuth("bad_signature"))
    backend.get_identity_userinfo.reset_mock()
    token = await backend.exchange_code_for_tokens(request, {"extra": {"msal_flow": {}}})
    assert token.verified_tenant is None
    backend.get_identity_userinfo.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("profile_id, expected", [(OID, EVIDENCE), (OTHER_TID, None)])
async def test_entra_login_callback_evidence(profile_id, expected):
    """The login callback hands the capture path evidence from its own id_token."""
    backend = make_backend(AzureAuth)
    app = MagicMock()
    app.acquire_token_by_auth_code_flow = MagicMock(
        return_value={"access_token": "access", "token_type": "Bearer", "id_token": "id.jwt", "expires_in": 3600}
    )
    backend.get_msal_app = MagicMock(return_value=app)
    backend.userinfo_uri = "https://graph.microsoft.com/v1.0/me"
    backend._claim_login = AsyncMock(return_value={"state": "s"})
    backend._bind_device_resume = AsyncMock()
    backend._finish_device_resume = AsyncMock(return_value=None)
    backend.get = AsyncMock(return_value={"id": profile_id, "userPrincipalName": "u@example.test"})
    backend.build_user_info = MagicMock(return_value=({}, "u"))
    backend.validate_user_info = AsyncMock(return_value={"token": "NAV"})
    backend.capture_login_credential = AsyncMock()
    backend.home_redirect = MagicMock(return_value="HOME")
    backend._verify_id_token = AsyncMock(return_value={"tid": TID, "oid": OID})
    assert await backend.auth_callback(make_mocked_request("GET", "/cb?code=c&state=s")) == "HOME"
    backend._verify_id_token.assert_awaited_once_with("id.jwt")
    assert backend.capture_login_credential.await_args.args[1].verified_tenant == expected


def _link_row(user_id=7, enabled=True, auth_data=None):
    return {"user_id": user_id, "enabled": enabled, "auth_data": auth_data or {}}


@pytest.mark.asyncio
async def test_entra_subject_mapping():
    """Only one enabled, non-grant, tenant-bound row resolves; no secrets are read."""
    conn = AsyncMock()
    conn.fetch_all = AsyncMock(return_value=[_link_row()])
    store = _identity_store(conn)
    store._cipher = MagicMock()
    assert await store.resolve_azure_resource_user(*EVIDENCE) == 7
    sql, *params = conn.fetch_all.await_args.args
    assert params == ["azure", UUID(TID), OID]
    assert "auth_provider = $1 AND azure_tenant_id = $2 AND provider_user_id = $3 LIMIT 2" in sql
    for column in ("access_token", "refresh_token", "id_token", "*"):
        assert column not in sql

    refused = [
        None,  # missing, unbound, wrong tenant and UPN-only rows never match the predicate
        [],
        [_link_row(), _link_row(user_id=8)],
        [_link_row(), _link_row(user_id=8, enabled=False)],
        [_link_row(enabled=False)],
        [_link_row(enabled=None)],
        [_link_row(auth_data={"delegated_grant": True})],
        [_link_row(auth_data='{"delegated_grant": true}')],
    ]
    for rows in refused:
        conn.fetch_all.return_value = rows
        with pytest.raises(AzureResourceLinkNotFound):
            await store.resolve_azure_resource_user(*EVIDENCE)
    assert not store._cipher.method_calls

    conn.fetch_all.side_effect = ProviderError("database down")
    with pytest.raises(ProviderError) as error:
        await store.resolve_azure_resource_user(*EVIDENCE)
    assert not isinstance(error.value, AzureResourceLinkNotFound)


RESOURCE_AUDIENCE_V1 = "api://navigator-resource"
RESOURCE_AUDIENCE_V2 = "44444444-4444-4444-4444-444444444444"
RESOURCE_CLIENT = "55555555-5555-5555-5555-555555555555"
RESOURCE_KID = "entra-resource-test-key"


def _b64url_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@pytest.fixture
def resource_keypair():
    """A local RSA key and its public JWK."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private_key.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "kid": RESOURCE_KID,
        "use": "sig",
        "alg": "RS256",
        "n": _b64url_uint(numbers.n),
        "e": _b64url_uint(numbers.e),
        "issuer": "https://login.microsoftonline.com/{tenantid}/v2.0",
    }
    return private_key, jwk


def _resource_token(private_key, claims: dict, *, kid: str = RESOURCE_KID) -> str:
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return jwt.encode(claims, pem, algorithm="RS256", headers={"kid": kid})


def _resource_claims(version: str = "2.0", **overrides) -> dict:
    now = int(time.time())
    if version == "1.0":
        claims = {
            "ver": version,
            "iss": f"https://sts.windows.net/{TID}/",
            "aud": RESOURCE_AUDIENCE_V1,
            "appid": RESOURCE_CLIENT,
        }
    else:
        claims = {
            "ver": version,
            "iss": f"https://login.microsoftonline.com/{TID}/v2.0",
            "aud": RESOURCE_AUDIENCE_V2,
            "azp": RESOURCE_CLIENT,
        }
    claims.update(
        {
            "tid": TID,
            "oid": OID,
            "scp": "openid user_impersonation profile",
            "preferred_username": "resource@example.test",
            "iat": now,
            "nbf": now - 5,
            "exp": now + 300,
        }
    )
    claims.update(overrides)
    return claims


def _resource_backend() -> EntraResourceAuth:
    identity = MagicMock()
    return EntraResourceAuth(
        user_model=object,
        user_attributes=[],
        identity=identity,
    )


def _configure_resource(monkeypatch) -> None:
    monkeypatch.setattr(entra_module, "ENTRA_RESOURCE_TENANTS", [TID])
    monkeypatch.setattr(entra_module, "ENTRA_RESOURCE_AUDIENCES_V1", [RESOURCE_AUDIENCE_V1])
    monkeypatch.setattr(entra_module, "ENTRA_RESOURCE_AUDIENCES_V2", [RESOURCE_AUDIENCE_V2])
    monkeypatch.setattr(entra_module, "ENTRA_RESOURCE_CLIENT_IDS", [RESOURCE_CLIENT])
    monkeypatch.setattr(entra_module, "ENTRA_RESOURCE_SCOPE", "user_impersonation")


def _mock_resource_documents(monkeypatch, jwk: dict) -> list[str]:
    calls: list[str] = []

    def discovery(*, discovery_url):
        calls.append(discovery_url)
        issuer = (
            f"https://login.microsoftonline.com/{TID}/v2.0"
            if "/v2.0/" in discovery_url
            else f"https://sts.windows.net/{TID}/"
        )
        return {"issuer": issuer, "jwks_uri": "https://keys.example.test/entra"}

    def keys(tenant_id=None, discovery_url=None, jwks_url=None, *, force=False):
        calls.append(jwks_url)
        key = dict(jwk)
        if "/v2.0/" not in discovery_url:
            key["issuer"] = "https://sts.windows.net/{tenantid}/"
        return {"keys": [key]}

    monkeypatch.setattr(entra_module, "_fetch_discovery_meta", discovery)
    monkeypatch.setattr(jwks_module, "get_jwks", keys)
    return calls


def _marked_request(token: str, handler, *, app: web.Application | None = None):
    request = make_mocked_request(
        "GET",
        "/resource",
        headers={"Authorization": f"Bearer {token}"},
        app=app or web.Application(),
    )
    request.match_info._route = MagicMock(handler=handler)
    return request


def test_issuer_hosts_are_exact():
    assert MICROSOFT_ISSUER_HOSTS == {"sts.windows.net", "login.microsoftonline.com"}
    assert is_microsoft_issuer("not-a-jwt") is False
    foreign = jwt.encode(
        {"iss": "https://login.microsoftonline.com.example.test/x"},
        "test-secret-that-is-at-least-thirty-two-bytes",
    )
    assert is_microsoft_issuer(foreign) is False


@pytest.mark.asyncio
async def test_entra_claim_checks(monkeypatch, resource_keypair):
    """Both versions pass; trust-boundary claim and key failures are refused."""
    _configure_resource(monkeypatch)
    private_key, jwk = resource_keypair
    calls = _mock_resource_documents(monkeypatch, jwk)
    backend = _resource_backend()

    for version in ("1.0", "2.0"):
        verified = await backend.verify_resource_token(_resource_token(private_key, _resource_claims(version)))
        assert verified["ver"] == version
        assert verified["oid"] == OID

    refusal_claims = [
        (_resource_claims(oid=None), "malformed"),
        (_resource_claims(azp="not-a-guid"), "client"),
        (_resource_claims(scp="user_impersonation.read"), "scope"),
        (_resource_claims(exp=int(time.time()) - 120), "time"),
        (_resource_claims(nbf=int(time.time()) + 120), "time"),
        (_resource_claims(preferred_username=[]), "malformed"),
    ]
    for claims, reason in refusal_claims:
        with pytest.raises(InvalidAuth) as error:
            await backend.verify_resource_token(_resource_token(private_key, claims))
        assert error.value.code == reason

    app_only = _resource_claims()
    app_only.pop("scp")
    with pytest.raises(InvalidAuth) as error:
        await backend.verify_resource_token(_resource_token(private_key, app_only))
    assert error.value.code == "scope"

    missing_expiry = _resource_claims()
    missing_expiry.pop("exp")
    with pytest.raises(InvalidAuth) as error:
        await backend.verify_resource_token(_resource_token(private_key, missing_expiry))
    assert error.value.code == "time"

    mismatched_key = {**jwk, "issuer": f"https://login.microsoftonline.com/{OTHER_TID}/v2.0"}
    _mock_resource_documents(monkeypatch, mismatched_key)
    with pytest.raises(InvalidAuth) as error:
        await backend.verify_resource_token(_resource_token(private_key, _resource_claims()))
    assert error.value.code == "issuer"
    assert calls


@pytest.mark.asyncio
async def test_entra_requires_marker(monkeypatch, resource_keypair):
    """Disabled/pre-network refusals make no request and dispatch requires its marker."""
    _configure_resource(monkeypatch)
    private_key, jwk = resource_keypair
    token = _resource_token(private_key, _resource_claims())
    calls = _mock_resource_documents(monkeypatch, jwk)
    backend = _resource_backend()

    monkeypatch.setattr(entra_module, "ENTRA_RESOURCE_AUDIENCES_V1", [])
    monkeypatch.setattr(entra_module, "ENTRA_RESOURCE_AUDIENCES_V2", [])
    with pytest.raises(InvalidAuth) as disabled:
        await backend.verify_resource_token(token)
    assert disabled.value.code == "disabled"
    assert calls == []

    _configure_resource(monkeypatch)
    wrong_tenant = _resource_token(private_key, _resource_claims(tid=OTHER_TID))
    with pytest.raises(InvalidAuth) as refused:
        await backend.verify_resource_token(wrong_tenant)
    assert refused.value.code == "tenant"
    assert calls == []

    pre_network_refusals = [
        (_resource_claims("3.0"), "malformed"),
        (_resource_claims(aud="wrong-resource"), "audience"),
        (_resource_claims(iss=f"https://login.microsoftonline.com/{OTHER_TID}/v2.0"), "issuer"),
        (_resource_claims(aud=[RESOURCE_AUDIENCE_V2]), "audience"),
    ]
    for claims, reason in pre_network_refusals:
        with pytest.raises(InvalidAuth) as refused:
            await backend.verify_resource_token(_resource_token(private_key, claims))
        assert refused.value.code == reason
    non_rsa = jwt.encode(
        _resource_claims(),
        "test-secret-that-is-at-least-thirty-two-bytes",
        algorithm="HS256",
        headers={"kid": RESOURCE_KID},
    )
    with pytest.raises(InvalidAuth) as refused:
        await backend.verify_resource_token(non_rsa)
    assert refused.value.code == "signature"
    assert calls == []

    auth = AuthHandler(enable_authdb=False, backends=(), authz_backends=())
    auth._entra_resource.check_credentials = AsyncMock()
    unmarked = AsyncMock(return_value=web.Response())
    request = _marked_request(token, unmarked)
    await auth.resource_middleware(request, unmarked)
    unmarked.assert_awaited_once_with(request)
    auth._entra_resource.check_credentials.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "backends",
    [
        ("navigator_auth.backends.BasicAuth", "navigator_auth.backends.APIKeyAuth"),
        ("navigator_auth.backends.APIKeyAuth", "navigator_auth.backends.BasicAuth"),
    ],
)
async def test_entra_real_middleware(monkeypatch, resource_keypair, backends):
    """The middleware publishes one verified Entra identity and completion marker."""
    _configure_resource(monkeypatch)
    private_key, _ = resource_keypair
    token = _resource_token(private_key, _resource_claims())
    auth = AuthHandler(enable_authdb=False, backends=backends, authz_backends=())
    claims = _resource_claims()
    userdata = {
        AUTH_SESSION_OBJECT: {
            "id": 7,
            "user_id": 7,
            "username": "resource-user",
            "auth_method": AUTH_MECHANISM_ENTRA,
        },
        "user_id": 7,
        "auth_method": AUTH_MECHANISM_ENTRA,
    }
    auth._entra_resource.verify_resource_token = AsyncMock(return_value=claims)
    auth._entra_resource.resolve_user = AsyncMock(return_value=userdata)
    auth._auditlog = MagicMock(log=AsyncMock())

    @allow_entra_bearer
    async def handler(request):
        assert request[AUTH_MECHANISM_KEY] == AUTH_MECHANISM_ENTRA
        assert request["userdata"][AUTH_SESSION_OBJECT]["user_id"] == 7
        assert request["entra_claims"] == {
            "tid": TID,
            "oid": OID,
            "scp": claims["scp"],
            "appid": RESOURCE_CLIENT,
            "preferred_username": "resource@example.test",
        }
        return web.Response(status=204)

    request = _marked_request(token, handler)
    response = await auth.resource_middleware(request, handler)
    assert response.status == 204
    assert request["_navauth_resource_auth_done"] is True
    assert auth._auditlog.log.await_count == 1
    session_reader = AsyncMock(side_effect=AssertionError("Entra resource user read a cookie session"))
    with patch("navigator_auth.abac.guardian.get_session", session_reader):
        session, user = await Guardian(MagicMock()).get_user(request)
    assert session is request["userdata"]
    assert user is request.user
    session_reader.assert_not_awaited()


class _AuditSink:
    def __init__(self) -> None:
        self.records: list[str] = []

    async def log(self, answer, status, user) -> None:
        self.records.append(answer.response)


@pytest.mark.asyncio
async def test_resource_refusals_and_audit(monkeypatch, resource_keypair):
    """Selected failures cannot fall back and emit one sanitized audit event."""
    _configure_resource(monkeypatch)
    private_key, _ = resource_keypair
    token = _resource_token(private_key, _resource_claims())
    auth = AuthHandler(enable_authdb=False, backends=(), authz_backends=())
    sink = _AuditSink()
    auth._auditlog = sink

    @allow_entra_bearer
    async def handler(request):
        raise AssertionError("selected credential reached handler")

    failure = InvalidAuth("scope")
    failure.code = "scope"
    auth._entra_resource.check_credentials = AsyncMock(side_effect=failure)
    request = _marked_request(token, handler)
    with pytest.raises(web.HTTPUnauthorized) as refused:
        await auth.resource_middleware(request, handler)
    assert json.loads(refused.value.text)["code"] == "entra_invalid"
    assert len(sink.records) == 1
    assert token not in sink.records[0]
    assert "Authorization" not in sink.records[0]

    sink.records.clear()
    auth._entra_resource.check_credentials = AsyncMock(side_effect=IdentityStoreUnavailable("private database detail"))
    request = _marked_request(token, handler)
    with pytest.raises(web.HTTPServiceUnavailable) as unavailable:
        await auth.resource_middleware(request, handler)
    assert json.loads(unavailable.value.text)["code"] == "unavailable"
    assert len(sink.records) == 1
    assert "private database detail" not in unavailable.value.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "extra, refusal",
    [
        ([("X-API-KEY", "some-key")], web.HTTPForbidden),
        ([("Authorization", "Bearer second")], web.HTTPUnauthorized),
        ([("X-API-KEY", "")], web.HTTPUnauthorized),
    ],
)
async def test_entra_only_route_keeps_the_key_rules(monkeypatch, resource_keypair, extra, refusal):
    """An Entra-only route refuses duplicate headers and never lets a bearer replace an explicit key."""
    _configure_resource(monkeypatch)
    token = _resource_token(resource_keypair[0], _resource_claims())
    auth = AuthHandler(enable_authdb=False, backends=("navigator_auth.backends.APIKeyAuth",), authz_backends=())
    auth._entra_resource.check_credentials = AsyncMock()
    auth._auditlog = MagicMock(log=AsyncMock())

    @allow_entra_bearer
    async def handler(request):
        raise AssertionError("refused request reached the handler")

    request = make_mocked_request(
        "GET",
        "/resource",
        headers=CIMultiDict([("Authorization", f"Bearer {token}"), *extra]),
        app=web.Application(),
    )
    request.match_info._route = MagicMock(handler=handler)
    with pytest.raises(refusal):
        await auth.resource_middleware(request, handler)
    auth._entra_resource.check_credentials.assert_not_awaited()


@pytest.mark.asyncio
async def test_entra_identity_passes_authorization_decorators():
    """Decorators read the verified identity instead of a session that does not exist."""

    @allowed_groups(["finance"])
    async def grouped(request):
        return web.Response(status=204)

    @is_superuser()
    async def admin(request):
        return web.Response(status=204)

    request = make_mocked_request("GET", "/resource", app=web.Application())
    request["authenticated"] = True
    request["_navauth_resource_auth_done"] = True
    request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_ENTRA
    request["userdata"] = {AUTH_SESSION_OBJECT: {"user_id": 7, "groups": ["finance"]}}
    request.user = MagicMock(is_superuser=False, superuser=False, groups=[])
    session_reader = AsyncMock(side_effect=AssertionError("resource identity read a session"))
    with patch("navigator_auth.decorators.get_session", session_reader):
        assert (await grouped(request)).status == 204
        with pytest.raises(web.HTTPForbidden):
            await admin(request)
    session_reader.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("header", ["Bearer", "bearer ", "Bearer    "])
async def test_empty_bearer_is_refused(header):
    """An empty bearer on a marked route never continues as an anonymous request."""
    auth = AuthHandler(enable_authdb=False, backends=(), authz_backends=())

    @allow_entra_bearer
    async def handler(request):
        raise AssertionError("empty bearer reached the handler")

    request = make_mocked_request("GET", "/resource", headers={"Authorization": header}, app=web.Application())
    request.match_info._route = MagicMock(handler=handler)
    with pytest.raises(web.HTTPUnauthorized):
        await auth.resource_middleware(request, handler)


@pytest.mark.asyncio
async def test_unknown_kid_on_a_cold_cache_fetches_once(monkeypatch, resource_keypair):
    """A cold fetch already asked the network, so an unknown kid does not force a second one."""
    _configure_resource(monkeypatch)
    private_key, jwk = resource_keypair
    calls = _mock_resource_documents(monkeypatch, jwk)
    jwks_module.clear_jwks_cache()
    token = _resource_token(private_key, _resource_claims(), kid="rotated-away")
    with pytest.raises(InvalidAuth) as refused:
        await _resource_backend().verify_resource_token(token)
    assert refused.value.code == "signature"
    assert calls.count("https://keys.example.test/entra") == 1


@pytest.mark.asyncio
async def test_resource_identity_replaces_the_session_in_guardian_checks():
    """has_scope never reads a cookie session for a resource credential."""
    request = make_mocked_request("GET", "/resource", app=web.Application())
    request["authenticated"] = True
    request["_navauth_resource_auth_done"] = True
    request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_ENTRA
    request["userdata"] = {AUTH_SESSION_OBJECT: {"user_id": 7}}
    request.user = MagicMock()
    cookie = AsyncMock(return_value={AUTH_SESSION_OBJECT: {"scopes": ["admin"]}})
    with patch("navigator_session.get_session", cookie), patch("navigator_auth.abac.guardian.get_session", cookie):
        with pytest.raises(web.HTTPException):
            await Guardian(MagicMock()).has_scope(request, ["admin"])
    cookie.assert_not_awaited()


def test_v2_audience_guid_is_normalised():
    audience = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
    v1, v2 = conf._validate_resource_settings([audience], [TID], "user_impersonation", [])
    assert (v1, v2) == ([], [audience.lower()])


@pytest.mark.asyncio
async def test_malformed_basic_credential_is_audited():
    """A refusal made before the key is read still leaves a usage record."""
    auth = AuthHandler(enable_authdb=False, backends=("navigator_auth.backends.APIKeyAuth",), authz_backends=())
    backend = auth.backends["APIKeyAuth"]
    backend._record_usage = AsyncMock()

    @allow_basic_apikeys
    async def handler(request):
        raise AssertionError("malformed credential reached the handler")

    request = make_mocked_request("GET", "/resource", headers={"Authorization": "Basic !!!"}, app=web.Application())
    request.match_info._route = MagicMock(handler=handler)
    with pytest.raises(web.HTTPUnauthorized):
        await auth.resource_middleware(request, handler)
    backend._record_usage.assert_awaited_once_with(request, "invalid", None, 401, transport="basic")


@pytest.mark.asyncio
async def test_identity_or_session_prefers_the_resource_identity(monkeypatch):
    session_reader = AsyncMock(return_value="session")
    monkeypatch.setattr("navigator_auth.backends.api.get_session", session_reader)
    request = make_mocked_request("GET", "/resource", app=web.Application())
    assert await identity_or_session(request, new=False) == "session"
    session_reader.assert_awaited_once_with(request, new=False)

    session_reader.reset_mock()
    request["_navauth_resource_auth_done"] = True
    request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_ENTRA
    request["userdata"] = {"user_id": 7}
    request.user = MagicMock()
    assert await identity_or_session(request, new=False) == {"user_id": 7}
    session_reader.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("basic_keys, rule", [(False, "entra_resource"), (True, "apikey_usage")])
async def test_duplicate_authorization_on_entra_only_route_is_audited_as_entra(
    monkeypatch, resource_keypair, basic_keys, rule
):
    """The refusal is audited by the Entra rule only on an Entra-only route."""
    _configure_resource(monkeypatch)
    token = _resource_token(resource_keypair[0], _resource_claims())
    auth = AuthHandler(enable_authdb=False, backends=("navigator_auth.backends.APIKeyAuth",), authz_backends=())
    auth._auditlog = MagicMock(log=AsyncMock())
    auth.backends["APIKeyAuth"]._auditlog = auth._auditlog

    @allow_entra_bearer
    async def handler(request):
        raise AssertionError("refused request reached the handler")

    if basic_keys:
        handler = allow_basic_apikeys(handler)

    request = make_mocked_request(
        "GET",
        "/resource",
        headers=CIMultiDict([("Authorization", f"Bearer {token}"), ("Authorization", "Bearer second")]),
        app=web.Application(),
    )
    request.match_info._route = MagicMock(handler=handler)
    with pytest.raises(web.HTTPUnauthorized):
        await auth.resource_middleware(request, handler)
    assert [call.args[0].rule for call in auth._auditlog.log.await_args_list] == [rule]
