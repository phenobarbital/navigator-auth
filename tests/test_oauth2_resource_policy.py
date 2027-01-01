"""FEAT-152 tenant policy regressions."""

from types import SimpleNamespace

import asyncpg
import orjson
import pytest
from asyncdb.drivers.pg import pg

from navigator_auth import conf
from navigator_auth.backends.oauth2 import resources
from navigator_auth.backends.oauth2.models import OAuthClient
from navigator_auth.conf import AUTH_DB_SCHEMA
from navigator_auth.exceptions import ConfigError
from navigator_auth.migrations.checks import qualified
from navigator_auth.migrations.runner import upgrade
from tests.unit.migrations._live import provision_base_tables, runtime_role, throwaway_database

URI = "https://service.example/api"
NOT_CANONICAL = (
    "",
    "http://service.example/api",
    "HTTPS://service.example/api",
    "https://service.example/api/",
    "https://service.example/",
    " https://service.example/api",
    "https://service.example/a pi",
    "https://service.example/api\n",
    "https://service.example/api\x00",
    "https://service.example:/api",
    "https://service.example:0/api",
    "https://service.example:65536/api",
    "https://service.example:8a/api",
    "https://user@service.example/api",
    "https://*.example/api",
    "https://service.example/*",
    "https://service.example/api?x=1",
    "https://service.example/api#frag",
    "https://service.example\\@evil.example/api",
    "https://service..example/api",
    "https://service.example./api",
    "https://256.0.0.1/api",
    "https://[::1/api",
    "https://[fe80::1%25eth0]/api",
    "https:///api",
    "https://servicé.example/api",
    "https://service.example/%zz",
)
CANONICAL = (
    URI,
    "https://service.example",
    "https://service.example:8443/a%2Fb",
    "https://127.0.0.1/api",
    "https://[2001:db8::1]:443/api",
)


class FakeConn:
    """In-memory registry answering the module's statements, keyed by tenant."""

    def __init__(self, *, source: str = "static", gate: bool = False, status: str | None = "granted") -> None:
        self.registrations = {("uid", 1): {"pk": 10, "source": source, "gate": gate}}
        self.targets = {(1, URI): self.target(100), (2, URI): self.target(200)}
        self.bindings = {} if status is None else {(1, 10, 100): status}
        self.active: set[tuple[int, str]] = set()
        self.statements: list[str] = []
        self.fail_on: str | None = None
        self.in_transaction = True

    @staticmethod
    def target(resource_id: int, **changes) -> dict:
        row = {"resource_id": resource_id, "name": "API", "is_active": True}
        return {**row, "allow_device": False, "cleanup_pending": False, **changes}

    def is_in_transaction(self) -> bool:
        return self.in_transaction

    async def fetchval(self, sql: str, *args):
        self.statements.append(sql)
        if self.fail_on and self.fail_on in sql:
            raise RuntimeError("driver text with secrets")
        if "SAVEPOINT" in sql or "advisory" in sql:
            return None
        if "client_access" in sql:
            return args in self.active
        if "oauth_client_resources" in sql:
            return self.bindings.get(args)
        table = self.registrations if "oauth_clients" in sql else self.targets
        row = table.get(args)
        return None if row is None else orjson.dumps(row).decode()


def make_client(uid: str = "uid", tenant_id: int | None = 1, **kwargs) -> OAuthClient:
    return OAuthClient(client_id=uid, client_name="client", tenant_id=tenant_id, **kwargs)


async def decide(conn, client=None, *, resource=URI, user_id=7, device=False, stage="exchange"):
    return await resources.authorize_resource(
        conn, client or make_client(), resource=resource, user_id=user_id, device=device, stage=stage
    )


@pytest.fixture(autouse=True)
def policy(monkeypatch):
    """Enforce mode with an empty ceiling and the global gate off, restored after each test."""
    monkeypatch.setattr(resources, "OAUTH_RESOURCE_ENFORCEMENT", "enforce")
    monkeypatch.setattr(resources, "OAUTH_DCR_ALLOWED_RESOURCES", frozenset())
    monkeypatch.setattr(resources, "OAUTH_ACCESS_GATE_ENABLED", False)
    return monkeypatch


@pytest.mark.asyncio
async def test_exact_uri_and_modes(policy) -> None:
    """Verify exact uri and modes."""
    for uri in CANONICAL:
        assert conf.is_canonical_resource_uri(uri), uri
    for uri in NOT_CANONICAL:
        assert not conf.is_canonical_resource_uri(uri), repr(uri)
        conn = FakeConn()
        decision = await decide(conn, resource=uri)
        assert (decision.allowed, decision.checked, decision.reason) == (False, False, "invalid_target")
        assert decision.resource is None and not conn.statements

    granted = await decide(FakeConn())
    assert (granted.allowed, granted.checked, granted.reason) == (True, True, "allowed")
    assert (granted.tenant_id, granted.resource, granted.resource_id, granted.name) == (1, URI, 100, "API")
    assert (await decide(FakeConn(), resource=URI.replace("api", "%61pi"))).reason == "unknown_resource"

    conn = FakeConn()
    targetless = await decide(conn, resource=None)
    assert (targetless.allowed, targetless.checked, targetless.reason) == (True, False, "no_target")
    assert not conn.statements

    # The same URI in another tenant is a different resource with its own bindings.
    other = FakeConn()
    other.registrations[("uid", 2)] = {"pk": 10, "source": "static", "gate": False}
    foreign = await decide(other, make_client(tenant_id=2))
    assert (foreign.allowed, foreign.resource_id, foreign.reason) == (False, 200, "not_granted")

    policy.setattr(resources, "OAUTH_RESOURCE_ENFORCEMENT", "off")
    conn = FakeConn(status="denied")
    off = await decide(conn)
    assert (off.allowed, off.checked, off.reason) == (True, False, "enforcement_off") and not conn.statements

    policy.setattr(resources, "OAUTH_RESOURCE_ENFORCEMENT", "audit")
    for status, reason in (("granted", "allowed"), ("denied", "explicit_denial")):
        audit = await decide(FakeConn(status=status))
        assert (audit.allowed, audit.checked, audit.reason) == (True, False, reason)
    live = await decide(FakeConn(status="denied"), stage="live")
    assert (live.allowed, live.checked) == (False, False)

    with pytest.raises(ValueError):
        await decide(FakeConn(), stage="token")


def test_configuration_errors() -> None:
    """Invalid modes and ceilings stop startup without echoing the value."""
    assert [conf._resource_mode(mode) for mode in ("off", "audit", "enforce")] == ["off", "audit", "enforce"]
    for mode in ("", "Enforce", "enforce ", "disabled", None, True):
        with pytest.raises(ConfigError):
            conf._resource_mode(mode)

    entry = {"tenant_id": 1, "resource": URI}
    assert conf._dcr_resource_ceiling("[]") == frozenset()
    assert conf._dcr_resource_ceiling(orjson.dumps([entry, {**entry, "tenant_id": 2}]).decode()) == {(1, URI), (2, URI)}
    for bad in (
        "{not json",
        "{}",
        [entry, entry],
        [{**entry, "tenant_id": True}],
        [{**entry, "tenant_id": 0}],
        [{**entry, "tenant_id": "1"}],
        [{**entry, "client_uid": "uid"}],
        [{"tenant_id": 1}],
        [{**entry, "resource": URI + "/"}],
        [{**entry, "resource": "https://secret@service.example"}],
    ):
        with pytest.raises(ConfigError, match="OAUTH_DCR_ALLOWED_RESOURCES") as error:
            conf._dcr_resource_ceiling(bad)
        assert "secret" not in str(error.value)


@pytest.mark.asyncio
async def test_dcr_gate_precedence(policy) -> None:
    """Verify dcr gate precedence."""
    # A granted row cannot widen an empty or reduced ceiling, including for existing clients.
    assert (await decide(FakeConn(source="dcr", gate=True))).reason == "outside_ceiling"
    policy.setattr(resources, "OAUTH_DCR_ALLOWED_RESOURCES", frozenset({(2, URI)}))
    assert (await decide(FakeConn(source="dcr", gate=True))).reason == "outside_ceiling"
    policy.setattr(resources, "OAUTH_DCR_ALLOWED_RESOURCES", frozenset({(1, URI)}))

    # Both switches off denies, also while the owner is still unknown.
    for stage, user_id in (("exchange", 7), ("device_request", None), ("authorize", None)):
        conn = FakeConn(source="dcr", status=None)
        conn.targets[(1, URI)]["allow_device"] = True
        off = await decide(conn, user_id=user_id, stage=stage)
        assert (off.allowed, off.reason) == (False, "gate_disabled")

    # No binding row is needed, but the owner needs an active gate row.
    conn = FakeConn(source="dcr", gate=True, status=None)
    assert (await decide(conn)).reason == "gate_denied"
    conn.active.add((7, "uid"))
    assert (await decide(conn)).checked
    assert (await decide(conn, user_id=8)).reason == "gate_denied"
    policy.setattr(resources, "OAUTH_ACCESS_GATE_ENABLED", True)
    global_gate = FakeConn(source="dcr", status=None)
    global_gate.active.add((7, "uid"))
    assert (await decide(global_gate)).checked
    policy.setattr(resources, "OAUTH_ACCESS_GATE_ENABLED", False)

    # Explicit denial wins over the ceiling and an active gate.
    for status in ("denied", "revoking"):
        denied = FakeConn(source="dcr", gate=True, status=status)
        denied.active.add((7, "uid"))
        assert (await decide(denied)).reason == "explicit_denial"

    # Only authorization and device initiation defer the owner, and never with proof.
    pending = await decide(FakeConn(source="dcr", gate=True), user_id=None, stage="authorize")
    assert (pending.allowed, pending.checked, pending.reason) == (True, False, "owner_pending")
    for stage in ("consent", "approval", "exchange", "refresh"):
        conn = FakeConn(source="dcr", gate=True)
        conn.targets[(1, URI)]["allow_device"] = True
        assert (await decide(conn, user_id=None, stage=stage)).reason == "owner_required"
    assert (await decide(FakeConn(source="dcr", gate=True), user_id=None, stage="machine")).checked

    # A static client whose gate applies needs the owner's active row too.
    gated = FakeConn(gate=True)
    assert (await decide(gated)).reason == "gate_denied"


@pytest.mark.asyncio
async def test_registration_or_registry_unavailable(policy, caplog) -> None:
    """Verify registration or registry unavailable."""
    # Missing durable registration: no tenant, no row (inactive), or another tenant's UID.
    conn = FakeConn()
    assert (await decide(conn, make_client(tenant_id=None))).reason == "no_registration"
    assert not conn.statements
    assert (await decide(FakeConn(), make_client("other"))).reason == "no_registration"
    assert (await decide(FakeConn(), make_client(tenant_id=3))).reason == "no_registration"

    for changes, reason in (
        ({"is_active": False}, "resource_inactive"),
        ({"cleanup_pending": True}, "resource_inactive"),
    ):
        conn = FakeConn()
        conn.targets[(1, URI)].update(changes)
        assert (await decide(conn)).reason == reason

    # Blocked device: by flag or by a device stage.
    for kwargs in ({"device": True}, {"stage": "device_request"}, {"stage": "approval"}):
        assert (await decide(FakeConn(), **kwargs)).reason == "device_not_allowed"
    allowed = FakeConn()
    allowed.targets[(1, URI)]["allow_device"] = True
    assert (await decide(allowed, device=True, stage="refresh")).checked

    for marker in ("advisory", "oauth_clients", "oauth_resources", "oauth_client_resources", "client_access"):
        conn = FakeConn(gate=True)
        conn.fail_on = marker
        outage = await decide(conn)
        assert (outage.allowed, outage.checked, outage.reason) == (False, False, "registry_unavailable"), marker
        assert conn.statements[-1].startswith("ROLLBACK TO SAVEPOINT")
    assert "secrets" not in caplog.text
    assert (await decide(None)).reason == "registry_unavailable"

    # Shared locks precede the reads at final issuance only, and need a transaction.
    conn = FakeConn()
    await decide(conn, stage="machine", user_id=None)
    assert [i for i, sql in enumerate(conn.statements) if "advisory_xact_lock_shared" in sql] == [1, 2]
    conn = FakeConn()
    await decide(conn, stage="consent")
    assert not any("advisory" in sql for sql in conn.statements)
    conn = FakeConn()
    conn.in_transaction = False
    assert (await decide(conn)).reason == "registry_unavailable" and not conn.statements
    assert (await decide(conn, stage="consent")).checked

    policy.setattr(resources, "OAUTH_RESOURCE_ENFORCEMENT", "audit")
    conn = FakeConn()
    conn.fail_on = "oauth_resources"
    audit = await decide(conn)
    assert (audit.allowed, audit.checked, audit.reason) == (True, False, "registry_unavailable")


def test_transaction_probe_on_asyncdb_wrapper() -> None:
    """The real asyncdb driver exposes an async probe that must not be read as truthy."""
    for state in (False, True):
        wrapper = pg.__new__(pg)
        wrapper._connection = SimpleNamespace(is_in_transaction=lambda state=state: state)
        assert resources._in_transaction(wrapper) is state


def test_lock_keys_are_stable_and_domain_separated() -> None:
    """Admin mutations must derive the same keys that issuers hold."""
    keys = [
        resources.resource_lock_key(1, URI),
        resources.resource_lock_key(2, URI),
        resources.binding_lock_key(1, "uid", URI),
        resources.binding_lock_key(1, "other", URI),
    ]
    assert len(set(keys)) == 4
    assert resources.resource_lock_key(1, URI) == keys[0]
    assert all(-(2**63) <= key < 2**63 for key in keys)


@pytest.mark.asyncio
async def test_live_decision_on_landed_schema(policy) -> None:
    """Run the real statements as the SELECT-only runtime role against migration 003."""
    async with throwaway_database() as dsn:
        admin = await asyncpg.connect(dsn)
        try:
            await provision_base_tables(admin)
            async with runtime_role(admin) as (role, password):
                result = await upgrade(admin, sets=["oauth2"], runtime_role=role, fail_fast=True)
                assert not result.failed
                clients, registrations, targets, bindings, access = (
                    qualified(AUTH_DB_SCHEMA, name)
                    for name in (
                        "clients",
                        "oauth_clients",
                        "oauth_resources",
                        "oauth_client_resources",
                        "client_access",
                    )
                )
                tenant = await admin.fetchval(
                    f"INSERT INTO {clients} (client, client_name, client_uid) "
                    "VALUES ('t', 't', 'tenant-uid') RETURNING client_id"
                )
                pk = await admin.fetchval(
                    f"INSERT INTO {registrations} (client_uid, client_id, client_name) "
                    "VALUES ('uid', $1, 'c') RETURNING oauth_client_id",
                    tenant,
                )
                resource_id = await admin.fetchval(
                    f"INSERT INTO {targets} (tenant_id, uri, name) VALUES ($1, $2, 'API') RETURNING resource_id",
                    tenant,
                    URI,
                )
                await admin.execute(
                    f"INSERT INTO {bindings} (tenant_id, oauth_client_id, resource_id, status, actor) "
                    "VALUES ($1, $2, $3, 'granted', 'test')",
                    tenant,
                    pk,
                    resource_id,
                )
                client = make_client(tenant_id=tenant)
                conn = await asyncpg.connect(dsn, user=role, password=password)
                try:
                    async with conn.transaction():
                        granted = await decide(conn, client)
                        assert (granted.checked, granted.resource_id) == (True, resource_id), granted.reason
                        # The shared locks survive the released savepoint.
                        held = "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()"
                        assert await conn.fetchval(held) == 2
                    assert (await decide(conn, client, stage="consent")).checked
                    assert (await decide(conn, client)).reason == "registry_unavailable"

                    await admin.execute(f"UPDATE {registrations} SET enforce_access_gate = TRUE")
                    user_id = await admin.fetchval(
                        f"INSERT INTO {qualified(AUTH_DB_SCHEMA, conf.AUTH_USERS_TABLE)} (username) "
                        "VALUES ('u') RETURNING user_id"
                    )
                    assert (await decide(conn, client, user_id=user_id, stage="consent")).reason == "gate_denied"
                    await admin.execute(
                        f"INSERT INTO {access} (user_id, client_uid, status) VALUES ($1, 'uid', 'active')", user_id
                    )
                    assert (await decide(conn, client, user_id=user_id, stage="consent")).checked

                    # A failed lookup leaves the caller's transaction usable.
                    await admin.execute(f"ALTER TABLE {bindings} RENAME TO hidden_bindings")
                    async with conn.transaction():
                        assert (await decide(conn, client, user_id=user_id)).reason == "registry_unavailable"
                        assert await conn.fetchval("SELECT 1") == 1
                finally:
                    await conn.close()
        finally:
            await admin.close()
