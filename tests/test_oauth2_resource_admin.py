"""FEAT-152 administration regressions."""

import copy
import json
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import asyncpg
import pytest
import redis.asyncio as aioredis

from navigator_auth import conf
from navigator_auth.abac import audit as audit_module
from navigator_auth.backends.oauth2 import resource_admin
from navigator_auth.backends.oauth2.client_backend import (
    MemoryClientStorage,
    PostgresClientStorage,
    RedisClientStorage,
)
from navigator_auth.backends.oauth2.code_backend import AccessTokenStorage, _target_key
from navigator_auth.backends.oauth2.models import OAuthClient, OauthAccessTokenRecord, OauthRefreshToken
from navigator_auth.conf import AUTH_DB_SCHEMA
from navigator_auth.migrations import cli
from navigator_auth.migrations.checks import qualified
from navigator_auth.migrations.runner import upgrade
from tests.test_oauth2_grant_serialization import _Redis, _refresh_storage
from tests.unit.migrations._live import provision_base_tables, runtime_role, throwaway_database

TARGET = "https://service.example/api"
SIBLING = "https://service.example/other"
DSN = "postgres://admin:password@db/navigator"
STORED_SECRET = "stored-secret-value"


class AdminDB:
    """In-memory admin connection with transaction rollback, keyed by tenant."""

    def __init__(self) -> None:
        self.tables = {"clients": {}, "resources": {}, "bindings": {}}
        self.statements: list[str] = []
        self.fail_on: str | None = None
        self.clock = 0

    # -- helpers ---------------------------------------------------------
    def add_client(self, uid: str, tenant: int = 1, source: str = "static", pk: int | None = None) -> None:
        self.tables["clients"][uid] = {
            "oauth_client_id": pk or len(self.tables["clients"]) + 10,
            "client_uid": uid,
            "client_id": tenant,
            "client_name": "Client\nname",
            "client_type": "confidential",
            "client_secret": STORED_SECRET,
            "registration_source": source,
            "is_active": True,
            "enforce_access_gate": False,
            "redirect_uris": "[]",
            "default_scopes": '["read"]',
            "allowed_grant_types": '["client_credentials"]',
            "token_endpoint_auth_method": "client_secret_post",
        }

    def add_resource(self, uri: str = TARGET, tenant: int = 1, **changes) -> int:
        resource_id = len(self.tables["resources"]) + 100
        row = {"resource_id": resource_id, "tenant_id": tenant, "uri": uri, "name": "API", "is_active": True}
        self.tables["resources"][(tenant, uri)] = {
            **row,
            "allow_device": False,
            "cleanup_pending": False,
            **changes,
        }
        return resource_id

    def binding(self, uid: str, uri: str = TARGET, tenant: int = 1) -> str | None:
        client = self.tables["clients"][uid]["oauth_client_id"]
        resource = self.tables["resources"][(tenant, uri)]["resource_id"]
        return self.tables["bindings"].get((client, resource), {}).get("status")

    def _record(self, sql: str) -> None:
        self.statements.append(sql)
        if self.fail_on and self.fail_on in sql:
            raise RuntimeError("driver detail " + STORED_SECRET)

    # -- connection API --------------------------------------------------
    @asynccontextmanager
    async def transaction(self):
        snapshot = copy.deepcopy(self.tables)
        self.statements.append("BEGIN")
        try:
            yield
        except BaseException:
            self.tables = snapshot
            self.statements.append("ROLLBACK")
            raise
        self.statements.append("COMMIT")

    async def close(self) -> None:
        pass

    async def fetchval(self, sql: str, *args):
        self._record(sql)
        clients, resources, bindings = (self.tables[key] for key in ("clients", "resources", "bindings"))
        if "session_user" in sql:
            return "admin"
        if "advisory" in sql:
            return None
        if "INSERT INTO" in sql and '"oauth_resources"' in sql:
            tenant, uri, name, allow_device = args
            if (tenant, uri) in resources:
                raise asyncpg.UniqueViolationError("duplicate")
            resource_id = self.add_resource(uri, tenant, name=name, allow_device=allow_device)
            return resource_id
        if "INSERT INTO" in sql and '"oauth_clients"' in sql:
            self.add_client(args[0], args[1])
            return clients[args[0]]["oauth_client_id"]
        if "'revoking', $4" in sql:
            tenant, client, resource, actor = args
            row = bindings.get((client, resource))
            if row is None or row["status"] != "revoking":
                self.clock += 1
                row = {"tenant_id": tenant, "changed_at": self.clock}
            bindings[(client, resource)] = {**row, "status": "revoking", "actor": actor}
            return row["changed_at"]
        if sql.startswith("UPDATE") and "RETURNING status" in sql:
            tenant, client, resource, pending_since = args
            row = bindings.get((client, resource))
            if not row or row["status"] != "revoking" or row["changed_at"] != pending_since:
                return None
            row["status"] = "denied"
            return "denied"
        if sql.startswith("SELECT status"):
            return bindings.get((args[1], args[2]), {}).get("status")
        raise AssertionError(f"unexpected fetchval: {sql}")

    async def fetchrow(self, sql: str, *args):
        self._record(sql)
        if '"oauth_resources"' in sql:
            return self.tables["resources"].get((args[0], args[1]))
        row = self.tables["clients"].get(args[0])
        if row is None or row["client_id"] != args[1]:
            return None
        # Return only what the statement selects, so a wildcard or secret column shows up.
        assert "client_secret" not in sql.replace("client_secret_post", "") and "*" not in sql
        return {key: value for key, value in row.items() if key != "client_secret"}

    async def fetch(self, sql: str, *args):
        self._record(sql)
        if "JOIN" in sql:
            uris = {row["resource_id"]: row["uri"] for row in self.tables["resources"].values()}
            return [
                {"uri": uris[resource], "status": row["status"]}
                for (client, resource), row in self.tables["bindings"].items()
                if client == args[1] and row["tenant_id"] == args[0]
            ]
        table = "resources" if '"oauth_resources"' in sql else "clients"
        tenant_key = "tenant_id" if table == "resources" else "client_id"
        assert "client_secret" not in sql
        return [row for row in self.tables[table].values() if row[tenant_key] == args[0]]

    async def execute(self, sql: str, *args):
        self._record(sql)
        bindings = self.tables["bindings"]
        if "INSERT INTO" in sql and '"oauth_client_resources"' in sql:
            tenant, client, resource, actor = args
            bindings[(client, resource)] = {"tenant_id": tenant, "status": "granted", "actor": actor}
        elif '"oauth_client_resources"' in sql:
            for (_, resource), row in bindings.items():
                if resource == args[1] and row["status"] == "revoking":
                    row["status"] = "denied"
        elif '"oauth_resources"' in sql:
            for row in self.tables["resources"].values():
                if (row["tenant_id"], row["resource_id"]) == args:
                    if "is_active = false" in sql:
                        row.update(is_active=False, cleanup_pending=True)
                    else:
                        row["cleanup_pending"] = False
        else:
            self.tables["clients"][args[0]]["is_active"] = False
        return "OK"


class AuditSpy:
    """Stands in for the CLI audit sink."""

    events: list = []
    closed = 0

    async def log_oauth(self, event) -> None:
        self.events.append(event)

    async def aclose(self) -> None:
        type(self).closed += 1

    def oauth_stats(self) -> dict:
        return {"dropped_full": 0}


@pytest.fixture(autouse=True)
def environment(monkeypatch):
    """Capture audit records and give every test an empty ceiling."""
    AuditSpy.events, AuditSpy.closed = [], 0
    monkeypatch.setattr(audit_module, "AuditLog", AuditSpy)
    monkeypatch.setattr(conf, "ENABLE_AUDIT_LOG", True)
    monkeypatch.setattr(conf, "OAUTH_AUDIT_FINGERPRINT_KEY", "audit-key")
    monkeypatch.setattr(conf, "OAUTH_DCR_ALLOWED_RESOURCES", frozenset())
    return monkeypatch


@pytest.fixture
def tokens(monkeypatch):
    """A real token store over an in-memory Redis, injected into the admin module."""
    fake = _Redis()
    fake.aclose = AsyncMock()
    access = AccessTokenStorage.__new__(AccessTokenStorage)
    access.redis = fake
    access._refresh_store = None
    access.prefix = "oauth2:jti:"
    access.revoked_prefix = "oauth2:jti:revoked:"
    monkeypatch.setattr(resource_admin, "AccessTokenStorage", lambda: access)
    return access


async def navauth(db, *argv: str) -> int:
    """Run ``navauth oauth2 ...`` against ``db``."""

    async def connect(_: str):
        return db

    return await cli.run(cli.build_parser().parse_args(["oauth2", *argv, "--dsn", DSN]), connect=connect)


def events() -> list[tuple[str, dict]]:
    return [(event.event, dict(event.fields)) for event in AuditSpy.events]


def create_args(*resources: str, tenant: int = 1) -> list[str]:
    argv = ["client", "create", "--tenant", str(tenant), "--name", "Tool", "--scope", "read"]
    argv += ["--grant-type", "client_credentials"]
    for resource in resources:
        argv += ["--resource", resource]
    return argv


async def publish(access, uid: str, *, resource: str = TARGET, tenant: int = 1) -> tuple[str, str]:
    """Publish one machine JTI and one refresh token through the real indexes."""
    expires_at = datetime.now() + timedelta(minutes=10)
    record = OauthAccessTokenRecord(client_id=uid, tenant_id=tenant, resource=resource, expires_at=expires_at)
    await access.save(record)
    refresh = _refresh_storage(access.redis)
    token = OauthRefreshToken(
        client={"client_id": uid},
        user_id=7,
        refresh_token=f"refresh-{uid}-{tenant}-{resource}",
        scope="read",
        tenant_id=tenant,
        resource=resource,
        expires_at=expires_at,
        absolute_expires_at=expires_at + timedelta(minutes=10),
    )
    await refresh.save_token(token)
    return str(record.jti), token.refresh_token


async def is_revoked(access, jti: str, refresh_token: str) -> tuple[bool, bool]:
    grant = await _refresh_storage(access.redis).get_token(refresh_token)
    return await access.redis.get(f"{access.revoked_prefix}{jti}") is not None, grant.revoked


@pytest.mark.asyncio
async def test_provisioning_atomicity(capsys, environment) -> None:
    """Verify provisioning atomicity."""
    db = AdminDB()
    db.add_resource(TARGET)
    db.add_resource(SIBLING, tenant=2)

    # The second binding belongs to another tenant: nothing is stored or shown.
    assert await navauth(db, *create_args(TARGET, SIBLING)) == cli.EXIT_FAILED
    output = capsys.readouterr()
    assert db.tables["clients"] == {} and db.tables["bindings"] == {}
    assert "client_secret:" not in output.out and "resource not found" in output.err and not events()

    # A failure after the insert rolls the registration back too.
    db.add_resource(SIBLING)
    db.fail_on = f"INSERT INTO {qualified(AUTH_DB_SCHEMA, 'oauth_client_resources')}"
    assert await navauth(db, *create_args(TARGET, SIBLING)) == cli.EXIT_FAILED
    output = capsys.readouterr()
    assert db.tables["clients"] == {} and db.tables["bindings"] == {}
    assert "client_secret:" not in output.out and STORED_SECRET not in output.err
    assert "RuntimeError" in output.err and not events()

    db.fail_on = None
    assert await navauth(db, *create_args(SIBLING, TARGET, TARGET)) == cli.EXIT_OK
    output = capsys.readouterr()
    (uid,) = db.tables["clients"]
    assert output.out.count("client_secret: ") == 1
    assert db.binding(uid, TARGET) == db.binding(uid, SIBLING) == "granted"
    # Nothing but the bindings follows the insert, and the commit precedes the output.
    assert db.statements[-1] == "COMMIT"
    assert [name for name, _ in events()] == ["oauth.client.registered"] + ["oauth.binding.granted"] * 2
    assert events()[0][1]["actor"] == "admin" and AuditSpy.closed == 1
    secret = output.out.split("client_secret: ")[1].split()[0]
    assert secret not in json.dumps(events())


@pytest.mark.asyncio
async def test_commands_and_selectors(capsys, environment, tokens) -> None:
    """Every command stays inside its tenant and reports 0, 2 or 3."""
    db = AdminDB()
    assert await navauth(db, "resource", "create", "--tenant", "1", "--resource", TARGET, "--name", "API") == 0
    assert db.tables["resources"][(1, TARGET)]["allow_device"] is False
    assert await navauth(db, "resource", "create", "--tenant", "1", "--resource", TARGET, "--name", "API") == 2
    argv = ["resource", "create", "--tenant", "1", "--resource", SIBLING, "--name", "B", "--allow-device"]
    assert await navauth(db, *argv) == 0
    assert db.tables["resources"][(1, SIBLING)]["allow_device"] is True

    db.add_client("static")
    db.add_client("dynamic", source="dcr")
    db.add_client("foreign", tenant=2)
    capsys.readouterr()

    for argv in (("client", "list"), ("resource", "list"), ("client", "show", "--client-uid", "static")):
        assert await navauth(db, *argv, "--tenant", "1") == 0
    output = capsys.readouterr().out
    assert STORED_SECRET not in output and "foreign" not in output and "Client\\nname" in output

    for action, extra in (
        ("show", []),
        ("deactivate", []),
        ("bind-resource", ["--resource", TARGET]),
        ("unbind-resource", ["--resource", TARGET]),
    ):
        before = copy.deepcopy(db.tables)
        assert await navauth(db, "client", action, "--tenant", "1", "--client-uid", "foreign", *extra) == 2
        assert db.tables == before
    assert await navauth(db, "resource", "deactivate", "--tenant", "2", "--resource", TARGET) == 2
    assert db.tables["resources"][(1, TARGET)]["is_active"]

    # Repeated binds succeed once.
    bind = ["client", "bind-resource", "--tenant", "1", "--client-uid", "static", "--resource", TARGET]
    AuditSpy.events.clear()
    assert await navauth(db, *bind) == 0
    assert await navauth(db, *bind) == 0
    assert db.binding("static") == "granted"
    assert [name for name, _ in events()] == ["oauth.binding.granted"]

    # A dynamic client never leaves the ceiling.
    bind[5] = "dynamic"
    assert await navauth(db, *bind) == 2
    assert db.binding("dynamic") is None
    environment.setattr(conf, "OAUTH_DCR_ALLOWED_RESOURCES", frozenset({(1, TARGET)}))
    assert await navauth(db, *bind) == 0

    # Client deactivation keeps issued tokens and is idempotent.
    jti, refresh = await publish(tokens, "static")
    AuditSpy.events.clear()
    for _ in range(2):
        assert await navauth(db, "client", "deactivate", "--tenant", "1", "--client-uid", "static") == 0
    assert db.tables["clients"]["static"]["is_active"] is False
    assert await is_revoked(tokens, jti, refresh) == (False, False)
    assert [name for name, _ in events()] == ["oauth.client.deactivated"]
    bind[5] = "static"
    assert await navauth(db, *bind) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "argv",
    [
        ["resource", "list", "--tenant", "0"],
        ["resource", "create", "--tenant", "1", "--resource", TARGET + "/", "--name", "API"],
        ["resource", "create", "--tenant", "1", "--resource", "http://service.example", "--name", "API"],
        ["resource", "create", "--tenant", "1", "--resource", TARGET, "--name", " "],
        ["client", "show", "--tenant", "1", "--client-uid", " "],
        ["client", "bind-resource", "--tenant", "1", "--client-uid", "a", "--resource", TARGET, "--resource", SIBLING],
        [*create_args("https://user:pw@service.example/api")],
    ],
)
async def test_invalid_selectors_never_connect(argv, capsys) -> None:
    """Configuration errors exit 3 before a connection is opened."""
    connect = AsyncMock()
    code = await cli.run(cli.build_parser().parse_args(["oauth2", *argv, "--dsn", DSN]), connect=connect)
    assert code == cli.EXIT_CONFIG and connect.await_count == 0
    assert "user:pw" not in capsys.readouterr().err


def test_action_specific_flags_are_rejected() -> None:
    """Flags of one action are not accepted by another."""
    for argv in (
        ["resource", "list", "--tenant", "1", "--resource", TARGET],
        ["client", "list", "--tenant", "1", "--client-uid", "a"],
        ["client", "show", "--tenant", "1"],
        ["client", "unbind-resource", "--tenant", "1", "--client-uid", "a"],
        ["resource", "deactivate", "--resource", TARGET],
    ):
        assert cli.main(["oauth2", *argv], connect=AsyncMock()) == cli.EXIT_CONFIG


@pytest.mark.asyncio
async def test_pending_denial_and_retry(capsys, environment, tokens) -> None:
    """Verify pending denial and retry."""
    db = AdminDB()
    db.add_resource(TARGET)
    db.add_client("a", source="dcr")
    db.add_client("b")
    jti_a, refresh_a = await publish(tokens, "a")
    jti_b, refresh_b = await publish(tokens, "b")
    unbind = ["client", "unbind-resource", "--tenant", "1", "--client-uid", "a", "--resource", TARGET]

    broken = AsyncMock(side_effect=aioredis.ConnectionError("redis://secret@host"))
    pipeline = tokens.redis.pipeline
    tokens.redis.pipeline = lambda **_: (_ for _ in ()).throw(aioredis.ConnectionError("redis://secret@host"))
    tokens.redis.zrange = broken
    assert await navauth(db, *unbind) == cli.EXIT_FAILED
    output = capsys.readouterr()
    # The implicit DCR pair now has an explicit denial, and nothing is claimed as revoked.
    assert db.binding("a") == "revoking" and "cleanup pending" in output.err
    assert "cleanup complete" not in output.out and "secret@host" not in output.err
    removed = events()[-1][1]
    assert removed["outcome"] == "partial" and "jti_count" not in removed

    # A pending denial blocks rebinding and survives another failed retry.
    environment.setattr(conf, "OAUTH_DCR_ALLOWED_RESOURCES", frozenset({(1, TARGET)}))
    bind = ["client", "bind-resource", *unbind[2:]]
    assert await navauth(db, *bind) == cli.EXIT_FAILED
    assert await navauth(db, *unbind) == cli.EXIT_FAILED
    assert db.binding("a") == "revoking" and db.clock == 1

    tokens.redis.pipeline = pipeline
    del tokens.redis.zrange
    capsys.readouterr()
    assert await navauth(db, *unbind) == cli.EXIT_OK
    assert "access_tokens=1 refresh_tokens=1" in capsys.readouterr().out
    assert db.binding("a") == "denied"
    assert await is_revoked(tokens, jti_a, refresh_a) == (True, True)
    assert await is_revoked(tokens, jti_b, refresh_b) == (False, False)
    assert events()[-1][1]["jti_count"] == 1 and events()[-1][1]["refresh_count"] == 1

    # Repeated unbinds confirm nothing new, and a rebind restores no revoked token.
    assert await navauth(db, *unbind) == cli.EXIT_OK
    assert "access_tokens=0 refresh_tokens=0" in capsys.readouterr().out
    assert await navauth(db, *bind) == cli.EXIT_OK
    assert db.binding("a") == "granted"
    assert await is_revoked(tokens, jti_a, refresh_a) == (True, True)


@pytest.mark.asyncio
async def test_resource_deactivation_drains_every_pair(capsys, environment, tokens) -> None:
    """Deactivation covers pairs without rows and stays pending until they drain."""
    db = AdminDB()
    db.add_resource(TARGET)
    db.add_resource(SIBLING)
    db.add_client("dynamic", source="dcr")
    implicit = await publish(tokens, "dynamic")
    other = await publish(tokens, "unlisted")
    sibling = await publish(tokens, "dynamic", resource=SIBLING)
    deactivate = ["resource", "deactivate", "--tenant", "1", "--resource", TARGET]

    zrange = tokens.redis.zrange
    tokens.redis.zrange = AsyncMock(side_effect=aioredis.ConnectionError("down"))
    assert await navauth(db, *deactivate) == cli.EXIT_FAILED
    row = db.tables["resources"][(1, TARGET)]
    assert (row["is_active"], row["cleanup_pending"]) == (False, True)
    assert events()[-1] == ("oauth.resource.deactivated", {"outcome": "partial", "resource_id": 100, "actor": "admin"})

    tokens.redis.zrange = zrange
    capsys.readouterr()
    assert await navauth(db, *deactivate) == cli.EXIT_OK
    assert "access_tokens=2 refresh_tokens=2" in capsys.readouterr().out
    row = db.tables["resources"][(1, TARGET)]
    assert (row["is_active"], row["cleanup_pending"]) == (False, False)
    assert await is_revoked(tokens, *implicit) == (True, True)
    assert await is_revoked(tokens, *other) == (True, True)
    assert await is_revoked(tokens, *sibling) == (False, False)
    assert not await tokens.redis.zrange(_target_key(1, TARGET), 0, -1)
    assert await navauth(db, *deactivate) == cli.EXIT_OK


def _dcr(uid: str, *, age: int) -> OAuthClient:
    return OAuthClient(
        client_id=uid,
        client_name=uid,
        tenant_id=1,
        registration_source="dcr",
        created_at=datetime.now() - timedelta(seconds=age),
    )


@pytest.mark.asyncio
async def test_reaper_evidence() -> None:
    """Verify reaper evidence."""
    seen: list = []

    async def on_removed(uid, tenant_id, age):
        seen.append((uid, tenant_id, age))

    async def is_used(uid):
        return uid == "used"

    memory = MemoryClientStorage()
    memory._clients = {uid: _dcr(uid, age=age) for uid, age in (("old", 500), ("used", 500), ("new", 0))}
    assert await memory.reap_unused_dcr_clients(100, is_used=is_used, on_removed=on_removed) == len(seen) == 1
    assert seen[0][:2] == ("old", 1) and seen[0][2] >= 500 and set(memory._clients) == {"used", "new"}

    # Redis: a key another worker already removed is neither counted nor reported.
    data = {f"oauth2:client:{uid}": _dcr(uid, age=500).model_dump_json() for uid in ("gone", "stale")}

    async def scan_iter(match):
        for key in list(data):
            yield key

    async def delete(key):
        return 0 if key.endswith("gone") else int(data.pop(key, None) is not None)

    storage = RedisClientStorage.__new__(RedisClientStorage)
    storage.redis = SimpleNamespace(scan_iter=scan_iter, get=AsyncMock(side_effect=data.get), delete=delete)
    seen.clear()
    assert await storage.reap_unused_dcr_clients(100, on_removed=on_removed) == len(seen) == 1
    assert seen[0][:2] == ("stale", 1) and seen[0][2] >= 500

    # PostgreSQL: only the rows the DELETE returned are reported.
    rows = [{"client_uid": "row", "client_id": 3, "age_seconds": 120.7}]
    conn = SimpleNamespace(fetch_all=AsyncMock(return_value=rows))

    @asynccontextmanager
    async def held():
        yield conn

    request = SimpleNamespace(app={"authdb": SimpleNamespace(acquire=AsyncMock(return_value=held()))})
    seen.clear()
    postgres = PostgresClientStorage()
    assert await postgres.reap_unused_dcr_clients(100, request=request, on_removed=on_removed) == 1
    assert seen == [("row", 3, 120)]


@pytest.mark.asyncio
async def test_live_commands_on_landed_schema(environment, tokens, capsys) -> None:
    """Run the real statements on the admin connection against migration 003."""
    async with throwaway_database() as dsn:
        admin = await asyncpg.connect(dsn)
        try:
            await provision_base_tables(admin)
            async with runtime_role(admin) as (role, _):
                result = await upgrade(admin, sets=["oauth2"], runtime_role=role, fail_fast=True)
                assert not result.failed
                tenant = await admin.fetchval(
                    f"INSERT INTO {qualified(AUTH_DB_SCHEMA, 'clients')} (client, client_name, client_uid) "
                    "VALUES ('t', 't', 'tenant-uid') RETURNING client_id"
                )
                # ``navauth`` closes its connection, so hand it one that stays open.
                proxy = SimpleNamespace(
                    fetch=admin.fetch,
                    fetchval=admin.fetchval,
                    fetchrow=admin.fetchrow,
                    execute=admin.execute,
                    transaction=admin.transaction,
                    close=AsyncMock(),
                )
                base = ["--tenant", str(tenant)]
                target = ["--resource", TARGET]
                assert await navauth(proxy, "resource", "create", *base, *target, "--name", "API") == 0
                assert await navauth(proxy, "resource", "create", *base, *target, "--name", "API") == 2
                assert await navauth(proxy, *create_args(TARGET, SIBLING, tenant=tenant)) == 2
                registrations = qualified(AUTH_DB_SCHEMA, "oauth_clients")
                assert await admin.fetchval(f"SELECT count(*) FROM {registrations}") == 0
                assert await navauth(proxy, *create_args(TARGET, tenant=tenant)) == 0
                uid = await admin.fetchval(f"SELECT client_uid FROM {registrations}")
                pair = [*base, "--client-uid", uid]
                for argv in (
                    ("client", "show", *pair),
                    ("client", "list", *base),
                    ("resource", "list", *base),
                    ("client", "unbind-resource", *pair, *target),
                    ("client", "unbind-resource", *pair, *target),
                    ("client", "bind-resource", *pair, *target),
                    ("client", "deactivate", *pair),
                    ("resource", "deactivate", *base, *target),
                ):
                    assert await navauth(proxy, *argv) == 0, (argv, capsys.readouterr().err)
        finally:
            await admin.close()
