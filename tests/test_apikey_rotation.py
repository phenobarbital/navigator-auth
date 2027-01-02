"""API-key rotation (FEAT-144): identity 010 lineage and ``POST /api/v1/api_keys/{id}/rotate``."""

import asyncio
import contextlib
import copy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID, uuid4

import asyncpg
import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from asyncdb import AsyncPool

from navigator_auth.abac.policies import Policy, PolicyEffect
from navigator_auth.conf import APIKEY_ROTATION_GRACE_HOURS, AUTH_MECHANISM_KEY
from navigator_auth.migrations.catalog import MigrationFile, discover
from navigator_auth.migrations.checks import check_postconditions
from navigator_auth.migrations.runner import MigrationError
from tests.unit.handlers.test_apikey_handler_access import (
    FakePDP,
    _handler,
    _patch_sessions,
    _payload,
    _permissive_pdp,
    _session,
    _superuser,
)
from tests.unit.migrations._live import live_admin_dsn, throwaway_database

FILENAME = "010_api_keys_rotation.sql"
SQL = Path(__file__).resolve().parents[1] / "navigator_auth/migrations/sql/identity" / FILENAME
INDEX = "uq_api_keys_rotated_from"


def test_rotation_migration_sql():
    """The file guards the absent table, then the column and the index independently."""
    text = SQL.read_text()
    assert "to_regclass('auth.api_keys') IS NULL" in text
    assert "attname = 'rotated_from'" in text
    assert "ADD COLUMN rotated_from uuid" in text
    assert "to_regclass('auth.uq_api_keys_rotated_from') IS NULL" in text
    assert "CREATE UNIQUE INDEX uq_api_keys_rotated_from" in text and "WHERE rotated_from IS NOT NULL" in text


def _migration() -> MigrationFile:
    """Return the catalog entry of identity 010."""
    return next(file for file in discover(["identity"]) if file.filename == FILENAME)


async def _apply(conn: asyncpg.Connection) -> None:
    """Run 010 and its postcondition in one transaction, as the runner does."""
    async with conn.transaction():
        await conn.execute(SQL.read_text())
        await check_postconditions(conn, _migration())


async def _schema_state(conn: asyncpg.Connection) -> tuple[list[tuple], list[str]]:
    """Return the columns and index definitions of ``auth.api_keys``."""
    columns = await conn.fetch(
        "SELECT attname, atttypid::regtype::text AS type, attnotnull FROM pg_attribute "
        "WHERE attrelid = 'auth.api_keys'::regclass AND attnum > 0 AND NOT attisdropped ORDER BY attnum"
    )
    indexes = await conn.fetch(
        "SELECT indexdef FROM pg_indexes WHERE schemaname = 'auth' AND tablename = 'api_keys' ORDER BY indexname"
    )
    return [tuple(row) for row in columns], [row["indexdef"] for row in indexes]


@pytest.mark.asyncio
async def test_resource_migrations_010_live():
    """Absent table, fresh table, half-applied state, re-runs and wrong schemas on PostgreSQL."""
    live_admin_dsn()
    async with throwaway_database() as dsn:
        conn = await asyncpg.connect(dsn)
        try:
            await conn.execute("CREATE SCHEMA auth")
            # Absent table: a completed no-op that creates nothing.
            await _apply(conn)
            assert await conn.fetchval("SELECT to_regclass('auth.api_keys')") is None

            # Existing table: column and index are added, and a second run changes nothing.
            await conn.execute("CREATE TABLE auth.api_keys (device_id uuid PRIMARY KEY)")
            await _apply(conn)
            applied = await _schema_state(conn)
            assert ("rotated_from", "uuid", False) in applied[0]
            assert any(INDEX in definition for definition in applied[1])
            await _apply(conn)
            assert await _schema_state(conn) == applied

            # Column without index (partially applied): the next run adds the index.
            await conn.execute(f"DROP INDEX auth.{INDEX}")
            with pytest.raises(MigrationError, match=INDEX):
                await check_postconditions(conn, _migration())
            await _apply(conn)
            assert await _schema_state(conn) == applied

            # A non-unique, non-partial or misplaced index under the same name is rejected.
            for definition in (
                f"CREATE INDEX {INDEX} ON auth.api_keys (rotated_from) WHERE rotated_from IS NOT NULL",
                f"CREATE UNIQUE INDEX {INDEX} ON auth.api_keys (rotated_from)",
                f"CREATE UNIQUE INDEX {INDEX} ON auth.api_keys (device_id) WHERE rotated_from IS NOT NULL",
            ):
                await conn.execute(f"DROP INDEX auth.{INDEX}")
                await conn.execute(definition)
                with pytest.raises(MigrationError, match="wrong definition"):
                    await _apply(conn)

            # Missing column.
            await conn.execute("ALTER TABLE auth.api_keys DROP COLUMN rotated_from")
            with pytest.raises(MigrationError, match="rotated_from is missing"):
                await check_postconditions(conn, _migration())
        finally:
            await conn.close()


# ---------------------------------------------------------------------------
# The rotation endpoint
# ---------------------------------------------------------------------------

OLD_ID = UUID("33333333-3333-4333-8333-333333333333")


def _key(device_id: UUID = OLD_ID, user_id: int = 7, expires_in: timedelta = timedelta(days=100), **extra) -> dict:
    """Return a stored key row that expires ``expires_in`` from now."""
    now = datetime.now(timezone.utc)
    return {
        "device_id": device_id,
        "user_id": user_id,
        "name": "test key",
        "issuer": "navigator",
        "token": "disabled:stored-token",
        "api_key": "stored-api-key",
        "created_at": now,
        "updated_at": now,
        "created_by": str(user_id),
        "revoked": False,
        "duration_days": 365,
        "expires_at": now + expires_in,
        "rotated_from": None,
        "jti": None,
        **extra,
    }


class RotationStore:
    """In-memory ``auth.api_keys`` behind the asyncpg calls of the rotation, with rollback."""

    def __init__(self, *rows: dict, fail_on: str = "", error: Exception = None) -> None:
        self.rows = {row["device_id"]: row for row in rows}
        self.calls = []
        self.fail_on = fail_on
        self.error = error or RuntimeError("private database detail")

    def get_connection(self) -> "RotationStore":
        return self

    @contextlib.asynccontextmanager
    async def transaction(self):
        snapshot = copy.deepcopy(self.rows)
        try:
            yield
        except BaseException:
            self.rows = snapshot
            raise

    def _record(self, sql: str) -> None:
        self.calls.append(sql)
        if self.fail_on and sql.startswith(self.fail_on):
            raise self.error

    async def fetchval(self, sql: str, *args):
        self._record(sql)
        if "clock_timestamp" in sql:
            return datetime.now(timezone.utc)
        return 1 if any(row["rotated_from"] == args[0] for row in self.rows.values()) else None

    async def fetchrow(self, sql: str, *args):
        self._record(sql)
        if sql.startswith("SELECT"):
            return self.rows.get(args[0])
        if sql.startswith("INSERT"):
            columns = (
                "device_id user_id name issuer token api_key created_at updated_at created_by revoked "
                "duration_days expires_at rotated_from jti"
            ).split()
            row = dict(zip(columns, args))
            self.rows[row["device_id"]] = row
            return {name: row[name] for name in columns if name not in ("token", "api_key", "jti")}
        row = self.rows[args[0]]
        row.update(expires_at=min(row["expires_at"], args[1]), updated_at=args[2], revoked=args[3])
        return {"expires_at": row["expires_at"]}


def _rotate_handler(
    store,
    body: bytes = b"",
    *,
    path_id: str = f"{OLD_ID}/rotate",
    headers: dict = None,
    mechanism: str = None,
    claims: dict = None,
    pdp: FakePDP = None,
    query: str = "",
):
    """Return a handler serving ``POST /api/v1/api_keys/{path_id}``."""
    handler = _handler(store, method="POST")
    app = handler.request.app
    if pdp is not None:
        app["abac"] = pdp
    request = make_mocked_request("POST", f"/api/v1/api_keys/{path_id}{query}", headers=headers, app=app)
    request.match_info.update({"id": path_id})
    request["authenticated"] = True
    if mechanism:
        request[AUTH_MECHANISM_KEY] = mechanism
    if claims:
        request["userdata"] = claims
    request._read_bytes = body  # pylint: disable=W0212
    handler._request = request
    return handler


async def _rotate(store, body: bytes = b"", *, session=None, **kwargs):
    """Rotate through ``post`` as ``session`` (the owner by default)."""
    handler = _rotate_handler(store, body, **kwargs)
    with _patch_sessions(session or _session()):
        return await handler.post()


@pytest.mark.asyncio
async def test_rotate_key():
    """Defaults, bounds, the grace cap, and a successor that rotates while its predecessor cannot."""
    store = RotationStore(_key())
    original_end = store.rows[OLD_ID]["expires_at"]
    before = datetime.now(timezone.utc)
    response = await _rotate(store)
    payload = _payload(response)
    successor = store.rows[UUID(payload["device_id"])]

    assert response.status == 201
    assert response.headers["Cache-Control"] == "no-store"
    assert payload["rotated_from"] == str(OLD_ID)
    assert payload["api_key"] == successor["api_key"] != "stored-api-key"
    assert "token" not in payload and "disabled:" not in response.text
    assert (successor["user_id"], successor["name"], successor["duration_days"]) == (7, "test key", 365)
    assert successor["expires_at"] - successor["created_at"] == timedelta(days=365)
    old = store.rows[OLD_ID]
    grace = timedelta(hours=APIKEY_ROTATION_GRACE_HOURS)
    assert before + grace <= old["expires_at"] <= datetime.now(timezone.utc) + grace < original_end
    assert datetime.fromisoformat(payload["previous_expires_at"].replace("Z", "+00:00")) == old["expires_at"]
    assert old["revoked"] is False

    with pytest.raises(web.HTTPConflict):
        await _rotate(store)
    body = b'{"duration_days": 90, "grace_hours": 720, "name": "  next  "}'
    again = _payload(await _rotate(store, body, path_id=f"{payload['device_id']}/rotate"))
    assert (again["duration_days"], again["name"]) == (90, "next")
    assert again["rotated_from"] == payload["device_id"]

    # Less life left than the grace period: the end does not move.
    short = RotationStore(_key(expires_in=timedelta(hours=1)))
    end = short.rows[OLD_ID]["expires_at"]
    await _rotate(short, b'{"duration_days": 730, "grace_hours": 720}')
    assert short.rows[OLD_ID]["expires_at"] == end


@pytest.mark.asyncio
async def test_rotate_grace_zero_revokes():
    """``grace_hours`` 0 revokes the predecessor at once; the successor is live."""
    store = RotationStore(_key())
    payload = _payload(await _rotate(store, b'{"grace_hours": 0}'))
    old = store.rows[OLD_ID]
    assert old["revoked"] is True
    assert old["expires_at"] <= datetime.now(timezone.utc)
    successor = store.rows[UUID(payload["device_id"])]
    assert successor["revoked"] is False and successor["expires_at"] > datetime.now(timezone.utc)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    [
        b"{",
        b" ",
        b"null",
        b"[]",
        b'"x"',
        b'{"user_id": 8}',
        b'{"api_key": "x"}',
        b'{"rotated_from": null}',
        b'{"name": null}',
        b'{"name": " "}',
        b'{"name": "' + b"n" * 61 + b'"}',
        b'{"duration_days": 89}',
        b'{"duration_days": 731}',
        b'{"duration_days": "180"}',
        b'{"duration_days": 180.0}',
        b'{"duration_days": null}',
        b'{"grace_hours": -1}',
        b'{"grace_hours": 721}',
        b'{"grace_hours": true}',
        b'{"grace_hours": null}',
    ],
)
async def test_rotate_invalid_body(body):
    store = RotationStore(_key())
    with pytest.raises(web.HTTPBadRequest):
        await _rotate(store, body)
    assert store.calls == []


@pytest.mark.asyncio
async def test_rotate_refusals():
    """URL, owner probe, policy, credentials and spent predecessors."""
    for path_id in ("/rotate", "nope/rotate", f"x/{OLD_ID}/rotate", f"{OLD_ID}/rotate/rotate", "rotate"):
        store = RotationStore(_key())
        with pytest.raises(web.HTTPNotFound):
            await _rotate(store, path_id=path_id)
        assert store.calls == []

    # A foreign key and a missing key look the same to a non-admin and to a denied admin.
    pdp, _ = _permissive_pdp()
    deny = Policy(
        "api_keys_admin_access",
        effect=PolicyEffect.DENY,
        actions=["apikey:rotate"],
        groups=["superuser"],
        priority=100,
        enforcing=True,
    )
    denied = FakePDP([deny, *pdp.policies], pdp._auditlog)  # pylint: disable=W0212
    for session, chosen, rows in (
        (_session(), pdp, [_key(user_id=8, revoked=True)]),
        (_session(), pdp, []),
        (_superuser(), denied, [_key(user_id=8)]),
        (_superuser(), pdp, []),
    ):
        store = RotationStore(*rows)
        with pytest.raises(web.HTTPNotFound):
            await _rotate(store, session=session, pdp=chosen)
        assert not any(sql.startswith(("INSERT", "UPDATE")) for sql in store.calls)

    store = RotationStore(_key(user_id=8))
    payload = _payload(await _rotate(store, session=_superuser(), pdp=pdp))
    assert (payload["user_id"], payload["created_by"]) == (8, "7")

    for row in (
        _key(revoked=True),
        _key(expires_in=timedelta(seconds=-1)),
    ):
        store = RotationStore(row)
        with pytest.raises(web.HTTPConflict) as refused:
            await _rotate(store)
        assert "apikey_not_rotatable" in refused.value.text
        assert list(store.rows) == [OLD_ID]

    # A successor that was revoked or expired still spends its predecessor.
    spent = RotationStore(_key(), _key(uuid4(), revoked=True, rotated_from=OLD_ID))
    with pytest.raises(web.HTTPConflict):
        await _rotate(spent)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "credential",
    [
        {"mechanism": "apikey"},
        {"mechanism": "entra"},
        {"mechanism": "partner"},
        {"mechanism": "token"},
        {"mechanism": "cookie", "headers": {"X-API-KEY": "k"}},
        {"mechanism": "cookie", "query": "?apikey=k"},
        {"mechanism": "cookie", "headers": {"Authorization": "Basic dTpr"}},
        {"mechanism": "bearer", "claims": {"client_id": "partner-app"}},
    ],
)
async def test_rotate_disallowed_credentials(credential):
    store = RotationStore(_key())
    with pytest.raises(web.HTTPForbidden):
        await _rotate(store, **credential)
    assert store.calls == []


@pytest.mark.asyncio
async def test_rotate_with_login_bearer():
    """A first-party login bearer is a session of the user."""
    response = await _rotate(
        RotationStore(_key()),
        mechanism="bearer",
        headers={"Authorization": "Bearer login"},
        claims={"user_id": 7},
    )
    assert response.status == 201


@pytest.mark.asyncio
@pytest.mark.parametrize("fail_on", ["SELECT", "INSERT", "UPDATE"])
async def test_rotate_storage_failure(fail_on):
    """Any failing statement is a sanitized 503 that leaves no successor."""
    store = RotationStore(_key(), fail_on=fail_on)
    handler = _rotate_handler(store)
    with _patch_sessions(_session()), pytest.raises(web.HTTPServiceUnavailable) as error:
        await handler.post()
    assert error.value.reason == "API key store unavailable"
    assert list(store.rows) == [OLD_ID]
    diagnostic = handler.logger.error.call_args.args[0]
    assert "private database detail" not in diagnostic and str(OLD_ID) in diagnostic


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("constraint", "expected"), [("uq_api_keys_rotated_from", web.HTTPConflict), ("other", web.HTTPServiceUnavailable)]
)
async def test_rotate_unique_violation(constraint, expected):
    """Only the lineage index maps to 409."""
    error = asyncpg.exceptions.UniqueViolationError("duplicate")
    error.constraint_name = constraint
    store = RotationStore(_key(), fail_on="INSERT", error=error)
    with pytest.raises(expected):
        await _rotate(store)


# ---------------------------------------------------------------------------
# Live PostgreSQL: two connections
# ---------------------------------------------------------------------------

_TABLE = (
    "CREATE TABLE auth.api_keys (device_id uuid PRIMARY KEY, user_id integer NOT NULL, name text NOT NULL, "
    "issuer text, token text, api_key text, created_at timestamptz, updated_at timestamptz, created_by text, "
    "revoked boolean NOT NULL DEFAULT false)"
)


async def _insert(conn: asyncpg.Connection, expires_in: timedelta = timedelta(days=100)) -> UUID:
    """Insert one key of user 7 and return its id."""
    device_id = uuid4()
    await conn.execute(
        "INSERT INTO auth.api_keys (device_id, user_id, name, duration_days, expires_at) "
        "VALUES ($1, 7, 'live', 180, $2)",
        device_id,
        datetime.now(timezone.utc) + expires_in,
    )
    return device_id


async def _blocked(conn: asyncpg.Connection, count: int) -> None:
    """Wait until ``count`` backends of this database wait for a lock."""
    sql = "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'"
    for _ in range(100):
        await conn.execute("SELECT pg_stat_clear_snapshot()")
        if await conn.fetchval(sql) >= count:
            return
        await asyncio.sleep(0.05)
    raise AssertionError("the rotations never waited for the row lock")


@pytest.mark.asyncio
async def test_rotate_concurrently():
    """One 201 and one 409, rollback on the second write, expiry while waiting, and no second successor."""
    live_admin_dsn()
    async with throwaway_database() as dsn:
        conn = await asyncpg.connect(dsn)
        pool = AsyncPool("pg", dsn=dsn, min_size=2, max_clients=5)
        try:
            await conn.execute("CREATE SCHEMA auth")
            await conn.execute(_TABLE)
            for name in ("009_api_keys_expiration.sql", FILENAME, "012_api_keys_jti.sql"):
                await conn.execute((SQL.parent / name).read_text())
            await pool.connect()

            def handler(device_id: UUID):
                built = _rotate_handler(pool, path_id=f"{device_id}/rotate")
                built.request.app["authdb"] = pool
                return built

            async def rotate_blocked(device_id: UUID, count: int, before_release: float = 0) -> list:
                """Start ``count`` rotations while the row is locked, then release it."""
                async with conn.transaction():
                    await conn.execute("SELECT 1 FROM auth.api_keys WHERE device_id = $1 FOR UPDATE", device_id)
                    tasks = [asyncio.create_task(handler(device_id).post()) for _ in range(count)]
                    await _blocked(conn, count)
                    await asyncio.sleep(before_release)
                return await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), 10)

            successors = "SELECT count(*) FROM auth.api_keys WHERE rotated_from = $1"
            with _patch_sessions(_session()):
                old = await _insert(conn)
                results = await rotate_blocked(old, 2)
                assert sorted(getattr(item, "status", repr(item)) for item in results) == [201, 409]
                assert await conn.fetchval(successors, old) == 1

                # Revoking the successor does not give the predecessor a second one.
                await conn.execute("UPDATE auth.api_keys SET revoked = TRUE WHERE rotated_from = $1", old)
                with pytest.raises(web.HTTPConflict):
                    await handler(old).post()

                expiring = await _insert(conn, timedelta(seconds=1.5))
                (result,) = await rotate_blocked(expiring, 1, before_release=1.6)
                assert isinstance(result, web.HTTPConflict)
                assert await conn.fetchval(successors, expiring) == 0

                failing = await _insert(conn)
                await conn.execute(
                    "CREATE FUNCTION auth.refuse() RETURNS trigger LANGUAGE plpgsql AS "
                    "$$ BEGIN RAISE EXCEPTION 'refused'; END $$"
                )
                await conn.execute(
                    "CREATE TRIGGER refuse BEFORE UPDATE ON auth.api_keys "
                    "FOR EACH ROW EXECUTE FUNCTION auth.refuse()"
                )
                with pytest.raises(web.HTTPServiceUnavailable):
                    await handler(failing).post()
                assert await conn.fetchval(successors, failing) == 0
        finally:
            await pool.close()
            await conn.close()
