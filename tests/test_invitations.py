"""Tests for the FEAT-125 invitation store, migration and set-password page.

Set ``NAVAUTH_MIGRATIONS_TEST_DSN`` to an admin DSN of a disposable server
(see ``tests/unit/migrations/_live.py``); every live test skips without one.
"""

import asyncio
import hashlib
import io
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import asyncpg
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from asyncdb import AsyncPool

from navigator_auth.conf import (
    AUTH_DB_SCHEMA,
    AUTH_EXCLUDE_LIST_KEY,
    AUTH_FAILED_REDIRECT_URI,
    AUTH_USERS_TABLE,
)
from navigator_auth.handlers import setup_handlers
from navigator_auth.handlers.recovery.revoke import RevocationError
from navigator_auth.handlers.users.passwd import check_password, set_basic_password
from navigator_auth.invitations import handler as handler_module
from navigator_auth.invitations.store import (
    INVITATIONS,
    consume_invitation,
    invitation_user,
    issue_invitation,
)
from navigator_auth.migrations.catalog import render_sql, set_dir
from navigator_auth.middlewares.security import security_middleware
from navigator_auth.migrations.runner import upgrade
from tests.unit.migrations._live import provision_base_tables, runtime_role, throwaway_database

SQL_PATH = set_dir("invitations") / "001_user_invitations.sql"
USERS = f"{AUTH_DB_SCHEMA}.{AUTH_USERS_TABLE}"
ACTIVE_SQL = f"SELECT count(*) FROM {INVITATIONS} WHERE user_id = $1 AND used_at IS NULL AND revoked_at IS NULL"


@asynccontextmanager
async def invitation_db() -> AsyncIterator[tuple[str, asyncpg.Connection, int]]:
    """Yield ``(dsn, connection, user_id)`` on a migrated throwaway database."""
    async with throwaway_database() as dsn:
        conn = await asyncpg.connect(dsn)
        try:
            await provision_base_tables(conn)
            async with runtime_role(conn) as (role, _password):
                report = await upgrade(conn, sets=["invitations"], runtime_role=role)
                assert not report.failed and not report.access_errors
                user_id = await conn.fetchval(f"INSERT INTO {USERS} (username) VALUES ('invitee') RETURNING user_id")
                yield dsn, conn, user_id
        finally:
            await conn.close()


class TestInvitationStore:
    """Live integration coverage for this task; skips without a disposable PostgreSQL."""

    @pytest.mark.asyncio
    async def test_hash_only_and_rotation(self, caplog):
        """Only the digest is stored and re-issuing revokes the previous token."""
        caplog.set_level(logging.DEBUG)
        async with invitation_db() as (_dsn, conn, user_id):
            async with conn.transaction():
                first = await issue_invitation(conn, user_id, created_by=None, ttl=3600)
            row = await conn.fetchrow(f"SELECT * FROM {INVITATIONS} WHERE user_id = $1", user_id)
            assert row["token_hash"] == hashlib.sha256(first.encode("utf-8")).hexdigest()
            assert first not in [str(value) for value in row.values()]
            assert len(first) == 43  # token_urlsafe(32)
            assert (row["expires_at"] - row["created_at"]).total_seconds() == 3600
            assert await invitation_user(conn, first) == user_id

            async with conn.transaction():
                second = await issue_invitation(conn, user_id, created_by=user_id, ttl=3600)
            assert await invitation_user(conn, first) is None
            assert await consume_invitation(conn, first) is None
            assert await invitation_user(conn, second) == user_id
            assert await conn.fetchval(ACTIVE_SQL, user_id) == 1
            assert first not in caplog.text and second not in caplog.text

    @pytest.mark.asyncio
    async def test_concurrent_issue_keeps_one_active(self):
        """Of two overlapping rotations the loser fails on the partial unique index."""
        async with invitation_db() as (dsn, conn, user_id):
            await issue_invitation(conn, user_id, created_by=None, ttl=3600)
            other = await asyncpg.connect(dsn)
            try:
                transaction = conn.transaction()
                await transaction.start()
                winner = await issue_invitation(conn, user_id, created_by=None, ttl=3600)

                async def rotate() -> None:
                    async with other.transaction():
                        await issue_invitation(other, user_id, created_by=None, ttl=3600)

                loser = asyncio.ensure_future(rotate())
                await asyncio.sleep(0.2)
                await transaction.commit()
                with pytest.raises(asyncpg.UniqueViolationError):
                    await loser
            finally:
                await other.close()
            assert await conn.fetchval(ACTIVE_SQL, user_id) == 1
            assert await invitation_user(conn, winner) == user_id

    @pytest.mark.asyncio
    async def test_single_use_concurrent_and_expiry(self):
        """One concurrent consumer wins; used and expired tokens are rejected."""
        async with invitation_db() as (dsn, conn, user_id):
            token = await issue_invitation(conn, user_id, created_by=None, ttl=3600)
            first = await asyncpg.connect(dsn)
            second = await asyncpg.connect(dsn)
            try:
                results = await asyncio.gather(consume_invitation(first, token), consume_invitation(second, token))
            finally:
                await first.close()
                await second.close()
            assert sorted(results, key=lambda value: value is None) == [user_id, None]
            assert await invitation_user(conn, token) is None
            assert await consume_invitation(conn, token) is None

            expired = await issue_invitation(conn, user_id, created_by=None, ttl=-1)
            assert await invitation_user(conn, expired) is None
            assert await consume_invitation(conn, expired) is None

    @pytest.mark.asyncio
    async def test_migration_idempotence(self):
        """Applying the SQL again, twice, is a no-op that keeps existing rows."""
        async with invitation_db() as (_dsn, conn, user_id):
            token = await issue_invitation(conn, user_id, created_by=None, ttl=3600)
            sql = render_sql(SQL_PATH.read_text(encoding="utf-8"))
            await conn.execute(sql)
            await conn.execute(sql)
            assert await invitation_user(conn, token) == user_id


GENERATIONS = f"{AUTH_DB_SCHEMA}.oauth_user_generation"
NEW_PASSWORD = "Sup3r-Secret-99"
OLD_PASSWORD = "0ld-Passw0rd-11"


class _Revoker:
    """Records revocations; fails like strict revocation when asked to."""

    def __init__(self) -> None:
        self.calls: list = []
        self.fail = False

    async def revoke_user(self, request, user, *, strict: bool = False) -> int:
        self.calls.append((user["user_id"], strict))
        if self.fail:
            raise RevocationError("revocation incomplete")
        return 1


class _ConnContext:
    """``async with await pool.acquire()`` shape over one connection."""

    def __init__(self, conn) -> None:
        self._conn = conn

    async def __aenter__(self):
        return self._conn

    async def __aexit__(self, exc_type, exc, tb):
        return False


class _MemoryDB:
    """In-memory invitation and user row with a staged-write transaction."""

    def __init__(self, token: str) -> None:
        self.token = token
        self.used = False
        self.password = set_basic_password(OLD_PASSWORD)
        self.generation = 0
        self.events: list = []
        self.staged: dict = {}
        self.fail_read = False

    async def acquire(self):
        return _ConnContext(self)

    async def invitation_user(self, conn, token):
        if self.fail_read:
            raise OSError(f"database down while reading {token}")
        used = self.used or self.staged.get("used", False)
        return 7 if token == self.token and not used else None

    async def consume_invitation(self, conn, token):
        self.events.append("consume")
        if await self.invitation_user(conn, token) is None:
            return None
        self.staged["used"] = True
        return 7

    async def increment_generation(self, conn, user_id):
        self.events.append("generation")
        self.staged["generation"] = self.generation + 1

    async def fetchval(self, sql, *args):
        if sql.startswith("SELECT"):
            return self.password
        self.events.append("password")
        self.staged["password"] = args[1]
        return args[0]

    @asynccontextmanager
    async def transition(self, app, user_id, event, *, actor_user_id=None):
        self.events.append((event, user_id, actor_user_id))
        try:
            yield self
        except BaseException:
            self.staged.clear()
            raise
        for name, value in self.staged.items():
            setattr(self, name, value)
        self.staged.clear()
        self.events.append("commit")


def _fake_user_model(row_reader):
    """Return a ``User`` stand-in whose ``get`` yields a dict record."""

    class _Meta:
        connection = None

    async def get(user_id):
        return await row_reader(_Meta.connection, user_id)

    return type("_User", (), {"Meta": _Meta, "get": staticmethod(get)})


@asynccontextmanager
async def invitation_client(app: web.Application) -> AsyncIterator[TestClient]:
    """Serve ``app`` with the real route registration; the client is always closed."""
    client = TestClient(TestServer(app))
    await client.start_server()
    try:
        yield client
    finally:
        await client.close()


def _page_app(authdb) -> web.Application:
    """Application wired through ``setup_handlers`` with the site security middleware."""
    app = web.Application(middlewares=[security_middleware])
    app[AUTH_EXCLUDE_LIST_KEY] = []
    app["authdb"] = authdb
    setup_handlers(app, app.router)
    return app


@pytest.fixture
def memory_page(monkeypatch):
    """Page application over in-memory storage; every patch is undone after the test."""
    db = _MemoryDB("raw-invitation-token-0123456789abcdefghijk")
    revoker = _Revoker()

    async def read_user(conn, user_id):
        return {"user_id": user_id, "username": "invitee", "password": db.password}

    monkeypatch.setattr(handler_module, "invitation_user", db.invitation_user)
    monkeypatch.setattr(handler_module, "consume_invitation", db.consume_invitation)
    monkeypatch.setattr(handler_module, "increment_generation", db.increment_generation)
    monkeypatch.setattr(handler_module, "security_transition", db.transition)
    monkeypatch.setattr(handler_module, "User", _fake_user_model(read_user))
    monkeypatch.setattr(
        handler_module,
        "PasswordRecoveryHandler",
        type("_Recovery", (), {"session_revoker": staticmethod(lambda: revoker)}),
    )
    return _page_app(db), db, revoker


def _assert_safe(response, body: str, token: str) -> None:
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["Cache-Control"] == "no-store"
    assert token not in body


def _form(password: str = NEW_PASSWORD, confirm: str | None = None) -> dict:
    return {"password": password, "confirm_password": password if confirm is None else confirm}


class TestInvitationPage:
    """Set-password page: in-memory HTTP coverage plus live tests that need a disposable PostgreSQL."""

    @pytest.mark.asyncio
    async def test_get_is_anonymous_non_consuming_with_headers(self, memory_page, caplog):
        """AC16/AC23: the route is excluded from auth, GET never consumes, invalid tokens share a 410."""
        caplog.set_level(logging.DEBUG, logger="navigator")
        app, db, _revoker = memory_page
        assert "/auth/welcome/*" in app[AUTH_EXCLUDE_LIST_KEY]
        async with invitation_client(app) as client:
            for _ in range(2):
                response = await client.get(f"/auth/welcome/{db.token}")
                body = await response.text()
                assert response.status == 200 and '<form method="post">' in body
                _assert_safe(response, body, db.token)
            pages = []
            for bad in ("unknown", "other"):
                response = await client.get(f"/auth/welcome/{bad}")
                assert response.status == 410
                pages.append(await response.text())
                _assert_safe(response, pages[-1], bad)
            assert pages[0] == pages[1] and "<form" not in pages[0]
            response = await client.post("/auth/welcome/unknown", data=_form())
            assert response.status == 410 and await response.text() == pages[0]
            response = await client.put(f"/auth/welcome/{db.token}")
            _assert_safe(response, await response.text(), db.token)

            db.fail_read = True
            for method in ("get", "post"):
                response = await client.request(method, f"/auth/welcome/{db.token}")
                body = await response.text()
                assert response.status == 503
                _assert_safe(response, body, db.token)
        assert db.used is False and db.events == []
        assert db.token not in caplog.text

    @pytest.mark.asyncio
    async def test_post_policy_violations_do_not_consume(self, memory_page):
        """AC18: empty, mismatched, weak, reused or non-string passwords answer 422."""
        app, db, revoker = memory_page
        old_hash = db.password
        forms = [{}, _form(confirm="different-1"), _form("short1"), _form(OLD_PASSWORD)]
        async with invitation_client(app) as client:
            for form in forms:
                response = await client.post(f"/auth/welcome/{db.token}", data=form)
                body = await response.text()
                assert response.status == 422 and '<form method="post">' in body
                _assert_safe(response, body, db.token)
            upload = {name: io.BytesIO(b"file-content-1234") for name in ("password", "confirm_password")}
            response = await client.post(f"/auth/welcome/{db.token}", data=upload)
            assert response.status == 422
        assert db.events == [] and revoker.calls == []
        assert db.used is False and db.password == old_hash

    @pytest.mark.asyncio
    async def test_post_success_transition(self, memory_page, caplog):
        """AC17/AC23: ordered writes in one transition, strict revocation, 303 and no login."""
        caplog.set_level(logging.DEBUG, logger="navigator")
        app, db, revoker = memory_page
        async with invitation_client(app) as client:
            response = await client.post(f"/auth/welcome/{db.token}", data=_form(), allow_redirects=False)
            assert response.status == 303
            assert response.headers["Location"] == AUTH_FAILED_REDIRECT_URI
            assert "Set-Cookie" not in response.headers and "Authorization" not in response.headers
            _assert_safe(response, await response.text(), db.token)
            replay = await client.post(f"/auth/welcome/{db.token}", data=_form(), allow_redirects=False)
            assert replay.status == 410
        assert db.events == [("invitation_completion", 7, 7), "consume", "password", "generation", "commit"]
        assert check_password(db.password, NEW_PASSWORD)
        assert db.used is True and db.generation == 1
        assert revoker.calls == [(7, True)]
        assert db.token not in caplog.text

    @pytest.mark.asyncio
    async def test_policy_and_rollback(self, memory_page, caplog):
        """AC18: a failed strict revocation answers 503 and rolls every write back."""
        caplog.set_level(logging.DEBUG, logger="navigator")
        app, db, revoker = memory_page
        revoker.fail = True
        old_hash = db.password
        async with invitation_client(app) as client:
            response = await client.post(f"/auth/welcome/{db.token}", data=_form(), allow_redirects=False)
            body = await response.text()
            assert response.status == 503 and "invalid or expired" not in body
            _assert_safe(response, body, db.token)
        assert db.used is False and db.generation == 0 and db.password == old_hash
        assert "commit" not in db.events
        assert db.token not in caplog.text

    @pytest.mark.asyncio
    async def test_concurrent_credential_change_keeps_token(self, memory_page):
        """A hash changed between the phases answers 409 without consuming."""
        app, db, _revoker = memory_page

        async def changed(sql, *args):
            return "changed-hash"

        db.fetchval = changed
        async with invitation_client(app) as client:
            response = await client.post(f"/auth/welcome/{db.token}", data=_form(), allow_redirects=False)
            assert response.status == 409
            _assert_safe(response, await response.text(), db.token)
        assert db.used is False and "consume" not in db.events

    @pytest.mark.asyncio
    async def test_live_rollback_then_success(self, monkeypatch, caplog):
        """AC17/AC18 on PostgreSQL: rollback keeps the token; a retry commits every write."""
        caplog.set_level(logging.DEBUG, logger="navigator")
        revoker = _Revoker()

        async def read_user(conn, user_id):
            password = await conn.fetchval(f"SELECT password FROM {USERS} WHERE user_id = $1", user_id)
            return {"user_id": user_id, "username": "invitee", "password": password}

        @asynccontextmanager
        async def no_mfa(app):
            yield None

        monkeypatch.setattr("navigator_auth.mfa.events.mfa_services_lease", no_mfa)
        monkeypatch.setattr(handler_module, "User", _fake_user_model(read_user))
        monkeypatch.setattr(
            handler_module,
            "PasswordRecoveryHandler",
            type("_Recovery", (), {"session_revoker": staticmethod(lambda: revoker)}),
        )
        async with invitation_db() as (dsn, conn, user_id):
            async with runtime_role(conn) as (role, _password):
                report = await upgrade(conn, sets=["oauth2"], runtime_role=role)
                assert not report.failed
                await conn.execute(f"ALTER TABLE {USERS} ADD COLUMN IF NOT EXISTS password VARCHAR(255)")
                await conn.execute(f"ALTER TABLE {USERS} ADD COLUMN IF NOT EXISTS is_new BOOLEAN DEFAULT true")
                token = await issue_invitation(conn, user_id, created_by=None, ttl=3600)
                pool = AsyncPool("pg", dsn=dsn, min_size=1, max_clients=2)
                await pool.connect()
                try:
                    async with invitation_client(_page_app(pool)) as client:
                        url = f"/auth/welcome/{token}"
                        assert (await client.get(url)).status == 200
                        revoker.fail = True
                        response = await client.post(url, data=_form(), allow_redirects=False)
                        assert response.status == 503
                        assert await invitation_user(conn, token) == user_id
                        assert await conn.fetchval(f"SELECT password FROM {USERS} WHERE user_id = $1", user_id) is None

                        revoker.fail = False
                        response = await client.post(url, data=_form(), allow_redirects=False)
                        assert response.status == 303
                        assert (await client.get(url)).status == 410
                finally:
                    await pool.close()
                row = await conn.fetchrow(f"SELECT password, is_new FROM {USERS} WHERE user_id = $1", user_id)
                assert check_password(row["password"], NEW_PASSWORD) and row["is_new"] is False
                assert await invitation_user(conn, token) is None
                generation = f"SELECT generation FROM {GENERATIONS} WHERE user_id = $1"
                assert await conn.fetchval(generation, user_id) == 1
                assert token not in caplog.text
