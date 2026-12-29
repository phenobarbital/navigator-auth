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
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import asyncpg
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request
from asyncdb import AsyncPool
from navigator_session import AUTH_SESSION_OBJECT, SESSION_KEY

from navigator_auth.conf import (
    AUTH_DB_SCHEMA,
    AUTH_EXCLUDE_LIST_KEY,
    AUTH_FAILED_REDIRECT_URI,
    AUTH_USERS_TABLE,
)
from navigator_auth.handlers import setup_handlers
from navigator_auth.handlers.users import session as session_module
from navigator_auth.handlers.recovery.revoke import RevocationError
from navigator_auth.handlers.users.session import UserSession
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
from navigator_auth.security_state import setup_security_state_tables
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

    async def revoke_user(self, request, user, *, strict: bool = False, **kwargs) -> int:
        self.kwargs = kwargs
        user_id = user["user_id"] if isinstance(user, dict) else user.user_id
        self.calls.append((user_id, strict))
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
        if "SET password = NULL" in sql:
            self.events.append("password_null")
            self.staged["password"] = None
            return args[0]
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
        assert revoker.kwargs["conn"] is db
        assert revoker.kwargs["ended_by"] == 7
        assert revoker.kwargs["pending_ends"] == []
        assert db.token not in caplog.text

    @pytest.mark.asyncio
    @pytest.mark.parametrize("fail, status", [(False, 303), (True, 503)])
    async def test_publish_ended_after_commit(self, memory_page, monkeypatch, fail, status):
        """Publish the ended rows after commit and discard them on rollback."""
        app, db, revoker = memory_page
        marker = object()
        published = []
        revoke_user = revoker.revoke_user
        revoker.fail = fail

        async def collect(request, user, **kwargs):
            kwargs["pending_ends"].append(marker)
            return await revoke_user(request, user, **kwargs)

        def publish_ended(event_app, rows):
            published.append((event_app, db.used, tuple(db.events), list(rows)))

        monkeypatch.setattr(revoker, "revoke_user", collect)
        monkeypatch.setattr(handler_module, "publish_ended", publish_ended)
        async with invitation_client(app) as client:
            response = await client.post(f"/auth/welcome/{db.token}", data=_form(), allow_redirects=False)
            assert response.status == status

        if fail:
            assert published == []
        else:
            [(event_app, used, events, rows)] = published
            assert event_app is app
            assert used and events[-1] == "commit"
            assert rows == [marker]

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
    async def test_live_admin_reset_and_invitation_completion(self, monkeypatch, caplog):
        """AC17/18/22: both transitions commit or roll back on the same real database."""
        caplog.set_level(logging.DEBUG, logger="navigator")
        revoker = _Revoker()
        mailer = AsyncMock()
        events = _AdminEvents()
        session = _admin_session()
        admin_id = session[AUTH_SESSION_OBJECT]["user_id"]

        async def read_user(conn, user_id):
            password = await conn.fetchval(f"SELECT password FROM {USERS} WHERE user_id = $1", int(user_id))
            return SimpleNamespace(
                user_id=int(user_id), username="invitee", email="invitee@example.test", password=password
            )

        @asynccontextmanager
        async def no_mfa(app):
            yield None

        actors = []
        real_transition = handler_module.security_transition

        def transition(app, user_id, event, *, actor_user_id):
            actors.append((event, user_id, actor_user_id))
            return real_transition(app, user_id, event, actor_user_id=actor_user_id)

        monkeypatch.setattr("navigator_auth.mfa.events.mfa_services_lease", no_mfa)
        monkeypatch.setattr(session_module, "get_session", AsyncMock(return_value=session))
        for module in (handler_module, session_module):
            monkeypatch.setattr(module, "User", _fake_user_model(read_user))
            monkeypatch.setattr(module, "security_transition", transition)
        monkeypatch.setattr(handler_module.PasswordRecoveryHandler, "session_revoker", staticmethod(lambda: revoker))

        async with invitation_db() as (dsn, conn, user_id):
            await conn.execute(
                f"ALTER TABLE {USERS} ADD COLUMN password VARCHAR(255), ADD COLUMN is_new BOOLEAN DEFAULT true"
            )
            await conn.execute(f"INSERT INTO {USERS} (user_id, username) VALUES ($1, 'admin')", admin_id)
            old_hash = set_basic_password(OLD_PASSWORD)
            await conn.execute(f"UPDATE {USERS} SET password = $2 WHERE user_id = $1", user_id, old_hash)
            pool = AsyncPool("pg", dsn=dsn, min_size=1, max_clients=2)
            await pool.connect()
            try:
                assert await setup_security_state_tables(pool)
                request = _admin_request(f"/api/v2/user/password_reset/{user_id}", pool, mailer, events)
                handler = UserSession()
                handler.json_data = AsyncMock(return_value={})
                stored_password = f"SELECT password FROM {USERS} WHERE user_id = $1"
                generation = f"SELECT generation FROM {GENERATIONS} WHERE user_id = $1"

                revoker.fail = True
                assert (await handler.password_reset(request)).status == 503
                assert await conn.fetchval(stored_password, user_id) == old_hash
                assert await conn.fetchval(generation, user_id) is None
                assert await conn.fetchval(ACTIVE_SQL, user_id) == 0
                mailer.send.assert_not_called()

                revoker.fail = False
                assert (await handler.password_reset(request)).status == 202
                assert await conn.fetchval(stored_password, user_id) is None
                assert await conn.fetchval(generation, user_id) == 1
                assert (
                    await conn.fetchval(f"SELECT created_by FROM {INVITATIONS} WHERE user_id = $1", user_id) == admin_id
                )
                mailer.send.assert_called_once()
                assert events.names == [f"auth.invitations.password_reset.{user_id}"]
                assert mailer.send.call_args.kwargs["kind"] == "reset"
                token = mailer.send.call_args.kwargs["token"]
                assert await invitation_user(conn, token) == user_id

                async with invitation_client(_page_app(pool)) as client:
                    url = f"/auth/welcome/{token}"
                    assert (await client.get(url)).status == 200
                    revoker.fail = True
                    assert (await client.post(url, data=_form(), allow_redirects=False)).status == 503
                    assert await invitation_user(conn, token) == user_id
                    assert await conn.fetchval(stored_password, user_id) is None
                    assert await conn.fetchval(generation, user_id) == 1

                    revoker.fail = False
                    assert (await client.post(url, data=_form(), allow_redirects=False)).status == 303
                    assert (await client.get(url)).status == 410
                row = await conn.fetchrow(f"SELECT password, is_new FROM {USERS} WHERE user_id = $1", user_id)
                assert check_password(row["password"], NEW_PASSWORD) and row["is_new"] is False
                assert await conn.fetchval(generation, user_id) == 2
                assert await invitation_user(conn, token) is None
                assert (
                    actors
                    == [("password_reset", user_id, admin_id)] * 2 + [("invitation_completion", user_id, user_id)] * 2
                )
                assert revoker.calls == [(user_id, True)] * 4
                assert token not in caplog.text
            finally:
                await pool.close()


class _AdminSession(dict):
    """Minimal privileged session for admin endpoint tests."""

    def decode(self, key):
        """Return a stored value like navigator-session."""
        return self.get(key)


class _AdminEvents:
    """Capture scheduled messages without running SMTP work."""

    def __init__(self) -> None:
        """Initialize captured task names."""
        self.names: list[str] = []

    def spawn(self, coro, *, name: str) -> None:
        """Record and close an unexecuted mail coroutine."""
        self.names.append(name)
        coro.close()


def _admin_session() -> _AdminSession:
    """Return a caller that passes both reset and re-send authorization."""
    info = {"user_id": 13, "username": "admin", "superuser": True, "groups": ["superuser"]}
    return _AdminSession({AUTH_SESSION_OBJECT: info, SESSION_KEY: "admin-session"})


def _admin_request(path: str, db, mailer, events: _AdminEvents) -> web.Request:
    """Build an authenticated request for one admin endpoint."""
    user_id = path.rsplit("/", 1)[-1]
    request = make_mocked_request(
        "POST",
        path,
        match_info={"userid": user_id},
        app={"authdb": db, "auth": SimpleNamespace(invitations=mailer, events=events)},
    )
    request["authenticated"] = True
    return request


async def _run_admin_reset(monkeypatch, db: _MemoryDB, revoker: _Revoker, mailer: AsyncMock):
    """Run link-mode reset against the staged in-memory transaction."""
    user = SimpleNamespace(
        user_id=7,
        username="invitee",
        email="invitee@example.test",
        password=db.password,
        is_new=False,
    )

    async def read_user(conn, user_id):
        user.password = db.password
        return user

    async def issue(conn, user_id, *, created_by, ttl):
        db.events.append("invitation")
        db.staged["invitation"] = (user_id, created_by, ttl, "admin-reset-token")
        return "admin-reset-token"

    handler = UserSession()
    handler.json_data = AsyncMock(return_value={})
    events = _AdminEvents()
    request = _admin_request("/api/v2/user/password_reset/7", db, mailer, events)
    session = _admin_session()
    monkeypatch.setattr("navigator_auth.handlers.users.session.get_session", AsyncMock(return_value=session))
    monkeypatch.setattr("navigator_auth.handlers.users.session.User", _fake_user_model(read_user))
    monkeypatch.setattr("navigator_auth.handlers.users.session.security_transition", db.transition)
    monkeypatch.setattr("navigator_auth.handlers.users.session.increment_generation", db.increment_generation)
    monkeypatch.setattr("navigator_auth.invitations.store.issue_invitation", issue)
    monkeypatch.setattr(
        "navigator_auth.handlers.users.session.PasswordRecoveryHandler",
        type("_Recovery", (), {"session_revoker": staticmethod(lambda: revoker)}),
    )
    response = await handler.password_reset(request)
    return response, events


class TestInvitationAdmin:
    """Admin reset and re-send behavior at the handler boundary."""

    @pytest.mark.asyncio
    async def test_reset_link_mode_end_to_end(self, monkeypatch, caplog):
        """Link mode invalidates the password and commits invitation side effects before mail."""
        caplog.set_level(logging.DEBUG, logger="navigator")
        db = _MemoryDB("unused-page-token")
        revoker = _Revoker()
        mailer = AsyncMock()

        response, events = await _run_admin_reset(monkeypatch, db, revoker, mailer)

        assert response.status == 202
        assert db.password is None and db.generation == 1
        assert db.invitation == (7, 13, 259200, "admin-reset-token")
        assert revoker.calls == [(7, True)]
        assert revoker.kwargs["conn"] is db
        assert revoker.kwargs["ended_by"] == 13
        assert revoker.kwargs["pending_ends"] == []
        assert db.events == [
            ("password_reset", 7, 13),
            "password_null",
            "invitation",
            "generation",
            "commit",
        ]
        mailer.send.assert_called_once()
        assert events.names == ["auth.invitations.password_reset.7"]
        assert "admin-reset-token" not in caplog.text

    @pytest.mark.asyncio
    async def test_reset_transaction_rollback(self, monkeypatch):
        """A strict revocation failure rolls back password, invitation and generation changes."""
        db = _MemoryDB("unused-page-token")
        old_password = db.password
        revoker = _Revoker()
        revoker.fail = True

        response, events = await _run_admin_reset(monkeypatch, db, revoker, AsyncMock())

        assert response.status == 503
        assert db.password == old_password and db.generation == 0
        assert not hasattr(db, "invitation")
        assert "commit" not in db.events and events.names == []

    @pytest.mark.asyncio
    async def test_resend_preserves_password_and_sessions(self):
        """Re-send rotates only the invitation and schedules a resend message."""
        user = SimpleNamespace(
            user_id=7,
            username="invitee",
            email="invitee@example.test",
            password=None,
            is_new=True,
        )
        session = _admin_session()
        mailer = AsyncMock()
        mailer.issue.return_value = "resend-token"
        events = _AdminEvents()
        request = _admin_request("/api/v2/user/invitation/7", _MemoryDB("unused"), mailer, events)

        with (
            patch("navigator_auth.decorators.get_session", new=AsyncMock(return_value=session)),
            patch("navigator_auth.handlers.users.session.get_session", new=AsyncMock(return_value=session)),
            patch("navigator_auth.handlers.users.session.User.get", new=AsyncMock(return_value=user)),
            patch("navigator_auth.handlers.users.session.security_transition") as transition,
            patch("navigator_auth.handlers.users.session.PasswordRecoveryHandler.session_revoker") as revoker,
        ):
            response = await UserSession().invitation_resend(request)

        assert response.status == 202
        mailer.issue.assert_awaited_once_with(7, created_by=13)
        mailer.send.assert_called_once()
        assert events.names == ["auth.invitations.resend.7"]
        transition.assert_not_called()
        revoker.assert_not_called()
        assert user.password is None and user.is_new is True
