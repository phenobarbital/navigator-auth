"""Delegated grants on the Identity Vault: exact accounts, rotation, disconnect (FEAT-142)."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import UUID

import pytest
from asyncdb.exceptions import NoDataFound

import navigator_auth.identity.store as store_module
from navigator_auth.exceptions import ConfigError, UserNotFound
from navigator_auth.identity.crypto import IdentityCipher
from navigator_auth.identity.refresh import _refresh_locked
from navigator_auth.identity.store import IdentityStore
from navigator_auth.identity.types import TokenResponse
from navigator_auth.models import UserIdentity

PROVIDER = "acme-tools"
OWNER_1, OWNER_2 = 41, 42
MASTER_KEYS = {1: b"\x07" * 32}


def grant(
    account: str,
    *,
    access: str = "at",
    refresh: str | None = "rt",
    id_token: str | None = None,
) -> TokenResponse:
    """Build a verified grant for one external account."""
    return TokenResponse(
        access_token=access,
        refresh_token=refresh,
        id_token=id_token,
        provider_user_id=account,
        scopes=["read"],
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )


class _Connection:
    """Minimal live connection used by the advisory-lock implementation."""

    def __init__(self, pool: "_Pool") -> None:
        self.pool = pool

    def is_connected(self) -> bool:
        return True

    async def fetchval(self, statement: str, key: str) -> bool:
        self.pool.lock_statements.append((statement, key))
        return True


class _ConnectionContext:
    def __init__(self, connection: _Connection) -> None:
        self.connection = connection

    async def __aenter__(self) -> _Connection:
        return self.connection

    async def __aexit__(self, exc_type, exc, traceback) -> bool:
        return False


class _Pool:
    """Fake asyncdb pool modelled on test_identity_store._make_pool."""

    def __init__(self) -> None:
        self.acquire_count = 0
        self.lock_statements: list[tuple[str, str]] = []

    async def acquire(self) -> _ConnectionContext:
        self.acquire_count += 1
        return _ConnectionContext(_Connection(self))


@pytest.fixture
def memory_store(monkeypatch: pytest.MonkeyPatch):
    """IdentityStore backed by exact-account in-memory row primitives."""
    rows: list[UserIdentity] = []
    pool = _Pool()
    store = IdentityStore(pool, cipher=IdentityCipher(master_keys=MASTER_KEYS))

    async def filter_rows(connection, **criteria):
        del connection
        return [row for row in rows if all(getattr(row, column, None) == value for column, value in criteria.items())]

    async def update_row(connection, identity_id, provider_user_id, changes):
        del connection
        for row in rows:
            if row.identity_id != identity_id:
                continue
            if row.provider_user_id != provider_user_id:
                continue
            for column, value in changes.items():
                setattr(row, column, value)
            return True
        return False

    async def insert_row(identity):
        identity.identity_id = UUID(int=len(rows) + 1)
        rows.append(identity)
        return identity

    monkeypatch.setattr(store_module, "_filter_identities", filter_rows)
    monkeypatch.setattr(store_module, "_update_identity_row", update_row)
    monkeypatch.setattr(UserIdentity, "insert", insert_row)
    return store, pool, rows


@pytest.mark.asyncio
async def test_delegated_account_isolation(memory_store):
    """Replacing and disconnecting A leaves every other exact account intact."""
    store, _, rows = memory_store

    owner_1_a = await store.save_delegated_grant(
        OWNER_1,
        PROVIDER,
        grant("A", access="owner-1-a", id_token="owner-1-id"),
        metadata={"display_name": "Account A"},
    )
    owner_1_b = await store.save_delegated_grant(
        OWNER_1,
        PROVIDER,
        grant("B", access="owner-1-b"),
        metadata={"email": "b@example.test"},
    )
    owner_2_a = await store.save_delegated_grant(
        OWNER_2,
        PROVIDER,
        grant("A", access="owner-2-a"),
        metadata={},
    )
    other_provider_a = await store.save_delegated_grant(
        OWNER_1,
        "other-tools",
        grant("A", access="other-provider-a"),
        metadata={},
    )
    other_credentials = {
        owner_1_b.identity_id: owner_1_b.access_token,
        owner_2_a.identity_id: owner_2_a.access_token,
        other_provider_a.identity_id: other_provider_a.access_token,
    }

    replaced = await store.save_delegated_grant(
        OWNER_1,
        PROVIDER,
        grant("A", access="owner-1-a-new", refresh=None),
        metadata={"display_name": "Account A renewed"},
    )
    assert replaced.identity_id == owner_1_a.identity_id
    assert len(rows) == 4
    credential = store.decrypt_credential(replaced)
    assert credential.access_token == "owner-1-a-new"
    assert credential.refresh_token is None
    assert credential.id_token is None
    assert replaced.auth_data == {"display_name": "Account A renewed"}
    assert all(
        next(row for row in rows if row.identity_id == identity_id).access_token == ciphertext
        for identity_id, ciphertext in other_credentials.items()
    )

    owner_1_b.enabled = False
    reconnected = await store.save_delegated_grant(
        OWNER_1,
        PROVIDER,
        grant("B", access="owner-1-b-new"),
        metadata={},
    )
    assert reconnected.identity_id == owner_1_b.identity_id
    assert reconnected.enabled is True

    assert await store.disconnect_grant(OWNER_1, PROVIDER, "A") is True
    assert await store.disconnect_grant(OWNER_1, PROVIDER, "A") is False
    assert replaced.enabled is False
    assert replaced.access_token is None
    assert replaced.refresh_token is None
    assert replaced.id_token is None
    assert await store.get_for_provider_account(OWNER_1, PROVIDER, "A") is None
    assert await store.get_for_provider_account(OWNER_1, PROVIDER, "B") is reconnected
    assert await store.get_for_provider_account(OWNER_2, PROVIDER, "A") is owner_2_a
    assert await store.get_for_provider_account(OWNER_1, "other-tools", "A") is other_provider_a


@pytest.mark.asyncio
async def test_delegated_grant_rejects_missing_binding_metadata_and_duplicates(
    memory_store,
):
    """Invalid or ambiguous grants fail before changing stored credentials."""
    store, _, rows = memory_store

    with pytest.raises(ValueError, match="verified account id"):
        await store.save_delegated_grant(
            OWNER_1,
            PROVIDER,
            grant(""),
            metadata={},
        )
    with pytest.raises(ValueError, match="access token"):
        await store.save_delegated_grant(
            OWNER_1,
            PROVIDER,
            grant("A", access=""),
            metadata={},
        )
    with pytest.raises(ValueError, match="access_token"):
        await store.save_delegated_grant(
            OWNER_1,
            PROVIDER,
            grant("A"),
            metadata={"access_token": "must-not-be-metadata"},
        )
    assert rows == []

    first = await store.save_delegated_grant(
        OWNER_1,
        PROVIDER,
        grant("A", access="original"),
        metadata={},
    )
    duplicate = UserIdentity(
        identity_id=UUID(int=99),
        user_id=OWNER_1,
        auth_provider=PROVIDER,
        provider_user_id="A",
        access_token=first.access_token,
        enabled=True,
    )
    rows.append(duplicate)
    with pytest.raises(NoDataFound, match="ambiguous"):
        await store.save_delegated_grant(
            OWNER_1,
            PROVIDER,
            grant("A", access="must-not-be-written"),
            metadata={},
        )
    assert store.decrypt_credential(first).access_token == "original"


@pytest.mark.asyncio
async def test_account_guard_reuses_only_the_same_lock(memory_store):
    """A held account lock is re-entrant, while another account gets its own lock."""
    store, pool, _ = memory_store

    async with store.refresh_lock(PROVIDER, OWNER_1, "A", timeout=0):
        assert pool.acquire_count == 1
        await store.save_delegated_grant(
            OWNER_1,
            PROVIDER,
            grant("A"),
            metadata={},
        )
        assert pool.acquire_count == 1
        await store.save_delegated_grant(
            OWNER_1,
            PROVIDER,
            grant("B"),
            metadata={},
        )
        assert pool.acquire_count == 2


@pytest.mark.asyncio
async def test_delegated_grant_io_failures_remain_caller_visible(
    memory_store,
    monkeypatch: pytest.MonkeyPatch,
):
    """Read and keyed-write failures never become a reported success."""
    store, _, _ = memory_store
    row = await store.save_delegated_grant(
        OWNER_1,
        PROVIDER,
        grant("A"),
        metadata={},
    )

    async def fail_read(connection, **criteria):
        del connection, criteria
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(store_module, "_filter_identities", fail_read)
    with pytest.raises(RuntimeError, match="database unavailable"):
        await store.save_delegated_grant(
            OWNER_1,
            PROVIDER,
            grant("A", access="new"),
            metadata={},
        )

    async def exact_row(connection, **criteria):
        del connection, criteria
        return [row]

    async def fail_write(connection, identity_id, provider_user_id, changes):
        del connection, identity_id, provider_user_id, changes
        return False

    monkeypatch.setattr(store_module, "_filter_identities", exact_row)
    monkeypatch.setattr(store_module, "_update_identity_row", fail_write)
    with pytest.raises(NoDataFound, match="changed"):
        await store.disconnect_grant(OWNER_1, PROVIDER, "A")
    assert row.enabled is True
    assert row.access_token is not None


def _refresh_row(**changes):
    """Build the original or re-read row for a guarded refresh test."""
    values = {
        "identity_id": "identity-1",
        "user_id": OWNER_1,
        "auth_provider": PROVIDER,
        "provider_user_id": "A",
        "refreshed_at": datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc),
        "enabled": True,
    }
    values.update(changes)
    return SimpleNamespace(**values)


def _refresh_token(
    *,
    account: str = "A",
    access_token: str = "old-access",
    refresh_token: str = "old-refresh",
    scopes: list[str] | None = None,
) -> TokenResponse:
    """Build an expiring identity token for the guarded core tests."""
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        provider_user_id=account,
        scopes=["read"] if scopes is None else scopes,
        expires_at=datetime.now(timezone.utc) + timedelta(seconds=10),
    )


class _RefreshCoreStore:
    """Small store double for the lock-owning refresh core."""

    def __init__(self, current, token: TokenResponse) -> None:
        self.current = current
        self.token = token
        self.writes: list[tuple[object, TokenResponse]] = []

    async def get_one(self, user_id, identity_id):
        """Return the row seen after the caller acquired its guard."""
        del user_id, identity_id
        return self.current

    def decrypt_credential(self, current) -> TokenResponse:
        """Return the stored credential for the current row."""
        assert current is self.current
        return self.token

    async def update_tokens(self, current, token: TokenResponse):
        """Record the keyed write that the core requests."""
        self.writes.append((current, token))
        return current


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "changes",
    [
        {"enabled": False},
        {"identity_id": "identity-2"},
        {"user_id": OWNER_2},
        {"auth_provider": "other-provider"},
        {"provider_user_id": "B"},
    ],
    ids=["disabled", "identity", "owner", "provider", "account"],
)
async def test_refresh_core_rechecks_after_wait(changes):
    """A disabled or re-bound grant is never refreshed after the wait."""
    identity = _refresh_row()
    store = _RefreshCoreStore(_refresh_row(**changes), _refresh_token())
    calls: list[str] = []

    async def refresher(refresh_token: str) -> TokenResponse:
        calls.append(refresh_token)
        return _refresh_token(access_token="new-access")

    with pytest.raises(UserNotFound):
        await _refresh_locked(store, refresher, identity, leeway=60)

    assert calls == []
    assert store.writes == []


@pytest.mark.asyncio
async def test_refresh_core_returns_renewal_completed_while_waiting():
    """An explicit renewal returns the current credential without a second call."""
    identity = _refresh_row()
    current = _refresh_row(refreshed_at=identity.refreshed_at + timedelta(seconds=1))
    stored = _refresh_token(access_token="renewed-access")
    store = _RefreshCoreStore(current, stored)
    calls: list[str] = []

    async def refresher(refresh_token: str) -> TokenResponse:
        calls.append(refresh_token)
        return _refresh_token(access_token="unexpected")

    assert await _refresh_locked(store, refresher, identity) == (current, stored)
    assert calls == []
    assert store.writes == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("rotated", "message"),
    [
        (_refresh_token(account="B"), "different external account"),
        (_refresh_token(scopes=["read", "write"]), "broader scopes"),
    ],
    ids=["changed-account", "broader-scope"],
)
async def test_refresh_core_rejects_unsafe_provider_response(rotated, message):
    """A provider response cannot rebind the account or widen its grant."""
    stored = _refresh_token()
    store = _RefreshCoreStore(_refresh_row(), stored)
    calls: list[str] = []

    async def refresher(refresh_token: str) -> TokenResponse:
        calls.append(refresh_token)
        return rotated

    with pytest.raises(ConfigError, match=message):
        await _refresh_locked(store, refresher, _refresh_row(), leeway=60)

    assert calls == ["old-refresh"]
    assert store.writes == []


@pytest.mark.asyncio
async def test_refresh_core_persists_valid_expiring_token():
    """An expiring grant persists and returns its valid rotated credential."""
    current = _refresh_row()
    rotated = _refresh_token(access_token="new-access", refresh_token="new-refresh")
    store = _RefreshCoreStore(current, _refresh_token())
    calls: list[str] = []

    async def refresher(refresh_token: str) -> TokenResponse:
        calls.append(refresh_token)
        return rotated

    assert await _refresh_locked(store, refresher, current, leeway=60) == (current, rotated)
    assert calls == ["old-refresh"]
    assert store.writes == [(current, rotated)]
