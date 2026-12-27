"""Delegated grants on the Identity Vault: exact accounts, rotation, disconnect (FEAT-142)."""

from datetime import datetime, timedelta, timezone
from uuid import UUID

import pytest
from asyncdb.exceptions import NoDataFound

import navigator_auth.identity.store as store_module
from navigator_auth.identity.crypto import IdentityCipher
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
        return [
            row
            for row in rows
            if all(getattr(row, column, None) == value for column, value in criteria.items())
        ]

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
        next(row for row in rows if row.identity_id == identity_id).access_token
        == ciphertext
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
    assert (
        await store.get_for_provider_account(OWNER_1, "other-tools", "A")
        is other_provider_a
    )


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
