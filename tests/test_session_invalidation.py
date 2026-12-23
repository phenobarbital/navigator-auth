"""Tests for the administrative session invalidation (FEAT-127)."""

from unittest.mock import AsyncMock

import pytest

from navigator_auth.invitations import mail
from navigator_auth.security_state.invalidation import record_invalidation, revoke_api_keys
from navigator_auth.security_state.store import SecurityStateError
from tests.fixtures.mfa import mfa_db  # noqa: F401


@pytest.mark.asyncio
async def test_revoke_api_keys_missing_table(monkeypatch):
    """Absent tables are skipped, while catalog and shape failures fail closed."""
    monkeypatch.setattr("navigator_auth.security_state.invalidation._KEY_TABLES", ("missing.keys",))

    missing = AsyncMock()
    missing.fetchval.return_value = None
    assert await revoke_api_keys(missing, 7) == 0

    broken = AsyncMock()
    broken.fetchval.side_effect = RuntimeError("catalog unavailable")
    with pytest.raises(SecurityStateError, match="RuntimeError"):
        await revoke_api_keys(broken, 7)

    unsupported = AsyncMock()
    unsupported.fetchval.return_value = ["user_id", "token"]
    with pytest.raises(SecurityStateError, match="ValueError"):
        await revoke_api_keys(unsupported, 7)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("columns", "counts", "expected_total", "expected_fragments"),
    [
        (["user_id", "revoked"], [2], 2, ["SET revoked = TRUE"]),
        (["user_id", "expiration"], [3], 3, ["SET expiration = 1"]),
        (
            ["user_id", "revoked", "expiration"],
            [4, 4],
            4,
            ["SET revoked = TRUE", "SET expiration = 1"],
        ),
    ],
)
async def test_revoke_api_keys_follows_table_shape(
    monkeypatch,
    columns,
    counts,
    expected_total,
    expected_fragments,
):
    """Each supported table shape uses its disabling columns and counts keys once."""
    monkeypatch.setattr("navigator_auth.security_state.invalidation._KEY_TABLES", ("test.keys",))
    updates = []

    async def fetchval(sql, *args):
        if "pg_attribute" in sql:
            assert args == ("test.keys",)
            return columns
        updates.append(sql)
        assert args == (17,)
        return counts[len(updates) - 1]

    conn = AsyncMock()
    conn.fetchval.side_effect = fetchval
    assert await revoke_api_keys(conn, 17) == expected_total
    assert len(updates) == len(expected_fragments)
    for sql, fragment in zip(updates, expected_fragments, strict=True):
        assert "UPDATE test.keys" in sql
        assert fragment in sql


@pytest.mark.asyncio
async def test_public_api_key_expired(mfa_db, monkeypatch):
    """Expiration-based keys for the target are refused without changing other users."""
    table = "session_invalidation_api_keys"
    async with await mfa_db.acquire() as conn:
        await conn.transaction()
        try:
            result = await conn.execute(
                f"CREATE TEMPORARY TABLE {table} ("
                "user_id bigint NOT NULL, name text NOT NULL, token text NOT NULL, expiration bigint NOT NULL"
                ") ON COMMIT DROP"
            )
            if isinstance(result, (list, tuple)) and len(result) == 2 and result[1]:
                raise result[1]
            for user_id, name, token, expiration in (
                (41, "never", "never-key", 0),
                (41, "future", "future-key", 4_102_444_800),
                (42, "other", "other-key", 4_102_444_800),
            ):
                inserted = await conn.fetchval(
                    f"INSERT INTO {table} (user_id, name, token, expiration) "
                    "VALUES ($1, $2, $3, $4) RETURNING user_id",
                    user_id,
                    name,
                    token,
                    expiration,
                )
                assert inserted == user_id

            monkeypatch.setattr("navigator_auth.security_state.invalidation._KEY_TABLES", (table,))
            assert await revoke_api_keys(conn, 41) == 2
            accepted_target = await conn.fetchval(
                f"SELECT count(*) FROM {table} WHERE user_id = $1 "
                "AND (expiration >= extract(epoch from now()) OR expiration = 0)",
                41,
            )
            accepted_other = await conn.fetchval(
                f"SELECT count(*) FROM {table} WHERE user_id = $1 "
                "AND (expiration >= extract(epoch from now()) OR expiration = 0)",
                42,
            )
            assert accepted_target == 0
            assert accepted_other == 1
        finally:
            await conn.rollback()


@pytest.mark.asyncio
@pytest.mark.parametrize("result", [None, RuntimeError("database unavailable")])
async def test_record_invalidation_fails_closed(result):
    """An absent audit id and database errors both become SecurityStateError."""
    conn = AsyncMock()
    if isinstance(result, Exception):
        conn.fetchval.side_effect = result
    else:
        conn.fetchval.return_value = result

    with pytest.raises(SecurityStateError):
        await record_invalidation(
            conn,
            actor_user_id=3,
            target_user_id=7,
            reason="security review",
            outcome="revoked",
            detail={"keys": 2},
        )


@pytest.mark.asyncio
async def test_sessions_revoked_mail(monkeypatch, caplog):
    """The notice is escaped in HTML and delivery failures retain safe diagnostics."""
    user = {
        "user_id": 7,
        "username": "alice",
        "first_name": "<Admin>",
        "email": "alice@example.test",
    }
    send = AsyncMock()
    monkeypatch.setattr(mail, "send_mail", send)
    await mail.send_sessions_revoked(user)

    send.assert_awaited_once()
    to, subject, html, text = send.await_args.args
    assert to == "alice@example.test"
    assert subject.strip() == "Your sessions were closed"
    assert "Hello &lt;Admin&gt;" in html
    assert "Hello <Admin>" in text
    assert "raw-secret" not in html
    assert "raw-secret" not in text

    class DeliveryRejected(Exception):
        code = 554

    send.side_effect = DeliveryRejected("raw-secret")
    with pytest.raises(RuntimeError, match="Unable to render or send session notice") as exc_info:
        await mail.send_sessions_revoked(user)
    assert "DeliveryRejected (code 554)" in caplog.text
    assert "user 7" in caplog.text
    assert "raw-secret" not in caplog.text
    assert "raw-secret" not in str(exc_info.value)
