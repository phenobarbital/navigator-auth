"""Tests for the vault repair behind ``navauth self upgrade --repair-vault``."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from uuid import UUID

import pytest
from navigator_session.vault import KeyRing
from navigator_session.vault.context import VaultContext
from navigator_session.vault.envelope import seal

from navigator_auth.migrations import cli
from navigator_auth.vault import repair

V1_BLOB = b"\x00\x01" + b"n" * 12 + b"c" * 20 + b"t" * 16


def _v2_blob(user_id: int, key: str) -> bytes:
    keyring = KeyRing({1: b"k" * 32}, active_key_id=1)
    context = VaultContext(purpose="user-vault", layer="db", fields=(("user_id", user_id), ("key", key)))
    return seal(b'"value"', context, keyring)


def _row(number: int, user_id: int, key: str, blob: bytes, **extra: Any) -> dict[str, Any]:
    return {
        "id": UUID(int=number),
        "user_id": user_id,
        "key": key,
        "key_version": 1,
        "ciphertext_db": blob,
        "deleted_at": None,
        **extra,
    }


class VaultConn:
    """Minimal asyncpg stand-in holding vault rows and audit records."""

    def __init__(self, rows: list[dict[str, Any]], *, table: bool = True, fail_audit: bool = False) -> None:
        self.rows = rows
        self.table = table
        self.fail_audit = fail_audit
        self.audit: list[tuple[Any, ...]] = []
        self.writes = 0
        self.closed = False

    async def fetchval(self, sql: str, *args: Any) -> Any:
        if "to_regclass" in sql:
            return self.table
        assert sql is repair._QUARANTINE
        self.writes += 1
        for row in self.rows:
            if row["id"] == args[0] and row["deleted_at"] is None and row["ciphertext_db"] == args[1]:
                row["deleted_at"] = "now"
                return row["id"]
        return None

    async def fetch(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        assert sql is repair._SCAN
        prefix, last_id, limit = args
        rows = sorted(
            (
                r
                for r in self.rows
                if r["deleted_at"] is None
                and not r["key"].startswith(prefix)
                and (last_id is None or r["id"] > last_id)
            ),
            key=lambda r: r["id"],
        )
        return rows[:limit]

    async def execute(self, sql: str, *args: Any) -> str:
        assert sql is repair._AUDIT
        self.writes += 1
        if self.fail_audit:
            raise RuntimeError("check constraint violated: secret-row-detail")
        self.audit.append(args)
        return "INSERT 0 1"

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[None]:
        snapshot = [dict(row) for row in self.rows]
        audit = list(self.audit)
        try:
            yield
        except BaseException:
            self.rows[:] = snapshot
            self.audit[:] = audit
            raise

    async def close(self) -> None:
        self.closed = True


def _rows() -> list[dict[str, Any]]:
    return [
        _row(1, 35, "account", V1_BLOB),
        _row(2, 35, "good", _v2_blob(35, "good")),
        _row(3, 36, "short", b"\xa2\x01"),
        _row(4, 36, "mfa:totp", V1_BLOB),
        _row(5, 37, "gone", V1_BLOB, deleted_at="earlier"),
        _row(6, 38, "badalg", b"\xa2\x09" + b"x" * 40),
    ]


def test_is_unsupported_format() -> None:
    assert repair.is_unsupported_format(V1_BLOB)
    assert repair.is_unsupported_format(b"")
    assert not repair.is_unsupported_format(_v2_blob(1, "k"))
    # A v2 header with garbage behind it is an integrity problem, not a format one.
    assert not repair.is_unsupported_format(b"\xa2\x01\x00\x01" + b"x" * 40)


@pytest.mark.asyncio
async def test_find_is_read_only_and_paginates() -> None:
    conn = VaultConn(_rows())
    report = await repair.find_unsupported_secrets(conn, batch_size=2)
    assert report.scanned == 4  # reserved and soft-deleted rows are never read
    assert [(s.user_id, s.key) for s in report.unsupported] == [(35, "account"), (36, "short"), (38, "badalg")]
    assert conn.writes == 0 and report.quarantined == []


@pytest.mark.asyncio
async def test_repair_quarantines_only_unsupported_rows() -> None:
    conn = VaultConn(_rows())
    report = await repair.repair_vault(conn)
    by_key = {row["key"]: row for row in conn.rows}
    assert [s.key for s in report.quarantined] == ["account", "short", "badalg"]
    assert by_key["account"]["deleted_at"] == "now" and by_key["account"]["ciphertext_db"] == V1_BLOB
    assert by_key["good"]["deleted_at"] is None
    assert by_key["mfa:totp"]["deleted_at"] is None
    assert by_key["gone"]["deleted_at"] == "earlier"
    assert conn.audit == [
        (35, "account", 1, f"run:{report.run_id}"),
        (36, "short", 1, f"run:{report.run_id}"),
        (38, "badalg", 1, f"run:{report.run_id}"),
    ]
    assert len(f"run:{report.run_id}") <= 64
    again = await repair.repair_vault(conn)
    assert again.unsupported == [] and again.run_id is None


@pytest.mark.asyncio
async def test_repair_skips_a_secret_rewritten_after_the_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    conn = VaultConn(_rows()[:1])
    found = await repair.find_unsupported_secrets(conn)
    conn.rows[0]["ciphertext_db"] = _v2_blob(35, "account")

    async def stale(_: Any, *, batch_size: int) -> repair.VaultRepairReport:
        return found

    monkeypatch.setattr(repair, "find_unsupported_secrets", stale)
    report = await repair.repair_vault(conn)
    assert report.quarantined == [] and report.run_id is None
    assert conn.rows[0]["deleted_at"] is None and conn.audit == []


@pytest.mark.asyncio
async def test_repair_is_all_or_nothing() -> None:
    conn = VaultConn(_rows(), fail_audit=True)
    with pytest.raises(RuntimeError):
        await repair.repair_vault(conn)
    assert all(row["deleted_at"] in (None, "earlier") for row in conn.rows)


def _main(conn: VaultConn, monkeypatch: pytest.MonkeyPatch, *flags: str) -> int:
    from navigator_auth.migrations.runner import UpgradeReport

    async def connect(_: str) -> VaultConn:
        return conn

    async def role(_: Any, name: str | None) -> str:
        return name or "runtime"

    async def upgraded(*_: Any, **__: Any) -> UpgradeReport:
        return UpgradeReport()

    async def no_status(*_: Any, **__: Any) -> list[Any]:
        return []

    async def no_missing(*_: Any, **__: Any) -> list[str]:
        return []

    monkeypatch.setattr(cli, "validate_runtime_role", role)
    monkeypatch.setattr(cli, "upgrade", upgraded)
    monkeypatch.setattr(cli, "get_status", no_status)
    monkeypatch.setattr(cli, "missing_runtime_access", no_missing)
    return cli.main(["self", "upgrade", "--dsn", "postgres://a:b@db/x", *flags], connect=connect)


def test_upgrade_reports_without_writing(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    conn = VaultConn(_rows())
    assert _main(conn, monkeypatch) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "unreadable  vault/user=35 key=account (unsupported format)" in out
    assert "3 secret(s) in an unsupported format" in out and "--repair-vault" in out
    assert conn.writes == 0


def test_check_reports_and_never_repairs(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    conn = VaultConn(_rows())
    assert _main(conn, monkeypatch, "--check", "--repair-vault") == cli.EXIT_OK
    assert "unreadable  vault/user=35 key=account" in capsys.readouterr().out
    assert conn.writes == 0


def test_upgrade_repair_vault(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    conn = VaultConn(_rows())
    assert _main(conn, monkeypatch, "--repair-vault") == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "quarantined vault/user=35 key=account (unsupported format)" in out
    assert "vault: 3 of 3 unsupported secret(s) quarantined (run " in out
    assert len(conn.audit) == 3


def test_repair_failure_exits_failed_without_details(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    conn = VaultConn(_rows(), fail_audit=True)
    assert _main(conn, monkeypatch, "--repair-vault") == cli.EXIT_FAILED
    captured = capsys.readouterr()
    assert "vault repair failed (RuntimeError)" in captured.err
    assert "secret-row-detail" not in captured.out + captured.err


def test_repair_needs_the_vault_set(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    conn = VaultConn(_rows())
    assert _main(conn, monkeypatch, "--set", "identity", "--repair-vault") == cli.EXIT_FAILED
    assert "--repair-vault needs the vault set" in capsys.readouterr().err
    assert _main(conn, monkeypatch, "--set", "identity") == cli.EXIT_OK
    assert conn.writes == 0


def test_no_vault_table_is_a_no_op(monkeypatch: pytest.MonkeyPatch) -> None:
    conn = VaultConn(_rows(), table=False)
    assert _main(conn, monkeypatch, "--repair-vault") == cli.EXIT_OK
    assert conn.writes == 0
