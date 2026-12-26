"""Repair of vault secrets the runtime can never open (``navauth self upgrade --repair-vault``).

``SessionVault`` only opens envelope v2 blobs. A row in any other format (a
pre-1.0 v1 blob, a truncated value, an unknown algorithm id) fails every login
with ``UnsupportedFormatError`` and is skipped. The format is read from the blob
header alone, so finding those rows needs no master key.

Repair **quarantines** such rows exactly like ``navigator-vault migrate
--quarantine``: the blob is kept, the row is soft-deleted (``deleted_at``) and an
``operation='quarantine'`` audit row carrying ``run:<run_id>`` is written. Rows
that fail for another reason (unknown key version, failed authentication) are
never touched: those usually mean a missing or wrong master key, not bad data.

Reserved ``mfa:`` keys are out of scope; the session vault never loads them.

Security Note:
    Never log or print blobs. Output carries user id, key name and error class only.
"""

from __future__ import annotations

import logging
from typing import Any
from uuid import UUID

from navigator_session.vault.envelope import UnsupportedFormatError, read_header
from navigator_session.vault.migrate.runner import new_run_id
from pydantic import BaseModel, ConfigDict, Field

from navigator_auth.mfa.types import MFA_VAULT_PREFIX

logger = logging.getLogger("navigator.vault")

VAULT_TABLE = "auth.user_vault_secrets"
SCAN_BATCH_SIZE = 500

_TABLE_EXISTS = "SELECT to_regclass($1) IS NOT NULL"

_SCAN = """
SELECT id, user_id, key, key_version, ciphertext_db
FROM auth.user_vault_secrets
WHERE deleted_at IS NULL AND NOT starts_with(key, $1)
  AND ($2::uuid IS NULL OR id > $2::uuid)
ORDER BY id
LIMIT $3
"""

# The blob is compared again so a secret rewritten since the scan is left alone.
_QUARANTINE = """
UPDATE auth.user_vault_secrets
SET deleted_at = NOW()
WHERE id = $1 AND deleted_at IS NULL AND ciphertext_db = $2
RETURNING id
"""

_AUDIT = """
INSERT INTO auth.user_vault_audit (user_id, key, operation, key_version, session_id)
VALUES ($1, $2, 'quarantine', $3, $4)
"""


class UnsupportedSecret(BaseModel):
    """An active vault row whose blob is not an envelope v2."""

    model_config = ConfigDict(frozen=True)

    id: UUID
    user_id: int
    key: str
    key_version: int | None = None
    blob: bytes = Field(repr=False, exclude=True)


class VaultRepairReport(BaseModel):
    """Outcome of one vault scan or repair."""

    scanned: int = 0
    unsupported: list[UnsupportedSecret] = Field(default_factory=list)
    quarantined: list[UnsupportedSecret] = Field(default_factory=list)
    run_id: str | None = None


def is_unsupported_format(blob: bytes) -> bool:
    """Return whether ``blob`` is not an envelope v2 (keyless header check)."""
    try:
        read_header(blob)
    except UnsupportedFormatError:
        return True
    return False


async def vault_table_exists(conn: Any) -> bool:
    """Return whether ``auth.user_vault_secrets`` exists."""
    return bool(await conn.fetchval(_TABLE_EXISTS, VAULT_TABLE))


async def find_unsupported_secrets(conn: Any, *, batch_size: int = SCAN_BATCH_SIZE) -> VaultRepairReport:
    """Scan active, non-reserved vault rows for blobs that are not envelope v2.

    Read-only. Rows are read in primary-key order, ``batch_size`` at a time.

    Args:
        conn: asyncpg connection.
        batch_size: Rows per query.

    Returns:
        Report with ``scanned`` and ``unsupported`` filled in.
    """
    report = VaultRepairReport()
    last_id: UUID | None = None
    while True:
        rows = await conn.fetch(_SCAN, MFA_VAULT_PREFIX, last_id, batch_size) or []
        for row in rows:
            report.scanned += 1
            blob = bytes(row["ciphertext_db"])
            if is_unsupported_format(blob):
                report.unsupported.append(
                    UnsupportedSecret(
                        id=row["id"],
                        user_id=row["user_id"],
                        key=row["key"],
                        key_version=row["key_version"],
                        blob=blob,
                    )
                )
        if len(rows) < batch_size:
            return report
        last_id = rows[-1]["id"]


async def repair_vault(conn: Any, *, batch_size: int = SCAN_BATCH_SIZE) -> VaultRepairReport:
    """Quarantine every active vault row whose blob is not an envelope v2.

    All rows are quarantined and audited in one transaction: either every row
    of the run is quarantined or none is.

    Args:
        conn: asyncpg connection able to update the vault tables.
        batch_size: Rows per scan query.

    Returns:
        Report with ``quarantined`` and ``run_id`` filled in when rows were changed.
    """
    report = await find_unsupported_secrets(conn, batch_size=batch_size)
    if not report.unsupported:
        return report
    run_id = new_run_id()
    quarantined: list[UnsupportedSecret] = []
    async with conn.transaction():
        for secret in report.unsupported:
            if await conn.fetchval(_QUARANTINE, secret.id, secret.blob) is None:
                continue  # rewritten or deleted since the scan
            await conn.execute(_AUDIT, secret.user_id, secret.key, secret.key_version, f"run:{run_id}")
            quarantined.append(secret)
    report.quarantined = quarantined
    report.run_id = run_id if quarantined else None
    for secret in quarantined:
        logger.warning(
            "Vault secret quarantined (run %s): user=%s key=%s reason=UnsupportedFormatError",
            run_id,
            secret.user_id,
            secret.key,
        )
    return report
