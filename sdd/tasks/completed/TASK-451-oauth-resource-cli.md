# TASK-451: Provision bindings and resume durable withdrawal

**Feature**: FEAT-152 — OAuth2 client authorization for protected resources
**Spec**: `sdd/specs/oauth2-client-resource-authorization.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-446, TASK-448, TASK-449, TASK-450
**Assigned-to**: unassigned

## Context

An unbind must survive loss of Redis. Commit denial before cleanup and never print credentials from existing registrations.

M4 · Operator and registration lifecycle. Spec §§2–4 and AC4, AC5, AC7, AC8 govern this slice.

## Scope

**Ladder**: R7 · reuses `insert_oauth_client` — verified: `navigator_auth/backends/oauth2/provisioning.py:111`. Does NOT Exist `bind_resource` (query: `rg 'bind_resource' navigator_auth tests`) · est. ~245 LOC

The estimate covers the entire module. This task covers the following portion.

- Route admin subcommands through existing DSN handling.
- Keep insert and all bindings in the caller transaction.
- Commit durable denial before selective cleanup.
- Verify commands, rollback and reaper evidence.

**NOT in scope** — HTTP administration, DCR request extensions and token issuance.

**Scheduling** — Exclusive during migration, privilege and withdrawal tests involving PostgreSQL and Redis. Uses the same tenant, canonical URI and lock rules as authorize_resource from TASK-446. Calls revoke_resource_tokens from TASK-448. Uses the audit configuration and projection wired in TASK-449. Tests registration and reaper evidence from TASK-450.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/migrations/cli.py` | MODIFY | Route admin subcommands through existing DSN handling |
| `navigator_auth/backends/oauth2/provisioning.py` | MODIFY | Keep insert and all bindings in the caller transaction |
| `navigator_auth/backends/oauth2/resource_admin.py` | CREATE | Commit durable denial before selective cleanup |
| `tests/test_oauth2_resource_admin.py` | CREATE | Verify commands, rollback and reaper evidence |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
import argparse  # verified: navigator_auth/migrations/cli.py:5
from typing import Any  # verified: navigator_auth/migrations/cli.py:11
from navigator_auth.migrations.checks import qualified  # verified: navigator_auth/backends/oauth2/provisioning.py:11
from navigator_auth.conf import AUTH_DB_SCHEMA  # verified: navigator_auth/backends/oauth2/provisioning.py:10
from .models import OAuthClient  # verified: navigator_auth/backends/oauth2/client_backend.py:25
import pytest  # verified: tests/test_oauth2_grant_serialization.py:7
from collections.abc import Awaitable, Callable, Sequence  # verified: navigator_auth/migrations/cli.py:10
```

`from .provisioning import insert_oauth_client` uses the definition at `navigator_auth/backends/oauth2/provisioning.py:111`. The CLI imports `from navigator_auth.backends.oauth2.resource_admin import run_resource_command` only after this task adds that module.

### Existing Signatures to Use

Verified on `5687c57`. Recheck after dependencies land. Keep current parameters unless §3 explicitly extends them.

| Source | Symbol | Existing declaration |
|---|---|---|
| `navigator_auth/backends/oauth2/provisioning.py:38` | `build_static_client` | `def build_static_client( *, tenant_id: int, client_name: str, scopes: Sequence[str], redirect_uris: Sequence[str] = (), grant_types: Sequence[str] = ("authorization_code", "refresh_token"), public: bool = False, user_id: Optional[int] = None, enforce_access_gate: bool = False, ) -> OAuthClient:` |
| `navigator_auth/backends/oauth2/provisioning.py:111` | `insert_oauth_client` | `async def insert_oauth_client(conn: Any, client: OAuthClient) -> int:` |
| `navigator_auth/migrations/cli.py:24` | `build_parser` | `def build_parser() -> argparse.ArgumentParser:` |
| `navigator_auth/migrations/cli.py:152` | `_create_oauth_client` | `async def _create_oauth_client(conn: Any, args: argparse.Namespace) -> int:` |
| `navigator_auth/migrations/cli.py:247` | `run` | `async def run(args: argparse.Namespace, *, connect: Callable[[str], Awaitable[Any]] \| None = None) -> int:` |
| `navigator_auth/backends/oauth2/client_backend.py:337` | `PostgresClientStorage.reap_unused_dcr_clients` | `async def reap_unused_dcr_clients( self, ttl: int, *, is_used=None, request: Optional[web.Request] = None, ) -> int:` |
| `navigator_auth/events/dispatcher.py:120` | `publish` | `def publish(app: Any, event: AuthUserEvent) -> None:` |
| `navigator_auth/migrations/cli.py:63` | `resolve_dsn` | `def resolve_dsn(args: argparse.Namespace, *, getpass_fn: Callable[[str], str] = getpass.getpass) -> tuple[str, str]:` |

### Does NOT Exist

- M4 — `bind_resource` (commands and cleanup). Query `rg 'bind_resource' navigator_auth tests`.
- The current parser has only client create under oauth2.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/migrations/cli.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/oauth2/provisioning.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/oauth2/resource_admin.py",
      "action": "CREATE"
    },
    {
      "path": "tests/test_oauth2_resource_admin.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/provisioning.py#build_static_client",
    "sym:navigator_auth/backends/oauth2/provisioning.py#insert_oauth_client",
    "sym:navigator_auth/migrations/cli.py#build_parser",
    "sym:navigator_auth/migrations/cli.py#_create_oauth_client",
    "sym:navigator_auth/migrations/cli.py#run",
    "sym:navigator_auth/backends/oauth2/client_backend.py#PostgresClientStorage.reap_unused_dcr_clients",
    "sym:navigator_auth/events/dispatcher.py#publish",
    "sym:navigator_auth/migrations/cli.py#resolve_dsn"
  ]
}
```

## Implementation Notes

Support resource create/list/deactivate and client create/list/show/deactivate/bind-resource/unbind-resource. Use --tenant, --client-uid and --resource as appropriate. Require --name on resource creation, with device disabled unless --allow-device. List and show never expose secrets or hashes. Preserve client deactivation semantics. Acquire locks in deterministic order for multiple bindings. Resource deactivation is inactive with pending cleanup until every pair including unbound DCR clients drains. Finalize an unbound pair as denied. A successful rebind never clears old revocation markers.

Owner-approved 2027-01-02: in `client create`, read the authenticated actor before the client insert
(or with `fetchrow`). `tests/unit/migrations/test_cli_oauth_client.py` treats the last `fetchval`
statement as the client INSERT.

## Implementation Blueprint

### Steps (in order)

1. Route admin subcommands through existing DSN handling. The current run path builds a client for every OAuth action.
2. Keep insert and all bindings in the caller transaction. A secret shown before commit can belong to a rolled-back registration.
3. Commit durable denial before selective cleanup. Redis cannot roll back a PostgreSQL mutation. A retry must identify the same pending withdrawal.
4. Verify commands, rollback and reaper evidence. Selectors and command failures can expose unrelated tenant records.

### `navigator_auth/migrations/cli.py` (MODIFY)

```python
# MODIFY at `def build_parser() -> argparse.ArgumentParser:` (verified: navigator_auth/migrations/cli.py:24)
# occurrences: 1 (verified: grep -Fc -- 'def build_parser() -> argparse.ArgumentParser:' navigator_auth/migrations/cli.py)
def build_parser() -> argparse.ArgumentParser:
    """Validate mutually exclusive operations, positive tenant and required target selectors."""
    # Inside build_parser after the existing oauth group creation
    commands = oauth.add_subparsers(dest="command", required=True)
    client = commands.add_parser("client")
    resource = commands.add_parser("resource")
    client_actions = client.add_subparsers(dest="action", required=True)
    resource_actions = resource.add_subparsers(dest="action", required=True)
    create = client_actions.add_parser("create")
    create.add_argument("--resource", action="append", default=[])
    # Attach the retained create flags and §2 selectors to the proper action.
    for name in ("list", "show", "deactivate", "bind-resource", "unbind-resource"):
        client_actions.add_parser(name)
    for name in ("create", "list", "deactivate"):
        resource_actions.add_parser(name)

async def run(args: argparse.Namespace, *, connect: Callable[[str], Awaitable[Any]] | None = None) -> int:
    """Dispatch OAuth admin actions after existing DSN resolution and connection setup."""
    # Inside the connected OAuth branch
    from navigator_auth.backends.oauth2.resource_admin import run_resource_command
    return await run_resource_command(conn, args)
# FILL IN: Implement the §2 command table, preserving client create flags and repeatable --resource only
#   there. Validate positive tenant, selectors, action-specific flags and config before connecting.
#   Keep migration commands and DSN redaction intact. (AC4, AC5, AC7, AC8)
```

**Why** — The current run path builds a client for every OAuth action.

### `navigator_auth/backends/oauth2/provisioning.py` (MODIFY)

```python
# MODIFY at `async def insert_oauth_client(conn: Any, client: OAuthClient) -> int:` (verified: navigator_auth/backends/oauth2/provisioning.py:111)
# occurrences: 1 (verified: grep -Fc -- 'async def insert_oauth_client(conn: Any, client: OAuthClient) -> int:' navigator_auth/backends/oauth2/provisioning.py)
async def insert_oauth_client(conn: Any, client: OAuthClient) -> int:
    """Return the registration PK inside the caller transaction, including all requested bindings."""
# FILL IN: Keep RETURNING oauth_client_id and FK translation. Use that PK for every validated binding on the
#   same connection. Never issue an internal commit. Reveal a generated secret only once after
#   complete success. (AC4, AC5, AC7, AC8)
```

**Why** — A secret shown before commit can belong to a rolled-back registration.

### `navigator_auth/backends/oauth2/resource_admin.py` (CREATE)

```python
"""Tenant-scoped OAuth administration on the existing admin connection."""
import argparse
from typing import Any
from navigator_auth.conf import AUTH_DB_SCHEMA
from navigator_auth.migrations.checks import qualified
from .provisioning import insert_oauth_client

async def run_resource_command(conn: Any, args: argparse.Namespace) -> int:
    """Use admin transactions. Return 0 on success, 2 on failure or pending cleanup, 3 for configuration.
    Redact errors and never expose stored secrets. Retry pending work without undoing a denial.
    """
# FILL IN: Scope every lookup and write by tenant. Use authenticated DB actor, exact URI and current DCR
#   ceiling. Lock target then pair exclusively, including missing pairs. Commit revoking or inactive
#   with cleanup_pending before draining. Block rebind, compare pending ownership before finalizing,
#   retry idempotently and return only confirmed counts. Flush the CLI sink before exit. (AC4, AC5, AC7, AC8)
```

**Why** — Redis cannot roll back a PostgreSQL mutation. A retry must identify the same pending withdrawal.

### `tests/test_oauth2_resource_admin.py` (CREATE)

```python
"""FEAT-152 administration regressions."""
import pytest

@pytest.mark.asyncio
async def test_provisioning_atomicity() -> None:
    """Verify provisioning atomicity."""
    # FILL IN: Arrange isolated administration inputs and assert provisioning atomicity under AC4, AC5, AC7, AC8.

@pytest.mark.asyncio
async def test_pending_denial_and_retry() -> None:
    """Verify pending denial and retry."""
    # FILL IN: Arrange isolated administration inputs and assert pending denial and retry under AC4, AC5, AC7, AC8.

@pytest.mark.asyncio
async def test_reaper_evidence() -> None:
    """Verify reaper evidence."""
    # FILL IN: Arrange isolated administration inputs and assert reaper evidence under AC4, AC5, AC7, AC8.
# FILL IN: Run each command with valid and cross-tenant selectors. Check exit 0/2/3, repeated binds and
#   unbinds, DCR denial, deactivation, generated secret once, rollback on second binding, failed
#   cleanup and retry. Compare emitted UID/age events with actual deletions across tiers. (AC4, AC5, AC7, AC8)
```

**Why** — Selectors and command failures can expose unrelated tenant records.

### FILL IN checklist

- [ ] `navigator_auth/migrations/cli.py` — Route admin subcommands through existing DSN handling. Check AC4, AC5, AC7, AC8.
- [ ] `navigator_auth/backends/oauth2/provisioning.py` — Keep insert and all bindings in the caller transaction. Check AC4, AC5, AC7, AC8.
- [ ] `navigator_auth/backends/oauth2/resource_admin.py` — Commit durable denial before selective cleanup. Check AC4, AC5, AC7, AC8.
- [ ] `tests/test_oauth2_resource_admin.py` — Verify commands, rollback and reaper evidence. Check AC4, AC5, AC7, AC8.

## Acceptance Criteria

- [ ] A failed insert rolls back every binding. A pending denial survives retries and blocks rebind. Existing secrets and hashes never appear. The cleanup command reports only confirmed work.
- [ ] Pass the focused tests below, complete the listed checks and remove all planning markers from implementation files.

## Validation Commands

- `pytest tests/test_oauth2_resource_admin.py -q`
- `pytest tests/unit/migrations/test_cli_oauth_client.py -q`
- `pytest tests/test_oauth2_clients_table.py -q`

## Test Specification

Provision two bindings with the second invalid. Retry unbind during a Redis outage, then restore service and repeat. Check inactive resources and implicit DCR.

Exercise commands, invalid selectors, tenant mismatch, insert rollback, one-time secret display, status codes, explicit DCR denial, repeated unbind, deactivation and reaper counts.

## Agent Instructions

1. Use the FEAT-152 feature worktree provisioned by `$sdd-start`. Read the approved spec and verify dependencies are done in `sdd/tasks/index/oauth2-client-resource-authorization.json`.
2. Recheck all referenced declarations, imports and anchors against the merged tree. Correct stale references before editing. Record the start in the per-spec index.
3. Complete only the declared paths. Run the validation commands and record evidence in `artifacts/logs/`. Keep secrets out of logs and use isolated test data.
4. Commit only scoped edits. Use `parrot sdd task finalize` with genuine completion evidence and the exact implementation HEAD to close the task.

## Completion Note


- Task: TASK-451
- Feature: oauth2-client-resource-authorization
- Implementation SHA: 7131592f4268c0fad0c4bad6c6f375df8de3be26
- Closed at (UTC): 2027-01-02T00:18:34+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_oauth2_resource_admin.py::test_live_commands_on_landed_schema :: command=pytest tests/test_oauth2_resource_admin.py -q :: prerequisite=PostgreSQL DSN in NAVAUTH_MIGRATIONS_TEST_DSN |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 290s · Tokens: 218097 |
