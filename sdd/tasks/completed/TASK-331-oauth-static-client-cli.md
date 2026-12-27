# TASK-331: Provision a static OAuth2 client from navauth

**Feature**: FEAT-136 — OAuth2 clients in their own table (hard cut from auth.clients)
**Spec**: `sdd/specs/oauth2-clients-table.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-327, TASK-324
**Assigned-to**: unassigned

## Context

M6 gives operators a one-command way to provision a scoped credential without hand-written SQL. The existing upgrade parser and exit codes must remain stable.

## Scope

**Ladder**: R7 · reuses `generate_client_uid` — verified: `navigator_auth/backends/oauth2/dcr.py:94`; `generate_client_secret` — verified: `navigator_auth/backends/oauth2/dcr.py:99`; `resolve_dsn` — verified: `navigator_auth/migrations/cli.py:44`. No way to create a static client: Does NOT Exist `navigator_auth.backends.oauth2.provisioning` (query: `ls navigator_auth/backends/oauth2/`) · est. ~130 LOC

Create provisioning.py and the nested oauth2 client create command. Validate before connecting. Insert once through raw asyncpg and print the secret exactly once for confidential clients.

**NOT in scope**: New CLI aliases, rotation, list/disable, HTTP administration, dependency changes or package initialization refactors.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/provisioning.py` | CREATE | Validate a static client and insert with bound parameters. |
| `navigator_auth/migrations/cli.py` | MODIFY | Add argparse wiring, early validation, lazy dispatch and one-time output. |
| `tests/unit/migrations/test_cli_oauth_client.py` | CREATE | Exercise CLI validation, successful output, redaction, exits and import isolation. |

## Codebase Contract (Anti-Hallucination)

Verified on `dev` at `0c50d0b` including PR #698. Recheck dependency outputs before editing.

### Verified Imports

```python
import json
from collections.abc import Sequence
from typing import Any, Optional

import asyncpg
from navigator_auth.conf import AUTH_DB_SCHEMA
from navigator_auth.migrations.checks import qualified
from .dcr import generate_client_secret, generate_client_uid
from .metadata import DEFAULT_GRANT_TYPES_SUPPORTED
from .models import OAuthClient, OauthUser
import sys
from unittest.mock import AsyncMock

import asyncpg
import pytest
from navigator_auth.migrations import cli
import argparse
from collections.abc import Awaitable, Callable
# New here, import locally only on the create path:
from navigator_auth.backends.oauth2.provisioning import (
    ClientProvisioningError, build_static_client, insert_oauth_client,
)
```

### Existing Signatures to Use

- `navigator_auth/migrations/cli.py:24` · `def build_parser() -> argparse.ArgumentParser:`
- `navigator_auth/migrations/cli.py:146` · `async def run(args: argparse.Namespace, *, connect: Callable[[str], Awaitable[Any]] | None = None) -> int:`
- `navigator_auth/migrations/cli.py:44` · `def resolve_dsn(args: argparse.Namespace, *, getpass_fn: Callable[[str], str] = getpass.getpass) -> tuple[str, str]:`
- `navigator_auth/migrations/cli.py:98` · `def _sanitized_error(error: BaseException, dsn: str) -> str:`
- `navigator_auth/migrations/cli.py:108` · `async def _default_connect(dsn: str) -> Any:`
- `navigator_auth/migrations/cli.py:201` · `def main(argv: Sequence[str] | None = None, *, connect: Callable[[str], Awaitable[Any]] | None = None) -> int:`
- `navigator_auth/backends/oauth2/dcr.py:94` · `def generate_client_uid() -> str:`
- `navigator_auth/backends/oauth2/dcr.py:99` · `def generate_client_secret() -> str:`
- `navigator_auth/backends/oauth2/metadata.py:68` · `DEFAULT_GRANT_TYPES_SUPPORTED: list = [`
- `navigator_auth/backends/oauth2/models.py:72` · `class OAuthClient(BaseModel):`
- `navigator_auth/backends/oauth2/models.py:36` · `class OauthUser(BaseModel):`
- `navigator_auth/migrations/checks.py:113` · `def qualified(schema: str, name: str) -> str:`
- `navigator_auth/conf.py:34` · `AUTH_DB_SCHEMA = config.get("AUTH_DB_SCHEMA", fallback="auth")`
- `tests/unit/migrations/conftest.py:164` · `def fake_conn() -> FakeConnection:`
- `tests/unit/migrations/conftest.py:61` · `def respond(self, marker: str, value: object) -> None:`
- `tests/unit/migrations/conftest.py:117` · `async def fetchval(self, sql: str, *args: Any) -> object:`
- `tests/unit/migrations/conftest.py:150` · `async def close(self) -> None:`
- `tests/unit/migrations/test_cli.py:19` · `def _args(**overrides: object) -> SimpleNamespace:`
- `tests/unit/migrations/test_cli.py:95` · `def test_cli_exit_codes( fake_conn: object, tmp_catalog: Path, monkeypatch: pytest.MonkeyPatch, scenario: str, expected: int ) -> None:`

### Does NOT Exist

No provisioning module, create command, self update alias or direct OAuthClient.user_id field exists. The existing CLI sanitizer only knows DSN credentials. Do not use it as the sole defense against a server error echoing a secret.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/oauth2/provisioning.py",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/migrations/cli.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/migrations/test_cli_oauth_client.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/migrations/cli.py#build_parser",
    "sym:navigator_auth/migrations/cli.py#run",
    "sym:navigator_auth/migrations/cli.py#resolve_dsn",
    "sym:navigator_auth/migrations/cli.py#_sanitized_error",
    "sym:navigator_auth/migrations/cli.py#_default_connect",
    "sym:navigator_auth/migrations/cli.py#main",
    "sym:navigator_auth/backends/oauth2/dcr.py#generate_client_uid",
    "sym:navigator_auth/backends/oauth2/dcr.py#generate_client_secret",
    "sym:navigator_auth/backends/oauth2/metadata.py#DEFAULT_GRANT_TYPES_SUPPORTED",
    "sym:navigator_auth/backends/oauth2/models.py#OAuthClient",
    "sym:navigator_auth/backends/oauth2/models.py#OauthUser",
    "sym:navigator_auth/migrations/checks.py#qualified",
    "sym:navigator_auth/conf.py#AUTH_DB_SCHEMA",
    "sym:tests/unit/migrations/conftest.py#fake_conn",
    "sym:tests/unit/migrations/conftest.py#FakeConnection.respond",
    "sym:tests/unit/migrations/conftest.py#FakeConnection.fetchval",
    "sym:tests/unit/migrations/conftest.py#FakeConnection.close",
    "sym:tests/unit/migrations/test_cli.py#_args",
    "sym:tests/unit/migrations/test_cli.py#test_cli_exit_codes"
  ]
}
```

## Implementation Notes

TASK-327 supplies OAuthClient.tenant_id used by build_static_client. TASK-324 supplies oauth_clients and its RETURNING oauth_client_id contract for the CLI insert.

Keep the scope within the table. Preserve unrelated behavior and avoid logging credentials or raw database errors. Run each test file in a separate process.

## Implementation Blueprint

### Steps (in order)

1. Validate in the oauth2 branch of run before resolving credentials or opening a connection. Pass the built object on the Namespace so the handler never generates a second pair.
2. Use the M6 builder for the static policy. The RFC 7591 validator disallows client_credentials after PR #698, while static confidential provisioning permits it.
3. Bind JSONB payloads explicitly and use fetchval with RETURNING because execute may hide errors. Distinguish the tenant FK violation from a missing optional user.
4. Print credentials only after successful insertion. Use safe error text before _sanitized_error so raw database details never escape.

### `navigator_auth/backends/oauth2/provisioning.py` (CREATE)

```python
"""Build and persist an operator-provisioned OAuth2 registration."""
import json
from collections.abc import Sequence
from typing import Any, Optional

import asyncpg
from navigator_auth.conf import AUTH_DB_SCHEMA
from navigator_auth.migrations.checks import qualified
from .dcr import generate_client_secret, generate_client_uid
from .metadata import DEFAULT_GRANT_TYPES_SUPPORTED
from .models import OAuthClient, OauthUser


class ClientProvisioningError(ValueError):
    """The requested client definition is invalid, or its tenant does not exist."""

def build_static_client(
    *,
    tenant_id: int,
    client_name: str,
    scopes: Sequence[str],
    redirect_uris: Sequence[str] = (),
    grant_types: Sequence[str] = ("authorization_code", "refresh_token"),
    public: bool = False,
    user_id: Optional[int] = None,
    enforce_access_gate: bool = False,
) -> OAuthClient:  # OAuthClient verified: navigator_auth/backends/oauth2/models.py:72
    """Validate the definition and return an unsaved static client with a fresh client_uid (and secret).

    Raises:
        ClientProvisioningError: a validation rule of this module fails.
    """

    # FILL IN: apply all M6 rules before generating the uid and optional secret.
    # Return a static OAuthClient with the validated fields and owner (AC 11/12).


async def insert_oauth_client(conn: Any, client: OAuthClient) -> int:
    """Insert ``client`` into oauth_clients on a raw asyncpg connection; return oauth_client_id.

    Raises:
        ClientProvisioningError: the tenant does not exist.
    """
    table = qualified(AUTH_DB_SCHEMA, "oauth_clients")
    # FILL IN: AC 11/12, bind client_uid, client_id (tenant), client_name,
    # client_secret, client_type, redirect_uris, default_scopes, allowed_grant_types,
    # token_endpoint_auth_method, registration_source, user_id, enforce_access_gate.
    # JSON encode all three lists. Use one INSERT RETURNING oauth_client_id.
    # Map only the tenant ForeignKeyViolationError to a safe domain error.
```

**Why** — Keep the §3 signatures. For --user-id use OAuthClient.user with the required OauthUser fields as in client_backend.py:219–229. Persist only its integer user_id. Never derive token ownership from this metadata.

### `navigator_auth/migrations/cli.py` (MODIFY)

```python
# Anchor `def build_parser() -> argparse.ArgumentParser:` (navigator_auth/migrations/cli.py:24, occurrences: 1 via grep -Fxc)
# Anchor `async def run(args: argparse.Namespace, *, connect: Callable[[str], Awaitable[Any]] | None = None) -> int:` (navigator_auth/migrations/cli.py:146, occurrences: 1 via grep -Fxc)
# BEFORE return parser in build_parser:
    oauth = groups.add_parser("oauth2")
    client = oauth.add_subparsers(dest="command", required=True).add_parser("client")
    create = client.add_subparsers(dest="action", required=True).add_parser("create")
    create.add_argument("--tenant", type=int, required=True)
    create.add_argument("--name", required=True)
    create.add_argument("--scope", action="append", required=True)
    create.add_argument("--redirect-uri", action="append", default=[])
    create.add_argument("--grant-type", action="append")
    create.add_argument("--public", action="store_true")
    create.add_argument("--user-id", type=int)
    create.add_argument("--gate", action="store_true")
    create.add_argument("--dsn")
    create.add_argument("--user")
    create.add_argument("-v", "--verbose", action="store_true")

# BEFORE run:
async def _create_oauth_client(conn: Any, args: argparse.Namespace) -> int:
    """Insert the prepared registration and print the credential once."""
    from navigator_auth.backends.oauth2.provisioning import insert_oauth_client

    # FILL IN: await insert_oauth_client(conn, args.oauth_client) then print
    # the public uid, secret if present, tenant, scopes and grants. Return EXIT_OK.
    # Handle a missing tenant as "tenant <id> does not exist" with EXIT_FAILED.

# INSIDE run, before resolve_dsn:
    if getattr(args, "group", "self") == "oauth2":
        from navigator_auth.backends.oauth2.provisioning import (
            ClientProvisioningError, build_static_client,
        )
        # FILL IN: build once as args.oauth_client. Invalid definitions produce
        # one stderr line and EXIT_CONFIG without a connection (AC 12).
# In the existing try/finally BEFORE validate_runtime_role:
        if getattr(args, "group", "self") == "oauth2":
            return await _create_oauth_client(conn, args)
# Preserve connection cleanup, safe errors and self upgrade output (AC 13).
```

**Why** — Some upgrade tests pass a Namespace without group. Restrict changes to create dispatch. For argparse errors ensure the one-line rule on this path without changing upgrade help.

### `tests/unit/migrations/test_cli_oauth_client.py` (CREATE)

```python
"""Verify navauth oauth2 client create with an injected connection."""
import sys
from unittest.mock import AsyncMock

import asyncpg
import pytest
from navigator_auth.migrations import cli

# Import the new provisioning helpers locally inside their tests so the
# upgrade regression can observe module loads independently.
def test_build_static_client_validation() -> None:
    """Reject each invalid definition before any database operation."""
    # FILL IN: parametrize one violation at a time (M6, AC 12).


def test_build_static_client_public_has_no_secret() -> None:
    """Public clients use none and carry no secret."""
    # FILL IN: verify defaults, generated uid and the public auth method.


def test_cli_create_prints_secret_once_and_never_logs_it(
    fake_conn: object, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    """Observe the bound parameters and both output streams at -v."""
    # FILL IN: use fake_conn.respond for RETURNING. Inspect the secret from
    # bound arguments. Cover --public, --gate, --user-id and repeated flags.


def test_cli_create_unknown_tenant_exits_failed(
    fake_conn: object, capsys: pytest.CaptureFixture[str]
) -> None:
    """Translate a tenant FK failure without exposing database details."""
    # FILL IN: raise from the fetchval response callback, assert exit 2, AC 12.


def test_cli_create_invalid_definition_exits_config() -> None:
    """Invalid options must not open a connection."""
    # FILL IN: inject AsyncMock connector into cli.main, assert exit 3 and
    # zero awaits. Exercise upgrade separately with guarded imports (AC 13).
```

**Why** — FakeConnection.fail_on applies to execute only. Use respond with a callable to simulate fetchval failures. Exercise success, failure and connector cleanup independently.

### FILL IN checklist

- [ ] `navigator_auth/backends/oauth2/provisioning.py` — Validate a static client and insert with bound parameters. Verify against AC 11.
- [ ] `navigator_auth/migrations/cli.py` — Add argparse wiring, early validation, lazy dispatch and one-time output. Verify against AC 11.
- [ ] `tests/unit/migrations/test_cli_oauth_client.py` — Exercise CLI validation, successful output, redaction, exits and import isolation. Verify against AC 11.

## Acceptance Criteria

- [ ] AC 11 — A positive tenant and nonempty repeated scopes are mandatory. Grants come from DEFAULT_GRANT_TYPES_SUPPORTED and default to authorization_code plus refresh_token. Require a redirect URI for authorization_code and reject public client_credentials.
- [ ] AC 11/12 — A confidential static registration uses client_secret_post and a fresh secret. Public clients use none without a secret. Print the wire uid and secret only on success. Invalid definitions exit 3 before connecting. Missing tenants exit 2. Success exits 0.
- [ ] AC 13 — Preserve self upgrade arguments, output and exit codes. The upgrade command must perform no OAuth2 imports, including provisioning. Verify the dispatch path independently from existing package initialization.

## Validation Commands

- `pytest tests/unit/migrations/test_cli_oauth_client.py -q`
- `pytest tests/unit/migrations/test_cli.py -q`

## Test Specification

Run the unchanged upgrade suite separately. In a fresh interpreter, importing navigator_auth already loads the OAuth2 backend before CLI dispatch (navigator_auth/__init__.py and auth.py:49). Guard imports during self upgrade and check provisioning stays unloaded. Report the package-level baseline separately. For integrated AC 11 verification on a disposable upgraded database, provision tenant 1 with --grant-type client_credentials, use the pair for its permitted scope and redact all captured credentials.

## Agent Instructions

1. Use the FEAT-136 worktree created by `$sdd-start TASK-331`. Check dependencies in `sdd/tasks/index/oauth2-clients-table.json` and record the in-progress state there.
2. Read the spec and recheck all anchors and imports. Refresh stale contracts before editing. Complete every planning gap within the listed targets.
3. Run the validation commands separately and record evidence, including skips, under `artifacts/logs/`. Commit only declared implementation files.
4. Use `parrot sdd task finalize` with real TaskCompletionEvidence and the implementation HEAD. It owns the state transition and completion note.

## Completion Note


- Task: TASK-331
- Feature: oauth2-clients-table
- Implementation SHA: 37ab8323fd16eb34e0bf911fe1752f0baaafaf26
- Closed at (UTC): 2026-12-26T16:45:18+00:00
- Fix commits: 162cde5e0752bd06873883d76e198169b7da5294

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 492.135s · Tokens: n/a |
