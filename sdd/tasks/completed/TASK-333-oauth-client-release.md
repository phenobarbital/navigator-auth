# TASK-333: Update the Postgres example and release notes for 0.31.0

**Feature**: FEAT-136 — OAuth2 clients in their own table (hard cut from auth.clients)
**Spec**: `sdd/specs/oauth2-clients-table.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (1–2h)
**Depends-on**: TASK-328, TASK-327, TASK-329
**Assigned-to**: unassigned

## Context

M8 keeps the example usable on an upgraded database and makes the destructive transition visible before installation.

## Scope

**Ladder**: R6 · reuses `examples/oauth2_server.py` — verified: `examples/oauth2_server.py:160` · est. ~10 LOC

Use the new model alias, set tenant 1 in the database branch for all four clients, bump the package version and document the purge.

**NOT in scope**: Changing sample credentials, browser flows, package dependencies, release publishing or wiki content.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `examples/oauth2_server.py` | MODIFY | Replace the database import and set tenant_id before saving all four clients. |
| `navigator_auth/version.py` | MODIFY | Set the version to 0.31.0. |
| `CHANGELOG.md` | MODIFY | Publish the breaking upgrade instructions at the top of Unreleased. |

## Codebase Contract (Anti-Hallucination)

Verified on `dev` at `0c50d0b` including PR #698. Recheck dependency outputs before editing.

### Verified Imports

```python
from navigator_auth.backends.oauth2.models import OauthUser, OAuthClient
# Supplied by TASK-328
from navigator_auth.models import OAuth2ClientModel as ClientModel
```

### Existing Signatures to Use

- `examples/oauth2_server.py:66` · `async def populate_clients(app):`
- `navigator_auth/version.py:7` · `__version__ = "0.30.9"  # pragma: no cover`
- `navigator_auth/backends/oauth2/client_backend.py:254` · `async def save_client( self, client: OAuthClient, request: Optional[web.Request] = None ) -> bool:`
- `navigator_auth/backends/oauth2/models.py:72` · `class OAuthClient(BaseModel):`
- `tests/test_oauth2_examples_wiring.py:30` · `def test_oauth2_server_pins_backends():`
- `tests/test_oauth2_examples_wiring.py:39` · `def test_oauth2_server_3lo_hint_has_no_placeholder():`
- `tests/test_oauth2_client_uid.py:30` · `def test_client_pk_is_optional(self):`
- `tests/test_oauth2_client_uid.py:117` · `async def test_multiple_clients_independent(self, storage):`

### Does NOT Exist

No Client alias survives in navigator_auth.models. The example does not provision tenant 1, which must already exist.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "examples/oauth2_server.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/version.py",
      "action": "MODIFY"
    },
    {
      "path": "CHANGELOG.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:examples/oauth2_server.py#populate_clients",
    "sym:navigator_auth/version.py#__version__",
    "sym:navigator_auth/backends/oauth2/client_backend.py#PostgresClientStorage.save_client",
    "sym:navigator_auth/backends/oauth2/models.py#OAuthClient",
    "sym:tests/test_oauth2_examples_wiring.py#test_oauth2_server_pins_backends",
    "sym:tests/test_oauth2_examples_wiring.py#test_oauth2_server_3lo_hint_has_no_placeholder",
    "sym:tests/test_oauth2_client_uid.py#TestClientUid.test_client_pk_is_optional",
    "sym:tests/test_oauth2_client_uid.py#TestMemoryClientStorageLookup.test_multiple_clients_independent"
  ]
}
```

## Delegation Contract

```json
{
  "schema_version": 1,
  "task_id": "TASK-333",
  "spec_path": "sdd/specs/oauth2-clients-table.spec.md",
  "design_complete": true,
  "targets": [
    {
      "path": "examples/oauth2_server.py",
      "action": "modify",
      "expected_sha256": "77975de32423b4479adf859086aa26181e2557ea4a4fef5fa9d1af5d524cedc9",
      "planned_changes": "Replace the database import and set tenant_id before saving all four clients.",
      "blocks": [
        "edit-0"
      ]
    },
    {
      "path": "navigator_auth/version.py",
      "action": "modify",
      "expected_sha256": "09a2ef6257591b4b02b16a8967da392710f10cb75daf6273467428fb62a2e43a",
      "planned_changes": "Set the version to 0.31.0.",
      "blocks": [
        "edit-1"
      ]
    },
    {
      "path": "CHANGELOG.md",
      "action": "modify",
      "expected_sha256": "df4106ab9cd0f44bb1ec5b01e8c7049aba905597ef7d4bc8b3d475970cc45fa3",
      "planned_changes": "Publish the breaking upgrade instructions at the top of Unreleased.",
      "blocks": [
        "edit-2"
      ]
    }
  ],
  "references": [],
  "implementation_blocks": [
    "edit-0",
    "edit-1",
    "edit-2"
  ],
  "acceptance_criteria": [
    "AC 15 \u2014 Example startup uses the new model and assigns tenant 1 in the Postgres branch. The version and changelog both identify 0.31.0.",
    "No old model import remains. The release note lists the purge, upgrade command and restart order."
  ],
  "validation_commands": [
    [
      "pytest",
      "tests/test_oauth2_client_uid.py::TestClientUid::test_client_pk_is_optional",
      "-q"
    ],
    [
      "pytest",
      "tests/test_oauth2_client_uid.py::TestMemoryClientStorageLookup::test_multiple_clients_independent",
      "-q"
    ]
  ]
}
```

## Implementation Notes

TASK-328 supplies OAuth2ClientModel for example startup. TASK-327 supplies OAuthClient.tenant_id for each Postgres seed. TASK-329 supplies the corrected PostgresClientStorage.save_client mapping used by populate_clients.

Keep the scope within the table. Preserve unrelated behavior and avoid logging credentials or raw database errors. Run each test file in a separate process.

## Implementation Blueprint

### Steps (in order)

1. Update the seed loop in its database branch so all four examples reference the existing tenant.
2. Set the version and add one Unreleased entry so operators know the ordering and irreversible effects.

### `examples/oauth2_server.py` (MODIFY)

```python id=edit-0
# Anchor `                            from navigator_auth.models import Client as ClientModel` (examples/oauth2_server.py:160, occurrences: 1 via grep -Fxc)
# REPLACE the anchored import with these lines, retaining the existing
# Meta.connection assignment and save_client immediately below:
                            from navigator_auth.models import OAuth2ClientModel as ClientModel

                            client.tenant_id = 1
```

**Why** — This branch runs once per public, confidential, device and resource-server client. Preserve the memory path.

### `navigator_auth/version.py` (MODIFY)

```python id=edit-1
# Anchor `__version__ = "0.30.9"  # pragma: no cover` (navigator_auth/version.py:7, occurrences: 1 via grep -Fxc)
# REPLACE the version declaration:
__version__ = "0.31.0"  # pragma: no cover
```

**Why** — This is the package version read by the managed upgrade ledger.

### `CHANGELOG.md` (MODIFY)

```markdown id=edit-2
<!-- Anchor `# Unreleased` (CHANGELOG.md:1, occurrences: 1 via grep -Fxc) -->
<!-- INSERT below the heading, retaining all prior entries. -->
- **Breaking change in 0.31.0** — OAuth2 registrations move to `auth.oauth_clients`.
  Install 0.31.0, run `navauth self upgrade`, then restart. Migration 002 removes
  twelve OAuth2 fields from tenants and deletes DCR-created tenant rows. It purges
  refresh tokens, access tokens, device codes, grants and access-gate records.
  Recreate credentials with `navauth oauth2 client create`. No credentials migrate.
```

**Why** — The upgrade is destructive and the old and new schemas must not be mixed.

### FILL IN checklist

- [ ] `examples/oauth2_server.py` — Replace the database import and set tenant_id before saving all four clients. Verify against AC 15.
- [ ] `navigator_auth/version.py` — Set the version to 0.31.0. Verify against AC 15.
- [ ] `CHANGELOG.md` — Publish the breaking upgrade instructions at the top of Unreleased. Verify against AC 15.

## Acceptance Criteria

- [ ] AC 15 — Example startup uses the new model and assigns tenant 1 in the Postgres branch. The version and changelog both identify 0.31.0.
- [ ] No old model import remains. The release note lists the purge, upgrade command and restart order.

## Validation Commands

- `pytest tests/test_oauth2_client_uid.py::TestClientUid::test_client_pk_is_optional -q`
- `pytest tests/test_oauth2_client_uid.py::TestMemoryClientStorageLookup::test_multiple_clients_independent -q`

## Test Specification

Check the optional PK and independence of the example clients before live startup. Also run the static checks in tests/test_oauth2_examples_wiring.py for backend pinning and the login hint. Separately smoke-test the example with an upgraded disposable database containing tenant 1 and the example user. Inspect all four registrations and report an unavailable live setup as skipped.

## Agent Instructions

1. Use the FEAT-136 worktree created by `$sdd-start TASK-333`. Check dependencies in `sdd/tasks/index/oauth2-clients-table.json` and record the in-progress state there.
2. Read the spec and recheck all anchors and imports. Refresh stale contracts before editing. Complete every planning gap within the listed targets.
3. Run the validation commands separately and record evidence, including skips, under `artifacts/logs/`. Commit only declared implementation files.
4. Use `parrot sdd task finalize` with real TaskCompletionEvidence and the implementation HEAD. It owns the state transition and completion note.

## Completion Note


- Task: TASK-333
- Feature: oauth2-clients-table
- Implementation SHA: a388b0f080c426ebd5057deda77c982b9d0850dd
- Closed at (UTC): 2026-12-26T16:53:27+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | examples/oauth2_server.py Postgres startup smoke (AC 15) :: command=python examples/oauth2_server.py :: prerequisite=disposable PostgreSQL upgraded with tenant 1 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 56s · Tokens: 66190 |
