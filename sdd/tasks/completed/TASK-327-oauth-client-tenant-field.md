# TASK-327: Add the optional tenant key to OAuthClient

**Feature**: FEAT-136 — OAuth2 clients in their own table (hard cut from auth.clients)
**Spec**: `sdd/specs/oauth2-clients-table.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (1–2h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

M3 distinguishes the wire identifier, internal registration key and owning tenant. Isolate the widely consumed Pydantic class from callers and tests.

## Scope

**Ladder**: R7 · reuses `Model`, `Column` — verified: `navigator_auth/models.py:13`. Nothing maps the table: Does NOT Exist `navigator_auth.models.OAuth2ClientModel` (query: `grep -n "OAuth2ClientModel" -r navigator_auth/`) · est. ~40 LOC

Add one optional integer field after client_pk and correct the identifier documentation.

**NOT in scope**: Changing OAuthClient validators, public registration responses, grant defaults or storage behavior.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/models.py` | MODIFY | Document all three identifiers and add nullable tenant_id. |

## Codebase Contract (Anti-Hallucination)

Verified on `dev` at `0c50d0b` including PR #698. Recheck dependency outputs before editing.

### Verified Imports

```python
from typing import Optional
from pydantic import BaseModel, Field
```

### Existing Signatures to Use

- `navigator_auth/backends/oauth2/models.py:72` · `class OAuthClient(BaseModel):`
- `tests/test_oauth2_client_uid.py:30` · `def test_client_pk_is_optional(self):`
- `tests/test_oauth2_client_uid.py:20` · `def test_public_id_is_string(self):`

### Does NOT Exist

OAuthClient has no tenant_id or is_active at baseline. Only tenant_id belongs on this model.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/oauth2/models.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/models.py#OAuthClient",
    "sym:tests/test_oauth2_client_uid.py#TestClientUid.test_client_pk_is_optional",
    "sym:tests/test_oauth2_client_uid.py#TestClientUid.test_public_id_is_string"
  ]
}
```

## Delegation Contract

```json
{
  "schema_version": 1,
  "task_id": "TASK-327",
  "spec_path": "sdd/specs/oauth2-clients-table.spec.md",
  "design_complete": true,
  "targets": [
    {
      "path": "navigator_auth/backends/oauth2/models.py",
      "action": "modify",
      "expected_sha256": "7a254c9cceb495617e127fc0d3e2ea39bdbb5c21241f776a9b04013895532b5b",
      "planned_changes": "Document all three identifiers and add nullable tenant_id.",
      "blocks": [
        "edit-0"
      ]
    }
  ],
  "references": [],
  "implementation_blocks": [
    "edit-0"
  ],
  "acceptance_criteria": [
    "AC 6/7 \u2014 OAuthClient accepts tenant_id as an optional integer and retains distinct client_id and client_pk values.",
    "Existing clients constructed without the new field still work. No is_active field or new token claim is introduced."
  ],
  "validation_commands": [
    [
      "pytest",
      "tests/test_oauth2_client_uid.py::TestClientUid",
      "-q"
    ],
    [
      "pytest",
      "tests/test_oauth2_client_uid.py::TestMemoryClientStorageLookup",
      "-q"
    ]
  ]
}
```

## Implementation Notes

The OAuthClient field is independent of the SQL and asyncdb classes. Existing memory tests load it directly.

Keep the scope within the table. Preserve unrelated behavior and avoid logging credentials or raw database errors. Run each test file in a separate process.

## Implementation Blueprint

### Steps (in order)

1. Update the class documentation to disambiguate the three IDs.
2. Insert the field after client_pk with a None default to retain compatibility with non-Postgres clients.

### `navigator_auth/backends/oauth2/models.py` (MODIFY)

```python id=edit-0
# Anchor `    # Internal integer PK — None for in-memory / Redis clients.` (navigator_auth/backends/oauth2/models.py:87, occurrences: 1 via grep -Fxc)
# In OAuthClient's docstring replace auth.clients.client_uid with
# auth.oauth_clients.client_uid and auth.clients.client_id bigserial with
# auth.oauth_clients.oauth_client_id bigserial. Replace the FK sentence with
# "Used by token, device-code and access-gate rows."
# Insert after the client_pk declaration on line 88:
    # Owning tenant (auth.clients.client_id). Optional for memory and Redis.
    tenant_id: Optional[int] = Field(default=None)
```

**Why** — Preserve the public client_id string and private client_pk. Never derive tenant identity from either.

### FILL IN checklist

- [ ] `navigator_auth/backends/oauth2/models.py` — Document all three identifiers and add nullable tenant_id. Verify against AC 6/7.

## Acceptance Criteria

- [ ] AC 6/7 — OAuthClient accepts tenant_id as an optional integer and retains distinct client_id and client_pk values.
- [ ] Existing clients constructed without the new field still work. No is_active field or new token claim is introduced.

## Validation Commands

- `pytest tests/test_oauth2_client_uid.py::TestClientUid -q`
- `pytest tests/test_oauth2_client_uid.py::TestMemoryClientStorageLookup -q`

## Test Specification

Exercise existing construction and memory round trips. Downstream storage tests cover explicit tenant IDs and the database refusal path.

## Agent Instructions

1. Use the FEAT-136 worktree created by `$sdd-start TASK-327`. Check dependencies in `sdd/tasks/index/oauth2-clients-table.json` and record the in-progress state there.
2. Read the spec and recheck all anchors and imports. Refresh stale contracts before editing. Complete every planning gap within the listed targets.
3. Run the validation commands separately and record evidence, including skips, under `artifacts/logs/`. Commit only declared implementation files.
4. Use `parrot sdd task finalize` with real TaskCompletionEvidence and the implementation HEAD. It owns the state transition and completion note.

## Completion Note


- Task: TASK-327
- Feature: oauth2-clients-table
- Implementation SHA: f717753e640ce62a063f91965ead61be82f42eac
- Closed at (UTC): 2026-12-26T16:32:55+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 186.522s · Tokens: n/a |
