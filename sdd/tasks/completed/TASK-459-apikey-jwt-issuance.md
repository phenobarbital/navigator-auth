# TASK-459: Issue the JWT with a key — model column and endpoint responses

**Feature**: FEAT-153 — API key as a Bearer JWT
**Spec**: `sdd/specs/apikey-bearer-jwt.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-457
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 3. A key created or rotated through `/api/v1/api_keys` gets a `jti`, stored on its row,
and its JWT is returned once beside `api_key` (spec Goals 1 and 4). The JWT itself is never stored. This
task also teaches the three in-memory fakes of the key store about the `jti` column, so TASK-460 can use
them without editing those files.

---

## Scope

**Ladder**: R7 · reuses `APIKey` (`navigator_auth/handlers/apikeys.py:47`) · est. 20 LOC

- `APIKey`: add the `jti` column, fill it in `__post_init__`, add `jwt()`.
- `APIKeyHandler`: add `"jti"` to `credential_columns`; `put` and `_rotate_locked` insert `jti` as the
  **last** column and add `"jwt"` to their response.
- Update the fakes: `FakeKeyStore` (`tests/test_apikey_authorization.py`), `RotationStore`
  (`tests/test_apikey_rotation.py`), `FakeConnection` (`tests/unit/handlers/test_apikey_handler_access.py`).
- Write `tests/test_apikey_jwt_issuance.py`.

**NOT in scope**: `_COLUMNS` (unchanged — `jti` is never selected for a response), reading the JWT from
a request (TASK-460), the migration (TASK-458), a JWT for keys that already exist (deferred, spec §1).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/apikeys.py` | MODIFY | Column, `jwt()`, two INSERTs, two responses |
| `tests/test_apikey_jwt_issuance.py` | CREATE | Tests of this task |
| `tests/test_apikey_authorization.py` | MODIFY | `FakeKeyStore` knows `jti` |
| `tests/test_apikey_rotation.py` | MODIFY | `RotationStore` knows `jti` |
| `tests/unit/handlers/test_apikey_handler_access.py` | MODIFY | `FakeConnection` knows `jti` |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from ..libs.apikey_jwt import encode_apikey_jwt     # created by TASK-457 (navigator_auth/libs/apikey_jwt.py)
import secrets                                      # already imported: navigator_auth/handlers/apikeys.py:3
from asyncdb.models import Column                   # already imported: navigator_auth/handlers/apikeys.py:10
# tests
from navigator_auth.handlers.apikeys import APIKey, APIKeyHandler
from navigator_auth.libs.apikey_jwt import decode_apikey_jwt
from tests.unit.handlers.test_apikey_handler_access import FakeConnection, _handler, _patch_sessions, _payload, _session
from tests.test_apikey_rotation import OLD_ID, RotationStore, _key, _rotate
```

### Existing Signatures to Use
```python
# navigator_auth/libs/apikey_jwt.py (TASK-457)
def encode_apikey_jwt(*, user_id: int, device_id: UUID | str, jti: str, expires_at: datetime) -> str
def decode_apikey_jwt(token: str) -> dict | None      # {"user_id", "device_id", "jti", "expired"}

# navigator_auth/handlers/apikeys.py
class APIKey(SafeModel):                               # line 47
    api_key: str = Column(required=False, repr=False)  # line 55
    def __post_init__(self) -> None:                   # line 64 — fills issuer, token (line 68), api_key
    class Meta:                                        # line 73
class APIKeyHandler(OwnerOrSuperuserGuard, ModelHandler):   # line 81
    credential_columns = frozenset({"api_key", "token"})    # line 88
    public_columns = frozenset(_COLUMNS.split(", "))        # line 89
    async def put(self) -> web.Response:                    # line 137 — INSERT 169-173, args 175-190, response 195
    async def _rotate_locked(self, conn, device_id, caller, changes) -> dict:  # line 289 — INSERT 321-326, args 327-339, result 352

# tests/unit/handlers/test_apikey_handler_access.py
class FakeConnection:                                  # line 100 — fetch_one zips INSERT args onto a 12-name tuple (lines 119-132)
def _handler(connection, method="GET", body=None, device_id=None, meta=None, pdp=None, query=""):   # line 174
def _payload(response):                                # line 193
# tests/test_apikey_rotation.py
def _key(device_id=OLD_ID, user_id=7, expires_in=timedelta(days=100), **extra) -> dict:   # line 125
class RotationStore:                                   # line 146 — fetchrow zips INSERT args onto a 13-name string (lines 183-186)
async def _rotate(store, body=b"", *, session=None, **kwargs):   # line 223
# tests/test_apikey_authorization.py
_KEY_COLUMNS = (... "duration_days", "expires_at",)    # lines 487-500
_RETURNED_COLUMNS = tuple(column for column in _KEY_COLUMNS if column not in ("token", "api_key"))   # line 502
class FakeKeyStore:                                    # line 528 — the `"revoked = FALSE" in sql` branch (lines 565-579) answers APIKeyAuth._load_key_row
```

### Does NOT Exist
- ~~`APIKey.jti`~~, ~~`APIKey.jwt()`~~ — this task creates them
- ~~a stored JWT~~ — no column holds the token; `token` keeps `disabled:<random>`
- ~~`jti` in `_COLUMNS`~~ or in any `RETURNING` list — never add it
- ~~a `jwt` field on `GET`, the list, `:meta` or `HEAD`~~ — only the two creating responses carry it

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/handlers/apikeys.py", "action": "MODIFY"},
    {"path": "tests/test_apikey_jwt_issuance.py", "action": "CREATE"},
    {"path": "tests/test_apikey_authorization.py", "action": "MODIFY"},
    {"path": "tests/test_apikey_rotation.py", "action": "MODIFY"},
    {"path": "tests/unit/handlers/test_apikey_handler_access.py", "action": "MODIFY"}
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/apikeys.py#APIKey",
    "sym:navigator_auth/handlers/apikeys.py#APIKeyHandler.put",
    "sym:navigator_auth/handlers/apikeys.py#APIKeyHandler._rotate_locked"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- `jti` is the **last** INSERT column in both statements (`$13` in `put`, `$14` in `_rotate_locked`).
  The fakes map positional arguments onto column names with `zip`, so appending keeps every existing
  test valid; inserting in the middle would silently shift their columns.
- `jwt()` is computed from the model, never read back from the database.
- Do not log the JWT or the `jti`.
- The existing tests of the three modified test files must pass unmodified apart from the fake classes.

### References in Codebase
- `navigator_auth/handlers/apikeys.py:64-71` — how `token` and `api_key` are filled
- `tests/unit/handlers/test_apikey_handler_access.py:202-217` — a create test to mirror

---

## Implementation Blueprint

### Steps (in order)
1. Edit `navigator_auth/handlers/apikeys.py` with the seven blocks — *why*: they are spec §3 Module 3 verbatim.
2. Update the three fakes — *why*: without `jti` in their column lists the stored rows lose it and TASK-460 cannot test.
3. Create `tests/test_apikey_jwt_issuance.py` and complete its stubs.
4. Run all the Validation Commands; the four existing files must stay green.

### `navigator_auth/handlers/apikeys.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF 'from ..libs.cipher import Cipher' navigator_auth/handlers/apikeys.py)
# BEFORE — insert above `from ..libs.cipher import Cipher` (verified: navigator_auth/handlers/apikeys.py:21)
from ..libs.apikey_jwt import encode_apikey_jwt

# occurrences: 1 (verified: grep -cF '    api_key: str = Column(required=False, repr=False)' navigator_auth/handlers/apikeys.py)
# AFTER — insert below `    api_key: str = Column(required=False, repr=False)` (verified: apikeys.py:55)
    jti: str = Column(required=False, repr=False)

# occurrences: 1 (verified: grep -cF '            self.token = f"disabled:{secrets.token_urlsafe(32)}"' navigator_auth/handlers/apikeys.py)
# AFTER — insert below `            self.token = f"disabled:{secrets.token_urlsafe(32)}"` (verified: apikeys.py:68)
        if not self.jti:
            self.jti = secrets.token_urlsafe(32)

# occurrences: 1 (verified: grep -cF '    class Meta:' navigator_auth/handlers/apikeys.py)
# BEFORE — insert above `    class Meta:` (verified: apikeys.py:73), keeping one blank line on each side
    def jwt(self) -> str:
        """Return the bearer JWT of this row; it is never stored."""
        return encode_apikey_jwt(
            user_id=self.user_id, device_id=self.device_id, jti=self.jti, expires_at=self.expires_at
        )

# occurrences: 1 (verified: grep -cF '    credential_columns = frozenset({"api_key", "token"})' navigator_auth/handlers/apikeys.py)
# REPLACE `    credential_columns = frozenset({"api_key", "token"})` (verified: apikeys.py:88)
    credential_columns = frozenset({"api_key", "token", "jti"})
```
```python
# put() — occurrences: 1 (verified: grep -cF '"duration_days, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) "' navigator_auth/handlers/apikeys.py)
# REPLACE that line (verified: apikeys.py:172)
            "duration_days, expires_at, jti) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) "

# put() — `            key.expires_at,` occurs 2 times (apikeys.py:189 and :338). Use the one followed by `        )`
# and then `        if not row:` (apikeys.py:189-191). AFTER it insert:
            key.jti,

# occurrences: 1 (verified: grep -cF 'return self.json_response({**response, "api_key": key.api_key}, status=201)' navigator_auth/handlers/apikeys.py)
# REPLACE (verified: apikeys.py:195)
        return self.json_response({**response, "api_key": key.api_key, "jwt": key.jwt()}, status=201)
```
```python
# _rotate_locked() — occurrences: 1 each (verified with grep -cF on navigator_auth/handlers/apikeys.py)
# REPLACE `                "duration_days, expires_at, rotated_from) "` (verified: apikeys.py:324)
                "duration_days, expires_at, rotated_from, jti) "
# REPLACE `                "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) "` (verified: apikeys.py:325)
                "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) "
# AFTER `                key.rotated_from,` (verified: apikeys.py:339) insert
                key.jti,
# REPLACE `        return {**successor, "api_key": key.api_key, "previous_expires_at": ended["expires_at"]}` (verified: apikeys.py:352)
        return {**successor, "api_key": key.api_key, "jwt": key.jwt(), "previous_expires_at": ended["expires_at"]}
```
**Why**: `jti` is generated once per row in the model, so both endpoints get it for free; `jwt()` after
the INSERT means a failed write never leaks a usable token. Update the class docstring of `APIKey` to
mention `jti`.

### `tests/test_apikey_authorization.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF '    "expires_at",' tests/test_apikey_authorization.py)
# AFTER — insert below `    "expires_at",` inside `_KEY_COLUMNS` (verified: tests/test_apikey_authorization.py:499)
    "jti",

# occurrences: 1 — REPLACE the `_RETURNED_COLUMNS = ...` line (verified: tests/test_apikey_authorization.py:502)
_RETURNED_COLUMNS = tuple(column for column in _KEY_COLUMNS if column not in ("token", "api_key", "jti"))

# occurrences: 1 (verified: grep -cF '                "api_key": row["api_key"],' tests/test_apikey_authorization.py)
# AFTER — insert below `                "api_key": row["api_key"],` (verified: tests/test_apikey_authorization.py:578)
                "jti": row.get("jti"),
```
**Why**: the fake mirrors the table: `jti` is stored, never returned by the endpoint, and returned by
the lookup that `APIKeyAuth._load_key_row` will make in TASK-460.

### `tests/test_apikey_rotation.py` (MODIFY)
```python
# occurrences: 1 — REPLACE `                "duration_days expires_at rotated_from"` (verified: tests/test_apikey_rotation.py:185)
                "duration_days expires_at rotated_from jti"
# occurrences: 1 — REPLACE the `return {name: row[name] for name in columns if name not in ("token", "api_key")}` line (verified: :189)
            return {name: row[name] for name in columns if name not in ("token", "api_key", "jti")}
# occurrences: 1 — AFTER `        "rotated_from": None,` in `_key()` (verified: tests/test_apikey_rotation.py:141) insert
        "jti": None,
```

### `tests/unit/handlers/test_apikey_handler_access.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF '                "expires_at",' tests/unit/handlers/test_apikey_handler_access.py)
# AFTER — insert below `                "expires_at",` in FakeConnection.fetch_one (verified: line 131)
                "jti",
```

### `tests/test_apikey_jwt_issuance.py` (CREATE)
```python
"""FEAT-153 — a key is issued with a jti on its row and a JWT returned once."""

from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest

from navigator_auth.handlers.apikeys import APIKey, APIKeyHandler
from navigator_auth.libs.apikey_jwt import decode_apikey_jwt
from tests.test_apikey_rotation import OLD_ID, RotationStore, _key, _rotate
from tests.unit.handlers.test_apikey_handler_access import FakeConnection, _handler, _patch_sessions, _payload, _session


def test_new_key_has_jti_and_jwt():
    expires_at = datetime.now(timezone.utc) + timedelta(days=90)
    key = APIKey(device_id=uuid4(), user_id=7, name="k", expires_at=expires_at)
    claims = decode_apikey_jwt(key.jwt())
    assert key.jti and claims == {"user_id": 7, "device_id": str(key.device_id), "jti": key.jti, "expired": False}
    assert key.token.startswith("disabled:")
    # FILL IN: assert the JWT's exp equals int(expires_at.timestamp()) — spec AC3


def test_jti_is_a_credential_column():
    assert "jti" in APIKeyHandler.credential_columns
    assert "jti" not in APIKeyHandler.public_columns


@pytest.mark.asyncio
async def test_create_returns_jwt_once():
    connection = FakeConnection()
    with _patch_sessions(_session()):
        created = _payload(await _handler(connection, method="PUT", body={"name": "bearer"}).put())
        stored = next(iter(connection.rows.values()))
        # FILL IN: created["jwt"] decodes to stored["jti"] and stored["device_id"]; "jti" not in created;
        #   then GET one, the list, ":meta" and HEAD (as test_read_never_returns_credentials does,
        #   tests/unit/handlers/test_apikey_handler_access.py:289-307) carry neither "jwt" nor "jti" nor
        #   the stored jti value — spec AC2
    raise NotImplementedError


@pytest.mark.asyncio
async def test_rotate_returns_new_jwt():
    store = RotationStore(_key(jti="old-jti"))
    response = await _rotate(store)
    payload = _payload(response)
    successor = store.rows[UUID(payload["device_id"])]
    # FILL IN: payload["jwt"] decodes to the successor's device_id and jti; successor["jti"] != "old-jti";
    #   store.rows[OLD_ID]["jti"] is still "old-jti"; "jti" not in payload — spec Goal 1
    raise NotImplementedError
```
**Why**: spec §4 rows `test_new_key_has_jti_and_jwt`, `test_create_returns_jwt_once`,
`test_rotate_returns_new_jwt` (the acceptance of the old JWT during the grace belongs to TASK-460).

### FILL IN checklist
- [ ] `test_new_key_has_jti_and_jwt` — `exp` equals `expires_at`; AC3
- [ ] `test_create_returns_jwt_once` — returned once, never read back; AC2
- [ ] `test_rotate_returns_new_jwt` — successor has its own `jti`; predecessor keeps its own

---

## Acceptance Criteria

- [ ] `PUT`/`POST /api/v1/api_keys` and `POST …/{device_id}/rotate` answer `api_key` and `jwt` (spec AC2)
- [ ] The stored row carries `jti`; no response, schema or `X-Columns` header carries `jti`
- [ ] `token` still starts with `disabled:`; `test_created_key_has_no_jwt` passes unmodified
- [ ] `jti` is the last INSERT column in both statements
- [ ] All five Validation Commands pass; `darker` reports nothing on the changed files

---

## Validation Commands

- `pytest tests/test_apikey_jwt_issuance.py -q`
- `pytest tests/unit/handlers/test_apikey_handler_access.py -q`
- `pytest tests/test_apikey_rotation.py -q`
- `pytest tests/test_apikey_authorization.py -q`
- `pytest tests/test_apikey_basic_transport.py -q`

---

## Test Specification

The scaffold is the `tests/test_apikey_jwt_issuance.py` block of the blueprint.

---

## Agent Instructions

1. Work in the FEAT-153 feature worktree
   (`parrot sdd worktree ensure --slug apikey-bearer-jwt --feature-id FEAT-153`), never on `dev`.
2. Read spec §2 "Issuance" and §3 Module 3. Check TASK-457 is `done` in
   `sdd/tasks/index/apikey-bearer-jwt.json`.
3. Re-verify the Codebase Contract before writing code; if something moved, fix the contract first.
4. Implement from the blueprint, complete every `FILL IN`, run the Validation Commands.
5. Stage only the files this task lists. Close with
   `parrot sdd task close TASK-459 apikey-bearer-jwt verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-459
- Feature: apikey-bearer-jwt
- Implementation SHA: bf2b18e420790daf873b5652b469e5a6e9b62341
- Closed at (UTC): 2026-12-31T19:19:03+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_apikey_rotation.py::test_rotate_concurrently :: command=pytest tests/test_apikey_rotation.py -q :: prerequisite=NAVAUTH_MIGRATIONS_TEST_DSN; tests/test_apikey_rotation.py::test_resource_migrations_010_live :: command=pytest tests/test_apikey_rotation.py -q :: prerequisite=NAVAUTH_MIGRATIONS_TEST_DSN |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 2 · Duration: 208s · Tokens: n/a |
