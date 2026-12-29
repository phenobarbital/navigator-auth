# TASK-405: API-key rotation endpoint

**Feature**: FEAT-144 — Entra resource bearer, Basic-transported API keys and API-key rotation
**Spec**: `sdd/specs/entra-resource-bearer-apikey-rotation.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-401, TASK-404
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 5 (AC6). `POST /api/v1/api_keys/{device_id}/rotate` issues one successor for the same owner and schedules the end of the old key after a grace period, in one transaction.

---

## Scope

- Add `rotated_from` to the `APIKey` model and to `_COLUMNS`; add `MAX_GRACE_HOURS = 720`.
- In `post`, dispatch a path of exactly `<uuid>/rotate` to `rotate`; malformed or nested paths → 404; collection POST/PUT creation and PATCH 405 unchanged.
- Body: omitted, or a JSON object with only `duration_days` (90–730, default the predecessor's), `grace_hours` (0–720, default `APIKEY_ROTATION_GRACE_HOURS`), `name` (trimmed, 1–60, default the predecessor's). Invalid JSON, null, boolean, non-integer, unknown field → 400.
- Authorisation: keep `@first_party_only()` and `acting_user()`; add `apikey:rotate` to `superuser_actions` and to the packaged `api_keys_admin_access` policy; call `authorize_row("apikey:rotate", owner, not_found_on_deny=True)` before disclosing any state.
- One acquired connection, one transaction: `SELECT … FOR UPDATE` the predecessor; sample `clock_timestamp()` after the lock; refuse revoked, expired or already-succeeded keys with `409 apikey_not_rotatable`; insert the successor; set the predecessor's `expires_at = LEAST(expires_at, ts + grace)`, `updated_at`, and `revoked = TRUE` for zero grace; both writes must affect one row; roll back on any failure or cancellation.
- Map the `uq_api_keys_rotated_from` violation to 409, any other storage failure to a sanitized 503.
- Return `201` with `Cache-Control: no-store`, the successor's public fields including `rotated_from`, the one-time `api_key` and `previous_expires_at`.
- Tests appended to `tests/test_apikey_rotation.py`: `test_rotate_key`, `test_rotate_refusals`, `test_rotate_grace_zero_revokes`, live `test_rotate_concurrently`; update the two policy expectations.

**NOT in scope**: the migration (TASK-404), documentation (TASK-410), expiry notifications, editing a key outside rotation.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/apikeys.py` | MODIFY | Model field, rotate dispatch and transaction |
| `navigator_auth/abac/default_policies/auth_model_admin_access.yaml` | MODIFY | apikey:rotate action |
| `tests/test_apikey_rotation.py` | MODIFY | Rotation tests |
| `tests/unit/handlers/test_auth_model_policy_pack.py` | MODIFY | Expected actions |
| `tests/unit/handlers/test_apikey_handler_access.py` | MODIFY | Permissive policy actions |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `ef5383c` (branch `dev`). Use these imports and signatures verbatim. Verify anything
> not listed here before using it.

### Verified Imports
```python
from navigator_auth.conf import APIKEY_ROTATION_GRACE_HOURS      # created by TASK-401
from navigator_auth.handlers.apikeys import APIKey, APIKeyHandler  # verified: navigator_auth/handlers/apikeys.py:32, :65
from uuid import UUID, uuid4                                       # verified: navigator_auth/handlers/apikeys.py:6
from datetime import datetime, timedelta, timezone                 # verified: navigator_auth/handlers/apikeys.py:4
```

### Existing Signatures to Use
```python
# navigator_auth/handlers/apikeys.py
MIN_DURATION_DAYS: int = 90 ; DEFAULT_DURATION_DAYS: int = 180 ; MAX_DURATION_DAYS: int = 730     # lines 21-23
_COLUMNS = "device_id, user_id, name, issuer, created_at, updated_at, created_by, revoked, duration_days, expires_at"   # line 25
class APIKey(SafeModel):                                    # line 32 ; `expires_at: datetime = Column(required=False)` at line 46 ; __post_init__ builds token and api_key
class APIKeyHandler(OwnerOrSuperuserGuard, ModelHandler):   # line 65
    public_columns = frozenset(_COLUMNS.split(", "))        # line 73
    superuser_actions = frozenset({"apikey:read", "apikey:create", "apikey:revoke"})   # line 75
    def _device_id(self) -> Optional[UUID]:                 # line 77 — reads match_parameters(...).get("id"); 404 on a non-UUID
    async def _fetch(self, method: str, sql: str, *args: Any) -> Any:   # line 98 — acquires per statement; NOT usable inside the transaction
    async def put(self) -> web.Response:                    # line 121 — create (INSERT at 151-156, response at 177-178)
    async def post(self) -> web.Response:                   # line 181 — `return await self.put()`
    async def patch(self) -> web.Response:                  # line 235 — 405
# navigator_auth/handlers/guards.py
    async def acting_user(self) -> tuple[int, bool]:        # line 116
    async def authorize_row(self, action: str, owner_id: Optional[int], *, not_found_on_deny: bool = False, payload=None, creating: bool = False) -> bool:   # line 145
# route: router.add_view(r"/api/v1/api_keys/{id:.*}", APIKeyHandler, name="api_auth_apikeys_id")   # navigator_auth/handlers/__init__.py:51
# transaction idioms in this package: `async with conn.transaction():` (navigator_auth/vault/repair.py:149);
#   `await conn.transaction()` (navigator_auth/handlers/users/role.py:91) — read both before choosing
# navigator_auth/abac/default_policies/auth_model_admin_access.yaml:41-51  policy api_keys_admin_access, `actions:` at line 47
```

### Does NOT Exist
- ~~a rotate endpoint, `apikey:rotate` action, `rotated_from` on the model~~ — added here
- ~~a separate route for rotation~~ — the catch-all `{id:.*}` view dispatches it
- ~~per-key scopes~~ — out of scope
- ~~returning `token` or re-reading `api_key` later~~ — the secret is returned once, in the 201 only

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/handlers/apikeys.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/abac/default_policies/auth_model_admin_access.yaml",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_apikey_rotation.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/handlers/test_auth_model_policy_pack.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/handlers/test_apikey_handler_access.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/apikeys.py#APIKeyHandler",
    "sym:navigator_auth/handlers/apikeys.py#APIKey",
    "sym:navigator_auth/handlers/guards.py#OwnerOrSuperuserGuard.authorize_row"
  ]
}
```

---

## Implementation Notes

- How `@first_party_only()` reaches this view (class decorator or per method) is not visible in the excerpt: read the top of the class and `navigator_auth/decorators.py:465` and apply the same protection to the rotate path — an OAuth client, an API key or a resource credential must be refused even with a cookie.
- Missing and forbidden predecessors both return 404; only an authorised caller can learn that a key is not rotatable (409).
- The successor check is a fresh statement after the lock: `SELECT 1 FROM auth.api_keys WHERE rotated_from = $1`.
- A predecessor stays spent even when its successor is later revoked or expires.
- Never log the key; log `device_id` and the SQLSTATE only, as `_fetch` does.

---

## Implementation Blueprint

> Write each block to its path nearly verbatim, then complete every `# FILL IN:` marker. Never change
> a signature, class name or file path fixed here.

### Steps (in order)
1. Extend the model and `_COLUMNS` — *why*: the successor row and every response need `rotated_from`.
2. Add the action to handler and policy file, then fix the two tests that enumerate actions.
3. Dispatch in `post`.
4. Write `rotate`: validation, then the transaction.
5. Write the tests; the concurrent one needs two real connections.

### `navigator_auth/handlers/apikeys.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '^MAX_DURATION_DAYS: int = 730' navigator_auth/handlers/apikeys.py — line 23)
# AFTER — insert below `MAX_DURATION_DAYS: int = 730`
MAX_GRACE_HOURS: int = 720

# occurrences: 1 (verified: grep -c '^_COLUMNS = "device_id, user_id, name' navigator_auth/handlers/apikeys.py — line 25)
# REPLACE that line WITH
_COLUMNS = (
    "device_id, user_id, name, issuer, created_at, updated_at, created_by, revoked, duration_days, expires_at, "
    "rotated_from"
)

# occurrences: 1 (verified: grep -c '    expires_at: datetime = Column(required=False)' navigator_auth/handlers/apikeys.py — line 46)
# AFTER — insert below that line (inside `class APIKey`)
    rotated_from: Optional[UUID] = Column(required=False, default=None)

# occurrences: 1 (verified: grep -c 'superuser_actions = frozenset({"apikey:read", "apikey:create", "apikey:revoke"})' navigator_auth/handlers/apikeys.py — line 75)
# REPLACE that line WITH
    superuser_actions = frozenset({"apikey:read", "apikey:create", "apikey:revoke", "apikey:rotate"})

# occurrences: 1 (verified: grep -c '    async def post(self) -> web.Response:' navigator_auth/handlers/apikeys.py — line 181)
# REPLACE lines 181-183 (the whole `post` method) WITH
    async def post(self) -> web.Response:
        """Create a key, or rotate one when the path is ``{device_id}/rotate``."""
        raw = self.match_parameters(self.request).get("id") or ""
        if raw.endswith("/rotate"):
            # FILL IN: exactly one UUID segment before "/rotate", else 404 — bounded by test_rotate_refusals.
            return await self.rotate(UUID(raw[: -len("/rotate")]))
        return await self.put()

    async def rotate(self, device_id: UUID) -> web.Response:
        """Issue the successor of a live key and schedule the end of the old one."""
        caller, _ = await self.acting_user()
        # FILL IN: body validation (Scope item 3), then on ONE connection and ONE transaction:
        # lock, authorize_row, clock_timestamp(), refusals, successor insert, predecessor update,
        # commit; map errors (Scope items 5-6); 201 response with Cache-Control: no-store — bounded by AC6.
        raise NotImplementedError
```
**Why**: `_device_id()` would 404 on `<uuid>/rotate`, so `post` inspects the raw segment first. Everything that is a decision (validation order, SQL, error mapping) is bounded by the spec rules listed in Scope.

### `navigator_auth/abac/default_policies/auth_model_admin_access.yaml` (MODIFY)
```yaml
# occurrences: 1 (verified: grep -c '    actions: \["apikey:read", "apikey:create", "apikey:revoke"\]' navigator_auth/abac/default_policies/auth_model_admin_access.yaml — line 47)
# REPLACE that line WITH
    actions: ["apikey:read", "apikey:create", "apikey:revoke", "apikey:rotate"]
# FILL IN: update the description at lines 43-45 to mention rotation.
```
**Why**: The handler and the policy enumerate admin actions separately; without both, a superuser cannot rotate another user's key.

### `tests/unit/handlers/test_auth_model_policy_pack.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '    "api_keys_admin_access": {' tests/unit/handlers/test_auth_model_policy_pack.py — line 38)
# AFTER — inside that set (lines 39-41), add after `        "apikey:revoke",`
        "apikey:rotate",
```
**Why**: The pack test pins the exact action set.

### `tests/unit/handlers/test_apikey_handler_access.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'actions=\["apikey:read", "apikey:create", "apikey:revoke"\],' tests/unit/handlers/test_apikey_handler_access.py — line 76)
# REPLACE that line WITH
        actions=["apikey:read", "apikey:create", "apikey:revoke", "apikey:rotate"],
```
**Why**: The permissive test PDP must grant the new action for cross-owner rotation tests.

### FILL IN checklist
- [ ] path parsing in `post`
- [ ] `rotate` body
- [ ] policy description
- [ ] rotation tests in `tests/test_apikey_rotation.py` (append; do not rewrite the migration tests)

---

## Acceptance Criteria

- [ ] Owner rotation with no body returns 201 with a new `device_id`, a new `api_key`, `rotated_from` = predecessor and `previous_expires_at`; `Cache-Control: no-store` is set.
- [ ] The predecessor's end is never later than its original expiry; zero grace revokes it at once.
- [ ] A second rotation of the same predecessor, a revoked or an expired predecessor → `409 apikey_not_rotatable`; the successor can itself be rotated.
- [ ] Two concurrent rotations on separate connections give one 201 and one 409; a failure of the second write rolls back the first.
- [ ] Another user's key → 404 for a non-admin; a superuser with the policy succeeds; a custom policy denial is honoured.
- [ ] Invalid body or URL → 400 / 404 as specified; API keys, OAuth clients and resource credentials cannot rotate.
- [ ] No response, log or error contains `token` or a key other than the one-time `api_key`.
- [ ] `tests/unit/handlers/test_apikey_handler_access.py` and `test_auth_model_policy_pack.py` pass.
- [ ] `ruff check` passes on every Python file this task touches.

---

## Validation Commands

- `pytest tests/test_apikey_rotation.py -q`
- `pytest tests/unit/handlers/test_apikey_handler_access.py -q`
- `pytest tests/unit/handlers/test_auth_model_policy_pack.py -q`
- `pytest tests/test_apikey_authorization.py -q`

---

## Test Specification

```python
# tests/test_apikey_rotation.py (append)
# Handler fixtures: reuse the shapes of tests/unit/handlers/test_apikey_handler_access.py (FakePDP,
# _permissive_pdp at lines 60-80) — read that file first.
import pytest

@pytest.mark.asyncio
async def test_rotate_grace_zero_revokes():
    ...  # FILL IN: grace_hours=0 -> predecessor revoked immediately, successor live

# FILL IN: test_rotate_key (defaults, bounds, grace capped at original expiry, successor rotatable),
# test_rotate_refusals (body/URL, owner probe, policy denial, admin success, credentials, 409 cases),
# test_rotate_concurrently (live: two connections, one 201 + one 409, rollback, expiry while waiting)
```

---

## Agent Instructions

1. Work in the FEAT-144 feature worktree
   (`parrot sdd worktree ensure --slug entra-resource-bearer-apikey-rotation --feature-id FEAT-144`), never on `dev`.
2. Read the spec section named in Context. Check every `Depends-on` task is `done` in
   `sdd/tasks/index/entra-resource-bearer-apikey-rotation.json`.
3. Re-verify the Codebase Contract before writing code; if something moved, fix the contract first.
4. Implement from the blueprint, complete every `FILL IN`, run the Validation Commands.
5. Stage only the files this task lists. Close with
   `parrot sdd task close TASK-405 entra-resource-bearer-apikey-rotation verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-405
- Feature: entra-resource-bearer-apikey-rotation
- Implementation SHA: 96806f6e21be52f733a4a4f814c2bbbf76e7f5e8
- Closed at (UTC): 2026-12-28T16:35:19+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_apikey_rotation.py::test_rotate_concurrently; tests/test_apikey_rotation.py::test_resource_migrations_010_live :: command=pytest tests/test_apikey_rotation.py -q :: prerequisite=NAVAUTH_MIGRATIONS_TEST_DSN |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 247s · Tokens: n/a |
