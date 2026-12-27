# TASK-348: API key management endpoint with owner-or-superuser guard

**Feature**: FEAT-138 — Disallow authentication using API keys
**Spec**: `sdd/specs/disallow-auth-using-apikeys.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-342, TASK-345
**Assigned-to**: unassigned

---

## Context

Implements spec §3 Module 5. Keys have had no creation or revocation endpoint. Users manage keys of their own `user_id`; superusers those of anyone; a revocation counts from the next request because every request reads the row.

---

## Scope

**Ladder**: R7 · reuses `OwnerOrSuperuserGuard.authorize_row` (`navigator_auth/handlers/guards.py:144`) and the shape of `PartnerKeyHandler` (`navigator_auth/handlers/partners.py:33`) · est. 195 LOC

- Create `navigator_auth/handlers/apikeys.py` with `APIKey` and `APIKeyHandler`.
- Register the two routes and the required policy.
- Write `tests/unit/handlers/test_apikey_handler_access.py`; extend `tests/test_pdp_required_policies.py`.

**NOT in scope**: editing or rotating a key, hard deletes, opening this endpoint to API keys.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/apikeys.py` | CREATE | model and handler |
| `navigator_auth/handlers/__init__.py` | MODIFY | routes and policy |
| `tests/unit/handlers/test_apikey_handler_access.py` | CREATE | access tests |
| `tests/test_pdp_required_policies.py` | MODIFY | declared policy |

---

## Codebase Contract (Anti-Hallucination)

Verified against efdf383. Re-check an anchor with `grep -c` before using it.

### Verified Imports
```python
from asyncdb.models import Model, Column  # verified: navigator_auth/handlers/partners.py:6
from ..conf import AUTH_DEFAULT_ISSUER, AUTH_TOKEN_SECRET  # verified: navigator_auth/models.py:16 import block
from ..libs.cipher import Cipher  # verified: navigator_auth/models.py:14
from ..libs.json import json_encoder  # verified: navigator_auth/models.py:15
from .guards import OwnerOrSuperuserGuard  # verified: navigator_auth/handlers/partners.py:10
from .model import ModelHandler  # verified: navigator_auth/handlers/partners.py:9
from .redaction import redact_rows, redact_schema  # verified: navigator_auth/handlers/partners.py:11
```

### Existing Signatures to Use
```python
# navigator_auth/handlers/guards.py
async def acting_user(self) -> tuple[int, bool]:  # line 115 — 401 without a session
async def authorize_row(self, action, owner_id, *, not_found_on_deny=False, payload=None, creating=False) -> bool:  # line 144
#   never pass payload= here: with it an owner needs writable_by_owner columns and has no create path
# navigator_auth/handlers/model.py
async def head(self):  # line 106 — X-Columns lists every column
# navigator.views.BaseView: json_data(), json_response(response, status=...), match_parameters(request),
#   query_parameters(request=...), error(response=..., status=...) — error() RAISES
# asyncdb pg driver: fetch_one / fetch_all (None when empty) / fetchval — all raise on a database error
```

### Does NOT Exist
- ~~`self.error(..., status=405)`~~ — `error()` turns an unknown status into 400; raise `web.HTTPMethodNotAllowed`
- ~~`conn.execute` raising on failure~~ — it does not; use `fetch_one` with `RETURNING`
- ~~`models.UserDevices` for this table~~ — it maps `auth.user_devices`
- ~~`device_id` filled by `db_default` before the insert~~ — generate it with `uuid4()`, the key encodes it

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/handlers/apikeys.py",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/handlers/__init__.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/handlers/test_apikey_handler_access.py",
      "action": "CREATE"
    },
    {
      "path": "tests/test_pdp_required_policies.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/__init__.py#setup_handlers"
  ]
}
```

---

## Implementation Notes

- Async only; `self.logger`; Google-style docstrings; type hints.
- Run each test file on its own with a timeout: the suite hangs in one process. `--timeout` is not available (no pytest-timeout).
- Tests that mint JWTs patch `idp.SECRET_KEY`: the local `env/.env` has a 6-byte secret.

---

## Implementation Blueprint

Write each block to its path, then complete every `FILL IN` marker. Signatures, names and paths are fixed.

### Steps (in order)
1. Write the model and the handler.
2. Register the routes and the policy.
3. Write the tests with a fake connection.

### `navigator_auth/handlers/apikeys.py` (CREATE)
```python
"""API key management (FEAT-138): users manage their own keys, superusers any key."""

import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from uuid import UUID, uuid4

from aiohttp import web
from asyncdb.models import Column, Model

from ..conf import AUTH_DEFAULT_ISSUER, AUTH_TOKEN_SECRET
from ..libs.cipher import Cipher
from ..libs.json import json_encoder
from .guards import OwnerOrSuperuserGuard
from .model import ModelHandler
from .redaction import redact_rows, redact_schema

MIN_DURATION_DAYS: int = 90
DEFAULT_DURATION_DAYS: int = 180
MAX_DURATION_DAYS: int = 730

_COLUMNS = (
    "device_id, user_id, name, issuer, created_at, updated_at, created_by, revoked, duration_days, expires_at"
)


class APIKey(Model):
    """Row of ``auth.api_keys``; fills ``api_key`` and a non-JWT placeholder in ``token``."""

    device_id: UUID = Column(required=True, primary_key=True, db_default="auto")
    user_id: int = Column(required=True)
    name: str = Column(required=True)
    issuer: str = Column(required=False)
    token: str = Column(required=False, repr=False)
    api_key: str = Column(required=False, repr=False)
    created_at: datetime = Column(required=False)
    updated_at: datetime = Column(required=False)
    created_by: str = Column(required=False)
    revoked: bool = Column(required=False, default=False)
    duration_days: int = Column(required=False, default=DEFAULT_DURATION_DAYS)
    expires_at: datetime = Column(required=False)

    def __post_init__(self) -> None:
        super().__post_init__()
        self.issuer = self.issuer or AUTH_DEFAULT_ISSUER
        if not self.token:
            self.token = f"disabled:{secrets.token_urlsafe(32)}"
        if not self.api_key:
            data = {"user_id": self.user_id, "device_id": str(self.device_id)}
            self.api_key = Cipher(AUTH_TOKEN_SECRET, type="AES").encode(json_encoder(data))

    class Meta:
        name = "api_keys"
        schema = "auth"
        strict = True
        connection = None
```
**Why**: `token` is `NOT NULL` in the table but must not be a credential any more. A new `Cipher` per key gives each key its own IV.

### `navigator_auth/handlers/apikeys.py` (CREATE)
```python
# (continues the same file)
class APIKeyHandler(OwnerOrSuperuserGuard, ModelHandler):
    """CRUD over ``auth.api_keys``. Not marked for API keys: a key cannot manage keys."""

    model: Any = APIKey
    name: str = "API Key"
    pk: list[str] = ["device_id"]
    owner_column: Optional[str] = "user_id"
    credential_columns = frozenset({"api_key", "token"})
    public_columns = frozenset(_COLUMNS.split(", "))
    policy_name: str = "api_keys_admin_access"
    superuser_actions = frozenset({"apikey:read", "apikey:create", "apikey:revoke"})

    def _device_id(self) -> Optional[UUID]:
        """The key id of the URL, None on the collection route; 404 when it is not a UUID."""
        value = self.match_parameters(self.request).get("id")
        if not value:
            return None
        try:
            return UUID(value)
        except ValueError:
            self.error(response={"error": "Not Found"}, status=404)

    def _integer(self, value: Any, field: str) -> int:
        """Return a JSON integer (or a digit string), else 400. A boolean is not an integer."""
        if isinstance(value, bool) or not str(value).isdecimal():
            self.error(response={"error": f"{field} must be a positive integer"}, status=400)
        return int(value)

    async def _fetch(self, method: str, sql: str, *args: Any) -> Any:
        """Run one statement; a database error answers 503 without its text."""
        try:
            async with await self.request.app["authdb"].acquire() as conn:
                return await getattr(conn, method)(sql, *args)
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"API keys: database error: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="API key store unavailable") from err

    async def _load(self, device_id: UUID) -> Optional[dict]:
        """The public columns of one key."""
        row = await self._fetch("fetch_one", f"SELECT {_COLUMNS} FROM auth.api_keys WHERE device_id = $1", device_id)
        return dict(row) if row else None

    async def put(self) -> web.Response:
        """Create a key. Answers 201 with ``api_key``, the only time it is returned."""
        caller, _ = await self.acting_user()
        body = await self.json_data()
        # FILL IN: 400 unless body is a dict, its keys are within {"name", "duration_days", "user_id"} and name is a
        # non-empty string of at most 60 characters (column width) — bounded by spec §3 M5 put()
        user_id = self._integer(body.get("user_id", caller), "user_id")
        await self.authorize_row("apikey:create", user_id)
        days = body.get("duration_days", DEFAULT_DURATION_DAYS)
        if type(days) is not int or not MIN_DURATION_DAYS <= days <= MAX_DURATION_DAYS:
            self.error(
                response={"error": f"duration_days must be between {MIN_DURATION_DAYS} and {MAX_DURATION_DAYS}"},
                status=400,
            )
        now = datetime.now(timezone.utc)
        key = APIKey(
            device_id=uuid4(), user_id=user_id, name=body["name"].strip(), created_at=now, updated_at=now,
            created_by=str(caller), duration_days=days, expires_at=now + timedelta(days=days),
        )
        # FILL IN: INSERT INTO auth.api_keys (all twelve columns) VALUES ($1..$12) RETURNING <_COLUMNS> through
        # self._fetch("fetch_one", ...); no row -> 503 — bounded by AC 10
        return self.json_response({**redact_rows(dict(row), self.public_columns), "api_key": key.api_key}, status=201)

    async def post(self) -> web.Response:
        """Same as :meth:`put`."""
        return await self.put()
```
**Why**: `authorize_row` runs before the duration check so a refused caller learns nothing from validation. Its owner branch covers the caller's own id; any other id needs a superuser and the policy (AC 10, AC 11).

### `navigator_auth/handlers/apikeys.py` (CREATE)
```python
# (continues class APIKeyHandler)
    async def get(self) -> web.Response:
        """List the caller's keys (or ``?user_id=`` for a superuser), or read one by id."""
        caller, _ = await self.acting_user()
        if self.match_parameters(self.request).get("meta") == ":meta":
            return self.json_response(redact_schema(self.model.schema(as_dict=True), self.credential_columns))
        if device_id := self._device_id():
            row = await self._load(device_id)
            await self.authorize_row("apikey:read", row and row["user_id"], not_found_on_deny=True)
            if row is None:
                self.error(response={"error": "Not Found"}, status=404)
            return self.json_response(redact_rows(row, self.public_columns))
        owner = self._integer(self.query_parameters(request=self.request).get("user_id", caller), "user_id")
        await self.authorize_row("apikey:read", owner)
        # FILL IN: fetch_all "SELECT <_COLUMNS> ... WHERE user_id = $1 ORDER BY created_at DESC"; an empty result
        # answers 200 with [] — bounded by AC 11, AC 14

    async def head(self) -> web.Response:
        """Same guard as a read of the caller's keys; credential columns are not listed."""
        caller, _ = await self.acting_user()
        await self.authorize_row("apikey:read", caller)
        response = await super().head()
        schema = redact_schema(self.model.schema(as_dict=True), self.credential_columns)
        response.headers["X-Columns"] = f"{list(schema['properties'])!r}"
        return response

    async def delete(self) -> web.Response:
        """Revoke a key; the row is kept. The next request with it answers 401."""
        await self.acting_user()
        device_id = self._device_id()
        row = await self._load(device_id) if device_id else None
        await self.authorize_row("apikey:revoke", row and row["user_id"], not_found_on_deny=True)
        # FILL IN: UPDATE auth.api_keys SET revoked = TRUE, updated_at = now() WHERE device_id = $1 AND user_id = $2
        # RETURNING <_COLUMNS> through fetch_one; no row -> 404; 200 with the redacted row — bounded by AC 13

    async def patch(self) -> web.Response:
        """A key is not editable."""
        raise web.HTTPMethodNotAllowed("PATCH", ["GET", "HEAD", "PUT", "POST", "DELETE"])
```
**Why**: A missing row and a foreign row both answer 404, so ids cannot be probed. Never issue a SQL `DELETE`: old device JWTs are refused only while their row exists (spec §7).

### `navigator_auth/handlers/__init__.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'from .partners import PartnerKeyHandler' navigator_auth/handlers/__init__.py)
# AFTER — insert below `from .partners import PartnerKeyHandler` (line 17)
from .apikeys import APIKeyHandler

# occurrences: 1 — AFTER `router.add_view(r"/api/v1/partner/tokens{meta:\:?.*}", PartnerKeyHandler, name="api_auth_partnerkey")` (line 48)
    # API keys: users manage their own, superusers any
    router.add_view(r"/api/v1/api_keys/{id:.*}", APIKeyHandler, name="api_auth_apikeys_id")
    router.add_view(r"/api/v1/api_keys{meta:\:?.*}", APIKeyHandler, name="api_auth_apikeys")

# occurrences: 1 — AFTER `        ("/api/v1/partner/tokens", PartnerKeyHandler),` (line 78)
        ("/api/v1/api_keys", APIKeyHandler),
```
**Why**: `require_policy` makes startup warn when the pack is not loaded.

### `tests/test_pdp_required_policies.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '"partner_keys_admin_access",' tests/test_pdp_required_policies.py)
# AFTER — insert below `        "partner_keys_admin_access",` (line 81)
        "api_keys_admin_access",
```
**Why**: Keeps the declared set complete.

### `tests/unit/handlers/test_apikey_handler_access.py` (CREATE)
```python
"""APIKeyHandler: owners manage their keys, superusers any key (FEAT-138)."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from datamodel.parsers.json import JSONContent

from navigator_auth.abac.policies import Policy, PolicyEffect
from navigator_auth.handlers import apikeys
from navigator_auth.handlers.apikeys import APIKeyHandler

pytestmark = pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning")

# FILL IN: FakeSession, _session, _patch_sessions, FakePDP and _permissive_pdp as in
# tests/unit/handlers/test_partner_key_handler_access.py:36-104, with POLICY = "api_keys_admin_access"; a fake
# authdb recording (method, sql, args); patch apikeys.AUTH_TOKEN_SECRET with a 32-character value.

# FILL IN one test per name — bounded by AC 10-14:
#   test_create_key_for_self, test_create_key_for_other_user_denied, test_superuser_creates_key_for_other_user
#   test_duration_out_of_range_rejected (89, 731, 0, -1, "180", True -> 400; 90, 730 accepted)
#   test_created_key_has_no_jwt, test_unknown_body_key_rejected
#   test_read_never_returns_credentials (list, one, :meta, head)
#   test_revoke_own_and_foreign_key, test_patch_not_allowed
#   test_handler_is_closed_to_api_keys (getattr(APIKeyHandler, "__allow_apikeys__", False) is False)
```
**Why**: Drive the verbs directly, as the partner tests do.

### FILL IN checklist
- [ ] `apikeys.py` — 400 unless body is a dict, its keys are within {"name", "duration_days", "user_id"} and name is a
- [ ] `apikeys.py` — INSERT INTO auth.api_keys (all twelve columns) VALUES ($1..$12) RETURNING <_COLUMNS> through
- [ ] `apikeys.py` — fetch_all "SELECT <_COLUMNS> ... WHERE user_id = $1 ORDER BY created_at DESC"; an empty result
- [ ] `apikeys.py` — UPDATE auth.api_keys SET revoked = TRUE, updated_at = now() WHERE device_id = $1 AND user_id = $2
- [ ] `test_apikey_handler_access.py` — FakeSession, _session, _patch_sessions, FakePDP and _permissive_pdp as in
- [ ] `test_apikey_handler_access.py` — one test per name — bounded by AC 10-14:

---

## Acceptance Criteria

- [ ] Create, list and revoke follow AC 10–AC 14.
- [ ] `api_key` appears only in the 201 response; `token` never.
- [ ] A database error answers 503 without its text.
- [ ] The Validation Commands pass; `ruff check` reports nothing new on the changed Python files.
- [ ] No public symbol, file or dependency beyond the spec's Interface Skeletons and Edit Sites.

---

## Validation Commands

- `pytest tests/unit/handlers/test_apikey_handler_access.py -q`
- `pytest tests/test_pdp_required_policies.py -q`

---

## Test Specification

The scaffolds for `tests/unit/handlers/test_apikey_handler_access.py`, `tests/test_pdp_required_policies.py` are in the blueprint above; test names come from spec §4.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug disallow-auth-using-apikeys --feature-id FEAT-138`).
2. Read the spec; check that every `Depends-on` task is `"done"` in `sdd/tasks/index/disallow-auth-using-apikeys.json`.
3. Verify the Codebase Contract before writing code; correct it first if an anchor moved.
4. Set the task `"in-progress"` in the index and commit only that file.
5. Implement from the blueprint, run the Validation Commands, commit only the files listed above.
6. Close with `parrot sdd task close TASK-348 disallow-auth-using-apikeys verified`, fill in the Completion Note, commit the SDD state.

---

## Completion Note


- Task: TASK-348
- Feature: disallow-auth-using-apikeys
- Implementation SHA: a493b612158ed7ee1cb4404bbda9254b7ab24118
- Closed at (UTC): 2026-12-26T18:27:58+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 475s · Tokens: n/a |
