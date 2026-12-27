# TASK-305: ClientManager handler

**Feature**: FEAT-133 — Shared tenant clients handler and method-aware exclusions
**Spec**: `sdd/specs/tenant-clients-manager.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-303, TASK-304
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 3: public collection reads, superuser writes, no deletion.

---

## Scope

**Ladder**: R7 · reuses `OwnerOrSuperuserGuard` (`navigator_auth/handlers/guards.py:39`), `GuardedModelViewHooks` (`navigator_auth/handlers/guard_hooks.py:18`), `redact_rows` (`navigator_auth/handlers/redaction.py:88`) · est. 130 LOC

- Implement `ClientManager` in `navigator_auth/handlers/clients.py` as the spec skeleton fixes it.
- Extend `tests/unit/handlers/test_client_manager.py` with the handler tests.

**NOT in scope**: registering it in `setup_handlers` (AC12); the policy file; end-to-end tests; new hooks in the guard classes.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/clients.py` | CREATE | `ClientManager` |
| `tests/unit/handlers/test_client_manager.py` | MODIFY | Handler tests |

---

## Codebase Contract (Anti-Hallucination)

Verified against `e797f01`.

### Verified Imports
```python
from navigator.applications.base import BaseApplication                # installed navigator-api, views/abstract.py:24
from navigator.views.model import NotSet                               # verified: navigator_auth/handlers/users/user.py:4
from navigator_auth.abac.required_policies import require_policy       # verified: navigator_auth/abac/required_policies.py:19
from navigator_auth.handlers.guard_hooks import GuardedModelViewHooks  # verified: navigator_auth/handlers/guard_hooks.py:18
from navigator_auth.handlers.guards import OwnerOrSuperuserGuard       # verified: navigator_auth/handlers/guards.py:39
from navigator_auth.handlers.handler import ModelHandler               # verified: navigator_auth/handlers/handler.py:4
from navigator_auth.handlers.redaction import redact_rows              # verified: navigator_auth/handlers/redaction.py:88
from navigator_auth.exclusions import exclude_methods                  # created by TASK-303
from navigator_auth.models import TenantClient                         # created by TASK-304
from navigator_auth.conf import AUTH_TENANT_CLIENT_MODEL               # created by TASK-304
```

### Existing Signatures to Use
```python
# navigator_auth/handlers/guards.py
async def acting_user(self) -> tuple[int, bool]:              # line 115; raises 401 without a session
# navigator_auth/handlers/guard_hooks.py
async def _pre_get(self, *args, **kwargs) -> bool:            # line 60; superuser rule when owner_column is None
async def _pre_put / _pre_post / _pre_patch                   # lines 127, 133, 149; authorize the raw payload keys
# navigator_auth/handlers/redaction.py
def redact_rows(rows, public_columns, fields=None) -> Any:    # line 88; keeps the list or scalar shape, None stays None
# navigator-api ModelView, 3.2.2 and 4.0.1
def configure(cls, app=None, path=None, **kwargs)             # routes {path}/{id:.*} and {path}{meta:(:.*)?}
def get_args(self) -> dict                                    # match_info values: "id" or "meta"
def get_parameters(self)                                      # returns [args, meta, qp, fields]
def error(self, response=..., status=...)                     # raises the matching web.HTTPException
```

### Does NOT Exist
- ~~`navigator_auth/handlers/clients.py`~~ — created here. `handlers/client_access.py` is the OAuth2 access gate, unrelated.
- ~~Projection of write responses in `ModelView`~~ — `_put_response`, `_post_response` and `_patch_response` serialize the whole row.
- ~~A `fields` argument in `_patch_response`~~ — it takes only `result` and `status`.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/handlers/clients.py",
      "action": "CREATE"
    },
    {
      "path": "tests/unit/handlers/test_client_manager.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

- Validate in `get_parameters`: `get`, `put`, `post` and `patch` all call it before touching the model. The values come from anonymous callers, so nothing unvalidated may pass.
- Use `re.fullmatch`, not `re.match` with `$`, which accepts a trailing newline.
- Do not read the session in the collection `GET`: an excluded request may or may not carry one.

---

## Implementation Blueprint

### Steps (in order)
1. Write the class attributes and `configure` — *why*: the exclusion must exist whenever the route does.
2. Write input validation, then projection — *why*: they are the two public boundaries.
3. Extend the tests.

### `navigator_auth/handlers/clients.py` (CREATE)
```python
"""Tenant clients: public collection reads, superuser writes (FEAT-133)."""

import re
from typing import Any, Optional

from aiohttp import hdrs, web
from navigator.applications.base import BaseApplication
from navigator.views.model import NotSet

from ..abac.required_policies import require_policy
from ..conf import AUTH_TENANT_CLIENT_MODEL
from ..exclusions import exclude_methods
from ..models import TenantClient
from .guard_hooks import GuardedModelViewHooks
from .guards import OwnerOrSuperuserGuard
from .handler import ModelHandler
from .redaction import redact_rows

_FILTER_VALUE = re.compile(r"[A-Za-z0-9._-]{1,254}")
_CLIENT_ID = re.compile(r"[0-9]+")


class ClientManager(OwnerOrSuperuserGuard, GuardedModelViewHooks, ModelHandler):
    # FILL IN: class docstring and the attributes, copied verbatim from the spec §3 Module 3 skeleton

    @classmethod
    def configure(cls, app: Any = None, path: str = "/api/v1/clients", **kwargs) -> None:
        """Register the routes, the public collection GET and the required policy."""
        super().configure(app, path, **kwargs)
        webapp = app.get_app() if isinstance(app, BaseApplication) else app
        if webapp is None:
            return
        exclude_methods(webapp, path, (hdrs.METH_GET,))
        require_policy(webapp, cls.policy_name, path)

    def get_parameters(self) -> list:
        """Return ``[args, meta, qp, fields]`` holding only validated input."""
        args, meta, qp, fields = super().get_parameters()
        # FILL IN: drop an empty "id" from args; a non-empty one must fullmatch _CLIENT_ID, else
        # self.error(response={"error": "Invalid primary key"}, status=400) — bounded by AC7
        # FILL IN: keep only public_filters in qp; each value must fullmatch _FILTER_VALUE, else
        # self.error(response={"error": "Invalid filter"}, status=400) — bounded by AC7
        return [args, meta, qp, fields]

    async def _pre_get(self, *args, **kwargs) -> bool:
        """Collection: public. By id: any authenticated user. ``:meta``: superuser rule."""
        params = self.get_args()
        if params.get("meta"):
            return await super()._pre_get(*args, **kwargs)
        if params.get("id"):
            await self.acting_user()
        return True

    async def _model_response(
        self, response: Any, fields: Optional[list] = None, headers: Optional[dict] = None, status: int = 200
    ) -> web.Response:
        """Serialize only public columns, intersected with ``fields``."""
        if not response:
            return await super()._model_response(response, fields=fields, headers=headers, status=status)
        return self.json_response(redact_rows(response, self.public_columns, fields), headers=headers, status=status)

    # FILL IN: _put_response, _post_response, _patch_response — each calls super() with
    # redact_rows(result, self.public_columns); signatures as in the spec — bounded by AC6

    async def _patch_created_by(self, value: Any, column: Any, **kwargs) -> Any:
        """An update never changes the creator."""
        raise NotSet()

    async def delete(self) -> web.Response:
        """Clients are never deleted through this endpoint."""
        raise web.HTTPMethodNotAllowed(
            hdrs.METH_DELETE, [hdrs.METH_GET, hdrs.METH_HEAD, hdrs.METH_POST, hdrs.METH_PUT, hdrs.METH_PATCH]
        )
```
**Why this shape**: `_model_response` does not call the base for rows because the two navigator-api versions project differently. `configure` keeps the call applications already make. Do not add `client:delete` to `superuser_actions`.

### `tests/unit/handlers/test_client_manager.py` (MODIFY)
```python
# AFTER — append at the end of the file created by TASK-304
class TestClientManager:
    """FILL IN: the cases of the Test Specification — bounded by AC5–AC12."""
```

### FILL IN checklist
- [ ] `clients.py::ClientManager` — docstring and attributes; bounded by the spec skeleton
- [ ] `clients.py::get_parameters` — id and filter validation; bounded by AC7
- [ ] `clients.py` — three write responses; bounded by AC6
- [ ] `test_client_manager.py::TestClientManager` — test bodies; bounded by AC5–AC12

---

## Acceptance Criteria

- [ ] Only public columns are serialized, for rows as models and as dicts, in reads and writes (AC5, AC6).
- [ ] Unknown filters are ignored; an invalid filter value or id answers 400 before any model call, for `GET`, `POST` and `PATCH` (AC7).
- [ ] `client_id`, `client_secret` and OAuth2 columns in a payload answer 403 (AC9).
- [ ] `PATCH` does not change `created_by`; `DELETE` answers 405 (AC10).
- [ ] `configure` adds the `GET` exclusion and declares the policy; `setup_handlers` does neither (AC12, AC13).
- [ ] The Validation Commands pass.

---

## Validation Commands

- `pytest tests/unit/handlers/test_client_manager.py -q`
- `pytest tests/unit/handlers/test_guard_model_view_hooks.py -q`

---

## Test Specification

```python
# in class TestClientManager
def test_configuration(self): ...               # configure() on a bare web.Application: exclusion {GET} and required policy
async def test_public_projection(self): ...     # model and dict rows; ?fields=client_secret; PUT, POST and PATCH responses
async def test_filters_and_id_validated(self): ...  # quotes, spaces, newline suffix, non-ASCII digits, "1/branding" -> 400
async def test_write_envelope(self): ...        # privileged and OAuth2 columns -> 403
async def test_delete_not_allowed(self): ...    # 405
```

Build bare instances as `tests/unit/handlers/test_group_handlers_access.py` does (`object.__new__` plus stubs). No test opens a database connection.

---

## Agent Instructions

1. Work in the feature worktree (`parrot sdd worktree ensure --slug tenant-clients-manager --feature-id FEAT-133`), never on `dev`.
2. Read the spec, and check that every `Depends-on` task is `"done"` in `sdd/tasks/index/tenant-clients-manager.json`.
3. Verify the Codebase Contract before writing code. If something moved, update the contract first.
4. Implement from the blueprint and complete every `FILL IN`. Never change a signature or a path it fixes.
5. Run the Validation Commands with `.venv` active. Do not run the whole suite: it hangs.
6. Commit only the files this task lists, then close with `parrot sdd task close TASK-305 tenant-clients-manager verified`.
7. Fill in the Completion Note and commit the staged SDD state.

---

## Completion Note


- Task: TASK-305
- Feature: tenant-clients-manager
- Implementation SHA: 07188fceb3e1d40ebc8ab15d41af34d5998e7946
- Closed at (UTC): 2026-12-24T05:08:47+00:00
- Fix commits: 28dd3453a4b694c938438bd8dcb89d8d77438f2e

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| feedback | coder-feedback:1aafa7c14a03cd747111b8c9 (test_write_envelope added; verified 136 passed) |
| seat_summary | Seat: kimi · Backend: nova · Model: moonshotai.kimi-k2.5 · Attempts: 1 · Duration: 209.3s · Tokens: 1528454 in / 8245 out |
