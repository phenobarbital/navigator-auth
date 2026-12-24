# TASK-307: End-to-end tests of the clients endpoint

**Feature**: FEAT-133 — Shared tenant clients handler and method-aware exclusions
**Spec**: `sdd/specs/tenant-clients-manager.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-305, TASK-306
**Assigned-to**: unassigned

---

## Context

Spec §4 Integration Tests. The behaviour depends on the auth middleware, the ABAC middleware and the guard together; unit tests cannot show it.

---

## Scope

**Ladder**: R7 (tests of Module 3) · reuses the shipped policy pack and the real middlewares · est. 0 LOC of production code

- Create `tests/test_clients_endpoint.py` covering the whole §2 Behaviour table over HTTP.
- Cover a sessionless authorization backend and an application that still excludes the whole path.

**NOT in scope**: changing production code. If a case fails because of it, stop and report.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/test_clients_endpoint.py` | CREATE | Integration tests |

---

## Codebase Contract (Anti-Hallucination)

Verified against `e797f01`.

### Verified Imports
```python
from aiohttp.test_utils import TestClient, TestServer
from navigator_auth.auth import AuthHandler                       # verified: tests/unit/test_exclude_list_mutations.py:10
from navigator_auth.abac.middleware import abac_middleware        # verified: tests/test_abac_middleware_order.py:15
from navigator_auth.abac.pdp import PDP                           # verified: tests/test_abac_middleware_order.py:16
from navigator_auth.conf import AUTH_EXCLUDE_LIST_KEY, AUTH_SESSION_OBJECT  # verified: navigator_auth/decorators.py:11
from navigator_auth.handlers.clients import ClientManager         # created by TASK-305
from navigator_auth.models import TenantClient                    # created by TASK-304
```

### Existing Signatures to Use
```python
# navigator_auth/auth.py
async def auth_middleware(self, request, handler)      # line 1853; an excluded request is still authenticated when it has a valid bearer token
self._authz_backends                                   # each has: async check_authorization(request) -> bool (line 1719)
# navigator_auth/abac/middleware.py:57
await request.app["security"].authorize(request=request)
# navigator (installed) views/abstract.py
class ConnectionHandler                                # created in AbstractModel.configure(); patch it there before calling configure()
```

### Does NOT Exist
- ~~A shared fixture that builds an authenticated app~~ — build it in this file.
- ~~`pytest --timeout`~~ — the plugin is not installed.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/test_clients_endpoint.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

- Patch `get_session` where it is used: `navigator_auth.auth`, `navigator_auth.handlers.guards`, `navigator_auth.abac.guardian` and `navigator.views.abstract`.
- Stub `TenantClient` `all`, `filter`, `get`, `insert`, `update` and `updating` with `monkeypatch`, recording every call. A refused request must leave the record empty.
- Load the PDP from the real YAML pack plus a test policy that grants `uri:*` on the route, so that a 403 proves the guard and not the middleware.

---

## Implementation Blueprint

### Steps (in order)
1. Build the application fixture — *why*: every test shares it.
2. Write the behaviour table as one parametrized test — *why*: it mirrors the spec row by row.
3. Add the remaining cases.

### `tests/test_clients_endpoint.py` (CREATE)
```python
"""ClientManager behind the real authentication and ABAC middlewares."""

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from navigator_auth.conf import AUTH_EXCLUDE_LIST_KEY
from navigator_auth.handlers.clients import ClientManager
from navigator_auth.models import TenantClient

CLIENTS = "/api/v1/clients"
SECRET = "top-secret"
WRITE = {"client_name": "Acme", "subdomain_prefix": "acme"}


@pytest.fixture
def make_app(monkeypatch):
    """Return a factory: make_app(pdp=True, excluded=False, sessionless=False) -> (app, calls)."""
    # FILL IN: middlewares, sessions, PDP and model stubs — bounded by Implementation Notes


BEHAVIOUR = [
    # method, path, anonymous, authenticated, superuser
    ("GET", CLIENTS, 200, 200, 200),
    ("GET", f"{CLIENTS}/1", 401, 200, 200),
    ("PUT", CLIENTS, 401, 403, 201),
    ("PATCH", f"{CLIENTS}/1", 401, 403, 202),
    ("POST", f"{CLIENTS}/1", 401, 403, 202),
    ("DELETE", f"{CLIENTS}/1", 401, 405, 405),
]
# FILL IN: test bodies — bounded by the Test Specification and AC5–AC11
```
**Why this shape**: the expected codes come from the spec. If one differs, report it; do not adjust the table to the result.

### FILL IN checklist
- [ ] `make_app` — application and stubs; bounded by Implementation Notes
- [ ] Test bodies — bounded by AC5–AC11

---

## Acceptance Criteria

- [ ] The whole §2 Behaviour table is checked, including the column without a PDP (AC5, AC8–AC11).
- [ ] `client_secret` and its value appear in no response, for any role, verb or parameter (AC6).
- [ ] A refused request makes no model call (AC7, AC10).
- [ ] A sessionless backend cannot write: 401.
- [ ] With the whole path still excluded, anonymous writes are refused.
- [ ] The Validation Commands pass.

---

## Validation Commands

- `pytest tests/test_clients_endpoint.py -q`

---

## Test Specification

```python
async def test_behaviour_with_pdp(...): ...               # BEHAVIOUR for the three identities
async def test_without_pdp(...): ...                      # reads work; superuser writes 403
async def test_secret_never_returned(...): ...            # ?fields=, ?client_secret=, ?_filter=, :meta, write responses
async def test_filters(...): ...                          # ?subdomain_prefix=acme reaches filter(); a malformed value is 400 with no call
async def test_sessionless_backend_cannot_write(...): ...
async def test_path_still_excluded(...): ...
```

---

## Agent Instructions

1. Work in the feature worktree (`parrot sdd worktree ensure --slug tenant-clients-manager --feature-id FEAT-133`), never on `dev`.
2. Read the spec, and check that every `Depends-on` task is `"done"` in `sdd/tasks/index/tenant-clients-manager.json`.
3. Verify the Codebase Contract before writing code. If something moved, update the contract first.
4. Implement from the blueprint and complete every `FILL IN`. Never change a signature or a path it fixes.
5. Run the Validation Commands with `.venv` active. Do not run the whole suite: it hangs.
6. Commit only the files this task lists, then close with `parrot sdd task close TASK-307 tenant-clients-manager verified`.
7. Fill in the Completion Note and commit the staged SDD state.

---

## Completion Note

**COMPLETED** (see the end of this note). The coder seats were blocked after three attempts (execution `b95bed07-b50d-4d74-a3a7-6de8cfd566d1`, 2026-12-24).

**Attempts**:
1. `glm` (zai.glm-4.7-flash): 11 failures. No authentication harness. Discarded.
2. `glm`, same-seat repair: 6 failures, every request 500. Redispatched.
3. `ergo` (us.amazon.ergo-1.0): real middlewares and PDP, **3 passed, 3 failed**; also left an undeclared
   `tmp_probe_policy.py`. Salvaged without the probe script.

**Fixed by the worker** afterwards, on the user's approval to go past the attempt limit (commit `a654a5b`),
starting from the salvaged `ergo` file. The earlier failures were test bugs:
- Item paths answered 428: the test policy needed `uri:/api/v1/clients/**`.
- Superuser guard requests answered 403: `navigator_auth.decorators.get_session` also has to be patched.
- No Redis in the sandbox: the revocation check and `AuditLog` are stubbed.
- The "No PDP" column is now checked in full.

**Production defect found and fixed** (commit `f0c2b63`, outside this task's file list, approved by the user):
the superuser `:meta` schema and the `HEAD` `X-Columns` header of `ClientManager` listed the `client_secret`
column (name only, no value), against AC6. Both now go through `redact_schema`. Ledger `issue:44e9bccf1b24`.
The `:meta` answer is no longer translated by locale, as in the partner handler.

**Test note**: the file ignores aiohttp's "returning HTTPException object is deprecated" warning, which
navigator's base `HEAD` triggers.

**Verification**: engine merge-tier validation, 143 passed.
