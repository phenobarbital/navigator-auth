# TASK-336: HTTP evidence for the privileged operation matrix

**Feature**: FEAT-137 — OAuth2 delegation, credential lifecycle and code reuse
**Spec**: `sdd/specs/oauth2-compliance-hardening.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-335
**Assigned-to**: unassigned

---

## Context

**Discovered-from**: `issue:98744e8202c1`

Spec §4 `test_privileged_operation_matrix` and `test_admin_http_matrix`, AC 1 and AC 2. The decorators only count as a control if every registered path, alias and verb is shown to refuse delegation before the handler runs.

---

## Scope

**Ladder**: R2 · part of M1 · tests only, 0 production LOC

- Enumerate the routes `setup_handlers` registers and assert that each privileged one is protected for every verb it serves.
- Drive representative routes over HTTP with signed tokens through the real auth middleware.
- Assert that a refused request never reaches the handler body or the database.

**NOT in scope**: production code. If a route is unprotected, reopen TASK-335 instead of patching it here.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `tests/unit/test_first_party_only.py` | MODIFY | Route matrix and HTTP cases |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `0273267` (dev). Use these names verbatim; verify anything not listed before using it.
> Line numbers move when an earlier task edits the file: locate every anchor by its text.

### Verified Imports
```python
from aiohttp import hdrs, web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request
from navigator_auth import AuthHandler                            # verified: tests/test_session_invalidation.py:25
from navigator_auth.backends.idp import IdentityProvider          # used by tests/test_oauth2_compliance_review.py:49
from navigator_auth.decorators import first_party_only            # verified: tests/unit/test_first_party_only.py:8
from navigator_auth.handlers import setup_handlers                # verified: navigator_auth/handlers/__init__.py:28
from navigator_auth.handlers.clients import ClientManager         # verified: navigator_auth/handlers/clients.py:23
```

### Existing Signatures to Use
```python
# navigator_auth/handlers/__init__.py — setup_handlers(app: web.Application, router) registers the routes on a bare app
#   (tests/test_session_invalidation.py:584 already does this).
# tests/test_oauth2_compliance_review.py:267 — test_signed_user_token_obeys_auth_handler_baseline: how to run
#   AuthHandler._auth_middleware with a real signed token and stubbed lookups. Copy its setup.
# tests/test_oauth2_compliance_review.py:44 — patches "navigator_auth.backends.idp.SECRET_KEY" with 32 random bytes.
# tests/test_clients_endpoint.py:128 — make_app: a full HTTP app with tokens for a normal user and a superuser.
# navigator_auth/auth.py — AuthHandler.setup registers /api/v1/token/create outside setup_handlers.
```

### Does NOT Exist
- ~~a marker attribute set by `first_party_only`~~ — prove protection by calling the route, not by inspecting it
- ~~an ABAC allowance for delegated tokens~~ — none is approved
- ~~`rotate_client_secret`, `oauth_client_secrets`~~ — M3 is not decomposed yet; do not start it here

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "tests/unit/test_first_party_only.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- Use synthetic users and tokens. No network, Redis or PostgreSQL.
- A denied call must be shown to have no side effect: patch the handler's data access and assert it was not awaited.
- Keep the 16 existing cases unchanged.

---

## Implementation Blueprint

> Write each block to its declared path nearly verbatim, then complete every `# FILL IN:` marker.
> Never change a signature, class name or file path fixed here.

### Steps (in order)
1. Add the route table and the enumeration test — *why*: a route added later without a decision must fail the suite.
2. Add the credential cases — *why*: they pin the 401/403 split of AC 1.
3. Add the unaffected-route cases — *why*: AC 2 requires profile, recovery, invitation and CORS to keep working.

### `tests/unit/test_first_party_only.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF, tests/unit/test_first_party_only.py:92)
# AFTER — append at the end of the file:
PRIVILEGED = (
    "/api/v1/permissions", "/api/v1/groups", "/api/v1/user_groups", "/api/v1/usergroups", "/api/v1/group_permissions",
    "/api/v1/users", "/api/v1/user_accounts", "/api/v1/user_identity", "/api/v1/user/identities",
    "/api/v1/partner/tokens", "/api/v1/oauth2/clients/", "/api/v1/security/",
    "/api/v2/user/set_password", "/api/v2/user/password_reset", "/api/v2/user/invitation", "/api/v2/user/gen_token",
)
OPEN = (
    "/api/v2/user/logout", "/api/v2/user/session", "/api/v2/user/profile", "/api/v2/user/in_session",
    "/api/v1/password-recovery", "/api/v1/forgot-password", "/api/v1/reset-password", "/auth/welcome/",
)
DELEGATED = {"user_id": 1, "client_id": "app", "scope": "default admin", "jti": "j"}


def _routes():
    """Yield (method, canonical path, handler) for every route setup_handlers registers."""
    app = web.Application()
    setup_handlers(app, app.router)
    # FILL IN: expand a "*" route into the verbs its view implements — bounded by AC 1 (HEAD where routed, inherited CRUD)


def test_every_registered_route_is_classified():
    """A new route must be added to PRIVILEGED or OPEN on purpose."""
    # FILL IN: each canonical path starts with exactly one entry of PRIVILEGED or OPEN; list the offenders on failure


@pytest.mark.asyncio
async def test_delegated_admin_is_refused_on_every_privileged_verb():
    """403 for a delegated owner/admin, with no handler side effect."""
    # FILL IN: call each privileged (method, path) with DELEGATED claims — bounded by AC 1; expect web.HTTPForbidden


@pytest.mark.asyncio
async def test_privileged_cookie_does_not_upgrade_a_bearer(monkeypatch):
    """The superuser cookie session is ignored when the request presents a delegated or unresolved bearer."""
    # FILL IN: through AuthHandler._auth_middleware with a signed token — 403 delegated, 401 unresolved (AC 1)


@pytest.mark.asyncio
async def test_first_party_keeps_its_result_and_its_denials():
    """A login token or cookie reaches the role/ABAC decision, whatever it is."""
    # FILL IN: one allowed superuser case and one ABAC-denied case — bounded by AC 2
```
**Why this shape**: the two tuples are the approved matrix of spec §3 M1 in executable form. `/api/v1/token/create` and the optional `ClientManager` are registered elsewhere, so give each its own case, including the anonymous collection `GET` that must stay 200.

### FILL IN checklist
- [ ] `_routes` — verb expansion; bounded by AC 1
- [ ] four test bodies — bounded by AC 1 and AC 2
- [ ] cases for `/api/v1/token/create`, `ClientManager`, and one OPEN route per family with a delegated token

---

## Acceptance Criteria

- [ ] Every alias and verb of the M1 matrix is exercised, including `usergroups` and HEAD on `gen_token` (AC 1).
- [ ] Missing authentication and an unresolved bearer give 401; a delegated admin gives 403, also with a privileged cookie (AC 1).
- [ ] OPEN routes, OPTIONS and first-party successes and denials behave as before (AC 2).
- [ ] Refused requests are shown to cause no data access.

---

## Validation Commands

- `pytest tests/unit/test_first_party_only.py -q`
- `pytest tests/test_auth_middleware_mechanism.py -q`
- `pytest tests/test_oauth2_scope_enforcement.py -q`

---

## Test Specification

The blueprint is the scaffold. Parametrize by route so a failure names the path and verb.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec section named in Context.
2. Check that every `Depends-on` task is `"done"` in `sdd/tasks/index/oauth2-compliance-hardening.json`.
3. Verify the Codebase Contract before writing code; if an anchor moved, find it by its text.
4. Implement from the blueprint, complete every `# FILL IN:` marker, run the Validation Commands one file at a time.
5. Commit only the files this task lists, then close it with
   `parrot sdd task close TASK-336 oauth2-compliance-hardening verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-336
- Feature: oauth2-compliance-hardening
- Implementation SHA: 70d9da0924eb74e6577533c090caa3d145b6ffc0
- Closed at (UTC): 2026-12-26T16:15:22+00:00
- Fix commits: 70d9da0924eb74e6577533c090caa3d145b6ffc0

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| host_deferred | tests/test_auth_middleware_mechanism.py (10 errors) :: command=pytest tests/test_auth_middleware_mechanism.py -q :: prerequisite=Redis localhost:6379 |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: 636s · Tokens: 204743 total |
