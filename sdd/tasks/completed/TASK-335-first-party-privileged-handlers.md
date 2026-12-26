# TASK-335: Refuse delegated tokens on privileged operations

**Feature**: FEAT-137 — OAuth2 delegation, credential lifecycle and code reuse
**Spec**: `sdd/specs/oauth2-compliance-hardening.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

**Discovered-from**: `issue:f8bb82fa78a6`
**Discovered-from**: `issue:2d6b89d13d5c`

Spec §3 Module 1, Goal 1, AC 1 and AC 2. An OAuth2 token issued to an application acts with the session roles of the user who granted it. The existing `@first_party_only()` decorator refuses those tokens; this task applies it to the operation list the spec approves.

**Discovered-from**: `issue:1136afe39222`

---

## Scope

**Ladder**: R2 · reuses `first_party_only` `navigator_auth/decorators.py:465` · est. ~30 LOC of call sites

- Add `@first_party_only()` to the classes and methods listed in the blueprint, outside every existing decorator.
- In `ClientManager`, protect everything except the anonymous collection `GET` (FEAT-133 publishes it).
- Adapt the five existing test fixtures that call a now-protected handler without an authenticated request.

**NOT in scope**: the HTTP evidence matrix (TASK-336), any delegated exception or scope, new policies, `VaultView`, MFA routes and `PUT /api/v2/user/in_session` (absent from the approved matrix), and logout, session, profile, recovery and invitation-redemption routes.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/auth.py` | MODIFY | `api_create_token` |
| `navigator_auth/handlers/permissions.py` | MODIFY | `PermissionHandler` |
| `navigator_auth/handlers/groups.py` | MODIFY | Three managers |
| `navigator_auth/handlers/users/role.py` | MODIFY | `UserRoleHandler` |
| `navigator_auth/handlers/users/user.py` | MODIFY | `UserManager` |
| `navigator_auth/handlers/users/session.py` | MODIFY | Four methods only |
| `navigator_auth/handlers/userattrs.py` | MODIFY | Accounts and user_identity |
| `navigator_auth/handlers/user_identities.py` | MODIFY | Two views still open to delegation |
| `navigator_auth/handlers/partners.py` | MODIFY | `PartnerKeyHandler` |
| `navigator_auth/handlers/client_access.py` | MODIFY | `ClientAccessHandler` |
| `navigator_auth/handlers/clients.py` | MODIFY | Per-method protection |
| `navigator_auth/handlers/allowed_ips.py` | MODIFY | `AllowedIPHandler` |
| `navigator_auth/handlers/config.py` | MODIFY | `ConfigHandler` |
| `navigator_auth/handlers/session_invalidation.py` | MODIFY | `SessionInvalidationHandler` |
| `tests/test_auth_crud_write_envelope.py` | MODIFY | Authenticated fixture |
| `tests/test_password_reset_status_codes.py` | MODIFY | Authenticated fixture |
| `tests/test_session_invalidation.py` | MODIFY | Unwrap every decorator |
| `tests/unit/handlers/test_user_role_handler.py` | MODIFY | Authenticated fixture |
| `tests/unit/handlers/test_client_manager.py` | MODIFY | Authenticated fixture |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `0273267` (dev). Use these names verbatim; verify anything not listed before using it.
> Line numbers move when an earlier task edits the file: locate every anchor by its text.

### Verified Imports
```python
from ..decorators import first_party_only      # verified: navigator_auth/handlers/user_identities.py:23 (handlers/*.py)
from ...decorators import first_party_only     # handlers/users/*.py, same module as role.py:7 and session.py:9
from .decorators import first_party_only       # navigator_auth/auth.py; decorators.py does not import auth.py
```

### Existing Signatures to Use
```python
# navigator_auth/decorators.py:465
def first_party_only(scope: Optional[str] = None, content_type: str = "application/json") -> Callable[[F], F]
#   function, method or class. On a class it wraps every HTTP verb found by getattr, inherited ones included.
#   401 without request["authenticated"] or with an unresolved Authorization header; 403 for a token with client_id;
#   OPTIONS is never checked.
# navigator_auth/handlers/clients.py:98 — exclude_methods(webapp, path, (hdrs.METH_GET,)) exempts only the exact collection path.
#   /clients/{id} and /clients:meta still pass the auth middleware.
```

### Does NOT Exist
- ~~a middleware or route-prefix switch for first-party access~~ — decorate the handlers
- ~~`@first_party_only` without parentheses~~ — it is a factory
- ~~`ClientManager.get`, `.put`, `.post`~~ — inherited today; `put` and `post` are added here, `get` is not
- ~~`rotate_client_secret`, `oauth_client_secrets`~~ — M3 is not decomposed yet; do not start it here

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/permissions.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/groups.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/users/role.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/users/user.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/users/session.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/userattrs.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/user_identities.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/partners.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/client_access.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/clients.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/allowed_ips.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/config.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/session_invalidation.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_auth_crud_write_envelope.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_password_reset_status_codes.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_session_invalidation.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/handlers/test_user_role_handler.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/handlers/test_client_manager.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/decorators.py#first_party_only",
    "sym:navigator_auth/auth.py#AuthHandler.api_create_token",
    "sym:navigator_auth/handlers/permissions.py#PermissionHandler",
    "sym:navigator_auth/handlers/groups.py#GroupManager",
    "sym:navigator_auth/handlers/groups.py#UserGroupManager",
    "sym:navigator_auth/handlers/groups.py#GroupPermissionManager",
    "sym:navigator_auth/handlers/users/role.py#UserRoleHandler",
    "sym:navigator_auth/handlers/users/user.py#UserManager",
    "sym:navigator_auth/handlers/users/session.py#UserSession.gen_token",
    "sym:navigator_auth/handlers/users/session.py#UserSession.password_change",
    "sym:navigator_auth/handlers/users/session.py#UserSession.password_reset",
    "sym:navigator_auth/handlers/users/session.py#UserSession.invitation_resend",
    "sym:navigator_auth/handlers/userattrs.py#UserAccountHandler",
    "sym:navigator_auth/handlers/userattrs.py#UserIdentityHandler",
    "sym:navigator_auth/handlers/user_identities.py#UserIdentitiesHandler",
    "sym:navigator_auth/handlers/user_identities.py#IdentityCredentialHandler",
    "sym:navigator_auth/handlers/partners.py#PartnerKeyHandler",
    "sym:navigator_auth/handlers/client_access.py#ClientAccessHandler",
    "sym:navigator_auth/handlers/clients.py#ClientManager._pre_get",
    "sym:navigator_auth/handlers/clients.py#ClientManager.head",
    "sym:navigator_auth/handlers/clients.py#ClientManager.patch",
    "sym:navigator_auth/handlers/allowed_ips.py#AllowedIPHandler",
    "sym:navigator_auth/handlers/config.py#ConfigHandler",
    "sym:navigator_auth/handlers/session_invalidation.py#SessionInvalidationHandler"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Do not decorate `ClientManager` as a class: that would answer 401 to the public tenant list.
- The decorator adds a check. Never remove or reorder `user_session`, `allowed_groups`, guards or ABAC policies.
- FEAT-134, FEAT-135 and FEAT-136 also edit `auth.py` or `clients.py`. Keep edits to the lines shown.
- This was prototyped on `0273267`: with the fixture edits below, no test that passed before fails.

---

## Implementation Blueprint

> Write each block to its declared path nearly verbatim, then complete every `# FILL IN:` marker.
> Never change a signature, class name or file path fixed here.

### Steps (in order)
1. Add the imports — *why*: merge into an existing `decorators` import where there is one.
2. Decorate the views and methods — *why*: outermost position refuses a delegated token before any session is loaded.
3. Edit `ClientManager` by method — *why*: its collection `GET` is public by contract.
4. Adapt the fixtures — *why*: they call handlers directly, without the middleware that sets `authenticated`.

### Class decorators (MODIFY)

#### `navigator_auth/handlers/permissions.py`
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/permissions.py:9)
# ABOVE — put the decorator first, outside any existing one:
@first_party_only()
class PermissionHandler(
```

#### `navigator_auth/handlers/groups.py`
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/groups.py:41)
# ABOVE — put the decorator first, outside any existing one:
@first_party_only()
class GroupManager(
```

#### `navigator_auth/handlers/groups.py`
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/groups.py:81)
# ABOVE — put the decorator first, outside any existing one:
@first_party_only()
class UserGroupManager(
```

#### `navigator_auth/handlers/groups.py`
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/groups.py:111)
# ABOVE — put the decorator first, outside any existing one:
@first_party_only()
class GroupPermissionManager(
```

#### `navigator_auth/handlers/users/role.py`
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/users/role.py:18)
# ABOVE — put the decorator first, outside any existing one:
@first_party_only()
class UserRoleHandler(
```

#### `navigator_auth/handlers/users/user.py`
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/users/user.py:18)
# ABOVE — put the decorator first, outside any existing one:
@first_party_only()
class UserManager(
```

#### `navigator_auth/handlers/userattrs.py`
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/userattrs.py:17)
# ABOVE — put the decorator first, outside any existing one:
@first_party_only()
class UserAccountHandler(
```

#### `navigator_auth/handlers/userattrs.py`
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/userattrs.py:363)
# ABOVE — put the decorator first, outside any existing one:
@first_party_only()
class UserIdentityHandler(
```

#### `navigator_auth/handlers/partners.py`
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/partners.py:33)
# ABOVE — put the decorator first, outside any existing one:
@first_party_only()
class PartnerKeyHandler(
```

#### `navigator_auth/handlers/user_identities.py` (two-line anchor)
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/user_identities.py:126)
# ABOVE — put the decorator first, outside any existing one:
@first_party_only()
@user_session()
class UserIdentitiesHandler(
```

#### `navigator_auth/handlers/user_identities.py` (two-line anchor)
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/user_identities.py:230)
# ABOVE — put the decorator first, outside any existing one:
@first_party_only()
@user_session()
class IdentityCredentialHandler(
```

#### `navigator_auth/handlers/client_access.py` (two-line anchor)
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/client_access.py:51)
# ABOVE — put the decorator first, outside any existing one:
@first_party_only()
@user_session()
class ClientAccessHandler(
```

#### `navigator_auth/handlers/session_invalidation.py` (two-line anchor)
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/session_invalidation.py:50)
# ABOVE — put the decorator first, outside any existing one:
@first_party_only()
@user_session()
class SessionInvalidationHandler(
```

#### `navigator_auth/handlers/allowed_ips.py` (two-line anchor)
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/allowed_ips.py:17)
# ABOVE — put the decorator first, outside any existing one:
@first_party_only()
@allowed_groups(groups=["superuser"])
class AllowedIPHandler(
```

#### `navigator_auth/handlers/config.py` (two-line anchor)
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/config.py:42)
# ABOVE — put the decorator first, outside any existing one:
@first_party_only()
@allowed_groups(groups=["superuser"])
class ConfigHandler(
```
**Why**: same order as `IdentityLinkHandler` (`navigator_auth/handlers/user_identities.py:315`). `MODIFY` the import line of each file as listed under Verified Imports.

### `navigator_auth/handlers/users/session.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/users/session.py:78)
# ABOVE:
    @first_party_only()
    async def gen_token(

# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/users/session.py:119)
# ABOVE:
    @first_party_only()
    async def password_change(

# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/users/session.py:185)
# ABOVE:
    @first_party_only()
    async def password_reset(

# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/users/session.py:302)
# ABOVE (two-line anchor):
    @first_party_only()
    @allowed_groups(groups=["superuser"])
    async def invitation_resend(
```
**Why**: the class also serves logout, session and profile, which stay open. `gen_token` is registered with `allow_head=True`, so HEAD is covered too.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/auth.py:946)
# ABOVE:
    @first_party_only()
    async def api_create_token(

# occurrences: 1 (verified: grep -cF, navigator_auth/auth.py:84)
# ABOVE:
from .decorators import first_party_only
```
**Why**: a delegated client must not mint a first-party token from its own.

### `navigator_auth/handlers/clients.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/clients.py:12)
# ABOVE:
from ..decorators import first_party_only

# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/clients.py:128)
# ABOVE — insert:
    @first_party_only()
    async def _require_first_party(self) -> None:
        """Refuse an OAuth2 client's token; the public collection never calls this."""

    @first_party_only()
    async def put(self) -> web.Response:
        """Create through the guarded base view, first-party only."""
        return await super().put()

    @first_party_only()
    async def post(self) -> web.Response:
        """Write through the guarded base view, first-party only."""
        return await super().post()

# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/clients.py:130)
# BETWEEN those two lines — insert:
        if params.get("meta") or params.get("id"):
            await self._require_first_party()

# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/clients.py:146)
# ABOVE:
    @first_party_only()

# occurrences: 1 (verified: grep -cF, navigator_auth/handlers/clients.py:153)
# ABOVE:
    @first_party_only()
```
**Why**: the decorator finds the request through `self.request`, so it works on a helper. `delete` always answers 405 and needs nothing.

### Test fixtures (MODIFY)
```python
# tests/test_auth_crud_write_envelope.py — TestPasswordPathsUnchanged._request (:669): bind the request, mark it, return it
        request["authenticated"] = True
        return request
# same file, "# password_reset: the only password path, driven directly." (:581): after make_mocked_request(...)
        request["authenticated"] = True

# tests/test_password_reset_status_codes.py — _request (:56), and the request built at :149
    request["authenticated"] = True

# tests/unit/handlers/test_user_role_handler.py — _handler (:17), after make_mocked_request(...)
    request["authenticated"] = True

# tests/unit/handlers/test_client_manager.py — _make_view, after `view._request.app = web.Application()`
        view._request.get = {"authenticated": True}.get

# tests/test_session_invalidation.py — add `import inspect`, then in _post:
    return await inspect.unwrap(SessionInvalidationHandler.post)(handler)
```
**Why**: `_post` strips one wrapper today and there are now two; `inspect.unwrap` strips them all.

### FILL IN checklist
- [ ] None: every line is decided. If another test needs an edit, stop and record why in the Completion Note.

---

## Acceptance Criteria

- [ ] Every class and method in the blueprint is decorated, and nothing else is.
- [ ] Anonymous `GET /api/v1/clients` still answers 200 (`tests/test_clients_endpoint.py`).
- [ ] Role, ownership, protected-group and ABAC checks are unchanged (AC 2).
- [ ] All Validation Commands pass, apart from failures already present on `origin/dev` (record them).

---

## Validation Commands

- `pytest tests/unit/test_first_party_only.py -q`
- `pytest tests/test_auth_crud_write_envelope.py -q`
- `pytest tests/test_password_reset_status_codes.py -q`
- `pytest tests/test_session_invalidation.py -q`
- `pytest tests/test_clients_endpoint.py -q`
- `pytest tests/unit/handlers/test_client_manager.py -q`
- `pytest tests/unit/handlers/test_user_role_handler.py -q`
- `pytest tests/unit/handlers/test_invitation_resend.py -q`
- `pytest tests/unit/identity/test_identity_handlers.py -q`

---

## Test Specification

The existing tests listed above are the regression set; TASK-336 adds the delegated-token evidence. `tests/test_session_invalidation.py` has 5 errors on `dev` in this environment (no Redis); they are not caused by this task.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec section named in Context.
2. Check that every `Depends-on` task is `"done"` in `sdd/tasks/index/oauth2-compliance-hardening.json`.
3. Verify the Codebase Contract before writing code; if an anchor moved, find it by its text.
4. Implement from the blueprint, complete every `# FILL IN:` marker, run the Validation Commands one file at a time.
5. Commit only the files this task lists, then close it with
   `parrot sdd task close TASK-335 oauth2-compliance-hardening verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-335
- Feature: oauth2-compliance-hardening
- Implementation SHA: dad15a7673ce7b4dd3541d9171556041fae841ef
- Closed at (UTC): 2026-12-26T15:59:07+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_session_invalidation.py (5 errors) :: command=pytest tests/test_session_invalidation.py -q :: prerequisite=PostgreSQL and Redis; tests/test_auth_middleware_mechanism.py (10 errors) :: command=pytest tests/test_auth_middleware_mechanism.py -q :: prerequisite=Redis localhost:6379; tests/test_oauth2_3lo_example.py (6 failed) :: command=pytest tests/test_oauth2_3lo_example.py -q :: prerequisite=Redis localhost:6379 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 81s · Tokens: 93966 total |
