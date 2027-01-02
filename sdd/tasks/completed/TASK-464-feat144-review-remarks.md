# TASK-464: FEAT-144 review remarks — identity helper, user claim, enc key, audit label

**Feature**: FEAT-154 — Auth middleware and logout fixes from the ledger
**Spec**: `sdd/specs/navigator-auth-auth-tech-debt.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-463
**Assigned-to**: unassigned

**Discovered-from**: `issue:0c793c870a59`

---

## Context

Spec §3 Module 3, Goal 4. Four remarks left by the second review of FEAT-144:

1. "resource identity, else session" is written out in `abac/guardian.py`, `abac/decorators.py` and
   `decorators.py`; one helper prevents the omission that caused the named-policy bypass.
2. `AuthHandler._bearer_user` ignores a `user` claim, so a token carrying only that claim gets 401.
3. `get_jwk` returns the first key with the `kid`, so an encryption key listed first is returned and the
   token is refused.
4. A duplicate `Authorization` header on an Entra-only route is audited as `apikey_usage`.

---

## Scope

**Ladder**: R6 · reuses `resource_identity` (`navigator_auth/backends/api.py:66`) and `get_jwk` (`navigator_auth/backends/jwksutils.py:223`) · est. 30 LOC

- `backends/api.py`: `identity_or_session`; use it at the seven call sites listed below.
- `auth.py`: `_bearer_user` honours a decimal `user` claim; `resource_middleware` audits the duplicate
  header of an Entra-only route with the Entra rule.
- `jwksutils.py`: `get_jwk` skips `"use": "enc"` keys.
- Tests beside the existing ones.

**NOT in scope**: any change to what the call sites do with the session; `_decode_key` and the API-key JWT
(FEAT-153, not on `dev`); other JWKS behaviour.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/api.py` | MODIFY | `identity_or_session` beside `resource_identity` |
| `navigator_auth/abac/guardian.py` | MODIFY | two call sites |
| `navigator_auth/abac/decorators.py` | MODIFY | one call site |
| `navigator_auth/decorators.py` | MODIFY | four call sites |
| `navigator_auth/auth.py` | MODIFY | `_bearer_user`, `resource_middleware` |
| `navigator_auth/backends/jwksutils.py` | MODIFY | `get_jwk` |
| `tests/test_bearer_session_user.py` | MODIFY | `user` claim cases |
| `tests/test_jwks_cache.py` | MODIFY | `enc` key case |
| `tests/test_entra_resource_bearer.py` | MODIFY | helper and audit-label cases |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from navigator_session import get_session                       # navigator_auth/abac/guardian.py:5, abac/decorators.py:15, decorators.py:7
from ..backends.api import RESOURCE_AUTH_DONE, resource_identity   # navigator_auth/abac/guardian.py:14
from navigator_auth.backends.api import resource_identity       # navigator_auth/abac/decorators.py:21
# navigator_auth/decorators.py imports it late, inside _resource_identity (L36-40): the backends import that module
```

### Existing Signatures to Use
```python
# navigator_auth/backends/api.py
def resource_identity(request: web.Request) -> Optional[dict]: ...      # L66
class APIKeyAuth:
    @staticmethod
    def _explicit_key(request) -> tuple[str | None, str | None]: ...    # L143
    def resource_key(self, request, *, basic: bool) -> tuple[str | None, str | None]: ...  # L151, raises 401 on duplicates

# call sites of "identity, else session" (each keeps its own kwargs and error handling):
# navigator_auth/abac/guardian.py:98    session = resource_identity(request); if None: await get_session(request, new=False)
# navigator_auth/abac/guardian.py:382   same, new=False
# navigator_auth/abac/decorators.py:50  await get_session(request)
# navigator_auth/decorators.py:45       _policy_session: await get_session(request)
# navigator_auth/decorators.py:141      await get_session(request, new=False)
# navigator_auth/decorators.py:175      (read it before editing)
# navigator_auth/decorators.py:1400     await get_session(request, new=False) inside try/except RuntimeError

# navigator_auth/auth.py
class AuthHandler:
    async def _bearer_user(self, payload: dict) -> Any: ...             # L2387
    #   username claim -> get_user; decimal userid_attribute -> user_from_id; else user_id or email -> get_user
    async def _audit_entra_resource(self, request, outcome: str, status: int) -> None: ...   # L2409
    async def resource_middleware(self, request, handler): ...          # ~L2260
    #   except web.HTTPUnauthorized as error: ... await backend._record_usage(request, "invalid", None, error.status, transport=transport); raise
    #   locals there: basic_marked, entra_marked

# navigator_auth/backends/jwksutils.py
def get_jwk(kid, tenant_id=None, discovery_url=None, jwks_url=None) -> dict: ...   # L223
#   two loops, each: `if jwk.get("kid") == kid: return jwk`; else raise InvalidToken("Unknown kid")

# tests
# tests/test_bearer_session_user.py: _auth() helper and test_bearer_user_lookup_order (L22)
# tests/test_jwks_cache.py: test_jwks_ttl_and_kid_refresh(clock, monkeypatch) (L46) — pattern for a fake JWKS
# tests/test_entra_resource_bearer.py: test_entra_only_route_keeps_the_key_rules (L752),
#   test_resource_identity_replaces_the_session_in_guardian_checks (L833), test_malformed_basic_credential_is_audited (L855)
```

### Does NOT Exist
- ~~`identity_or_session`~~ — you create it
- ~~`get_session` imported in `navigator_auth/backends/api.py`~~ — add `from navigator_session import get_session`
- Correction (worker): `APIKeyAuth._decode_key` DOES exist (`navigator_auth/backends/api.py`); it stays out of
  scope. The spec's "six call sites" is a miscount: its §6 and this task list seven.
- ~~a `user` lookup in `_bearer_user`~~ — you add it

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/backends/api.py", "action": "MODIFY"},
    {"path": "navigator_auth/abac/guardian.py", "action": "MODIFY"},
    {"path": "navigator_auth/abac/decorators.py", "action": "MODIFY"},
    {"path": "navigator_auth/decorators.py", "action": "MODIFY"},
    {"path": "navigator_auth/auth.py", "action": "MODIFY"},
    {"path": "navigator_auth/backends/jwksutils.py", "action": "MODIFY"},
    {"path": "tests/test_bearer_session_user.py", "action": "MODIFY"},
    {"path": "tests/test_jwks_cache.py", "action": "MODIFY"},
    {"path": "tests/test_entra_resource_bearer.py", "action": "MODIFY"}
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/api.py#resource_identity",
    "sym:navigator_auth/auth.py#AuthHandler._bearer_user",
    "sym:navigator_auth/auth.py#AuthHandler.resource_middleware",
    "sym:navigator_auth/backends/jwksutils.py#get_jwk"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Pure refactor at the call sites: same `get_session` keyword arguments, same `try/except`, same result.
- `navigator_auth/decorators.py` must keep a late import (module-level import of `backends.api` there is a
  cycle).
- A numeric user id is never looked up as a username (existing rule of `_bearer_user`).

---

## Implementation Blueprint

### Steps (in order)
1. Add `identity_or_session`, then convert the call sites one file at a time, running
   `pytest tests/test_entra_resource_bearer.py -q` after each — *why*: a refactor of authorization reads.
2. `_bearer_user`, `get_jwk`, audit label — each with its test.

### `navigator_auth/backends/api.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '^def route_marked' navigator_auth/backends/api.py) — insert ABOVE `def route_marked`
async def identity_or_session(
    request: web.Request, *, reader: Optional[Callable[..., Awaitable[Any]]] = None, **session_kwargs: Any
) -> Any:
    """Return the resource identity of the request, else its session.

    An API-key or Entra credential has no session, so its identity always wins, even beside a cookie.

    Args:
        request: The current request.
        reader: The caller's ``get_session``; defaults to this module's.
        **session_kwargs: Passed to the reader when there is no resource identity.
    """
    identity = resource_identity(request)
    if identity is not None:
        return identity
    return await (reader or get_session)(request, **session_kwargs)
```
**Why**: one place for the rule. Add `from navigator_session import get_session` to the imports.

### `navigator_auth/abac/guardian.py`, `navigator_auth/abac/decorators.py`, `navigator_auth/decorators.py` (MODIFY)
```python
# FILL IN: disambiguate — `resource_identity(request)` occurs more than once per file; edit each site listed
# in "Existing Signatures" by quoting its surrounding 2–3 lines. Shape of every edit:
#   session = resource_identity(request)
#   if session is None:
#       session = await get_session(request, new=False)
# becomes
#   session = await identity_or_session(request, reader=get_session, new=False)
# Every call site passes reader=get_session from its own module; those imports stay (see the amendment).
# In decorators.py replace the private `_resource_identity` helper by an async `_identity_or_session`
# with the same late import, and use it at L45, L141, L175 and L1400.
```
**Why**: bounded by AC6 — afterwards `grep -n "resource_identity(request)" navigator_auth/abac navigator_auth/decorators.py`
shows no "else session" pair. Remove imports that become unused; keep `resource_identity` where still used.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'if str(user_id).isdecimal():' navigator_auth/auth.py)
# In _bearer_user, AFTER the `if str(user_id).isdecimal(): return await self._idp.user_from_id(int(user_id))` pair:
        if user_id is None and str(payload.get("user")).isdecimal():
            return await self._idp.user_from_id(int(payload["user"]))

# occurrences: 1 (verified: grep -c 'await backend._record_usage(request, "invalid", None, error.status, transport=transport)' navigator_auth/auth.py)
# REPLACE that line with:
                if entra_marked and not basic_marked and APIKeyAuth._explicit_key(request)[0] is None:
                    # No key was presented on an Entra-only route: the refusal belongs to the Entra rule.
                    await self._audit_entra_resource(request, "invalid", error.status)
                else:
                    await backend._record_usage(request, "invalid", None, error.status, transport=transport)
```
**Why**: FILL IN: a `bool` passes no `isdecimal` check as a string (`"True"`), so no extra guard is needed —
confirm with a test (`{"user": True}` → None). Update the `_bearer_user` docstring with the new source.
FILL IN: confirm `_audit_entra_resource` works before `ENTRA_AUDIT_CLAIMS` is set (it reads
`request.get(ENTRA_AUDIT_CLAIMS) or {}`) — bounded by AC8.

### `navigator_auth/backends/jwksutils.py` (MODIFY)
```python
# occurrences: 2 (verified: grep -c 'if jwk.get("kid") == kid:' navigator_auth/backends/jwksutils.py) — both are in get_jwk; change BOTH:
        if jwk.get("kid") == kid and jwk.get("use") != "enc":
```
**Why**: a key without `use` still matches; only an explicit encryption key is skipped. Update the docstring.

### Tests (MODIFY — append to each file)
```python
# tests/test_bearer_session_user.py
@pytest.mark.asyncio
async def test_bearer_user_resolves_a_lone_user_claim():
    # FILL IN: {"user": 42} -> user_from_id awaited with 42; {"user": "alice"} -> None; {"user": True} -> None — AC7

# tests/test_jwks_cache.py
def test_get_jwk_skips_encryption_key_with_same_kid(clock, monkeypatch):
    # FILL IN: document with [{"kid": "k", "use": "enc"}, {"kid": "k", "use": "sig"}] -> the sig key;
    # only the enc key -> InvalidToken — AC7. Model the fake JWKS on test_jwks_ttl_and_kid_refresh.

# tests/test_entra_resource_bearer.py
async def test_identity_or_session_prefers_the_resource_identity():
    # FILL IN: identity wins; without identity the kwargs reach get_session (monkeypatch it) — AC6

async def test_duplicate_authorization_on_entra_only_route_is_audited_as_entra(monkeypatch, resource_keypair):
    # FILL IN: model on test_entra_only_route_keeps_the_key_rules (L752); assert the audit record's rule is
    # "entra_resource" and that no "apikey_usage" record was written; a route that also allows Basic keys
    # keeps "apikey_usage" — AC8
```

### FILL IN checklist
- [ ] seven call sites converted; AC6
- [ ] `_bearer_user` cases; AC7
- [ ] `get_jwk` both loops; AC7
- [ ] audit label; AC8
- [ ] four tests

---

### Amendment 2027-01-02 — `reader` argument (owner approved)

Attempt 2 showed that a helper calling `get_session` from `backends.api` bypasses the many tests that
replace `get_session` on the call-site modules (`tests/test_check_access.py`: 7 of 14 fail). The signature is
therefore `identity_or_session(request, *, reader=None, **session_kwargs)` and each of the seven call sites
passes `reader=get_session`. A tested patch for the whole task is at
`artifacts/logs/TASK-464-reader.patch` in the feature worktree (git-ignored; apply it and verify it).
`decorators.py` may add a small `_is_resource_identity` helper so the two wrappers keep skipping the vault
for resource credentials.

---

## Acceptance Criteria

- [ ] `guardian.py`, `abac/decorators.py` and `decorators.py` read the identity through the helper (AC6)
- [ ] `_bearer_user({"user": 42})` resolves the user; `get_jwk` returns the signing key when an `enc` key
  with the same `kid` comes first (AC7)
- [ ] The duplicate-`Authorization` refusal on an Entra-only route is not audited as `apikey_usage` (AC8).
  If it cannot be reproduced, say so in the Completion Note and do NOT assert `issue:0c793c870a59` as resolved
- [ ] The Validation Commands pass

---

## Validation Commands

- `pytest tests/test_bearer_session_user.py -q`
- `pytest tests/test_jwks_cache.py -q`
- `pytest tests/test_entra_resource_bearer.py -q`
- `pytest tests/test_resource_credentials_markers.py -q`
- `pytest tests/test_apikey_authorization.py -q`
- `pytest tests/test_check_access.py -q`

---

## Test Specification

See the blueprint "Tests" block.

---

## Agent Instructions

1. Work in the feature worktree; TASK-463 must be `done`.
2. Verify the Codebase Contract before writing code.
3. Set the task `in-progress` in `sdd/tasks/index/navigator-auth-auth-tech-debt.json`.
4. Implement from the blueprint, run the Validation Commands, commit only the listed files.
5. Close with `parrot sdd task close TASK-464 navigator-auth-auth-tech-debt verified` and fill in the
   Completion Note.

---

## Completion Note


- Task: TASK-464
- Feature: navigator-auth-auth-tech-debt
- Implementation SHA: a034bfcd291cc31fe3832b10c3577a303241a5d0
- Closed at (UTC): 2027-01-01T23:40:11+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| notes | identity_or_session takes the caller's get_session as reader (owner approved); spec says seven call sites now; no new failures in the 30 test files that patch get_session |
| seat_summary | Seat: gpt-6.2-sol · Backend: codex · Model: gpt-6.2-sol · Attempts: 3 (gpt-6.2-sol, sonnet, gpt-6.2-sol) · Duration: 202s (last attempt) · Tokens: n/a |
| validation | merge tier: 554 passed, 2 skipped, exit 0 |
