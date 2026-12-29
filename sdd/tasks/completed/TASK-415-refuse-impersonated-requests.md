# TASK-415: Refuse impersonated requests on first-party endpoints

**Feature**: FEAT-146 — TrocToken impersonation
**Spec**: `sdd/specs/troctoken-impersonation.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 3 (G6). `first_party_only` means "the user in person". An impersonator is not, and must not mint API keys, passkeys,
tokens or OAuth2 grants that outlive the session, nor read the vault.

---

## Scope

**Ladder**: R7 · reuses `first_party_only` (`navigator_auth/decorators.py:484`) · est. 30 LOC

- Add `impersonator_of` and refuse with 403 inside `first_party_only`.
- Refuse in OAuth2 `authorize`, `consent` (POST) and the POST decision of `device_verification`.
- Add tests to `tests/unit/test_first_party_only.py`.

**NOT in scope**: writing the marker (TASK-417); any other handler. `device_verification` is not named in the spec skeleton, but it grants
tokens from the same session and is in the same declared file, so G6 requires it.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/decorators.py` | MODIFY | Helper and refusal |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | Three refusals |
| `tests/unit/test_first_party_only.py` | MODIFY | Tests |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from navigator_session import SESSION_STORAGE, get_session     # both exported by navigator_session/__init__.py
from .conf import AUTH_SESSION_OBJECT, AUTH_MECHANISM_APIKEY, AUTH_MECHANISM_KEY   # decorators.py:10
```

### Existing Signatures to Use
```python
# navigator_auth/decorators.py
def _check_first_party(request, scope, content_type) -> None: ...   # :462, sync
# first_party_only._wrapper._wrap is async and calls it at :526
# request["userdata"]: verified bearer claims, set by the auth middleware (auth.py:2604); absent for a cookie session
# navigator_session.get_session(request, userdata=None, new=False, ignore_cookie=True): raises RuntimeError without storage
# navigator_auth/backends/oauth2/backend.py
async def check_session(self, request): ...                        # :739
def _error_response(self, error, description, status=400): ...     # :670
async def device_error(status, text, user_code=""): ...            # local to device_verification (:4208)
```

### Does NOT Exist
- ~~`request["impersonator"]`~~ — nothing sets it; use `impersonator_of`
- ~~an `act` claim before this feature~~ — no code reads or writes one

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/decorators.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/oauth2/backend.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/test_first_party_only.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/decorators.py#first_party_only",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.authorize",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.consent",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.device_verification"
  ]
}
```

---

## Implementation Notes

- Contract with TASK-417: the session has a top-level `impersonator` dict; the JWT has `act = {"sub": "<actor id>"}`.
- The session is looked up only when no bearer claims are present: the claims already decide, and it saves a Redis read.
- A storage error must propagate. Do not wrap the lookup in `try`.
- If the OAuth2 class has another name, fix `contract_symbols`; the method anchors are verified.

---

## Implementation Blueprint

Write each block to its path, then complete every `FILL IN`. Never change a signature or path fixed here.

### Steps (in order)
1. Add `impersonator_of` below `_check_first_party` and call it in `_wrap` — *why*: the check needs an async session read, so it cannot live in the sync helper.
2. Add the three OAuth2 refusals — *why*: those routes are excluded from the auth middleware and carry no `first_party_only`.
3. Write the tests.

### `navigator_auth/decorators.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'from navigator_session import get_session' navigator_auth/decorators.py)
# REPLACE line :7
from navigator_session import SESSION_STORAGE, get_session

# occurrences: 1 (verified: grep -c 'def first_party_only(' navigator_auth/decorators.py)
# BEFORE — insert above `def first_party_only(` (:484)
async def impersonator_of(request: web.Request) -> Optional[Any]:
    """Return the actor of an impersonated request, or None.

    Reads the bearer ``act`` claim, else the session of a cookie request. A
    session store failure propagates, so callers fail closed.
    """
    claims = request.get("userdata")
    if claims:
        return claims.get("act")
    if request.get(SESSION_STORAGE) is None:
        return None  # no session middleware: there is no cookie session to impersonate with
    session = await get_session(request, None, new=False, ignore_cookie=False)
    if not session:
        return None
    return session.get("impersonator") or session.get("act")

# occurrences: 1 (verified: grep -c '_check_first_party(request, scope, content_type)$' navigator_auth/decorators.py)
# AFTER — insert below the call in _wrap (:526), same indentation
                if await impersonator_of(request) is not None:
                    raise web.HTTPForbidden(
                        reason="Not available while impersonating",
                        headers={hdrs.CONTENT_TYPE: content_type, hdrs.CACHE_CONTROL: "no-store"},
                    )
```
**Why**: `session.get("act")` covers a session rebuilt from bearer claims. Add one sentence about impersonation to the `first_party_only` docstring and its `Raises`.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '^        session = await self.check_session(request)' navigator_auth/backends/oauth2/backend.py)
# BEFORE — insert above it in authorize (:1977)
        if await impersonator_of(request) is not None:
            return self._error_response("access_denied", "Not available while impersonating.", status=403)

# occurrences: 1 (verified: grep -c '^                session_user = await self.check_session(request)' navigator_auth/backends/oauth2/backend.py)
# BEFORE — insert above it in consent, action == "approve" (:2187)
                if await impersonator_of(request) is not None:
                    return self._error_response("access_denied", "Not available while impersonating.", status=403)

# occurrences: 1 (verified: grep -c '        # --- Require authenticated session ---' navigator_auth/backends/oauth2/backend.py)
# BEFORE — insert above it in device_verification (:4312)
        if await impersonator_of(request) is not None:
            return await device_error(403, "Not available while impersonating.", typed_code)
# FILL IN: import impersonator_of from ...decorators; if a top-level import is circular, import it inside each
# method — bounded by: python -c "import navigator_auth" works
```
**Why**: a consent or device approval issues tokens that live for days, far beyond the capped session.

### FILL IN checklist
- [ ] import of `impersonator_of` in the OAuth2 backend — bounded by no circular import
- [ ] tests

---

## Acceptance Criteria

- [ ] AC-1: an impersonated bearer and an impersonated cookie session get 403 on every decorator shape (function, view, method)
- [ ] AC-2: `authorize`, `consent` approve and the device decision answer 403 and issue no code
- [ ] AC-3: normal logins, cookies and API keys behave as before
- [ ] AC-4: a failing session store never lets the request through
- [ ] `ruff check` passes on the changed Python files; no file outside the table is changed

---

## Validation Commands

- `pytest tests/unit/test_first_party_only.py -q`

---

## Test Specification

- `test_first_party_refuses_impersonation` — bearer (`claims={"user_id": 1, "act": {"sub": "7"}}`) and cookie (request with a stub storage and session), over `SHAPES`
- `test_session_rebuilt_from_claims_is_refused` — session with `act` only
- `test_impersonator_lookup_failure_propagates`
- `test_oauth_grants_refuse_impersonation` — the three methods, with stubbed collaborators; assert no code is stored

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`. Read the spec and check that every dependency is `done` in `sdd/tasks/index/troctoken-impersonation.json`.
2. Re-verify the Codebase Contract and re-run every anchor count before editing.
3. Implement from the blueprint and complete every FILL IN marker.
4. Run the Validation Commands, one file at a time and with a shell `timeout` (`pytest-timeout` is not installed).
5. Commit only the files this task lists. Close with `parrot sdd task close TASK-415 troctoken-impersonation verified`.

---

## Completion Note


- Task: TASK-415
- Feature: troctoken-impersonation
- Implementation SHA: 0490c7a3a3bc01cc445c09c316b801a143cbe8e0
- Closed at (UTC): 2026-12-28T20:53:16+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 430s · Tokens: n/a |
