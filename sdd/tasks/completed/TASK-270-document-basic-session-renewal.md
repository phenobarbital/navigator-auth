# TASK-270: Documentation — wiki/users/basic-session-renewal.md

**Feature**: FEAT-126 - BasicAuth token renewal and sliding sessions
**Spec**: `sdd/specs/refresh-token-session-extension-basicauth.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-269
**Assigned-to**: unassigned

## Context

Create the required user-facing page from sdd/templates/techwiki-page.md. TASK-269 supplies the actual dependency floor and the joint validation of the documented APIs from TASK-265/267/268.

## Scope

Required documentation deliverable from §10.

Create the required user-facing page from sdd/templates/techwiki-page.md.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `wiki/users/basic-session-renewal.md` | CREATE | Create a page with title and summary frontmatter, Purpose, Public API, Configuration & Parameters, Usage Examples, Gotchas and Related |

## Codebase Contract

### Verified Imports

This task needs no additional imports.

### Existing Signatures to Use

navigator_auth/auth.py:427 (AuthHandler.api_refresh_token)

```python
    async def api_refresh_token(self, request: web.Request) -> web.Response:
```

navigator_auth/auth.py:481 (AuthHandler.api_create_token)

```python
    async def api_create_token(self, request: web.Request) -> web.Response:
```


### Does NOT Exist

No Basic session renewal guide exists at the declared page path.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "wiki/users/basic-session-renewal.md",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler.api_refresh_token",
    "sym:navigator_auth/auth.py#AuthHandler.api_create_token"
  ]
}
```

## Implementation Blueprint

### Steps (in order)

1. Create a page with title and summary frontmatter, Purpose, Public API, Configuration & Parameters, Usage Examples, Gotchas and Related. Show both POST endpoints with synthetic credentials and exact response fields. Explain fresh login for scalar-only credentials, clock/TTL behavior, expiry vs logout, cookie CSRF, concurrency and lost responses. Include actual release floor, readers-first deployment, non-Basic scalar impact and rollback order.

### `wiki/users/basic-session-renewal.md` (CREATE)

Use the title “BasicAuth token and session renewal” and the techwiki template frontmatter.

Create a page with title and summary frontmatter, Purpose, Public API, Configuration & Parameters, Usage Examples, Gotchas and Related. Show both POST endpoints with synthetic credentials and exact response fields. Explain fresh login for scalar-only credentials, clock/TTL behavior, expiry vs logout, cookie CSRF, concurrency and lost responses. Include actual release floor, readers-first deployment, non-Basic scalar impact and rollback order.

### FILL IN checklist

- [ ] Examples distinguish single-use refresh and ephemeral renew and identify when sign-in is required.
- [ ] Run `parrot sdd techwiki check --spec sdd/specs/refresh-token-session-extension-basicauth.spec.md --root .` and verify the documented wire examples against the HTTP suite.

## Acceptance Criteria

- [ ] Examples distinguish single-use refresh and ephemeral renew and identify when sign-in is required.
- [ ] Run `parrot sdd techwiki check --spec sdd/specs/refresh-token-session-extension-basicauth.spec.md --root .` and verify the documented wire examples against the HTTP suite.

## Validation Commands

- `pytest tests/test_basic_auth.py`

## Test Specification

Examples distinguish single-use refresh and ephemeral renew and identify when sign-in is required. Run `parrot sdd techwiki check --spec sdd/specs/refresh-token-session-extension-basicauth.spec.md --root .` and verify the documented wire examples against the HTTP suite.

## Agent Instructions

Record the exact command, repository revision and result in completion evidence.

## Completion Note


- Task: TASK-270
- Feature: refresh-token-session-extension-basicauth
- Implementation SHA: 3f5693a4920ca459941306c2fbc7acdd7b0526b6
- Closed at (UTC): 2026-12-23T23:10:53+00:00
- Fix commits: 235852ea6f512437304509912f3fb0b48105707e

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| checks | parrot sdd techwiki check: ok. tests/test_basic_auth.py + tests/test_basic_open_session.py: 56 passed. Wire example field names checked against _refresh_response and expiry_fields. |
| review | Page rewritten after checking claims against the code; feedback coder-feedback:46157a8d2d83fe2ab6b02039. |
| seat_summary | Seat: mistral · Backend: nova · Model: mistral.devstral-2-123b · Attempts: 1 · Duration: 97s · Tokens: 593913/2742 |
