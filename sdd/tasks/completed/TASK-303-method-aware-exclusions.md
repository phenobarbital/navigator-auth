# TASK-303: Method-aware authentication exclusions

**Feature**: FEAT-133 — Shared tenant clients handler and method-aware exclusions
**Spec**: `sdd/specs/tenant-clients-manager.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 1. The exclude list matches the path only, so a public `GET` cannot be excluded without excluding the writes too. Four places repeat the matching loop.

---

## Scope

**Ladder**: R7 · reuses `AuthHandler.add_exclude_list` (`navigator_auth/auth.py:1583`) · est. 60 LOC

- Add `AUTH_EXCLUDE_METHODS_KEY` and `navigator_auth/exclusions.py` with `exclude_methods` and `is_excluded`.
- Give `add_exclude_list` an optional `methods` argument; make `remove_exclude_list` clear both forms.
- Replace the four matching loops with `is_excluded`.
- Write `tests/unit/test_exclusions.py`.

**NOT in scope**: any client model or handler; a method suffix in `ROUTES_EXCLUDED` (deferred in the spec); changing the backends that append to the list.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/exclusions.py` | CREATE | `exclude_methods`, `is_excluded` |
| `navigator_auth/conf.py` | MODIFY | `AUTH_EXCLUDE_METHODS_KEY` |
| `navigator_auth/auth.py` | MODIFY | `methods` argument; use `is_excluded` |
| `navigator_auth/backends/abstract.py` | MODIFY | Use `is_excluded` |
| `navigator_auth/abac/middleware.py` | MODIFY | Use `is_excluded` |
| `navigator_auth/decorators.py` | MODIFY | Use `is_excluded` |
| `tests/unit/test_exclusions.py` | CREATE | Unit tests |

---

## Codebase Contract (Anti-Hallucination)

Verified against `e797f01`.

### Verified Imports
```python
from navigator_auth.conf import AUTH_EXCLUDE_LIST_KEY   # verified: navigator_auth/conf.py:55
from aiohttp import web, hdrs                           # verified: navigator_auth/decorators.py:6
```

### Existing Signatures to Use
```python
# navigator_auth/auth.py
self.app[AUTH_EXCLUDE_LIST_KEY] = list(exclude_list)                 # line 1362, inside AuthHandler.setup()
def add_exclude_list(self, path: str) -> None:                       # line 1583
def remove_exclude_list(self, path: str) -> None:                    # line 1593
def register_exclusions(self, paths: Iterable[str]) -> None:         # line 1605; calls add_exclude_list(path)
async def verify_exceptions(self, request: web.Request) -> bool:     # line 1686; loop at 1693
# navigator_auth/backends/abstract.py
async def verify_exceptions(self, request: web.Request) -> bool:     # line 466; loop at 472
# navigator_auth/abac/middleware.py
async def abac_middleware(request, handler)                          # line 28; loop at 44
# navigator_auth/decorators.py
def _is_path_excluded(request: web.Request) -> bool:                 # line 16
```

### Does NOT Exist
- ~~`navigator_auth.exclusions`~~, ~~`AUTH_EXCLUDE_METHODS_KEY`~~ — created here.
- ~~Tuples or objects in `app[AUTH_EXCLUDE_LIST_KEY]`~~ — it is a list of strings and many backends append to it.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/exclusions.py",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/conf.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/abstract.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/abac/middleware.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/decorators.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/test_exclusions.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/auth.py#AuthHandler.add_exclude_list",
    "sym:navigator_auth/auth.py#AuthHandler.remove_exclude_list",
    "sym:navigator_auth/auth.py#AuthHandler.verify_exceptions",
    "sym:navigator_auth/backends/abstract.py#BaseAuthBackend.verify_exceptions",
    "sym:navigator_auth/abac/middleware.py#abac_middleware",
    "sym:navigator_auth/decorators.py#_is_path_excluded"
  ]
}
```

---

## Implementation Notes

- `AuthHandler.setup()` replaces the list. Do not touch `AUTH_EXCLUDE_METHODS_KEY` there, because applications register views before calling it.
- Keep every other line of the four readers, including `self._mark_authz(request, "exclude_list")`.
- After the change `fnmatch` is unused in the four files, and `AUTH_EXCLUDE_LIST_KEY` in all but `auth.py`: remove those imports.

---

## Implementation Blueprint

### Steps (in order)
1. Add the key to `conf.py` and create `exclusions.py` — *why*: it may import only `conf`, so the four readers can import it without a cycle.
2. Change `auth.py`, then the other three readers — *why*: one function guarantees that they agree.
3. Write the tests, then run the existing exclusion tests — *why*: they pin the behaviour that must not change.

### `navigator_auth/exclusions.py` (CREATE)
```python
"""Authentication exclusions: which requests skip authentication and ABAC."""

import fnmatch
from collections.abc import Iterable

from aiohttp import web

from .conf import AUTH_EXCLUDE_LIST_KEY, AUTH_EXCLUDE_METHODS_KEY


def exclude_methods(app: web.Application, path: str, methods: Iterable[str]) -> None:
    """Exclude ``path`` from authentication for ``methods`` only.

    Methods are added to those already registered for the path. ``GET`` does not imply
    ``HEAD``. Works before and after ``AuthHandler.setup()``.

    Args:
        app: The aiohttp Application.
        path: URL pattern (fnmatch glob).
        methods: HTTP method names, in any case.

    Raises:
        ValueError: ``methods`` is empty or is a plain string.
    """
    if isinstance(methods, (str, bytes)):
        raise ValueError("exclude_methods expects a collection of HTTP methods, not a string.")
    names = {method.upper() for method in methods}
    if not names:
        raise ValueError("exclude_methods needs at least one HTTP method.")
    app.setdefault(AUTH_EXCLUDE_METHODS_KEY, {}).setdefault(path, set()).update(names)


def is_excluded(request: web.Request) -> bool:
    """Tell whether the request skips authentication.

    Args:
        request: The incoming request.

    Returns:
        True when the path matches the exclude list, which covers every method, or a
        method-limited entry registered for the request's method.
    """
    app, path = request.app, request.path
    if any(fnmatch.fnmatch(path, pattern) for pattern in app.get(AUTH_EXCLUDE_LIST_KEY, ())):
        return True
    limited = app.get(AUTH_EXCLUDE_METHODS_KEY) or {}
    return any(request.method in names and fnmatch.fnmatch(path, pattern) for pattern, names in limited.items())
```
**Why this shape**: a second key keeps the list a list of strings, which AC2 requires. An empty `methods` is an error because it would silently exclude nothing.

### `navigator_auth/conf.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'AUTH_EXCLUDE_LIST_KEY = "auth_exclude_list"' navigator_auth/conf.py)
# AFTER — insert below `AUTH_EXCLUDE_LIST_KEY = "auth_exclude_list"` (verified: navigator_auth/conf.py:55)
### Method-limited exclusions: {pattern: {methods}}. See navigator_auth/exclusions.py.
AUTH_EXCLUDE_METHODS_KEY = "auth_exclude_methods"
```
**Why**: both keys live together.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'def add_exclude_list(self, path: str) -> None:' navigator_auth/auth.py)
# REPLACE the signature at navigator_auth/auth.py:1583 and start the body with the delegation
    def add_exclude_list(self, path: str, methods: Optional[Iterable[str]] = None) -> None:
        # FILL IN: extend the docstring with ``methods`` — bounded by the spec skeleton
        if methods is not None:
            exclude_methods(self.app, path, methods)
            return
        # the existing body stays below

# occurrences: 1 (verified: grep -c 'def remove_exclude_list(self, path: str) -> None:' navigator_auth/auth.py)
# In remove_exclude_list (navigator_auth/auth.py:1593), after the existing try/except:
        (self.app.get(AUTH_EXCLUDE_METHODS_KEY) or {}).pop(path, None)

# occurrences: 1 (verified: grep -c 'for pattern in request.app.get(AUTH_EXCLUDE_LIST_KEY, ()):' navigator_auth/auth.py)
# REPLACE the loop at navigator_auth/auth.py:1693-1696
        if is_excluded(request):
            self._mark_authz(request, "exclude_list")
            return True
```
**Why**: `register_exclusions` and the providers call `add_exclude_list(path)`, so the new argument must be optional. Import `exclude_methods` and `is_excluded` from `.exclusions`, and add `AUTH_EXCLUDE_METHODS_KEY` to the `.conf` import.

### `navigator_auth/backends/abstract.py`, `navigator_auth/abac/middleware.py`, `navigator_auth/decorators.py` (MODIFY)
```python
# occurrences: 1 in each file (verified with grep -c)
# backends/abstract.py:472-474 — REPLACE the loop
        if is_excluded(request):
            return True

# abac/middleware.py:44-46 — REPLACE the loop
    if is_excluded(request):
        return await handler(request)

# decorators.py:29-30 — REPLACE the two body lines; keep the function, it is used by the decorators
    return is_excluded(request)
```
**Why**: a reader left behind would authenticate, or authorize, a request the others let through.

### FILL IN checklist
- [ ] `auth.py::add_exclude_list` — docstring for `methods`; bounded by the spec skeleton
- [ ] `tests/unit/test_exclusions.py` — test bodies; bounded by AC1–AC3

---

## Acceptance Criteria

- [ ] A `GET`-limited exclusion lets `GET` through in the four readers and no other method, `HEAD` included (AC1).
- [ ] List entries behave as before for every method (AC2).
- [ ] An exclusion registered before `AuthHandler.setup()` is still active after it (AC3).
- [ ] No unused imports remain in the changed files.
- [ ] The Validation Commands pass.

---

## Validation Commands

- `pytest tests/unit/test_exclusions.py -q`
- `pytest tests/unit/test_exclude_list_mutations.py -q`
- `pytest tests/unit/test_exclude_provider.py -q`
- `pytest tests/unit/test_is_authenticated_exclude.py -q`
- `pytest tests/test_abac_middleware_order.py -q`
- `pytest tests/test_abac_middleware_404.py -q`

---

## Test Specification

```python
# tests/unit/test_exclusions.py
def test_method_limited_exclusion(): ...            # GET True; HEAD, POST, PUT, PATCH, DELETE False; /path/1 and /path-x False
def test_plain_exclusion_unchanged(): ...           # a list entry matches every method
def test_registration_order_and_removal(): ...      # survives AuthHandler.setup(); removal clears both; "" / [] / "GET" raise ValueError
async def test_every_reader_honours_methods(): ...  # the four readers agree, for GET and for POST
```

Build `AuthHandler` as `_auth()` does in `tests/test_abac_middleware_order.py` (`enable_authdb=False`).

---

## Agent Instructions

1. Work in the feature worktree (`parrot sdd worktree ensure --slug tenant-clients-manager --feature-id FEAT-133`), never on `dev`.
2. Read the spec, and check that every `Depends-on` task is `"done"` in `sdd/tasks/index/tenant-clients-manager.json`.
3. Verify the Codebase Contract before writing code. If something moved, update the contract first.
4. Implement from the blueprint and complete every `FILL IN`. Never change a signature or a path it fixes.
5. Run the Validation Commands with `.venv` active. Do not run the whole suite: it hangs.
6. Commit only the files this task lists, then close with `parrot sdd task close TASK-303 tenant-clients-manager verified`.
7. Fill in the Completion Note and commit the staged SDD state.

---

## Completion Note


- Task: TASK-303
- Feature: tenant-clients-manager
- Implementation SHA: 8ef8856c0c92c41dbc083551056bec2c649ec3cd
- Closed at (UTC): 2026-12-24T05:01:50+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: kimi-k3 · Backend: nova · Model: us.moonshotai.kimi-k3 · Attempts: 1 · Duration: 181.8s · Tokens: 2902293 in / 22379 out |
