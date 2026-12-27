# TASK-314: Standalone `troctoken_middleware`: access-only v2 validation

**Feature**: FEAT-134 — TrocToken v2 — AES-256-GCM and mandatory key replacement
**Spec**: `sdd/specs/troctoken-v2.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-312
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 4, standalone half. `middlewares/troc.py` builds a cipher from `PARTNER_KEY` at import time and its
strategy accepts tokens from the query string. Both become an access-only check with a mandatory identity resolver.

---

## Scope

**Ladder**: R7 · reuses strategy `navigator_auth/middlewares/strategies.py:145` · est. ~45 LOC

- Rebuild `TrocTokenStrategy` on `TrocTokenCodec` and the shared extractor.
- Remove the import-time `CIPHER` and the cipher injection.
- Require `user_fn` and `protected_routes`, and match the returned identity to the authorized subject.
- Convert the strategy and compatibility tests.

**NOT in scope**: `unified.py` and the other strategies. The backend middleware (TASK-312).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/middlewares/strategies.py` | MODIFY | `TrocTokenStrategy` on the codec |
| `navigator_auth/middlewares/troc.py` | MODIFY | Mandatory resolver, no import-time secret |
| `tests/unit/middlewares/test_strategies.py` | MODIFY | v2 strategy tests |
| `tests/unit/middlewares/test_backward_compat.py` | MODIFY | Constructor contract |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `30d8575` (dev). Use these names verbatim; verify anything not listed before using it.
> Line numbers in files an earlier task edits will have moved: locate the anchor by its text.

### Verified Imports
```python
from navigator_auth.exceptions import ConfigError, InvalidAuth           # verified: navigator_auth/exceptions.py:45,78
from navigator_auth.libs.troctoken import TrocTokenCodec                  # created by TASK-311
from navigator_auth.libs.troc_keys import ACCESS, TrocKeyRing             # created by TASK-310
from navigator_auth.backends.troc import extract_troc_v2                  # created by TASK-312 — import INSIDE extract()
from .unified import UnifiedAuthMiddleware                                # verified: navigator_auth/middlewares/troc.py:6
```

### Existing Signatures to Use
```python
# navigator_auth/middlewares/strategies.py
class TokenStrategy(ABC):                       # line 15
    query_params: frozenset = frozenset()       # line 28
    def should_enforce(self, request, protected_routes) -> bool   # line 46, request.path in protected_routes
class TrocTokenStrategy(TokenStrategy)          # line 145
# navigator_auth/middlewares/unified.py:44 — __call__ order:
#   valid_routes -> strategy.extract (on EVERY route) -> should_enforce -> 403 "Missing credentials" without token
#   -> strategy.validate -> user = await self._fn(payload, request) -> 403 when falsy
```

### Does NOT Exist
- ~~`TrocTokenStrategy(cipher=...)`~~ and ~~`max_age=`~~ — removed; the codec owns both
- ~~a module-level `CIPHER`~~ — remove it
- ~~a top-level import of `backends.troc` in `strategies.py`~~ — `backends/oauth2/backend.py:113` imports this package, so it would be circular

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/middlewares/strategies.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/middlewares/troc.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/middlewares/test_strategies.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/middlewares/test_backward_compat.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/middlewares/strategies.py#TrocTokenStrategy.__init__",
    "sym:navigator_auth/middlewares/strategies.py#TrocTokenStrategy.extract",
    "sym:navigator_auth/middlewares/strategies.py#TrocTokenStrategy.validate",
    "sym:navigator_auth/middlewares/troc.py#troctoken_middleware.__init__"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- `extract` runs on unprotected routes too, so it must return `(None, None)` for every request that is not a Troc attempt.
- A mismatched, inactive or missing user is the same 401 as a bad token. Only a missing credential is 403.
- `user_fn` now receives projected claims, not decrypted text. TASK-317 documents this break.
- `IdentityStoreUnavailable` or an unexpected resolver error is 503 with no cause text.

---

## Implementation Blueprint

> Write each block to its declared path nearly verbatim, then complete every `# FILL IN:` marker.
> Never change a signature, class name or file path fixed here.

### Steps (in order)
1. Rewrite the strategy — *why*: it is the standalone reader of the same credential.
2. Rewrite the middleware constructor — *why*: a missing resolver must fail at construction, not on a request.
3. Remove imports left unused in `strategies.py` — *why*: `TROCTOKEN_MAX_AGE`, `check_issued_at` and `AuthExpired` served only the old class; `json` is still used at line 368.
4. Convert the tests — *why*: they pin the removed injection hook.

### `navigator_auth/middlewares/strategies.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'class TrocTokenStrategy(TokenStrategy):' navigator_auth/middlewares/strategies.py)
# REPLACE this whole class, including _check_age `class TrocTokenStrategy(TokenStrategy):` (verified: navigator_auth/middlewares/strategies.py:145)
class TrocTokenStrategy(TokenStrategy):
    """Enforce access-only v2 on configured routes."""

    def __init__(self, codec: TrocTokenCodec) -> None:
        """Require a validated codec without an alternate decryptor hook."""
        if not isinstance(codec, TrocTokenCodec):
            raise ConfigError("TrocTokenStrategy requires a TrocTokenCodec")
        self._codec = codec

    def extract(self, request: web.Request) -> tuple[str | None, str | None]:
        """Apply the shared extractor and reject conflicting credentials."""
        # Imported here: navigator_auth.backends imports this package.
        from navigator_auth.backends.troc import extract_troc_v2  # pylint: disable=import-outside-toplevel

        token = extract_troc_v2(request)
        return (None, None) if token is None else (token, "TrocToken")

    async def validate(self, token: str, scheme: str | None, app: web.Application) -> dict:
        """Require TrocToken scheme and access context. Return projected claims or uniform 401."""
        if scheme != "TrocToken":
            raise web.HTTPUnauthorized(reason="Invalid Token")
        try:
            return self._codec.open(token, purpose=ACCESS)
        except InvalidAuth:
            raise web.HTTPUnauthorized(reason="Invalid Token") from None
```
**Why**: `query_params` keeps the empty default, so the middleware no longer rewrites `?auth=` on unrelated requests.

### `navigator_auth/middlewares/troc.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'CIPHER = Cipher(PARTNER_KEY, type=CYPHER_TYPE)' navigator_auth/middlewares/troc.py)
# REPLACE the whole file; this import-time line must disappear `CIPHER = Cipher(PARTNER_KEY, type=CYPHER_TYPE)` (verified: navigator_auth/middlewares/troc.py:9)
"""Standalone TrocToken v2 middleware (access credentials only)."""
import logging
from collections.abc import Callable, Mapping

from aiohttp import web

from navigator_auth import conf
from navigator_auth.exceptions import ConfigError, IdentityStoreUnavailable
from navigator_auth.libs.troc_keys import TrocKeyRing
from navigator_auth.libs.troctoken import TrocTokenCodec
from .strategies import TrocTokenStrategy
from .unified import UnifiedAuthMiddleware


class troctoken_middleware(UnifiedAuthMiddleware):
    """Construct an access validator with a mandatory identity resolver."""

    def __init__(self, user_fn: Callable, protected_routes: tuple):
        """Reject missing resolver or empty protection set. Wrap resolver with active subject matching."""
        if not callable(user_fn) or not protected_routes:
            raise ConfigError("troctoken_middleware requires user_fn and protected_routes")

        async def resolve(claims: dict, request: web.Request):
            """Return the active user that matches the authorized subject."""
            # FILL IN: await user_fn(claims, request); IdentityStoreUnavailable or any unexpected error
            #   -> HTTPServiceUnavailable, logging the type name only; web.HTTPException passes through
            # FILL IN: read user_id from a Mapping or an attribute; falsy user, other id or a false
            #   is_active -> HTTPUnauthorized(reason="Invalid Token") — bounded by AC5

        codec = TrocTokenCodec(TrocKeyRing.from_config(), conf.TROCTOKEN_MAX_AGE)
        super().__init__(
            strategy=TrocTokenStrategy(codec),
            user_fn=resolve,
            protected_routes=tuple(p for p in protected_routes if p != "/api/v1/login"),
        )
```
**Why**: The login endpoint is left to the login handler, as the spec requires. For the active check, import `user_is_active` from `navigator_auth.backends.abstract` inside `resolve`, for the same circular-import reason.

### `tests/unit/middlewares/test_strategies.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'class TestTrocTokenStrategy:' tests/unit/middlewares/test_strategies.py)
# REPLACE this class `class TestTrocTokenStrategy:` (verified: tests/unit/middlewares/test_strategies.py:132)
class TestTrocTokenStrategy:
    # FILL IN: codec from a synthetic ring (login key + access key with subjects [42]) via monkeypatched conf
    # FILL IN: header extraction; unrelated Bearer and ?auth= alone -> (None, None); mixed credentials -> 403
    # FILL IN: valid access token -> claims; login ticket, legacy RNC hex, expired token and wrong scheme -> 401
    #   with the same reason — bounded by spec §4 "Access isolation"
    ...
```
**Why**: Replaces every cipher-mock test, including the one TASK-309 renamed.

### `tests/unit/middlewares/test_backward_compat.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'class TestTrocMiddlewareCompat:' tests/unit/middlewares/test_backward_compat.py)
# REPLACE this class `class TestTrocMiddlewareCompat:` (verified: tests/unit/middlewares/test_backward_compat.py:75)
class TestTrocMiddlewareCompat:
    # FILL IN: the module imports with no Troc setting; construction without user_fn, without protected_routes
    #   or without a keyring -> ConfigError
    # FILL IN: matching active user -> handler runs with request.user; other id, inactive or None -> 401;
    #   missing credential on a protected route -> 403; resolver outage -> 503
    # FILL IN: an unprotected route is untouched — bounded by AC5
    ...
```
**Why**: The import name stays; the constructor contract is stricter.

### FILL IN checklist
- [ ] `middlewares/troc.py::resolve` — error mapping and identity match; bounded by AC5
- [ ] `test_strategies.py` — bounded by spec §4 "Access isolation"
- [ ] `test_backward_compat.py` — bounded by AC5

---

## Acceptance Criteria

- [ ] `import navigator_auth.middlewares.troc` needs no secret.
- [ ] Login tickets, legacy tokens and mismatched identities are refused (spec AC1, AC5).
- [ ] Unrelated requests keep their routing.
- [ ] Importing `navigator_auth.middlewares` first and importing `navigator_auth.backends` first both work in a fresh interpreter.

---

## Validation Commands

- `pytest tests/unit/middlewares/test_strategies.py -q`
- `pytest tests/unit/middlewares/test_backward_compat.py -q`

---

## Test Specification

See the two test blocks.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug troctoken-v2 --feature-id FEAT-134`).
2. Read the spec §2 and this task's module in §3; check that every Depends-on task is `"done"` in `sdd/tasks/index/troctoken-v2.json`.
3. Re-verify the Codebase Contract, then implement from the blueprint and complete every `# FILL IN:`.
4. `source .venv/bin/activate` before any Python command; run the Validation Commands.
5. Commit only the files listed above; close with `parrot sdd task close TASK-314 troctoken-v2 verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-314
- Feature: troctoken-v2
- Implementation SHA: eb8827d00794a4c2e998c09caa27c8ff87b50997
- Closed at (UTC): 2026-12-26T16:47:42+00:00
- Fix commits: 469c38e5ad81b2883375de0861798e2df7b1d48b

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| review_feedback | coder-feedback:2b1048c15d2b52d494a9ff21 (resolver denial is 401; fix 469c38e; 308 tests pass) |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 510.9s · Tokens: n/a |
