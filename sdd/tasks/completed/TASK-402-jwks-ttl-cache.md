# TASK-402: JWKS and discovery cache with TTL and unknown-kid refresh

**Feature**: FEAT-144 — Entra resource bearer, Basic-transported API keys and API-key rotation
**Spec**: `sdd/specs/entra-resource-bearer-apikey-rotation.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-401
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 2 (AC5). `get_jwks` is an unbounded-lifetime `lru_cache` and discovery is fetched on every miss; a key rollover needs a restart. This task replaces it with bounded TTL caches, a throttled refresh for an unknown `kid`, bounded stale use on transient failures, and moves the one blocking call in `ADFSAuth.auth_callback` off the event loop.

---

## Scope

- Replace `@functools.lru_cache` on `get_jwks` with two process-local caches (discovery by discovery URL, keys by JWKS URI; 128 entries each; monotonic time).
- Keep the positional signatures of `get_jwks`, `get_jwk`, `get_public_key`; add keyword-only `force` to `get_jwks`; add `clear_jwks_cache()` and keep `get_jwks.cache_clear` as an alias of it.
- Per-URL locking across executor threads: concurrent misses share one fetch and its result, including a failure; no global lock during network I/O; explicit request timeouts.
- Validate before publishing: HTTP status, `jwks_uri` present, `keys` a non-empty list of objects. A bad response never replaces a good entry.
- Unknown non-empty `kid` on a warm entry: one forced refresh and one retry, throttled per URI by `JWKS_KID_REFRESH_MIN_SECONDS` (cooldown reserved before I/O, also on failure). Then `InvalidToken("Unknown kid")`.
- Transient fetch failure: reuse the last good document until its age reaches twice the TTL; a failure never resets the age. No usable document → raise `JWKSUnavailable(InvalidToken)`.
- In `ADFSAuth.auth_callback` run `get_public_key` through `loop.run_in_executor`.
- Tests `test_jwks_ttl_and_kid_refresh` and `test_jwks_concurrent_refresh` in `tests/test_jwks_cache.py`.

**NOT in scope**: the Entra verifier (TASK-408); changing `ExternalAuth._verify_jwt` (it already offloads at `external.py:1527`).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/jwksutils.py` | MODIFY | TTL caches, refresh rules, JWKSUnavailable |
| `navigator_auth/backends/adfs.py` | MODIFY | Offload the key lookup |
| `tests/test_jwks_cache.py` | CREATE | Cache tests with a fake clock |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `ef5383c` (branch `dev`). Use these imports and signatures verbatim. Verify anything
> not listed here before using it.

### Verified Imports
```python
import threading, time                                     # stdlib
import requests                                            # verified: navigator_auth/backends/jwksutils.py:5
from navigator_auth.conf import JWKS_CACHE_TTL, JWKS_KID_REFRESH_MIN_SECONDS   # created by TASK-401
from navigator_auth.backends.jwksutils import get_public_key                  # verified: navigator_auth/backends/adfs.py:36
```

### Existing Signatures to Use
```python
# navigator_auth/backends/jwksutils.py
class InvalidToken(Exception):                                                              # line 14
def _fetch_discovery_meta(tenant_id=None, discovery_url: str = None):                       # line 60 (requests.get(..., timeout=60))
def get_kid(token):                                                                         # line 75
def get_jwks_uri(tenant_id: str = None, discovery_url: str = None):                         # line 84
@functools.lru_cache                                                                        # line 94
def get_jwks(tenant_id: str = None, discovery_url: str = None, jwks_url: str = None):       # line 95
def get_jwk(kid, tenant_id: str = None, discovery_url: str = None, jwks_url: str = None):   # line 114
def get_public_key(token, tenant_id: str = None, discovery_url: str = None, jwks_url: str = None):   # line 121

# navigator_auth/backends/adfs.py:239 (inside async def auth_callback)
            public_key = get_public_key(access_token, self.tenant_id, self.discovery_oid_uri)
# navigator_auth/backends/external.py:1527 — existing offload pattern: public_key = await loop.run_in_executor(
# tests/test_azure_token_verifier.py:44-45 — autouse fixture _clear_jwks_cache calls get_jwks.cache_clear()
```

### Does NOT Exist
- ~~`clear_jwks_cache`, `JWKSUnavailable`, a `force` parameter~~ — added here
- ~~an async HTTP client in `jwksutils`~~ — keep `requests`; callers run it in an executor
- ~~caching by token or by `kid`~~ — forbidden: keys are cached by JWKS URI only
- ~~`cachetools`~~ — not a dependency; use a dict plus insertion-order eviction

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/jwksutils.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/adfs.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_jwks_cache.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/jwksutils.py#get_jwks",
    "sym:navigator_auth/backends/jwksutils.py#get_jwk",
    "sym:navigator_auth/backends/jwksutils.py#get_public_key"
  ]
}
```

---

## Implementation Notes

- Existing suites patch or clear this module (`tests/test_azure_token_verifier.py`, `test_external_verify_helpers.py`, `test_google_token_verifier.py`, `test_oauth2_jwks.py`, `test_adfs_login_state.py`): they must pass unchanged.
- Make the clock injectable (module-level `_now = time.monotonic`) so tests advance time without sleeping.
- A per-URL `threading.Lock` held during that URL's fetch is correct; the lock that guards the dict of locks must never be held during I/O.
- Never log a token or the response body of a failed fetch at a level above debug.

---

## Implementation Blueprint

> Write each block to its path nearly verbatim, then complete every `# FILL IN:` marker. Never change
> a signature, class name or file path fixed here.

### Steps (in order)
1. Add `JWKSUnavailable` and the cache state — *why*: callers must tell "provider down" from "key not found".
2. Rewrite `get_jwks` on the caches and attach `cache_clear`.
3. Rewrite `get_jwk` with the single forced retry.
4. Offload the ADFS call.
5. Write the tests with a fake clock and a counting fake `requests.get`.

### `navigator_auth/backends/jwksutils.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '^class InvalidToken(Exception):' navigator_auth/backends/jwksutils.py — line 14)
# AFTER — insert below the body of `class InvalidToken(Exception):` (line 15 `    pass`)
class JWKSUnavailable(InvalidToken):
    """The provider's discovery or key document could not be fetched and no usable copy is cached."""


_CACHE_MAX: int = 128
_REQUEST_TIMEOUT: tuple[float, float] = (5.0, 10.0)
_now = time.monotonic
_guard = threading.Lock()                  # protects the dicts below, never held during I/O
_url_locks: dict[str, threading.Lock] = {}
_documents: dict[str, tuple[float, dict]] = {}      # url -> (fetched_at, document); discovery and JWKS
_next_forced: dict[str, float] = {}                 # JWKS uri -> earliest next forced refresh
_next_retry: dict[str, float] = {}                  # url -> earliest next fetch after a failure


def clear_jwks_cache() -> None:
    """Reset the process-local cache and refresh limits between tests."""
    with _guard:
        for state in (_url_locks, _documents, _next_forced, _next_retry):
            state.clear()


def _cached_document(url: str, validate: Callable[[dict], None], *, force: bool = False) -> dict:
    """Return the document at ``url`` from cache or network, applying TTL, stale and back-off rules.

    Raises:
        JWKSUnavailable: No fresh document could be fetched and no stale one is usable.
    """
    # FILL IN: per-URL lock; fresh entry and not force -> return; honour _next_retry and _next_forced;
    # fetch with _REQUEST_TIMEOUT, raise_for_status, validate() before publishing; on failure reuse an
    # entry younger than 2 * JWKS_CACHE_TTL without touching its timestamp — bounded by AC5.
    raise NotImplementedError

# occurrences: 1 (verified: grep -c '^@functools.lru_cache' navigator_auth/backends/jwksutils.py — line 94)
# REPLACE lines 94-111 (the decorator and the whole `get_jwks` function) WITH
def get_jwks(tenant_id: str | None = None, discovery_url: str | None = None,
             jwks_url: str | None = None, *, force: bool = False) -> dict:
    """Return the JWKS document. Forced fetches respect the per-URI cooldown."""
    uri = jwks_url or get_jwks_uri(tenant_id, discovery_url)
    return _cached_document(uri, _validate_jwks, force=force)


get_jwks.cache_clear = clear_jwks_cache  # kept for callers written against the lru_cache

# occurrences: 1 (verified: grep -c '^def get_jwk(kid, tenant_id' navigator_auth/backends/jwksutils.py — line 114)
# REPLACE lines 114-118 (the whole `get_jwk` function) WITH
def get_jwk(kid: str, tenant_id: str | None = None, discovery_url: str | None = None,
            jwks_url: str | None = None) -> dict:
    """Resolve a signing key or raise InvalidToken."""
    # FILL IN: look up; on a miss with a non-empty kid on a document that was served from cache,
    # one get_jwks(..., force=True) and one more look-up; else InvalidToken("Unknown kid").
    raise NotImplementedError
```
**Why**: One helper serves discovery and key documents so both get the same bounds. FILL IN also: `_validate_jwks`, `_validate_discovery`, routing `_fetch_discovery_meta` through `_cached_document`, and adding `import threading`, `import time`, `from collections.abc import Callable`, `from ..conf import JWKS_CACHE_TTL, JWKS_KID_REFRESH_MIN_SECONDS`; remove `import functools` if unused.

### `navigator_auth/backends/adfs.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'public_key = get_public_key(access_token, self.tenant_id, self.discovery_oid_uri)' navigator_auth/backends/adfs.py — line 239)
# REPLACE that line WITH
            public_key = await asyncio.get_running_loop().run_in_executor(
                None, get_public_key, access_token, self.tenant_id, self.discovery_oid_uri
            )
# FILL IN: add `import asyncio` to the module imports if absent (check with grep -n '^import asyncio' navigator_auth/backends/adfs.py).
```
**Why**: `get_public_key` does synchronous HTTP; inside `async def auth_callback` it blocks the event loop.

### FILL IN checklist
- [ ] `_cached_document`
- [ ] `_validate_jwks` / `_validate_discovery` and discovery caching
- [ ] `get_jwk` retry
- [ ] `tests/test_jwks_cache.py`

---

## Acceptance Criteria

- [ ] A rolled-over key is found after the TTL, and immediately through the unknown-`kid` refresh, without restart.
- [ ] Within the cooldown a second unknown `kid` for the same URI causes no request; a different URI is not throttled.
- [ ] Ten concurrent misses for one URI perform one request, also when it fails.
- [ ] A malformed, empty or non-200 response never replaces a good entry; a removed key disappears after a successful refresh.
- [ ] A failing provider serves known keys until twice the TTL, then raises `JWKSUnavailable`.
- [ ] `get_jwks.cache_clear()` and `clear_jwks_cache()` reset everything.
- [ ] `ADFSAuth.auth_callback` performs no synchronous HTTP on the loop.
- [ ] The five existing verifier suites pass unchanged.
- [ ] `ruff check` passes on every Python file this task touches.

---

## Validation Commands

- `pytest tests/test_jwks_cache.py -q`
- `pytest tests/test_azure_token_verifier.py -q`
- `pytest tests/test_external_verify_helpers.py -q`
- `pytest tests/test_google_token_verifier.py -q`
- `pytest tests/test_oauth2_jwks.py -q`
- `pytest tests/test_adfs_login_state.py -q`

---

## Test Specification

```python
# tests/test_jwks_cache.py
import threading
import pytest
from navigator_auth.backends import jwksutils

class _Clock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t

@pytest.fixture
def clock(monkeypatch):
    c = _Clock(); monkeypatch.setattr(jwksutils, "_now", c); jwksutils.clear_jwks_cache()
    yield c
    jwksutils.clear_jwks_cache()

def test_jwks_ttl_and_kid_refresh(clock, monkeypatch):
    ...  # FILL IN: counting fake requests.get; static jwks_url and discovery paths; cold/warm miss,
         # rollover, removed key, cooldown, stale limit, malformed documents, cache_clear alias

def test_jwks_concurrent_refresh(clock, monkeypatch):
    ...  # FILL IN: threads + a gate Event in the fake fetch; one attempt per URI even on failure
```

---

## Agent Instructions

1. Work in the FEAT-144 feature worktree
   (`parrot sdd worktree ensure --slug entra-resource-bearer-apikey-rotation --feature-id FEAT-144`), never on `dev`.
2. Read the spec section named in Context. Check every `Depends-on` task is `done` in
   `sdd/tasks/index/entra-resource-bearer-apikey-rotation.json`.
3. Re-verify the Codebase Contract before writing code; if something moved, fix the contract first.
4. Implement from the blueprint, complete every `FILL IN`, run the Validation Commands.
5. Stage only the files this task lists. Close with
   `parrot sdd task close TASK-402 entra-resource-bearer-apikey-rotation verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-402
- Feature: entra-resource-bearer-apikey-rotation
- Implementation SHA: dfa856d7bdd02a96e0e5842dee1f6060d8b73ccd
- Closed at (UTC): 2026-12-28T16:29:10+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 456s · Tokens: n/a |
