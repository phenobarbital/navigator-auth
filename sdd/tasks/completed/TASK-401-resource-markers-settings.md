# TASK-401: Resource transport markers, Entra mechanism and settings

**Feature**: FEAT-144 — Entra resource bearer, Basic-transported API keys and API-key rotation
**Spec**: `sdd/specs/entra-resource-bearer-apikey-rotation.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (1-2h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 1 and §2 "Settings". Adds the two opt-in markers a resource route uses, the `entra` mechanism constant and the seven settings with their startup validation. Every other task imports from here.

---

## Scope

- Add `allow_basic_apikeys`, `allow_entra_bearer`, `AllowBasicAPIKeysMixin`, `AllowEntraBearerMixin` to `navigator_auth/decorators.py`, same shape as `allow_apikeys` (no wrapper, bare or called).
- Add `AUTH_MECHANISM_ENTRA = "entra"` and the seven settings to `navigator_auth/conf.py`.
- Validate at import, raising `ConfigError`: with audiences configured, exactly one tenant GUID (never `common`/`organizations`/`consumers` or a domain), client ids are GUIDs, each audience is a URI (v1) or a GUID (v2), scope is one non-empty token; `JWKS_CACHE_TTL` and `JWKS_KID_REFRESH_MIN_SECONDS` positive integers; grace an integer in 0–720.
- Expose the partition as `ENTRA_RESOURCE_AUDIENCES_V1` (URIs) and `ENTRA_RESOURCE_AUDIENCES_V2` (GUIDs).
- Tests `test_markers_set_attributes` and `test_resource_settings` in `tests/test_resource_credentials_markers.py`.

**NOT in scope**: any use of the markers or settings (TASK-402 … TASK-409).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/decorators.py` | MODIFY | Two markers and two mixins |
| `navigator_auth/conf.py` | MODIFY | Mechanism constant, settings, validation |
| `tests/test_resource_credentials_markers.py` | CREATE | Marker and settings tests |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `ef5383c` (branch `dev`). Use these imports and signatures verbatim. Verify anything
> not listed here before using it.

### Verified Imports
```python
from navigator_auth.exceptions import ConfigError      # verified: navigator_auth/conf.py:15
from navigator_auth.decorators import allow_apikeys    # verified: tests/test_apikey_authorization.py:30
from uuid import UUID                                   # stdlib
```

### Existing Signatures to Use
```python
# navigator_auth/decorators.py
def allow_apikeys(handler: F = None) -> F:        # line 667 — the shape to copy (inner _mark, "return _mark if handler is None else _mark(handler)")
class AllowAPIKeysMixin:                          # line 688 —  __allow_apikeys__: bool = True

# navigator_auth/conf.py
AUTH_MECHANISM_DJANGO = "django"                  # line 122
AZURE_ADFS_TENANT_ID = config.get("AZURE_ADFS_TENANT_ID", fallback="common")                    # line 453
AZURE_ADFS_DOMAIN = config.get("AZURE_ADFS_DOMAIN", fallback="contoso.onmicrosoft.com")          # line 455
AUTHORIZATION_BACKENDS = [e.strip() for e in config.get("AUTHORIZATION_BACKENDS", fallback="").split(",") if e.strip()]   # line 221 — list idiom
HSTS_MAX_AGE = config.getint("HSTS_MAX_AGE", fallback=31536000)                                   # line 96 — integer idiom
raise ConfigError("Invalid AUTH_PWD_ALGORITHM")                                                   # line 392 — startup refusal idiom
```

### Does NOT Exist
- ~~`allow_basic_apikeys`, `allow_entra_bearer`, their mixins, `AUTH_MECHANISM_ENTRA`~~ — added here
- ~~any `ENTRA_RESOURCE_*`, `JWKS_*` or `APIKEY_ROTATION_GRACE_HOURS` setting~~ — added here
- ~~a list helper in `conf.py`~~ — use the comprehension idiom of line 221
- ~~multi-tenant acceptance~~ — more than one tenant is a startup error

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
      "path": "navigator_auth/conf.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_resource_credentials_markers.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/decorators.py#allow_apikeys",
    "sym:navigator_auth/decorators.py#AllowAPIKeysMixin"
  ]
}
```

---

## Implementation Notes

- Validation must run only when `ENTRA_RESOURCE_AUDIENCES` is non-empty; the default configuration (`AZURE_ADFS_TENANT_ID=common`, no audiences) must import cleanly and leave the tenant list empty.
- `config.getint` raises on a non-integer; convert that into `ConfigError` naming the setting, never the value.
- Put the validation in one private function `_validate_resource_settings(...)` taking the values as parameters so the tests call it without reloading the module.
- The marker never wraps: a decorator returning a new function would lose the attribute on the routed handler.

---

## Implementation Blueprint

> Write each block to its path nearly verbatim, then complete every `# FILL IN:` marker. Never change
> a signature, class name or file path fixed here.

### Steps (in order)
1. Add the markers after `AllowAPIKeysMixin` — *why*: same neighbourhood and same contract.
2. Add the constant after `AUTH_MECHANISM_DJANGO`.
3. Add settings and validation after the Azure block — *why*: the tenant default reads `AZURE_ADFS_TENANT_ID`.
4. Write the tests.

### `navigator_auth/decorators.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '^class AllowAPIKeysMixin:' navigator_auth/decorators.py — line 688)
# AFTER — insert below the body of `class AllowAPIKeysMixin:` (after the line `    __allow_apikeys__: bool = True`, line 691)
def allow_basic_apikeys(handler: F = None) -> F:
    """Mark a handler as reachable with an API key sent as the Basic password.

    Sets ``__allow_basic_apikeys__ = True`` and returns the handler itself, without a wrapper.
    Independent of :func:`allow_apikeys`: a route accepts only the transports it is marked for.

    Args:
        handler: The function or view class. When omitted, the decorator itself is returned.

    Returns:
        The same handler, marked, or the decorator when used as a factory.
    """

    def _mark(target: F) -> F:
        target.__allow_basic_apikeys__ = True
        return target

    return _mark if handler is None else _mark(handler)


def allow_entra_bearer(handler: F = None) -> F:
    """Mark a handler as reachable with an Entra access token for the configured resource.

    Sets ``__allow_entra_bearer__ = True`` and returns the handler itself, without a wrapper.

    Args:
        handler: The function or view class. When omitted, the decorator itself is returned.

    Returns:
        The same handler, marked, or the decorator when used as a factory.
    """

    def _mark(target: F) -> F:
        target.__allow_entra_bearer__ = True
        return target

    return _mark if handler is None else _mark(handler)


class AllowBasicAPIKeysMixin:
    """Class-based views inheriting this accept an API key as the Basic password."""

    __allow_basic_apikeys__: bool = True


class AllowEntraBearerMixin:
    """Class-based views inheriting this accept an Entra resource access token."""

    __allow_entra_bearer__: bool = True
```
**Why**: Names and attributes are the contract QuerySource FEAT-188 imports (rows NA-1, NA-2); they are fixed.

### `navigator_auth/conf.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '^AUTH_MECHANISM_DJANGO = "django"' navigator_auth/conf.py — line 122)
# AFTER — insert below `AUTH_MECHANISM_DJANGO = "django"`
AUTH_MECHANISM_ENTRA = "entra"

# occurrences: 1 (verified: grep -c '^AZURE_ADFS_DOMAIN = config.get' navigator_auth/conf.py — line 455)
# AFTER — insert below `AZURE_ADFS_DOMAIN = config.get("AZURE_ADFS_DOMAIN", fallback="contoso.onmicrosoft.com")`
### Resource credentials (FEAT-144)
def _csv(name: str) -> list[str]:
    """Trimmed, non-empty comma-separated values of one setting."""
    return [e.strip() for e in config.get(name, fallback="").split(",") if e.strip()]


def _validate_resource_settings(
    audiences: list[str], tenants: list[str], scope: str, client_ids: list[str]
) -> tuple[list[str], list[str]]:
    """Return the (v1 URI, v2 GUID) audience partition, or raise ConfigError.

    Raises:
        ConfigError: Naming the invalid setting, never its value.
    """
    # FILL IN: no audiences -> ([], []) without further checks; otherwise enforce the rules of the
    # task Scope item 3 — bounded by test_resource_settings.
    raise NotImplementedError


ENTRA_RESOURCE_AUDIENCES = _csv("ENTRA_RESOURCE_AUDIENCES")
# FILL IN: ENTRA_RESOURCE_TENANTS (default [AZURE_ADFS_TENANT_ID] only when it is a GUID),
# ENTRA_RESOURCE_SCOPE (default "user_impersonation"), ENTRA_RESOURCE_CLIENT_IDS,
# ENTRA_RESOURCE_AUDIENCES_V1 / _V2 from _validate_resource_settings, JWKS_CACHE_TTL (3600),
# JWKS_KID_REFRESH_MIN_SECONDS (60), APIKEY_ROTATION_GRACE_HOURS (168, 0-720) — each integer read
# wrapped so a bad value raises ConfigError naming the setting.
```
**Why**: A pure validation function makes every refusal testable without reimporting `conf`; the module-level calls keep the "reject startup" behaviour.

### FILL IN checklist
- [ ] `_validate_resource_settings` body
- [ ] the remaining settings and integer checks
- [ ] `tests/test_resource_credentials_markers.py`

---

## Acceptance Criteria

- [ ] Bare and called forms of both decorators set only their own attribute, return the same object, and work on a function, a view class and a method.
- [ ] The two mixins set their attribute; none of the three markers implies another.
- [ ] Default configuration imports with resource verification disabled and an empty tenant list.
- [ ] Each invalid combination of Scope item 3 raises `ConfigError` whose message does not contain the offending value.
- [ ] `AUTH_MECHANISM_ENTRA == "entra"`.
- [ ] `ruff check` passes on every Python file this task touches.

---

## Validation Commands

- `pytest tests/test_resource_credentials_markers.py -q`

---

## Test Specification

```python
# tests/test_resource_credentials_markers.py
import pytest
from navigator_auth import conf
from navigator_auth.decorators import (AllowBasicAPIKeysMixin, AllowEntraBearerMixin, allow_apikeys,
                                       allow_basic_apikeys, allow_entra_bearer)
from navigator_auth.exceptions import ConfigError

TENANT = "11111111-1111-1111-1111-111111111111"

def test_markers_set_attributes():
    async def handler(request): ...
    assert allow_basic_apikeys(handler) is handler and handler.__allow_basic_apikeys__ is True
    assert not hasattr(handler, "__allow_entra_bearer__") and not hasattr(handler, "__allow_apikeys__")
    # FILL IN: called form, class scope, method scope, mixins, allow_entra_bearer

def test_resource_settings():
    assert conf._validate_resource_settings([], ["common"], "x", []) == ([], [])
    with pytest.raises(ConfigError):
        conf._validate_resource_settings(["api://app"], ["common"], "user_impersonation", [])
    # FILL IN: two tenants, bad client GUID, bad audience, empty and two-token scope, valid v1+v2 partition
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
   `parrot sdd task close TASK-401 entra-resource-bearer-apikey-rotation verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-401
- Feature: entra-resource-bearer-apikey-rotation
- Implementation SHA: c20376c6d33d9d858693d4b76f7d924de4c50e91
- Closed at (UTC): 2026-12-28T16:11:18+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_token_exchange_integration.py (4 tests) :: command=pytest tests/test_token_exchange_integration.py -q :: prerequisite=local PostgreSQL with identity migration 011 applied |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 401s · Tokens: n/a |
