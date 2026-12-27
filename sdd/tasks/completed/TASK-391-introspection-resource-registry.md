# TASK-391: Operator registry of resource servers allowed to introspect foreign tokens

**Feature**: FEAT-142 — Shared outbound OAuth2 manager, identity grants and resource server introspection
**Spec**: `sdd/specs/oauth2-outbound-identity.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §2 Data Models (`OAUTH_INTROSPECTION_RESOURCES`) and §3 Module 3. Before the introspection endpoint can answer a resource server about another client's token (TASK-392), an operator must have registered that resource server. This task adds the setting, validates it once at provider setup and exposes the parsed registry on the provider. The default is empty, which keeps today's same-client behavior.

---

## Scope

**Ladder**: R7 · reuses Oauth2Provider.introspect (`navigator_auth/backends/oauth2/backend.py:3638`) · est. 145 LOC

- Add `OAUTH_INTROSPECTION_RESOURCES` to `navigator_auth/conf.py` (default empty).
- Parse and validate it when `Oauth2Provider` is constructed; a bad value stops startup with `ConfigError`.
- Create `tests/test_oauth2_resource_introspection.py` with the configuration half of `test_resource_registration`.

**NOT in scope**: any change to `introspect` (TASK-392); dynamic registration of resource servers, DCR changes, a new endpoint, request parameters or token claims that register a resource (all Non-Goals); hot reload (changing the list requires a worker restart).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/conf.py` | MODIFY | New setting, default empty |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | Import, validator, registry on the provider |
| `tests/test_oauth2_resource_introspection.py` | CREATE | Registry validation tests |

---

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0a9c802`.

### Verified Imports

```python
# navigator_auth/conf.py
from navconfig import config, BASE_DIR  # verified: navigator_auth/conf.py:12
# navigator_auth/backends/oauth2/backend.py — all already imported
from typing import Any, NoReturn, Optional  # verified: backend.py:29
import json  # verified: backend.py:36
from urllib.parse import urlencode, unquote_plus, urlparse, urlunparse  # verified: backend.py:39
from ...exceptions import ( ..., ConfigError, )  # verified: backend.py:115-123
from ...conf import ( ..., OAUTH_DEVICE_CODE_TTL, ... )  # verified: backend.py:53-103; line 72 is the insertion anchor
```

### Existing Signatures to Use

```python
# navigator_auth/conf.py:974
OAUTH_INTROSPECT_INCLUDE_ABAC_SCOPES = config.getboolean("OAUTH_INTROSPECT_INCLUDE_ABAC_SCOPES", fallback=False)

# navigator_auth/backends/oauth2/backend.py
def validate_resource_uri(resource: str) -> bool:          # line 211 — absolute URI, no fragment (base syntax only)
class Oauth2Provider(BaseAuthBackend):                     # line 314
    def __init__(self, user_attribute: str = None, userid_attribute: str = None,
                 password_attribute: str = None, **kwargs):  # line 328; its last statement is line 375:
        self._metadata_cache: dict = {}
    def configure(self, app):                              # line 377

# navigator_auth/backends/oauth2/models.py:72
class OAuthClient(BaseModel):
    client_id: str            # the PUBLIC client_uid (wire value)
    tenant_id: Optional[int]  # owning tenant; None for memory/Redis clients
    registration_source: str  # "static" | "dcr"
```

Existing introspection tests build the provider with `Oauth2Provider.__new__(Oauth2Provider)` (`tests/test_oauth2_introspection.py:66`), so `__init__` does not run there.

### Does NOT Exist

- ~~`OAUTH_INTROSPECTION_RESOURCES`~~ — absent (`rg OAUTH_INTROSPECTION_RESOURCES navigator_auth` is empty).
- ~~`Oauth2Provider._introspection_resources`~~ — created here. Because existing tests bypass `__init__`, every reader must use `getattr(self, "_introspection_resources", {})`.
- ~~a `resource_servers` table or model~~ — the registry is configuration only.
- ~~wildcard, prefix or case-insensitive matching~~ — exact string comparison, trailing slash included.
- ~~reusing `validate_resource_uri` as the whole check~~ — it accepts `http://`, userinfo and query; the operator policy is stricter.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/conf.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/oauth2/backend.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_oauth2_resource_introspection.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.__init__",
    "sym:navigator_auth/backends/oauth2/backend.py#validate_resource_uri",
    "sym:navigator_auth/backends/oauth2/models.py#OAuthClient"
  ]
}
```

---

## Implementation Notes

AI-Parrot donor snapshot `388a90444e06265fafad4daa1ddf79db15d6e535` (read-only; resolve with the `git -C "$donor" show "$revision:<path>"` recipe in spec §6). Never import from Parrot. For M3 the donor is the **consuming contract**, not a source to port: `packages/ai-parrot-server/src/parrot/mcp/oauth_server.py:247-358` (`ExternalOAuthValidator`) uses one fixed set of resource credentials per resource. That is why the registry binds exactly one resource and one tenant to each introspecting client.

conf.py keeps the **raw** value; all parsing and validation happen in `backend.py`. Reason: the value can arrive as a JSON string from the environment or as an already parsed list from a settings override, and there must be one validator for both.

---

## Implementation Blueprint

### Steps (in order)

1. Add the setting — *why*: default empty means no behavior change until an operator opts in.
2. Add the validator and call it from `__init__` — *why*: a malformed registry must stop the worker at setup, not fail open at request time.
3. Write the tests — *why*: every rejection rule of spec §2 needs a case.

### `navigator_auth/conf.py` (MODIFY)

```python
# occurrences: 1 (verified: grep -c 'OAUTH_INTROSPECT_INCLUDE_ABAC_SCOPES = config.getboolean("OAUTH_INTROSPECT_INCLUDE_ABAC_SCOPES", fallback=False)' navigator_auth/conf.py)
# AFTER — insert below `OAUTH_INTROSPECT_INCLUDE_ABAC_SCOPES = config.getboolean("OAUTH_INTROSPECT_INCLUDE_ABAC_SCOPES", fallback=False)` (verified: navigator_auth/conf.py:974)

# FEAT-142: operator-only registry of confidential resource servers that may introspect a
# foreign user access token issued for their exact audience. JSON list of
# {"client_uid": "<uid>", "tenant_id": <positive int>, "resource": "https://..."}.
# Empty (the default) disables foreign introspection. Validated when Oauth2Provider is built;
# changing it requires restarting the workers.
OAUTH_INTROSPECTION_RESOURCES = config.get("OAUTH_INTROSPECTION_RESOURCES", fallback="[]")
```

**Why**: raw value only; see Implementation Notes.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)

```python
# occurrences: 1 (verified: grep -c '    OAUTH_DEVICE_CODE_TTL,' navigator_auth/backends/oauth2/backend.py)
# BEFORE — insert above `    OAUTH_DEVICE_CODE_TTL,` inside the `from ...conf import (` block (verified: backend.py:72)
    # FEAT-142
    OAUTH_INTROSPECTION_RESOURCES,

# occurrences: 1 (verified: grep -c 'def validate_resource_uri(resource: str) -> bool:' navigator_auth/backends/oauth2/backend.py)
# BEFORE — insert above `def validate_resource_uri(resource: str) -> bool:` (verified: backend.py:211)
def _introspection_registry(raw: Any) -> dict[str, tuple[int, str]]:
    """Validate ``OAUTH_INTROSPECTION_RESOURCES`` into ``{client_uid: (tenant_id, resource)}``.

    Args:
        raw: A JSON string, bytes, or an already parsed list (settings override).

    Raises:
        ConfigError: Malformed JSON, a non-list, a malformed record, a duplicate client or
            resource, a wildcard, or a resource that is not an exact absolute HTTPS URI
            without userinfo, query or fragment. The message names the entry index and the
            failing field, never a credential.
    """
    # FILL IN: empty/None -> {}; str/bytes -> json.loads (JSONDecodeError -> ConfigError); require a
    # list of mappings with EXACTLY the keys client_uid, tenant_id, resource; client_uid a nonempty
    # str; tenant_id an int > 0 (reject bool); resource parsed with urlparse: scheme == "https",
    # netloc present, no "@", no "*", empty query and fragment; reject a repeated client_uid and a
    # repeated (tenant_id, resource) pair — bounded by spec §2 Data Models, AC 8
    raise NotImplementedError

# occurrences: 1 (verified: grep -c '        self._metadata_cache: dict = {}' navigator_auth/backends/oauth2/backend.py)
# AFTER — insert below `        self._metadata_cache: dict = {}` (verified: backend.py:375)
        # FEAT-142: validated once at setup; empty disables foreign introspection.
        self._introspection_resources: dict[str, tuple[int, str]] = _introspection_registry(
            OAUTH_INTROSPECTION_RESOURCES
        )
```

**Why**: validating in `__init__` makes a bad registry a startup error. The registry is keyed by the introspecting client's public uid because spec §2 binds one resource and tenant per introspecting client.

### `tests/test_oauth2_resource_introspection.py` (CREATE)

```python
"""Resource-server introspection of foreign tokens (FEAT-142, RFC 7662 authorization policy)."""
import json

import pytest

from navigator_auth.backends.oauth2.backend import _introspection_registry
from navigator_auth.exceptions import ConfigError

RESOURCE = "https://mcp.example.com/"
ENTRY = {"client_uid": "rs_client", "tenant_id": 1, "resource": RESOURCE}


def test_resource_registration():
    """Empty policy and every invalid configuration shape."""
    assert _introspection_registry("[]") == {}
    assert _introspection_registry(json.dumps([ENTRY])) == {"rs_client": (1, RESOURCE)}
    assert _introspection_registry([ENTRY]) == {"rs_client": (1, RESOURCE)}
    with pytest.raises(ConfigError):
        _introspection_registry("{not json")
    # FILL IN: one pytest.raises(ConfigError) per rule — non-list, extra key, missing key, empty uid,
    # tenant 0 / negative / True / "1", http://, userinfo, query, fragment, wildcard, duplicate
    # client_uid, duplicate (tenant, resource); and "https://mcp.example.com" (no slash) is a
    # DIFFERENT resource from RESOURCE — bounded by spec §2, AC 8
```

**Why**: the test name is fixed by spec §4. TASK-392 adds the caller cases (DCR caller, cross-tenant) to this file.

### FILL IN checklist

- [ ] `backend.py::_introspection_registry` — parsing and every rejection rule; bounded by spec §2.
- [ ] `tests/test_oauth2_resource_introspection.py::test_resource_registration` — one case per rule; bounded by AC 8.

---

## Acceptance Criteria

- [ ] AC 7 — with the default (empty) setting, `pytest tests/test_oauth2_introspection.py -q` passes unchanged.
- [ ] AC 8 (part) — a malformed, duplicate, conflicting, wildcard, non-HTTPS, userinfo, query or fragment entry raises `ConfigError` at provider construction; the message contains no secret.
- [ ] A provider built with a valid one-entry registry exposes `_introspection_resources == {"rs_client": (1, "https://mcp.example.com/")}`.
- [ ] No linting errors from the linters the repository configures.

---

## Validation Commands

- `pytest tests/test_oauth2_resource_introspection.py -q`
- `pytest tests/test_oauth2_introspection.py -q`

---

## Test Specification

See the blueprint test. Tenants 1/2 and one operator-provisioned resource (spec §4 Test Data).

---

## Agent Instructions

1. Work in the FEAT-142 feature worktree (`parrot sdd worktree ensure --slug oauth2-outbound-identity --feature-id FEAT-142`), never on `dev`. Read the spec and confirm every Depends-on task is `"done"` in `sdd/tasks/index/oauth2-outbound-identity.json`.
2. Verify the Codebase Contract before writing code: re-run the `grep -c` of every anchor and re-read every cited signature. Line numbers shift once dependencies land; refresh them in this file first. Never use an import, attribute or method that is not listed without verifying it exists.
3. Mark TASK-391 `"in-progress"` in the index (set `started_at`) and commit only that index file.
4. Start from the Implementation Blueprint, complete every `# FILL IN:` marker and never change a signature, class name or path the blueprint fixes. Add no public symbol, file or dependency beyond this task's table.
5. Run the Validation Commands and check each acceptance criterion. Save the output under `artifacts/logs/`. Stage only the files this task lists (never `git add .` / `-A`) and commit.
6. Close with `parrot sdd task close TASK-391 oauth2-outbound-identity verified`, fill in the Completion Note and commit the SDD state.

---

## Completion Note


- Task: TASK-391
- Feature: oauth2-outbound-identity
- Implementation SHA: 30e91a465f30321613fffc707367c66be90e15c2
- Closed at (UTC): 2026-12-27T10:20:37+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 301s · Tokens: n/a |
