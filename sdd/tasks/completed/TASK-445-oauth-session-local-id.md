# TASK-445: Preserve verified local identity through session creation

**Feature**: FEAT-152 — OAuth2 client authorization for protected resources
**Spec**: `sdd/specs/oauth2-client-resource-authorization.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

Partner and provider IDs can be numeric. Carry the local result separately through merges, impersonation and session restoration.

M7 · Local session identity. Spec §§2–4 and AC6 govern this slice.

## Scope

**Ladder**: R7 · reuses `validate_user_info` — verified: `navigator_auth/backends/external.py:1362`. Does NOT Exist `def local_user_id` (query: `rg 'def local_user_id' navigator_auth tests`) · est. ~65 LOC

The estimate covers the entire module. This task covers the following portion.

- Add the local account accessor.
- Protect external and SAML resolution.
- Protect Basic extra attributes.
- Bind the impersonated subject.
- Keep partner sessions unresolved.
- Mark directly serialized OAuth owners.
- Exercise trusted and ambiguous sessions.

**NOT in scope** — New identity types, changing Identity.id or altering login policy.

**Scheduling** — First writer of backend.py at _create_user_session. All producers use existing account lookups.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/identities.py` | MODIFY | Add the local account accessor |
| `navigator_auth/backends/external.py` | MODIFY | Protect external and SAML resolution |
| `navigator_auth/backends/basic.py` | MODIFY | Protect Basic extra attributes |
| `navigator_auth/backends/troc.py` | MODIFY | Bind the impersonated subject |
| `navigator_auth/backends/token.py` | MODIFY | Keep partner sessions unresolved |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | Mark directly serialized OAuth owners |
| `tests/test_oauth2_local_session_identity.py` | CREATE | Exercise trusted and ambiguous sessions |

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from typing import Any  # verified: navigator_auth/migrations/cli.py:11
from collections.abc import Mapping  # verified: navigator_auth/identities.py:2
from aiohttp import web  # verified: navigator_auth/backends/oauth2/backend.py:42
import pytest  # verified: tests/test_oauth2_grant_serialization.py:7
from typing import Any, Literal, Optional, Union  # verified: navigator_auth/backends/oauth2/models.py:22
from navigator_session import AUTH_SESSION_OBJECT, SESSION_ID, SESSION_KEY, SessionData, get_session  # verified: navigator_auth/backends/basic.py:13
```

### Existing Signatures to Use

Verified on `5687c57`. Recheck after dependencies land. Keep current parameters unless §3 explicitly extends them.

| Source | Symbol | Existing declaration |
|---|---|---|
| `navigator_auth/identities.py:185` | `Identity` | `class Identity(BaseModel):` |
| `navigator_auth/backends/abstract.py:182` | `BaseAuthBackend.create_user` | `async def create_user(self, userdata) -> Identity:` |
| `navigator_auth/backends/abstract.py:200` | `BaseAuthBackend.get_userdata` | `def get_userdata(self, user: dict, **kwargs) -> dict:` |
| `navigator_auth/backends/basic.py:463` | `BasicAuth.open_session` | `async def open_session( self, request: web.Request, user: dict, extra: Optional[dict] = None, expiration: Optional[int] = None, ) -> dict:` |
| `navigator_auth/backends/external.py:1362` | `ExternalAuth.validate_user_info` | `async def validate_user_info(self, request: web.Request, user_id: Any, userdata: Any, token: str) -> dict:` |
| `navigator_auth/backends/troc.py:226` | `TrocToken.authenticate` | `async def authenticate(self, request):` |
| `navigator_auth/backends/troc.py:290` | `TrocToken._impersonate` | `async def _impersonate(self, request: web.Request, claims: dict, userid: int):` |
| `navigator_auth/backends/troc.py:410` | `TrocToken.auth_middleware` | `async def auth_middleware( self, request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]], ) -> web.StreamResponse:` |
| `navigator_auth/backends/token.py:98` | `TokenAuth.authenticate` | `async def authenticate(self, request):` |
| `navigator_auth/backends/noauth.py:55` | `NoAuth.authenticate` | `async def authenticate(self, request):` |
| `navigator_auth/backends/saml/sp.py:191` | `AbstractSAMLBackend.auth_callback` | `async def auth_callback(self, request: web.Request) -> web.Response:` |
| `navigator_auth/backends/oauth2/backend.py:849` | `Oauth2Provider._create_user_session` | `async def _create_user_session( self, request: web.Request, user: Any, response: web.StreamResponse = None, extra: Optional[dict] = None, ):` |
| `navigator_auth/backends/token.py:188` | `TokenAuth.auth_middleware` | `async def auth_middleware( self, request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]], ) -> web.StreamResponse:` |
| `navigator_auth/backends/troc.py:177` | `TrocToken._merge_claims` | `def _merge_claims(self, userinfo: dict, claims: dict) -> dict:` |

### Does NOT Exist

- M7 — `def local_user_id` (trusted accessor and mapping). Query `rg 'def local_user_id' navigator_auth tests`.
- Identity.id carries no guarantee of local account resolution.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/identities.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/external.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/basic.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/troc.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/token.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/oauth2/backend.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_oauth2_local_session_identity.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/identities.py#Identity",
    "sym:navigator_auth/backends/abstract.py#BaseAuthBackend.create_user",
    "sym:navigator_auth/backends/abstract.py#BaseAuthBackend.get_userdata",
    "sym:navigator_auth/backends/basic.py#BasicAuth.open_session",
    "sym:navigator_auth/backends/external.py#ExternalAuth.validate_user_info",
    "sym:navigator_auth/backends/troc.py#TrocToken.authenticate",
    "sym:navigator_auth/backends/troc.py#TrocToken._impersonate",
    "sym:navigator_auth/backends/troc.py#TrocToken.auth_middleware",
    "sym:navigator_auth/backends/token.py#TokenAuth.authenticate",
    "sym:navigator_auth/backends/noauth.py#NoAuth.authenticate",
    "sym:navigator_auth/backends/saml/sp.py#AbstractSAMLBackend.auth_callback",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._create_user_session",
    "sym:navigator_auth/backends/token.py#TokenAuth.auth_middleware",
    "sym:navigator_auth/backends/troc.py#TrocToken._merge_claims"
  ]
}
```

## Implementation Notes

Only resolved local account data may set the marker. Strip both reserved fields before accepting untrusted attributes, then restore verified fields on the session object and its serialized copy. SAML delegates to external resolution. Guest and legacy sessions require fresh resolution.

## Implementation Blueprint

### Steps (in order)

1. Add the local account accessor. Only trusted local resolution proves that an integer belongs to this application.
2. Protect external and SAML resolution. The provider merge can replace the nested account record before the existing fallback runs.
3. Protect Basic extra attributes. Extra values currently update the nested and outer session after lookup.
4. Bind the impersonated subject. The actor and impersonated account may have different local IDs.
5. Keep partner sessions unresolved. Partner names and token claims can resemble local IDs.
6. Mark directly serialized OAuth owners. The provider also writes sessions without passing through BasicAuth.
7. Exercise trusted and ambiguous sessions. Round trips expose fields dropped by model or session serialization.

### `navigator_auth/identities.py` (MODIFY)

```python
# MODIFY at `class Identity(BaseModel):` (verified: navigator_auth/identities.py:185)
# occurrences: 1 (verified: grep -Fc -- 'class Identity(BaseModel):' navigator_auth/identities.py)
def local_user_id(user: Any) -> int | None:
    """Return the verified local positive integer from a trusted session object or mapping.
    Reject booleans, strings, unresolved sessions and provider IDs. Never fall back to id.
    """
    read = user.get if isinstance(user, Mapping) else lambda key: getattr(user, key, None)
    value = read("user_id")
    if read("local_user_resolved") is True and type(value) is int and value > 0:
        return value
    return None
# FILL IN: Place at module scope beside Identity. Confirm serialized mappings retain the marker and
#   unresolved objects return None without using id. (AC6)
```

**Why** — Only trusted local resolution proves that an integer belongs to this application.

### `navigator_auth/backends/external.py` (MODIFY)

```python
# MODIFY at `async def validate_user_info(self, request: web.Request, user_id: Any, userdata: Any, token: str) -> dict:` (verified: navigator_auth/backends/external.py:1362)
# occurrences: 1 (verified: grep -Fc -- 'async def validate_user_info(self, request: web.Request, user_id: Any, userdata: Any, token: str) -> dict:' navigator_auth/backends/external.py)
async def validate_user_info(self, request: web.Request, user_id: Any, userdata: Any, token: str) -> dict:
    """Resolve the account first, protect local fields through the merge and preserve login failures."""
    # At the existing successful lookup, before merging provider input
    userinfo = self.get_userdata(user=user, mapping=USER_MAPPING)
    local_id = userinfo[AUTH_SESSION_OBJECT].get("user_id")
    # Never substitute the inbound user_id for a missing local_id.
# FILL IN: Capture the positive local user_id from the resolved record first. Strip reserved aliases and
#   nested overrides from provider data, restore trusted values at both levels and remove the
#   provider-ID fallback. Preserve unmapped and failed login behavior. (AC6)
```

**Why** — The provider merge can replace the nested account record before the existing fallback runs.

### `navigator_auth/backends/basic.py` (MODIFY)

```python
# MODIFY at `class BasicAuth(BaseAuthBackend):` (verified: navigator_auth/backends/basic.py:78)
# occurrences: 1 (verified: grep -Fc -- 'class BasicAuth(BaseAuthBackend):' navigator_auth/backends/basic.py)
# Within open_session after active-user validation
uid = user[self.userid_attribute]
# After filtering extra and before remember, use only a verified local uid.
if type(uid) is int and uid > 0:
    trusted = {"user_id": uid, "local_user_resolved": True}
    userdata.update(trusted)
    userdata[AUTH_SESSION_OBJECT].update(trusted)
    for key, value in trusted.items():
        usr.set(key, value)
# FILL IN: Exclude inbound user_id and local_user_resolved from extra. Reassert verified values in the
#   session object, user and outer mapping before remember. Preserve generation and MFA. (AC6)
```

**Why** — Extra values currently update the nested and outer session after lookup.

### `navigator_auth/backends/troc.py` (MODIFY)

```python
# MODIFY at `class TrocToken(BaseAuthBackend):` (verified: navigator_auth/backends/troc.py:96)
# occurrences: 1 (verified: grep -Fc -- 'class TrocToken(BaseAuthBackend):' navigator_auth/backends/troc.py)
# authenticate, _merge_claims, _impersonate and auth_middleware
# Reserve user_id and local_user_resolved during claim merges.
# Keep the existing actor identity separate from the resolved subject.
async def _impersonate(self, request: web.Request, claims: dict, userid: int):
    """Publish only the verified impersonation subject as the session owner."""
# FILL IN: Use each resolved subject before serialization. Keep actor attribution, expiration, session cap
#   and claim validation unchanged. (AC6)
```

**Why** — The actor and impersonated account may have different local IDs.

### `navigator_auth/backends/token.py` (MODIFY)

```python
# MODIFY at `class TokenAuth(BaseAuthBackend):` (verified: navigator_auth/backends/token.py:56)
# occurrences: 1 (verified: grep -Fc -- 'class TokenAuth(BaseAuthBackend):' navigator_auth/backends/token.py)
# After copying partner data, before create_user or remember
userdata.pop("local_user_resolved", None)
userdata.pop("user_id", None)
# FILL IN: Filter nested reserved aliases on both creation and restoration. Keep partner id and existing
#   authentication semantics, never set the marker from a token. (AC6)
```

**Why** — Partner names and token claims can resemble local IDs.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)

```python
# MODIFY at `class Oauth2Provider(BaseAuthBackend):` (verified: navigator_auth/backends/oauth2/backend.py:390)
# occurrences: 1 (verified: grep -Fc -- 'class Oauth2Provider(BaseAuthBackend):' navigator_auth/backends/oauth2/backend.py)
# In _create_user_session before encoding the resolved owner
# Preserve the existing session ID and Identity.id.
async def _create_user_session( self, request: web.Request, user: Any, response: web.StreamResponse = None, extra: Optional[dict] = None, ):
    """Serialize a verified local owner before attaching any provider attributes."""
# FILL IN: Publish user_id and local_user_resolved only from the verified positive owner ID. Keep provider
#   metadata out of the trusted fields. (AC6)
```

**Why** — The provider also writes sessions without passing through BasicAuth.

### `tests/test_oauth2_local_session_identity.py` (CREATE)

```python
"""FEAT-152 identity regressions."""
import pytest

@pytest.mark.asyncio
async def test_resolved_session_round_trip() -> None:
    """Verify resolved session round trip."""
    # FILL IN: Arrange isolated identity inputs and assert resolved session round trip under AC6.

@pytest.mark.asyncio
async def test_spoofed_provider_fields() -> None:
    """Verify spoofed provider fields."""
    # FILL IN: Arrange isolated identity inputs and assert spoofed provider fields under AC6.

@pytest.mark.asyncio
async def test_impersonation_and_guests() -> None:
    """Verify impersonation and guests."""
    # FILL IN: Arrange isolated identity inputs and assert impersonation and guests under AC6.
# FILL IN: Test Basic, Troc, impersonation, OAuth owner, mapped SAML and external logins, partner and guest
#   sessions, failed logins, legacy mappings, spoofed nested keys and unchanged id. (AC6)
```

**Why** — Round trips expose fields dropped by model or session serialization.

### FILL IN checklist

- [ ] `navigator_auth/identities.py` — Add the local account accessor. Check AC6.
- [ ] `navigator_auth/backends/external.py` — Protect external and SAML resolution. Check AC6.
- [ ] `navigator_auth/backends/basic.py` — Protect Basic extra attributes. Check AC6.
- [ ] `navigator_auth/backends/troc.py` — Bind the impersonated subject. Check AC6.
- [ ] `navigator_auth/backends/token.py` — Keep partner sessions unresolved. Check AC6.
- [ ] `navigator_auth/backends/oauth2/backend.py` — Mark directly serialized OAuth owners. Check AC6.
- [ ] `tests/test_oauth2_local_session_identity.py` — Exercise trusted and ambiguous sessions. Check AC6.

## Acceptance Criteria

- [ ] Only positive integers with a trusted True marker resolve. Reject booleans, strings, partner names and unmarked legacy sessions. Preserve Identity.id and login denials.
- [ ] Pass the focused tests below, complete the listed checks and remove all planning markers from implementation files.

## Validation Commands

- `pytest tests/test_oauth2_local_session_identity.py -q`
- `pytest tests/test_saml_sp.py -q`
- `pytest tests/test_oauth2_session_user_decoding.py -q`
- `pytest tests/test_troctoken_claims.py -q`

## Test Specification

Compare direct and restored sessions for a resolved subject whose provider has a different integer ID. Repeat with an unresolved provider and guest.

Cover Basic, Troc, OAuth session creation, impersonation, SAML and external records, numeric provider collisions, partner name, guests, unresolved and legacy sessions, serialization, failed login and unchanged id.

## Agent Instructions

1. Use the FEAT-152 feature worktree provisioned by `$sdd-start`. Read the approved spec and verify dependencies are done in `sdd/tasks/index/oauth2-client-resource-authorization.json`.
2. Recheck all referenced declarations, imports and anchors against the merged tree. Correct stale references before editing. Record the start in the per-spec index.
3. Complete only the declared paths. Run the validation commands and record evidence in `artifacts/logs/`. Keep secrets out of logs and use isolated test data.
4. Commit only scoped edits. Use `parrot sdd task finalize` with genuine completion evidence and the exact implementation HEAD to close the task.

## Completion Note


- Task: TASK-445
- Feature: oauth2-client-resource-authorization
- Implementation SHA: 766679328b78d549bc7c038ae9ff9c6efa584948
- Closed at (UTC): 2027-01-01T02:40:39+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | Redis-backed session modules (tests/test_basic_open_session.py, tests/test_token_exchange_backend.py, tests/test_troctoken_jti.py) :: command=pytest tests/test_basic_open_session.py tests/test_token_exchange_backend.py tests/test_troctoken_jti.py -q :: prerequisite=reachable Redis; tests/test_login.py :: command=pytest tests/test_login.py -q :: prerequisite=server at nav-api.dev.local:5000 |
| open_item | issue:f0791b982276 session handler does not reserve local_user_resolved |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 2 (first gpt-6.2-sol, empty delivery) · Duration: 1010s · Tokens: 181339 total |
