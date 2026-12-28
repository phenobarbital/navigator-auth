# TASK-392: Limited introspection projection for a registered resource server

**Feature**: FEAT-142 — Shared outbound OAuth2 manager, identity grants and resource server introspection
**Spec**: `sdd/specs/oauth2-outbound-identity.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-391
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 3. `POST /oauth2/introspect` answers `{"active": false}` to any caller that is not the token's own client. An MCP resource server therefore cannot validate an access token that a public PKCE client obtained for it. This task adds one opt-in branch at that same-client boundary: a resource server registered by the operator (TASK-391) receives a limited active projection for a live user access token whose audience is exactly its resource. Everything else stays inactive.

---

## Scope

**Ladder**: R7 · reuses Oauth2Provider.introspect (`navigator_auth/backends/oauth2/backend.py:3638`) · est. 145 LOC

- Add `Oauth2Provider._authorized_resource`.
- In `introspect`, replace the unconditional "foreign caller → inactive" return with the authorized-resource branch and the limited projection.
- Append `test_foreign_token_projection`, the caller cases of `test_resource_registration` and the integration test `test_public_pkce_resource_introspection` to `tests/test_oauth2_resource_introspection.py`.

**NOT in scope**: caller authentication order and methods (unchanged); own-client access and refresh results (unchanged); a new endpoint; a positive introspection cache; foreign refresh, opaque, first-party or app-only tokens (always inactive); token issuance and `_resource_audience`; DCR privileges; JWT signing or JWKS.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | `_authorized_resource` and the foreign branch in `introspect` |
| `tests/test_oauth2_resource_introspection.py` | MODIFY | Decision-table, registration-caller and integration tests |

---

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0a9c802`. TASK-391 shifts `backend.py` line numbers by roughly 30; re-run every `grep -c` and refresh the line numbers first.

### Verified Imports

```python
# all already imported in navigator_auth/backends/oauth2/backend.py
import hmac  # verified: backend.py:34
from collections.abc import AsyncIterator, Awaitable, Mapping  # verified: backend.py:30
from typing import Any, NoReturn, Optional  # verified: backend.py:29
from ...conf import ( ..., OAUTH_ALLOW_PUBLIC_CLIENTS, ... )  # verified: backend.py:64
from ...exceptions import ( ..., FailedAuth, UserNotFound, IdentityStoreUnavailable, ... )  # verified: backend.py:115-123
from ...responses import JSONResponse, RedirectResponse  # verified: backend.py:125
from ...security_state.store import ( SecurityStateError, ... )  # verified: backend.py:135-141
from .models import ( ..., OauthAccessTokenRecord, is_oauth_user_token, )  # verified: backend.py:142-149
# OAuthClient is NOT imported in backend.py; for the annotation add:
from .models import OAuthClient  # verified: navigator_auth/backends/oauth2/models.py:72
```

### Existing Signatures to Use

```python
# navigator_auth/backends/oauth2/backend.py
class Oauth2Provider(BaseAuthBackend):                                   # line 314
    async def _resolve_resource_owner(self, user_id: Any) -> Any:        # line 613
        # raises UserNotFound, FailedAuth (disabled), IdentityStoreUnavailable
    async def _generation_ok(self, request, user_id: int, presented: int) -> bool:   # line 1007
    @staticmethod
    def _is_public_client(client) -> bool:                               # line 1177
    def _resource_audience(self, marker: str, resource: Optional[str]):  # line 1311
        # no resource -> the plain string marker; with one -> [marker, resource]
    async def introspect(self, request: web.Request):                    # line 3638
        # 3661  caller = await self.client_storage.get_client(caller_client_id, request=request)
        # 3662  public or unknown caller -> 401 invalid_client; 3670 bad secret -> 401
        # 3687  _, token_payload = self._idp.decode_token(token)   (verifies issuer, signature, exp)
        # 3698  is_access / is_refresh from hint and token_type
        # 3707  revocation: self.access_token_storage.is_revoked(jti); expiry; generation via _generation_ok
        # 3737  # --- Same-client-only enforcement (RFC 7662 §2.2) ---
        # 3745  if not hmac.compare_digest(str(caller.client_id), str(token_client_id)):
        # 3746      return JSONResponse({"active": False}, status=200)
        # 3748+ owner re-check, then the own-client claims (client_id = caller.client_id)
    self.client_storage.get_client(client_id: str, request=None) -> Optional[OAuthClient]   # client_backend.py:38
    self.access_token_storage.get(jti: str)  -> Optional[OauthAccessTokenRecord]            # code_backend.py:618
    self.access_token_storage.is_revoked(jti: str) -> bool                                  # code_backend.py:657

# navigator_auth/backends/oauth2/models.py
class OAuthClient(BaseModel):                 # line 72
    client_id: str; tenant_id: Optional[int]; client_secret: Optional[str]
    client_type: str = "public"; registration_source: str = "static"   # "static" | "dcr"
def is_oauth_user_token(payload: Mapping[str, Any]) -> bool:            # line 345 — client_id, user_id, jti all present
class OauthAccessTokenRecord(BaseModel):      # line 381
    jti: UUID; user_id: Optional[int]; client_id: str; scope: str; expires_at: datetime; revoked: bool

# TASK-391
Oauth2Provider._introspection_resources: dict[str, tuple[int, str]]    # {caller client_uid: (tenant_id, resource)}
```

Token `aud` as issued today: `"user"` (no resource) or `["user", "<resource>"]` for a user token; `"app"` marker for client-credentials tokens (issuance at backend.py:2838 and :3043).

### Does NOT Exist

- ~~a `resource` request parameter on `/oauth2/introspect`~~ — never read one; the resource comes only from the operator registry.
- ~~`token_type_hint` granting access~~ — the hint cannot make a foreign token active.
- ~~`Oauth2Provider._foreign_projection`~~, ~~a positive cache~~ — build the projection inline; no cache in the authorization server.
- ~~`tenant_id` in token claims~~ — the tenant in the response is the **verified client tenant** from the client registry, never a claim and never derived from `client_id` text.
- ~~`OAuthClient.is_dcr`~~ — test `registration_source == "static"`.
- ~~`self._introspection_resources` always present~~ — existing tests build the provider with `__new__`; read it with `getattr(self, "_introspection_resources", {})`.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/oauth2/backend.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_oauth2_resource_introspection.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.introspect",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._resolve_resource_owner",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._generation_ok",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._is_public_client",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider._resource_audience",
    "sym:navigator_auth/backends/oauth2/models.py#is_oauth_user_token",
    "sym:navigator_auth/backends/oauth2/models.py#OauthAccessTokenRecord",
    "sym:navigator_auth/backends/oauth2/models.py#OAuthClient"
  ]
}
```

---

## Implementation Notes

AI-Parrot donor snapshot `388a90444e06265fafad4daa1ddf79db15d6e535` (read-only; resolve with the `git -C "$donor" show "$revision:<path>"` recipe in spec §6). Never import from Parrot.

| Donor source | Disposition |
|---|---|
| `packages/ai-parrot-server/src/parrot/mcp/oauth_server.py:247-358` (`ExternalOAuthValidator.validate_token`, `get_token_info`) | Consuming contract, not ported: fixed resource credentials, audience membership, `active` and the **original** `client_id` must work. The five-minute cache is not ported. |
| `packages/ai-parrot-server/src/parrot/mcp/principal_guard.py:75-175` (`resolve_tenant`, `resolve_principal`) | Consuming contract: `sub` is the user; the tenant is never derived from `client_id`. |
| Test `packages/ai-parrot-server/tests/mcp/test_prm_metadata.py:85-98` | Reuse the foreign-audience rejection scenario against the real Navigator handler with a separate caller and token client. |

Decision table (spec §3 M3) — the first four rows are existing behavior and must not change:

| Condition | Result |
|---|---|
| Public caller, unknown client or invalid secret | Existing 401 `invalid_client` |
| Authenticated caller with missing or duplicate token | 400 `invalid_request` |
| Caller owns the token | Existing access/refresh behavior with all current checks |
| Foreign refresh, opaque, first-party or app-only token, or unregistered resource | 200 `{"active": false}` only |
| Foreign user access token with any missing, stale or mismatched evidence | Same inactive response |
| Foreign live delegated token satisfying every check | 200 limited projection |

Harness: copy the helper style of `tests/test_oauth2_introspection.py:30-140` (`_confidential_client`, `_make_provider` with `Oauth2Provider.__new__`, `_make_request`, `_MemAccessStorage`). `client_storage.get_client` must be an `AsyncMock(side_effect=...)` that returns the caller or the token client by uid.

---

## Implementation Blueprint

### Steps (in order)

1. Add `_authorized_resource` directly above `introspect` — *why*: caller, token-client, token and audience checks in one place, returning the exact resource or `None`.
2. Replace the two-line foreign return in `introspect` — *why*: one branch at the existing boundary, so every own-client path is untouched.
3. Append the tests — *why*: each row of the decision table and each numbered condition needs a case.

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)

```python
# occurrences: 1 (verified: grep -c '    async def introspect(self, request: web.Request):' navigator_auth/backends/oauth2/backend.py)
# BEFORE — insert above `    async def introspect(self, request: web.Request):` (verified: backend.py:3638; keep the
# "# introspect (FEAT-094 TASK-033, RFC 7662)" comment banner above the new method)
    async def _authorized_resource(self, request: web.Request, caller: OAuthClient,
                                   claims: Mapping[str, Any]) -> str | None:
        """Return the exact registered resource only after tenant, token and audience checks."""
        entry = getattr(self, "_introspection_resources", {}).get(str(caller.client_id))
        if entry is None:
            return None
        tenant_id, resource = entry
        # FILL IN — every failure returns None (fail closed), in this order:
        # 1. caller: registration_source == "static", not public, caller.tenant_id is an int > 0 and
        #    == tenant_id (a missing tenant fails);
        # 2. claims: is_oauth_user_token(claims); token_type is not a refresh token; iss present;
        #    aud is a list of EXACTLY two items, "user" and `resource` (exact string, trailing slash
        #    included) — a bare "user", "app", a prefix, a third audience all fail;
        # 3. token client: await self.client_storage.get_client(str(claims["client_id"]), request=request)
        #    exists, its tenant_id is an int > 0 and == tenant_id; a public token client fails when
        #    OAUTH_ALLOW_PUBLIC_CLIENTS is False; any storage exception fails.
        # Never read a resource from `request`. Never look up the owner here.
        # — bounded by spec §3 M3 conditions 1-2, AC 8
        return None

# occurrences: 1 (verified: grep -c '        if not hmac.compare_digest(str(caller.client_id), str(token_client_id)):' navigator_auth/backends/oauth2/backend.py)
# REPLACE the two lines
#         if not hmac.compare_digest(str(caller.client_id), str(token_client_id)):
#             return JSONResponse({"active": False}, status=200)
# (verified: backend.py:3745-3746) WITH
        if not hmac.compare_digest(str(caller.client_id), str(token_client_id)):
            inactive = JSONResponse({"active": False}, status=200)
            if not (is_access and token_payload):
                return inactive
            resource = await self._authorized_resource(request, caller, token_payload)
            if resource is None:
                return inactive
            # FILL IN — any failure returns `inactive`:
            # a. record = await self.access_token_storage.get(jti); require it, not record.revoked,
            #    record.expires_at in the future, str(record.user_id) == str(token_payload["user_id"]),
            #    record.client_id == token_client_id, record.scope == token_payload.get("scope", "");
            #    a storage exception is inactive;
            # b. owner = await self._resolve_resource_owner(token_payload["user_id"]) inside
            #    try/except (UserNotFound, FailedAuth, IdentityStoreUnavailable);
            # c. log outcome + caller.client_id + token_client_id (never the token or a secret);
            # d. return JSONResponse({"active": True, "iss": ..., "aud": token_payload["aud"],
            #    "sub": str(token_payload["user_id"]), "client_id": token_client_id,
            #    "tenant_id": <registry tenant>, "scope": ..., "exp": int(exp), "token_type": "Bearer"},
            #    status=200, headers={"Cache-Control": "no-store"})
            # — bounded by spec §3 M3 conditions 3-4, AC 8
            return inactive
```

**Why this shape**: the method signature is fixed by the spec §3 M3 Interface Skeleton. The branch sits exactly where the code used to return inactive, after authentication, token decoding, revocation, expiry and generation checks, so those existing checks apply to foreign tokens too and the own-client path below it is byte-identical. The owner lookup happens only after caller and audience are accepted (spec condition 3). `client_id` in the projection is the token's original client, never the introspector.

### `tests/test_oauth2_resource_introspection.py` (MODIFY)

```python
# occurrences: created by TASK-391 — re-verify: grep -c 'def test_resource_registration' tests/test_oauth2_resource_introspection.py → 1
# AFTER — append at the end of the file
ALLOWED = {"active", "iss", "aud", "sub", "client_id", "tenant_id", "scope", "exp", "token_type"}


@pytest.mark.asyncio
async def test_foreign_token_projection():
    """Decision table, exact claims and every fail-closed condition."""
    # FILL IN — bounded by spec §3 M3 decision table, AC 7, AC 8; cases under Test Specification
    raise NotImplementedError


@pytest.mark.asyncio
async def test_resource_registration_callers():
    """A DCR caller and a cross-tenant caller never receive an active foreign answer."""
    # FILL IN — bounded by spec §4 test_resource_registration ("DCR caller and cross-tenant mismatch")
    raise NotImplementedError


@pytest.mark.asyncio
async def test_public_pkce_resource_introspection():
    """Public client obtains a token for R; R introspects it; an unrelated client cannot."""
    # FILL IN — bounded by spec §4 Integration Tests: real handler, isolated test issuer, no live
    # SaaS; immediate inactive after revocation; tenant boundaries; set(body) == ALLOWED;
    # own-client result unchanged with an empty registry
    raise NotImplementedError
```

**Why**: test names follow spec §4; the caller cases get their own function so TASK-391's configuration test stays untouched.

### FILL IN checklist

- [ ] `backend.py::_authorized_resource` — caller, claims, audience and token-client checks; bounded by spec §3 M3 conditions 1-2.
- [ ] `backend.py::introspect` foreign branch — live record, owner, log, projection, `no-store`; bounded by conditions 3-4.
- [ ] `tests/test_oauth2_resource_introspection.py` — three tests; bounded by AC 7, AC 8.

---

## Acceptance Criteria

- [ ] AC 7 — `pytest tests/test_oauth2_introspection.py tests/test_oauth2_pkce.py -q` passes with no test edited; with an empty registry every foreign case is `{"active": false}`.
- [ ] AC 8 — only a registered static confidential resource server in the matching tenant gets the projection, only for a live user access token whose `aud` is exactly `["user", <its resource>]`; the body has exactly the nine allowed keys and `Cache-Control: no-store`.
- [ ] Foreign refresh, opaque, first-party and `app` tokens, a DCR caller, a cross-tenant caller or token client, a revoked JTI, a disabled owner, a generation change, a missing record and an unavailable store are each `{"active": false}` with no extra key.
- [ ] No log line contains a token or a client secret.
- [ ] No linting errors from the linters the repository configures.

---

## Validation Commands

- `pytest tests/test_oauth2_resource_introspection.py -q`
- `pytest tests/test_oauth2_introspection.py tests/test_oauth2_pkce.py -q`

---

## Test Specification

`test_foreign_token_projection`, one assertion block per case: success projection (keys == `ALLOWED`, `client_id` is the public app's uid, `tenant_id` is 1, header `no-store`); invalid issuer (decode fails); audience confusion — `"user"`, `["user"]`, `["user", RESOURCE + "x"]`, `["user", RESOURCE, "https://other/"]`, `["app", RESOURCE]`, resource without the trailing slash; request carrying a `resource` form field for another URI (ignored); `token_type_hint=access_token` on a refresh token; revoked JTI; record missing; record with another `user_id`, `client_id` or scope; disabled user; generation mismatch (`_generation_ok` False); `access_token_storage.get` raising; `client_storage.get_client` raising for the token client; own-client token still returns today's claim set (`username`, `jti`, `iat` present).

`test_resource_registration_callers`: caller with `registration_source="dcr"`; caller `tenant_id=None`; caller tenant 2 with registry tenant 1; token client tenant 2; public token client with `OAUTH_ALLOW_PUBLIC_CLIENTS` patched to False.

Record the M3 part of the AC 9 source-to-test mapping in the Completion Note.

---

## Agent Instructions

1. Work in the FEAT-142 feature worktree (`parrot sdd worktree ensure --slug oauth2-outbound-identity --feature-id FEAT-142`), never on `dev`. Read the spec and confirm every Depends-on task is `"done"` in `sdd/tasks/index/oauth2-outbound-identity.json`.
2. Verify the Codebase Contract before writing code: re-run the `grep -c` of every anchor and re-read every cited signature. Line numbers shift once dependencies land; refresh them in this file first. Never use an import, attribute or method that is not listed without verifying it exists.
3. Mark TASK-392 `"in-progress"` in the index (set `started_at`) and commit only that index file.
4. Start from the Implementation Blueprint, complete every `# FILL IN:` marker and never change a signature, class name or path the blueprint fixes. Add no public symbol, file or dependency beyond this task's table.
5. Run the Validation Commands and check each acceptance criterion. Save the output under `artifacts/logs/`. Stage only the files this task lists (never `git add .` / `-A`) and commit.
6. Close with `parrot sdd task close TASK-392 oauth2-outbound-identity verified`, fill in the Completion Note and commit the SDD state.

---

## Completion Note


- Task: TASK-392
- Feature: oauth2-outbound-identity
- Implementation SHA: a7107c6fc2e78dcc771365d51eb017ef2ec03f1d
- Closed at (UTC): 2026-12-27T10:31:13+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 465s · Tokens: n/a |
