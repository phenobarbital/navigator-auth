# TASK-408: EntraResourceAuth: verify delegated resource tokens and dispatch them

**Feature**: FEAT-144 — Entra resource bearer, Basic-transported API keys and API-key rotation
**Spec**: `sdd/specs/entra-resource-bearer-apikey-rotation.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: XL (>8h)
**Depends-on**: TASK-402, TASK-403, TASK-407
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 4 "Resource verification" and "Request and failure contract" (AC3, AC4, AC9). Power BI "Organizational account" sends an Entra access token issued for the resource application. This task verifies it strictly, maps the verified `(tid, oid)` to one active local user, and publishes the request state QuerySource reads (row NA-2). Not delegation-eligible: read the whole module section before coding.

---

## Scope

- Create `navigator_auth/backends/entra_resource.py` with `EntraResourceAuth(BaseAuthBackend)`: `verify_resource_token`, `resolve_user`, `check_credentials` and the base lifecycle. It mounts no routes and is not in the login backend registry.
- Construct one instance in `AuthHandler` (normal user model and attributes) and extend `resource_middleware`: a Bearer on a route marked `__allow_entra_bearer__` whose unverified issuer host is exactly `sts.windows.net` or `login.microsoftonline.com` is handled here; any other Bearer continues to the Navigator path unchanged.
- Pre-network checks from the unverified header and payload: configured tenant GUID, `tid` equal to it, `ver` `1.0` or `2.0` with a non-empty audience partition, exact issuer for that version, `alg == RS256`, non-empty string `kid`. Any failure → 401 with zero outbound requests.
- Discovery only from the configured tenant and the fixed version suffix; discovery `issuer` must match; pick the RSA signing key by `kid` (compatible `use`/`alg` when present; key `issuer` restriction honoured after substituting the tenant for `{tenantid}`); ignore token-supplied key URLs.
- Verify with PyJWT (`RS256` only, 30 s leeway, `exp` and `nbf` required and numeric, `iat` validated when present), then re-check on the verified payload: exact `iss`, scalar `aud` in the version's partition, GUID `tid` and `oid`, client claim (`appid` for v1, `azp` for v2) and allow-list, `scp` a string containing `ENTRA_RESOURCE_SCOPE` as an exact space-delimited token. App-only tokens (no `scp`) are refused.
- Resolve the user: `resolve_azure_resource_user` → `validate_user(userid=…)` → active check → `get_userdata` → `create_user`. No session, cookie, Graph call, account creation or linking.
- Request state: `_set_user_request(request, user, AUTH_MECHANISM_ENTRA)`; `request["userdata"]` with the local user id at top level and in `AUTH_SESSION_OBJECT`, `auth_method="entra"`; `request["entra_claims"] = {tid, oid, scp, appid, preferred_username}` (`azp` normalised to `appid`, absent UPN → `None`); the completion marker of TASK-403.
- Failures: one generic `401 entra_invalid` for every credential or mapping failure (safe reason code logged); `503` sanitized when JWKS or the identity store is unavailable; one audit record per selected request; never a fallback to cookie, key or host grant.
- Add `"entra"` to `_AUTH_METHODS`; extend the Guardian branch of TASK-403 to the Entra mechanism; export the class from `backends/__init__.py`.
- Tests appended to `tests/test_entra_resource_bearer.py`: `test_entra_claim_checks`, `test_entra_requires_marker`, `test_entra_real_middleware`, `test_resource_refusals_and_audit`; extend the method parametrisation in `tests/test_scope_abac.py`.

**NOT in scope**: the Navigator bearer branch (TASK-409), binding capture (TASK-407), documentation (TASK-410), multi-tenant acceptance.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/entra_resource.py` | CREATE | Resource-only Entra verifier |
| `navigator_auth/backends/__init__.py` | MODIFY | Export EntraResourceAuth |
| `navigator_auth/auth.py` | MODIFY | Instance and Entra branch of resource_middleware |
| `navigator_auth/abac/guardian.py` | MODIFY | Verified Entra identity before the session |
| `navigator_auth/abac/policies/resources.py` | MODIFY | entra auth method |
| `tests/test_entra_resource_bearer.py` | MODIFY | Verifier and middleware tests |
| `tests/test_scope_abac.py` | MODIFY | entra in the credential selector matrix |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `ef5383c` (branch `dev`). Use these imports and signatures verbatim. Verify anything
> not listed here before using it.

### Verified Imports
```python
import jwt                                                           # verified: navigator_auth/backends/jwksutils.py:6
from navigator_auth.backends.abstract import BaseAuthBackend         # verified: navigator_auth/backends/api.py:57 (base of APIKeyAuth)
from navigator_auth.backends.jwksutils import InvalidToken, rsa_pem_from_jwk   # verified: navigator_auth/backends/jwksutils.py:14, :50
from navigator_auth.backends.jwksutils import JWKSUnavailable, get_jwks        # JWKSUnavailable and the TTL cache from TASK-402
from navigator_auth.conf import (AUTH_MECHANISM_ENTRA, ENTRA_RESOURCE_AUDIENCES_V1, ENTRA_RESOURCE_AUDIENCES_V2,
    ENTRA_RESOURCE_TENANTS, ENTRA_RESOURCE_SCOPE, ENTRA_RESOURCE_CLIENT_IDS)   # created by TASK-401
from navigator_auth.conf import AUTH_SESSION_OBJECT, AUTH_MECHANISM_KEY        # verified: tests/test_apikey_authorization.py:23-28
from navigator_auth.exceptions import InvalidAuth                    # verified: navigator_auth/exceptions.py:78
from navigator_auth.exceptions import IdentityStoreUnavailable       # verified: navigator_auth/exceptions.py:58
```

### Existing Signatures to Use
```python
# navigator_auth/backends/abstract.py (BaseAuthBackend)
    async def on_startup(self, app) / on_cleanup(self, app)          # lines 154, 157
    async def create_user(self, userdata) -> Identity:               # line 182
    def get_userdata(self, user: dict, **kwargs) -> dict:            # line 200
    def configure(self, app):                                        # line 213 (base; ExternalAuth.configure installs login routes — do NOT inherit ExternalAuth)
    async def validate_user(self, login: str = None, userid: int = None):   # line 280
    async def check_credentials(self, request):                      # line 382
    def _set_user_request(self, request, user: Identity, mechanism: Optional[str] = None):   # line 549
# navigator_auth/backends/api.py:173   def _refusal(status: int, code: str, message: str) -> web.HTTPException   (static; coded JSON refusal)
# navigator_auth/backends/external.py:1500  ExternalAuth._verify_jwt(...) — allows several algorithms, expiry optional: NOT strict enough, do not reuse
# navigator_auth/backends/azure.py:522      AzureAuth._accepted_id_token_issuers — login tenant; not for resources
# navigator_auth/auth.py
    self.backends: dict = {}                                         # line 183 ; = self.get_backends(**args) at 211
    resource_middleware(self, request, handler)                      # added by TASK-403 — extend, do not duplicate
# navigator_auth/abac/policies/resources.py:133
_AUTH_METHODS = frozenset({"apikey", "bearer", "cookie", "django", "partner", "token"})
# navigator_auth/abac/context.py:240-249  snapshot_request_credentials: mechanism must be in _AUTH_METHODS; only apikey carries a device identity
# tests/test_azure_token_verifier.py:51-122  rsa_keypair fixture, _make_token, _mock_jwks — the pattern for signed test tokens
```

### Does NOT Exist
- ~~`navigator_auth/backends/entra_resource.py`, `EntraResourceAuth`, `request["entra_claims"]`~~ — added here
- ~~login, callback or exchange routes for this backend~~ — it mounts none
- ~~Graph `/me` for a resource token~~ — a resource-audience token cannot call Graph; never try
- ~~discovery from the token's `iss` or `jku`~~ — only configured tenant and fixed paths
- ~~Navigator OAuth scopes, device ids or session assurance for an Entra user~~ — never fabricate them
- ~~multi-tenant or `common` acceptance~~ — exactly one configured tenant GUID

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/entra_resource.py",
      "action": "CREATE"
    },
    {
      "path": "navigator_auth/backends/__init__.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/auth.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/abac/guardian.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/abac/policies/resources.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_entra_resource_bearer.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_scope_abac.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/abstract.py#BaseAuthBackend",
    "sym:navigator_auth/backends/abstract.py#BaseAuthBackend._set_user_request",
    "sym:navigator_auth/auth.py#AuthHandler.setup",
    "sym:navigator_auth/abac/guardian.py#Guardian.get_user",
    "sym:navigator_auth/backends/jwksutils.py#get_jwks"
  ]
}
```

---

## Implementation Notes

- Version table (exact): `1.0` → discovery `https://login.microsoftonline.com/{tenant}/.well-known/openid-configuration`, issuer `https://sts.windows.net/{tid}/`, audience = configured Application ID URI, client claim `appid`; `2.0` → discovery `…/{tenant}/v2.0/.well-known/openid-configuration`, issuer `https://login.microsoftonline.com/{tid}/v2.0`, audience = configured API client GUID, client claim `azp`. A v1 token with a v2 audience (or the reverse) is refused.
- Run every JWKS call in an executor (`loop.run_in_executor`); the helpers are synchronous.
- Empty `ENTRA_RESOURCE_AUDIENCES` disables verification: a Microsoft-issued Bearer on a marked route gets 401 and no request is made.
- Scope match is by token, not substring: `"user_impersonation.read"` does not satisfy `user_impersonation`.
- Log reason codes only (`malformed`, `signature`, `time`, `issuer`, `audience`, `tenant`, `client`, `scope`, `unlinked`, `ambiguous`, `disabled`); include `tid`, `oid` and client in the audit only after validation. Never log the token.
- Microsoft references named by the spec: access-token validation and claims-validation pages of the Entra identity platform documentation — read them before writing the checks.

---

## Implementation Blueprint

> Write each block to its path nearly verbatim, then complete every `# FILL IN:` marker. Never change
> a signature, class name or file path fixed here.

### Steps (in order)
1. Write the pure pre-network checks and the version table — *why*: they decide whether any request is made (AC4).
2. Write key selection and signature verification on top of TASK-402.
3. Write the post-verification claim checks.
4. Write `resolve_user` and the request-state publication.
5. Extend `resource_middleware`, Guardian and `_AUTH_METHODS`.
6. Write tests with locally generated RSA keys and a stubbed JWKS; assert request counts.

### `navigator_auth/backends/entra_resource.py` (CREATE)
```python
"""Resource-only verification of delegated Microsoft Entra access tokens (FEAT-144)."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from uuid import UUID

import jwt
from aiohttp import web

from ..conf import (
    AUTH_MECHANISM_ENTRA,
    AUTH_SESSION_OBJECT,
    ENTRA_RESOURCE_AUDIENCES_V1,
    ENTRA_RESOURCE_AUDIENCES_V2,
    ENTRA_RESOURCE_CLIENT_IDS,
    ENTRA_RESOURCE_SCOPE,
    ENTRA_RESOURCE_TENANTS,
)
from ..exceptions import InvalidAuth
from .abstract import BaseAuthBackend
from .jwksutils import InvalidToken, JWKSUnavailable, get_jwks, rsa_pem_from_jwk

MICROSOFT_ISSUER_HOSTS: frozenset[str] = frozenset({"sts.windows.net", "login.microsoftonline.com"})
CLOCK_TOLERANCE_SECONDS: int = 30
PUBLISHED_CLAIMS: tuple[str, ...] = ("tid", "oid", "scp", "appid", "preferred_username")


def is_microsoft_issuer(token: str) -> bool:
    """True when the unverified ``iss`` host is exactly one of the Microsoft issuer hosts."""
    # FILL IN: jwt.decode(token, options={"verify_signature": False}); parse the host; False on any error.
    raise NotImplementedError


class EntraResourceAuth(BaseAuthBackend):
    """Verify delegated access to a resource without creating a session."""

    _description: str = "Microsoft Entra resource access tokens"

    def configure(self, app: web.Application) -> None:
        """Mount nothing: this backend has no login, callback or exchange route."""

    async def on_startup(self, app: web.Application) -> None:
        """No resources to open."""

    async def on_cleanup(self, app: web.Application) -> None:
        """No resources to close."""

    @property
    def enabled(self) -> bool:
        """False when no resource audience is configured."""
        return bool(ENTRA_RESOURCE_AUDIENCES_V1 or ENTRA_RESOURCE_AUDIENCES_V2)

    async def verify_resource_token(self, token: str) -> dict[str, Any]:
        """Return validated resource claims or raise InvalidAuth.

        Raises:
            InvalidAuth: Any credential failure; ``code`` carries the safe reason.
            JWKSUnavailable: Keys could not be fetched and none is cached.
        """
        # FILL IN: pre-network checks -> discovery + key by kid (in an executor) -> jwt.decode RS256 with
        # leeway and required exp/nbf -> post-verification checks of the version table — bounded by
        # test_entra_claim_checks, AC3, AC4.
        raise NotImplementedError

    async def resolve_user(self, request: web.Request, claims: Mapping[str, Any]) -> dict[str, Any]:
        """Resolve one verified Azure link to active local userdata."""
        # FILL IN: request.app identity store -> resolve_azure_resource_user(UUID(tid), UUID(oid)) ->
        # validate_user(userid=...) -> active check -> get_userdata; top-level and AUTH_SESSION_OBJECT
        # user id; auth_method="entra" — bounded by test_entra_subject_mapping.
        raise NotImplementedError

    async def check_credentials(self, request: web.Request) -> bool:
        """Authenticate ``request`` from its Bearer token and publish the NA-2 request state."""
        # FILL IN: verify -> resolve -> create_user -> _set_user_request(request, user, AUTH_MECHANISM_ENTRA)
        # -> request["userdata"], request["entra_claims"] (PUBLISHED_CLAIMS, azp -> appid) -> True.
        raise NotImplementedError
```
**Why**: Subclassing `BaseAuthBackend` reuses user validation and `_set_user_request` without the login routes `ExternalAuth.configure` would install. How the identity store is reached from `request.app` must be read from `navigator_auth/backends/external.py:780-786` and copied, not guessed.

### `navigator_auth/backends/__init__.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '^from .api import APIKeyAuth' navigator_auth/backends/__init__.py — line 11)
# AFTER — insert below `from .api import APIKeyAuth`
from .entra_resource import EntraResourceAuth

# occurrences: 1 (verified: grep -c '    "APIKeyAuth",' navigator_auth/backends/__init__.py — line 34)
# AFTER — insert below `    "APIKeyAuth",`
    "EntraResourceAuth",
```
**Why**: Public export named in spec §10 API modules. It is exported, not registered: `AUTHENTICATION_BACKENDS` must not need to list it.

### `navigator_auth/auth.py` (MODIFY)
```python
# occurrences: 1 after TASK-403 (verify: grep -c '    async def resource_middleware(' navigator_auth/auth.py)
# FILL IN: (1) build `self._entra_resource = EntraResourceAuth(...)` where the handler builds its backends
# (after `self.backends = self.get_backends(**args)`, line 211) with the same user model and attribute
# arguments those backends receive — read `get_backends` (line 327) for them; (2) in `resource_middleware`,
# after the key rows of the §2 table: Bearer + `__allow_entra_bearer__` + `is_microsoft_issuer(token)` ->
# `await self._entra_resource.check_credentials(request)`, set RESOURCE_AUTH_DONE, call the handler once;
# map InvalidAuth/InvalidToken to 401 `entra_invalid` and JWKSUnavailable/IdentityStoreUnavailable to a
# sanitized 503; audit once in `finally`.
```
**Why**: The exact constructor arguments depend on `get_backends`, which was not excerpted at task time — so this block is a bounded stub by rule.

### `navigator_auth/abac/guardian.py` (MODIFY)
```python
# occurrences: 1 after TASK-403 (verify: grep -c 'request.get(RESOURCE_AUTH_DONE) is True and request.get(AUTH_MECHANISM_KEY) == AUTH_MECHANISM_APIKEY' navigator_auth/abac/guardian.py)
# REPLACE that condition WITH
        if request.get(RESOURCE_AUTH_DONE) is True and request.get(AUTH_MECHANISM_KEY) in (
            AUTH_MECHANISM_APIKEY,
            AUTH_MECHANISM_ENTRA,
        ):
```
**Why**: A verified Entra user has no session either; policy must see that user even when a cookie of someone else is present.

### `navigator_auth/abac/policies/resources.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '^_AUTH_METHODS = frozenset' navigator_auth/abac/policies/resources.py — line 133)
# REPLACE that line WITH
_AUTH_METHODS = frozenset({"apikey", "bearer", "cookie", "django", "entra", "partner", "token"})
```
**Why**: `snapshot_request_credentials` drops a mechanism it does not know, so without this an Entra request would look unauthenticated to credential policies.

### `tests/test_scope_abac.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '@pytest.mark.parametrize("method", \["apikey", "bearer", "cookie", "django", "partner", "token"\])' tests/test_scope_abac.py — line 250)
# REPLACE that line WITH
@pytest.mark.parametrize("method", ["apikey", "bearer", "cookie", "django", "entra", "partner", "token"])
```
**Why**: The selector matrix test enumerates every accepted method.

### FILL IN checklist
- [ ] `is_microsoft_issuer`
- [ ] `verify_resource_token`
- [ ] `resolve_user` and `check_credentials`
- [ ] `auth.py` instance and middleware branch
- [ ] tests

---

## Acceptance Criteria

- [ ] Signed v1 and v2 tokens for the configured resource authenticate on a marked route and publish the NA-2 state; `azp` appears as `appid`.
- [ ] Each of: missing claim, wrong type, non-RS256, wrong issuer, key-issuer mismatch, wrong audience, cross-version audience, wrong tenant, disallowed client, expired, not yet valid, app-only, substring scope → `401 entra_invalid`.
- [ ] With empty audiences, a disallowed tenant or an unsupported version, zero outbound requests are made.
- [ ] Unmarked routes and non-Microsoft Bearers are untouched; a Navigator bearer still works on a marked route.
- [ ] Unlinked, ambiguous and disabled subjects → 401; JWKS or store outage with no cache → 503; the handler is never called on failure, even with a valid cookie or allowed host.
- [ ] ABAC evaluates the mapped user; no cookie is read, no session written, no Graph call made.
- [ ] One audit record per selected request; no token in logs, audit or responses.
- [ ] `tests/test_scope_abac.py`, `tests/test_guardian_filter_resources.py`, `tests/test_eval_context_auth_method.py` pass.
- [ ] `ruff check` passes on every Python file this task touches.

---

## Validation Commands

- `pytest tests/test_entra_resource_bearer.py -q`
- `pytest tests/test_scope_abac.py -q`
- `pytest tests/test_guardian_filter_resources.py -q`
- `pytest tests/test_eval_context_auth_method.py -q`
- `pytest tests/test_azure_token_verifier.py -q`

---

## Test Specification

```python
# tests/test_entra_resource_bearer.py (append)
# Signed tokens: copy the rsa_keypair / _make_token / _mock_jwks pattern of
# tests/test_azure_token_verifier.py:51-122; patch jwksutils' HTTP layer and count the calls.
import pytest
from navigator_auth.backends.entra_resource import MICROSOFT_ISSUER_HOSTS, is_microsoft_issuer

def test_issuer_hosts_are_exact():
    assert MICROSOFT_ISSUER_HOSTS == {"sts.windows.net", "login.microsoftonline.com"}
    assert is_microsoft_issuer("not-a-jwt") is False

# FILL IN: test_entra_claim_checks (v1/v2 success + every refusal), test_entra_requires_marker (no lookup
# when disabled/unmarked/foreign issuer/disallowed tenant), test_entra_real_middleware (NA-1/2/5 on one
# handler, both backend orders), test_resource_refusals_and_audit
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
   `parrot sdd task close TASK-408 entra-resource-bearer-apikey-rotation verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-408
- Feature: entra-resource-bearer-apikey-rotation
- Implementation SHA: e4b29e53adee2b3c7ccb9a5e53cbce1c17d3c72e
- Closed at (UTC): 2026-12-28T16:50:58+00:00
- Fix commits: d3fc596be17eaf5965ea78900aa5506a2eaafbef

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 762s · Tokens: n/a |
