# TASK-407: Verified Azure tenant binding and resource-user lookup

**Feature**: FEAT-144 — Entra resource bearer, Basic-transported API keys and API-key rotation
**Spec**: `sdd/specs/entra-resource-bearer-apikey-rotation.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-406
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 4 "Verified linking and lookup", rules 2–3 (AC3, AC7). Only a trusted Azure authorization-code sign-in or explicit link may bind a row to a tenant, and a resource token is mapped through an unambiguous `(tid, oid)` lookup. Review finding: today's `find_user_by_provider_account` returns the first matching owner and no tenant is stored.

---

## Scope

- Add an internal, non-serialised evidence field to `TokenResponse` carrying the verified `(tenant_id, object_id)` pair.
- In `AzureAuth`, set the evidence only in the authorization-code login (`auth_callback`) and explicit link (`exchange_code_for_tokens`) flows, from validated ID-token claims of the login application, and only when the Graph profile `id` equals the token `oid`. Never from a caller-supplied exchange payload, a UPN or settings.
- In `IdentityStore.save_linked_identity`, persist `azure_tenant_id` atomically with the matching link when evidence is present and its object id equals `provider_user_id`; a save without evidence never creates, overwrites or transfers a binding; a refresh of the same identity preserves it; converting a row to a delegated grant, unlinking or replacing the account clears it.
- Add `IdentityStore.resolve_azure_resource_user(tenant_id, object_id) -> int`: bound-parameter query on `auth_provider='azure'`, `azure_tenant_id`, `provider_user_id`, at most two rows fetched; exactly one enabled non-grant row or refusal; no token decryption.
- Tests appended to `tests/test_entra_resource_bearer.py`: `test_entra_binding_lifecycle`, `test_entra_subject_mapping`.

**NOT in scope**: token verification and request handling (TASK-408); the migration and handler protection (TASK-406).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/identity/types.py` | MODIFY | Internal tenant evidence on TokenResponse |
| `navigator_auth/identity/store.py` | MODIFY | Persist the binding; resolve_azure_resource_user |
| `navigator_auth/backends/azure.py` | MODIFY | Produce evidence in trusted flows only |
| `tests/test_entra_resource_bearer.py` | MODIFY | Binding lifecycle and subject mapping tests |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `ef5383c` (branch `dev`). Use these imports and signatures verbatim. Verify anything
> not listed here before using it.

### Verified Imports
```python
from uuid import UUID                                                  # stdlib
from navigator_auth.identity.types import TokenResponse                # verified: navigator_auth/identity/types.py:44
from navigator_auth.identity.store import IdentityStore                # (unverified — check before use: confirm the class name with grep -n '^class ' navigator_auth/identity/store.py)
from navigator_auth.models import UserIdentity                         # verified: navigator_auth/models.py:78
```

### Existing Signatures to Use
```python
# navigator_auth/identity/types.py
@dataclass
class TokenResponse:                                                   # line 44
    provider_user_id: Optional[str] = None                             # line 64
    raw: dict = field(default_factory=dict)                            # line 65
# navigator_auth/identity/store.py
    async def save_linked_identity(self, user_id: Any, provider: str, token: TokenResponse, userinfo: Optional[dict] = None) -> UserIdentity:   # line 453
        values = { "provider_user_id": puid, ..., "auth_data": self._identity_profile(userinfo), }   # 470-486 ; existing-row update via _update_identity_row(conn, identity_id, bound_puid, changes) at 524
    def _identity_profile(self, userinfo: dict) -> dict:               # line 539 (no tenant)
    async def find_user_by_provider_account(self, provider: str, provider_user_id: str) -> Optional[Any]:   # line 984 (first match — do NOT reuse for resources)
    # helpers: is_delegated_grant(row), _holds_credential(row), _filter_identities(conn, **filters), self._connection()
# navigator_auth/backends/azure.py
    _service_name: str = "azure"                                       # line 91
    async def auth_callback(self, request: web.Request):               # line 174 ; grant.provider_user_id = self.get_identity_userid(data) at 236 ; capture_login_credential(request, grant) at 250
    def get_identity_userid(self, userinfo: dict):                     # line 293 (may fall back to UPN — not evidence)
    def _token_from_msal_result(result: dict, cache, requested_scopes=None) -> TokenResponse:   # line 321
    async def exchange_code_for_tokens(self, request: web.Request, flow: dict) -> TokenResponse:   # line 379
    async def _verify_id_token(self, id_token: str) -> dict:           # line 538 (validated claims of the login app)
# navigator_auth/backends/external.py:786   await store.save_linked_identity(user_id, self._service_name, token, {})   (capture path)
# navigator_auth/backends/exchange.py:190   await store.save_linked_identity(uid, req.provider, ext, userinfo)        (token exchange — caller-supplied: never evidence)
```

### Does NOT Exist
- ~~tenant evidence on `TokenResponse`, `resolve_azure_resource_user`~~ — added here
- ~~deriving the tenant from `auth_data`, `userPrincipalName`, `AZURE_ADFS_TENANT_ID` or an exchange request~~ — forbidden
- ~~account creation or linking from a resource token~~ — out of scope by design
- ~~serialising the evidence~~ — it must not appear in `raw`, in sealed credentials or in any API response

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/identity/types.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/identity/store.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/azure.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_entra_resource_bearer.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/identity/types.py#TokenResponse",
    "sym:navigator_auth/identity/store.py#IdentityStore.save_linked_identity",
    "sym:navigator_auth/identity/store.py#IdentityStore.find_user_by_provider_account",
    "sym:navigator_auth/backends/azure.py#AzureAuth.auth_callback",
    "sym:navigator_auth/backends/azure.py#AzureAuth.exchange_code_for_tokens"
  ]
}
```

---

## Implementation Notes

- Read `auth_callback` (174-286), `exchange_code_for_tokens` (379-388) and `_verify_id_token` (538-551) in full before editing: the evidence must come from the ID-token claims that function validates, with `tid` and `oid` both GUIDs.
- Existing login behaviour for users without a binding must not change; the identity suites listed below are the regression net.
- `resolve_azure_resource_user` rejects two matches even if one owner is inactive — ambiguity itself is the refusal.
- Raise a dedicated exception type for "no usable link" so TASK-408 maps it to the generic 401, and let storage errors propagate distinctly (they become 503).

---

## Implementation Blueprint

> Write each block to its path nearly verbatim, then complete every `# FILL IN:` marker. Never change
> a signature, class name or file path fixed here.

### Steps (in order)
1. Add the evidence field with `repr=False, compare=False` — *why*: it must never be printed or serialised.
2. Produce it in the two trusted Azure flows.
3. Persist and clear it in the store.
4. Add the lookup.
5. Write the tests with the store fakes used by `tests/unit/identity/test_identity_store.py`.

### `navigator_auth/identity/types.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '    provider_user_id: Optional\[str\] = None' navigator_auth/identity/types.py — line 64)
# AFTER — insert below `    raw: dict = field(default_factory=dict)` (line 65; the dataclass's last field)
    #: FEAT-144: (tenant_id, object_id) proven by a trusted Azure sign-in or link. Internal evidence:
    #: never serialised, never taken from caller input.
    verified_tenant: Optional[tuple[UUID, UUID]] = field(default=None, repr=False, compare=False)
# FILL IN: add `from uuid import UUID` to the imports if absent.
```
**Why**: Carrying tenant and object together prevents pairing a verified tenant with a different subject.

### `navigator_auth/identity/store.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '            "auth_data": self._identity_profile(userinfo),' navigator_auth/identity/store.py — line 485)
# FILL IN (inside save_linked_identity, after the `values` dict at 470-486): when `token.verified_tenant`
# is set and its object id equals `puid`, add `values["azure_tenant_id"] = tenant`; otherwise leave the
# key out so an update keeps the stored binding. Clear it (explicit None in `changes`) when the existing
# row is a delegated grant or its provider_user_id changes — bounded by test_entra_binding_lifecycle.

# occurrences: 1 (verified: grep -c '    async def find_user_by_provider_account(' navigator_auth/identity/store.py — line 984)
# BEFORE — insert above `    async def find_user_by_provider_account(`
    async def resolve_azure_resource_user(self, tenant_id: UUID, object_id: UUID) -> int:
        """Return the sole linked user ID or refuse the request.

        Args:
            tenant_id: Verified ``tid`` of the resource token.
            object_id: Verified ``oid`` of the resource token.

        Raises:
            NoDataFound: No enabled, non-delegated, tenant-bound Azure link, or more than one.
        """
        # FILL IN: one parameterised SELECT ... LIMIT 2 on (auth_provider='azure', azure_tenant_id,
        # provider_user_id); never select token columns; exactly one enabled non-grant row or NoDataFound.
        raise NotImplementedError
```
**Why**: A dedicated lookup keeps the first-match behaviour of `find_user_by_provider_account` away from resource authentication. `NoDataFound` is already imported in this module (used at 496).

### `navigator_auth/backends/azure.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '    def _token_from_msal_result(' navigator_auth/backends/azure.py — line 321)
# BEFORE — insert above the `    @staticmethod` that precedes `    def _token_from_msal_result(` (line 320)
    @staticmethod
    def _tenant_evidence(id_claims: Optional[dict], profile: Optional[dict]) -> Optional[tuple[UUID, UUID]]:
        """Return (tid, oid) when validated ID-token claims and the Graph profile name the same subject."""
        # FILL IN: both claims are GUID strings; profile["id"] equals oid (case-insensitive); else None.
        raise NotImplementedError
# FILL IN: in auth_callback (near line 236) and exchange_code_for_tokens (379-388) set
# `grant.verified_tenant = self._tenant_evidence(<claims from self._verify_id_token>, <Graph profile>)`;
# nowhere else. Add `from uuid import UUID` if absent.
```
**Why**: One helper makes the "validated claims plus matching Graph id" rule the only way to produce evidence.

### FILL IN checklist
- [ ] store persistence and clearing rules
- [ ] `resolve_azure_resource_user`
- [ ] `_tenant_evidence` and its two call sites
- [ ] tests

---

## Acceptance Criteria

- [ ] A verified sign-in or link binds the row; a refresh of the same identity keeps the binding.
- [ ] A mismatched Graph id, a forged profile, a token-exchange save or a capture without evidence never creates, overwrites or moves a binding.
- [ ] Unlink, account replacement and conversion to a delegated grant clear it.
- [ ] Lookup succeeds only for exactly one enabled, non-grant, tenant-bound row; unbound, wrong-tenant, duplicate, disabled, grant-only, missing and UPN-only cases are refused, and no token column is read.
- [ ] The evidence never appears in `repr`, in `raw` or in stored credentials.
- [ ] The identity regression suites pass unchanged.
- [ ] `ruff check` passes on every Python file this task touches.

---

## Validation Commands

- `pytest tests/test_entra_resource_bearer.py -q`
- `pytest tests/unit/identity/test_identity_store.py -q`
- `pytest tests/unit/identity/test_link_flow.py -q`
- `pytest tests/unit/identity/test_external_token_capture.py -q`
- `pytest tests/unit/identity/test_identity_refresh.py -q`
- `pytest tests/unit/identity/test_delegated_grants.py -q`
- `pytest tests/test_token_exchange_integration.py -q`
- `pytest tests/test_azure_token_verifier.py -q`

---

## Test Specification

```python
# tests/test_entra_resource_bearer.py (append)
from uuid import UUID
from navigator_auth.backends.azure import AzureAuth
from navigator_auth.identity.types import TokenResponse

TID, OID = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"

def test_tenant_evidence_requires_matching_profile():
    assert AzureAuth._tenant_evidence({"tid": TID, "oid": OID}, {"id": OID}) == (UUID(TID), UUID(OID))
    assert AzureAuth._tenant_evidence({"tid": TID, "oid": OID}, {"id": TID}) is None
    assert AzureAuth._tenant_evidence({"tid": "common", "oid": OID}, {"id": OID}) is None
    assert "verified_tenant" not in repr(TokenResponse(access_token="x", verified_tenant=(UUID(TID), UUID(OID))))

# FILL IN: test_entra_binding_lifecycle, test_entra_subject_mapping — store fakes as in
# tests/unit/identity/test_identity_store.py (read its fixtures first)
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
   `parrot sdd task close TASK-407 entra-resource-bearer-apikey-rotation verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-407
- Feature: entra-resource-bearer-apikey-rotation
- Implementation SHA: 8dc77b0082847dc7afe87546ed119d2ecc5c3d89
- Closed at (UTC): 2026-12-28T16:34:05+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 2 · Duration: 196s · Tokens: n/a |
