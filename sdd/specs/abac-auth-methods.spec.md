---
type: feature
base_branch: dev
projects: [abac]
tags: [auth-methods, api-keys, rs-pep, decision-cache]
docs:
  policy: required
  pages: [wiki/abac/credential-subjects.md]
  api_modules: [navigator_auth.abac.policies.resources]
---

# Feature Specification: Credential constraints for ABAC resource policies

**Feature ID**: FEAT-118
**Date**: 2026-12-16
**Author**: Jesus Lara (drafted with Codex)
**Status**: draft
**Target version**: unreleased

## 1. Motivation & Business Requirements

### Problem Statement

Two integrations acting for the same account can currently present different API keys and receive the same cached decision. A policy author needs to restrict a resource to a verified authentication method or a specific owner and device.

### Goals

1. Allow resource policies to select verified request mechanisms through `subjects.auth_methods`.
2. Match complete `subjects.api_keys` pairs in Python and Rust, including batch filtering.
3. Isolate cached decisions across methods and keys while preserving existing policy behavior.

### Non-Goals (explicitly out of scope)

Deferred: key issuance, rotation and schema changes. The pair identifies a logical registration, so reissuing a token for the same pair retains its grant.
Deferred: classic policy syntax, admin UI changes and new effect or precedence rules.

## Governing Decisions

Decision audit not configured in this repository. Direct request with no matching proposal or brainstorm.

## 2. Architectural Design

### Overview

Use the existing resource policy format. A credential constraint narrows the subject of one rule. It has no effect on the precedence of other rules. For exclusive access, use a deny default and check all overlapping grants. A nonmatching rule alone cannot guarantee denial.

```yaml
version: "1.0"
defaults:
  effect: deny
policies:
  - name: reports_integration
    effect: allow
    resources: ["uri:/api/reports/*"]
    actions: ["GET"]
    subjects:
      auth_methods: [apikey]
      api_keys:
        - user_id: 42
          device_id: "a7b3c9d2-1234-5678-abcd-123456789abc"
```

Use the action the caller actually passes to the evaluator. For method-only access replace the whole subjects mapping with `subjects: {auth_methods: [bearer, cookie]}`. For key-only access omit auth_methods and retain api_keys.

### Component Diagram

```text
validated backend -> request -> EvalContext -> Python subject check
                                           -> decision key -> on miss -> Rust single
                                           -> Rust batch
YAML / resource dict -> SubjectSpec -> ResourcePolicy -> serialized subjects -> Rust
```

### Integration Points

| Existing component | Integration type | Contract |
|---|---|---|
| APIKeyAuth | request metadata | Publish only after successful validation of the current credential and user. |
| EvalContext | snapshot | Keep login assurance separate from the verified request mechanism. |
| PolicyAdapter and PolicyLoader | validation | Preserve both constraints through ingestion and reload. |
| PolicyEvaluator and rs_pep | decision | Use identical normalized values in single, batch and cache paths. |

### Data Models

- `subjects.auth_methods` is an optional nonempty list of exact strings from `apikey, bearer, cookie, django, partner, token`. Match any listed value against the winning backend's AUTH_MECHANISM_KEY. Transport syntax alone does not determine the method. A bearer accepted by APIKeyAuth as an API key follows that backend's marker.
- `subjects.api_keys` is an optional nonempty list of objects with exactly `user_id` (integer, excluding booleans, representable as i64) and `device_id` (UUID string). Normalize UUIDs to lowercase hyphenated text. Deduplicate complete pairs. Internally use a set of (int, str) tuples. Serialize as a sorted list of objects. Omit absent selectors. Reject null, empty, malformed, wildcard or unknown values and combinations excluding apikey when pairs exist.
- For either effect, exclusions veto first. Require every present credential constraint AND the existing user/group/role inclusion predicate. With credential constraints alone the inclusion predicate is true. Preserve the existing behavior of each engine for legacy rules without either field. Check constraints before wildcard or any early allow.
- Every pair requires method apikey and equality of both fields in ONE entry. Multiple entries are alternatives. With methods [apikey, bearer] and a pair, bearer still fails. Missing, invalid or unauthenticated request evidence never satisfies a constrained rule. Keep existing action, environment, tenant and effect processing.
- Use only the successful request's verified database row for the pair. Ignore session device fields, login auth_method, unvalidated claims, headers and query data as sources of ABAC attributes. Keep tokens out of the new metadata, policy JSON, cache and diagnostics.

### New Public Interfaces

The two YAML fields and optional keyword-only matcher arguments below are additive. No new endpoint, table or backend.

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1 Request evidence | R2 | verified: navigator_auth/backends/api.py:274 and navigator_auth/abac/context.py:168 | Goal 1, AC1 | request snapshot | 30 |
| M2 Subject constraints | R7 | Does NOT Exist D1, query `rg 'auth_methods\|api_keys' navigator_auth/abac` | Goals 1–2, AC2–4 | validation and matching | 85 |
| M3 Engine parity | R7 | Does NOT Exist D2, query `rg 'auth_methods\|api_keys' navigator_auth/rs_pep/src` | Goal 2, AC3–5 | wire fields and guards | 70 |
| M4 Decision cache | R2 | verified: navigator_auth/abac/policies/evaluator.py:382 | Goal 3, AC6–7 | extend existing tuple and invalidation | 20 |

Totals: 4 modules — reuse 2 · stdlib/platform 0 · dependency 0 · single change 0 · new 2 · deferred 2 · est. new LOC 205

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1 | no | Request evidence only, never persisted | Review authentication success boundaries |
| M2 | no | Strict schema, conjunctive checks, atomic rejection | Review policy load failures |
| M3 | yes | Extend both PyO3 readers, wire shape in §2, common predicate | — |
| M4 | yes | Append immutable fields, preserve first tuple slot | — |

### Module 1: Request evidence

**Interface Skeleton**

```python
async def authenticate(self, request):  # verified: navigator_auth/backends/api.py:141
    """After successful remember, mark this request only. Failure leaves no pair."""
async def check_credentials(self, request: web.Request):  # verified: navigator_auth/backends/api.py:216
    """Keep the existing return contract. Carry validated row identity to middleware."""
async def auth_middleware(self, request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]],) -> web.StreamResponse:  # verified: navigator_auth/backends/api.py:248
    """Bind the normalized pair only on API key success. Preserve other winners."""
def __init__(self, request: web.Request, user: Any, userinfo: Any, session: Any, *args, org_id: Any = None, client_id: Any = None, **kwargs):  # verified: navigator_auth/abac/context.py:168
    """Snapshot auth_mechanism and api_key_identity after overrides. Ignore stale evidence."""
```

Use request-local `api_key_identity` as a tuple or None. Bind it alongside the mechanism after authentication, outside the persisted session. Require an authenticated request and the apikey marker to consume it. Reject inconsistent owner evidence. Leave ctx.auth_method and MFA untouched. Test both successful paths and failure/decline.

### Module 2: Subject constraints

**Interface Skeleton**

```python
class CredentialSubjectError(ValueError):
    """Report invalid credential policy configuration without echoing input."""
def from_dict(cls, data: dict) -> 'SubjectSpec':  # verified: navigator_auth/abac/policies/resources.py:137
    """Validate both selectors. Raise CredentialSubjectError on invalid input."""
def matches_user(self, username: str, user_groups: Set[str], user_roles: Set[str] = None, *, auth_mechanism: Optional[str] = None, api_key_identity: Optional[tuple[int, str]] = None) -> bool:  # verified: navigator_auth/abac/policies/resources.py:147
    """Require every supplied constraint before any inclusive match."""
def matches_subject(self, ctx: EvalContext) -> bool:  # verified: navigator_auth/abac/policies/resource_policy.py:109
    """Forward verified evidence. Missing attributes cannot satisfy restrictions."""
def adapt_batch(policy_dicts: List[dict]) -> Tuple[List[ResourcePolicy], List[str]]:  # verified: navigator_auth/abac/policies/adapter.py:583
    """Reject invalid constrained batches before any skipped rule can widen access."""
def load_from_dict(data: dict) -> List[ResourcePolicy]:  # verified: navigator_auth/abac/policies/evaluator.py:183
    """Propagate credential validation failures even for a malformed deny."""
async def reload_policies(self) -> int:  # verified: navigator_auth/abac/pdp.py:466
    """Keep the previous active snapshot on credential errors."""
```

Define the exception in resources.py. Validate direct SubjectSpec construction too. Preserve single-adapter skipped diagnostics, but prevalidate constrained batches before conversion and reject skipped constrained rows. Propagate this specific error through startup, reload and tenant construction without fallback to a broader evaluator. Leave unrelated warning behavior intact. Reject credential fields on classic YAML before projection drops them. Never install a partial constrained set.

### Module 3: Engine parity

**Interface Skeleton**

```python
def _serialize_policies_from_index(self, index: PolicyIndex) -> str:  # verified: navigator_auth/abac/policies/evaluator.py:304
    """Serialize exact validated selectors. Reject an incompatible native extension."""
def _build_user_context(self, ctx: EvalContext) -> dict:  # verified: navigator_auth/abac/policies/evaluator.py:350
    """Emit auth_mechanism and optional api_key_user_id and api_key_device_id together."""
```

```rust
/// Check exclusions and credential constraints before inclusive shortcuts. Missing evidence fails.
fn matches_subject(policy: &PolicyDef, user: &UserContext) -> bool; // verified: navigator_auth/rs_pep/src/lib.rs:191
/// Expose CREDENTIAL_SUBJECTS_V1 = true for the Python loader.
fn rs_pep(m: &Bound<'_, PyModule>) -> PyResult<()>; // verified: navigator_auth/rs_pep/src/lib.rs:641
```

Extend Rust SubjectSpec with optional method and pair collections, each pair an i64 and canonical UUID string. Add the three optional context fields to UserContext and populate both PyDict readers. Keep PyO3 signatures unchanged. A missing capability marker must fail constrained policy activation with CredentialSubjectError because older deserializers can ignore unknown fields. Legacy policies remain loadable. Update Rust test literals.

### Module 4: Decision cache

**Interface Skeleton**

```python
def _make_cache_key(self, user_id: str, user_groups: Set[str], resource_type: ResourceType, resource_name: str, action: str, env_dict: dict = None, org_id: int = 1, client_id: int = 1, scope_key: "frozenset[str]" = frozenset(), client_uid: str = None, *, auth_mechanism: Optional[str] = None, api_key_identity: Optional[tuple[int, str]] = None, roles: frozenset[str] = frozenset()) -> CacheKey:  # verified: navigator_auth/abac/policies/evaluator.py:382
    """Append mechanism, complete pair and roles. Never encode a secret or concatenate IDs."""
def check_access(self, ctx: EvalContext, resource_type: ResourceType, resource_name: str, action: str, env: Environment = None, owner_reports_to: str = None, org_id: int = 1, client_id: int = 1) -> EvaluationResult:  # verified: navigator_auth/abac/policies/evaluator.py:462
    """Build one normalized user snapshot before lookup and reuse it for evaluation."""
def load_policies(self, policies: List[ResourcePolicy]) -> None:  # verified: navigator_auth/abac/policies/evaluator.py:276
    """Invalidate decisions on successful activation only. Preserve state on failure."""
```

Keep all current dimensions, TTL, capacity, hierarchy bypass, tenant separation and user invalidation across all variants. Include roles because they participate in combined rules. Use None for absence. Reuse swap_index after staging. Batch filtering remains uncached. Authentication and revocation checks precede any decision lookup.

## 4. Test Specification

### Unit Tests

| Test | Module | Description |
|---|---|---|
| test_credential_selectors | M2 | Parametrize all six methods, duplicates, bad types, invalid UUIDs, partial pairs, empty lists and incompatible combinations. |
| test_credential_subject_matrix | M2–3 | Run identical fixtures through Python and compiled Rust. Include allow, deny, exclusions, wildcard, missing evidence, role intersection and crossed pairs. |
| test_native_credential_contract | M3 | Compare serialized objects, native single and batch results, absent fields and stale extension rejection. |

### Integration Tests

| Test | Description |
|---|---|
| test_validated_key_context | Exercise middleware and authenticate with a stubbed authdb, stale session, fabricated metadata, failed user validation, revoked key and alternate backend. |
| test_credential_policy_activation | Drive both YAML paths and programmatic registration. Reject malformed deny on initial load and reload. Check active snapshot, tenant behavior and capability marker. |
| test_credential_cache_isolation | Alternate A/B/A and B/A/B, change owner only, method only, roles only, then remove evidence. Assert results, hits and misses. Exercise explicit invalidation, successful addition, failed load and reload. |

### Validation Contract

tests:
- tests/test_apikey_authenticate_bearer.py
- tests/test_scope_abac.py
- tests/test_pdp_add_policy.py
markers: none

### Test Data / Fixtures

Use synthetic owners 42 and 43, UUIDs A and B, constant username, tenant, groups, time, resource and action. Grant (42,A) and (43,B). Deny (42,B) and (43,A) under default deny. Separately exercise overlapping grants. Run pytest with the rebuilt extension and require native tests to execute. Also run `cargo test --manifest-path navigator_auth/rs_pep/Cargo.toml` for native unit coverage.

## 5. Acceptance Criteria

- [ ] AC1 Only the verified request mechanism can satisfy auth_methods. Login assurance remains unchanged.
- [ ] AC2 Invalid selectors fail activation with a sanitized configuration error. A failed reload retains the prior decisions and index.
- [ ] AC3 Only complete authorized pairs match, including when methods are omitted. Two devices of one user remain distinct. Revoked credentials cannot reuse a warm grant.
- [ ] AC4 Neither wildcard nor other inclusions bypass restrictions. Exclusions, deny rules, existing precedence and legacy policies retain their behavior.
- [ ] AC5 Direct Python, PyO3 single and batch agree on constrained subjects. An older extension cannot silently ignore them.
- [ ] AC6 Changing method, owner, device or roles produces a cache miss. An identical request can hit. No raw credential enters the cache or new diagnostics.
- [ ] AC7 Successful policy changes and user invalidation evict all affected variants. Existing scope and tenant regression tests pass.

## 6. Codebase Contract

Verified against dev `603423adfcfa868fb6963befdd005a4463a10027` after ID reservation.

### Verified Imports

- `navigator_auth.conf` defines AUTH_MECHANISM_KEY and six values at navigator_auth/conf.py:112–118.
- `from navigator_auth.abac.policies.resources import SubjectSpec` at navigator_auth/abac/policies/adapter.py:10.
- `from navigator_auth.rs_pep import evaluate_single, filter_resources_batch` at navigator_auth/abac/policies/evaluator.py:20 with native exports at navigator_auth/rs_pep/src/lib.rs:641–643.

### Existing Class Signatures

§3 records the unchanged signatures and proposed additions. SubjectSpec.matches_user currently ends after user_roles at navigator_auth/abac/policies/resources.py:147. PolicyEvaluator._make_cache_key ends after client_uid at navigator_auth/abac/policies/evaluator.py:382–394. Keep existing positional callers valid.

| Existing contract | Verified at |
|---|---|
| APIKeyAuth.check_token_info(self, request, payload) returns a non-revoked row or False | navigator_auth/backends/api.py:187–214 |
| User.user_id is int and UserDevices.device_id is UUID | navigator_auth/models.py:42,147 |
| EvalContext(dict, MutableMapping) keeps login auth_method and mfa | navigator_auth/abac/context.py:161,220–226 |
| YAMLStorage._parse_file(path: Path) -> list[dict] preserves structured resource subjects | navigator_auth/abac/storages/yaml_storage.py:105,149 |
| PolicyAdapter.adapt(policy_dict: dict) -> AdapterResult catches exceptions | navigator_auth/abac/policies/adapter.py:106–127 |
| PolicyEvaluator.filter_resources(self, ctx: EvalContext, resource_type: ResourceType, resource_names: List[str], action: str, env: Environment = None, org_id: int = 1, client_id: int = 1) -> FilteredResources | navigator_auth/abac/policies/evaluator.py:573–582 |

### Integration Points

| Component | Connects to | Via | Verified at |
|---|---|---|---|
| APIKeyAuth | EvalContext | authenticated request marker and new pair | navigator_auth/backends/api.py:274, navigator_auth/abac/context.py:168 |
| ResourcePolicy | SubjectSpec | from_dict and matches_user | navigator_auth/abac/policies/resource_policy.py:63,115 |
| PDP | adapter and evaluator | startup, tenant build and reload | navigator_auth/abac/pdp.py:296,371,492 |
| PolicyEvaluator | cache | structured key and swap_index | navigator_auth/abac/policies/evaluator.py:382,333 |
| Rust | UserContext | batch and single readers | navigator_auth/rs_pep/src/lib.rs:441,561 |

### Does NOT Exist (Anti-Hallucination)

- D1. No credential selectors in Python ABAC. `rg 'auth_methods|api_keys' navigator_auth/abac` returned no matches. Existing login auth_method has different semantics.
- D2. No native credential selectors. `rg 'auth_methods|api_keys' navigator_auth/rs_pep/src` returned no matches. Existing SubjectSpec starts at navigator_auth/rs_pep/src/lib.rs:54.

### Edit Sites (Blueprint Anchors)

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/backends/api.py` | MODIFY | `    async def authenticate(self, request):` | navigator_auth/backends/api.py:141 | 1 |
| `navigator_auth/backends/api.py` | MODIFY | `    async def check_credentials(self, request: web.Request):` | navigator_auth/backends/api.py:216 | 1 |
| `navigator_auth/backends/api.py` | MODIFY | `                    request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_APIKEY` | navigator_auth/backends/api.py:274 | 1 |
| `navigator_auth/abac/context.py` | MODIFY | `        # FEAT-101 (Q5): first-class login-method keys for policies.` | navigator_auth/abac/context.py:220 | 1 |
| `navigator_auth/abac/policies/resources.py` | MODIFY | `class SubjectSpec:` | navigator_auth/abac/policies/resources.py:128 | 1 |
| `navigator_auth/abac/policies/resources.py` | MODIFY | `    def matches_user(self, username: str, user_groups: Set[str], user_roles: Set[str] = None) -> bool:` | navigator_auth/abac/policies/resources.py:147 | 1 |
| `navigator_auth/abac/policies/resource_policy.py` | MODIFY | `    def matches_subject(self, ctx: EvalContext) -> bool:` | navigator_auth/abac/policies/resource_policy.py:109 | 1 |
| `navigator_auth/abac/policies/adapter.py` | MODIFY | `    def adapt_batch(policy_dicts: List[dict]) -> Tuple[List[ResourcePolicy], List[str]]:` | navigator_auth/abac/policies/adapter.py:583 | 1 |
| `navigator_auth/abac/storages/yaml_storage.py` | MODIFY | `    def _parse_file(path: Path) -> list[dict]:` | navigator_auth/abac/storages/yaml_storage.py:105 | 1 |
| `navigator_auth/abac/storages/yaml_storage.py` | MODIFY | `    async def load_policies(self) -> list[dict]:` | navigator_auth/abac/storages/yaml_storage.py:35 | 1 |
| `navigator_auth/abac/pdp.py` | MODIFY | `    async def _load_policies(self):` | navigator_auth/abac/pdp.py:256 | 1 |
| `navigator_auth/abac/pdp.py` | MODIFY | `    async def _get_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:` | navigator_auth/abac/pdp.py:311 | 1 |
| `navigator_auth/abac/pdp.py` | MODIFY | `    async def _build_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:` | navigator_auth/abac/pdp.py:350 | 1 |
| `navigator_auth/abac/pdp.py` | MODIFY | `    async def reload_policies(self) -> int:` | navigator_auth/abac/pdp.py:466 | 1 |
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `CacheKey = Tuple[str, frozenset, str, str, str, str, int, int, frozenset, str]` | navigator_auth/abac/policies/evaluator.py:38 | 1 |
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `    def load_from_dict(data: dict) -> List[ResourcePolicy]:` | navigator_auth/abac/policies/evaluator.py:183 | 1 |
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `    def load_policies(self, policies: List[ResourcePolicy]) -> None:` | navigator_auth/abac/policies/evaluator.py:276 | 1 |
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `    def _serialize_policies_from_index(self, index: PolicyIndex) -> str:` | navigator_auth/abac/policies/evaluator.py:304 | 1 |
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `    def _build_user_context(self, ctx: EvalContext) -> dict:` | navigator_auth/abac/policies/evaluator.py:350 | 1 |
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `    def _make_cache_key(` | navigator_auth/abac/policies/evaluator.py:382 | 1 |
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `    def check_access(` | navigator_auth/abac/policies/evaluator.py:462 | 1 |
| `navigator_auth/rs_pep/src/lib.rs` | MODIFY | `struct SubjectSpec {` | navigator_auth/rs_pep/src/lib.rs:54 | 1 |
| `navigator_auth/rs_pep/src/lib.rs` | MODIFY | `struct UserContext {` | navigator_auth/rs_pep/src/lib.rs:76 | 1 |
| `navigator_auth/rs_pep/src/lib.rs` | MODIFY | `fn matches_subject(policy: &PolicyDef, user: &UserContext) -> bool {` | navigator_auth/rs_pep/src/lib.rs:191 | 1 |
| `navigator_auth/rs_pep/src/lib.rs` | MODIFY | `fn filter_resources_batch(` | navigator_auth/rs_pep/src/lib.rs:428 | 1 |
| `navigator_auth/rs_pep/src/lib.rs` | MODIFY | `fn evaluate_single(` | navigator_auth/rs_pep/src/lib.rs:546 | 1 |
| `navigator_auth/rs_pep/src/lib.rs` | MODIFY | `fn rs_pep(m: &Bound<'_, PyModule>) -> PyResult<()> {` | navigator_auth/rs_pep/src/lib.rs:641 | 1 |
| `tests/test_scope_abac.py` | MODIFY | `class TestCacheKeyRegression:` | tests/test_scope_abac.py:239 | 1 |
| `tests/test_apikey_authenticate_bearer.py` | MODIFY | `def _backend() -> APIKeyAuth:` | tests/test_apikey_authenticate_bearer.py:11 | 1 |
| `tests/test_pdp_add_policy.py` | MODIFY | `def test_add_policy_loads_into_evaluator(pdp_with_storage):` | tests/test_pdp_add_policy.py:55 | 1 |

## 7. Implementation Notes & Constraints

### Patterns to Follow

Keep validation at the resource subject boundary. Use the existing staged index and common Rust predicate. Place M1 tests in test_apikey_authenticate_bearer.py, M2 activation tests in test_pdp_add_policy.py, M2–4 matrix and cache tests in test_scope_abac.py and native tests in lib.rs.

### Known Risks / Gotchas

Python currently returns false for empty inclusions while Rust returns true. Specify the credential-only case explicitly. Python loaders catch broad exceptions, and the tenant builder can fall back to the shared evaluator. Test credential errors at each boundary. Deploy compatible native and Python code before enabling policies. Remove constrained rules before rolling back to versions that ignore them.

### External Dependencies

None added. Use the existing Rust extension and Python standard library UUID normalization.

### Known Shortcuts

No token-level distinction between rotations of one logical pair. Credential revocation remains the backend's responsibility.

### Worktree Strategy

Isolation: per-spec. One feature worktree from origin/dev. M1 and M2 establish the evidence and schema contracts. Integrate M3 and M4 together where they edit evaluator.py and test_scope_abac.py. Rebuild the extension before parity checks.

## Decisions

Use the verified request mechanism for auth_methods. Use complete owner/device pairs, conjunctive credential filters and structured cache dimensions.

## Consequences

Decision audit skipped because this repository has no configured decision plane. Credential-aware policies require a coordinated native extension rollout.

## 8. Open Questions

- [x] Selectors apply to resource policies and use the credential accepted for the current request.
- [x] A pair implies apikey. Its presence always requires a matching pair, even in a mixed method list.
- [x] Cache isolation covers role changes because a credential can be constrained by role.

## 9. Design Research Cross-Check

Skipped. The input was a direct feature request with no accepted exploration document or completed intake rounds.

## 10. Documentation

- **Policy**: required
- **Pages**: `wiki/abac/credential-subjects.md` — create during implementation with method-only, pair-only, combined, conflicting grant, cache and rollout examples.
- **API modules**: `navigator_auth.abac.policies.resources`

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-16 | Codex | Initial draft for review |
