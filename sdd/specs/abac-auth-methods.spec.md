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
    actions: ["uri:read"]
    subjects:
      auth_methods: [apikey]
      api_keys:
        - user_id: 42
          device_id: "a7b3c9d2-1234-5678-abcd-123456789abc"
```

`PDP.authorize` translates HTTP methods via `PolicyAdapter.METHOD_ACTION_MAP` (`GET` -> `uri:read`, `POST`/`PUT`/`PATCH` -> `uri:write`, `DELETE` -> `uri:delete`), while `PolicyAdapter._adapt_resource` passes `actions` verbatim; always use the exact action string the caller passes to the evaluator. For method-only access replace the whole subjects mapping with `subjects: {auth_methods: [bearer, cookie]}`. For key-only access omit auth_methods and retain api_keys.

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
| conf | request key constant | Define `AUTH_API_KEY_IDENTITY_KEY = "api_key_identity"` alongside `AUTH_MECHANISM_KEY` and `AUTH_BEARER_CONTEXT_KEY`. |
| APIKeyAuth | request metadata | Publish `authenticated`, `AUTH_MECHANISM_KEY` and `AUTH_API_KEY_IDENTITY_KEY` only after successful validation of the current credential, user and session. |
| AuthHandler | middleware handoff | Do not re-decode `Authorization` or overwrite `AUTH_MECHANISM_KEY` when an earlier backend already authenticated the request. |
| EvalContext and Guardian | snapshot | Snapshot verified request credentials in `EvalContext.__init__` and `Guardian.filter_resources`; keep login assurance separate from the verified request mechanism. |
| PolicyAdapter, YAMLStorage and PolicyLoader | validation | Preserve both constraints through ingestion and reload; reject invalid or classic-dropped constrained rules atomically. |
| PolicyEvaluator and rs_pep | decision | Use identical normalized values in single, batch and cache paths. |

### Data Models

- `subjects.auth_methods` is an optional nonempty list of exact strings from `apikey, bearer, cookie, django, partner, token`. Match any listed value against the winning backend's AUTH_MECHANISM_KEY. Transport syntax alone does not determine the method. A bearer accepted by APIKeyAuth as an API key follows that backend's marker and must not be overwritten by `AuthHandler._auth_middleware`.
- `subjects.api_keys` is an optional nonempty list of objects with exactly `user_id` (integer, excluding booleans, representable as i64) and `device_id` (canonical 36-character hyphenated UUID `str` with no leading or trailing whitespace). Normalize UUIDs to lowercase hyphenated text. Deduplicate complete pairs. Internally default absent selectors to `None` (never `default_factory=set`) and store present pairs as a set of `(int, str)` tuples. Serialize as a sorted list of objects. Omit absent selectors. Reject null, empty, malformed, wildcard or unknown values and combinations excluding `apikey` when pairs exist.
- For either effect, exclusions veto first. Require every present credential constraint AND the existing user/group/role inclusion predicate. With credential constraints alone the inclusion predicate is true. Preserve the existing behavior of each engine for legacy rules without either field. Check constraints before wildcard or any early allow.
- Every pair requires method `apikey` and equality of both fields in ONE entry. Multiple entries are alternatives. With methods `[apikey, bearer]` and a pair, `bearer` still fails (document this unsatisfiable-method caveat in `wiki/abac/credential-subjects.md`). Missing, invalid or unauthenticated request evidence never satisfies a constrained rule. Keep existing action, environment, tenant and effect processing.
- Use only the successful request's verified database row for the pair. Ignore session device fields, login auth_method, unvalidated claims, headers and query data as sources of ABAC attributes. Keep tokens out of the new metadata, policy JSON, cache and diagnostics.

### New Public Interfaces

The two YAML fields and optional keyword-only matcher arguments below are additive. No new endpoint, table or backend.

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1 Request evidence | R2 | verified: navigator_auth/backends/api.py:274, navigator_auth/auth.py:1127, navigator_auth/abac/context.py:168 and navigator_auth/abac/guardian.py:170 | Goal 1, AC1, AC5 | request snapshot and middleware handoff | 55 |
| M2 Subject constraints | R7 | Does NOT Exist D1, query `rg 'auth_methods\|api_keys' navigator_auth/abac` | Goals 1–2, AC2–4 | validation and matching | 105 |
| M3 Engine parity | R7 | Does NOT Exist D2, query `rg 'auth_methods\|api_keys' navigator_auth/rs_pep/src` | Goal 2, AC3–5 | wire fields and guards | 80 |
| M4 Decision cache | R2 | verified: navigator_auth/abac/policies/evaluator.py:382 and :448 | Goal 3, AC6–7 | extend existing tuple and invalidation | 25 |

Totals: 4 modules — reuse 2 · stdlib/platform 0 · dependency 0 · single change 0 · new 2 · deferred 2 · est. new LOC 265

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
AUTH_API_KEY_IDENTITY_KEY = "api_key_identity"  # navigator_auth/conf.py:122 (alongside AUTH_BEARER_CONTEXT_KEY)
async def authenticate(self, request):  # verified: navigator_auth/backends/api.py:141
    """Require truthy session from remember(), then set authenticated, mechanism and pair. Failure leaves none set."""
async def _check_credentials_with_identity(self, request: web.Request) -> tuple[Optional[dict], Optional[tuple[int, str]]]:
    """Internal helper returning (userdata, normalized_pair) from the verified DB row without mutating userdata."""
async def check_credentials(self, request: web.Request):  # verified: navigator_auth/backends/api.py:216
    """Keep the existing return contract by delegating to _check_credentials_with_identity and returning userdata only."""
async def auth_middleware(self, request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]],) -> web.StreamResponse:  # verified: navigator_auth/backends/api.py:248
    """Bind the normalized pair alongside AUTH_MECHANISM_KEY only after get_session_user succeeds. Preserve other winners."""
async def _auth_middleware(self, request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]],) -> web.StreamResponse:  # verified: navigator_auth/auth.py:1115
    """Under verify_exceptions, skip Authorization re-decode when request['authenticated'] is already True."""
def snapshot_request_credentials(request: Any, user: Any, userinfo: Any) -> tuple[Optional[str], Optional[tuple[int, str]]]:
    """Extract verified (auth_mechanism, api_key_identity) from an authenticated request; reject inconsistent owners."""
def __init__(self, request: web.Request, user: Any, userinfo: Any, session: Any, *args, org_id: Any = None, client_id: Any = None, **kwargs):  # verified: navigator_auth/abac/context.py:168
    """Snapshot auth_mechanism and api_key_identity after self.update(*args, **kwargs) and before self._columns."""
async def filter_resources(self, resources: List[str], request: web.Request, resource_type: ResourceType = ResourceType.TOOL, action: str = "tool:execute") -> "FilteredResources":  # verified: navigator_auth/abac/guardian.py:170
    """Populate auth_mechanism and api_key_identity via EvalContext or snapshot_request_credentials so batch filtering preserves evidence."""
```

Define `AUTH_API_KEY_IDENTITY_KEY = "api_key_identity"` in `navigator_auth/conf.py` and use it as a request-local `(int, str)` tuple or `None`, never stored in the persisted session or in `userdata`. In `APIKeyAuth.authenticate()`, inspect `session = await self.remember(...)` because `BaseAuthBackend.remember()` catches exceptions and returns `None` on failure; only when `session` is truthy set `request["authenticated"] = True`, `request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_APIKEY` and `request[AUTH_API_KEY_IDENTITY_KEY] = (user_id, device_id)`, otherwise leave all three unset and return `False`. In `APIKeyAuth.auth_middleware()`, call `_check_credentials_with_identity(request)` so `check_credentials()` keeps its exact return shape and `auth_middleware()` binds `AUTH_API_KEY_IDENTITY_KEY` only after `get_session_user()` succeeds (leaving nothing stale on `request` if session creation fails). In `AuthHandler._auth_middleware()` (`navigator_auth/auth.py:1127`), guard the `verify_exceptions` branch with `if not request.get("authenticated", False) and hdrs.AUTHORIZATION in request.headers:` so a Bearer-transported API key authenticated by `APIKeyAuth` is never overwritten to `AUTH_MECHANISM_BEARER`.

In `snapshot_request_credentials(request, user, userinfo)`:
1. Require `request.get("authenticated", False) is True` (never infer authentication from `user is not None`). If not authenticated, return `(None, None)`.
2. Read `auth_mechanism = request.get(AUTH_MECHANISM_KEY)` only if it is one of the six valid `AUTH_MECHANISM_*` strings; otherwise `None`.
3. Consume `request.get(AUTH_API_KEY_IDENTITY_KEY)` only when `auth_mechanism == AUTH_MECHANISM_APIKEY` and the value is a valid `(int_not_bool, canonical_uuid_str)` pair.
4. Owner consistency check: extract any present non-`None` owner IDs from `userinfo.get("user_id")` (when `userinfo` is a mapping) and `getattr(user, "user_id", None)` (when `user` is non-`None`). Reject booleans; compare integer values (coercing numeric strings via `int()` if needed, treating non-integer values as inconsistent). When neither `userinfo` nor `user` supplies a `user_id` (e.g. synthetic username/group contexts), accept the verified request pair; when any supplied `user_id` disagrees with `api_key_identity[0]`, drop `api_key_identity` to `None` so pair-constrained rules fail closed.

Use `snapshot_request_credentials` in both `EvalContext.__init__` (after `self.update(*args, **kwargs)` and before `self._columns = list(self.store.keys())`) and `Guardian.filter_resources` (or build a real `EvalContext` there). Leave `ctx.auth_method` and `ctx.mfa` untouched. Test both successful paths (`auth_middleware` including the `APIKeyAuth -> AuthHandler` middleware chain, and `authenticate`), `Guardian.filter_resources`, and failure/decline.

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
    """Forward verified evidence via getattr + type checks. Normalize None userinfo/groups/roles to match Rust."""
def _adapt_classic(policy_dict: dict) -> AdapterResult:  # verified: navigator_auth/abac/policies/adapter.py:160
    """Reject credential fields on non-resource policy dicts before classic projection drops them."""
def adapt_batch(policy_dicts: List[dict]) -> Tuple[List[ResourcePolicy], List[str]]:  # verified: navigator_auth/abac/policies/adapter.py:583
    """Reject invalid or non-resource constrained batches before any skipped rule can widen access."""
def load_from_dict(data: dict) -> List[ResourcePolicy]:  # verified: navigator_auth/abac/policies/evaluator.py:183
    """Propagate CredentialSubjectError and fail on any parse error in a constrained rule, even for a malformed deny."""
def add_policy(self, policy: AbstractPolicy) -> list[ResourcePolicy]:  # verified: navigator_auth/abac/pdp.py:140
    """Re-raise CredentialSubjectError untouched rather than wrapping it in plain ValueError."""
async def _load_policies(self):  # verified: navigator_auth/abac/pdp.py:256
    """Stage DB and YAML sources together for atomic startup; propagate CredentialSubjectError."""
async def reload_policies(self) -> int:  # verified: navigator_auth/abac/pdp.py:466
    """Re-raise CredentialSubjectError from storage/YAML/adapter/evaluator and keep the previous active snapshot."""
```

Define `CredentialSubjectError` in `resources.py`. On `SubjectSpec`, default `auth_methods: Optional[Set[str]] = None` and `api_keys: Optional[Set[tuple[int, str]]] = None` (never `default_factory=set`) so `__post_init__` validates direct `SubjectSpec(...)` construction and distinguishes omitted (`None`) from explicitly empty (`set()` / `[]` -> `CredentialSubjectError`). Validate `device_id` as a canonical 36-character hyphenated UUID string without surrounding whitespace, normalized to lowercase.

In `ResourcePolicy.matches_subject(ctx)`, read `auth_mechanism` and `api_key_identity` via `getattr(ctx, ...)` (never `ctx.get(...)` or `ctx[...]`, because `EvalContext` inherits `dict` without overriding `__getitem__`/`get`) and strictly type-check them (`isinstance(mech, str)` and exact 2-tuple `(int_not_bool, str)`, treating `MagicMock` or other invalid values as `None`). Also normalize `username` (falling back to `ctx.user.username` when `ctx.userinfo` is absent), `user_groups = set(userinfo.get("groups") or ())` and `user_roles = set(userinfo.get("roles") or ())` so Python and Rust agree when `ctx.userinfo` is `None` or contains `None` collections.

Preserve single-adapter skipped diagnostics in `PolicyAdapter.adapt()`, but prevalidate constrained batches in `PolicyAdapter.adapt_batch()` before conversion: reject invalid selectors, reject credential fields on non-resource policy dicts (`policy_type != "resource"`, including DB/classic/file/object dicts), and reject skipped constrained rows with `CredentialSubjectError`. In `YAMLStorage._parse_file()`, `YAMLStorage.load_policies()` and `PolicyLoader.load_from_dict()`, reject credential fields on classic YAML before projection drops them and raise `CredentialSubjectError` (never silently `continue`/`pass`) if any policy entry carrying `auth_methods` or `api_keys` fails parsing (e.g., missing `name` or `conditions: null`). Propagate `CredentialSubjectError` explicitly before every `except Exception` catch in `PDP.add_policy`, `PDP._load_policies`, `PDP._build_tenant_evaluator`, `PDP._get_tenant_evaluator` and `PDP.reload_policies` without falling back to a broader evaluator or wiping previously active policies. Stage DB and YAML dicts together in `PDP._load_policies` so a YAML credential error cannot leave DB policies partially installed. Leave unrelated warning behavior intact.

### Module 3: Engine parity

**Interface Skeleton**

```python
def _serialize_policies_from_index(self, index: PolicyIndex) -> str:  # verified: navigator_auth/abac/policies/evaluator.py:304
    """Serialize exact validated selectors. Check getattr(rs_pep, 'CREDENTIAL_SUBJECTS_V1', False) for constrained sets."""
def _build_user_context(self, ctx: EvalContext) -> dict:  # verified: navigator_auth/abac/policies/evaluator.py:350
    """Read getattr + type-checked credentials and normalize None groups/roles; emit api_key_user_id and api_key_device_id together."""
```

```rust
/// Shared PyDict reader for evaluate_single and filter_resources_batch; rejects PyBool as i64 and partial pairs.
fn parse_user_context(user_context: &Bound<'_, PyDict>) -> PyResult<UserContext>;
/// Check exclusions and credential constraints before inclusive shortcuts. Missing evidence fails.
fn matches_subject(policy: &PolicyDef, user: &UserContext) -> bool; // verified: navigator_auth/rs_pep/src/lib.rs:191
/// Expose CREDENTIAL_SUBJECTS_V1 = true for the Python loader.
fn rs_pep(m: &Bound<'_, PyModule>) -> PyResult<()>; // verified: navigator_auth/rs_pep/src/lib.rs:641
```

Extend Rust `SubjectSpec` with `#[serde(default)] auth_methods: Option<HashSet<String>>` and `#[serde(default)] api_keys: Option<Vec<ApiKeySpec>>` (or `Option<HashSet<(i64, String)>>`), where `Option` guarantees an explicit empty array `[]` deserializes as `Some(empty)` and fails closed rather than acting unconstrained. Add the three optional context fields (`auth_mechanism: Option<String>`, `api_key_user_id: Option<i64>`, `api_key_device_id: Option<String>`) to `UserContext` and populate them through a single shared `parse_user_context` helper used by both `filter_resources_batch` and `evaluate_single`. In `parse_user_context`, explicitly reject `v.is_instance_of::<PyBool>()` before `v.extract::<i64>()` (because Python `bool` subclasses `int` in PyO3), and collapse any partial pair or empty/non-string `device_id` to `(None, None)`. Keep PyO3 signatures unchanged.

In `navigator_auth/abac/policies/evaluator.py`, keep the module-level import of `evaluate_single, filter_resources_batch` unchanged (do NOT import `CREDENTIAL_SUBJECTS_V1` inside that `try:` block, or an older native extension would flip `_RS_PEP_AVAILABLE = False` and break legacy policies). Instead, check `getattr(rs_pep_module, "CREDENTIAL_SUBJECTS_V1", False) is True` in `_serialize_policies_from_index` whenever any policy in the index carries `auth_methods` or `api_keys`, raising `CredentialSubjectError` if absent while keeping legacy policies loadable. Update Rust test literals.

### Module 4: Decision cache

**Interface Skeleton**

```python
def _make_cache_key(self, user_id: str, user_groups: Set[str], resource_type: ResourceType, resource_name: str, action: str, env_dict: dict = None, org_id: int = 1, client_id: int = 1, scope_key: "frozenset[str]" = frozenset(), client_uid: str = None, *, auth_mechanism: Optional[str] = None, api_key_identity: Optional[tuple[int, str]] = None, roles: frozenset[str] = frozenset()) -> CacheKey:  # verified: navigator_auth/abac/policies/evaluator.py:382
    """Append mechanism, complete pair and frozenset(roles or ()). Never encode a secret or concatenate IDs."""
def invalidate_cache(self, user_id: str = None) -> None:  # verified: navigator_auth/abac/policies/evaluator.py:448
    """Evict entries matching k[0] == uid or api_key_identity owner str(k[11][0]) == uid."""
def check_access(self, ctx: EvalContext, resource_type: ResourceType, resource_name: str, action: str, env: Environment = None, owner_reports_to: str = None, org_id: int = 1, client_id: int = 1) -> EvaluationResult:  # verified: navigator_auth/abac/policies/evaluator.py:462
    """Build one normalized, type-checked user snapshot before lookup and reuse it for evaluation."""
def load_policies(self, policies: List[ResourcePolicy]) -> None:  # verified: navigator_auth/abac/policies/evaluator.py:276
    """Invalidate decisions on successful activation only. Preserve state on failure."""
```

Keep all current dimensions, TTL, capacity, hierarchy bypass, tenant separation and user invalidation across all variants. Normalize `roles` with `frozenset(roles or ())` because roles participate in combined rules. Use `None` for absence. Build the normalized snapshot via the shared `getattr` + strict type-validation helper so non-`EvalContext` / `MagicMock` test contexts (such as `tests/test_pdp_add_policy.py`) stay compatible and cacheable. Extend `invalidate_cache(user_id)` to match either the cache subject slot (`k[0] == uid`) or the API-key owner slot (`k[11] is not None and str(k[11][0]) == uid`) so revoking by username or numeric `user_id` evicts all variants. Reuse `swap_index` after staging. Batch filtering remains uncached. Authentication and revocation checks precede any decision lookup.

## 4. Test Specification

### Unit Tests

| Test | Module | Description |
|---|---|---|
| test_credential_selectors | M2 | Parametrize all six methods, duplicates, bad types, non-canonical/whitespace/invalid UUIDs, partial pairs, empty lists (`[]`/`set()`), direct `SubjectSpec(...)` construction and incompatible combinations. |
| test_credential_subject_matrix | M2–3 | Run identical fixtures through Python (`ResourcePolicy.matches_subject`) and compiled Rust, including `userinfo=None` / `groups=None` / `roles=None`, allow, deny, exclusions, wildcard, missing evidence, role intersection and crossed pairs. |
| test_native_credential_contract | M3 | Compare serialized objects, native single and batch results (including `Guardian.filter_resources`), absent vs empty `[]` JSON arrays, PyO3 `bool` rejection for `api_key_user_id`, partial pairs and stale extension rejection (legacy still loadable). |

### Integration Tests

| Test | Description |
|---|---|
| test_validated_key_context | Exercise `APIKeyAuth.auth_middleware` chained before `AuthHandler.auth_middleware` (with Bearer-transported API key verifying `AUTH_MECHANISM_APIKEY` is preserved), `APIKeyAuth.authenticate` (including `remember()` returning `None`), `Guardian.filter_resources`, stubbed authdb, stale session, fabricated metadata, inconsistent owner `user_id`, failed user validation, revoked key and alternate backend. |
| test_credential_policy_activation | Drive both YAML paths (`YAMLStorage` and `PolicyLoader`), non-YAML classic dicts, and programmatic `PDP.add_policy`. Reject malformed deny and malformed constrained entries on initial load, `add_policy` (stale extension), tenant build and reload. Check active snapshot preservation (including YAML policies retained on failed reload), atomic startup and capability marker. |
| test_credential_cache_isolation | Alternate A/B/A and B/A/B, change owner only, method only, roles only, then remove evidence. Assert results, hits and misses (including `MagicMock` contexts). Exercise explicit invalidation by both username and numeric owner `user_id`, successful addition, failed load and reload. |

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
| conf | APIKeyAuth, EvalContext | `AUTH_MECHANISM_KEY` and new `AUTH_API_KEY_IDENTITY_KEY` | navigator_auth/conf.py:112–122 |
| APIKeyAuth | AuthHandler, EvalContext | authenticated request marker, preserved mechanism and new pair | navigator_auth/backends/api.py:274, navigator_auth/auth.py:1127, navigator_auth/abac/context.py:168 |
| Guardian | EvalContext, PolicyEvaluator | `filter_resources` credential snapshot | navigator_auth/abac/guardian.py:170 |
| ResourcePolicy | SubjectSpec | from_dict and matches_user | navigator_auth/abac/policies/resource_policy.py:63,115 |
| PDP | adapter and evaluator | add_policy, startup, tenant build and reload | navigator_auth/abac/pdp.py:140,296,371,492 |
| PolicyEvaluator | cache | structured key, owner/user invalidation and swap_index | navigator_auth/abac/policies/evaluator.py:382,448,333 |
| Rust | UserContext | shared PyDict reader for batch and single | navigator_auth/rs_pep/src/lib.rs:441,561 |

### Does NOT Exist (Anti-Hallucination)

- D1. No credential selectors in Python ABAC. `rg 'auth_methods|api_keys' navigator_auth/abac` returned no matches. Existing login auth_method has different semantics.
- D2. No native credential selectors. `rg 'auth_methods|api_keys' navigator_auth/rs_pep/src` returned no matches. Existing SubjectSpec starts at navigator_auth/rs_pep/src/lib.rs:54.

### Edit Sites (Blueprint Anchors)

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/conf.py` | MODIFY | `AUTH_BEARER_CONTEXT_KEY = "auth_bearer_context"` | navigator_auth/conf.py:122 | 1 |
| `navigator_auth/backends/api.py` | MODIFY | `    async def authenticate(self, request):` | navigator_auth/backends/api.py:141 | 1 |
| `navigator_auth/backends/api.py` | MODIFY | `    async def check_credentials(self, request: web.Request):` | navigator_auth/backends/api.py:216 | 1 |
| `navigator_auth/backends/api.py` | MODIFY | `                    request[AUTH_MECHANISM_KEY] = AUTH_MECHANISM_APIKEY` | navigator_auth/backends/api.py:274 | 1 |
| `navigator_auth/auth.py` | MODIFY | `            if hdrs.AUTHORIZATION in request.headers:` | navigator_auth/auth.py:1127 | 1 |
| `navigator_auth/abac/context.py` | MODIFY | `        # FEAT-101 (Q5): first-class login-method keys for policies.` | navigator_auth/abac/context.py:220 | 1 |
| `navigator_auth/abac/guardian.py` | MODIFY | `    async def filter_resources(` | navigator_auth/abac/guardian.py:170 | 1 |
| `navigator_auth/abac/policies/resources.py` | MODIFY | `class SubjectSpec:` | navigator_auth/abac/policies/resources.py:128 | 1 |
| `navigator_auth/abac/policies/resources.py` | MODIFY | `    def matches_user(self, username: str, user_groups: Set[str], user_roles: Set[str] = None) -> bool:` | navigator_auth/abac/policies/resources.py:147 | 1 |
| `navigator_auth/abac/policies/resource_policy.py` | MODIFY | `    def matches_subject(self, ctx: EvalContext) -> bool:` | navigator_auth/abac/policies/resource_policy.py:109 | 1 |
| `navigator_auth/abac/policies/adapter.py` | MODIFY | `    def _adapt_classic(policy_dict: dict) -> AdapterResult:` | navigator_auth/abac/policies/adapter.py:160 | 1 |
| `navigator_auth/abac/policies/adapter.py` | MODIFY | `    def adapt_batch(policy_dicts: List[dict]) -> Tuple[List[ResourcePolicy], List[str]]:` | navigator_auth/abac/policies/adapter.py:583 | 1 |
| `navigator_auth/abac/storages/yaml_storage.py` | MODIFY | `    def _parse_file(path: Path) -> list[dict]:` | navigator_auth/abac/storages/yaml_storage.py:105 | 1 |
| `navigator_auth/abac/storages/yaml_storage.py` | MODIFY | `    async def load_policies(self) -> list[dict]:` | navigator_auth/abac/storages/yaml_storage.py:35 | 1 |
| `navigator_auth/abac/pdp.py` | MODIFY | `    def add_policy(self, policy: AbstractPolicy) -> list[ResourcePolicy]:` | navigator_auth/abac/pdp.py:140 | 1 |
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
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `    def invalidate_cache(self, user_id: str = None) -> None:` | navigator_auth/abac/policies/evaluator.py:448 | 1 |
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

- **Empty inclusions divergence**: Python currently returns `False` for empty inclusions while Rust returns `True`; the credential-only case is specified explicitly to return `True` in both engines once all credential constraints pass.
- **`AuthHandler._auth_middleware` mechanism clobbering**: Because backend middlewares run before `AuthHandler.auth_middleware` and `verify_exceptions` returns `True` for already-authenticated requests, `auth.py:1127` must guard against re-decoding `Authorization` when `request.get("authenticated", False)` is already `True`, otherwise Bearer-transported API keys are overwritten to `AUTH_MECHANISM_BEARER`.
- **`EvalContext` `dict.get()` and `MagicMock` traps**: `EvalContext` inherits `dict` without overriding `__getitem__`/`get`, so `ctx.get(...)` always returns `None`; read credentials via `getattr(ctx, ...)` and strictly type-check the result so `MagicMock` contexts in existing tests (`tests/test_pdp_add_policy.py`) never crash unpacking or pollute cache keys.
- **Bypassed `EvalContext.__init__`**: `Guardian.filter_resources` currently constructs `EvalContext.__new__(EvalContext)` directly and must snapshot request credentials to maintain batch parity.
- **Swallowed errors and fallbacks**: `BaseAuthBackend.remember()` swallows exceptions and returns `None`; Python policy loaders, `YAMLStorage`, `PDP.add_policy`, `PDP.reload_policies` and the tenant builder catch broad `Exception`s (and can fall back to the shared evaluator or wipe YAML policies). Explicitly test `CredentialSubjectError` propagation at each boundary.
- **PyO3 `bool`-as-`i64` coercion and `Option` deserialization**: Reject `PyBool` before extracting `i64` in `rs_pep`, and use `Option<...>` on Rust `SubjectSpec` so explicit empty JSON arrays fail closed.
- **Coordinated rollout**: Deploy compatible native and Python code before enabling constrained policies (do not import `CREDENTIAL_SUBJECTS_V1` in `evaluator.py`'s top-level `try:` block so legacy policies remain loadable). Remove constrained rules before rolling back to versions that ignore them.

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
- **Pages**: `wiki/abac/credential-subjects.md` — create during implementation with method-only, pair-only, combined, conflicting grant, `uri:read`/`uri:write`/`uri:delete` action mapping for `PDP.authorize`, unsatisfiable non-`apikey` methods alongside `api_keys` warning, cache and rollout examples.
- **API modules**: `navigator_auth.abac.policies.resources`

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-16 | Codex | Initial draft for review |
| 0.2 | 2026-12-16 | Antigravity | Incorporated code review fixes: `AuthHandler._auth_middleware` guard, `Guardian.filter_resources` snapshot, `conf.py` key constant, `APIKeyAuth.authenticate`/middleware handoff, owner-consistency rules, `PDP`/`YAMLStorage`/`PolicyAdapter` error propagation, `EvalContext`/`MagicMock` & PyO3 `PyBool`/`Option` guards, `uri:read` example fix, and numeric owner cache invalidation |
