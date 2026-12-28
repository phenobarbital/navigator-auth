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
**Status**: approved
**Target version**: unreleased

## 1. Motivation & Business Requirements

### Problem Statement

Two integrations acting for the same account can currently present different API keys and receive the same cached decision. A policy author needs to restrict a resource to a verified authentication method or a specific owner and device.

### Goals

1. Allow resource policies to select verified request mechanisms through `subjects.auth_methods`.
2. Match complete `subjects.api_keys` pairs in Python and Rust, including batch filtering.
3. Isolate cached decisions across methods and keys while preserving existing policy behavior.

### Non-Goals (explicitly out of scope)

Deferred: key rotation and schema changes. FEAT-138 issues every key with a fresh `device_id` (`uuid4()` at navigator_auth/handlers/apikeys.py:143), so a full pair names exactly one issued key and a replacement key needs its own entry; an owner-only entry covers every key of that owner.
Deferred: classic policy syntax, admin UI changes and new effect or precedence rules.
Deferred (follow-up to FEAT-138, own spec): redefine `apikey_required` as an *access* decorator. FEAT-138 left it validating the key itself through `decorators._authorize_apikey()` (navigator_auth/decorators.py:694), which duplicates what `APIKeyAuth.auth_middleware` already does on every opted-in route. Its intended purpose is different: the middleware authorizes the key, and the decorator lets a decorated function or class demand *specific* API keys — those of given users and/or given organizations and clients. The follow-up should (1) stop the decorator from calling `authorize()` and make it rely on the request the middleware already authorized, (2) add its user / organization / client arguments and decide how they relate to `subjects.api_keys` and to the tenant pair, and (3) settle what happens on a route the middleware skipped (exclusion list, backend not enabled), including the usage record, which only `_apikey_request()` writes today. Until then a decorator-only request never satisfies a constrained rule (§8).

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
| APIKeyAuth | request metadata | `authorize()` publishes `AUTH_API_KEY_IDENTITY_KEY` from the verified `auth.api_keys` row, only after the key, its expiry and its owner were validated. `_apikey_request()` already publishes `authenticated` and `AUTH_MECHANISM_KEY` through `_set_user_request()`; it is not modified. |
| AuthHandler | middleware handoff | No change. `_auth_middleware` already keeps an API-key request's mechanism (navigator_auth/auth.py:2199, FEAT-138). |
| EvalContext and Guardian | snapshot | Snapshot verified request credentials in `EvalContext.__init__` and `Guardian.filter_resources`; keep login assurance separate from the verified request mechanism. An API-key request has no session: `Guardian.get_user` returns `request["userdata"]` in its place (navigator_auth/abac/guardian.py:40–42). |
| PolicyAdapter, YAMLStorage and PolicyLoader | validation | Preserve both constraints through ingestion and reload; reject invalid or classic-dropped constrained rules atomically. |
| PolicyEvaluator and rs_pep | decision | Use identical normalized values in single, batch and cache paths. |

### Data Models

- `subjects.auth_methods` is an optional nonempty list of exact strings from `apikey, bearer, cookie, django, partner, token`. Match any listed value against the winning backend's AUTH_MECHANISM_KEY. Transport syntax alone does not determine the method. Since FEAT-138 an API key arrives only in `X-API-KEY` or `?apikey=`, authorizes one request and never opens a session; a device JWT sent as a bearer is refused, so no bearer-transported key exists.
- `subjects.api_keys` is an optional nonempty list of objects with a required `user_id` (integer, excluding booleans, representable as i64) and an optional `device_id` (canonical 36-character hyphenated UUID `str` with no leading or trailing whitespace); no other key is accepted. An entry with both names one issued key; an entry with `user_id` alone names every key of that owner, so it survives key replacement. `device_id: null` is rejected: omit the field. Normalize UUIDs to lowercase hyphenated text. Deduplicate entries. Internally default absent selectors to `None` (never `default_factory=set`) and store present entries as a set of `(int, Optional[str])` tuples, `None` meaning any device. Serialize as a sorted list of objects. Omit absent selectors. Reject null, empty, malformed, wildcard or unknown values and combinations excluding `apikey` when pairs exist.
- For either effect, exclusions veto first. Require every present credential constraint AND the existing user/group/role inclusion predicate. With credential constraints alone the inclusion predicate is true. Preserve the existing behavior of each engine for legacy rules without either field. Check constraints before wildcard or any early allow.
- Every entry requires method `apikey` and equality of every field it carries in ONE entry: both fields for a full pair, the owner alone for an owner-only entry. The request evidence is always the complete verified pair. Multiple entries are alternatives. With methods `[apikey, bearer]` and a pair, `bearer` still fails (document this unsatisfiable-method caveat in `wiki/abac/credential-subjects.md`). Missing, invalid or unauthenticated request evidence never satisfies a constrained rule. Keep existing action, environment, tenant and effect processing.
- Use only the successful request's verified database row for the pair. Ignore `request["_apikey_row"]` (written before validation, for the usage record), session device fields, login auth_method, `userdata["auth_method"]`, unvalidated claims, headers and query data as sources of ABAC attributes. Keep tokens out of the new metadata, policy JSON, cache and diagnostics.

### New Public Interfaces

The two YAML fields and optional keyword-only matcher arguments below are additive. No new endpoint, table or backend.

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1 Request evidence | R2 | verified: navigator_auth/backends/api.py:204, navigator_auth/backends/api.py:259, navigator_auth/abac/context.py:277 and navigator_auth/abac/guardian.py:176 | Goal 1, AC1, AC5 | request pair and context snapshot | 45 |
| M2 Subject constraints | R7 | Does NOT Exist D1, query `rg 'auth_methods\|api_keys' navigator_auth/abac` | Goals 1–2, AC2–4 | validation and matching | 105 |
| M3 Engine parity | R7 | Does NOT Exist D2, query `rg 'auth_methods\|api_keys' navigator_auth/rs_pep/src` | Goal 2, AC3–5 | wire fields and guards | 80 |
| M4 Decision cache | R2 | verified: navigator_auth/abac/policies/evaluator.py:442 and :513 | Goal 3, AC6–7 | extend existing tuple and invalidation | 25 |

Totals: 4 modules — reuse 2 · stdlib/platform 0 · dependency 0 · single change 0 · new 2 · deferred 2 · est. new LOC 255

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
AUTH_API_KEY_IDENTITY_KEY = "api_key_identity"  # navigator_auth/conf.py:125 (alongside AUTH_BEARER_CONTEXT_KEY)
async def authorize(self, request: web.Request) -> Optional[dict]:  # verified: navigator_auth/backends/api.py:204
    """Unchanged contract. Additionally publish the normalized pair on the request right before returning userdata."""
def snapshot_request_credentials(request: Any, user: Any, userinfo: Any) -> tuple[Optional[str], Optional[tuple[int, str]]]:
    """Extract verified (auth_mechanism, api_key_identity) from an authenticated request; reject inconsistent owners."""
def __init__(self, request: web.Request, user: Any, userinfo: Any, session: Any, *args, org_id: Any = None, client_id: Any = None, **kwargs):  # verified: navigator_auth/abac/context.py:224
    """Snapshot auth_mechanism and api_key_identity after self.update(*args, **kwargs) and before self._columns."""
async def filter_resources(self, resources: List[str], request: web.Request, resource_type: ResourceType = ResourceType.TOOL, action: str = "tool:execute") -> "FilteredResources":  # verified: navigator_auth/abac/guardian.py:176
    """Populate auth_mechanism and api_key_identity via snapshot_request_credentials so batch filtering preserves evidence."""
```

Revised after FEAT-138 (`disallow-auth-using-apikeys`): an API key no longer authenticates. `APIKeyAuth.authenticate()` refuses every key (`apikey_login_disabled`), `check_credentials()` only refuses device JWTs and returns `False`, and no session is written. Neither is modified by this feature. A key is validated per request by `APIKeyAuth.authorize()` (navigator_auth/backends/api.py:204), called from `_apikey_request()` (navigator_auth/backends/api.py:351) on routes that opt in with `@allow_apikeys` / `AllowAPIKeysMixin`, and from `decorators._authorize_apikey()` (navigator_auth/decorators.py:694).

Define `AUTH_API_KEY_IDENTITY_KEY = "api_key_identity"` in `navigator_auth/conf.py` and use it as a request-local `(int, str)` tuple or `None`. In `APIKeyAuth.authorize()`, set `request[AUTH_API_KEY_IDENTITY_KEY] = (int(row["user_id"]), str(row["device_id"]).lower())` next to `userdata["auth_method"] = "apikey"` (navigator_auth/backends/api.py:259), the last statement before `return userdata`: at that point the key decrypted, the live row matched the stored key, the key is not expired and the owner is active. Every earlier exit raises, so a refused key never publishes a pair. Build the pair from `row`, never from the decrypted payload and never from `request["_apikey_row"]`, which `authorize()` and `_apikey_request()` write before validation.

The pair alone grants nothing. `_apikey_request()` publishes `authenticated` and `AUTH_MECHANISM_KEY = AUTH_MECHANISM_APIKEY` through `_set_user_request()` (navigator_auth/backends/api.py:372) only after `authorize()` and `create_user()` succeed; `AuthHandler._auth_middleware` already leaves that mechanism in place (navigator_auth/auth.py:2199). A request authorized only by `decorators._authorize_apikey()` carries the pair but no mechanism marker, so its constrained rules fail closed (see §8).

In `snapshot_request_credentials(request, user, userinfo)`:
1. Require `request.get("authenticated", False) is True` (never infer authentication from `user is not None`). If not authenticated, return `(None, None)`.
2. Read `auth_mechanism = request.get(AUTH_MECHANISM_KEY)` only if it is one of the six valid `AUTH_MECHANISM_*` strings; otherwise `None`.
3. Consume `request.get(AUTH_API_KEY_IDENTITY_KEY)` only when `auth_mechanism == AUTH_MECHANISM_APIKEY` and the value is a valid `(int_not_bool, canonical_uuid_str)` pair.
4. Owner consistency check: extract any present non-`None` owner IDs from `userinfo.get("user_id")` (when `userinfo` is a mapping) and `getattr(user, "user_id", None)` (when `user` is non-`None`). Reject booleans; compare integer values (coercing numeric strings via `int()` if needed, treating non-integer values as inconsistent). When neither `userinfo` nor `user` supplies a `user_id` (e.g. synthetic username/group contexts), accept the verified request pair; when any supplied `user_id` disagrees with `api_key_identity[0]`, drop `api_key_identity` to `None` so pair-constrained rules fail closed. For a key request `userinfo` is `request["userdata"][AUTH_SESSION_OBJECT]`, whose `user_id` `authorize()` sets from the same row.

Use `snapshot_request_credentials` in both `EvalContext.__init__` (after `self.update(*args, **kwargs)` at navigator_auth/abac/context.py:290 and before `self._columns = list(self.store.keys())`) and `Guardian.filter_resources`, which builds its context with `EvalContext.__new__` (navigator_auth/abac/guardian.py:224) and must add both store keys itself. Leave `ctx.auth_method` and `ctx.mfa` untouched: they describe the login, and `authorize()` writes its own `auth_method` marker at the top level of `userdata`, outside the `AUTH_SESSION_OBJECT` mapping the PDP passes as `userinfo`. Test the middleware path (`APIKeyAuth.auth_middleware` chained before `AuthHandler.auth_middleware`, on an opted-in route), `Guardian.filter_resources`, `PDP.authorize` on a key request, and every refusal of `authorize()`.

### Module 2: Subject constraints

**Interface Skeleton**

```python
class CredentialSubjectError(ValueError):
    """Report invalid credential policy configuration without echoing input."""
def from_dict(cls, data: dict) -> 'SubjectSpec':  # verified: navigator_auth/abac/policies/resources.py:137
    """Validate both selectors. Raise CredentialSubjectError on invalid input."""
def matches_user(self, username: str, user_groups: Set[str], user_roles: Set[str] = None, authenticated: bool = True, *, auth_mechanism: Optional[str] = None, api_key_identity: Optional[tuple[int, str]] = None) -> bool:  # verified: navigator_auth/abac/policies/resources.py:147
    """Require every supplied constraint before any inclusive match."""
def matches_subject(self, ctx: EvalContext) -> bool:  # verified: navigator_auth/abac/policies/resource_policy.py:109
    """Forward verified evidence via getattr + type checks. Normalize None userinfo/groups/roles to match Rust."""
def _adapt_classic(policy_dict: dict) -> AdapterResult:  # verified: navigator_auth/abac/policies/adapter.py:189
    """Reject credential fields on non-resource policy dicts before classic projection drops them."""
def adapt_batch(policy_dicts: List[dict]) -> Tuple[List[ResourcePolicy], List[str]]:  # verified: navigator_auth/abac/policies/adapter.py:682
    """Reject invalid or non-resource constrained batches before any skipped rule can widen access."""
def load_from_dict(data: dict) -> List[ResourcePolicy]:  # verified: navigator_auth/abac/policies/evaluator.py:221
    """Propagate CredentialSubjectError and fail on any parse error in a constrained rule, even for a malformed deny."""
def add_policy(self, policy: AbstractPolicy) -> list[ResourcePolicy]:  # verified: navigator_auth/abac/pdp.py:170
    """Re-raise CredentialSubjectError untouched rather than wrapping it in plain ValueError."""
async def _load_policies(self):  # verified: navigator_auth/abac/pdp.py:286
    """Stage DB and YAML sources together for atomic startup; propagate CredentialSubjectError."""
async def reload_policies(self) -> int:  # verified: navigator_auth/abac/pdp.py:519
    """Re-raise CredentialSubjectError from storage/YAML/adapter/evaluator and keep the previous active snapshot."""
```

Define `CredentialSubjectError` in `resources.py`. On `SubjectSpec`, default `auth_methods: Optional[Set[str]] = None` and `api_keys: Optional[Set[tuple[int, Optional[str]]]] = None` (never `default_factory=set`; a `None` device is an owner-only entry) so `__post_init__` validates direct `SubjectSpec(...)` construction and distinguishes omitted (`None`) from explicitly empty (`set()` / `[]` -> `CredentialSubjectError`). Validate `device_id`, when present, as a canonical 36-character hyphenated UUID string without surrounding whitespace, normalized to lowercase.

In `ResourcePolicy.matches_subject(ctx)`, read `auth_mechanism` and `api_key_identity` via `getattr(ctx, ...)` (never `ctx.get(...)` or `ctx[...]`, because `EvalContext` inherits `dict` without overriding `__getitem__`/`get`) and strictly type-check them (`isinstance(mech, str)` and exact 2-tuple `(int_not_bool, str)`, treating `MagicMock` or other invalid values as `None`). Also normalize `username` (falling back to `ctx.user.username` when `ctx.userinfo` is absent), `user_groups = set(userinfo.get("groups") or ())` and `user_roles = set(userinfo.get("roles") or ())` so Python and Rust agree when `ctx.userinfo` is `None` or contains `None` collections. Keep forwarding the existing `authenticated` argument (navigator_auth/abac/policies/resource_policy.py:117) unchanged: the `"*"` group rule added after this spec was drafted still applies, and a credential constraint is checked before it.

Preserve single-adapter skipped diagnostics in `PolicyAdapter.adapt()`, but prevalidate constrained batches in `PolicyAdapter.adapt_batch()` before conversion: reject invalid selectors, reject credential fields on non-resource policy dicts (`policy_type != "resource"`, including DB/classic/file/object dicts), and reject skipped constrained rows with `CredentialSubjectError`. In `YAMLStorage._parse_file()`, `YAMLStorage.load_policies()` and `PolicyLoader.load_from_dict()`, reject credential fields on classic YAML before projection drops them and raise `CredentialSubjectError` (never silently `continue`/`pass`) if any policy entry carrying `auth_methods` or `api_keys` fails parsing (e.g., missing `name` or `conditions: null`). Propagate `CredentialSubjectError` explicitly before every `except Exception` catch in `PDP.add_policy`, `PDP._load_policies`, `PDP._build_tenant_evaluator`, `PDP._get_tenant_evaluator` and `PDP.reload_policies` without falling back to a broader evaluator or wiping previously active policies. Stage DB and YAML dicts together in `PDP._load_policies` so a YAML credential error cannot leave DB policies partially installed. Leave unrelated warning behavior intact.

### Module 3: Engine parity

**Interface Skeleton**

```python
def _serialize_policies_from_index(self, index: PolicyIndex) -> str:  # verified: navigator_auth/abac/policies/evaluator.py:362
    """Serialize exact validated selectors. Check getattr(rs_pep, 'CREDENTIAL_SUBJECTS_V1', False) for constrained sets."""
def _build_user_context(self, ctx: EvalContext) -> dict:  # verified: navigator_auth/abac/policies/evaluator.py:408
    """Read getattr + type-checked credentials and normalize None groups/roles; emit api_key_user_id and api_key_device_id together."""
```

```rust
/// Shared PyDict reader for evaluate_single and filter_resources_batch; rejects PyBool as i64 and partial pairs.
fn parse_user_context(user_context: &Bound<'_, PyDict>) -> PyResult<UserContext>;
/// Check exclusions and credential constraints before inclusive shortcuts. Missing evidence fails.
fn matches_subject(policy: &PolicyDef, user: &UserContext) -> bool; // verified: navigator_auth/rs_pep/src/lib.rs:195
/// Expose CREDENTIAL_SUBJECTS_V1 = true for the Python loader.
fn rs_pep(m: &Bound<'_, PyModule>) -> PyResult<()>; // verified: navigator_auth/rs_pep/src/lib.rs:658
```

Extend Rust `SubjectSpec` with `#[serde(default)] auth_methods: Option<HashSet<String>>` and `#[serde(default)] api_keys: Option<Vec<ApiKeySpec>>` with `ApiKeySpec { user_id: i64, #[serde(default)] device_id: Option<String> }` (an absent `device_id` matches any device of that owner), where `Option` guarantees an explicit empty array `[]` deserializes as `Some(empty)` and fails closed rather than acting unconstrained. Add the three optional context fields (`auth_mechanism: Option<String>`, `api_key_user_id: Option<i64>`, `api_key_device_id: Option<String>`) to `UserContext` and populate them through a single shared `parse_user_context` helper used by both `filter_resources_batch` and `evaluate_single`. In `parse_user_context`, explicitly reject `v.is_instance_of::<PyBool>()` before `v.extract::<i64>()` (because Python `bool` subclasses `int` in PyO3), and collapse any partial pair or empty/non-string `device_id` to `(None, None)`. Keep PyO3 signatures unchanged. Both readers build `UserContext` today from the same inline literal (navigator_auth/rs_pep/src/lib.rs:450–467 and :574–590), including the `authenticated` flag; the helper replaces both and keeps that flag.

In `navigator_auth/abac/policies/evaluator.py`, keep the module-level import of `evaluate_single, filter_resources_batch` unchanged (do NOT import `CREDENTIAL_SUBJECTS_V1` inside that `try:` block, or an older native extension would flip `_RS_PEP_AVAILABLE = False` and break legacy policies). Instead, check `getattr(rs_pep_module, "CREDENTIAL_SUBJECTS_V1", False) is True` in `_serialize_policies_from_index` whenever any policy in the index carries `auth_methods` or `api_keys`, raising `CredentialSubjectError` if absent while keeping legacy policies loadable. Update Rust test literals.

### Module 4: Decision cache

**Interface Skeleton**

```python
def _make_cache_key(self, user_id: str, user_groups: Set[str], resource_type: ResourceType, resource_name: str, action: str, env_dict: dict = None, org_id: int = 1, client_id: int = 1, scope_key: "frozenset[str]" = frozenset(), client_uid: str = None, authenticated: bool = True, *, auth_mechanism: Optional[str] = None, api_key_identity: Optional[tuple[int, str]] = None, roles: frozenset[str] = frozenset()) -> CacheKey:  # verified: navigator_auth/abac/policies/evaluator.py:442
    """Append mechanism, complete pair and frozenset(roles or ()). Never encode a secret or concatenate IDs."""
def invalidate_cache(self, user_id: str = None) -> None:  # verified: navigator_auth/abac/policies/evaluator.py:513
    """Evict entries matching k[0] == uid or api_key_identity owner str(k[12][0]) == uid."""
def check_access(self, ctx: EvalContext, resource_type: ResourceType, resource_name: str, action: str, env: Environment = None, owner_reports_to: str = None, org_id: int = 1, client_id: int = 1) -> EvaluationResult:  # verified: navigator_auth/abac/policies/evaluator.py:527
    """Build one normalized, type-checked user snapshot before lookup and reuse it for evaluation."""
def load_policies(self, policies: List[ResourcePolicy]) -> None:  # verified: navigator_auth/abac/policies/evaluator.py:334
    """Invalidate decisions on successful activation only. Preserve state on failure."""
```

Keep all current dimensions, TTL, capacity, hierarchy bypass, tenant separation and user invalidation across all variants. Normalize `roles` with `frozenset(roles or ())` because roles participate in combined rules. Use `None` for absence. Build the normalized snapshot via the shared `getattr` + strict type-validation helper so non-`EvalContext` / `MagicMock` test contexts (such as `tests/test_pdp_add_policy.py`) stay compatible and cacheable. Extend `invalidate_cache(user_id)` to match either the cache subject slot (`k[0] == uid`) or the API-key owner slot (`k[12] is not None and str(k[12][0]) == uid`) so revoking by username or numeric `user_id` evicts all variants. Reuse `swap_index` after staging. Batch filtering remains uncached. Authentication and revocation checks precede any decision lookup. `CacheKey` has eleven slots today (the last is `authenticated`, index 10); append `auth_mechanism` (11), `api_key_identity` (12) and `roles` (13) after it.

## 4. Test Specification

### Unit Tests

| Test | Module | Description |
|---|---|---|
| test_credential_selectors | M2 | Parametrize all six methods, duplicates, bad types, non-canonical/whitespace/invalid UUIDs, owner-only entries, `device_id` without `user_id`, `device_id: null`, unknown keys, empty lists (`[]`/`set()`), direct `SubjectSpec(...)` construction and incompatible combinations. |
| test_credential_subject_matrix | M2–3 | Run identical fixtures through Python (`ResourcePolicy.matches_subject`) and compiled Rust, including `userinfo=None` / `groups=None` / `roles=None`, allow, deny, exclusions, wildcard, missing evidence, role intersection, crossed pairs and owner-only entries (same owner with two devices matches both; another owner matches neither). |
| test_native_credential_contract | M3 | Compare serialized objects, native single and batch results (including `Guardian.filter_resources`), absent vs empty `[]` JSON arrays, PyO3 `bool` rejection for `api_key_user_id`, partial pairs and stale extension rejection (legacy still loadable). |

### Integration Tests

| Test | Description |
|---|---|
| test_validated_key_context | Exercise `APIKeyAuth.auth_middleware` chained before `AuthHandler.auth_middleware` on a route marked `@allow_apikeys` (a bearer sent along with the key must leave `AUTH_MECHANISM_APIKEY` in place), `Guardian.filter_resources` and `PDP.authorize` on that request, and the refusals of `authorize()`: undecodable key, unknown or revoked row, stored-key mismatch, expired key, disabled owner. Assert no pair is published on any refusal, on a route that did not opt in, or from `_apikey_row`; cover fabricated metadata, an inconsistent owner `user_id`, an alternate backend and a request authorized only by `apikey_required`. |
| test_credential_policy_activation | Drive both YAML paths (`YAMLStorage` and `PolicyLoader`), non-YAML classic dicts, and programmatic `PDP.add_policy`. Reject malformed deny and malformed constrained entries on initial load, `add_policy` (stale extension), tenant build and reload. Check active snapshot preservation (including YAML policies retained on failed reload), atomic startup and capability marker. |
| test_credential_cache_isolation | Alternate A/B/A and B/A/B, change owner only, method only, roles only, then remove evidence. Assert results, hits and misses (including `MagicMock` contexts). Exercise explicit invalidation by both username and numeric owner `user_id`, successful addition, failed load and reload. |

### Validation Contract

tests:
- tests/test_apikey_authorization.py
- tests/test_scope_abac.py
- tests/test_pdp_add_policy.py
markers: none

### Test Data / Fixtures

Use synthetic owners 42 and 43, UUIDs A and B, constant username, tenant, groups, time, resource and action. Grant (42,A) and (43,B). Deny (42,B) and (43,A) under default deny. Separately exercise overlapping grants. Run pytest with the rebuilt extension and require native tests to execute. Also run `cargo test --manifest-path navigator_auth/rs_pep/Cargo.toml` for native unit coverage.

## 5. Acceptance Criteria

- [ ] AC1 Only the verified request mechanism can satisfy auth_methods. Login assurance remains unchanged.
- [ ] AC2 Invalid selectors fail activation with a sanitized configuration error. A failed reload retains the prior decisions and index.
- [ ] AC3 Only authorized entries match, including when methods are omitted. Under a full pair two devices of one user remain distinct; an owner-only entry matches every key of that owner and no other owner. Revoked credentials cannot reuse a warm grant.
- [ ] AC4 Neither wildcard nor other inclusions bypass restrictions. Exclusions, deny rules, existing precedence and legacy policies retain their behavior.
- [ ] AC5 Direct Python, PyO3 single and batch agree on constrained subjects. An older extension cannot silently ignore them.
- [ ] AC6 Changing method, owner, device or roles produces a cache miss. An identical request can hit. No raw credential enters the cache or new diagnostics.
- [ ] AC7 Successful policy changes and user invalidation evict all affected variants. Existing scope and tenant regression tests pass.

## 6. Codebase Contract

Verified against dev `2cb209633fef03d473be299000ae004f29cfcf31` (2026-12-27), after FEAT-138 and FEAT-139 merged.

### Verified Imports

- `navigator_auth.conf` defines AUTH_MECHANISM_KEY and six values at navigator_auth/conf.py:115–121.
- `from navigator_auth.abac.policies.resources import SubjectSpec` at navigator_auth/abac/policies/adapter.py:10.
- `from navigator_auth.rs_pep import evaluate_single, filter_resources_batch` at navigator_auth/abac/policies/evaluator.py:21 with native exports at navigator_auth/rs_pep/src/lib.rs:658–660.
- `from ..conf import (ALLOWED_IP_TRUSTED_PROXIES, AUTH_MECHANISM_APIKEY, AUTH_USERID_ATTRIBUTE, AUTH_SESSION_OBJECT)` at navigator_auth/backends/api.py:22–27; the new constant joins this import.

### Existing Class Signatures

§3 records the unchanged signatures and proposed additions. SubjectSpec.matches_user currently ends after `authenticated: bool = True` at navigator_auth/abac/policies/resources.py:147–152. PolicyEvaluator._make_cache_key ends after `authenticated: bool = True` at navigator_auth/abac/policies/evaluator.py:442–454. Keep existing positional callers valid.

| Existing contract | Verified at |
|---|---|
| APIKeyAuth.authorize(self, request: web.Request) -> Optional[dict] returns None without a key, the owner's userdata for a valid one, and raises otherwise | navigator_auth/backends/api.py:204–260 |
| APIKeyAuth._load_key_row returns a live `auth.api_keys` row with `user_id`, `name`, `device_id`, `expired` | navigator_auth/backends/api.py:189–202 |
| APIKeyAuth._apikey_request refuses routes without `__allow_apikeys__`, then calls authorize(), create_user() and _set_user_request(request, user, AUTH_MECHANISM_APIKEY) | navigator_auth/backends/api.py:351–382 |
| APIKeyAuth.authenticate refuses every API key; check_credentials returns False | navigator_auth/backends/api.py:262–305 |
| BaseAuthBackend._set_user_request sets `authenticated` and AUTH_MECHANISM_KEY | navigator_auth/backends/abstract.py:549–560 |
| A new key gets `device_id=uuid4()` | navigator_auth/handlers/apikeys.py:143 |
| User.user_id is int and UserDevices.device_id is UUID | navigator_auth/models.py:42,147 |
| EvalContext(dict, MutableMapping) keeps login auth_method and mfa | navigator_auth/abac/context.py:217,277–283 |
| YAMLStorage._parse_file(path: Path, errors: Optional[list[str]] = None) -> list[dict] preserves structured resource subjects | navigator_auth/abac/storages/yaml_storage.py:181–183,258–280 |
| PolicyAdapter.adapt(policy_dict: dict) -> AdapterResult catches exceptions | navigator_auth/abac/policies/adapter.py:106–128 |
| PolicyEvaluator.filter_resources(self, ctx: EvalContext, resource_type: ResourceType, resource_names: List[str], action: str, env: Environment = None, org_id: int = 1, client_id: int = 1) -> FilteredResources | navigator_auth/abac/policies/evaluator.py:639–648 |

### Integration Points

| Component | Connects to | Via | Verified at |
|---|---|---|---|
| conf | APIKeyAuth, EvalContext | `AUTH_MECHANISM_KEY` and new `AUTH_API_KEY_IDENTITY_KEY` | navigator_auth/conf.py:115–125 |
| APIKeyAuth | EvalContext, Guardian | `authorize()` publishes the pair; `_apikey_request()` publishes the authenticated marker and mechanism | navigator_auth/backends/api.py:259,372, navigator_auth/abac/context.py:224 |
| AuthHandler | APIKeyAuth | existing guard keeps the apikey mechanism; no edit | navigator_auth/auth.py:2199 |
| Guardian | EvalContext, PolicyEvaluator | `filter_resources` credential snapshot; `get_user` returns `request["userdata"]` for a key request | navigator_auth/abac/guardian.py:176,224,40–42 |
| ResourcePolicy | SubjectSpec | from_dict and matches_user | navigator_auth/abac/policies/resource_policy.py:63,117 |
| PDP | adapter and evaluator | add_policy, startup, tenant lookup and build, reload | navigator_auth/abac/pdp.py:170,286,349,388,519 |
| PolicyEvaluator | cache | structured key, owner/user invalidation and swap_index | navigator_auth/abac/policies/evaluator.py:442,513,391 |
| Rust | UserContext | shared PyDict reader for batch and single | navigator_auth/rs_pep/src/lib.rs:450,574 |

### Does NOT Exist (Anti-Hallucination)

- D1. No credential selectors in Python ABAC. `rg 'auth_methods|api_keys' navigator_auth/abac -g '*.py'` returned no matches (rechecked 2026-12-27). `navigator_auth/abac/default_policies/auth_model_admin_access.yaml` names `api_keys` as a resource, not as a subject selector. Existing login auth_method has different semantics.
- D2. No native credential selectors. `rg 'auth_methods|api_keys' navigator_auth/rs_pep/src` returned no matches (rechecked 2026-12-27). Existing SubjectSpec starts at navigator_auth/rs_pep/src/lib.rs:54.
- D3. No `AUTH_API_KEY_IDENTITY_KEY`, `snapshot_request_credentials` or `CredentialSubjectError` anywhere under `navigator_auth/` or `tests/`.

### Edit Sites (Blueprint Anchors)

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/conf.py` | MODIFY | `AUTH_BEARER_CONTEXT_KEY = "auth_bearer_context"` | navigator_auth/conf.py:125 | 1 |
| `navigator_auth/backends/api.py` | MODIFY | `    async def authorize(self, request: web.Request) -> Optional[dict]:` | navigator_auth/backends/api.py:204 | 1 |
| `navigator_auth/backends/api.py` | MODIFY | `        userdata["auth_method"] = "apikey"` | navigator_auth/backends/api.py:259 | 1 |
| `navigator_auth/abac/context.py` | MODIFY | `        # FEAT-101 (Q5): first-class login-method keys for policies.` | navigator_auth/abac/context.py:277 | 1 |
| `navigator_auth/abac/context.py` | MODIFY | `        self.update(*args, **kwargs)` | navigator_auth/abac/context.py:290 | 1 |
| `navigator_auth/abac/guardian.py` | MODIFY | `    async def filter_resources(` | navigator_auth/abac/guardian.py:176 | 1 |
| `navigator_auth/abac/policies/resources.py` | MODIFY | `class SubjectSpec:` | navigator_auth/abac/policies/resources.py:128 | 1 |
| `navigator_auth/abac/policies/resources.py` | MODIFY | `    def matches_user(` | navigator_auth/abac/policies/resources.py:147 | 1 |
| `navigator_auth/abac/policies/resource_policy.py` | MODIFY | `    def matches_subject(self, ctx: EvalContext) -> bool:` | navigator_auth/abac/policies/resource_policy.py:109 | 1 |
| `navigator_auth/abac/policies/adapter.py` | MODIFY | `    def _adapt_classic(policy_dict: dict) -> AdapterResult:` | navigator_auth/abac/policies/adapter.py:189 | 1 |
| `navigator_auth/abac/policies/adapter.py` | MODIFY | `    def adapt_batch(policy_dicts: List[dict]) -> Tuple[List[ResourcePolicy], List[str]]:` | navigator_auth/abac/policies/adapter.py:682 | 1 |
| `navigator_auth/abac/storages/yaml_storage.py` | MODIFY | `    def _parse_file(` | navigator_auth/abac/storages/yaml_storage.py:181 | 1 |
| `navigator_auth/abac/storages/yaml_storage.py` | MODIFY | `    async def load_policies(self) -> list[dict]:` | navigator_auth/abac/storages/yaml_storage.py:37 | 1 |
| `navigator_auth/abac/pdp.py` | MODIFY | `    def add_policy(self, policy: AbstractPolicy) -> list[ResourcePolicy]:` | navigator_auth/abac/pdp.py:170 | 1 |
| `navigator_auth/abac/pdp.py` | MODIFY | `    async def _load_policies(self):` | navigator_auth/abac/pdp.py:286 | 1 |
| `navigator_auth/abac/pdp.py` | MODIFY | `    async def _get_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:` | navigator_auth/abac/pdp.py:349 | 1 |
| `navigator_auth/abac/pdp.py` | MODIFY | `    async def _build_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:` | navigator_auth/abac/pdp.py:388 | 1 |
| `navigator_auth/abac/pdp.py` | MODIFY | `    async def reload_policies(self) -> int:` | navigator_auth/abac/pdp.py:519 | 1 |
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `CacheKey = Tuple[str, frozenset, str, str, str, str, int, int, frozenset, str, bool]` | navigator_auth/abac/policies/evaluator.py:40 | 1 |
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `    def load_from_dict(data: dict) -> List[ResourcePolicy]:` | navigator_auth/abac/policies/evaluator.py:221 | 1 |
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `    def load_policies(self, policies: List[ResourcePolicy]) -> None:` | navigator_auth/abac/policies/evaluator.py:334 | 1 |
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `    def _serialize_policies_from_index(self, index: PolicyIndex) -> str:` | navigator_auth/abac/policies/evaluator.py:362 | 1 |
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `    def _build_user_context(self, ctx: EvalContext) -> dict:` | navigator_auth/abac/policies/evaluator.py:408 | 1 |
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `    def _make_cache_key(` | navigator_auth/abac/policies/evaluator.py:442 | 1 |
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `    def invalidate_cache(self, user_id: str = None) -> None:` | navigator_auth/abac/policies/evaluator.py:513 | 1 |
| `navigator_auth/abac/policies/evaluator.py` | MODIFY | `    def check_access(` | navigator_auth/abac/policies/evaluator.py:527 | 1 |
| `navigator_auth/rs_pep/src/lib.rs` | MODIFY | `struct SubjectSpec {` | navigator_auth/rs_pep/src/lib.rs:54 | 1 |
| `navigator_auth/rs_pep/src/lib.rs` | MODIFY | `struct UserContext {` | navigator_auth/rs_pep/src/lib.rs:76 | 1 |
| `navigator_auth/rs_pep/src/lib.rs` | MODIFY | `fn matches_subject(policy: &PolicyDef, user: &UserContext) -> bool {` | navigator_auth/rs_pep/src/lib.rs:195 | 1 |
| `navigator_auth/rs_pep/src/lib.rs` | MODIFY | `fn filter_resources_batch(` | navigator_auth/rs_pep/src/lib.rs:437 | 1 |
| `navigator_auth/rs_pep/src/lib.rs` | MODIFY | `fn evaluate_single(` | navigator_auth/rs_pep/src/lib.rs:559 | 1 |
| `navigator_auth/rs_pep/src/lib.rs` | MODIFY | `fn rs_pep(m: &Bound<'_, PyModule>) -> PyResult<()> {` | navigator_auth/rs_pep/src/lib.rs:658 | 1 |
| `tests/test_scope_abac.py` | MODIFY | `class TestCacheKeyRegression:` | tests/test_scope_abac.py:239 | 1 |
| `tests/test_apikey_authorization.py` | MODIFY | `def make_key(user_id: int = 7, device_id: str = DEVICE) -> str:` | tests/test_apikey_authorization.py:30 | 1 |
| `tests/test_pdp_add_policy.py` | MODIFY | `def test_add_policy_loads_into_evaluator(pdp_with_storage):` | tests/test_pdp_add_policy.py:55 | 1 |

## 7. Implementation Notes & Constraints

### Patterns to Follow

Keep validation at the resource subject boundary. Use the existing staged index and common Rust predicate. Place M1 tests in test_apikey_authorization.py (the FEAT-138 suite, which already builds keys, rows and opted-in routes), M2 activation tests in test_pdp_add_policy.py, M2–4 matrix and cache tests in test_scope_abac.py and native tests in lib.rs.

### Known Risks / Gotchas

- **Empty inclusions divergence**: Python currently returns `False` for empty inclusions while Rust returns `True`; the credential-only case is specified explicitly to return `True` in both engines once all credential constraints pass.
- **Unverified key metadata on the request**: `request["_apikey_row"]` holds what a key *claims* (written at navigator_auth/backends/api.py:225 and :363 before validation, for the usage record) and `userdata["auth_method"]` is a plain marker. Neither is evidence. Only `AUTH_API_KEY_IDENTITY_KEY`, written at the end of `authorize()`, together with `authenticated` and `AUTH_MECHANISM_APIKEY`, satisfies a constrained rule.
- **Two callers of `authorize()`**: `_apikey_request()` marks the request authenticated with the apikey mechanism; `decorators._authorize_apikey()` only stores `userdata`. A request that reaches a handler through the decorator alone has a pair but no mechanism, and fails closed.
- **`EvalContext` `dict.get()` and `MagicMock` traps**: `EvalContext` inherits `dict` without overriding `__getitem__`/`get`, so `ctx.get(...)` always returns `None`; read credentials via `getattr(ctx, ...)` and strictly type-check the result so `MagicMock` contexts in existing tests (`tests/test_pdp_add_policy.py`) never crash unpacking or pollute cache keys.
- **Bypassed `EvalContext.__init__`**: `Guardian.filter_resources` constructs `EvalContext.__new__(EvalContext)` directly (navigator_auth/abac/guardian.py:224) and must snapshot request credentials to maintain batch parity. A second bypass at navigator_auth/abac/guardian.py:405 sets only `userinfo`; it carries no evidence, so constrained rules fail closed there.
- **Swallowed errors and fallbacks**: Python policy loaders, `YAMLStorage`, `PDP.add_policy`, `PDP.reload_policies` and the tenant builder catch broad `Exception`s (and can fall back to the shared evaluator or wipe YAML policies). Explicitly test `CredentialSubjectError` propagation at each boundary.
- **PyO3 `bool`-as-`i64` coercion and `Option` deserialization**: Reject `PyBool` before extracting `i64` in `rs_pep`, and use `Option<...>` on Rust `SubjectSpec` so explicit empty JSON arrays fail closed.
- **Coordinated rollout**: Deploy compatible native and Python code before enabling constrained policies (do not import `CREDENTIAL_SUBJECTS_V1` in `evaluator.py`'s top-level `try:` block so legacy policies remain loadable). Remove constrained rules before rolling back to versions that ignore them.

### External Dependencies

None added. Use the existing Rust extension and Python standard library UUID normalization.

### Known Shortcuts

A full pair names one issued key, so replacing that key means editing the policies that name it; an owner-only entry does not distinguish between an owner's keys. Credential revocation and expiry remain the backend's responsibility: `authorize()` runs on every request, before any decision lookup.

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
- [x] Opt-in and selectors. FEAT-138 denies API keys unless the route carries `@allow_apikeys` / `AllowAPIKeysMixin`. `subjects.auth_methods` / `api_keys` are a second, independent check: a policy can narrow which keys reach an opted-in route, and can never open a route that did not opt in. — Decided 2026-12-27.
- [x] Decorator-only requests. A request authorized only by `decorators._authorize_apikey()` (`apikey_required` with the key not handled by `APIKeyAuth.auth_middleware`) gets no `AUTH_MECHANISM_KEY`, so constrained rules deny it. Kept fail-closed; this feature does not modify the decorator. — Decided 2026-12-27. See the follow-up in Non-Goals.
- [x] Selector granularity. An `api_keys` entry may carry `user_id` alone and then matches every key of that owner, so a policy survives key replacement; a full pair still names one issued key. — Decided 2026-12-27.
- [x] Login-method policies on key requests. `ctx.auth_method` stays the login method and is not set to `apikey` for a key request; `subjects.auth_methods: [apikey]` (or an `api_keys` entry) is the only way to select one. — Decided 2026-12-27.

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
| 0.3 | 2026-12-27 | Claude | Revised against dev `2cb2096` after FEAT-138: Module 1 rewritten around `APIKeyAuth.authorize()` (no session, no `authenticate()`/`check_credentials()` edits, no `AuthHandler` edit); `matches_user` and `_make_cache_key` signatures updated for the `authenticated` argument and cache slot indices shifted; Codebase Contract and Edit Sites regenerated; M1 tests moved to `tests/test_apikey_authorization.py`; four open questions added |
| 0.4 | 2026-12-27 | Claude | Resolved three open questions: selectors never open a route that did not opt in; `api_keys` accepts owner-only entries (`user_id` without `device_id`); `ctx.auth_method` stays the login method |
| 0.5 | 2026-12-27 | Claude | Closed the last open question (decorator-only requests stay fail-closed), recorded the `apikey_required` access-decorator follow-up under Non-Goals, status approved |
