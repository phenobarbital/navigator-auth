---
type: feature
base_branch: dev
tags: [abac, ledger-fix]
docs:
  policy: none
---

# Feature Specification: Tenant policy reload and decision diagnostics

**Feature ID**: FEAT-158
**Date**: 2027-01-02
**Status**: approved

## 1. Motivation and goals

Five ledger findings concern tenant consistency, cancellation, audit identity and resource labels. Two reported defects already have partial or complete fixes on dev. Preserve those fixes and verify the corresponding regressions.

Out of scope — Policy selection rules, new configuration, storage formats and changes to the decision API.

## 2. Architectural design

Keep the published policy index as the tenant snapshot. Bound generation retries, preserve strict callers’ existing denial on shared fallback and isolate cancellation cleanup from publication. Normalize the debug label at the audit boundary without changing the decision inputs.

## 3. Module breakdown

### M1 — Bound tenant rebuilds across policy publication

`issue:904ea9f9b022`, `issue:c090f4e5baf3`

Cold builds already filter the published index and a single publication race is tested. Repeated generation changes can still starve the caller. Allow at most three builds per lookup. On exhaustion use the current shared evaluator without caching a stale result. Preserve the global path, published filtering, strict fallback detection and credential errors. Explain the retry rule alongside the existing LRU documentation.

- `navigator_auth/abac/pdp.py` — Bound the generation loop, document committed snapshots and include org_id and client_id in warnings.
- `tests/test_pdp_reload_atomic.py` — Extend the publication race coverage with stale failure and exhaustion cases.

### M2 — Narrow the reload reader cancellation boundary

`issue:91d7a01a8b57`

Reader cleanup currently suppresses every BaseException. The same review requested an explanation of the policy handler JSON error mapping. After cancelling the reader, suppress only asyncio.CancelledError and Exception while draining it. Re-raise caller cancellation and preserve other BaseException subclasses. Add a comment only to the client key parser.

- `navigator_auth/abac/pdp.py` — Limit the suppression tuple and keep the final raise.
- `navigator_auth/abac/policyhandler.py` — Document why all json_data parse failures map to 400.
- `tests/test_pdp_reload_atomic.py` — Cover both ordinary and exceptional cleanup outcomes.

### M3 — Normalize resource debug labels and verify actor identity

`issue:32e5c3fdb19e`, `issue:7feef881a1ad`

The sentinel already distinguishes explicit None from omitted user. Debug output formats the enum name while audit context uses its value. Reuse the enum value for debug and audit context, keep custom resource strings unchanged and preserve the existing actor sentinel. Verify the original bearer regression before asserting resolution.

- `navigator_auth/abac/pdp.py` — Compute the resource value once for debug and audit while retaining the original evaluator input.
- `tests/test_pdp_evaluate_resource.py` — Assert the delegated user and cover both enum and custom debug labels.

### Interface skeletons

- `PDP._get_tenant_evaluator` at `navigator_auth/abac/pdp.py:406` — `async def _get_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:`
- `PDP._build_tenant_evaluator` at `navigator_auth/abac/pdp.py:447` — `async def _build_tenant_evaluator(self, org_id: int, client_id: int) -> PolicyEvaluator:`
- `PDP.evaluate_resource` at `navigator_auth/abac/pdp.py:915` — `async def evaluate_resource( self, request: web.Request, ctx: EvalContext, resource_type: Union[ResourceType, str], resource_name: str, action: str, *, user: Any = _CTX_USER, owner_reports_to: Optional[str] = None, require_tenant_evaluator: bool = False, ) -> Tuple[PolicyResponse, PolicyEvaluator]:`
- `test_tenant_build_crosses_publication` at `tests/test_pdp_reload_atomic.py:262` — `async def test_tenant_build_crosses_publication( aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch ) -> None:`
- `test_cold_tenant_after_failed_reload` at `tests/test_pdp_reload_atomic.py:223` — `async def test_cold_tenant_after_failed_reload(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:`
- `PDP.reload_policies` at `navigator_auth/abac/pdp.py:580` — `async def reload_policies(self) -> int:`
- `PolicyHandler._client_keys` at `navigator_auth/abac/policyhandler.py:39` — `async def _client_keys(self) -> frozenset:`
- `test_reload_cancellation` at `tests/test_pdp_reload_atomic.py:377` — `async def test_reload_cancellation(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:`
- `PDP.is_allowed` at `navigator_auth/abac/pdp.py:988` — `async def is_allowed( self, request: web.Request, session: SessionData = None, user: Any = None, org_id: Any = None, client_id: Any = None, **kwargs, ):`
- `PDP._debug_authorization` at `navigator_auth/abac/pdp.py:806` — `def _debug_authorization(self, request, user, action, resource, result):`
- `test_is_allowed_delegates` at `tests/test_pdp_evaluate_resource.py:42` — `async def test_is_allowed_delegates(monkeypatch: pytest.MonkeyPatch) -> None:`
- `test_is_allowed_audits_the_user_it_resolved` at `tests/test_pdp_evaluate_resource.py:118` — `async def test_is_allowed_audits_the_user_it_resolved(monkeypatch: pytest.MonkeyPatch) -> None:`
- `_pdp` at `tests/test_pdp_evaluate_resource.py:27` — `def _pdp(monkeypatch: pytest.MonkeyPatch) -> PDP:`

## 4. Test specification

- M1 — Use event barriers or controlled mock builds for successive generation changes, a crossed exception and exhaustion. Check call counts, cache contents, warning arguments and strict denial. Run both existing cold and crossed-publication regressions.
- M2 — Add a controlled reader cleanup failure using a custom BaseException, verify ordinary failures preserve caller cancellation and check successful subsequent reload. Run policy CRUD guard tests.
- M3 — Spy on _debug_authorization and auditlog in the existing local PDP fixture. Assert labels, identity, unchanged effects and one audit call for each path.

### Validation Contract

tests:
- tests/test_pdp_reload_atomic.py
- tests/test_pdp_evaluate_resource.py
- tests/test_policy_crud_guard.py
- tests/test_tenant_sql_filtering.py
markers: none

## 5. Acceptance criteria

- [ ] AC1 — Failed reloads preserve cold and warm decisions. Neither stale successful nor failed builds poison the cache. Retry exhaustion and ordinary failures warn with both tenant IDs. Strict non-global callers still deny shared fallback.
- [ ] AC2 — Cancellation leaves the index and status unchanged, drains the reader and releases the lock. A distinct BaseException raised during cleanup propagates. The policy handler retains its HTTP 400 behavior.
- [ ] AC3 — Debug labels contain uri:/items/4 for the URI enum and preserve a custom type. Anonymous bearer, session and omitted actors reach audit exactly once as None, the resolved user and ctx.user respectively.

## 6. Codebase contract

### Verified imports

- `from .policies.evaluator import PolicyEvaluator, PolicyIndex` at `navigator_auth/abac/pdp.py:26`
- `import asyncio` at `tests/test_pdp_reload_atomic.py:3`
- `import pytest` at `tests/test_pdp_reload_atomic.py:7`
- `import contextlib` at `navigator_auth/abac/pdp.py:7`
- `import asyncio` at `navigator_auth/abac/pdp.py:6`
- `from .policies.resources import CredentialSubjectError, ResourceType` at `navigator_auth/abac/pdp.py:28`
- `from unittest.mock import AsyncMock, MagicMock` at `tests/test_pdp_evaluate_resource.py:3`
- `from aiohttp.test_utils import make_mocked_request` at `tests/test_pdp_evaluate_resource.py:7`

### Does NOT Exist

- No _MAX_TENANT_RETRIES setting exists. Keep the bound private.
- No _cancel_reader helper exists. Keep the change local.
- There is no _resource_label helper. Use the existing ResourceType.value normalization.

### Edit Sites (Blueprint Anchors)

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/abac/pdp.py` | MODIFY | `self.logger.warning("Tenant build failed: %s", exc)` | `navigator_auth/abac/pdp.py:435` | 1 |
| `tests/test_pdp_reload_atomic.py` | MODIFY | `async def test_tenant_build_crosses_publication(` | `tests/test_pdp_reload_atomic.py:262` | 1 |
| `navigator_auth/abac/pdp.py` | MODIFY | `with contextlib.suppress(BaseException):` | `navigator_auth/abac/pdp.py:630` | 1 |
| `navigator_auth/abac/policyhandler.py` | MODIFY | `async def _client_keys(self) -> frozenset:` | `navigator_auth/abac/policyhandler.py:39` | 1 |
| `tests/test_pdp_reload_atomic.py` | MODIFY | `async def test_reload_cancellation(aiohttp_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:` | `tests/test_pdp_reload_atomic.py:377` | 1 |
| `navigator_auth/abac/pdp.py` | MODIFY | `self._debug_authorization(request, audited, action, f"{resource_type}:{resource_name}", result)` | `navigator_auth/abac/pdp.py:969` | 1 |
| `tests/test_pdp_evaluate_resource.py` | MODIFY | `async def test_is_allowed_delegates(monkeypatch: pytest.MonkeyPatch) -> None:` | `tests/test_pdp_evaluate_resource.py:42` | 1 |

## 7. Implementation constraints

Preserve CredentialSubjectError propagation, LRU ordering and existing failure boundaries. Never include request credentials or raw policy documents in diagnostics. No new dependencies or public interfaces.

## Worktree Strategy

Use `feat-FEAT-158-abac-pdp-tech-debt-2` from origin/dev. Serialize writers to the same module. Run each test file separately.

## 8. Open questions

None.

## 9. Design research

Skipped under the repository reviewer setting.

## 10. Documentation

Keep the behavioral contract in the existing docstrings and tests.
