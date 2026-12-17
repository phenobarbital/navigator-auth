# TASK-237: Reject stored ALLOW policies with invalid resource patterns

**Feature**: FEAT-120 — Reject stored ALLOW policies with invalid resource patterns
**Spec**: `sdd/specs/fixgroup-ead2fa6ed790.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:53754eb27523`

---

## Context

`PolicyAdapter._adapt_classic` drops an invalid resource pattern and still returns the policy. The Rust
engine reads an empty resource list as unrestricted, so a stored ALLOW on `/admin[` grants every path,
and an invalid `!` exclusion silently disappears. Implements spec Module 1.

---

## Scope

**Ladder**: R6 · reuses `AdapterResult.skipped` (adapter.py:30) and `adapt_batch` skip handling (adapter.py:598) · est. 10 LOC

- Skip the whole ALLOW policy in `_adapt_classic` when any resource is invalid.
- Add `tests/test_policy_adapter_invalid_resources.py`.
- Add the `CHANGELOG.md` entry.

**NOT in scope**: `from_policy`, `_adapt_resource`, `PolicyLoader`, `pdp.py`, the Rust engine, classic
`context` restrictions (`issue:e66a1bc4e159`), and any change to DENY behaviour.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/policies/adapter.py` | MODIFY | Early return in `_adapt_classic` and its docstring |
| `tests/test_policy_adapter_invalid_resources.py` | CREATE | Adapter and PDP tests with the real engine |
| `CHANGELOG.md` | MODIFY | Fix entry under `# Unreleased` |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from navigator_auth.abac.pdp import PDP  # verified: tests/test_pdp_add_policy.py:10
from navigator_auth.abac.policies import Policy, PolicyEffect  # verified: tests/test_pdp_add_policy.py:11
from navigator_auth.abac.policies.adapter import PolicyAdapter  # verified: tests/test_policy_adapter_from_policy.py:8
from navigator_auth.abac.policies.resources import ResourceType  # verified: tests/test_pdp_add_policy.py:12
```

### Existing Signatures to Use
```python
# navigator_auth/abac/policies/adapter.py
class AdapterResult:  # line 16: policy, warnings, additional_policies, skipped, reason
class PolicyAdapter:  # line 34
    def _adapt_classic(policy_dict: dict) -> AdapterResult:  # line 160; local names: warnings, effect
    def adapt_batch(policy_dicts: List[dict]) -> Tuple[List[ResourcePolicy], List[str]]:  # line 583
```

### Does NOT Exist
- ~~`AdapterResult.errors`~~ — use `skipped` / `reason` / `warnings`
- ~~a strict-load setting for ABAC storage~~ — do not add one
- ~~`PDP(policies=...)` without `storage`~~ — `storage` is required

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/abac/policies/adapter.py", "action": "MODIFY"},
    {"path": "tests/test_policy_adapter_invalid_resources.py", "action": "CREATE"},
    {"path": "CHANGELOG.md", "action": "MODIFY"}
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/policies/adapter.py#AdapterResult",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter._adapt_classic",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter.adapt_batch"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- The check is ALLOW-only. A DENY must never be skipped here — skipping it removes a restriction.
- Place the check after the resource loop, so the reason lists every invalid pattern.

---

## Implementation Blueprint

### Steps (in order)
1. Create the test file and run it — *why*: 16 of its 17 tests must fail first, proving the defect; the
   DENY test passes before and after.
2. Add the early return and the docstring — *why*: this is the whole fix; `adapt_batch` and the PDP
   loaders already handle and log skipped results.
3. Add the changelog entry — *why*: malformed stored policies stop granting access.

### `navigator_auth/abac/policies/adapter.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '"""Convert classic Policy dict."""' navigator_auth/abac/policies/adapter.py)
# REPLACE `        """Convert classic Policy dict."""` (verified: navigator_auth/abac/policies/adapter.py:161)
        """Convert classic Policy dict.

        An ALLOW policy with any invalid resource (``!`` ones included) is returned
        skipped, with no policies: dropping the pattern would widen the grant, and an
        empty resource list is unrestricted for the engine. A DENY policy keeps its
        valid resources and carries a warning, so no restriction is lost.
        """
```
```python
# occurrences: 1 (verified: grep -c '        # 3. Actions' navigator_auth/abac/policies/adapter.py)
# BEFORE — insert above `        # 3. Actions` (verified: navigator_auth/abac/policies/adapter.py:191)
        # Dropping an invalid pattern from an ALLOW widens it: the engine reads an empty
        # resource list as unrestricted, and a lost "!" resource loses its DENY. A DENY is
        # kept, because skipping it would remove a restriction.
        if warnings and effect == PolicyEffect.ALLOW:
            return AdapterResult(
                skipped=True,
                reason="invalid resources in ALLOW policy: " + "; ".join(warnings),
                warnings=warnings,
            )

```
**Why this shape**: `warnings` holds only resource-validation messages at this point, so a non-empty
list means a resource was lost. Returning before any `ResourcePolicy` is built guarantees that neither
the allow nor a derived `_negated` DENY escapes.

### `tests/test_policy_adapter_invalid_resources.py` (CREATE, part 1)
```python
"""Stored ALLOW policies with invalid resource patterns are rejected whole (FEAT-120)."""

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies import Policy, PolicyEffect
from navigator_auth.abac.policies.adapter import PolicyAdapter
from navigator_auth.abac.policies.resources import ResourceType


@pytest.fixture(scope="module", autouse=True)
def _restore_event_loop():
    """pytest-asyncio leaves no current loop; legacy tests call get_event_loop()."""
    yield
    asyncio.set_event_loop(asyncio.new_event_loop())


@pytest.fixture(autouse=True)
def _stub_audit_log(monkeypatch):
    """Keep PDP tests local; audit-log construction otherwise resolves host DNS."""
    monkeypatch.setattr("navigator_auth.abac.pdp.AuditLog", lambda: MagicMock(log=AsyncMock()))


def _stored(name, resources, effect="ALLOW", policy_type="policy"):
    """Build a storage policy dict."""
    data = {"policy_type": policy_type, "name": name, "effect": effect, "actions": ["uri:read"]}
    if policy_type == "object":
        return {**data, "type": "uri", "objects": resources}
    return {**data, "resource": resources}


def _batch():
    """One valid ALLOW plus ALLOWs broken by a positive and by a negated pattern."""
    return [
        _stored("bad_positive", ["urn:uri:/admin["]),
        _stored("bad_negated", ["urn:uri:/api/.*", "!urn:uri:/api/admin["]),
        _stored("good", ["urn:uri:/dashboard/"]),
    ]


def _pdp(policies=None):
    """Build a PDP on mocked storage returning :func:`_batch`, with the native evaluator."""
    storage = AsyncMock()
    storage.load_policies = AsyncMock(return_value=_batch())
    return PDP(storage=storage, policies=policies)


def _allowed(evaluator, path):
    """Tell whether ``evaluator`` grants a plain user ``uri:read`` on ``path``."""
    ctx = MagicMock()
    ctx.user = None
    ctx.userinfo = {"username": "someone@acme.com", "groups": []}
    return evaluator.check_access(ctx, ResourceType.URI, path, "uri:read").allowed


def _assert_rejected(evaluator):
    """The broken ALLOWs left no trace and grant nothing; the valid one works."""
    names = {policy.name for policy in evaluator._index.all()}
    assert "good" in names
    for name in ("bad_positive", "bad_negated"):
        assert not any(loaded.startswith(name) for loaded in names)
        assert name not in evaluator._policies_json
    assert _allowed(evaluator, "/dashboard/")
    for path in ("/unrelated", "/admin", "/api/users", "/api/admin"):
        assert not _allowed(evaluator, path)
```

### `tests/test_policy_adapter_invalid_resources.py` (CREATE, part 2 — append after part 1, two blank lines between)
```python
@pytest.mark.parametrize("policy_type", ["policy", "file", "object"])
@pytest.mark.parametrize(
    "resources",
    [
        ["urn:uri:/admin["],
        ["urn:uri:/ok", "urn:uri:/admin["],
        ["urn:uri:/ok", "!urn:uri:/admin["],
        ["!urn:uri:/ok", "!urn:uri:/admin["],
    ],
)
def test_allow_with_invalid_resource_is_skipped(policy_type, resources):
    """Any invalid resource rejects the whole ALLOW, derived DENY included."""
    result = PolicyAdapter.adapt(_stored("bad", resources, policy_type=policy_type))

    assert result.skipped
    assert result.policy is None
    assert result.additional_policies == []
    assert "/admin[" in result.reason


def test_deny_with_invalid_resource_keeps_restriction():
    """A DENY is never dropped: that would remove an enforced restriction."""
    mixed = PolicyAdapter.adapt(_stored("mixed", ["urn:uri:/ok", "urn:uri:/bad["], effect="DENY"))
    broken = PolicyAdapter.adapt(_stored("broken", ["urn:uri:/bad["], effect="DENY"))

    for result in (mixed, broken):
        assert not result.skipped
        assert result.policy.effect == PolicyEffect.DENY
        assert len(result.warnings) == 1
        assert "/bad[" in result.warnings[0]
    assert [pattern.pattern for pattern in mixed.policy._resource_patterns] == ["/ok"]
    assert broken.policy._resource_patterns == []


def test_adapt_batch_keeps_valid_policies():
    """Only the broken policies are left out, each named in a warning."""
    policies, warnings = PolicyAdapter.adapt_batch(_batch())

    assert [policy.name for policy in policies] == ["good"]
    assert len(warnings) == 2
    assert "bad_positive" in warnings[0] and "/admin[" in warnings[0]
    assert "bad_negated" in warnings[1] and "/api/admin[" in warnings[1]


@pytest.mark.asyncio
async def test_startup_load_rejects_invalid_allow():
    """The startup load never registers the broken ALLOWs."""
    pdp = _pdp()
    await pdp._load_policies()

    _assert_rejected(pdp.evaluator)
    assert [policy.name for policy in pdp.policies()] == ["good"]


@pytest.mark.asyncio
async def test_reload_rejects_invalid_allow():
    """A reload rejects them too and keeps the registered policies."""
    pdp = _pdp(policies=[Policy(name="registered", resource=["urn:uri:/registered"])])
    await pdp.reload_policies()

    _assert_rejected(pdp.evaluator)
    assert _allowed(pdp.evaluator, "/registered")
    assert {policy.name for policy in pdp.policies()} == {"good", "registered"}


@pytest.mark.asyncio
async def test_tenant_evaluator_rejects_invalid_allow():
    """Per-tenant evaluators are built from the same checked batch."""
    _assert_rejected(await _pdp()._build_tenant_evaluator(5, 7))
```
**Why this shape**: the PDP tests use the real Rust engine, because the defect is how the engine reads
the adapted policy. This file was dry-run against b46497d with the fix applied and passes.

### `CHANGELOG.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -c '^# Unreleased' CHANGELOG.md) -->
<!-- AFTER — insert below `# Unreleased` and its blank line (verified: CHANGELOG.md:1) -->
- **Security fix — stored ALLOW policies with an invalid resource pattern were
  widened (FEAT-120).** `PolicyAdapter` dropped a resource that did not compile
  and loaded the rest of the policy: an ALLOW on `urn:uri:/admin[` ended with no
  resources, which the engine reads as unrestricted, and an invalid `!`
  resource lost its exclusion. Such an ALLOW from DB or YAML storage is now
  skipped whole, on startup, reload and in tenant evaluators, with a warning
  naming the policy and the pattern. DENY policies keep their valid resources as
  before. **Behaviour change:** a malformed stored ALLOW no longer grants
  anything; check the log for `Skipped policy` and fix the pattern.

```
**Why**: operators need to know why a grant disappeared and how to find it.

### FILL IN checklist
- [ ] None: every block is complete.

---

## Acceptance Criteria

- [ ] Spec AC1-AC5: covered by `tests/test_policy_adapter_invalid_resources.py`.
- [ ] Spec AC6: `tests/test_policy_adapter_from_policy.py` and `tests/test_pdp_add_policy.py` pass unmodified.
- [ ] Spec AC7: changelog entry present.
- [ ] No file outside the table above changes.

---

## Validation Commands

- `pytest tests/test_policy_adapter_invalid_resources.py -q`
- `pytest tests/test_policy_adapter_from_policy.py -q`
- `pytest tests/test_pdp_add_policy.py -q`

---

## Test Specification

See the CREATE blocks in the Implementation Blueprint.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev`.
2. Read the spec and verify the Codebase Contract before writing code.
3. Implement from the blueprint and run the Validation Commands.
4. Commit only the files this task lists (never `git add .` / `-A`).
5. Close with `parrot sdd task close TASK-237 fixgroup-ead2fa6ed790 verified`, then fill in the Completion Note.

---

## Completion Note


- Task: TASK-237
- Feature: fixgroup-ead2fa6ed790
- Implementation SHA: 7b25fb23773afa6eb98b2bcaae695cbbe5ef0f09
- Closed at (UTC): 2026-12-16T23:59:55+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 220.9s · Tokens: n/a |
