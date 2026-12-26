# TASK-316: Release cut: retired settings, hard-cut proof and version 1.0.0

**Feature**: FEAT-134 — TrocToken v2 — AES-256-GCM and mandatory key replacement
**Spec**: `sdd/specs/troctoken-v2.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: TASK-313, TASK-314, TASK-315
**Assigned-to**: unassigned

---

## Context

Closes spec §3 Module 5 and AC1/AC7/AC8. With every consumer moved to v2, the leftover v1 settings can go, one test
can prove that no path accepts v1, and the package can report its breaking version.

---

## Scope

**Ladder**: R7 · reuses issuer `navigator_auth/handlers/users/session.py:78` · est. ~35 LOC for all of M5 (about 5 here)

- Delete `CYPHER_TYPE`, `TROCTOKEN_REDIRECT_URI` and `TROCTOKEN_REQUIRE_JTI` from `conf.py`.
- Add the "Hard cut" integration test across all three readers.
- Set the version to 1.0.0.
- Measure codec latency and record it in the Completion Note.

**NOT in scope**: The guide (TASK-317), `CHANGELOG.md` and `docs/settings.rst` (not declared by the spec). Tagging, publishing and any production step.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/conf.py` | MODIFY | Delete three retired settings |
| `navigator_auth/version.py` | MODIFY | 1.0.0 |
| `tests/test_troctoken_jti.py` | MODIFY | Hard-cut test |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `30d8575` (dev). Use these names verbatim; verify anything not listed before using it.
> Line numbers in files an earlier task edits will have moved: locate the anchor by its text.

### Verified Imports
```python
from navigator_auth.libs.cipher import Cipher              # tests only; verified: tests/test_troctoken_jti.py:27
from navigator_auth.middlewares.strategies import TrocTokenStrategy   # verified: navigator_auth/middlewares/strategies.py:145
from navigator_auth.auth import AuthHandler                 # verified: tests/test_troctoken_jti.py:21
```

### Existing Signatures to Use
```python
# navigator_auth/version.py:7
__version__ = "0.30.9"  # pragma: no cover
# pyproject.toml:99 — the distribution version is read from navigator_auth.version.__version__
# navigator_auth/conf.py:405 — PARTNER_KEY stays: TrocKeyRing and _independent_secret refuse a key equal to it
```

### Does NOT Exist
- ~~a compatibility flag for v1~~ — the spec forbids one
- ~~a benchmark file in the repository~~ — the spec declares none; measure from a scratch script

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
      "path": "navigator_auth/version.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_troctoken_jti.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": []
}
```

---

## Implementation Notes

### Key Constraints
- Before deleting, `grep -rn "CYPHER_TYPE\|TROCTOKEN_REDIRECT_URI\|TROCTOKEN_REQUIRE_JTI" navigator_auth tests` must show only `conf.py`.
- Keep the latency check out of the test suite: timing assertions are flaky in CI (spec AC7).

---

## Implementation Blueprint

> Write each block to its declared path nearly verbatim, then complete every `# FILL IN:` marker.
> Never change a signature, class name or file path fixed here.

### Steps (in order)
1. Run the grep, then delete the settings — *why*: a hidden importer would break the package at import.
2. Add the hard-cut test — *why*: only here do all three readers exist in their final form.
3. Bump the version — *why*: the breaking change ships as a major release.
4. Measure and record latency — *why*: AC7 asks for the numbers, not for an assertion.

### `navigator_auth/conf.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'CYPHER_TYPE = config.get("CYPHER_TYPE", fallback="RNC")' navigator_auth/conf.py)
# DELETE `CYPHER_TYPE = config.get("CYPHER_TYPE", fallback="RNC")` (verified: navigator_auth/conf.py:406)
# occurrences: 1 (verified: grep -Fc 'TROCTOKEN_REDIRECT_URI = config.get("TROCTOKEN_REDIRECT_URI", fallback=AUTH_REDIRECT_URI)' navigator_auth/conf.py)
# DELETE `TROCTOKEN_REDIRECT_URI = config.get("TROCTOKEN_REDIRECT_URI", fallback=AUTH_REDIRECT_URI)` (verified: navigator_auth/conf.py:407)
# occurrences: 1 (verified: grep -Fc 'TROCTOKEN_REQUIRE_JTI = config.getboolean("TROCTOKEN_REQUIRE_JTI", fallback=False)' navigator_auth/conf.py)
# DELETE with its two comment lines `TROCTOKEN_REQUIRE_JTI = config.getboolean("TROCTOKEN_REQUIRE_JTI", fallback=False)` (verified: navigator_auth/conf.py:413)
```
**Why**: A deleted setting cannot be mistaken for an escape hatch.

### `navigator_auth/version.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc '__version__ = "0.30.9"  # pragma: no cover' navigator_auth/version.py)
# REPLACE `__version__ = "0.30.9"  # pragma: no cover` (verified: navigator_auth/version.py:7)
__version__ = "1.0.0"  # pragma: no cover
```
**Why**: Spec target version. If `dev` already moved past 0.30.9, still set 1.0.0.

### `tests/test_troctoken_jti.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'async def test_middleware_does_not_spend_token(backend):' tests/test_troctoken_jti.py)
# APPEND at the end of the file, after the tests that follow `async def test_middleware_does_not_spend_token(backend):` (verified: tests/test_troctoken_jti.py:175)
@pytest.mark.asyncio
@pytest.mark.parametrize("legacy", ["rnc", "cfb", "jwt"])
@pytest.mark.parametrize("reader", ["api_login", "backend_middleware", "standalone"])
async def test_hard_cut(backend, monkeypatch, legacy, reader):
    """No v1 input, however recent, is accepted or decoded by any reader."""
    # FILL IN: set conf.PARTNER_KEY to KEY, then mint a fresh RNC, CFB (32-byte key) or JWT input
    # FILL IN: after minting, spy on Cipher users, jwt.decode, a second backend, remember and _idp.create_token
    # FILL IN: send "Authorization: TrocToken <legacy>" to the reader and assert 401 and zero calls on every spy
    # — bounded by spec §4 "Hard cut" and AC1
```
**Why**: Nine cases cover each input on each path. `Cipher` is a Cython class and cannot be patched in place; assert that `backends.troc` and `middlewares.troc` have no `Cipher` attribute.

### FILL IN checklist
- [ ] `test_troctoken_jti.py::test_hard_cut` — inputs, spies and assertions; bounded by AC1

---

## Acceptance Criteria

- [ ] The hard-cut test passes for all nine cases (spec AC1).
- [ ] `navigator_auth.version.__version__ == "1.0.0"` (spec AC8).
- [ ] The Completion Note reports p50/p95 of `codec.open` for 10,000 valid 256-byte and 1 KiB payloads, the hardware, and full login time separately. The target is p95 under 1 ms (spec AC7).
- [ ] All files of the spec §4 Validation Contract pass, run one file at a time.

---

## Validation Commands

- `pytest tests/test_troctoken_jti.py -q`
- `pytest tests/test_troctoken_iat.py -q`
- `pytest tests/test_hmac_key_strength.py -q`

---

## Test Specification

See the test block. Reach the 1 KiB payload with long `firstName`/`lastName` values sealed by the test-only helper.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug troctoken-v2 --feature-id FEAT-134`).
2. Read the spec §2 and this task's module in §3; check that every Depends-on task is `"done"` in `sdd/tasks/index/troctoken-v2.json`.
3. Re-verify the Codebase Contract, then implement from the blueprint and complete every `# FILL IN:`.
4. `source .venv/bin/activate` before any Python command; run the Validation Commands.
5. Commit only the files listed above; close with `parrot sdd task close TASK-316 troctoken-v2 verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-316
- Feature: troctoken-v2
- Implementation SHA: 4b3751f4535825bfb40433eac89b08f6d6b6ccc4
- Closed at (UTC): 2026-12-26T17:03:28+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 420.1s · Tokens: n/a |
