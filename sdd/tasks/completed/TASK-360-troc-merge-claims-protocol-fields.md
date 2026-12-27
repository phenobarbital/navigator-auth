# TASK-360: Protocol fields never merged into the TrocToken session

**Feature**: FEAT-141 — TrocToken backend fixes
**Spec**: `sdd/specs/backends-troc-fixes.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-359
**Assigned-to**: unassigned
**Discovered-from**: `issue:5d1eb4232a2a`

---

## Context

Spec §2 M2 / §3 Module 2. `TrocToken._merge_claims` keeps every claim named in `TROCTOKEN_ALLOWED_CLAIMS`.
The codec always returns `iss, aud, purpose, sub, iat, exp, jti`, so a configuration that names one of them
puts it in the session data. Protocol fields must never be merged.

---

## Scope

**Ladder**: R6 · reuses `_EXPECTED_CLAIMS` (`navigator_auth/backends/troc.py:37`) · est. 3 LOC

- In `_merge_claims`, keep a claim only when it is in `TROCTOKEN_ALLOWED_CLAIMS` and not in `_EXPECTED_CLAIMS`.
- Say so in the docstring.
- Add one test to the class `TestSessionClaims` in `tests/test_troctoken_claims.py`.

**NOT in scope**: `authenticate` and `auth_middleware` (TASK-359), the codec, `TROCTOKEN_ALLOWED_CLAIMS` in `conf.py`,
the `ignored` log line.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/troc.py` | MODIFY | one condition and one docstring sentence in `_merge_claims` |
| `tests/test_troctoken_claims.py` | MODIFY | one test in `TestSessionClaims` |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from navigator_auth import conf  # used inside the fixture, tests/test_troctoken_claims.py:98
from navigator_auth.backends import troc  # tests/test_troctoken_claims.py:15
```

### Existing Signatures to Use
```python
# navigator_auth/backends/troc.py
_EXPECTED_CLAIMS: frozenset = frozenset({"iss", "aud", "purpose", "sub", "iat", "exp", "jti"})  # line 37
class TrocToken(BaseAuthBackend):  # line 90
    def _merge_claims(self, userinfo: dict, claims: dict) -> dict:  # line 171

# tests/test_troctoken_claims.py
@pytest.mark.asyncio
@pytest.mark.parametrize("enter", [_login, _middleware])
class TestSessionClaims:  # line 150; each method takes (self, backend, enter) and may take monkeypatch
    async def test_configured_claim(self, backend, enter, monkeypatch):  # line 170, last method of the class
```

### Does NOT Exist
- ~~`navigator_auth.backends.troc._DISPLAY_CLAIMS`~~ — it is private to `navigator_auth/libs/troctoken.py:25`; do not import it.
- ~~`troc.PROTOCOL_CLAIMS`~~ — the set is `_EXPECTED_CLAIMS`.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/backends/troc.py", "action": "MODIFY"},
    {"path": "tests/test_troctoken_claims.py", "action": "MODIFY"}
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/troc.py#TrocToken._merge_claims"
  ]
}
```

---

## Implementation Blueprint

### Steps (in order)
1. Add the test and run it — *why*: it must fail before the change, for both `enter` values.
2. Edit `_merge_claims` — *why*: a protocol field is never session data, whatever the allow-list names.
3. Run the Validation Commands.

### `navigator_auth/backends/troc.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '        allowed = {key: value for key, value in claims.items() if key in TROCTOKEN_ALLOWED_CLAIMS}' navigator_auth/backends/troc.py)
# REPLACE the line below (verified: navigator_auth/backends/troc.py:185)
#         allowed = {key: value for key, value in claims.items() if key in TROCTOKEN_ALLOWED_CLAIMS}
# with:
        allowed = {
            key: value
            for key, value in claims.items()
            if key in TROCTOKEN_ALLOWED_CLAIMS and key not in _EXPECTED_CLAIMS
        }

# In the docstring of _merge_claims, after the sentence that ends "never replaces a value of the user record.", add:
#     A protocol field (``_EXPECTED_CLAIMS``) is never merged, even when the
#     allow-list names it.
```
**Why this shape**: the line after it (`ignored = claims.keys() - allowed.keys() - _EXPECTED_CLAIMS`) stays as it is,
so protocol fields are still not logged as ignored. The return line stays: the user record wins.

### `tests/test_troctoken_claims.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'def test_ignored_claims_logged_by_name_only(backend, caplog):' tests/test_troctoken_claims.py)
# INSERT as the last method of class TestSessionClaims, after test_configured_claim and before the two blank
# lines above "def test_ignored_claims_logged_by_name_only(backend, caplog):" (verified: tests/test_troctoken_claims.py:179):

    async def test_protocol_fields_never_merged(self, backend, enter, monkeypatch):
        """An allow-list that names protocol fields does not put them in the session."""
        from navigator_auth import conf

        names = frozenset({"iss", "aud", "purpose", "sub", "iat", "exp", "jti", "firstName"})
        monkeypatch.setattr(conf, "TROCTOKEN_ALLOWED_CLAIMS", names)
        monkeypatch.setattr(troc, "TROCTOKEN_ALLOWED_CLAIMS", names)
        session, _ = await enter(backend, {"firstName": "A"})
        assert session["firstName"] == "A"
        assert not troc._EXPECTED_CLAIMS & session.keys()
```
**Why**: the codec reads `conf.TROCTOKEN_ALLOWED_CLAIMS` and the backend reads `troc.TROCTOKEN_ALLOWED_CLAIMS`, so the
test sets both. TASK-359 appends its tests at the end of the file; this method goes inside the class, above them.

### FILL IN checklist
- [ ] none — every block is complete.

---

## Acceptance Criteria

- [ ] AC3 of the spec holds.
- [ ] `test_protocol_fields_never_merged` fails before the change and passes after it, for login and middleware.
- [ ] `tests/test_troctoken_claims.py`, `tests/test_troctoken_iat.py` and `tests/test_troctoken_jti.py` pass.

---

## Validation Commands

- `pytest tests/test_troctoken_claims.py -q`
- `pytest tests/test_troctoken_iat.py -q`
- `pytest tests/test_troctoken_jti.py -q`

---

## Test Specification

The test is in the blueprint above.

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug backends-troc-fixes --feature-id FEAT-141`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in the
   per-spec index `sdd/tasks/index/backends-troc-fixes.json`
4. **Verify the Codebase Contract** — before writing ANY code, confirm every import and
   signature listed still exists; if anything changed, update the contract FIRST
5. **Update status** in `sdd/tasks/index/backends-troc-fixes.json` → `"in-progress"`
   (set `started_at`) and commit only that index file
6. **Implement** — start from the Implementation Blueprint blocks and never change a
   signature or path the blueprint fixes
7. **Verify** all acceptance criteria are met — run the Validation Commands
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-360 backends-troc-fixes verified`
   — it moves this file to `sdd/tasks/completed/` and marks it `"done"` in the
   index; never move or copy the file by hand
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-360
- Feature: backends-troc-fixes
- Implementation SHA: 6d7c3e62e30d65150c64e9c9471f12b4909b3c15
- Closed at (UTC): 2026-12-27T01:04:42+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| reuse | Decision: reuse the existing _EXPECTED_CLAIMS set; no new symbol. |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 259s · Tokens: n/a |
