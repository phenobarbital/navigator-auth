# TASK-395: Preserve password helper APIs and update the width regression

**Feature**: FEAT-143 - Argon2id password hashing alongside PBKDF2
**Spec**: `sdd/specs/argon2id-password-hashing.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2–4h)
**Depends-on**: TASK-394
**Assigned-to**: unassigned

---

## Context

§3 M2 replaces two PBKDF2 implementations that assert the configured algorithm. Switching the writer must preserve explicit salt and iteration overrides and the exceptions each caller expects.

---

## Scope

**Ladder**: R7 · reuses `IdentityProvider.check_password` — verified at `navigator_auth/backends/idp/__init__.py:244`. Nothing rewrites a hash. Does NOT Exist `IdentityProvider.upgrade_password_hash` (query `git grep -niE "rehash" -- navigator_auth/backends navigator_auth/handlers`) · est. ~45 LOC

Replace both pairs of synchronous helpers. Correct the §4 width assertion for an ordinary new password. Keep the existing four import paths and parameter order.

**NOT in scope**: Login call sites, the conditional write, asynchronous handlers and model/schema changes.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/handlers/users/passwd.py` | MODIFY | Forward the two public helper functions |
| `navigator_auth/backends/idp/__init__.py` | MODIFY | Preserve synchronous IdP signatures and error mapping |
| `tests/test_password_recovery.py` | MODIFY | Assert the default PHC length and preserve the column check |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports

```python
from navigator_auth.libs.passwords import hash_password, hash_pbkdf2, verify_password  # TASK-394
from navigator_auth.exceptions import AuthException, InvalidAuth  # already imported by IdP
from navigator_auth.handlers.users.passwd import set_basic_password  # recovery test
from navigator_auth.models import User
```

### Existing Signatures to Use

- `navigator_auth/handlers/users/passwd.py:12,28` defines `set_basic_password(password: str, token_num: int = 6, iterations: int = 80000, salt: str = None)` and `check_password(current_password, password)`.
- `navigator_auth/backends/idp/__init__.py:244,265` defines `IdentityProvider.check_password(self, current_password, password, login: str = None)` and `set_password(self, password: str, token_num: int = 6, iterations: int = 80000, salt: str = None)`. Line 340 still uses secrets.
- `navigator_auth/exceptions.py:6,78` defines `AuthException` and `InvalidAuth(message: str = None, status=401)`. `PasswordPolicy.validate(self, password: str, current_hash: str = None) -> list[PolicyViolation]` catches AuthException in `navigator_auth/handlers/recovery/policy.py:35,67–68`.
- `tests/test_password_recovery.py:48` defines `TestUserPasswordWidth.test_user_password_column_fits_hash(self)`. `navigator_auth/models.py:52` declares User.password with max 255.

### Does NOT Exist

- `BasicAuth.check_password` does not exist. Use the existing IdP methods.
- `IdentityProvider.upgrade_password_hash` is a later M2 deliverable. These delegates have no persistence side effects.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/handlers/users/passwd.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/idp/__init__.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_password_recovery.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/handlers/users/passwd.py#set_basic_password",
    "sym:navigator_auth/handlers/users/passwd.py#check_password",
    "sym:navigator_auth/backends/idp/__init__.py#IdentityProvider.check_password",
    "sym:navigator_auth/backends/idp/__init__.py#IdentityProvider.set_password",
    "sym:navigator_auth/exceptions.py#AuthException",
    "sym:navigator_auth/exceptions.py#InvalidAuth",
    "sym:navigator_auth/handlers/recovery/policy.py#PasswordPolicy.validate",
    "sym:tests/test_password_recovery.py#TestUserPasswordWidth.test_user_password_column_fits_hash",
    "sym:navigator_auth/models.py#User"
  ]
}
```

---

## Implementation Notes

Imports hash_password, hash_pbkdf2 and verify_password from TASK-394. Owns the initial delegate edits in backends/idp/__init__.py and the default width assertion.

Use None to distinguish omitted iterations from a supplied value. Explicit salt or iterations selects PBKDF2 even with the default writer. Preserve the synchronous extension points. Recheck anchors at execution. Keep changes inside the declared targets (AC13).

---

## Implementation Blueprint

### Steps (in order)

1. Replace the standalone functions first because policy validation relies on their exception type.
2. Mirror the writer rules in the IdP and translate malformed input to InvalidAuth because login has a different error contract.
3. Update the width test because the default PHC string is longer. Keep its model metadata assertion.

### `navigator_auth/handlers/users/passwd.py` (MODIFY)

```python
# Replace obsolete hashing imports with this import.
from navigator_auth.libs.passwords import hash_password, hash_pbkdf2, verify_password

# REPLACE `def set_basic_password(` (navigator_auth/handlers/users/passwd.py:12)
# occurrences: 1 (verified with grep -Fc)
def set_basic_password(password, token_num=6, iterations=None, salt=None) -> str:
    """Hash with the selected writer or PBKDF2 for explicit salt or iterations."""
    # FILL IN: apply the explicit-override rule and pass token_num through (AC8, AC10).

# REPLACE `def check_password(current_password, password):` (navigator_auth/handlers/users/passwd.py:28)
# occurrences: 1 (verified with grep -Fc)
def check_password(current_password, password) -> bool:
    """Verify using the stored prefix and propagate AuthException for corrupt data."""
    return verify_password(current_password, password)
```

**Why**: Policy callers distinguish an unusable stored value from a valid match. Keep the original module path.

### `navigator_auth/backends/idp/__init__.py` (MODIFY)

```python
# AFTER `from ...libs.safe_model import get_exact` (navigator_auth/backends/idp/__init__.py:51)
# occurrences: 1 (verified with grep -Fc)
from navigator_auth.libs.passwords import hash_password, hash_pbkdf2, verify_password

# REPLACE `def check_password(self, current_password, password, login: str = None):` (navigator_auth/backends/idp/__init__.py:244)
# occurrences: 1 (verified with grep -Fc)
    def check_password(self, current_password, password, login: str = None) -> bool:
        """Verify the stored password, raising InvalidAuth for absent or invalid data."""
        # FILL IN: handle None as 412 before translating AuthException (AC9, AC10).
        # Return verify_password(current_password, password) for usable data.

# REPLACE `def set_password(` (navigator_auth/backends/idp/__init__.py:265)
# occurrences: 1 (verified with grep -Fc)
    def set_password(self, password, token_num=6, iterations=None, salt=None) -> str:
        """Use PBKDF2 for explicit iterations or salt, otherwise the configured writer."""
        # FILL IN: keep the same routing and defaults as set_basic_password (AC8, AC10).
```

**Why**: Preserve login as a keyword and remove obsolete hashing imports. Keep secrets for refresh tokens. Existing subclasses supply plain callables.

### `tests/test_password_recovery.py` (MODIFY)

```python
# REPLACE `assert len(h) == 77` (tests/test_password_recovery.py:51)
# occurrences: 1 (verified with grep -Fc)
        assert len(h) == 97
# Update the adjacent docstring at line 49 to describe default Argon2id output.
```

**Why**: The 77-character expectation describes a historical value. Keep the independent model round-trip and column bound.

### FILL IN checklist

- [ ] Route explicit salt without iterations to 600,000. Pass supplied iterations unchanged and preserve the token length for PBKDF2. Use the configured writer when neither override is present.
- [ ] Distinguish null, unusable and incorrect values without exposing password data (AC9–10).

---

## Acceptance Criteria

- [ ] The helpers accept existing positional and keyword calls. Explicit parameters reproduce legacy PBKDF2 with a PBKDF2 label under both settings.
- [ ] No algorithm assertion remains. Null IdP storage gives InvalidAuth status 412. Other malformed values give InvalidAuth at the IdP and AuthException at the standalone boundary. Wrong candidates return False.
- [ ] The default 97-character value fits User.password and survives a model round trip.

---

## Validation Commands

- `pytest tests/test_password_recovery.py::TestUserPasswordWidth tests/test_password_recovery.py::TestPasswordPolicy -q`
- `pytest tests/test_login_password_backends.py -q`

---

## Test Specification

Check both writers with explicit salt only, explicit iterations only and both positional arguments. Use the login selector fixture’s 1,000-round override as a regression. The dedicated IdP exception matrix belongs to TASK-396.

---

## Agent Instructions

1. Use the FEAT-143 worktree provisioned by `$sdd-start`. Read the spec and confirm dependencies are done in `sdd/tasks/index/argon2id-password-hashing.json`.
2. Recheck imports, signatures and anchors before editing. Refresh any stale contract first. Record the start in the per-spec index.
3. Complete the blueprint, remove all planning markers and run the listed checks. Save logs under `artifacts/logs/`. Compare failures with dev (AC11).
4. Commit only declared implementation targets. Use `parrot sdd task finalize` with completion evidence and the implementation HEAD for the completion note and status move.

---

## Completion Note

Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 282s · Tokens: n/a

Delivered the three declared files. Both validation commands pass, and so do the tests of
`tests/test_password_hashing.py` (26 tests in two runs). Review fixes: none.

Closed as `partial`: the merge-tier check timed out twice at the engine's 60 s pytest runner limit (handles
`02c0c30e:TASK-395:merge`, `merge-2`), with only passes and skips printed before the cut. A green full run is still
pending.

Full check rerun (supersedes `partial`): handle `364d2ae5:full:merge` on HEAD 0eb9467 with the pytest runner limit raised to 600 s: 341 passed, 6 skipped, 0 failed. Verification set to `verified`.
