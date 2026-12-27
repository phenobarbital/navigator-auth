---
type: feature
base_branch: dev
projects: [navigator-auth]
tags: [basic-auth, passwords, argon2id, security, async]
docs:
  policy: required
  pages: [wiki/users/password-hashing.md]
  api_modules: [navigator_auth.libs.passwords]
---

# Feature Specification: Argon2id password hashing alongside PBKDF2

**Feature ID**: FEAT-143
**Date**: 2026-12-27
**Author**: Jesus Lara
**Status**: approved
**Target version**: 1.1.0

---

## 1. Motivation & Business Requirements

### Problem Statement

BasicAuth passwords are stored as PBKDF2-HMAC-SHA256 with 80,000 iterations and a 6-byte salt
(`navigator_auth/handlers/users/passwd.py:12`). OWASP recommends 600,000 iterations for that algorithm, and PBKDF2
costs a GPU no memory, so weak passwords are cheap to recover if the users table leaks.

The hash is also computed inside the event loop (`navigator_auth/backends/basic.py:205`): each password check stops
every other request of the process. Measured on a Xeon E-2276M: 29 ms today, 221 ms with 600,000 PBKDF2
iterations, 48 ms with Argon2id at 46 MiB.

Only one algorithm can be read at a time: both checks `assert` the configured name
(`navigator_auth/backends/idp/__init__.py:256`, `navigator_auth/handlers/users/passwd.py:35`).

### Goals

- **G1** — Every newly written password is hashed with Argon2id: 46 MiB (47104 KiB), 1 iteration, 1 lane, 16-byte
  random salt, 32-byte output. This covers the first password of a new user, password change, administrator reset,
  self-service recovery and invitations.
- **G2** — Stored `pbkdf2_sha256` hashes keep working. The stored prefix selects the algorithm.
- **G3** — A correct login with a PBKDF2 hash replaces it with an Argon2id hash, with no action by the user.
- **G4** — No password hash is computed or verified on the event loop; at most 4 run at once per process.
- **G5** — `AUTH_PWD_ALGORITHM` selects the algorithm for new hashes and defaults to `argon2id`, so a rolling
  deployment can first ship the reader and enable Argon2id afterwards.
- **G6** — When `pbkdf2_sha256` is selected, new hashes use 600,000 iterations instead of 80,000.

### Non-Goals (explicitly out of scope)

- Forcing a reset on users who never log in again. Their PBKDF2 hashes stay valid.
- Hashing API keys, OAuth2 client secrets, backup codes or e-mail codes with Argon2id.
- Rejecting leaked or common passwords.
- Equalising the response time of unknown and known usernames. That difference exists today.
- The Django backend, which does not use these functions.
- Deferred: rehashing 80,000-iteration PBKDF2 hashes to 600,000 while `pbkdf2_sha256` is selected — a deployment that
  must stay on PBKDF2, for example for FIPS. None requires it today.
- Deferred: settings for the Argon2id memory, iterations or lanes — a deployment that cannot afford 46 MiB per check.
- Deferred: rehashing Argon2id hashes whose parameters are below the current ones — the first change of parameters.
- Deferred: a setting for the concurrency limit — measurements showing that 4 is wrong for a deployment.

---

## Governing Decisions

---

## 2. Architectural Design

### Overview

One new module, `navigator_auth/libs/passwords.py`, owns password hashing. It writes the configured algorithm,
verifies by the stored prefix, and runs the work in a thread. The two copies of the PBKDF2 code (the identity
provider and `handlers/users/passwd.py`) become thin delegates with their current names and signatures.

Stored formats:

| Algorithm | Format | Length |
|---|---|---|
| PBKDF2 (legacy, up to 1.0.0) | `pbkdf2_sha256$80000$<salt>$<base64>` | 77 |
| PBKDF2 (when selected) | `pbkdf2_sha256$600000$<salt>$<base64>` | 78 |
| Argon2id | `$argon2id$v=19$m=47104,t=1,p=1$<salt>$<hash>` (PHC string) | 97 |

Both fit `auth.users.password` (`max=255`, `navigator_auth/models.py:52`) and the example user models
(`max=128`, `resources/user.py:54`). There is no database migration.

**Upgrade on login.** After a correct password and **before** the second-factor gate, the identity provider hashes the
password again and stores it with a conditional update (`WHERE user_id = $1 AND password = $2`). When the row was
updated, the user object of this request receives the new hash. The order matters: `SecondFactorGate.decide` compares
the hash of that object with the stored one (`navigator_auth/mfa/login.py:119`) and refuses the login when they
differ. An upgrade failure is logged and never fails the login.

An upgrade is not a password change. It does not revoke sessions, bump the security generation or remove trusted
devices, so it does not use `security_transition`.

### Component Diagram
```
BasicAuth.validate_user ───────────┐
IdentityProvider                   ├─→ run_password_work ─→ thread ─→ verify_password
  .authenticate_credentials ───────┘          │
        │                                     └─→ hash_password
        └─→ IdentityProvider.upgrade_password_hash ─→ UPDATE auth.users
password_change / password_reset / recovery / invitation ─→ run_password_work
MFA management (_fresh_password_ok) ─→ run_password_work
```

### Integration Points

| Existing Component | Integration Type | Notes |
|---|---|---|
| `IdentityProvider.check_password` / `set_password` | delegates | Same signatures and exceptions |
| `set_basic_password` / `check_password` | delegates | Same import path |
| `BasicAuth.validate_user` | modifies | Off-loop check, then upgrade |
| `IdentityProvider.authenticate_credentials` | modifies | OAuth2 login form; same treatment |
| `UserSession`, `PasswordRecoveryHandler`, invitation handler | modifies | Off-loop hashing and policy check |
| `navigator_auth/handlers/mfa.py` | modifies | `_fresh_password_ok` becomes async |

### Data Models

None. The hash stays a string in `auth.users.password`.

### New Public Interfaces

See Module 1.

---

## 3. Module Breakdown

#### Necessity Ladder

| Module | Rung | Reuses (evidence) | Serves | New code | Est. LOC |
|---|---|---|---|---|---|
| M1: Password hashing library | R7 | `Argon2id` — `pyproject.toml:60`; `hashlib.pbkdf2_hmac`, `asyncio.to_thread`. Nothing covers dispatch by prefix: Does NOT Exist `navigator_auth.libs.passwords` (query: `git grep -niE "argon2" -- navigator_auth`) | G1, G2, G4, G5 | 1 file, 5 functions | ~85 |
| M2: Delegates and upgrade on login | R7 | `IdentityProvider.check_password` — verified: `navigator_auth/backends/idp/__init__.py:244`. Nothing rewrites a hash: Does NOT Exist `IdentityProvider.upgrade_password_hash` (query: `git grep -niE "rehash" -- navigator_auth/backends navigator_auth/handlers`) | G2, G3, G4 | 1 method, delegates | ~45 |
| M3: Password writers off the loop | R6 | `set_basic_password` — verified: `navigator_auth/handlers/users/passwd.py:12` | G1, G4 | call sites only | ~12 |
| M4: MFA management check off the loop | R6 | `_fresh_password_ok` — verified: `navigator_auth/handlers/mfa.py:181` | G4 | call sites only | ~6 |

Totals: 4 modules — reuse 0 · stdlib/platform 0 · dependency 0 · single change 2 · new 2 · deferred 4 · est. new LOC 148

#### Delegation-eligible modules

| Module | Eligible? | Decided patterns / exact contracts | Why not (if no) |
|---|---|---|---|
| M1: Password hashing library | yes | Signatures, constants, formats and errors below | — |
| M2: Delegates and upgrade on login | no | — | Order against the MFA gate and error isolation need review |
| M3: Password writers off the loop | yes | One-line changes at the listed anchors | — |
| M4: MFA management check off the loop | yes | One signature and three awaits | — |

### Module 1: Password hashing library
- **Path**: `navigator_auth/libs/passwords.py`, `navigator_auth/conf.py`, `pyproject.toml`
- **Responsibility**: Hash, verify, decide whether a hash is legacy, and run that work in a thread.
- **Depends on**: —
- **Interface Skeleton**:
  ```python
  # navigator_auth/libs/passwords.py  (new)
  ARGON2ID = "argon2id"
  PBKDF2_SHA256 = "pbkdf2_sha256"

  def hash_pbkdf2(password: str, token_num: int = 6, iterations: int = 600000, salt: str | None = None) -> str:
      """Return a ``pbkdf2_sha256$iterations$salt$hash`` string."""

  def hash_password(password: str) -> str:
      """Return ``password`` hashed with AUTH_PWD_ALGORITHM and a fresh random salt."""

  def verify_password(stored: str, password: str) -> bool:
      """Return whether ``password`` matches ``stored``, choosing the algorithm from its prefix.

      An empty password never matches. The comparison is constant time.

      Raises:
          AuthException: The stored value is malformed or its algorithm is unknown. The message
              never contains the stored value or the password.
      """

  def needs_rehash(stored: str) -> bool:
      """Return True when ``stored`` is PBKDF2 and AUTH_PWD_ALGORITHM is Argon2id."""

  async def run_password_work(func: Callable[..., T], *args: Any, **kwargs: Any) -> T:
      """Run a hashing function in a thread, at most 4 at a time per process.

      The implementation carries
      ``# shortcut: a cancelled request frees its slot before its thread ends, move to a dedicated executor if
      memory exceeds the bound``.
      """

  # navigator_auth/conf.py  (modifies navigator_auth/conf.py:389)
  # AUTH_PWD_ALGORITHM defaults to "argon2id"; any value other than "argon2id" or "pbkdf2_sha256"
  # raises ConfigError at import.
  ```

### Module 2: Delegates and upgrade on login
- **Path**: `navigator_auth/backends/idp/__init__.py`, `navigator_auth/backends/basic.py`,
  `navigator_auth/handlers/users/passwd.py`
- **Responsibility**: Remove the duplicated PBKDF2 code and upgrade legacy hashes after a correct login.
- **Depends on**: Module 1
- **Interface Skeleton**:
  ```python
  # navigator_auth/backends/idp/__init__.py
  class IdentityProvider:  # verified: navigator_auth/backends/idp/__init__.py:54
      def check_password(self, current_password, password, login: str = None):  # verified: idp/__init__.py:244
          """Verify a password with ``verify_password``.

          Raises:
              InvalidAuth: Status 412 when no password is stored; otherwise when the stored value is unusable.
          """

      def set_password(self, password, token_num=6, iterations=None, salt=None):  # verified: idp/__init__.py:265
          """Hash with the configured algorithm, or with PBKDF2 when iterations or salt are given.

          A salt without iterations uses 600,000.
          """

      async def upgrade_password_hash(self, user: Identity, stored: str, password: str) -> None:
          """Replace a legacy hash after a correct password. Never raises, except on cancellation.

          Does nothing unless ``needs_rehash(stored)``. Updates the row only while it still holds ``stored``,
          with fetchval ... RETURNING, and sets the new hash on ``user`` only when the row was updated.
          Failures are logged with the exception type name, without hash, password or SQL text.
          """

  # navigator_auth/handlers/users/passwd.py
  def set_basic_password(password, token_num=6, iterations=None, salt=None):  # verified: passwd.py:12
      """Same contract as IdentityProvider.set_password."""

  def check_password(current_password, password):  # verified: passwd.py:28
      """Same contract as verify_password."""
  ```

### Module 3: Password writers off the loop
- **Path**: `navigator_auth/handlers/users/session.py`, `navigator_auth/handlers/recovery/handler.py`,
  `navigator_auth/invitations/handler.py`
- **Responsibility**: Await `run_password_work` for every hash, verification and `PasswordPolicy.validate` call
  (it verifies the current hash). In `password_change` the verification moves out of the `async with` block, so no
  pooled connection is held while a hash waits for a slot.
- **Depends on**: Module 1, Module 2
- **Interface Skeleton**: no new or changed public symbol.

### Module 4: MFA management check off the loop
- **Path**: `navigator_auth/handlers/mfa.py`
- **Responsibility**: Make the fresh-password check async and await it at its three call sites.
- **Depends on**: Module 1, Module 2
- **Interface Skeleton**:
  ```python
  # navigator_auth/handlers/mfa.py  (modifies navigator_auth/handlers/mfa.py:181)
  @staticmethod
  async def _fresh_password_ok(services: Any, record: Any, password: Optional[str]) -> bool:
      """Check the password supplied in this request against the stored hash, off the event loop."""
  ```

---

## 4. Test Specification

### Unit Tests

New file `tests/test_password_hashing.py`.

| Test | Module | Description |
|---|---|---|
| `test_argon2id_format_and_roundtrip` | M1 | Prefix, parameters, 97 characters, right and wrong password |
| `test_pbkdf2_fixed_vector_verifies` | M1 | A literal hash created by 1.0.0 still verifies |
| `test_unusable_stored_values_raise` | M1 | Unknown prefix, truncated PHC and empty string raise `AuthException` without echoing the value |
| `test_empty_password_never_matches` | M1 | Both algorithms |
| `test_algorithm_setting` | M1 | The default is `argon2id`; `pbkdf2_sha256` writes 600,000 iterations and disables the upgrade; an unknown value raises `ConfigError` |
| `test_work_runs_off_loop_and_bounded` | M1 | The loop keeps ticking; never more than 4 at once |
| `test_login_upgrades_legacy_hash` | M2 | Row and user object both hold the new hash |
| `test_upgrade_skipped` | M2 | Wrong password, Argon2id hash, and PBKDF2 configured |
| `test_upgrade_lost_race_keeps_row` | M2 | The password changed meanwhile: the new value survives |
| `test_upgrade_failure_does_not_fail_login` | M2 | Database error: login succeeds and the log has no secret |
| `test_idp_check_password_errors` | M2 | No stored hash is 412; an unknown algorithm is `InvalidAuth` |

### Integration Tests

| Test | Description |
|---|---|
| `test_mfa_login_with_legacy_hash` | With MFA on, a PBKDF2 user logs in on the first try and keeps trusted devices |
| `test_oauth2_form_upgrades_legacy_hash` | The OAuth2 login form upgrades too |
| `test_password_writers_store_argon2id` | Change, reset, recovery and invitation store an Argon2id hash |

### Validation Contract

tests:
- tests/test_password_hashing.py
- tests/test_basic_auth.py
- tests/test_login_attempts.py
- tests/test_login_password_backends.py
- tests/test_password_recovery.py
- tests/test_invitations.py
- tests/test_auth_crud_write_envelope.py
- tests/test_mfa_basic_auth_hook.py
- tests/test_mfa_auth_login_integration.py
- tests/test_mfa_review_fixes_management.py
markers: none

### Test Data / Fixtures

A literal PBKDF2 hash of a synthetic password, generated with the 1.0.0 code. `tests/test_password_recovery.py:51`
asserts a length of 77 for a new hash and must change to 97.

---

## 5. Acceptance Criteria

- [ ] **AC1** — Password change, reset, recovery and invitation store `$argon2id$v=19$m=47104,t=1,p=1$…` with a
      16-byte salt.
- [ ] **AC2** — A user with a PBKDF2 hash logs in with the same password, through BasicAuth and the OAuth2 form.
- [ ] **AC3** — After that login the row holds an Argon2id hash; a second login does not write to the row.
- [ ] **AC4** — With `AUTH_BASIC_2FA_ENABLED`, that first login does not fail with `credentials_changed`, and trusted
      devices, sessions and the security generation do not change.
- [ ] **AC5** — An upgrade never overwrites a password changed at the same time, and its failure never fails a login.
- [ ] **AC6** — No code in `navigator_auth` calls a hashing or verification function on the event loop.
- [ ] **AC7** — At most 4 hashes run at once per process.
- [ ] **AC8** — `AUTH_PWD_ALGORITHM=pbkdf2_sha256` writes PBKDF2 with 600,000 iterations, still reads both formats
      (including 80,000-iteration hashes) and upgrades nothing. Unset, it means `argon2id`.
- [ ] **AC9** — No `assert` decides an authentication result, and no log or error carries a password or a hash.
- [ ] **AC10** — `set_basic_password`, `check_password`, `IdentityProvider.set_password` and `.check_password` keep
      their import paths and accept today's arguments.
- [ ] **AC11** — The Validation Contract passes, apart from failures already present on `dev`.
- [ ] **AC12** — `wiki/users/password-hashing.md`, `docs/upgrade-1.0/variables.md` and the changelog are updated.
- [ ] **AC13** — No public symbol, file or dependency beyond §3, §6 and §7.

---

## 6. Codebase Contract

### Verified Imports
```python
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id  # verified: run against cryptography 50.0.2
from cryptography.exceptions import InvalidKey  # raised for a wrong password AND for a malformed PHC string
from navigator_auth.handlers.users.passwd import check_password, set_basic_password  # verified: navigator_auth/invitations/handler.py:26
from navigator_auth.exceptions import AuthException, ConfigError, InvalidAuth  # verified: navigator_auth/backends/idp/__init__.py:35
from navigator_auth.conf import AUTH_DB_SCHEMA, AUTH_USERS_TABLE  # verified: navigator_auth/conf.py:34
```

### Existing Class Signatures
```python
# cryptography
Argon2id(*, salt: bytes, length: int, iterations: int, lanes: int, memory_cost: int)  # memory_cost in KiB
Argon2id.derive_phc_encoded(key_material: bytes) -> str
Argon2id.verify_phc_encoded(key_material: bytes, phc: str) -> None  # static; raises InvalidKey

# navigator_auth/handlers/users/passwd.py
def set_basic_password(password: str, token_num: int = 6, iterations: int = 80000, salt: str = None)  # line 12
def check_password(current_password, password)  # line 28

# navigator_auth/backends/idp/__init__.py
class IdentityProvider:  # line 54
    async def get_user(self, login: str) -> Identity  # line 177
    async def authenticate_credentials(self, login: str = None, password: str = None)  # line 218
    def check_password(self, current_password, password, login: str = None)  # line 244
    def set_password(self, password: str, token_num: int = 6, iterations: int = 80000, salt: str = None)  # line 265

# navigator_auth/backends/basic.py
class BasicAuth(BaseAuthBackend):  # line 63
    async def validate_user(self, login: str = None, password: str = None)  # line 186

# navigator_auth/handlers/recovery/policy.py
class PasswordPolicy:  # line 16
    def validate(self, password: str, current_hash: str = None) -> list[PolicyViolation]  # line 35; catches AuthException
```

### Integration Points

| New Component | Connects To | Via | Verified At |
|---|---|---|---|
| `upgrade_password_hash` | `BasicAuth.validate_user` | await after a correct check | `navigator_auth/backends/basic.py:205` |
| `upgrade_password_hash` | `authenticate_credentials` | await after a correct check | `navigator_auth/backends/idp/__init__.py:233` |
| `upgrade_password_hash` | `self.app["authdb"].acquire()` | pooled connection | `navigator_auth/backends/idp/__init__.py:191` |
| upgraded user object | `SecondFactorGate.decide` | hash comparison | `navigator_auth/mfa/login.py:119` |
| stored hash | `MfaSecurity.context_digest` | `"pwd"` field | `navigator_auth/mfa/security.py:313` |

### Does NOT Exist (Anti-Hallucination)
- ~~`navigator_auth.libs.passwords`~~ — created by Module 1
- ~~`IdentityProvider.upgrade_password_hash`~~ — created by Module 2; nothing rehashes a password today
- ~~`argon2` / `argon2-cffi` / `passlib`~~ — not installed; do not import or add them
- ~~`BasicAuth.check_password`~~ — the method is `_check_password` (`basic.py:507`), an outcome reporter, not a hasher

### Edit Sites (Blueprint Anchors)

Verified against: `5806d6c`

| File | Action | Verbatim anchor line | Verified at | Occurrences |
|---|---|---|---|---|
| `navigator_auth/libs/passwords.py` | CREATE | — | — | — |
| `navigator_auth/conf.py` | MODIFY | `AUTH_PWD_ALGORITHM = config.get("AUTH_PWD_ALGORITHM", fallback="pbkdf2_sha256")` | `conf.py:389` | 1 |
| `pyproject.toml` | MODIFY | `"cryptography>=41.0",` | `pyproject.toml:60` | 1 |
| `navigator_auth/handlers/users/passwd.py` | MODIFY | `def set_basic_password(` | `passwd.py:12` | 1 |
| `navigator_auth/handlers/users/passwd.py` | MODIFY | `def check_password(current_password, password):` | `passwd.py:28` | 1 |
| `navigator_auth/backends/idp/__init__.py` | MODIFY | `if self.check_password(pwd, password, login=login):` | `idp/__init__.py:233` | 1 |
| `navigator_auth/backends/idp/__init__.py` | MODIFY | `def check_password(self, current_password, password, login: str = None):` | `idp/__init__.py:244` | 1 |
| `navigator_auth/backends/idp/__init__.py` | MODIFY | `def set_password(` | `idp/__init__.py:265` | 1 |
| `navigator_auth/backends/basic.py` | MODIFY | `if self._idp.check_password(pwd, password, login=login):` | `basic.py:205` | 1 |
| `navigator_auth/handlers/users/session.py` | MODIFY | `if not check_password(user.password, old_password):` | `session.py:148` | 1 |
| `navigator_auth/handlers/users/session.py` | MODIFY | `new_hash = set_basic_password(new_password)` — first after `captured = user.password` in `password_change`, second after `else:` in `password_reset` | `session.py:152`, `session.py:223` | 2 |
| `navigator_auth/handlers/recovery/handler.py` | MODIFY | `violations = self._policy.validate(password, current_hash=captured_hash)` | `handler.py:319` | 1 |
| `navigator_auth/handlers/recovery/handler.py` | MODIFY | `new_hash = set_basic_password(password)` | `handler.py:325` | 1 |
| `navigator_auth/invitations/handler.py` | MODIFY | `violations = self._validate(password, confirm_password, captured_hash)` | `handler.py:122` | 1 |
| `navigator_auth/invitations/handler.py` | MODIFY | `new_hash = set_basic_password(password)` | `handler.py:126` | 1 |
| `navigator_auth/handlers/mfa.py` | MODIFY | `def _fresh_password_ok(services: Any, record: Any, password: Optional[str]) -> bool:` | `mfa.py:181` | 1 |
| `navigator_auth/handlers/mfa.py` | MODIFY | `if not self._fresh_password_ok(services, record, body.get("password")):` — change all three | `mfa.py:269`, `mfa.py:365`, `mfa.py:428` | 3 |

---

## 7. Implementation Notes & Constraints

### Patterns to Follow
- `navigator_auth/libs` must not import from `backends` or `handlers`; both import the new module.
- Write with `conn.fetchval("UPDATE … RETURNING user_id", …)`: asyncdb `conn.execute()` does not raise on database
  errors.
- Bind the user id, old hash and new hash as parameters. Only the schema and table names from `conf` are formatted
  into the SQL, as in `navigator_auth/handlers/users/session.py:26`.
- Pass `self._idp.check_password` to `run_password_work` instead of making it async: tests and subclasses replace it
  with a plain function.

### Known Risks / Gotchas
- **Rolling deployment and rollback.** Versions up to 1.0.0 cannot read Argon2id and refuse those users. Deploy to
  every node with `AUTH_PWD_ALGORITHM=pbkdf2_sha256`, then switch to `argon2id`. After the switch, a rollback below
  1.1.0 locks out upgraded users until they reset their password. The changelog and wiki page must say so.
- **An existing `AUTH_PWD_ALGORITHM=pbkdf2_sha256`** in an environment keeps PBKDF2 for new passwords.
- **PBKDF2 at 600,000 iterations** takes about 221 ms, against 29 ms at 80,000. During the first rollout step, nodes
  still on 1.0.0 can verify those hashes but do it on their event loop, so keep that step short.
- **Pending MFA challenges.** The challenge digest contains the hash. If a user has a challenge open on one device and
  logs in on another, the upgrade makes the first one `stale_challenge`. It happens at most once per user and is
  solved by logging in again.
- **Memory.** Up to 4 × 46 MiB = 184 MiB per process while hashing. Size containers for it.
- **`InvalidKey` has two meanings** in `verify_phc_encoded`: wrong password and malformed string. Check the shape of
  the stored value first, so a corrupt row raises `AuthException` instead of looking like a wrong password.
- **OpenSSL.** `Argon2id` needs OpenSSL 3.2 or later. The `cryptography` wheels include it; a build against an older
  system library raises `UnsupportedAlgorithm`.
- **FIPS.** Argon2id is not a FIPS-approved algorithm. No deployment requires FIPS today; one that does would
  keep `pbkdf2_sha256`.

### External Dependencies

| Package | Version | Reason |
|---|---|---|
| `cryptography` | `>=45.0` (now `>=41.0`) | `Argon2id` was added in 44.0; its PHC helpers in 45.0 |

### Known Shortcuts

| Module | Shortcut | Limit | Upgrade when |
|---|---|---|---|
| M1 | `asyncio.to_thread` behind a semaphore | A cancelled request frees its slot before its thread ends, so the bound can be exceeded briefly | Memory exceeds the bound under many disconnects; use a dedicated 4-thread executor |
| M2 | A login that loses the upgrade race keeps the old hash in memory | With MFA on, two simultaneous first logins can refuse one with `credentials_changed` | Users report it |

---

## 8. Open Questions

- [x] Which algorithm and memory cost for new hashes? — *Resolved by the user*: Argon2id with 46 MiB, cooperating with
      PBKDF2.
- [x] Which writers use Argon2id? — *Resolved by the user*: new users and password resets.
- [x] How is the event loop protected? — *Resolved by the user*: move the work to a thread with `asyncio.to_thread`.
- [x] Does any deployment require FIPS? — *Resolved by the user*: no. PBKDF2 still moves to 600,000 iterations for new
      hashes when it is selected.
- [x] Which algorithm does 1.1.0 write by default? — *Resolved by the user*: Argon2id. The two-step rollout and the
      rollback limit are documented instead of delaying the change by one release.

---

## 9. Design Research Cross-Check

Status: skipped (no accepted exploration document)

| # | Suggestion (kind) | Disposition | Reason | Landed in |
|---|---|---|---|---|

---

## 10. Documentation

- **Policy**: `required`
- **Pages**:
  - `wiki/users/password-hashing.md` — create: formats, `AUTH_PWD_ALGORITHM`, two-step rollout, rollback limits,
    memory sizing and the upgrade on login.
- **API modules** (informational — docstring completeness expectation):
  - `navigator_auth.libs.passwords`

---

## Worktree Strategy

- **Isolation**: one feature worktree for the spec; the `sdd-coder` engine gives each task its own sub-worktree.
- **Module dependency graph**: M2 → M1 (imports `verify_password`, `hash_password`, `needs_rehash`,
  `run_password_work`). M3 → M1, M2 (awaits `run_password_work` over the delegates of `passwd.py`). M4 → M1, M2
  (awaits `run_password_work` over `IdentityProvider.check_password`). M3 and M4 have no edge between them.
- **Shared files**: `tests/test_password_hashing.py` (M1, M2).
- **Exclusive resources**: M1 raises the `cryptography` minimum in `pyproject.toml`. The installed 50.0.2 already
  satisfies it, so no environment change is needed.
- **Cross-feature dependencies**: none.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-12-27 | Jesus Lara | Initial draft |
| 0.2 | 2026-12-27 | Jesus Lara | Open questions resolved: Argon2id by default, PBKDF2 at 600,000 iterations when selected |
| 0.3 | 2026-12-28 | Jesus Lara | Post-review fixes: a dedicated 4-thread executor replaces `asyncio.to_thread` behind a semaphore (removes the M1 known shortcut); `hash_with_overrides` is shared by both password helpers |
