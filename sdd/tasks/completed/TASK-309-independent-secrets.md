# TASK-309: Independent consumer secrets and v2 settings

**Feature**: FEAT-134 — TrocToken v2 — AES-256-GCM and mandatory key replacement
**Spec**: `sdd/specs/troctoken-v2.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 1, consumer half. Today `AUTH_TOKEN_SECRET` silently falls back to `PARTNER_KEY`, and the
device API-key cipher uses that same value, so one leaked TrocToken key also signs partner JWTs and device keys.
This task separates the three secrets and declares the v2 settings. TASK-310 builds the key ring on top of them.

---

## Scope

**Ladder**: R7 · reuses settings `navigator_auth/conf.py:405` · est. ~120 LOC for all of M1 (about 45 here)

- Remove the `PARTNER_KEY` fallback of `AUTH_TOKEN_SECRET`; add `AUTH_DEVICE_API_KEY`, `TROCTOKEN_KEYRING` and `TROCTOKEN_ISSUE_BUDGET`; make `TROCTOKEN_MAX_AGE` default to 300.
- Add the package-private helper `_independent_secret` and use it in `APIKeyAuth.on_startup`, `UserDevices.__post_init__`, `TokenAuth.on_startup` and `PartnerKeyHandler._get_token`.
- Drop the `AUTH_TOKEN_SECRET (PARTNER_KEY)` label from `configured_hmac_keys`.
- Update the three existing tests that pin the old defaults, and add the configuration-matrix tests.

**NOT in scope**: `TrocKeyRing` (TASK-310). Deleting `CYPHER_TYPE`, `TROCTOKEN_REQUIRE_JTI` and `TROCTOKEN_REDIRECT_URI` (TASK-316, once nothing imports them). `docs/settings.rst` and `CHANGELOG.md` (not declared by the spec).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/conf.py` | MODIFY | New settings, no fallback, 300 s default |
| `navigator_auth/libs/hmac_keys.py` | MODIFY | `_independent_secret`; plain label |
| `navigator_auth/backends/api.py` | MODIFY | Device secret at startup |
| `navigator_auth/models.py` | MODIFY | Device secret for new API keys |
| `navigator_auth/backends/token.py` | MODIFY | Require the JWT secret at startup |
| `navigator_auth/handlers/partners.py` | MODIFY | Check the secret before signing |
| `tests/test_hmac_key_strength.py` | MODIFY | Label test and secret matrix |
| `tests/test_troctoken_iat.py` | MODIFY | Default max age is 300 |
| `tests/unit/middlewares/test_strategies.py` | MODIFY | Legacy default-age case uses 300 s |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `30d8575` (dev). Use these names verbatim; verify anything not listed before using it.
> Line numbers in files an earlier task edits will have moved: locate the anchor by its text.

### Verified Imports
```python
from .. import conf                                   # verified: navigator_auth/libs/hmac_keys.py:14
from ..exceptions import ConfigError                  # verified: navigator_auth/exceptions.py:45
from ..libs.cipher import Cipher                      # verified: navigator_auth/backends/api.py:12
from .libs.cipher import Cipher                       # verified: navigator_auth/models.py:14
```

### Existing Signatures to Use
```python
# navigator_auth/libs/hmac_keys.py
def configured_hmac_keys() -> dict[str, str | bytes | None]:  # line 20
# navigator_auth/backends/api.py
async def on_startup(self, app: web.Application):  # line 47, builds self.cipher
# navigator_auth/models.py
def __post_init__(self) -> None:  # UserDevices, line 157
# navigator_auth/backends/token.py
async def on_startup(self, app: web.Application):  # line 62, empty today
#   jwt.decode(token, AUTH_TOKEN_SECRET, ...) at lines 105 and 205
# navigator_auth/handlers/partners.py
async def _get_token(self, value, column, data):  # line 59
# navigator_auth/exceptions.py
class ConfigError(AuthException):
    def __init__(self, message: str = None, status=500): ...  # line 45
# navigator_auth/auth.py:212 — auth_startup re-raises any backend on_startup error and reads err.message
```

### Does NOT Exist
- ~~`conf.AUTH_DEVICE_API_KEY`~~, ~~`conf.TROCTOKEN_KEYRING`~~, ~~`conf.TROCTOKEN_ISSUE_BUDGET`~~ — created here
- ~~a public secret-validation helper~~ — keep `_independent_secret` private; the spec allows no new public symbol here
- ~~an `issue` or `encrypt` method on `Cipher`~~ — only `encode` and `decode`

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
      "path": "navigator_auth/libs/hmac_keys.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/api.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/models.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/token.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/handlers/partners.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_hmac_key_strength.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_troctoken_iat.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/unit/middlewares/test_strategies.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/libs/hmac_keys.py#configured_hmac_keys",
    "sym:navigator_auth/backends/api.py#APIKeyAuth.on_startup",
    "sym:navigator_auth/models.py#UserDevices.__post_init__",
    "sym:navigator_auth/backends/token.py#TokenAuth.on_startup",
    "sym:navigator_auth/handlers/partners.py#PartnerKeyHandler._get_token"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Error text names the setting only. Never include a value, a length of a rejected secret, or an underlying exception text.
- Read `conf` attributes at call time (`conf.X`), not through `from ..conf import X`, so tests and restarts see the current value.
- Raise `ConfigError`, not another type: `auth_startup` reads `err.message`.
- An app that does not enable the affected backend must still import and start without the secret.
- `PARTNER_KEY` stays readable only so that a new secret equal to it can be refused. It authorizes nothing.

---

## Implementation Blueprint

> Write each block to its declared path nearly verbatim, then complete every `# FILL IN:` marker.
> Never change a signature, class name or file path fixed here.

### Steps (in order)
1. Edit `conf.py` — *why*: every other edit reads these names.
2. Add `_independent_secret` to `hmac_keys.py` — *why*: four consumers need the same check, and that module already owns secret checks.
3. Switch the four consumers — *why*: each one must fail alone, only when it is used.
4. Update the pinned tests, then add the matrix — *why*: the contract tests must stay green after every merge.

### `navigator_auth/conf.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'PARTNER_KEY = config.get("PARTNER_KEY")' navigator_auth/conf.py)
# REPLACE this line and the comment above it `PARTNER_KEY = config.get("PARTNER_KEY")` (verified: navigator_auth/conf.py:405)
# Retired TrocToken v1 secret. It authorizes nothing: it is read only so that a
# new secret equal to it can be refused.
PARTNER_KEY = config.get("PARTNER_KEY")

# occurrences: 1 (verified: grep -Fc 'TROCTOKEN_MAX_AGE = config.getint("TROCTOKEN_MAX_AGE", fallback=2592000)' navigator_auth/conf.py)
# REPLACE this line and its two comment lines `TROCTOKEN_MAX_AGE = config.getint("TROCTOKEN_MAX_AGE", fallback=2592000)` (verified: navigator_auth/conf.py:410)
# Lifetime, in seconds, of a TrocToken v2: 1 to 300. A larger value fails startup.
TROCTOKEN_MAX_AGE = config.getint("TROCTOKEN_MAX_AGE", fallback=300)
# TrocToken v2 key ring: a secret JSON document injected by the secret manager.
TROCTOKEN_KEYRING = config.get("TROCTOKEN_KEYRING")
# Encryptions this process may perform; a fresh allocation for every start.
TROCTOKEN_ISSUE_BUDGET = config.get("TROCTOKEN_ISSUE_BUDGET")

# occurrences: 1 (verified: grep -Fc 'AUTH_TOKEN_SECRET = config.get("AUTH_TOKEN_SECRET", fallback=PARTNER_KEY)' navigator_auth/conf.py)
# REPLACE `AUTH_TOKEN_SECRET = config.get("AUTH_TOKEN_SECRET", fallback=PARTNER_KEY)` (verified: navigator_auth/conf.py:423)
# Signs partner JWTs. No fallback: its consumers fail closed when it is missing.
AUTH_TOKEN_SECRET = config.get("AUTH_TOKEN_SECRET")
# Encrypts device API keys: exactly 32 ASCII bytes, shared with no other setting.
AUTH_DEVICE_API_KEY = config.get("AUTH_DEVICE_API_KEY")
```
**Why**: The fallback is what turned one leaked key into three. `CYPHER_TYPE`, `TROCTOKEN_REDIRECT_URI` and `TROCTOKEN_REQUIRE_JTI` stay for now because modules changed later still import them.

### `navigator_auth/libs/hmac_keys.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'token_secret = conf.AUTH_TOKEN_SECRET' navigator_auth/libs/hmac_keys.py)
# REPLACE from this line through "keys[token_label] = token_secret" with `token_secret = conf.AUTH_TOKEN_SECRET` (verified: navigator_auth/libs/hmac_keys.py:31)
    keys["AUTH_TOKEN_SECRET"] = conf.AUTH_TOKEN_SECRET

# occurrences: 1 (verified: grep -Fc 'def short_hmac_keys(keys: Mapping[str, str | bytes | None]) -> list[tuple[str, int]]:' navigator_auth/libs/hmac_keys.py)
# INSERT ABOVE `def short_hmac_keys(keys: Mapping[str, str | bytes | None]) -> list[tuple[str, int]]:` (verified: navigator_auth/libs/hmac_keys.py:44)
#: Settings that must never share a value with a consumer secret.
_SECRET_SETTINGS = ("SECRET_KEY", "AUTH_TOKEN_SECRET", "AUTH_DEVICE_API_KEY", "AUTH_RECOVERY_SECRET", "PARTNER_KEY")


def _secret_bytes(value: str | bytes | None) -> bytes:
    """Return a configured secret as bytes, empty when unset."""
    if not value:
        return b""
    return value.encode("utf-8") if isinstance(value, str) else bytes(value)


def _independent_secret(name: str) -> str:
    """Return the ``conf`` secret *name*, required and shared with no other setting.

    Args:
        name: "AUTH_TOKEN_SECRET" or "AUTH_DEVICE_API_KEY".

    Raises:
        ConfigError: The secret is missing, malformed or equal to another one. The
            message names settings only.
    """
    secret = _secret_bytes(getattr(conf, name))
    if not secret:
        raise ConfigError(f"{name} is not configured")
    # FILL IN: AUTH_DEVICE_API_KEY must be exactly 32 ASCII bytes — bounded by spec §2 Provisioning
    for other in _SECRET_SETTINGS:
        if other != name and hmac.compare_digest(secret, _secret_bytes(getattr(conf, other))):
            raise ConfigError(f"{name} must not share its value with {other}")
    return secret.decode("utf-8")
```
**Why**: One helper keeps the four consumers identical. Add `import hmac` and `from ..exceptions import ConfigError` at the top. Update the `configured_hmac_keys` docstring, which still describes the fallback label.

### `navigator_auth/backends/api.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'self.cipher = Cipher(AUTH_TOKEN_SECRET, type="AES")' navigator_auth/backends/api.py)
# REPLACE `self.cipher = Cipher(AUTH_TOKEN_SECRET, type="AES")` (verified: navigator_auth/backends/api.py:49)
        self.cipher = Cipher(_independent_secret("AUTH_DEVICE_API_KEY"), type="AES")
# Also: import _independent_secret from ..libs.hmac_keys and drop the AUTH_TOKEN_SECRET import (line 18).
```
**Why**: A missing or shared device secret stops `APIKeyAuth` at startup instead of accepting keys made with the old value.

### `navigator_auth/models.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'cipher = Cipher(AUTH_TOKEN_SECRET, type="AES")' navigator_auth/models.py)
# REPLACE `cipher = Cipher(AUTH_TOKEN_SECRET, type="AES")` (verified: navigator_auth/models.py:176)
            cipher = Cipher(_independent_secret("AUTH_DEVICE_API_KEY"), type="AES")
# Also: import _independent_secret from .libs.hmac_keys and drop the AUTH_TOKEN_SECRET import (line 23).
```
**Why**: Runs only when a new key is generated, so loading stored devices needs no secret.

### `navigator_auth/backends/token.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'async def on_startup(self, app: web.Application):' navigator_auth/backends/token.py)
# REPLACE the docstring-only body of `async def on_startup(self, app: web.Application):` (verified: navigator_auth/backends/token.py:62)
    async def on_startup(self, app: web.Application):
        """Require an explicit independent partner JWT secret.

        Raises:
            ConfigError: ``AUTH_TOKEN_SECRET`` is missing or shared.
        """
        _independent_secret("AUTH_TOKEN_SECRET")
```
**Why**: The two `jwt.decode` calls keep using the imported constant; startup guarantees it is set and independent.

### `navigator_auth/handlers/partners.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'async def _get_token(self, value, column, data):' navigator_auth/handlers/partners.py)
# REPLACE the body of `async def _get_token(self, value, column, data):` (verified: navigator_auth/handlers/partners.py:59)
    async def _get_token(self, value, column, data):
        """Sign the partner JWT.

        Raises:
            ConfigError: Required data or an independent ``AUTH_TOKEN_SECRET`` is missing.
            RuntimeError: Signing failed; the cause is chained, never quoted.
        """
        try:
            payload = {"name": data["name"], "partner": data["partner"], "issuer": AUTH_TOKEN_ISSUER}
        except KeyError as exc:
            raise ConfigError(f"Invalid Data for Partner Token Creation: {exc}") from exc
        key = _independent_secret("AUTH_TOKEN_SECRET")
        try:
            return jwt.encode(payload=payload, key=key, algorithm=AUTH_JWT_ALGORITHM)
        except Exception as exc:
            raise RuntimeError("Unable to generate Token") from exc
```
**Why**: The secret is checked before signing, and library text that could quote key material no longer reaches the caller.

### `tests/test_hmac_key_strength.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'def test_partner_key_fallback_label(long_keys, monkeypatch):' tests/test_hmac_key_strength.py)
# REPLACE this test `def test_partner_key_fallback_label(long_keys, monkeypatch):` (verified: tests/test_hmac_key_strength.py:62)
def test_partner_key_has_no_label(long_keys, monkeypatch):
    monkeypatch.setattr(conf, "PARTNER_KEY", "p" * 16)
    monkeypatch.setattr(conf, "AUTH_TOKEN_SECRET", "p" * 16)
    assert set(configured_hmac_keys()) == {"AUTH_SECRET_KEY", "AUTH_TOKEN_SECRET"}


# FILL IN: parametrized matrix for _independent_secret — missing, equal to each other setting,
# device key of 31/33 bytes and non-ASCII, and a valid pair; assert no secret value in str(exc)
# or caplog — bounded by spec §4 "Configuration matrix" and AC3
# FILL IN: APIKeyAuth.on_startup, TokenAuth.on_startup, UserDevices and _get_token raise ConfigError
# when their secret is missing — bounded by AC3
```
**Why**: The label test pinned the behaviour being removed.

### `tests/test_troctoken_iat.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'def test_default_max_age_is_30_days():' tests/test_troctoken_iat.py)
# REPLACE this test `def test_default_max_age_is_30_days():` (verified: tests/test_troctoken_iat.py:62)
def test_default_max_age_is_300_seconds():
    assert conf.TROCTOKEN_MAX_AGE == 300
```
**Why**: The default moved; `DAY` is still used by the other tests.

### `tests/unit/middlewares/test_strategies.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'async def test_validate_within_default_30_days(self):' tests/unit/middlewares/test_strategies.py)
# RENAME this test and use 290 seconds instead of 29 days `async def test_validate_within_default_30_days(self):` (verified: tests/unit/middlewares/test_strategies.py:168)
    async def test_validate_within_default_max_age(self):
        recent = int(time.time()) - 290
        self.mock_cipher.decode.return_value = json.dumps({"user": "t", "iat": recent})
        assert await self.strategy.validate("ENC", None, None)
```
**Why**: Keeps the legacy strategy tests green until TASK-314 replaces them.

### FILL IN checklist
- [ ] `hmac_keys.py::_independent_secret` — 32 ASCII bytes for the device key; bounded by spec §2 Provisioning
- [ ] `test_hmac_key_strength.py` — secret matrix; bounded by AC3
- [ ] `test_hmac_key_strength.py` — the four consumers fail closed; bounded by AC3

---

## Acceptance Criteria

- [ ] No setting falls back to `PARTNER_KEY` (spec AC3).
- [ ] Each consumer raises `ConfigError` on a missing or shared secret, and no message or log contains a secret.
- [ ] `import navigator_auth` works with none of the new settings set.
- [ ] The Validation Commands pass.

---

## Validation Commands

- `pytest tests/test_hmac_key_strength.py -q`
- `pytest tests/test_troctoken_iat.py -q`
- `pytest tests/unit/middlewares/test_strategies.py -q`
- `pytest tests/test_apikey_authenticate_bearer.py -q`

---

## Test Specification

The replaced tests above plus the two `FILL IN` groups. Use synthetic values such as `"d" * 32` with `monkeypatch.setattr(conf, ...)`. The local `env/.env` has a 6-byte `AUTH_SECRET_KEY`, so patch `SECRET_KEY` (the `long_keys` fixture does).

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug troctoken-v2 --feature-id FEAT-134`).
2. Read the spec §2 and this task's module in §3; check that every Depends-on task is `"done"` in `sdd/tasks/index/troctoken-v2.json`.
3. Re-verify the Codebase Contract, then implement from the blueprint and complete every `# FILL IN:`.
4. `source .venv/bin/activate` before any Python command; run the Validation Commands.
5. Commit only the files listed above; close with `parrot sdd task close TASK-309 troctoken-v2 verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-309
- Feature: troctoken-v2
- Implementation SHA: 569c7e3ed24c2b5369d39b6e006298cc165c1080
- Closed at (UTC): 2026-12-26T16:06:27+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_troctoken_jti.py and tests/test_session_invalidation.py Redis tests :: command=pytest tests/test_troctoken_jti.py tests/test_session_invalidation.py -q :: prerequisite=reachable Redis server |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 520.8s · Tokens: n/a |
