# TASK-310: `TrocKeyRing`: validated key snapshot and issuance budget

**Feature**: FEAT-134 — TrocToken v2 — AES-256-GCM and mandatory key replacement
**Spec**: `sdd/specs/troctoken-v2.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-309
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 1, key-ring half, and the whole §2 "Provisioning" table. The ring is the only trusted source of
issuer, purpose, subject policy and key bytes. The codec (TASK-311) asks it for one key by `kid` and trusts nothing
in a token before authentication.

---

## Scope

**Ladder**: R7 · reuses settings `navigator_auth/conf.py:405` · est. ~120 LOC for all of M1 (about 90 here)

- Create `TrocKeyRing` with `from_config`, `issuing` and `resolve`.
- Validate the keyring JSON strictly: every rule of the spec §2 Provisioning table.
- Reserve one unit of `TROCTOKEN_ISSUE_BUDGET` per encryption and fail closed when it is absent, spent or used after a fork.
- Provide the private strict-JSON and base64url helpers that the codec shares.

**NOT in scope**: Encryption and claim checks (TASK-311). Any key-management API, file discovery, KMS call or reload.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/libs/troc_keys.py` | CREATE | Key ring and strict parsing helpers |
| `tests/test_hmac_key_strength.py` | MODIFY | Configuration matrix and key lifecycle |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `30d8575` (dev). Use these names verbatim; verify anything not listed before using it.
> Line numbers in files an earlier task edits will have moved: locate the anchor by its text.

### Verified Imports
```python
from .. import conf                                       # verified: navigator_auth/libs/hmac_keys.py:14
from ..exceptions import ConfigError, InvalidAuth        # verified: navigator_auth/exceptions.py:45,78
from .hmac_keys import _SECRET_SETTINGS, _secret_bytes    # created by TASK-309
```

### Existing Signatures to Use
```python
# navigator_auth/exceptions.py
class ConfigError(AuthException):
    def __init__(self, message: str = None, status=500): ...  # line 45
class InvalidAuth(AuthException):
    def __init__(self, message: str = None, status=401): ...  # line 78
```

### Does NOT Exist
- ~~`TrocKeyRing`~~ — created here
- ~~a JWE or JOSE package~~ — none is installed; add no dependency
- ~~`TrocKeyRing.audience` as a public name~~ — the spec fixes three public methods; the codec reads the private attributes below

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/libs/troc_keys.py",
      "action": "CREATE"
    },
    {
      "path": "tests/test_hmac_key_strength.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/exceptions.py#ConfigError",
    "sym:navigator_auth/exceptions.py#InvalidAuth"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- `resolve` returns `(issuer, key, subjects)` as the spec fixes it. The retiring `issue_cutoff` therefore reaches the codec through the private `_issue_cutoff(kid)`.
- A dataclass is used instead of Pydantic on purpose: Pydantic validation errors quote the rejected input, which here is key material.
- Always `raise ... from None` when wrapping a parse error: the original text can contain the document.
- The budget counts attempts, not successes, and is never reset.
- Every `resolve` failure raises the same `InvalidAuth("Invalid Token")`.

---

## Implementation Blueprint

> Write each block to its declared path nearly verbatim, then complete every `# FILL IN:` marker.
> Never change a signature, class name or file path fixed here.

### Steps (in order)
1. Write the strict parsing helpers — *why*: the ring and the codec must reject the same noncanonical input.
2. Write `_KeyRecord` and the document validation — *why*: a ring that exists is always valid, so readers need no further checks.
3. Write `issuing` and `resolve` — *why*: they are the only ways to reach key bytes.
4. Add the tests with a frozen `now` — *why*: `resolve` takes the clock as an argument.

### `navigator_auth/libs/troc_keys.py` (CREATE) — helpers and record
```python
"""TrocToken v2 key ring: an immutable, validated snapshot of ``TROCTOKEN_KEYRING``."""

from __future__ import annotations

import base64
import json
import os
import re
import threading
from dataclasses import dataclass
from typing import Any

from .. import conf
from ..exceptions import ConfigError, InvalidAuth
from .hmac_keys import _SECRET_SETTINGS, _secret_bytes

LOGIN, ACCESS = "login", "access"
_KID = re.compile(r"[A-Za-z0-9_-]{1,64}", re.ASCII)
_B64URL = re.compile(r"[A-Za-z0-9_-]+", re.ASCII)
_MAX_KEYS = 64
_KEY_BYTES = 32
_MAX_OVERLAP = 330  # 300 s lifetime + 30 s skew
_MAX_BUDGET = 2**32 - 1  # NIST SP 800-38D §8, random 96-bit IVs
_MAX_USER_ID = 2**63 - 1


def _b64url_encode(raw: bytes) -> str:
    """Return *raw* as unpadded base64url."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: Any) -> bytes:
    """Decode canonical unpadded base64url; ``ValueError`` for any other form."""
    if not isinstance(text, str) or not _B64URL.fullmatch(text):
        raise ValueError("not base64url")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if _b64url_encode(raw) != text:
        raise ValueError("not canonical base64url")
    return raw


def _unique_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build an object, refusing duplicate members."""
    members = dict(pairs)
    if len(members) != len(pairs):
        raise ValueError("duplicate JSON member")
    return members


def _refuse_constant(name: str) -> None:
    """Refuse ``NaN`` and ``Infinity``."""
    raise ValueError("non-finite number")


def _strict_json(raw: bytes) -> dict[str, Any]:
    """Parse a UTF-8 JSON object; ``ValueError`` on duplicates, non-finite numbers or another type."""
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_members, parse_constant=_refuse_constant)
    if not isinstance(value, dict):
        raise ValueError("not a JSON object")
    return value


@dataclass(frozen=True, slots=True, repr=False)
class _KeyRecord:
    """One accepted key. ``repr`` is the default object form, so it shows no key."""

    kid: str
    issuer: str
    purpose: str
    key: bytes
    subjects: frozenset[int] | None
    issue_cutoff: int | None = None
    accept_until: int | None = None
```
**Why**: `json.loads` with these hooks and a canonical round trip cover the spec rules without a dependency. A huge exponent such as `1e999` parses to infinity without calling `parse_constant`; integer-only field checks reject it later.

### `navigator_auth/libs/troc_keys.py` (CREATE) — ring
```python
class TrocKeyRing:
    """Hold only validated keys and issuer policy. Redact secrets in every diagnostic."""

    def __init__(self, audience: str, local_issuer: str, records: dict[str, _KeyRecord], budget: int) -> None:
        self._audience = audience
        self._local_issuer = local_issuer
        self._records = records
        self._remaining = budget
        self._lock = threading.Lock()
        self._pid = os.getpid()

    @classmethod
    def from_config(cls) -> "TrocKeyRing":
        """Reject invalid enabled configuration with a secret-free ConfigError."""
        if not conf.TROCTOKEN_KEYRING:
            raise ConfigError("TROCTOKEN_KEYRING is not configured")
        try:
            document = _strict_json(_secret_bytes(conf.TROCTOKEN_KEYRING))
            audience, issuer, records = _parse_document(document)
        except (ValueError, TypeError, KeyError, RecursionError):
            raise ConfigError("TROCTOKEN_KEYRING is not valid") from None
        return cls(audience, issuer, records, _parse_budget(conf.TROCTOKEN_ISSUE_BUDGET))

    def issuing(self) -> tuple[str, bytes]:
        """Reserve one local login encryption and return active kid and key, or fail closed."""
        record = next(
            (r for r in self._records.values()
             if r.issuer == self._local_issuer and r.purpose == LOGIN and r.accept_until is None),
            None,
        )
        with self._lock:
            if record is None or self._remaining <= 0 or os.getpid() != self._pid:
                raise ConfigError("TrocToken issuance is unavailable", status=503)
            self._remaining -= 1
        return record.kid, record.key

    def resolve(self, kid: str, purpose: str, now: int) -> tuple[str, bytes, frozenset[int] | None]:
        """Return trusted issuer, key and subject policy for one accepted entry or raise InvalidAuth."""
        record = self._records.get(kid)
        if record is None or record.purpose != purpose or (
            record.accept_until is not None and now >= record.accept_until
        ):
            raise InvalidAuth("Invalid Token")
        return record.issuer, record.key, record.subjects

    def _issue_cutoff(self, kid: str) -> int | None:
        """Return the last issue time of a retiring key, ``None`` for an active one."""
        return self._records[kid].issue_cutoff


def _parse_budget(value: Any) -> int:
    """Return the per-process issuance allocation; 0 (issuance disabled) when it is not set."""
    # FILL IN: accept a decimal str or int in 1.._MAX_BUDGET, None/"" -> 0, anything else ConfigError
    # — bounded by spec M1 Responsibility (validators need no budget)


def _parse_document(document: dict[str, Any]) -> tuple[str, str, dict[str, _KeyRecord]]:
    """Validate the whole keyring and return audience, local issuer and records by kid."""
    # FILL IN: exact members {audience, local_issuer, keys}, nonempty strings, 1.._MAX_KEYS records
    # FILL IN: per record, exact members for its state; _KID; purpose; 32-byte key; subjects
    # FILL IN: across records, unique kid and key bytes; one active key per (issuer, purpose);
    #          local_issuer only with purpose login; subjects optional only for local_issuer
    # FILL IN: refuse a key equal to a configured secret (_SECRET_SETTINGS), raw or encoded
    # — all bounded by the spec §2 Provisioning table; raise ValueError, the caller redacts it
```
**Why**: A missing budget disables issuance but not validation, because partners’ validators never issue. The process id check stops two forked workers from spending the same allocation. Subject ids are JSON integers in `1.._MAX_USER_ID`, never booleans.

### `tests/test_hmac_key_strength.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -Fc 'def test_no_warning_when_all_keys_long(long_keys, caplog):' tests/test_hmac_key_strength.py)
# INSERT ABOVE `def test_no_warning_when_all_keys_long(long_keys, caplog):` (verified: tests/test_hmac_key_strength.py:70)
def _key(seed: int) -> str:
    return base64.urlsafe_b64encode(bytes([seed]) * 32).rstrip(b"=").decode()


def _document(**overrides) -> dict:
    """A valid synthetic keyring: a local login key and a partner access key."""
    return {
        "audience": "test-aud",
        "local_issuer": "test-nav",
        "keys": [
            {"kid": "login-1", "issuer": "test-nav", "purpose": "login", "state": "active", "key": _key(1)},
            {"kid": "acc-1", "issuer": "partner", "purpose": "access", "state": "active", "key": _key(2),
             "subjects": [42]},
        ],
        **overrides,
    }


# FILL IN: _ring(monkeypatch, document, budget="10") sets conf and returns TrocKeyRing.from_config()
# FILL IN: matrix of invalid documents -> ConfigError, with no key text in str(exc), repr(ring) or caplog
# FILL IN: lifecycle — active only for issuing; resolve at accept_until - 1 passes and at accept_until fails;
#          unknown, wrong-purpose and removed kid fail; budget exhaustion and missing budget -> status 503
# — bounded by spec §4 "Configuration matrix" and "Key lifecycle"
```
**Why**: The spec places the M1 cases in this file. Add `import base64` and `import json`.

### FILL IN checklist
- [ ] `troc_keys.py::_parse_budget` — range and types; bounded by spec M1
- [ ] `troc_keys.py::_parse_document` — four rule groups; bounded by the spec §2 Provisioning table
- [ ] `test_hmac_key_strength.py` — matrix and lifecycle; bounded by spec §4

---

## Acceptance Criteria

- [ ] Every Provisioning rule in spec §2 has a rejecting test (spec AC3).
- [ ] `issuing` never returns a retiring key and never exceeds the budget, also under threads.
- [ ] No exception, `repr` or log contains key bytes, the document or its parse error.
- [ ] The module imports with no Troc setting configured.

---

## Validation Commands

- `pytest tests/test_hmac_key_strength.py -q`

---

## Test Specification

See the `tests/test_hmac_key_strength.py` block. Retiring example: `state="retiring", issue_cutoff=1000, accept_until=1330` is valid, 1331 is not.

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug troctoken-v2 --feature-id FEAT-134`).
2. Read the spec §2 and this task's module in §3; check that every Depends-on task is `"done"` in `sdd/tasks/index/troctoken-v2.json`.
3. Re-verify the Codebase Contract, then implement from the blueprint and complete every `# FILL IN:`.
4. `source .venv/bin/activate` before any Python command; run the Validation Commands.
5. Commit only the files listed above; close with `parrot sdd task close TASK-310 troctoken-v2 verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-310
- Feature: troctoken-v2
- Implementation SHA: 039beabb8000f0903debb4f7bed1efad1aec94e4
- Closed at (UTC): 2026-12-26T16:15:37+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_troctoken_jti.py and tests/test_session_invalidation.py Redis tests :: command=pytest tests/test_troctoken_jti.py tests/test_session_invalidation.py -q :: prerequisite=reachable Redis server |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 500.8s · Tokens: n/a |
