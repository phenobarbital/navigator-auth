# TASK-383: Provider descriptor, typed client error and shared token transport helpers

**Feature**: FEAT-142 — Shared outbound OAuth2 manager, identity grants and resource server introspection
**Spec**: `sdd/specs/oauth2-outbound-identity.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context

Spec §2 Data Models and §3 Module 1. This task creates the public module `navigator_auth/oauth2.py` with the strict provider descriptor, the stable error type and the private form, normalization and transport helpers that every later manager task (TASK-387, TASK-388, TASK-389) and `ExternalAuth` (TASK-384) reuse. It contains no manager class yet.

---

## Scope

**Ladder**: R7 · reuses IdentityFlowStore.getdel (`navigator_auth/identity/flow_store.py:33`) · est. 430 LOC

- Create `navigator_auth/oauth2.py` with `OAuth2ProviderDescriptor` (strict, frozen Pydantic model with the §2 fields plus `device_pkce: bool = False`) and `OAuth2ClientError` (`code`, `retryable`).
- Add the private helpers `_token_form`, `_normalize_token`, `_json_path`, `_https_endpoint` and `_post_form`.
- Create `tests/test_outbound_oauth2.py` with `test_outbound_descriptor` and helper tests.

**NOT in scope**: `StandardOAuth2Manager` (TASK-387 onwards), any edit to `external.py` (TASK-384), YAML parsing or file loading (stays in the host, spec §7), UI, toolkit, channel and PBAC descriptor fields (`icon`, `pbac_action_namespace`, `refresh_policy` stay in the consumer adapter). **No multi-descriptor loader**: the spec declares no public entry point for loading several descriptors, so the "duplicate IDs" rejection of §2 has no declared home. Do not invent one; it is recorded as a spec gap.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/oauth2.py` | CREATE | Descriptor, error type and private helpers |
| `tests/test_outbound_oauth2.py` | CREATE | Descriptor and helper unit tests |

---

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0a9c802`.

### Verified Imports

```python
from navigator_auth.identity.types import TokenResponse  # verified: navigator_auth/identity/types.py:44
from aiohttp import ClientSession, ClientTimeout  # verified: pyproject.toml:42; same names used at navigator_auth/backends/external.py:22
from pydantic import BaseModel, ConfigDict, Field, model_validator  # verified: pyproject.toml:57
from navconfig.logging import logging  # verified: navigator_auth/identity/store.py:14
```

### Existing Signatures to Use

```python
# navigator_auth/identity/types.py:44
@dataclass
class TokenResponse:
    access_token: str
    token_type: str = "Bearer"
    refresh_token: Optional[str] = None
    id_token: Optional[str] = None
    expires_in: Optional[int] = None
    expires_at: Optional[datetime] = None      # absolute UTC, derived from expires_in in __post_init__
    scopes: list = field(default_factory=list)
    provider_user_id: Optional[str] = None
    raw: dict = field(default_factory=dict)    # never persist, never log
    @classmethod
    def from_oauth_response(cls, payload: dict, scopes: Optional[list] = None) -> "TokenResponse":  # line 124
        # raises KeyError when payload has no "access_token"; splits payload["scope"] when scopes is None
```

The form `ExternalAuth` sends today (`navigator_auth/backends/external.py:920-929` and `:935-943`) has exactly the keys `grant_type`, `code`, `redirect_uri`, `client_id`, `client_secret` (authorization code) and `grant_type`, `refresh_token`, `client_id`, `client_secret` (refresh). `client_secret` is always present there, even when `None`.

### Does NOT Exist

- ~~`navigator_auth/oauth2.py`~~, ~~`StandardOAuth2Manager`~~, ~~`OAuth2ProviderDescriptor`~~, ~~`OAuth2ClientError`~~ — absent on `dev` (`rg 'class StandardOAuth2Manager|class OAuth2ProviderDescriptor' navigator_auth` is empty). `navigator_auth/backends/oauth2/` is the inbound authorization server, a different package.
- ~~`load_provider_descriptors`~~, ~~`PostExchangeHookRegistry`~~, ~~`RefreshPolicy`~~, ~~`IdentityProbe`~~ (public) — donor names that are NOT ported. The probe model here is the private `_IdentityProbe`.
- ~~`yaml` import~~ — no parser dependency; the host passes mappings.
- ~~`TokenResponse.metadata`~~, ~~`TokenResponse.account_id`~~ — the verified account is `TokenResponse.provider_user_id`.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/oauth2.py",
      "action": "CREATE"
    },
    {
      "path": "tests/test_outbound_oauth2.py",
      "action": "CREATE"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/identity/types.py#TokenResponse.from_oauth_response"
  ]
}
```

---

## Implementation Notes

AI-Parrot donor snapshot `388a90444e06265fafad4daa1ddf79db15d6e535` (read-only; resolve with the `git -C "$donor" show "$revision:<path>"` recipe in spec §6). Never import from Parrot.

| Donor source | Disposition |
|---|---|
| `packages/ai-parrot/src/parrot/auth/oauth2/descriptor.py:42,61-91` (`_FORBIDDEN_KEYS`, `OAuth2ProviderDescriptor`, `_reject_secrets`) | Ported: secret rejection and `hide_input_in_errors`. Changed: model becomes frozen with `extra="forbid"`, UI fields dropped, `device_pkce` added. |
| `descriptor.py:54-59` (`IdentityProbe`) | Ported as private `_IdentityProbe`. |
| `descriptor.py:412-435` (`_json_path`) | Ported verbatim in behavior, including non-negative list indexes. |
| `descriptor.py:119-162` (`load_provider_descriptors`) | Retained downstream: file loading and the multi-descriptor loop stay in the host. |
| `descriptor.py:190-246` (form construction and status classification) | Ported into `_token_form` and `_post_form`; errors become `OAuth2ClientError`. |
| Tests `packages/ai-parrot/tests/unit/auth/test_oauth2_descriptor.py:20-64` | Adapt mapping validation, secret rejection and hook-name semantics. |

Key constraints: keep raw tokens, secrets and response bodies out of every exception message and log line. Error text may name a field or an HTTP status, never a value. No import of `navigator_auth.backends` in this task (TASK-387 adds the PKCE import).

---

## Implementation Blueprint

### Steps (in order)

1. Write the module header, the error type and the descriptor — *why*: later tasks append the manager below these names and import nothing else.
2. Write the five private helpers — *why*: `ExternalAuth` (TASK-384) and the manager must build identical forms and identical `TokenResponse` objects, so there is one implementation.
3. Write the tests, then run them with AI-Parrot absent — *why*: AC 1 requires a clean navigator-auth import.

### `navigator_auth/oauth2.py` (CREATE)

```python
"""Shared outbound OAuth2 client for delegated grants (FEAT-142).

The outbound direction only: a local user authorizes an external provider.
The inbound authorization server lives in ``navigator_auth.backends.oauth2``.
"""
from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import Any, Literal, Optional
from urllib.parse import urlsplit

import aiohttp
from aiohttp import ClientSession, ClientTimeout
from navconfig.logging import logging
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .identity.types import TokenResponse

__all__ = ("OAuth2ProviderDescriptor", "OAuth2ClientError")

logger = logging.getLogger("navigator.oauth2.outbound")

_CODES = frozenset({"configuration", "invalid_state", "access_denied", "invalid_grant",
                    "invalid_response", "temporary", "persistence", "relink_required"})
_FORBIDDEN_KEYS = frozenset({"client_id", "client_secret", "redirect_uri"})
_RESERVED_PARAMS = frozenset({"client_id", "client_secret", "redirect_uri", "response_type", "scope",
                              "state", "code_challenge", "code_challenge_method", "resource"})
_TIMEOUT = ClientTimeout(total=30)


class OAuth2ClientError(Exception):
    """Expose a stable code and retryable flag without token or response material."""

    def __init__(self, code: str, message: str = "", *, retryable: bool = False) -> None:
        if code not in _CODES:
            raise ValueError(f"unknown OAuth2ClientError code {code!r}")
        super().__init__(message or code)
        self.code = code
        self.retryable = retryable


class _IdentityProbe(BaseModel):
    """Trusted endpoint and dotted JSON paths that yield the verified account."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)
    url: str
    account_id_path: str
    display_name_path: Optional[str] = None
    email_path: Optional[str] = None


class OAuth2ProviderDescriptor(BaseModel):
    """Validate the §2 mapping strictly and report field names without input values."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)
    provider_id: str
    display_name: str
    authorization_url: str
    token_url: str
    default_scopes: tuple[str, ...]
    client_type: Literal["confidential", "public"] = "confidential"
    pkce: Literal["required", "optional", "none"] = "required"
    revoke_url: Optional[str] = None
    device_authorization_url: Optional[str] = None
    device_pkce: bool = False
    extra_authorize_params: Mapping[str, str] = Field(default_factory=dict)
    identity_probe: Optional[_IdentityProbe] = None
    post_exchange: Optional[str] = None

    @model_validator(mode="before")
    @classmethod
    def _reject_secrets(cls, data: Any) -> Any:
        """Descriptors never carry client credentials or the callback URI."""
        if isinstance(data, Mapping) and _FORBIDDEN_KEYS & set(data):
            raise ValueError("descriptor must not include client credentials or redirect_uri")
        return data

    @model_validator(mode="after")
    def _check(self) -> "OAuth2ProviderDescriptor":
        # FILL IN: validate every URL field with _https_endpoint (probe url included); reject empty
        # provider_id / default_scopes, extra_authorize_params keys in _RESERVED_PARAMS, and
        # pkce == "none" with client_type == "public" — bounded by spec §2 Data Models, AC 1
        return self
```

**Why this shape**: the class names, `code` and `retryable` are fixed by the spec §3 M1 Interface Skeleton and by the stable import `from navigator_auth.oauth2 import ...`. `extra="forbid"` plus `_reject_secrets` implements "reject embedded secrets"; `hide_input_in_errors=True` keeps input values out of validation errors. `__all__` gains `StandardOAuth2Manager` in TASK-387, not here.

### `navigator_auth/oauth2.py` (CREATE, continued — same file, below the descriptor)

```python
def _https_endpoint(url: str, field: str) -> str:
    """Return ``url`` unchanged when it is an absolute HTTPS URL without userinfo or fragment."""
    # FILL IN: urlsplit; raise ValueError naming `field` only (never the value) — bounded by spec §2
    raise NotImplementedError


def _json_path(document: Any, path: Optional[str]) -> Any:
    """Resolve a dotted path; integer segments index lists; None when absent."""
    # FILL IN: port donor descriptor.py:412-435 unchanged — bounded by non-negative indexes only
    raise NotImplementedError


def _token_form(grant_type: str, *, client_id: str, client_secret: Optional[str],
                include_secret: bool = True, **fields: Any) -> dict:
    """Build a token-endpoint form. ``client_secret`` is emitted whenever ``include_secret`` is True."""
    form = {"grant_type": grant_type, **{k: v for k, v in fields.items() if v is not None}, "client_id": client_id}
    if include_secret:
        form["client_secret"] = client_secret
    return form


def _normalize_token(payload: Mapping[str, Any], *, scopes: Optional[list] = None,
                     previous_refresh_token: Optional[str] = None) -> TokenResponse:
    """Validate a token response, then normalize it. Raises ``invalid_response`` before any write."""
    # FILL IN: reject a non-mapping, a missing/empty/non-str access_token and a non-Bearer-compatible
    # token_type with OAuth2ClientError("invalid_response"); then TokenResponse.from_oauth_response(
    # dict(payload), scopes=scopes); keep previous_refresh_token when the provider did not rotate
    # — bounded by spec §2 "Reject unusable responses before writing", AC 5
    raise NotImplementedError


async def _post_form(session: ClientSession, url: str, data: Mapping[str, Any]) -> tuple[int, dict]:
    """POST a form without following redirects; return ``(status, json_object)``."""
    try:
        async with session.post(url, data=dict(data), headers={"Accept": "application/json"},
                                timeout=_TIMEOUT, allow_redirects=False) as response:
            status = response.status
            # FILL IN: parse JSON; a non-object or undecodable body is "invalid_response" for 2xx and
            # "temporary" (retryable) for 429/5xx — bounded by spec §3 M2 failure classes
            payload: dict = {}
    except (aiohttp.ClientError, asyncio.TimeoutError):
        raise OAuth2ClientError("temporary", "provider unreachable", retryable=True) from None
    return status, payload
```

**Why**: `_token_form` must reproduce the exact keys `ExternalAuth` sends today (see the contract above) so TASK-384 is a pure substitution. `allow_redirects=False` and the bounded timeout are §2 requirements. `from None` drops the transport exception, whose text can carry the request URL and form.

### `tests/test_outbound_oauth2.py` (CREATE)

```python
"""Outbound OAuth2 client: descriptor, code binding and device polling (FEAT-142)."""
import pytest

from navigator_auth.oauth2 import OAuth2ClientError, OAuth2ProviderDescriptor

VALID = {
    "provider_id": "acme-tools",
    "display_name": "Acme",
    "authorization_url": "https://idp.example.com/authorize",
    "token_url": "https://idp.example.com/token",
    "default_scopes": ["read"],
}


def test_outbound_descriptor():
    """Strict mapping: secrets, unknown keys, bad endpoints and reserved params are refused."""
    assert OAuth2ProviderDescriptor.model_validate(VALID).pkce == "required"
    with pytest.raises(ValueError):
        OAuth2ProviderDescriptor.model_validate({**VALID, "client_secret": "s3cret-value"})
    # FILL IN: one assertion per rule in _check, plus "the error text never contains the input
    # value" (assert "s3cret-value" not in str(excinfo.value)) — bounded by AC 1, AC 6
```

**Why**: the test name `test_outbound_descriptor` is fixed by spec §4. TASK-387 and TASK-388 append their tests to this file.

### FILL IN checklist

- [ ] `oauth2.py::OAuth2ProviderDescriptor._check` — endpoint, scope, reserved-parameter and public/none rules; bounded by spec §2.
- [ ] `oauth2.py::_https_endpoint` — HTTPS only, no userinfo, no fragment, error names the field; bounded by spec §2.
- [ ] `oauth2.py::_json_path` — donor port; bounded by non-negative indexes.
- [ ] `oauth2.py::_normalize_token` — validation before conversion, unrotated refresh token kept; bounded by AC 5.
- [ ] `oauth2.py::_post_form` — body parsing and status classes; bounded by spec §3 M2.
- [ ] `tests/test_outbound_oauth2.py` — one case per rule, redaction assertions, `_json_path` list index and `_token_form` key-set cases; bounded by AC 1, AC 6.

---

## Acceptance Criteria

- [ ] AC 1 (part) — `python -c "from navigator_auth.oauth2 import OAuth2ProviderDescriptor, OAuth2ClientError"` works with AI-Parrot not installed, and importing the module does not import `navigator_auth.backends`.
- [ ] Embedded secrets, unknown fields, non-HTTPS or userinfo/fragment endpoints and reserved extra parameters are rejected before any network I/O; no error text contains an input value.
- [ ] `_token_form("authorization_code", client_id=..., client_secret=..., code=..., redirect_uri=...)` returns exactly the keys `ExternalAuth.exchange_code_for_tokens` sends today.
- [ ] No linting errors from the linters the repository configures.

---

## Validation Commands

- `pytest tests/test_outbound_oauth2.py -q`

---

## Test Specification

Cover: valid minimal mapping; each rejected mapping (secret key, unknown key, `http://` endpoint, userinfo, fragment, empty scopes, reserved `extra_authorize_params` key, public client with `pkce: none`); frozen model (assignment raises); `_json_path({"a": [{"b": 1}]}, "a.0.b") == 1` and a negative index returning `None`; `_normalize_token` raising `invalid_response` for a missing access token and keeping the previous refresh token; `OAuth2ClientError("temporary", retryable=True)` attributes and the `ValueError` for an unknown code.

---

## Agent Instructions

1. Work in the FEAT-142 feature worktree (`parrot sdd worktree ensure --slug oauth2-outbound-identity --feature-id FEAT-142`), never on `dev`. Read the spec and confirm every Depends-on task is `"done"` in `sdd/tasks/index/oauth2-outbound-identity.json`.
2. Verify the Codebase Contract before writing code: re-run the `grep -c` of every anchor and re-read every cited signature. Line numbers shift once dependencies land; refresh them in this file first. Never use an import, attribute or method that is not listed without verifying it exists.
3. Mark TASK-383 `"in-progress"` in the index (set `started_at`) and commit only that index file.
4. Start from the Implementation Blueprint, complete every `# FILL IN:` marker and never change a signature, class name or path the blueprint fixes. Add no public symbol, file or dependency beyond this task's table.
5. Run the Validation Commands and check each acceptance criterion. Save the output under `artifacts/logs/`. Stage only the files this task lists (never `git add .` / `-A`) and commit.
6. Close with `parrot sdd task close TASK-383 oauth2-outbound-identity verified`, fill in the Completion Note and commit the SDD state.

---

## Completion Note


- Task: TASK-383
- Feature: oauth2-outbound-identity
- Implementation SHA: 98929f0693cf9d8cabad41a8a8bc16eb24ebf1f7
- Closed at (UTC): 2026-12-27T10:20:30+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: gpt-5.6-terra · Backend: codex · Model: gpt-5.6-terra · Attempts: 1 · Duration: 389s · Tokens: n/a |
