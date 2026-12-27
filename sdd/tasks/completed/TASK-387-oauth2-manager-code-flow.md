# TASK-387: StandardOAuth2Manager authorization-code flow with bound state and PKCE

**Feature**: FEAT-142 — Shared outbound OAuth2 manager, identity grants and resource server introspection
**Spec**: `sdd/specs/oauth2-outbound-identity.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: TASK-383, TASK-385
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 1. This task adds the manager class and its browser/channel-bound authorization-code flow: build the authorization URL with a one-use state and S256, consume the state atomically at the callback, exchange the code, verify the external account and persist the grant through the public vault API from TASK-385.

---

## Scope

**Ladder**: R7 · reuses IdentityFlowStore.getdel (`navigator_auth/identity/flow_store.py:33`) · est. 430 LOC

- Add `StandardOAuth2Manager` with `__init__`, `create_authorization_url` and `handle_callback`, and the private helpers they need (code exchange, account verification, masked result).
- Export `StandardOAuth2Manager` in `__all__`.
- Append `test_outbound_code_binding` to `tests/test_outbound_oauth2.py`.

**NOT in scope**: device flow (TASK-388); `refresh_identity_tokens`, `get_valid_token`, `revoke` (TASK-389); channel mapping, events, UI and PBAC (AI-Parrot); provider-specific login (MSAL) and Jira site discovery beyond the generic hook; closing the caller's aiohttp session.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/oauth2.py` | MODIFY | Add the manager class and the code flow |
| `tests/test_outbound_oauth2.py` | MODIFY | Code-binding tests |

---

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0a9c802`. Names marked "TASK-383" / "TASK-385" exist only after those tasks land; re-verify them first.

### Verified Imports

```python
import hashlib, hmac, secrets, time  # stdlib
from collections.abc import Awaitable, Callable, Sequence  # stdlib
from urllib.parse import urlencode  # stdlib
from .backends.oauth2.pkce import generate_challenge  # verified: navigator_auth/backends/oauth2/pkce.py:50
from .identity.flow_store import IdentityFlowStore  # verified: navigator_auth/identity/flow_store.py:18
from .identity.store import IdentityStore  # verified: navigator_auth/identity/store.py:242
from .identity.types import TokenResponse  # already imported by TASK-383
```

### Existing Signatures to Use

```python
# navigator_auth/identity/flow_store.py:18
class IdentityFlowStore:
    async def set(self, key: str, payload: dict, ttl: int) -> None:      # line 24 (JSON-encodes payload)
    async def get(self, key: str) -> Optional[dict]:                     # line 28
    async def getdel(self, key: str) -> Optional[dict]:                  # line 33 — atomic single-use read
    async def delete(self, key: str) -> None:                            # line 39
LINK_KEY_PREFIX = "idlink:"                                              # line 15 — do NOT reuse this namespace

# navigator_auth/backends/oauth2/pkce.py:50
def generate_challenge(verifier: str) -> str:                            # S256, base64url, ASCII verifier

# TASK-385 — navigator_auth/identity/store.py
class IdentityStore:
    async def save_delegated_grant(self, user_id: int, provider: str, token: TokenResponse,
                                   *, metadata: Mapping[str, str]) -> UserIdentity:
        # raises ValueError (no account id / bad metadata key), NoDataFound, IdentityRefreshBusy
    def masked(self, identity: UserIdentity) -> dict:                    # line 699 — no token material

# TASK-383 — navigator_auth/oauth2.py
class OAuth2ClientError(Exception): code: str; retryable: bool
class OAuth2ProviderDescriptor(BaseModel): provider_id, display_name, authorization_url, token_url,
    default_scopes, client_type, pkce, revoke_url, device_authorization_url, device_pkce,
    extra_authorize_params, identity_probe (url, account_id_path, display_name_path, email_path), post_exchange
def _token_form(grant_type, *, client_id, client_secret, include_secret=True, **fields) -> dict
def _normalize_token(payload, *, scopes=None, previous_refresh_token=None) -> TokenResponse
async def _post_form(session, url, data) -> tuple[int, dict]
def _json_path(document, path) -> Any
def _https_endpoint(url, field) -> str
```

### Does NOT Exist

- ~~`AbstractOAuth2Manager`~~, ~~`Principal`~~, ~~`self.redis`~~, ~~`self._get_session()`~~, ~~`principal_lock`~~, ~~`_publish`~~ — donor base-class machinery; not ported. The manager has no base class and uses the caller's `session` and `flows`.
- ~~`IdentityFlowStore.start_link / consume_link` for this flow~~ — those belong to the `idlink:` login-link namespace. Use `set/getdel` with the manager's own prefix.
- ~~`ExternalAuth._new_login_binding / _is_login_browser`~~ here — the manager has no `web.Request`; the caller passes `binding`.
- ~~`make_pkce_pair`~~, ~~`pkce.generate_verifier`~~ — only `generate_challenge` exists; the verifier is `secrets.token_urlsafe(64)`.
- ~~a manager-owned `ClientSession`~~ — never create or close one.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/oauth2.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_outbound_oauth2.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/identity/flow_store.py#IdentityFlowStore.set",
    "sym:navigator_auth/identity/flow_store.py#IdentityFlowStore.getdel",
    "sym:navigator_auth/backends/oauth2/pkce.py#generate_challenge",
    "sym:navigator_auth/identity/store.py#IdentityStore.masked",
    "sym:navigator_auth/identity/types.py#TokenResponse"
  ]
}
```

---

## Implementation Notes

AI-Parrot donor snapshot `388a90444e06265fafad4daa1ddf79db15d6e535` (read-only; resolve with the `git -C "$donor" show "$revision:<path>"` recipe in spec §6). Never import from Parrot.

| Donor source | Disposition |
|---|---|
| `packages/ai-parrot/src/parrot/auth/oauth2/descriptor.py:163-188` (`StandardOAuth2Manager.__init__`, extra params) | Ported, without the abstract base. Hooks become a caller-supplied mapping of async callables. |
| `descriptor.py:190-213` (`_exchange_code`) | Ported onto `_token_form` / `_post_form`; adds `resource` and typed errors. |
| `descriptor.py:248-270,298-307` (`_discover_identity`, `_post_exchange`) | Ported. A missing account id fails linking. |
| `packages/ai-parrot/src/parrot/auth/oauth2_base.py:415-578` (`_new_pkce_pair`, `create_authorization_url`, `handle_callback`) | Ported per-call scope isolation and callback flow. Replaced: PKCE math by `generate_challenge`; separate GET/DELETE by `IdentityFlowStore.getdel`. |
| `oauth2_base.py:590-652` (`_publish`, `_persist_token`) | Replaced by `IdentityStore.save_delegated_grant`. Events stay downstream. |
| `packages/ai-parrot/src/parrot/auth/jira_oauth.py:195-261` | Compatibility example only; never imported. |
| Tests `tests/unit/auth/test_standard_oauth2_manager.py:120-284`, `tests/auth/test_oauth2_scope_propagation.py:117-157`, `tests/unit/auth/test_oauth2_principal_keys.py:64-125` | Adapt exchange, probe, scope isolation and callback-ownership cases. Omit toolkit registry setup. |

Key constraints: the state record stores a **digest** of `binding`, never the raw value; compare with `hmac.compare_digest`. The verifier, state, code and tokens never reach a log line or an exception message. Never retry a consumed code. Requested scopes must be a subset of `descriptor.default_scopes`.

---

## Implementation Blueprint

### Steps (in order)

1. Add the imports, constants and the class with `__init__` — *why*: configuration errors must surface before any network I/O.
2. Implement `create_authorization_url` — *why*: it defines the state record that `handle_callback` validates.
3. Implement `handle_callback` and its private helpers — *why*: consume first, validate second, exchange third, persist last.
4. Append the tests — *why*: AC 2.

### `navigator_auth/oauth2.py` (MODIFY)

```python
# occurrences: created by TASK-383 — re-verify: grep -c '__all__ = ("OAuth2ProviderDescriptor", "OAuth2ClientError")' navigator_auth/oauth2.py → 1
# REPLACE that line WITH
__all__ = ("StandardOAuth2Manager", "OAuth2ProviderDescriptor", "OAuth2ClientError")
# merge the "Verified Imports" above into the module import block (PKCE import goes at module level:
# TASK-384 keeps external.py's import of this module function-level, so there is no cycle).

# occurrences: created by TASK-383 — re-verify: grep -c 'async def _post_form(' navigator_auth/oauth2.py → 1
# AFTER — append at the end of the module, below `_post_form`
_CODE_PREFIX = "oauth2out:code:"
_STATE_TTL = 600  # seconds; spec: ten minutes or provider expiry, whichever is earlier

Hook = Callable[[TokenResponse], Awaitable[dict]]


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class StandardOAuth2Manager:
    """Run delegated authorization against a trusted provider for a verified local user."""

    def __init__(self, descriptor: OAuth2ProviderDescriptor, *, client_id: str,
                 client_secret: str | None, redirect_uri: str, session: ClientSession,
                 flows: IdentityFlowStore, store: IdentityStore,
                 hooks: Mapping[str, Hook] | None = None) -> None:
        """Reject contradictory public/secret settings and unknown hook names before use."""
        self.descriptor = descriptor
        self.provider_id = descriptor.provider_id
        self.logger = logging.getLogger(f"navigator.oauth2.outbound.{descriptor.provider_id}")
        self._client_id = client_id
        self._client_secret = client_secret
        self._redirect_uri = _https_endpoint(redirect_uri, "redirect_uri")
        self._session = session
        self._flows = flows
        self._store = store
        self._hook: Hook | None = None
        # FILL IN: raise OAuth2ClientError("configuration") for: empty client_id; public client WITH a
        # secret; confidential client WITHOUT one; post_exchange naming a hook missing from `hooks` or a
        # non-coroutine callable; neither identity_probe nor post_exchange configured (no way to verify
        # the account) — bounded by spec §2 "before network I/O", AC 1

    async def create_authorization_url(self, *, user_id: int, binding: str,
                                       scopes: Sequence[str] | None = None,
                                       resource: str | None = None) -> tuple[str, str]:
        """Bind state to owner, browser or channel, registration, URI, scopes and optional resource."""
        # FILL IN: scopes default to descriptor.default_scopes and must be a subset of them; validate
        # `resource` with _https_endpoint; state = secrets.token_urlsafe(32); verifier =
        # secrets.token_urlsafe(64) unless pkce == "none"; store under _CODE_PREFIX + state with
        # ttl=_STATE_TTL: {"user_id", "binding": _digest(binding), "provider", "client_id",
        # "redirect_uri", "scopes", "resource", "verifier"}; build the URL with urlencode
        # (response_type=code, S256 challenge, extra_authorize_params); return (url, state)
        # — bounded by spec §3 M1, RFC 7636, RFC 8707, AC 2
        raise NotImplementedError

    async def handle_callback(self, *, user_id: int, binding: str, state: str, code: str | None) -> dict:
        """Consume once, validate the binding, exchange with PKCE and return masked saved metadata."""
        record = await self._flows.getdel(f"{_CODE_PREFIX}{state}") if state else None
        # FILL IN (in this order): missing/expired/malformed record, wrong provider or client_id, owner
        # mismatch, binding digest mismatch (hmac.compare_digest) -> OAuth2ClientError("invalid_state");
        # code is None -> OAuth2ClientError("access_denied") (state is already consumed, no exchange);
        # then token = await self._exchange_code(code, record); metadata = await self._verified_account(token);
        # identity = await self._store.save_delegated_grant(user_id, self.provider_id, token, metadata=...);
        # map ValueError/NoDataFound/other store failures to OAuth2ClientError("persistence");
        # return self._public(identity, metadata) — bounded by AC 2, AC 6
        raise NotImplementedError

    async def _exchange_code(self, code: str, record: Mapping[str, Any]) -> TokenResponse:
        """One exchange attempt; the code is never retried."""
        form = _token_form(
            "authorization_code", client_id=self._client_id, client_secret=self._client_secret,
            include_secret=self.descriptor.client_type == "confidential", code=code,
            redirect_uri=self._redirect_uri, code_verifier=record.get("verifier"), resource=record.get("resource"),
        )
        status, payload = await _post_form(self._session, self.descriptor.token_url, form)
        # FILL IN: classify — error == "invalid_grant" -> "invalid_grant"; 429/5xx -> "temporary" with
        # retryable=False (the code is consumed); other non-200 -> "invalid_response"; then
        # _normalize_token(payload, scopes=<granted scope from payload, else record["scopes"]>)
        # — bounded by spec §3 M1 error codes
        raise NotImplementedError

    async def _verified_account(self, token: TokenResponse) -> dict:
        """Account id and display fields from the trusted probe or the registered hook."""
        # FILL IN: probe = GET descriptor.identity_probe.url with the bearer token on self._session,
        # allow_redirects=False, _TIMEOUT, then _json_path for account/display/email; hook result is
        # merged over it; a missing account id raises OAuth2ClientError("invalid_response"); set
        # token.provider_user_id = str(account_id); return only allowlisted metadata keys
        # — bounded by spec §3 M1 "A missing ID fails linking"
        raise NotImplementedError

    def _public(self, identity: Any, metadata: Mapping[str, Any]) -> dict:
        """Account id, provider, display data, scopes and expiry. Never token material."""
        masked = self._store.masked(identity)
        return {"provider": self.provider_id, "account_id": masked["provider_user_id"],
                "display_name": metadata.get("display_name"), "email": metadata.get("email"),
                "scopes": masked["scopes"], "expires_at": masked["expires_at"]}
```

**Why this shape**: every public signature is copied from the spec §3 M1 Interface Skeleton and must not change. `getdel` runs before any validation so a state is single-use even when the callback is rejected. `_public` builds the return value from `IdentityStore.masked`, which never carries tokens.

### `tests/test_outbound_oauth2.py` (MODIFY)

```python
# occurrences: created by TASK-383 — re-verify: grep -c 'def test_outbound_descriptor' tests/test_outbound_oauth2.py → 1
# AFTER — append at the end of the file
from navigator_auth.oauth2 import StandardOAuth2Manager  # merge into the import block


@pytest.mark.asyncio
async def test_outbound_code_binding():
    """Public and confidential forms, exact resource in both legs, S256, bad state, replay, redaction."""
    # FILL IN: fakes — a dict flow store with set/getdel (see tests/unit/identity/conftest.py:22
    # FakeFlowStore), a recording session double for post/get, a store double recording
    # save_delegated_grant; assert the cases listed under Test Specification — bounded by AC 2, AC 6
    raise NotImplementedError
```

**Why**: the test name is fixed by spec §4.

### FILL IN checklist

- [ ] `oauth2.py::StandardOAuth2Manager.__init__` — configuration rejections; bounded by spec §2, AC 1.
- [ ] `oauth2.py::create_authorization_url` — state record, S256, scope subset, resource; bounded by AC 2.
- [ ] `oauth2.py::handle_callback` — validation order, denial, persistence mapping; bounded by AC 2, AC 6.
- [ ] `oauth2.py::_exchange_code` — status classification, granted scopes; bounded by spec §3 M1.
- [ ] `oauth2.py::_verified_account` — probe and hook, missing id fails; bounded by spec §3 M1.
- [ ] `tests/test_outbound_oauth2.py::test_outbound_code_binding` — all listed cases; bounded by AC 2, AC 6.

---

## Acceptance Criteria

- [ ] AC 1 — `python -c "from navigator_auth.oauth2 import StandardOAuth2Manager, OAuth2ProviderDescriptor, OAuth2ClientError"` works with AI-Parrot absent, in both import orders with `navigator_auth.backends.external`.
- [ ] AC 2 — a valid code succeeds once with the exact callback, owner, scopes, binding and resource; an invalid, foreign, expired or reused state never calls `save_delegated_grant` and never calls the token endpoint.
- [ ] AC 6 (part) — the returned dict has only `provider`, `account_id`, `display_name`, `email`, `scopes`, `expires_at`; captured logs and exception texts contain no token, code, verifier or state.
- [ ] A public client sends no `client_secret` key; a confidential client sends it; both send `code_verifier` unless `pkce` is `none`.
- [ ] No linting errors from the linters the repository configures.

---

## Validation Commands

- `pytest tests/test_outbound_oauth2.py -q`

---

## Test Specification

Cases for `test_outbound_code_binding` (split into several tests if clearer, keep this name for the main one): authorization URL carries `code_challenge_method=S256` and the same `resource` later sent in the token form; two simultaneous `create_authorization_url` calls with different scopes stay isolated; reserved extra parameters never override protocol fields; callback with wrong `user_id`, wrong `binding`, unknown state and expired state each raise `invalid_state`; a second callback with the same state raises `invalid_state` and makes no token request; two concurrent callbacks produce exactly one exchange; `code=None` raises `access_denied` and consumes the state; probe without account id raises `invalid_response` and saves nothing; store failure raises `persistence`; `caplog` contains none of the secret strings.

---

## Agent Instructions

1. Work in the FEAT-142 feature worktree (`parrot sdd worktree ensure --slug oauth2-outbound-identity --feature-id FEAT-142`), never on `dev`. Read the spec and confirm every Depends-on task is `"done"` in `sdd/tasks/index/oauth2-outbound-identity.json`.
2. Verify the Codebase Contract before writing code: re-run the `grep -c` of every anchor and re-read every cited signature. Line numbers shift once dependencies land; refresh them in this file first. Never use an import, attribute or method that is not listed without verifying it exists.
3. Mark TASK-387 `"in-progress"` in the index (set `started_at`) and commit only that index file.
4. Start from the Implementation Blueprint, complete every `# FILL IN:` marker and never change a signature, class name or path the blueprint fixes. Add no public symbol, file or dependency beyond this task's table.
5. Run the Validation Commands and check each acceptance criterion. Save the output under `artifacts/logs/`. Stage only the files this task lists (never `git add .` / `-A`) and commit.
6. Close with `parrot sdd task close TASK-387 oauth2-outbound-identity verified`, fill in the Completion Note and commit the SDD state.

---

## Completion Note


- Task: TASK-387
- Feature: oauth2-outbound-identity
- Implementation SHA: f00d7d5b7f727af1e835de5e9b371a7c280c1a82
- Closed at (UTC): 2026-12-27T10:31:12+00:00
- Fix commits: 3bdd9e28476362191d7a0e7ff45762e960b8b6a2

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 1 |
| seat_summary | Seat: gpt-5.6-luna · Backend: codex · Model: gpt-5.6-luna · Attempts: 1 · Duration: 471s · Tokens: n/a · Feedback: coder-feedback:d68ae0ac4f7ab532101a861a (empty binding and non-scalar account id accepted; fixed in 3bdd9e2, regression tests pass) |
