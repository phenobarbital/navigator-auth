# TASK-384: ExternalAuth reuses the shared token form and normalization

**Feature**: FEAT-142 — Shared outbound OAuth2 manager, identity grants and resource server introspection
**Spec**: `sdd/specs/oauth2-outbound-identity.spec.md`
**Status**: done
**Priority**: medium
**Estimated effort**: S (< 2h)
**Depends-on**: TASK-383
**Assigned-to**: unassigned

---

## Context

Spec §2 Integration Points, row ExternalAuth: "Extract common form construction and token normalization from generic link exchange/refresh for reuse by the manager." The helpers were created in TASK-383. This task makes the two generic `ExternalAuth` methods call them, so there is a single implementation and no second refresh path.

---

## Scope

**Ladder**: R7 · reuses IdentityFlowStore.getdel (`navigator_auth/identity/flow_store.py:33`) · est. 430 LOC

- Make `ExternalAuth.exchange_code_for_tokens` and `ExternalAuth.refresh_identity_tokens` build their form with `_token_form` and their result with `_normalize_token`.
- Keep both signatures, the `TokenResponse` return type, the form keys and the `AuthException` failure surface.

**NOT in scope**: login redirects, browser binding, session projection, `authorize_identity`, `refresh_provider_tokens`, `_refresh_guard`, `token_request`, any provider-specific backend (Azure/MSAL, GitHub, Google, Okta), login scopes.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/external.py` | MODIFY | Two method bodies call the shared helpers |

---

## Codebase Contract (Anti-Hallucination)

Verified against `dev` at `0a9c802`.

### Verified Imports

```python
# inside the two methods only (function-level import):
from ..oauth2 import OAuth2ClientError, _normalize_token, _token_form  # created by TASK-383: navigator_auth/oauth2.py
# already imported at module level:
from ..exceptions import UserNotFound, AuthException, InvalidAuth  # verified: navigator_auth/backends/external.py:31
from ..identity.types import TokenResponse  # verified: navigator_auth/backends/external.py:33
```

### Existing Signatures to Use

```python
# navigator_auth/backends/external.py:128
class ExternalAuth(BaseAuthBackend):
    self._token_uri: str = ""                                    # line 154
    def identity_scopes(self) -> list:                           # line 869
    def get_identity_client(self) -> tuple:                      # line 878  -> (client_id, client_secret)
    async def exchange_code_for_tokens(self, request: web.Request, flow: dict) -> "TokenResponse":  # line 914
    async def refresh_identity_tokens(self, refresh_token: str) -> "TokenResponse":                 # line 932
    async def token_request(self, url: str, data: dict, headers: Optional[dict] = None,
                            auth: Optional[aiohttp.BasicAuth] = None) -> dict:                      # line 1610
        # raises AuthException on HTTP >= 400 or an "error" key
```

Regression tests that pin the form: `tests/unit/identity/test_link_flow.py:63-99` read `backend.token_request.await_args.kwargs["data"]`, so `data=` must stay a keyword argument.

### Does NOT Exist

- ~~module-level `from ..oauth2 import ...` in `external.py`~~ — do not add it. `navigator_auth.oauth2` imports `navigator_auth.backends.oauth2.pkce` (from TASK-387), and importing any `navigator_auth.backends.*` module loads `external.py` (verified: `python -c "import navigator_auth.backends.oauth2.pkce, sys; print('navigator_auth.backends.external' in sys.modules)"` prints `True`). A module-level import would be a cycle.
- ~~`ExternalAuth._token_form`~~, ~~`ExternalAuth.normalize_token`~~ — the helpers are module functions in `navigator_auth/oauth2.py`, not methods.
- ~~`..oauth2` meaning `navigator_auth.backends.oauth2`~~ — from `navigator_auth/backends/external.py`, `..oauth2` is the new top-level `navigator_auth/oauth2.py`; the inbound server is `.oauth2`.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/external.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/external.py#ExternalAuth.exchange_code_for_tokens",
    "sym:navigator_auth/backends/external.py#ExternalAuth.refresh_identity_tokens",
    "sym:navigator_auth/backends/external.py#ExternalAuth.token_request",
    "sym:navigator_auth/backends/external.py#ExternalAuth.get_identity_client",
    "sym:navigator_auth/backends/external.py#ExternalAuth.identity_scopes"
  ]
}
```

---

## Implementation Notes

Donor disposition: none ported here. This is the Navigator half of spec §6 row `oauth2_base.py:415-578` ("replace duplicated … with the existing Navigator API").

Behavior to preserve exactly: form keys and values, `data=` keyword, `self.identity_scopes()` passed as the scopes of the code exchange, the unrotated refresh token kept on refresh. The one intentional change: a 200 response without an access token used to raise `KeyError` from `TokenResponse.from_oauth_response`; it now raises `AuthException`, which callers already handle.

---

## Implementation Blueprint

### Steps (in order)

1. Replace the body of `exchange_code_for_tokens` — *why*: one form builder for code exchange.
2. Replace the body of `refresh_identity_tokens` — *why*: one normalization for rotation, so the manager and `ExternalAuth` agree on "keep the old refresh token".
3. Run the regression files — *why*: AC 1 and AC 7 require existing link and login tests to pass unchanged.

### `navigator_auth/backends/external.py` (MODIFY)

```python
# occurrences: 1 (verified: grep -c 'async def exchange_code_for_tokens(self, request: web.Request, flow: dict) -> "TokenResponse":' navigator_auth/backends/external.py)
# REPLACE the body of `    async def exchange_code_for_tokens(self, request: web.Request, flow: dict) -> "TokenResponse":` (verified: navigator_auth/backends/external.py:914)
    async def exchange_code_for_tokens(self, request: web.Request, flow: dict) -> "TokenResponse":
        """Generic authorization_code exchange for the identity flow."""
        from ..oauth2 import OAuth2ClientError, _normalize_token, _token_form  # lazy: avoids an import cycle

        code = request.rel_url.query.get("code")
        if not code:
            raise AuthException(f"{self._service_name}: no authorization code in callback")
        client_id, client_secret = self.get_identity_client()
        payload = await self.token_request(
            self._token_uri,
            data=_token_form(
                "authorization_code",
                client_id=client_id,
                client_secret=client_secret,
                code=code,
                redirect_uri=flow["redirect_uri"],
            ),
        )
        try:
            return _normalize_token(payload, scopes=self.identity_scopes())
        except OAuth2ClientError as err:
            raise AuthException(f"{self._service_name}: unusable token response ({err.code})") from None

# occurrences: 1 (verified: grep -c 'async def refresh_identity_tokens(self, refresh_token: str) -> "TokenResponse":' navigator_auth/backends/external.py)
# REPLACE the body of `    async def refresh_identity_tokens(self, refresh_token: str) -> "TokenResponse":` (verified: navigator_auth/backends/external.py:932)
    async def refresh_identity_tokens(self, refresh_token: str) -> "TokenResponse":
        """Generic refresh_token grant; providers may rotate the token."""
        from ..oauth2 import OAuth2ClientError, _normalize_token, _token_form  # lazy: avoids an import cycle

        client_id, client_secret = self.get_identity_client()
        payload = await self.token_request(
            self._token_uri,
            data=_token_form(
                "refresh_token", client_id=client_id, client_secret=client_secret, refresh_token=refresh_token
            ),
        )
        try:
            return _normalize_token(payload, previous_refresh_token=refresh_token)
        except OAuth2ClientError as err:
            raise AuthException(f"{self._service_name}: unusable token response ({err.code})") from None
```

**Why**: the function-level import is mandatory (see "Does NOT Exist"). `from None` keeps the response payload out of the traceback chain. Nothing else in the class changes: the browser binding, guards and scope handling are out of scope.

### FILL IN checklist

- [ ] `external.py` — none in the code above. Confirm with the regression tests that `_token_form` emits `client_secret` even when it is `None` (today's behavior); if it does not, fix TASK-383's helper call here with `include_secret=True`, never by changing the keys.

---

## Acceptance Criteria

- [ ] AC 1 (part) / AC 7 — the two regression files below and `tests/unit/identity/test_token_response.py` pass with no test edited.
- [ ] `grep -c "from ..oauth2 import" navigator_auth/backends/external.py` is 2 and both hits are inside a method body.
- [ ] `python -c "import navigator_auth.backends.external, navigator_auth.oauth2"` and `python -c "import navigator_auth.oauth2, navigator_auth.backends.external"` both succeed.
- [ ] No linting errors from the linters the repository configures.

---

## Validation Commands

- `pytest tests/unit/identity/test_link_flow.py tests/unit/identity/test_identity_refresh.py -q`

---

## Test Specification

Also run `pytest tests/unit/identity/test_token_response.py -q` (outside the feature contract) and record the result. No new test file: the existing `TestExchangeAndRefresh` cases in `tests/unit/identity/test_link_flow.py` are the regression contract (form `grant_type`, `redirect_uri`, kept refresh token). Run each provider file one at a time with a shell `timeout` if you extend the run; the one-process full suite hangs in this repository.

---

## Agent Instructions

1. Work in the FEAT-142 feature worktree (`parrot sdd worktree ensure --slug oauth2-outbound-identity --feature-id FEAT-142`), never on `dev`. Read the spec and confirm every Depends-on task is `"done"` in `sdd/tasks/index/oauth2-outbound-identity.json`.
2. Verify the Codebase Contract before writing code: re-run the `grep -c` of every anchor and re-read every cited signature. Line numbers shift once dependencies land; refresh them in this file first. Never use an import, attribute or method that is not listed without verifying it exists.
3. Mark TASK-384 `"in-progress"` in the index (set `started_at`) and commit only that index file.
4. Start from the Implementation Blueprint, complete every `# FILL IN:` marker and never change a signature, class name or path the blueprint fixes. Add no public symbol, file or dependency beyond this task's table.
5. Run the Validation Commands and check each acceptance criterion. Save the output under `artifacts/logs/`. Stage only the files this task lists (never `git add .` / `-A`) and commit.
6. Close with `parrot sdd task close TASK-384 oauth2-outbound-identity verified`, fill in the Completion Note and commit the SDD state.

---

## Completion Note


- Task: TASK-384
- Feature: oauth2-outbound-identity
- Implementation SHA: e299cd18d9003c5233e0166996decc3d78cea812
- Closed at (UTC): 2026-12-27T10:31:11+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: haiku · Backend: native · Model: haiku · Attempts: 1 · Duration: 52s · Tokens: n/a |
