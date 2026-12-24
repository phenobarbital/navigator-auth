# TASK-289: Consent CSRF form token

**Feature**: FEAT-130 — OAuth2 backend fixes (consent CSRF, device verification)
**Spec**: `sdd/specs/oauth2-backend-fixes.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:d344c833ab3c`

---

## Context

Spec §3 Module 1. With `ENABLE_CSRF_PROTECTION` on, `csrf_middleware` wants the token in the `X-CSRF-Token`
header, which the server-rendered `oauth/consent.html` form cannot send, so `POST /oauth2/consent` gets 403
and the 3LO flow cannot finish. Decision (spec §2, §8): keep the signed double-submit scheme and accept the
submitted half from a hidden form field.

---

## Scope

**Ladder**: R7 · reuses `generate_csrf_token` / `verify_csrf_token` (`navigator_auth/libs/csrf.py:32`) · est. 45 LOC

- Add `CSRF_FORM_FIELD`, `CSRF_REQUEST_KEY`, `csrf_form_token()` and `_form_csrf_token()` to `navigator_auth/middlewares/csrf.py`.
- Give `_valid_csrf_request` the optional keyword `submitted`; it stays synchronous.
- In `csrf_middleware`: read the form field only when the header is absent; issue the token stashed under `CSRF_REQUEST_KEY` instead of generating another.
- In `Oauth2Provider.consent` (GET): pass `csrf_token` to the template and set `Cache-Control: no-store`.
- Add the hidden input to `templates/oauth/consent.html`.
- Tests: the seven Module 1 rows of spec §4; make the 3LO helper submit the rendered field.

**NOT in scope**: the device form (`/oauth2/device` is excluded from auth, so the middleware never checks it); any new setting in `conf.py`; exempting the consent route.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/middlewares/csrf.py` | MODIFY | Form-field fallback and token helper |
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | `consent` GET renders the token |
| `templates/oauth/consent.html` | MODIFY | Hidden `csrf_token` input |
| `tests/test_csrf_middleware.py` | MODIFY | Six new unit tests |
| `tests/test_oauth2_3lo_example.py` | MODIFY | Consent POST carries the rendered token; consent GET test |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from ..libs.csrf import generate_csrf_token, verify_csrf_token   # verified: navigator_auth/middlewares/csrf.py:36
from navigator_session import SESSION_ID                        # verified: navigator_auth/middlewares/csrf.py:25
from aiohttp import web, hdrs                                   # verified: navigator_auth/middlewares/csrf.py:24
# new import in backend.py (navigator_auth/middlewares/csrf.py imports only ..conf and ..libs.csrf, so no cycle):
from ...middlewares.csrf import csrf_form_token
```

### Existing Signatures to Use
```python
# navigator_auth/middlewares/csrf.py
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})                     # line 38
def _is_cookie_only_session(request: web.Request) -> bool:                         # line 41
def _valid_csrf_request(request: web.Request, session_id: Optional[str]) -> bool:  # line 55
async def csrf_middleware(request, handler) -> web.StreamResponse:                 # line 66
# names already imported there from ..conf: ENABLE_CSRF_PROTECTION, CSRF_COOKIE_NAME, CSRF_HEADER_NAME,
# CSRF_COOKIE_MAX_AGE, SECRET_KEY, PREFERRED_AUTH_SCHEME, AUTH_MECHANISM_KEY, AUTH_MECHANISM_COOKIE

# navigator_auth/libs/csrf.py
def generate_csrf_token(secret, session_id: str) -> str:            # line 32
def verify_csrf_token(secret, session_id: str, token: str) -> bool: # line 42

# navigator_auth/backends/oauth2/backend.py — class Oauth2Provider
async def get_payload(self, request):          # line 580 (GET → dict of the query)
async def consent(self, request: web.Request): # line 1820
#   line 1823: return await self._parser.view(filename="oauth/consent.html", params=data)

# tests/test_csrf_middleware.py
SECRET, SESSION_ID                              # lines 32-33
async def _ok_handler(_request)                 # line 148
def _authenticated(method, path, mechanism=None, **kwargs)  # line 248
# tests/test_oauth2_3lo_example.py
async def _login_and_get_tokens(client, example) -> dict   # line 108; consent POST at line 130
```

### Does NOT Exist
- ~~`CSRF_FORM_FIELD` / `CSRF_REQUEST_KEY` in `navigator_auth/conf.py`~~ — they are module constants of `navigator_auth/middlewares/csrf.py`, created here.
- ~~`csrf_form_token`~~, ~~`_form_csrf_token`~~ — created here.
- ~~an async `_valid_csrf_request`~~ — it must stay synchronous; existing tests call it directly.
- ~~a `csrf_token` input in `consent.html`~~ — absent today.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/middlewares/csrf.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/backends/oauth2/backend.py",
      "action": "MODIFY"
    },
    {
      "path": "templates/oauth/consent.html",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_csrf_middleware.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_oauth2_3lo_example.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/middlewares/csrf.py#_valid_csrf_request",
    "sym:navigator_auth/middlewares/csrf.py#csrf_middleware",
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.consent"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- Header wins over the form field. The form field is read only for `application/x-www-form-urlencoded` and `multipart/form-data`.
- `_form_csrf_token` never raises: a body that cannot be parsed yields `None` (→ 403).
- `hmac.compare_digest` for the cookie/submitted comparison, as today.
- All existing tests in `tests/test_csrf_middleware.py` must pass unmodified.

---

## Implementation Blueprint

### Steps (in order)
1. Edit `navigator_auth/middlewares/csrf.py` — *why*: the middleware is the single place the token pair is checked.
2. Edit `consent` and the template — *why*: the form must carry the value the browser's cookie will hold.
3. Add the unit tests, then fix the 3LO helper — *why*: the 3LO test skips without Redis, so the unit tests are the proof that always runs.

### `navigator_auth/middlewares/csrf.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'UNSAFE_METHODS = frozenset' navigator_auth/middlewares/csrf.py)
# AFTER — insert below `UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})` (verified: navigator_auth/middlewares/csrf.py:38)
CSRF_FORM_FIELD = "csrf_token"
CSRF_REQUEST_KEY = "csrf_form_token"
_FORM_CONTENT_TYPES = frozenset({"application/x-www-form-urlencoded", "multipart/form-data"})


def csrf_form_token(request: web.Request) -> Optional[str]:
    """Return the CSRF token a server-rendered form must embed for this request.

    Returns the request's CSRF cookie when it verifies for the session id; otherwise a new
    token, stored under ``request[CSRF_REQUEST_KEY]`` so csrf_middleware sets exactly that
    value as the cookie. None when protection is disabled or there is no session id.
    """
    session_id = request.get(SESSION_ID)
    if not ENABLE_CSRF_PROTECTION or not session_id:
        return None
    current = request.cookies.get(CSRF_COOKIE_NAME)
    if current and verify_csrf_token(SECRET_KEY, session_id, current):
        return current
    token = request.get(CSRF_REQUEST_KEY) or generate_csrf_token(SECRET_KEY, session_id)
    request[CSRF_REQUEST_KEY] = token
    return token


async def _form_csrf_token(request: web.Request) -> Optional[str]:
    """Return the CSRF_FORM_FIELD value of a urlencoded or multipart body, else None."""
    if request.content_type not in _FORM_CONTENT_TYPES:
        return None
    try:
        value = (await request.post()).get(CSRF_FORM_FIELD)
    except Exception:  # noqa: BLE001 - an unreadable body is an invalid token, not a 500
        return None
    return value if isinstance(value, str) and value else None
```
```python
# occurrences: 1 (verified: grep -c 'def _valid_csrf_request' navigator_auth/middlewares/csrf.py)
# REPLACE the function at navigator_auth/middlewares/csrf.py:55-62
def _valid_csrf_request(request: web.Request, session_id: Optional[str], submitted: Optional[str] = None) -> bool:
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)
    header_token = request.headers.get(CSRF_HEADER_NAME) or submitted
    # the remaining four lines are unchanged
```
```python
# occurrences: 1 (verified: grep -c 'and not _valid_csrf_request(request, request.get(SESSION_ID))' navigator_auth/middlewares/csrf.py)
# REPLACE the `if (...)` block at navigator_auth/middlewares/csrf.py:73-79 with:
    if ENABLE_CSRF_PROTECTION and request.method in UNSAFE_METHODS and _is_cookie_only_session(request):
        submitted = None
        if not request.headers.get(CSRF_HEADER_NAME):
            submitted = await _form_csrf_token(request)
        if not _valid_csrf_request(request, request.get(SESSION_ID), submitted):
            raise web.HTTPForbidden(reason="Missing or invalid CSRF token")
```
```python
# occurrences: 1 (verified: grep -c 'token = generate_csrf_token(SECRET_KEY, session_id)' navigator_auth/middlewares/csrf.py)
# REPLACE that line (navigator_auth/middlewares/csrf.py:88) with:
                token = request.get(CSRF_REQUEST_KEY) or generate_csrf_token(SECRET_KEY, session_id)
```
**Why**: the cookie is issued after the handler ran; reusing the stashed value is what makes the rendered field and the cookie equal (AC4). Reading the body only when the header is absent keeps header clients on the old path (AC3).

### `navigator_auth/backends/oauth2/backend.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'return await self._parser.view(filename="oauth/consent.html", params=data)' navigator_auth/backends/oauth2/backend.py)
# REPLACE that line (navigator_auth/backends/oauth2/backend.py:1823) with:
            params = dict(data)
            params["csrf_token"] = csrf_form_token(request) or ""
            page = await self._parser.view(filename="oauth/consent.html", params=params)
            page.headers["Cache-Control"] = "no-store"
            return page
# and add near the other package imports at the top of the file:
from ...middlewares.csrf import csrf_form_token
```
**Why**: `dict(data)` so a `csrf_token` query parameter can never override the server value; no-store because the page now holds a session-bound token.

### `templates/oauth/consent.html` (MODIFY)
```html
<!-- occurrences: 1 (verified: grep -c 'name="resource"' templates/oauth/consent.html) -->
<!-- AFTER — insert below `<input type="hidden" name="resource" value="{{ resource }}">` (verified: consent.html:30) -->
    <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
```

### `tests/test_csrf_middleware.py` (MODIFY)
```python
# APPEND at the end of the file. Import csrf_form_token from navigator_auth.middlewares.csrf.
def _form_request(token_field=None, cookie=None, content_type="application/x-www-form-urlencoded"):
    """Cookie-mechanism POST whose request.post() returns the given form."""
    # FILL IN: build with _authenticated("POST", "/oauth2/consent", AUTH_MECHANISM_COOKIE, headers=...) and
    # stub request.post (AsyncMock) and content type — bounded by: no real payload parsing needed.

# test_middleware_accepts_form_field_token, test_middleware_rejects_form_field_mismatch (two cases: differs
# from cookie; signed for another session), test_middleware_ignores_form_field_for_json,
# test_csrf_form_token_reuses_valid_cookie, test_csrf_form_token_minted_value_becomes_cookie,
# test_csrf_form_token_none_without_session
# FILL IN: test bodies — bounded by spec §4 rows and AC1–AC4.
```

### `tests/test_oauth2_3lo_example.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'approved = await client.post("/oauth2/consent"' tests/test_oauth2_3lo_example.py)
# BEFORE that line (line 130): GET the consent page and read the hidden field.
    consent_page = await client.get(authorize_response.headers["Location"])
    assert consent_page.status == 200
    # FILL IN: extract the csrf_token input value from (await consent_page.text()) with a regex and add it to
    # the POST data — bounded by AC1; assert the value is non-empty (spec §7: session id must be present).
```
Also add `test_consent_get_renders_csrf_token` here (or in `tests/test_csrf_middleware.py` with a mocked provider if the Redis fixture is unavailable): the GET passes `csrf_token` and sets no-store.

### FILL IN checklist
- [ ] `_form_request` helper — mocked form body; no real parsing
- [ ] six middleware/helper test bodies — spec §4, AC1–AC4
- [ ] 3LO helper token extraction and `test_consent_get_renders_csrf_token` — AC1

---

## Acceptance Criteria

- [ ] Spec AC1–AC4 hold.
- [ ] Every pre-existing test in `tests/test_csrf_middleware.py` passes unmodified.
- [ ] No setting added to `navigator_auth/conf.py`; no symbol beyond the blueprint.

---

## Validation Commands

- `pytest tests/test_csrf_middleware.py -q`
- `pytest tests/test_oauth2_3lo_example.py -q`

---

## Test Specification

See the blueprint blocks for `tests/test_csrf_middleware.py` and `tests/test_oauth2_3lo_example.py`.

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug oauth2-backend-fixes --feature-id FEAT-130`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in `sdd/tasks/index/oauth2-backend-fixes.json`
4. **Verify the Codebase Contract** before writing any code; if a line number moved, re-locate the anchor and update the contract first
5. **Update status** in `sdd/tasks/index/oauth2-backend-fixes.json` → `"in-progress"` (set `started_at`) and commit only that index file
6. **Implement** from the Implementation Blueprint; complete every `# FILL IN:` marker; never change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-289 oauth2-backend-fixes verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-289
- Feature: oauth2-backend-fixes
- Implementation SHA: d5af2ff67cdb2bc214adf6b609689c989136fd32
- Closed at (UTC): 2026-12-24T02:51:31+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | tests/test_oauth2_3lo_example.py :: command=pytest tests/test_oauth2_3lo_example.py -q :: prerequisite=Redis server and settings/settings.py |
| seat_summary | Seat: gpt-5.6-sol · Backend: codex · Model: gpt-5.6-sol · Attempts: 1 · Duration: 316.9s · Tokens: n/a |
