# HOTFIX-OAUTH-XSS-1: Never take `action_url` from the query; escape `login.html`

**Feature**: BRIEF-oauth2-login-action-url-xss — OAuth2 login page XSS
**Spec**: `sdd/briefs/oauth2-login-action-url-xss.brief.md`
**Status**: pending
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned

---

## Context
See brief. Single chunk: handler fix, template hardening, tests, release notes.

## Scope
1. In `auth_login` GET (`navigator_auth/backends/oauth2/backend.py` ~2124-2145): after building `data`, `data.pop("action_url", None)` is NOT enough as a design — set `data["action_url"] = str(request.app.router["nav_oauth2_login"].url_for())` unconditionally, overriding any query value (same as `_render_login_error`, :2014). Keep `provider` handling and `upstream_providers` unchanged.
2. `templates/oauth/login.html`: wrap the whole document in `{% autoescape true %}` ... `{% endautoescape %}` (as `mfa.html`); remove the now-redundant `|e` filters (`error|e`, `action_url|e`, `device_user_code|e`, `provider|e`) to avoid double escaping; in the provider `<a href>` apply `|urlencode` to every value interpolated into the query string (`provider`, `response_type`, `client_id`, `redirect_uri`, `scope`, `state`, `code_challenge`, `code_challenge_method`, `nonce`, `prompt`, `resource`). Verify the template engine's `urlencode` filter exists first; if not, use `|urlencode` equivalent available in the Jinja2 env actually used by `self._parser`.
3. Tests in new `tests/test_oauth2_login_action_url_xss.py` using `aiohttp.test_utils.make_mocked_request` (or the aiohttp test client) against the real handler/template:
   - hostile `action_url` (e.g. `"><script>x</script>` and `https://evil.example/`) is ignored: rendered form action equals the login route path, hostile string absent.
   - hostile `client_id`, `state`, `device_user_code`, `redirect_uri` render escaped (no raw `<script>`/unescaped quotes) in hidden inputs, and url-encoded inside the provider link.
   - legitimate authorize request and device flow (`device_user_code` + azure/adfs provider) still render the correct action and provider forms.
   - Mutation proof: revert the handler fix and the template change independently; the relevant tests must go RED. Record evidence in Completion Notes.
4. `CHANGELOG.md` entry under `# Unreleased` (security fix) and bump `navigator_auth/version.py` `__version__` from `0.29.6` to `0.29.7`.

**NOT in scope**: scope enforcement, access gate, other templates, `_start_upstream_login`.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/oauth2/backend.py` | MODIFY | server-side action_url in auth_login GET |
| `templates/oauth/login.html` | MODIFY | autoescape, drop `\|e`, `\|urlencode` in link |
| `tests/test_oauth2_login_action_url_xss.py` | CREATE | RED/GREEN tests |
| `CHANGELOG.md` | MODIFY | security fix entry |
| `navigator_auth/version.py` | MODIFY | 0.29.6 -> 0.29.7 |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from aiohttp.test_utils import make_mocked_request  # used in tests/test_mfa_auth_login_integration.py:14
```

### Existing Signatures to Use
```python
# navigator_auth/backends/oauth2/backend.py (origin/dev d9a4ec6)
async def auth_login(self, request: web.Request): ...            # :2124
async def _render_login_error(self, request, data: dict, error: str, *, status: int = 401): ...  # :2008
params["action_url"] = str(request.app.router["nav_oauth2_login"].url_for())  # :2014
router.add_route("*", self.login_uri, self.auth_login, name="nav_oauth2_login")  # :359
# navigator_auth/version.py:7
__version__ = "0.29.6"
```

### Does NOT Exist
- ~~a query-driven `action_url` feature~~ — nothing legitimate reads it; no caller depends on it.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/backends/oauth2/backend.py", "action": "MODIFY"},
    {"path": "templates/oauth/login.html", "action": "MODIFY"},
    {"path": "tests/test_oauth2_login_action_url_xss.py", "action": "CREATE"},
    {"path": "CHANGELOG.md", "action": "MODIFY"},
    {"path": "navigator_auth/version.py", "action": "MODIFY"}
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/oauth2/backend.py#Oauth2Provider.auth_login"
  ]
}
```

## Acceptance
- `pytest tests/test_oauth2_login_action_url_xss.py tests/test_mfa_auth_login_integration.py tests/test_oauth2_auth_login_inactive.py -q` green; new tests RED with fix reverted.

## Validation Commands

- `pytest tests/test_oauth2_login_action_url_xss.py -q`
- `pytest tests/test_mfa_auth_login_integration.py -q`
- `pytest tests/test_oauth2_auth_login_inactive.py -q`
