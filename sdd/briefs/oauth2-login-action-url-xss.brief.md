---
kind: brief
slug: oauth2-login-action-url-xss
key: OAUTH-XSS
base_branch: dev
source:
  type: file
  ref: fieldsync/artifacts/reviews/jose-prs-2026-12-19/pending-1258-gate-and-auth.md (section c)
  url: null
jira_issue_key: null
ledger_issue: null
ledger_issues: []
claim_actor: null
created: "2026-12-19"
---

# Brief: OAuth2 login page — stop reflecting `action_url` from the query (XSS)

## Problem
`GET /oauth2/login?action_url=<hostile>` renders the hostile value into `<form action>` and the
provider `<a href>` of `templates/oauth/login.html`, so an attacker-crafted link can post the
user's credentials to another origin or inject markup. Source: fieldsync review, section (c) —
"XSS upstream: sigue en origin/dev de navigator-auth".

## Root cause
`auth_login` (GET) copies every query parameter into the template context
(`data = {key: val for ... request.query.items()}`) and renders it as-is, so the caller controls
`action_url`. The error path already sets it server-side. `login.html` has no `autoescape`
block (unlike `mfa.html`), escapes only some values with `|e`, and interpolates unencoded values
into the provider link's query string.

Anchors verified on origin/dev (d9a4ec6):
- `navigator_auth/backends/oauth2/backend.py:2124` `async def auth_login`; `:2127` `data = {... request.query.items()}`; `:2144` `data["upstream_providers"] = ...`; `:2145` render with `params=data`.
- `navigator_auth/backends/oauth2/backend.py:2008` `_render_login_error`; `:2014` `params["action_url"] = str(request.app.router["nav_oauth2_login"].url_for())` (the pattern to copy).
- `navigator_auth/backends/oauth2/backend.py:359` route `nav_oauth2_login`.
- `templates/oauth/login.html:23` `<form ... action="{{ action_url }}">`, `:51` `action="{{ action_url|e }}"`, `:61` provider `<a href="{{ action_url }}?provider=...&client_id={{ client_id }}...">`.
- `templates/oauth/mfa.html:1` `{% autoescape true %}` ... `:34` `{% endautoescape %}`.

## Research findings
- `_render_mfa_page` (~:2057) already sets `action_url` server-side; only `auth_login` GET leaks it.
- `_start_upstream_login` / `_start_device_upstream_login` consume `data` but never render it; untouched.
- Existing tests to model on: `tests/test_mfa_auth_login_integration.py` (uses `make_mocked_request`), `tests/test_oauth2_auth_login_inactive.py`.
- Version on origin/dev is `0.29.6` (`navigator_auth/version.py:7`); the main checkout is stale at 0.29.5. Next patch: 0.29.7. `CHANGELOG.md` starts with `# Unreleased`.

## Assumptions
- No interview (`--no-interview`). Scope is closed per the requester: no scope enforcement, no access gate, no other templates.
- Dropping `|e` under `{% autoescape true %}` is required to avoid double escaping.
- The form `action` must stay the real login route so legitimate authorize and device flows still post correctly.

## Fix plan
- HOTFIX-OAUTH-XSS-1 — server-side `action_url` in `auth_login` GET; autoescape + `|urlencode` in `login.html`; RED/GREEN tests; CHANGELOG + bump 0.29.7.

## Validation commands
- `pytest tests/test_oauth2_login_action_url_xss.py -q`
- `pytest tests/test_mfa_auth_login_integration.py -q`
- `pytest tests/test_oauth2_auth_login_inactive.py -q`
