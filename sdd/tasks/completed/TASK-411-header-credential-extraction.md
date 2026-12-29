# TASK-411: Extract Basic and BasicEncrypted header credentials in BasicAuth

**Feature**: FEAT-145 — Basic and BasicEncrypted headers for BasicAuth login
**Spec**: `sdd/specs/basicauth-authorization-headers.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-8h)
**Depends-on**: none
**Assigned-to**: unassigned

---
## Context

Spec §3 Module 1, §2 "Dispatch and validation order" steps 1, 2 and 4–7 (G1, G2, G4; AC1–AC4, AC6).
`BasicAuth.get_payload` reads credentials from the body or an encrypted query only. This task teaches it to take
them from one `Authorization` header, in the format that matches the startup value of `AUTH_BASIC_SECURITY`. It also
adds the side-effect-free scheme detector that TASK-412 uses to route the login.

---

## Scope

**Ladder**: R7 · reuses `_open_envelope` (`navigator_auth/backends/basic.py:177`) and stdlib `base64.b64decode` · est. 85 LOC

- Add `BasicAuth._basic_login_scheme` (static): recognize both schemes case-insensitively in every field and every
  comma-separated member, including a bare scheme, without decoding or reading anything else.
- Add `BasicAuth._basic_login_token` (static, private): the step 2 framing check — POST, one field, one scheme,
  spaces, one token. TASK-412 calls it too, so that a malformed header is 400 before a missing backend is 401.
- Add `BasicAuth._header_payload`: refuse query credentials and any body that is not proof-only, then decode the
  header for the startup mode and return the real `[username, password]`.
- Branch to it first in `get_payload`. A request without these schemes keeps every existing rule.
- Tests in `tests/test_basic_auth.py`: the unit families `test_basic_login_scheme`, `test_basic_pair`,
  `test_basic_header_modes`, `test_basic_header_sources` and the live header logins of spec §4.

**NOT in scope**: login routing, `X-Auth-Method`, `X-Token`, `X-API-KEY` and `auth`/`apikey` query conflicts (TASK-412);
the guide (TASK-413); the handshake, envelope cryptography, guard, MFA or session code; OAuth2 client authentication.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/basic.py` | MODIFY | Scheme detector, framing check, header extraction, first branch of `get_payload` |
| `tests/test_basic_auth.py` | MODIFY | Unit and live tests for both headers |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `063426b` (branch `dev`). Verify anything not listed here before using it.

### Verified Imports
```python
# navigator_auth/backends/basic.py — already there
from typing import Optional                                   # :9
from aiohttp import web                                       # :10 (this task adds hdrs)
from .. import conf as auth_conf                              # :17
from ..exceptions import InvalidAuth                          # :22-30
from ..libs.credential_envelope import CredentialHandshake, ENVELOPE_FIELD   # :34
# to add
import base64                                                 # stdlib
import re                                                     # stdlib
from aiohttp import hdrs, web                                 # same form as navigator_auth/auth.py:25
from ..libs.credential_envelope import ENVELOPE_MAX_LENGTH    # navigator_auth/libs/credential_envelope.py:34 (4096)

# tests/test_basic_auth.py — already there
import asyncio, base64, json, secrets, pytest, pytest_asyncio # :14-21
from aiohttp import web                                       # :22
from aiohttp.test_utils import TestServer, TestClient         # :23 (this task adds make_mocked_request)
from navigator_auth.backends.basic import BasicAuth           # :25
from tests.test_credential_envelope import make_envelope      # :26
```

### Existing Signatures to Use
```python
# navigator_auth/backends/basic.py
class BasicAuth(BaseAuthBackend):                             # :64
    pwd_atrribute: str = "password"                           # :68 (sic: this spelling)
    _credentials_required: bool = False                       # :74, set by configure() at :88 — the startup snapshot
    async def _open_envelope(self, envelope) -> list: ...     # :177, InvalidAuth(400) or web.HTTPServiceUnavailable
    async def _login_proof(self, request) -> LoginProof: ...  # :221, re-reads request.json() / request.post()
    async def get_payload(self, request): ...                 # :245, only caller is authenticate() at :467
    async def _encrypted_payload(self, data) -> list: ...     # :293, body only — leave it alone
    async def authenticate(self, request): ...                # :464, re-raises InvalidAuth and HTTPServiceUnavailable;
                                                              #       any other exception text reaches the client
# navigator_auth/backends/abstract.py:73
username_attribute: str = AUTH_USERNAME_ATTRIBUTE
# navigator_auth/conf.py:397-398
AUTH_USERNAME_ATTRIBUTE, AUTH_PASSWORD_ATTRIBUTE              # read as auth_conf.<NAME>
# navigator_auth/exceptions.py:78
class InvalidAuth(AuthException):
    def __init__(self, message: str = None, status=401): ...  # always pass status=400 here
# navigator_auth/libs/credential_envelope.py:109
async def open(self, envelope: str, fields: tuple[str, str]) -> tuple[str, str]: ...   # refuses > 4096 characters
# navigator_auth/libs/login_attempts.py:236 — proof fields are exactly "pow" and "unlock_code"

# tests/test_basic_auth.py
async def live_app(): ...                                     # :76, module fixture, flag off, user TEST_USERNAME
async def secure_app(): ...                                   # :146, module fixture, flag on, user SECURE_USERNAME, .backend
async def _envelope(client, password=TEST_PASSWORD) -> str    # :204
LOGIN_URL, BASIC_HEADERS                                      # :1478-1479
def _guard_failures(backend, monkeypatch) -> list             # :1482
```

### Does NOT Exist
- ~~`BasicAuth._header_payload`~~, ~~`_basic_login_scheme`~~, ~~`_basic_login_token`~~ — this task creates them.
- ~~`BasicAuth.pwd_attribute`~~ — the attribute is spelled `pwd_atrribute`.
- ~~A shared Basic parser to reuse~~ — the OAuth2 helper (`_merge_basic_auth`) reads client secrets and
  `extract_troc_v2` owns another scheme. Do not call or change either.
- ~~`aiohttp.BasicAuth.decode` as the parser~~ — it is lenient; the spec requires canonical Base64 and strict UTF-8.

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {"path": "navigator_auth/backends/basic.py", "action": "MODIFY"},
    {"path": "tests/test_basic_auth.py", "action": "MODIFY"}
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/basic.py#BasicAuth.get_payload",
    "sym:navigator_auth/backends/basic.py#BasicAuth._open_envelope"
  ]
}
```

---

## Implementation Notes

- Every refusal is `InvalidAuth(<fixed text>, status=400)` raised with `from None`. Never put the header, the decoded
  pair, the envelope or a decoder message in an exception or a log record.
- Use `self._credentials_required`, never `auth_conf.AUTH_BASIC_SECURITY`: two applications in one process can differ.
- Do not store the token or the pair on the request.
- Everything that can refuse the request runs before `_open_envelope`: opening spends the key.
- After this task alone, a header login works with `X-Auth-Method: BasicAuth`. Without the selector the backend loop
  still applies until TASK-412, so tests here always send the selector.
- FEAT-144 (TASK-403) parses Basic on marked resource routes in `navigator_auth/backends/api.py`. No shared code.

---

## Implementation Blueprint

> Write each block to its path nearly verbatim, then complete every `# FILL IN:` marker. Never change a signature,
> class name or file path fixed here.

### Steps (in order)
1. Add the imports and module constants — *because* the bounds derive from `ENVELOPE_MAX_LENGTH`, not from a literal.
2. Add the three helpers above `get_payload` — *because* the detector and the framing check must stay free of I/O.
3. Branch at the top of `get_payload` — *because* a recognized header is terminal, whatever the method or body.
4. Write the unit tests, then the live tests, and run the Validation Commands.

### `navigator_auth/backends/basic.py` (MODIFY) — imports and constants
```python
# occurrences: 1 (verified: grep -cx 'import logging' navigator_auth/backends/basic.py)
# REPLACE `import logging` (verified: navigator_auth/backends/basic.py:6) WITH
import base64
import logging
import re

# occurrences: 1 (verified: grep -cx 'from aiohttp import web' navigator_auth/backends/basic.py)
# REPLACE `from aiohttp import web` (verified: navigator_auth/backends/basic.py:10) WITH
from aiohttp import hdrs, web

# occurrences: 1 (verified: grep -c 'from ..libs.credential_envelope import CredentialHandshake, ENVELOPE_FIELD')
# REPLACE that line (verified: navigator_auth/backends/basic.py:34) WITH
from ..libs.credential_envelope import CredentialHandshake, ENVELOPE_FIELD, ENVELOPE_MAX_LENGTH

# occurrences: 1 (verified: grep -c 'JTI_INDEX_PREFIX = "auth:user:jti:"' navigator_auth/backends/basic.py)
# AFTER — insert below `JTI_INDEX_PREFIX = "auth:user:jti:"` (verified: navigator_auth/backends/basic.py:53)

# FEAT-145 — login credentials in the Authorization header.
_BASIC_SCHEMES = ("basic", "basicencrypted")
_BASIC_FIELD = re.compile(r"(?:basic|basicencrypted) +([^\s,]+)", re.IGNORECASE)
#: Username of a Basic pair whose password is an encrypted envelope.
_BASIC_MARKER = "encrypted"
#: Base64 length of the marker, its colon and the longest envelope (5476).
_BASIC_TOKEN_MAX = 4 * ((ENVELOPE_MAX_LENGTH + len(_BASIC_MARKER) + 1 + 2) // 3)
_PROOF_FIELDS = frozenset(("pow", "unlock_code"))
```
**Why**: The size bound is the spec's 5,476 characters, written as its derivation. The pattern is used with
`fullmatch`, so a tab, inner whitespace, a comma or a missing token fails.

### `navigator_auth/backends/basic.py` (MODIFY) — helpers
```python
# occurrences: 1 (verified: grep -c '    async def get_payload(self, request):' navigator_auth/backends/basic.py)
# BEFORE — insert above `    async def get_payload(self, request):` (verified: navigator_auth/backends/basic.py:245)
    @staticmethod
    def _basic_login_scheme(request: web.Request) -> Optional[str]:
        """Return ``basic``, ``basicencrypted`` or None, recognizing malformed attempts too.

        Every field and every comma-separated member is inspected; nothing is decoded or consumed.
        """
        for value in request.headers.getall(hdrs.AUTHORIZATION, []):
            for member in value.split(","):
                words = member.split(None, 1)
                if words and words[0].lower() in _BASIC_SCHEMES:
                    return words[0].lower()
        return None

    @staticmethod
    def _basic_login_token(request: web.Request) -> str:
        """Return the token of the only Authorization field of a POST login.

        Raises:
            InvalidAuth: Status 400 for another method or a malformed or repeated field.
        """
        values = request.headers.getall(hdrs.AUTHORIZATION, [])
        value = values[0].strip(" \t") if len(values) == 1 else ""
        match = _BASIC_FIELD.fullmatch(value) if value.isascii() else None
        if request.method != hdrs.METH_POST or match is None:
            raise InvalidAuth("Invalid Authorization header", status=400)
        return match.group(1)

    async def _header_payload(self, request: web.Request, scheme: str) -> list[str]:
        """Return ``[user, password]`` from the Authorization header, the only source allowed.

        Args:
            request: The login request.
            scheme: The scheme found by :meth:`_basic_login_scheme`.

        Raises:
            InvalidAuth: Status 400 for a malformed, mixed or disabled credential.
            web.HTTPServiceUnavailable: The handshake store is unavailable.
        """
        token = self._basic_login_token(request)
        # FILL IN: refuse with InvalidAuth("Conflicting login credentials", status=400) when request.query holds
        #   "username", "password", ENVELOPE_FIELD, self.username_attribute, self.pwd_atrribute or
        #   auth_conf.AUTH_USERNAME_ATTRIBUTE / AUTH_PASSWORD_ATTRIBUTE, even empty — bounded by §2 step 4
        # FILL IN: raw = await request.read(); empty is allowed for any content type. Otherwise accept only a JSON
        #   object or an application/x-www-form-urlencoded form whose keys are a subset of _PROOF_FIELDS. Any
        #   reader error (Exception), other media type or other key is the same 400 — bounded by §2 step 4.
        #   Read through request.json() / request.post(), which cache, because _login_proof reads the body again.
        if scheme == "basicencrypted":
            if not self._credentials_required:
                raise InvalidAuth("Encrypted credentials are not enabled", status=400)
            return await self._open_envelope(token)
        user, password = self._basic_pair(token)
        if not self._credentials_required:
            if user == _BASIC_MARKER and password.startswith("v1."):
                raise InvalidAuth("Encrypted credentials are not enabled", status=400)
            return [user, password]
        if user != _BASIC_MARKER:
            raise InvalidAuth("Encrypted credentials required", status=400)
        return await self._open_envelope(password)

    @staticmethod
    def _basic_pair(token: str) -> tuple[str, str]:
        """Decode a canonical Base64 ``username:password`` pair; InvalidAuth(400) for anything else."""
        # FILL IN: refuse len(token) > _BASIC_TOKEN_MAX before decoding; base64.b64decode(token, validate=True);
        #   require base64.b64encode(raw).decode("ascii") == token; raw.decode("utf-8") strictly; refuse control
        #   characters (C0, DEL and C1); split at the FIRST colon; both parts nonempty. Keep spaces and further
        #   colons of the password. binascii.Error and UnicodeDecodeError are both ValueError.
        #   One error for every case: InvalidAuth("Invalid Basic credentials", status=400) from None
        #   — bounded by §2 step 5 and AC1
        raise InvalidAuth("Invalid Basic credentials", status=400)
```
**Why this shape**: The order is fixed by §2: framing, then conflicting sources, then mode and decoding, then the
opener. Nothing before `_open_envelope` may touch the handshake store, so a refused request leaves the envelope usable.
The final `raise` of `_basic_pair` is a stub: it becomes the `from None` path of the finished parser.

### `navigator_auth/backends/basic.py` (MODIFY) — `get_payload`
```python
# occurrences: 1 (verified: grep -cx '        ctype = request.content_type' navigator_auth/backends/basic.py)
# BEFORE — insert above `        ctype = request.content_type` (verified: navigator_auth/backends/basic.py:256)
        if (scheme := self._basic_login_scheme(request)) is not None:
            # Terminal: a refused header never falls back to the body or the query.
            return await self._header_payload(request, scheme)
```
**Why**: A GET with either scheme must be 400, so the branch precedes the method check. Also add one sentence on the
header to the docstring of `get_payload`.

### `tests/test_basic_auth.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c 'from aiohttp.test_utils import TestServer, TestClient' tests/test_basic_auth.py)
# REPLACE that line (verified: tests/test_basic_auth.py:23) WITH
from aiohttp.test_utils import TestServer, TestClient, make_mocked_request

# occurrences: 1 for the function line (verified: grep -c 'async def test_post_with_envelope_logs_in' — :1542)
# AFTER — insert below the END of test_post_with_envelope_logs_in. Its last line,
# `    assert "token" not in await replay.text()` (:1550), occurs twice in the file (:579 and :1550), so locate it
# by the function, and stay above `@pytest.mark.parametrize("kind", ["json", "data"])` of
# `async def test_post_plaintext_refused_when_flag_on` (:1553-1554).


def _basic(user: str, password: str) -> str:
    """Return the Authorization value of a Basic pair."""
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


@pytest_asyncio.fixture(loop_scope="module")
async def header_client():
    """``BasicAuth.get_payload`` alone behind a route; ``opened`` records the envelopes it opens."""
    backend = object.__new__(BasicAuth)
    backend.username_attribute = "login"  # a configured alias, so both names are checked
    backend.pwd_atrribute = "password"
    opened = []

    async def _open(envelope):
        opened.append(envelope)
        return ["inner", "secret"]

    backend._open_envelope = _open

    async def _handler(request: web.Request) -> web.Response:
        try:
            return web.json_response(await backend.get_payload(request))
        except InvalidAuth as err:
            return web.json_response({"error": err.message}, status=err.status)

    app = web.Application()
    app.router.add_route("*", "/", _handler)
    async with TestClient(TestServer(app)) as client:
        client.backend, client.opened = backend, opened
        yield client


@pytest.mark.parametrize(
    "values, expected",
    [
        (["Basic dGVzdDoxMjM0"], "basic"),
        (["bAsIcEnCrYpTeD x"], "basicencrypted"),
        (["Basic"], "basic"),
        (["Basic\tx"], "basic"),
        (["Bearer x", "Basic y"], "basic"),
        (["Bearer x, Basic y"], "basic"),
        (["BasicOther x"], None),
        (["Bearer Basic"], None),
        ([], None),
        # FILL IN: the remaining test_basic_login_scheme cases — bounded by spec §4 Unit Tests
    ],
)
async def test_basic_login_scheme(values, expected):
    """Every attempt is recognized, malformed or not, without reading a credential."""
    request = make_mocked_request("POST", "/", headers=CIMultiDict([("Authorization", v) for v in values]))
    assert BasicAuth._basic_login_scheme(request) == expected


async def test_basic_pair_supplied_vector(header_client):
    """The example of the spec decodes to its pair with the flag off (AC1)."""
    resp = await header_client.post("/", headers={"Authorization": "Basic dGVzdDoxMjM0"})
    assert resp.status == 200
    assert await resp.json() == ["test", "1234"]


# FILL IN: test_basic_pair_*, test_basic_header_modes_*, test_basic_header_sources_* on header_client (set
#   header_client.backend._credentials_required = True for the flag-on cells), asserting header_client.opened after
#   every case — bounded by spec §4 Unit Tests and the §2 table
# FILL IN: the live tests on live_app and secure_app with BASIC_HEADERS — see Test Specification
```
**Why**: The small application gives real header and body parsing with no database, and `opened` proves that a refusal
precedes the opener. Also import `CIMultiDict` from `multidict` (an aiohttp dependency) and `InvalidAuth` from
`navigator_auth.exceptions` at the top. `loop_scope="module"` matches the module's `pytestmark`.

### FILL IN checklist
- [ ] `basic.py::BasicAuth._header_payload` — query conflicts; bounded by §2 step 4
- [ ] `basic.py::BasicAuth._header_payload` — proof-only body; bounded by §2 step 4
- [ ] `basic.py::BasicAuth._basic_pair` — strict decoding; bounded by §2 step 5, AC1
- [ ] `basic.py::BasicAuth.get_payload` — docstring sentence
- [ ] `test_basic_auth.py` — remaining unit cases; bounded by spec §4 Unit Tests
- [ ] `test_basic_auth.py` — live tests; bounded by spec §4 Integration Tests, AC2–AC4, AC6

---

## Acceptance Criteria

- [ ] `Basic dGVzdDoxMjM0` yields `test` / `1234` with the flag off and 400 before any user lookup with it on (AC1).
- [ ] With the flag on both headers log in with a fresh envelope as the enclosed account (AC2).
- [ ] Every cell of the §2 table is tested, with 5,476/5,477 and 4,096/4,097 boundaries.
- [ ] Refusals open no envelope, count no failed login and create no session (AC3).
- [ ] One envelope opens at most once across header, body and GET, in any order and concurrently (AC4).
- [ ] Guard, proof, MFA, session and refresh behavior equal a body login; no secret appears in responses or logs (AC6).
- [ ] Requests without these schemes behave as before: the existing tests of the file pass unmodified.
- [ ] No new dependency; only the two listed files change.

---

## Validation Commands

> The live tests need PostgreSQL and Redis. Run each file on its own, never beside another live run on the same
> fixture accounts.

- `pytest tests/test_basic_auth.py -q`
- `pytest tests/test_credential_envelope.py -q`
- `pytest tests/test_mfa_basic_auth_hook.py -q`
- `pytest tests/test_login_attempts.py -q`

---

## Test Specification

Unit (on `header_client`), besides the blueprint cases:

- `test_basic_pair`: UTF-8 names, colons and spaces in the password, empty user or password, control characters, no
  colon, invalid UTF-8, characters outside the alphabet, missing padding, noncanonical trailing bits. Each 400 body
  is the fixed message.
- `test_basic_header_modes`: the marker in another case (`Encrypted`), the marker without an envelope, a user named
  `encrypted` with an ordinary password while the flag is off, `encrypted:v1.x` while it is off.
- `test_basic_header_sources`: empty body with a JSON content type; `pow` / `unlock_code` in JSON and form; the real
  field names and the configured alias in query and body; a JSON list; malformed JSON; multipart; `text/plain`; GET.

Live (`live_app` flag off, `secure_app` flag on, always with `BASIC_HEADERS`):

- A header login returns the same keys as a body login (see `test_successful_login_json`, :215), a session, and a
  refresh token that `_refresh` (:493) accepts.
- Replay across transports in both orders (header then body, body then header, header then GET): 200, then 400.
- `asyncio.gather` of two posts of one envelope: exactly one 200 and one 400.
- A source conflict is 400 and the same envelope then logs in; a tampered tag is 400 and the key is spent.
- A wrong password counts once (`_guard_failures`, see :1656); a refusal counts zero (see :1608).
- Proof fields of a header login reach `guard.admit`; a guard refusal stays 429 with `Retry-After`.
- A second factor stays 401 with the challenge and no token (see :1665); a store outage stays 503 (see :1624).
- With `caplog` at DEBUG, no record or response body contains the header value, the password, the envelope or a proof.

---

## Agent Instructions

1. Work in the FEAT-145 feature worktree
   (`parrot sdd worktree ensure --slug basicauth-authorization-headers --feature-id FEAT-145`), never on `dev`.
2. Read the spec sections named in Context. Check every `Depends-on` task is `done` in
   `sdd/tasks/index/basicauth-authorization-headers.json`.
3. Re-verify the Codebase Contract before writing code; if something moved, fix the contract first.
4. Set the task to `in-progress` in the index, implement from the blueprint, complete every `FILL IN`,
   and run the Validation Commands.
5. Stage only the files this task lists. Close with
   `parrot sdd task close TASK-411 basicauth-authorization-headers verified` and fill in the Completion Note.

---

## Completion Note

**Completed by**: sdd-coder (native sonnet, one attempt), merged and closed by sdd-worker
**Date**: 2026-12-28
**Notes**: Code commit 51768f6, merge 88999da. The engine's task-tier validation failed in the sandbox (91 PostgreSQL
and 15 Redis connection refusals), so the operator authorized a hand merge. The operator ran these on the host against
the held copy and reported: `test_basic_auth.py` 182 passed, 1 skipped; `test_credential_envelope.py` 22 passed;
`test_login_attempts.py` 56 passed; `test_troctoken_jti.py` 63 passed. `test_mfa_basic_auth_hook.py` passed (17) in
the coder's sandbox run. Reviewed the full diff: no blocking finding. Minor: an oversized body on a header login is
answered 400, not 413.

Reuse Assessment: header login credentials; risks are spending a handshake on a refused request and leaking
credentials in errors.
Decision: R7, reuses `_open_envelope` and stdlib `base64.b64decode`; the OAuth2 and TrocToken helpers own other
semantics.

**Deviations from spec**: none
