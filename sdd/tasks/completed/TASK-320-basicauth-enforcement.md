# TASK-320: BasicAuth: refuse plaintext GET, handshake route, envelope login

**Feature**: FEAT-135 — BasicAuth — hard cut of plaintext GET and encrypted credentials
**Spec**: `sdd/specs/basicauth-hardcut-get-encrypted-credentials.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: L (4-6h)
**Depends-on**: TASK-318, TASK-319
**Assigned-to**: unassigned

---

## Context

Spec §3 Module 3 and the rules table of §2. This is the breaking change: GET stops accepting a plaintext password, always. With the flag on, GET and POST accept only the envelope. Nothing after `get_payload` changes. The task also carries the changelog entry and version of AC 14, because this is the change they announce.

---

## Scope

**Ladder**: R7 · reuses `BasicAuth.get_payload` (`navigator_auth/backends/basic.py:150`), `StrictRateLimiter` (`navigator_auth/mfa/limiter.py:25`), `limiter_client_ip` (`navigator_auth/authorizations/_client_ip.py:135`) · est. 85 LOC

- Register the rate-limited `POST /auth/basic/handshake` when the flag is on, only for the backend that owns the password path.
- Apply the rules table of spec §2 in `get_payload`.
- Let `InvalidAuth` and `web.HTTPServiceUnavailable` leave `authenticate()` unchanged.
- Own the `CredentialHandshake` lifecycle.
- Changelog entry (breaking) and version, for AC 14.

**NOT in scope**: `auth.py` (its exception mapping is reused as is), `PasskeyAuth`, `TokenExchangeAuth`, external backends, the OAuth2 login form, documentation pages (TASK-323).

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/backends/basic.py` | MODIFY | Handshake route, payload rules, lifecycle |
| `tests/test_basic_auth.py` | MODIFY | `secure_app` fixture, new tests, replaced GET test |
| `CHANGELOG.md` | MODIFY | Breaking-change entry (AC 14) |
| `navigator_auth/version.py` | MODIFY | Version (AC 14) |

---

## Codebase Contract (Anti-Hallucination)

> Verified at `a193a89` (dev). Use these names verbatim and verify anything not listed before using it.

### Verified Imports
```python
from redis.exceptions import RedisError                                          # verified: navigator_auth/mfa/limiter.py:7
from .oauth2.dcr import parse_rate_limit                                          # verified: navigator_auth/backends/oauth2/dcr.py:104
from ..libs.credential_envelope import CredentialHandshake, ENVELOPE_FIELD        # created by TASK-319
from ..libs.login_attempts import LoginAttemptGuard, SECURITY_LOGGER              # verified: navigator_auth/libs/login_attempts.py:57, :32
from ..authorizations._client_ip import limiter_client_ip, parse_proxies          # verified: navigator_auth/authorizations/_client_ip.py:135, :42
from ..mfa.limiter import StrictRateLimiter                                       # verified: navigator_auth/mfa/limiter.py:25
from tests.test_credential_envelope import make_envelope                          # tests only; created by TASK-319
```
Checked at task time: these imports create no import cycle, whichever module is imported first.

### Existing Signatures to Use
```python
# navigator_auth/backends/basic.py — BasicAuth, line 49
def configure(self, app)                          # line 58
async def on_startup(self, app)                   # line 73
async def on_cleanup(self, app)                   # line 92
def _owns_mfa(self) -> bool                       # line 113
async def get_payload(self, request)              # line 150
async def authenticate(self, request)             # wraps get_payload errors at lines 340-343
pwd_atrribute: str = "password"                   # line 53 (sic, misspelled)

# navigator_auth/mfa/limiter.py
class StrictRateLimiter:                          # line 25
    def __init__(self, pool, spec: str, prefix: str)
    async def check(self, key: str) -> bool       # False when over the limit OR on RedisError
# navigator_auth/backends/oauth2/dcr.py:104
def parse_rate_limit(spec: str) -> tuple          # (count, window_seconds); (0, 0) = no limit
# navigator_auth/authorizations/_client_ip.py
def limiter_client_ip(request, proxies=None) -> str               # line 135
def parse_proxies(entries: list[str]) -> set                      # line 42

# navigator_auth/auth.py:572 _backend_auth — with X-Auth-Method: HTTPServiceUnavailable is re-raised,
#   InvalidAuth answers err.status. Without the header api_login (line 1075) skips to the next backend, then 403.
# tests/test_basic_auth.py: live_app (line 75), make_password (line 41), TEST_USERNAME, TEST_PASSWORD
```

### Does NOT Exist
- ~~`BasicAuth.handshake`~~, ~~`_handshake`~~, ~~`_owns_handshake`~~ — created here
- ~~a retry-after value from `StrictRateLimiter`~~ — use the window of `parse_rate_limit`
- ~~`BasicAuth.password_attribute`~~ — the attribute is spelled `pwd_atrribute`
- ~~a change in `navigator_auth/auth.py`~~ — not needed
- ~~`pytest-timeout`~~ — not installed; never pass `--timeout`

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/backends/basic.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_basic_auth.py",
      "action": "MODIFY"
    },
    {
      "path": "CHANGELOG.md",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/version.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/backends/basic.py#BasicAuth.configure",
    "sym:navigator_auth/backends/basic.py#BasicAuth.on_startup",
    "sym:navigator_auth/backends/basic.py#BasicAuth.on_cleanup",
    "sym:navigator_auth/backends/basic.py#BasicAuth.get_payload",
    "sym:navigator_auth/backends/basic.py#BasicAuth.authenticate"
  ]
}
```

---

## Implementation Notes

### Key Constraints
- The `basic.py` blocks were run at task time against Redis with user lookup and `open_session` stubbed: every row of the rules table, 429, 503 and the flag-off behaviour passed. The `secure_app` fixture was **not** run (no PostgreSQL available); check it first.
- **Flag snapshot.** `configure()` stores the flag in `self._credentials_required` and every later decision reads that attribute, never `auth_conf`. Reason: `live_app` (flag off) and `secure_app` (flag on) are alive in the same test module, and spec §7 says a change needs a restart.
- **Redis outage: AC 10 and AC 17 disagree about the handshake.** The limiter shares the handshake's Redis and fails closed, so with a limit configured a real outage answers 429, as §2 and AC 17 say. The 503 of AC 10 is reachable on the handshake only when the limit is empty or the store fails after the check. Implement exactly the block below and test 503 with the limit off, which is how `secure_app` runs. An envelope login answers 503 in both cases.
- The presence of the password attribute decides, not its value: `?password=` is refused too.
- A test that fails while a `TestClient` is open hangs pytest at loop teardown. Always close clients in a `finally` or a fixture.
- **Version.** AC 14 fixes 0.31.0. FEAT-134 (TASK-316) sets 1.0.0. If `version.py` is already above 0.31.0 when this task runs, do not lower it: leave it, write that version in the changelog entry, and say so in the Completion Note.
- **New symbols allowed**: only those the spec §3 skeletons declare, plus underscore-private helpers.

---

## Implementation Blueprint

### Steps (in order)
1. Apply the import, attribute and lifecycle edits — *why*: the handler and rules use them.
2. Add the new methods, then replace `get_payload` — *why*: the rules call `_open_envelope`.
3. Edit the `try` in `authenticate()` — *why*: without it a store outage reaches the client as 400 instead of 503.
4. Replace the GET test, add the fixture and complete the tests.
5. Write the changelog entry and the version.
6. Run the validation commands with PostgreSQL and Redis up.

### `navigator_auth/backends/basic.py` (MODIFY) — imports and attributes
```python
# Every anchor below occurs once (verified: grep -Fc '<anchor>' navigator_auth/backends/basic.py)

# REPLACE `import uuid` (verified: basic.py:6)
import logging
import uuid
from collections.abc import Mapping

# AFTER — insert below `from datamodel.exceptions import ValidationError` (verified: basic.py:11)
from redis.exceptions import RedisError

# AFTER — insert below `from .oauth2.code_backend import AccessTokenStorage` (verified: basic.py:17)
from .oauth2.dcr import parse_rate_limit

# REPLACE `from ..libs.login_attempts import LoginAttemptGuard` (verified: basic.py:29)
from ..libs.credential_envelope import CredentialHandshake, ENVELOPE_FIELD
from ..libs.login_attempts import LoginAttemptGuard, SECURITY_LOGGER
from ..authorizations._client_ip import limiter_client_ip, parse_proxies

# BEFORE — insert above `from ..mfa.login import SecondFactorGate` (verified: basic.py:31)
from ..mfa.limiter import StrictRateLimiter

# AFTER — insert below `    _service_name: str = "basic"` (verified: basic.py:56)
    # FEAT-135: AUTH_BASIC_SECURITY as read by configure(). False for a backend
    # that does not own the password path.
    _credentials_required: bool = False
    _handshake: Optional[CredentialHandshake] = None
```
**Why**: class-level defaults matter. Existing unit tests build the backend with `BasicAuth.__new__` and never call `configure()`.

### `navigator_auth/backends/basic.py` (MODIFY) — lifecycle
```python
# Every anchor below occurs once (verified: grep -Fc '<anchor>' navigator_auth/backends/basic.py)

# configure(): AFTER — insert below `        app[AUTH_EXCLUDE_LIST_KEY].append(check_credentials)` (verified: basic.py:67)
        self._credentials_required = self._owns_handshake()
        if self._credentials_required:
            handshake = f"/auth/{self._service_name}/handshake"
            router.add_route("POST", handshake, self.handshake, name=f"{self._service_name}_handshake")
            app[AUTH_EXCLUDE_LIST_KEY].append(handshake)

# on_startup(): AFTER — insert below `            self._login_guard = LoginAttemptGuard()` (verified: basic.py:81)
        if self._credentials_required:
            rate = auth_conf.AUTH_BASIC_HANDSHAKE_RATE
            self._handshake = CredentialHandshake()
            self._handshake_limiter = StrictRateLimiter(self._handshake.pool, rate, "basic_handshake")
            self._handshake_window = parse_rate_limit(rate)[1]
            self._handshake_proxies = parse_proxies(auth_conf.ALLOWED_IP_TRUSTED_PROXIES)

# on_cleanup(): AFTER — insert below
# `                self.logger.warning(f"BasicAuth: error closing the login guard: {type(ex).__name__}")` (verified: basic.py:105)
        if self._handshake is not None:
            try:
                await self._handshake.close()
            except Exception as ex:  # pylint: disable=W0703
                self.logger.warning(f"BasicAuth: error closing the handshake store: {type(ex).__name__}")

# authenticate(): AFTER — insert below `            user, pwd = await self.get_payload(request)` (verified: basic.py:341),
# above the existing `        except Exception as err:`
        except (InvalidAuth, web.HTTPServiceUnavailable):
            raise
```
**Why**: the limiter uses the pool of `CredentialHandshake`, so closing the handshake closes both. `parse_rate_limit(rate)[1]` is the `Retry-After` value.

### `navigator_auth/backends/basic.py` (MODIFY) — new methods
```python
# occurrences: 1 (verified: grep -Fc '    async def validate_user(self, login' navigator_auth/backends/basic.py)
# BEFORE — insert above `    async def validate_user(self, login: str = None, password: str = None):` (verified: basic.py:117)
    def _owns_handshake(self) -> bool:
        """Return whether this backend requires encrypted credentials (AUTH_BASIC_SECURITY)."""
        return bool(auth_conf.AUTH_BASIC_SECURITY) and type(self).authenticate is BasicAuth.authenticate

    async def handshake(self, request: web.Request) -> web.Response:
        """Issue a single-use public key that encrypts the credentials of one login.

        Raises:
            web.HTTPTooManyRequests: The per-IP limit is exceeded or its store failed.
            web.HTTPServiceUnavailable: The handshake store is unavailable.
        """
        headers = {"Cache-Control": "no-store"}
        client = limiter_client_ip(request, self._handshake_proxies)
        if not await self._handshake_limiter.check(client):
            raise web.HTTPTooManyRequests(headers={**headers, "Retry-After": str(self._handshake_window)})
        try:
            data = await self._handshake.create()
        except RedisError as err:
            self.logger.error(f"BasicAuth: handshake store unavailable: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from err
        return JSONResponse(data, status=200, headers=headers)

    async def _open_envelope(self, envelope) -> list:
        """Return ``[user, password]`` from an envelope; 503 when its store is down."""
        if self._handshake is None:
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable")
        try:
            return list(await self._handshake.open(envelope, (self.username_attribute, self.pwd_atrribute)))
        except RedisError as err:
            self.logger.error(f"BasicAuth: handshake store unavailable: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from err
```
**Why**: signatures and statuses are fixed by spec §3. Only the exception type is logged.

### `navigator_auth/backends/basic.py` (MODIFY) — `get_payload`
```python
# occurrences: 1 (verified: grep -Fc '    async def get_payload(self, request):' navigator_auth/backends/basic.py)
# REPLACE the whole method, basic.py:150-179, up to the comment `# Extra keys (when present in ...)`
    async def get_payload(self, request):
        """Return ``[user, password]`` from the request, or ``[None, None]``.

        GET never accepts a plaintext password. With AUTH_BASIC_SECURITY on, GET
        and POST accept only the encrypted envelope (field ``credentials``).

        Raises:
            InvalidAuth: Status 400 for a refused plaintext password or an
                envelope that cannot be opened.
            web.HTTPServiceUnavailable: The handshake store is unavailable.
        """
        ctype = request.content_type
        if request.method == "GET":
            if self.pwd_atrribute in request.query:
                logging.getLogger(SECURITY_LOGGER).warning(
                    "BasicAuth: refused a GET login with a plaintext password in the query string"
                )
                raise InvalidAuth("Plaintext credentials are not accepted in the query string", status=400)
            if self._credentials_required and ENVELOPE_FIELD in request.query:
                return await self._open_envelope(request.query[ENVELOPE_FIELD])
            return [None, None]
        elif ctype in (
            "multipart/mixed",
            "multipart/form-data",
            "application/x-www-form-urlencoded",
        ):
            data = await request.post()
            if len(data) <= 0:
                return [None, None]
            if self._credentials_required:
                return await self._encrypted_payload(data)
            user = data.get(self.username_attribute, None)
            password = data.get(self.pwd_atrribute, None)
            return [user, password]
        elif ctype == "application/json":
            try:
                data = await request.json()
            except Exception:  # pylint: disable=W0703
                return [None, None]
            if self._credentials_required:
                return await self._encrypted_payload(data)
            try:
                return [data[self.username_attribute], data[self.pwd_atrribute]]
            except Exception:  # pylint: disable=W0703
                return [None, None]
        else:
            return [None, None]
```
```python
# directly below get_payload
    async def _encrypted_payload(self, data) -> list:
        """Apply the POST rules of AUTH_BASIC_SECURITY to a parsed body."""
        if not isinstance(data, Mapping):
            return [None, None]
        if self.pwd_atrribute in data:
            raise InvalidAuth("Encrypted credentials required", status=400)
        if ENVELOPE_FIELD in data:
            return await self._open_envelope(data[ENVELOPE_FIELD])
        return [None, None]
```
**Why this shape**: with the flag off the two POST branches return exactly what they return today. The GET check runs before the flag is looked at, because the cut has no flag.

### `tests/test_basic_auth.py` (MODIFY) — fixture
```python
# occurrences: 1 (verified: grep -c '^from navigator_auth.backends.basic import BasicAuth' tests/test_basic_auth.py)
# AFTER — insert below `from navigator_auth.backends.basic import BasicAuth` (verified: tests/test_basic_auth.py:25)
from tests.test_credential_envelope import make_envelope

# occurrences: 1 (verified: grep -c '^# Tests$' tests/test_basic_auth.py)
# BEFORE — insert above the three-line `# Tests` banner (verified: tests/test_basic_auth.py:148-150)
SECURE_USERNAME = "test_basicauth_secure"


@pytest_asyncio.fixture(scope="module")
async def secure_app():
    """A second application built with AUTH_BASIC_SECURITY on and its own test user.

    The settings are restored as soon as the application has started: the backend
    keeps the values it read, and ``live_app`` (flag off) lives in the same module.
    The handshake limit is off here; the rate-limit test installs its own limiter.
    """
    import navigator_auth.conf as conf
    from navigator_auth import AuthHandler

    overrides = {
        "AUTHENTICATION_BACKENDS": ("navigator_auth.backends.BasicAuth",),
        "AUTH_BASIC_SECURITY": True,
        "AUTH_BASIC_HANDSHAKE_RATE": "",
    }
    originals = {name: getattr(conf, name) for name in overrides}
    app = web.Application()
    client = None
    try:
        for name, value in overrides.items():
            setattr(conf, name, value)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            auth = AuthHandler(secure_cookies=False)
            auth.setup(app)
            client = TestClient(TestServer(app))
            await client.start_server()
    except BaseException:
        if client is not None:
            await client.close()
        raise
    finally:
        for name, value in originals.items():
            setattr(conf, name, value)
```
```python
# continues secure_app()
    try:
        db_pool = app["authdb"]
        await db_pool.execute(f"DELETE FROM auth.users WHERE username = '{SECURE_USERNAME}'")
        await db_pool.execute(f"""
            INSERT INTO auth.users
                (username, password, email, first_name, last_name,
                 is_active, is_superuser, is_new, is_staff)
            VALUES (
                '{SECURE_USERNAME}', '{make_password(TEST_PASSWORD)}', 'testbasicsecure@example.com',
                '{TEST_FIRST_NAME}', '{TEST_LAST_NAME}',
                true, false, false, true
            )
            """)
        # Same reason as in live_app: the production callbacks reach external services.
        auth.backends["BasicAuth"]._callbacks = None
        client.backend = auth.backends["BasicAuth"]
        yield client
        await db_pool.execute(f"DELETE FROM auth.users WHERE username = '{SECURE_USERNAME}'")
    finally:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            await client.close()


async def _envelope(client: TestClient, password: str = TEST_PASSWORD) -> str:
    """Ask the server for a handshake and encrypt the test credentials with it."""
    resp = await client.post("/auth/basic/handshake")
    assert resp.status == 200, await resp.text()
    assert resp.headers["Cache-Control"] == "no-store"
    return make_envelope(await resp.json(), SECURE_USERNAME, password)
```
**Why**: a separate user, because both module-scoped fixtures delete and insert their own. The settings are restored before the `yield` so `live_app` tests are not affected.

### `tests/test_basic_auth.py` (MODIFY) — tests
```python
# occurrences: 1 (verified: grep -c 'async def test_successful_login_query_params' tests/test_basic_auth.py)
# REPLACE `async def test_successful_login_query_params(live_app: TestClient):` and its body (verified: tests/test_basic_auth.py:189-198)
async def test_get_plaintext_password_is_refused(live_app: TestClient, caplog):
    """GET with a plaintext password is refused (400), logged once and without any value."""
    with caplog.at_level("WARNING", logger="navigator_auth.security"):
        resp = await live_app.get(
            "/api/v1/login",
            params={"username": TEST_USERNAME, "password": TEST_PASSWORD},
            headers={"X-Auth-Method": "BasicAuth"},
        )
    assert resp.status == 400, f"Expected 400, got {resp.status}: {await resp.text()}"
    assert "token" not in await resp.text()
    records = [r.getMessage() for r in caplog.records if r.name == "navigator_auth.security"]
    assert len(records) == 1
    assert TEST_USERNAME not in records[0] and TEST_PASSWORD not in records[0]


# Append at the end of the file.
async def test_get_with_envelope_logs_in(secure_app: TestClient):
    """GET with a valid envelope returns the normal login body (AC 4)."""
    resp = await secure_app.get(
        "/api/v1/login",
        params={"credentials": await _envelope(secure_app)},
        headers={"X-Auth-Method": "BasicAuth"},
    )
    assert resp.status == 200, await resp.text()
    assert (await resp.json())["username"] == SECURE_USERNAME


# FILL IN: test_get_plaintext_refused_with_flag_off_and_on — both apps; 400 with the header, 403 without it; AC 1
# FILL IN: test_flag_off_has_no_handshake_and_ignores_envelope — live_app: handshake 404, GET credentials 401,
#          plaintext POST that also carries a credentials field 200; AC 8
# FILL IN: test_post_with_envelope_logs_in — json= and data=; replaying the same envelope is 400; AC 4, AC 5
# FILL IN: test_post_plaintext_refused_when_flag_on — json= and data=; AC 8
# FILL IN: test_envelope_plus_plaintext_password_is_refused — GET and POST; AC 9
# FILL IN: test_handshake_rate_limit_is_429 — monkeypatch secure_app.backend._handshake_limiter with
#          StrictRateLimiter(backend._handshake.pool, "2/minute", <random prefix>), _handshake_window = 60, and
#          navigator_auth.backends.basic.limiter_client_ip; third call 429 with Retry-After 60, another IP 200,
#          and 429 when the limiter's check() returns False because its Redis failed; AC 17
# FILL IN: test_refusals_do_not_count_as_failed_logins — record calls to backend._login_guard.failure; none for a
#          refused plaintext or an envelope that cannot be opened; AC 2
# FILL IN: test_handshake_store_outage_is_503 — backend._handshake.create / .open raise redis ConnectionError; AC 10
# FILL IN: test_subclasses_do_not_register_handshake — flag patched on; PasskeyAuth and TokenExchangeAuth built with
#          cls.__new__(cls) return False from _owns_handshake(); AC 11
# FILL IN: test_wrong_password_in_envelope_counts_once — failure() is called exactly once; G8
# FILL IN: test_encrypted_login_reaches_second_factor — patch auth_conf.AUTH_BASIC_2FA_ENABLED on and make
#          backend._second_factor raise MFARequired(challenge=, providers=, preferred=, expires_in=); an envelope login
#          returns that challenge and no token; G8
```

### `CHANGELOG.md` (MODIFY)
```markdown
<!-- occurrences: 1 (verified: grep -c '^# Unreleased' CHANGELOG.md) -->
<!-- AFTER — insert below `# Unreleased` and its blank line (verified: CHANGELOG.md:1) -->
- **Breaking — BasicAuth no longer accepts a password in the query string.** `GET /api/v1/login?username=&password=`
  answers `400`, with no flag and no deprecation window. Use `POST`.
  **New — encrypted credentials.** With `AUTH_BASIC_SECURITY=true` (default `false`) the client asks
  `POST /auth/basic/handshake` for a single-use key and sends username and password encrypted in the `credentials`
  field, by GET or POST; a plaintext password is then refused for every client. The handshake is limited per client IP
  by `AUTH_BASIC_HANDSHAKE_RATE` (`30/minute`). See `wiki/users/basic-encrypted-login.md`. Version 0.31.0.
```

### `navigator_auth/version.py` (MODIFY)
```python
# occurrences: 1 (verified: grep -c '__version__ = "0.30.9"' navigator_auth/version.py)
# REPLACE `__version__ = "0.30.9"  # pragma: no cover` (verified: navigator_auth/version.py:7)
__version__ = "0.31.0"  # pragma: no cover
```
**Why**: AC 14. See the version note under Key Constraints before editing.

### FILL IN checklist
- [ ] `tests/test_basic_auth.py` — eleven tests; bounded by the AC or goal named in each marker

---

## Acceptance Criteria

- [ ] Spec AC 1, 2, 3, 4, 5, 8, 9, 10 (as clarified above), 11, 12, 14 and 17 hold.
- [ ] Every row of the rules table in spec §2 has a test.
- [ ] The existing tests in `tests/test_basic_auth.py` pass unchanged, except the replaced GET test.
- [ ] `tests/test_mfa_basic_auth_hook.py` still passes (run it once; it is outside the spec's test contract).
- [ ] `ruff check navigator_auth/backends/basic.py` is clean.

---

## Validation Commands

- `pytest tests/test_basic_auth.py -q`
- `pytest tests/test_login_attempts.py -q`

---

## Test Specification

See the blueprint. `tests/test_basic_auth.py` needs PostgreSQL (`navigator` database, `auth` schema) and Redis. If they are not available, say so in the Completion Note: do not report the tests as passed.

---

## Agent Instructions

When you pick up this task:

1. **Work in the feature worktree** — never on `dev`
   (`parrot sdd worktree ensure --slug basicauth-hardcut-get-encrypted-credentials --feature-id FEAT-135`)
2. **Read the spec** at the path listed above for full context
3. **Check dependencies** — every `Depends-on` task must be `"done"` in `sdd/tasks/index/basicauth-hardcut-get-encrypted-credentials.json`
4. **Verify the Codebase Contract** before writing any code; if a line number moved, re-locate the anchor and update the contract first
5. **Update status** in `sdd/tasks/index/basicauth-hardcut-get-encrypted-credentials.json` → `"in-progress"` (set `started_at`) and commit only that index file
6. **Implement** from the Implementation Blueprint; complete every `# FILL IN:` marker; never change a signature or path the blueprint fixes
7. **Verify** all acceptance criteria — run the Validation Commands
8. **Commit the code** — stage only the files this task lists (never `git add .` / `-A`)
9. **Close the task** with `parrot sdd task close TASK-320 basicauth-hardcut-get-encrypted-credentials verified`
10. **Fill in the Completion Note** below, then commit the staged SDD state

---

## Completion Note


- Task: TASK-320
- Feature: basicauth-hardcut-get-encrypted-credentials
- Implementation SHA: 301dc7528a24f001785c38004fc4a73616266c39
- Closed at (UTC): 2026-12-26T16:50:32+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| deviation | Test fixtures live_app and secure_app pass AuthHandler(backends=...) instead of overriding conf.AUTHENTICATION_BACKENDS as the blueprint said; auth.py binds that name at import, so the override had no effect |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 2 · Duration: n/a · Tokens: n/a |
