"""Live end-to-end OAuth2 flows against a running navigator-auth server.

Unlike the rest of the OAuth2 suite, nothing here is mocked: the tests speak
plain HTTP to a real server (default ``http://localhost:5000``), sign in as a
real user through the HTML login form, and walk both user-facing grants:

* Authorization Code + PKCE (RFC 6749 §4.1, RFC 7636):
  discovery -> authorize -> login -> consent -> code -> token -> userinfo ->
  refresh rotation -> revocation -> code replay.
* Device Authorization Grant (RFC 8628):
  device_authorization -> authorization_pending -> browser review -> login ->
  approve / deny -> token -> userinfo -> single use.

Configuration (environment, or the navconfig ``env/.env`` file):

============================  ================================================
``MY_USERNAME``               Resource owner login (required).
``MY_PASSWORD``               Resource owner password (required).
``OAUTH2_E2E_BASE_URL``       Server under test. Default ``http://localhost:5000``.
``OAUTH2_E2E_CLIENT_ID``      Use this registered client instead of provisioning.
``OAUTH2_E2E_CLIENT_SECRET``  Its secret, when it is confidential.
``OAUTH2_E2E_REDIRECT_URI``   One of its registered redirect URIs.
``OAUTH2_E2E_SCOPE``          Scopes to request with that client.
``OAUTH2_E2E_TENANT``         Tenant owning provisioned clients. Default ``1``.
============================  ================================================

Without ``OAUTH2_E2E_CLIENT_ID`` the module provisions one public and one
confidential static client straight into the auth database (the same thing
``navauth oauth2 client create`` does) and deletes them afterwards. That only
happens for a loopback server, where the database of this checkout is the
database of the server.

The whole module is skipped when the server is unreachable or the credentials
are missing, so an ordinary ``pytest`` run is unaffected.

Run it with::

    pytest tests/e2e/test_oauth2_live_flows.py
"""

import asyncio
import base64
import hashlib
import json
import os
import secrets
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Optional
from urllib.parse import parse_qs, urljoin, urlsplit

import aiohttp
import pytest
from yarl import URL

pytestmark = [pytest.mark.e2e, pytest.mark.asyncio]

DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
#: Never served: the browser stops at the redirect, as a native app would.
DEFAULT_REDIRECT_URI = "http://127.0.0.1:8765/callback"
CLIENT_NAME_PREFIX = "oauth2-live-e2e"
HTTP_TIMEOUT = aiohttp.ClientTimeout(total=30)


def _setting(name: str, default: str = "") -> str:
    """Read a setting from the environment, falling back to navconfig."""
    value = os.environ.get(name)
    if value:
        return value
    try:
        from navconfig import config  # pylint: disable=C0415

        value = config.get(name)
    except Exception:  # noqa: BLE001 - navconfig is optional for a remote target
        value = None
    return str(value) if value else default


BASE_URL = _setting("OAUTH2_E2E_BASE_URL", "http://localhost:5000").rstrip("/")


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class E2EClient:
    """An OAuth2 client registration the flows run with."""

    client_id: str
    redirect_uri: str
    scopes: tuple
    client_secret: Optional[str] = field(default=None, repr=False)
    provisioned: bool = False

    @property
    def public(self) -> bool:
        """True when the client holds no secret."""
        return self.client_secret is None

    def credentials(self) -> dict:
        """Client authentication fields for a token-style request."""
        payload = {"client_id": self.client_id}
        if self.client_secret:
            payload["client_secret"] = self.client_secret
        return payload

    @property
    def device_scope(self) -> str:
        """Scopes for the device grant: a public device client gets no refresh token."""
        scopes = [s for s in self.scopes if not (self.public and s == "offline_access")]
        return " ".join(scopes)


@dataclass(frozen=True)
class Pkce:
    """One PKCE S256 verifier/challenge pair."""

    verifier: str
    challenge: str

    @classmethod
    def new(cls) -> "Pkce":
        """Generate a fresh pair."""
        verifier = secrets.token_urlsafe(48)
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        return cls(verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii"))


@dataclass
class Page:
    """Where a browser navigation ended."""

    status: int
    url: str
    text: str
    #: Set when navigation stopped at a redirect leaving the server.
    location: Optional[str] = None


# ---------------------------------------------------------------------------
# A minimal browser
# ---------------------------------------------------------------------------


class _FormParser(HTMLParser):
    """Collect every form of a page with its named fields."""

    def __init__(self) -> None:
        super().__init__()
        self.forms: list = []
        self._current: Optional[dict] = None

    def handle_starttag(self, tag: str, attrs: list) -> None:
        values = dict(attrs)
        if tag == "form":
            self._current = {
                "action": values.get("action") or "",
                "method": (values.get("method") or "get").lower(),
                "fields": {},
                "buttons": [],
            }
            self.forms.append(self._current)
        elif self._current is not None and tag == "input" and values.get("name"):
            if (values.get("type") or "text").lower() != "submit":
                self._current["fields"][values["name"]] = values.get("value") or ""
        elif self._current is not None and tag == "button" and values.get("name"):
            self._current["buttons"].append((values["name"], values.get("value") or ""))

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._current = None


def find_form(page: Page, having: str) -> dict:
    """Return the form of ``page`` that owns a field or button named ``having``."""
    parser = _FormParser()
    parser.feed(page.text)
    for form in parser.forms:
        if having in form["fields"] or any(name == having for name, _ in form["buttons"]):
            return form
    pytest.fail(f"No form with a '{having}' control at {page.url} (HTTP {page.status}).")


class Browser:
    """A cookie-keeping user agent that follows redirects one hop at a time."""

    def __init__(self, stop_at: Optional[str] = None) -> None:
        self._stop_at = stop_at
        self._session: Optional[aiohttp.ClientSession] = None

    async def __aenter__(self) -> "Browser":
        # The server may mark its cookies Secure; a browser treats loopback
        # http as a secure origin, so the jar is told to do the same.
        jar = aiohttp.CookieJar(unsafe=True, treat_as_secure_origin=[URL(BASE_URL)])
        self._session = aiohttp.ClientSession(cookie_jar=jar, timeout=HTTP_TIMEOUT)
        return self

    async def __aexit__(self, *exc_info: Any) -> None:
        if self._session is not None:
            await self._session.close()

    async def _navigate(self, method: str, url: str, data: Optional[dict] = None) -> Page:
        headers = {}
        if method == "POST":
            origin = urlsplit(url)
            headers["Origin"] = f"{origin.scheme}://{origin.netloc}"
        assert self._session is not None, "use the browser as an async context manager"
        for _ in range(12):
            async with self._session.request(
                method, url, data=data, headers=headers, allow_redirects=False
            ) as response:
                text = await response.text()
                if response.status not in (301, 302, 303, 307, 308):
                    return Page(response.status, url, text)
                status = response.status
                target = urljoin(url, response.headers["Location"])
            if self._stop_at and target.startswith(self._stop_at):
                return Page(status, url, text, location=target)
            method, url, data, headers = "GET", target, None, {}
        pytest.fail(f"Redirect loop while navigating to {url}.")

    async def get(self, url: str, params: Optional[dict] = None) -> Page:
        """Navigate to ``url``."""
        if params:
            url = str(URL(url).with_query(params))
        return await self._navigate("GET", url)

    async def submit(self, page: Page, form: dict, button: Optional[tuple] = None, **values: str) -> Page:
        """Submit ``form`` of ``page`` with ``values`` filled in and ``button`` pressed."""
        payload = {**form["fields"], **values}
        if button:
            payload[button[0]] = button[1]
        action = urljoin(page.url, form["action"]) if form["action"] else page.url
        return await self._navigate(form["method"].upper(), action, payload)

    async def sign_in(self, page: Page, username: str, password: str) -> Page:
        """Fill the OAuth2 login form shown at ``page`` and submit it."""
        assert "/oauth2/login" in page.url, f"Expected the login page, got {page.url} (HTTP {page.status})."
        result = await self.submit(page, find_form(page, "password"), username=username, password=password)
        if "/oauth2/login" in result.url:
            pytest.fail(
                f"Sign-in did not complete (HTTP {result.status}): the account asks for a second factor "
                "or the server refused the credentials. This suite drives password-only sign-in."
            )
        return result


# ---------------------------------------------------------------------------
# Back-channel helpers (the application side of the flows)
# ---------------------------------------------------------------------------


async def _json_call(method: str, url: str, data: Optional[dict] = None, bearer: Optional[str] = None) -> tuple:
    """Make one back-channel call; return ``(status, parsed JSON body or {})``."""
    headers = {"Authorization": f"Bearer {bearer}"} if bearer else {}
    async with aiohttp.ClientSession(timeout=HTTP_TIMEOUT) as session:
        async with session.request(method, url, data=data, headers=headers) as response:
            text = await response.text()
            try:
                return response.status, json.loads(text) if text else {}
            except ValueError:
                return response.status, {"raw": text[:300]}


async def post_form(url: str, payload: dict) -> tuple:
    """POST a urlencoded form, as an OAuth2 client does."""
    return await _json_call("POST", url, data=payload)


async def get_userinfo(url: str, access_token: str) -> tuple:
    """GET the userinfo endpoint with a bearer token."""
    return await _json_call("GET", url, bearer=access_token)


def jwt_claims(token: str) -> dict:
    """Decode a JWT payload without verifying it (the server verifies; we only read)."""
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def assert_token_response(body: dict, requested_scope: str) -> None:
    """Check the RFC 6749 §5.1 shape of a successful token response."""
    assert body.get("token_type", "").lower() == "bearer", body.get("error_description", list(body))
    assert body.get("access_token"), "no access_token in the token response"
    assert int(body.get("expires_in", 0)) > 0
    granted = set(str(body.get("scope", "")).split())
    assert granted and granted <= set(requested_scope.split()), f"granted scope {granted} exceeds the request"


async def authorize(browser: Browser, meta: dict, client: E2EClient, credentials: tuple, pkce: Pkce, scope: str) -> str:
    """Drive authorize -> login -> consent and return the authorization code."""
    state = secrets.token_urlsafe(16)
    page = await browser.get(
        meta["authorization_endpoint"],
        {
            "response_type": "code",
            "client_id": client.client_id,
            "redirect_uri": client.redirect_uri,
            "scope": scope,
            "state": state,
            "code_challenge": pkce.challenge,
            "code_challenge_method": "S256",
            # Always show the consent screen, even when a grant already exists.
            "prompt": "consent",
        },
    )
    if page.location is None and "/oauth2/login" in page.url:
        page = await browser.sign_in(page, *credentials)
    if page.location is None:
        assert "/oauth2/consent" in page.url, f"Expected the consent page, got {page.url} (HTTP {page.status})."
        assert page.status == 200, f"consent page returned HTTP {page.status}"
        form = find_form(page, "action")
        assert form["fields"].get("code_challenge") == pkce.challenge, "PKCE challenge lost before consent"
        page = await browser.submit(page, form, button=("action", "approve"))
    assert page.location, f"No redirect back to the client; stopped at {page.url} (HTTP {page.status})."
    query = parse_qs(urlsplit(page.location).query)
    assert "error" not in query, f"Authorization failed: {query.get('error')} {query.get('error_description', '')}"
    assert query.get("state") == [state], "state was not echoed back unchanged"
    assert query.get("code"), "no authorization code on the redirect"
    return query["code"][0]


async def exchange_code(meta: dict, client: E2EClient, code: str, pkce: Pkce) -> tuple:
    """Redeem an authorization code at the token endpoint."""
    return await post_form(
        meta["token_endpoint"],
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": client.redirect_uri,
            "code_verifier": pkce.verifier,
            **client.credentials(),
        },
    )


async def start_device(meta: dict, client: E2EClient, pkce: Pkce) -> dict:
    """Request a device code and check the RFC 8628 §3.2 response."""
    status, body = await post_form(
        meta["device_authorization_endpoint"],
        {
            "scope": client.device_scope,
            "code_challenge": pkce.challenge,
            "code_challenge_method": "S256",
            **client.credentials(),
        },
    )
    assert status == 200, f"device_authorization failed: HTTP {status} {body.get('error')}"
    for key in ("device_code", "user_code", "verification_uri", "verification_uri_complete", "expires_in", "interval"):
        assert body.get(key), f"missing {key} in the device authorization response"
    assert body["verification_uri_complete"].endswith(body["user_code"])
    return body


async def poll_device(meta: dict, client: E2EClient, device: dict, pkce: Pkce) -> tuple:
    """Poll the token endpoint once for a device code."""
    return await post_form(
        meta["token_endpoint"],
        {
            "grant_type": DEVICE_GRANT,
            "device_code": device["device_code"],
            "code_verifier": pkce.verifier,
            **client.credentials(),
        },
    )


async def review_device(browser: Browser, device: dict, credentials: tuple) -> Page:
    """Open the verification link, sign in if asked, and reach the consent page."""
    page = await browser.get(device["verification_uri_complete"])
    assert page.status == 200, f"device page returned HTTP {page.status}"
    form = find_form(page, "user_code")
    assert form["fields"]["user_code"] == device["user_code"], "user_code was not pre-filled"
    page = await browser.submit(page, form, button=("action", "review"))
    if "/oauth2/login" in page.url:
        page = await browser.sign_in(page, *credentials)
        # Login resumes the verification form with the code carried over.
        assert "/oauth2/device" in page.url, f"login did not return to the device page: {page.url}"
        page = await browser.submit(page, find_form(page, "user_code"), button=("action", "review"))
    assert page.status == 200, f"device review returned HTTP {page.status}"
    assert "decision_nonce" in page.text, "device consent page was not rendered"
    return page


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


async def _fetch_metadata() -> dict:
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5)) as session:
        async with session.get(f"{BASE_URL}/.well-known/oauth-authorization-server") as response:
            response.raise_for_status()
            return await response.json()


@pytest.fixture(scope="module")
def metadata() -> dict:
    """RFC 8414 discovery document of the server under test; skips when it is down."""
    try:
        return asyncio.run(_fetch_metadata())
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
        pytest.skip(f"No navigator-auth server at {BASE_URL} ({type(exc).__name__}).")


@pytest.fixture(scope="module")
def credentials() -> tuple:
    """``(username, password)`` of the resource owner."""
    username, password = _setting("MY_USERNAME"), _setting("MY_PASSWORD")
    if not username or not password:
        pytest.skip("MY_USERNAME / MY_PASSWORD are not set.")
    return username, password


async def _provision(tenant: int) -> list:
    """Insert one public and one confidential static client; return them."""
    import asyncpg  # pylint: disable=C0415
    from navigator_auth import conf  # pylint: disable=C0415
    from navigator_auth.backends.oauth2.provisioning import (  # pylint: disable=C0415
        build_static_client,
        insert_oauth_client,
    )

    scopes = ("default", "profile", "email", "offline_access")
    run_id = secrets.token_hex(4)
    clients = []
    conn = await asyncpg.connect(conf.default_dsn)
    try:
        for public in (True, False):
            built = build_static_client(
                tenant_id=tenant,
                client_name=f"{CLIENT_NAME_PREFIX}-{'public' if public else 'confidential'}-{run_id}",
                scopes=scopes,
                redirect_uris=(DEFAULT_REDIRECT_URI,),
                grant_types=("authorization_code", "refresh_token", DEVICE_GRANT),
                public=public,
            )
            await insert_oauth_client(conn, built)
            clients.append(
                E2EClient(
                    client_id=built.client_id,
                    client_secret=built.client_secret,
                    redirect_uri=DEFAULT_REDIRECT_URI,
                    scopes=scopes,
                    provisioned=True,
                )
            )
    finally:
        await conn.close()
    return clients


async def _unprovision(clients: list) -> None:
    """Delete the clients this run created (tokens and device codes cascade)."""
    import asyncpg  # pylint: disable=C0415
    from navigator_auth import conf  # pylint: disable=C0415
    from navigator_auth.migrations.checks import qualified  # pylint: disable=C0415

    conn = await asyncpg.connect(conf.default_dsn)
    try:
        for client in clients:
            await conn.execute(
                f"DELETE FROM {qualified(conf.AUTH_DB_SCHEMA, 'oauth_grants')} WHERE client_id = $1",
                client.client_id,
            )
            await conn.execute(
                f"DELETE FROM {qualified(conf.AUTH_DB_SCHEMA, 'oauth_clients')} "
                "WHERE client_uid = $1 AND client_name LIKE $2",
                client.client_id,
                f"{CLIENT_NAME_PREFIX}-%",
            )
    finally:
        await conn.close()


@pytest.fixture(scope="module")
def e2e_clients(metadata: dict, credentials: tuple) -> Any:  # pylint: disable=W0621,W0613
    """The client registrations to test with, keyed ``public`` / ``confidential``."""
    client_id = _setting("OAUTH2_E2E_CLIENT_ID")
    if client_id:
        client = E2EClient(
            client_id=client_id,
            client_secret=_setting("OAUTH2_E2E_CLIENT_SECRET") or None,
            redirect_uri=_setting("OAUTH2_E2E_REDIRECT_URI", DEFAULT_REDIRECT_URI),
            scopes=tuple(_setting("OAUTH2_E2E_SCOPE", "default").split()),
        )
        yield {"public" if client.public else "confidential": client}
        return
    if urlsplit(BASE_URL).hostname not in LOOPBACK_HOSTS:
        pytest.skip("Set OAUTH2_E2E_CLIENT_ID to test a non-local server; clients are only provisioned locally.")
    try:
        clients = asyncio.run(_provision(int(_setting("OAUTH2_E2E_TENANT", "1"))))
    except Exception as exc:  # noqa: BLE001 - any provisioning problem is a setup problem
        pytest.skip(f"Could not provision OAuth2 test clients ({type(exc).__name__}: {exc}).")
    try:
        yield {"public" if c.public else "confidential": c for c in clients}
    finally:
        asyncio.run(_unprovision(clients))


@pytest.fixture(params=["public", "confidential"])
def client(request: pytest.FixtureRequest, e2e_clients: dict) -> E2EClient:  # pylint: disable=W0621
    """One client registration per client type that is available."""
    if request.param not in e2e_clients:
        pytest.skip(f"No {request.param} client configured.")
    return e2e_clients[request.param]


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------


async def test_discovery_advertises_both_grants(metadata: dict) -> None:  # pylint: disable=W0621
    """The discovery document names every endpoint these flows rely on."""
    assert metadata["issuer"].rstrip("/") == BASE_URL
    for key in ("authorization_endpoint", "token_endpoint", "device_authorization_endpoint", "userinfo_endpoint"):
        assert metadata[key].startswith(BASE_URL), f"{key} points outside the server under test"
    assert "authorization_code" in metadata["grant_types_supported"]
    assert DEVICE_GRANT in metadata["grant_types_supported"]
    assert "S256" in metadata["code_challenge_methods_supported"]


# ---------------------------------------------------------------------------
# Authorization Code + PKCE
# ---------------------------------------------------------------------------


async def test_authorization_code_flow(
    metadata: dict, client: E2EClient, credentials: tuple  # pylint: disable=W0621
) -> None:
    """authorize -> login -> consent -> token -> userinfo -> refresh -> revoke."""
    scope = " ".join(client.scopes)
    pkce = Pkce.new()
    async with Browser(stop_at=client.redirect_uri) as browser:
        code = await authorize(browser, metadata, client, credentials, pkce, scope)

    status, tokens = await exchange_code(metadata, client, code, pkce)
    assert (
        status == 200
    ), f"token exchange failed: HTTP {status} {tokens.get('error')} {tokens.get('error_description')}"
    assert_token_response(tokens, scope)
    claims = jwt_claims(tokens["access_token"])
    # Not compared with the discovery issuer: access tokens carry AUTH_TOKEN_ISSUER,
    # a separate setting from the AUTH_ISSUER_URL that discovery publishes.
    assert claims.get("iss"), "the access token names no issuer"
    assert claims.get("exp", 0) > time.time()

    # The token works at a protected resource and names the user who signed in.
    status, profile = await get_userinfo(metadata["userinfo_endpoint"], tokens["access_token"])
    assert status == 200, f"userinfo refused a fresh token: HTTP {status}"
    assert profile.get("sub")
    if "profile" in client.scopes or "email" in client.scopes:
        identities = {str(profile.get(k, "")).lower() for k in ("username", "email")}
        assert credentials[0].lower() in identities, "userinfo describes a different user"

    # RFC 7662: a confidential client can introspect its own token.
    if not client.public and metadata.get("introspection_endpoint"):
        status, info = await post_form(
            metadata["introspection_endpoint"], {"token": tokens["access_token"], **client.credentials()}
        )
        assert status == 200 and info.get("active") is True, f"introspection: HTTP {status} active={info.get('active')}"
        assert info.get("client_id") == client.client_id

    access_token = tokens["access_token"]
    if "offline_access" in client.scopes:
        assert tokens.get("refresh_token"), "offline_access was granted but no refresh token came back"
        status, refreshed = await post_form(
            metadata["token_endpoint"],
            {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], **client.credentials()},
        )
        assert (
            status == 200
        ), f"refresh failed: HTTP {status} {refreshed.get('error')} {refreshed.get('error_description')}"
        assert_token_response(refreshed, scope)
        assert refreshed["access_token"] != tokens["access_token"]
        assert (
            refreshed.get("refresh_token") and refreshed["refresh_token"] != tokens["refresh_token"]
        ), "the refresh token was not rotated"
        access_token = refreshed["access_token"]
        status, _ = await get_userinfo(metadata["userinfo_endpoint"], access_token)
        assert status == 200, "the refreshed access token is not usable"

    # RFC 7009: after revocation the token is dead at the resource.
    status, _ = await post_form(
        metadata["revocation_endpoint"],
        {"token": access_token, "token_type_hint": "access_token", **client.credentials()},
    )
    assert status == 200
    status, _ = await get_userinfo(metadata["userinfo_endpoint"], access_token)
    assert status == 401, f"a revoked access token still works (HTTP {status})"


async def test_authorization_code_is_bound_and_single_use(
    metadata: dict, client: E2EClient, credentials: tuple  # pylint: disable=W0621
) -> None:
    """A wrong PKCE verifier yields nothing; a redeemed code cannot be redeemed again."""
    scope = " ".join(client.scopes)
    async with Browser(stop_at=client.redirect_uri) as browser:
        pkce = Pkce.new()
        code = await authorize(browser, metadata, client, credentials, pkce, scope)
        status, body = await exchange_code(metadata, client, code, Pkce.new())
        assert status == 400 and body.get("error") == "invalid_grant", "a wrong code_verifier was accepted"

        # Same browser session: no second login, straight to consent.
        pkce = Pkce.new()
        code = await authorize(browser, metadata, client, credentials, pkce, scope)
    status, tokens = await exchange_code(metadata, client, code, pkce)
    assert status == 200, f"token exchange failed: HTTP {status} {tokens.get('error')}"
    status, body = await exchange_code(metadata, client, code, pkce)
    assert status == 400 and body.get("error") == "invalid_grant", "an authorization code was redeemed twice"


# ---------------------------------------------------------------------------
# Device Authorization Grant
# ---------------------------------------------------------------------------


async def test_device_flow_approved(
    metadata: dict, client: E2EClient, credentials: tuple  # pylint: disable=W0621
) -> None:
    """device_authorization -> pending -> review + login + approve -> token -> userinfo."""
    pkce = Pkce.new()
    device = await start_device(metadata, client, pkce)
    assert device["verification_uri"].startswith(BASE_URL), "verification_uri points outside the server under test"

    status, body = await poll_device(metadata, client, device, pkce)
    assert (
        status == 400 and body.get("error") == "authorization_pending"
    ), f"expected authorization_pending, got HTTP {status} {body.get('error')}"
    last_poll = time.monotonic()

    async with Browser() as browser:
        page = await review_device(browser, device, credentials)
        assert device["user_code"] in page.text, "the consent page does not show the code to compare"
        page = await browser.submit(page, find_form(page, "decision_nonce"), button=("action", "approve"))
        assert page.status == 200, f"device approval returned HTTP {page.status}"

    # RFC 8628 §3.5: never poll faster than the advertised interval.
    await asyncio.sleep(max(0.0, int(device["interval"]) + 0.5 - (time.monotonic() - last_poll)))
    status, tokens = await poll_device(metadata, client, device, pkce)
    assert status == 200, f"device token failed: HTTP {status} {tokens.get('error')} {tokens.get('error_description')}"
    assert_token_response(tokens, client.device_scope)
    if client.public:
        assert not tokens.get("refresh_token"), "a public device client received a refresh token"

    status, profile = await get_userinfo(metadata["userinfo_endpoint"], tokens["access_token"])
    assert status == 200 and profile.get("sub"), f"userinfo refused the device token: HTTP {status}"

    # A device code is single use.
    await asyncio.sleep(int(device["interval"]) + 0.5)
    status, body = await poll_device(metadata, client, device, pkce)
    assert status == 400 and body.get("error") in {
        "expired_token",
        "invalid_grant",
    }, f"device code reused: HTTP {status} {body.get('error')}"


async def test_device_flow_denied(
    metadata: dict, client: E2EClient, credentials: tuple  # pylint: disable=W0621
) -> None:
    """A user who denies the request leaves the device with access_denied."""
    pkce = Pkce.new()
    device = await start_device(metadata, client, pkce)
    async with Browser() as browser:
        page = await review_device(browser, device, credentials)
        page = await browser.submit(page, find_form(page, "decision_nonce"), button=("action", "deny"))
        assert page.status == 200, f"device denial returned HTTP {page.status}"
    status, body = await poll_device(metadata, client, device, pkce)
    assert (
        status == 400 and body.get("error") == "access_denied"
    ), f"expected access_denied, got HTTP {status} {body.get('error')}"
