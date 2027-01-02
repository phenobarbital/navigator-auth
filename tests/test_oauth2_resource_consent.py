"""FEAT-152 review regressions: browser and device consent bound to exact targets."""

import asyncio
import json
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import jinja2
import pytest
from aiohttp import web
from yarl import URL

from navigator_auth.backends.oauth2 import backend, resources
from navigator_auth.backends.oauth2.code_backend import MemoryDeviceCodeStorage
from navigator_auth.backends.oauth2.models import DeviceCodeStatus, OAuthClient, OauthUser

from .test_device_verification import (
    _make_post_request,
    _make_provider,
    _MemCodeStorage,
    _MemGrantStorage,
)
from .test_oauth2_resource_policy import URI as TARGET_A
from .test_oauth2_resource_policy import FakeConn

TARGET_B = "https://other.example/api"
CALLBACK = "https://app.example/callback"
USER = OauthUser(user_id=7, username="owner", given_name="Own", family_name="Er")
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    """Enforce mode and a fixed browser origin, restored after each test."""
    monkeypatch.setattr(resources, "OAUTH_RESOURCE_ENFORCEMENT", "enforce")
    monkeypatch.setattr(resources, "OAUTH_DCR_ALLOWED_RESOURCES", frozenset())
    monkeypatch.setattr(resources, "OAUTH_ACCESS_GATE_ENABLED", False)
    monkeypatch.setattr(backend, "OAUTH_ACCESS_GATE_ENABLED", False)
    monkeypatch.setattr(backend, "OAUTH_DEVICE_VERIFICATION_URI", "")
    monkeypatch.setattr(backend, "PREFERRED_AUTH_SCHEME", "https")
    return monkeypatch


class _App(dict):
    """Application mapping with the consent route and an audit sink."""

    def __init__(self, conn):
        super().__init__()

        class _Acquired:
            async def __aenter__(self):
                return conn

            async def __aexit__(self, *exc):
                return False

        async def acquire():
            return _Acquired()

        self.audit = AsyncMock()
        self["auth"] = SimpleNamespace(audit_oauth=self.audit)
        self["authdb"] = SimpleNamespace(acquire=acquire)
        self.router = {"nav_oauth2_consent": SimpleNamespace(url_for=lambda: URL("/oauth2/consent"))}


def _harness():
    client = OAuthClient(
        client_id="uid",
        client_pk=10,
        client_name="App",
        client_type="public",
        tenant_id=1,
        redirect_uris=[CALLBACK],
        default_scopes=["read", "write"],
        allowed_grant_types=["authorization_code", DEVICE_GRANT],
    )
    conn = FakeConn()
    conn.targets[(1, TARGET_B)] = FakeConn.target(101, allow_device=True)
    conn.bindings[(1, 10, 101)] = "granted"
    provider = _make_provider(
        client,
        device_store=MemoryDeviceCodeStorage(),
        grant_store=_MemGrantStorage(),
        session_user=USER,
        code_store=_MemCodeStorage(),
    )

    # The user lock serializes decisions, as the real advisory lock does.
    lock = asyncio.Lock()

    @asynccontextmanager
    async def generation(request, user_id):
        async with lock:
            yield conn, 0

    provider._user_generation = generation
    return provider, _App(conn)


def _request(app, data, *, method="POST", session_id="sid-1", origin="https://testserver"):
    request = _make_post_request(data)
    request.method = method
    request.query = data if method == "GET" else {}
    request.headers = {"Origin": origin}
    request.app = app
    session = SimpleNamespace(session_id=session_id)
    request.get = lambda key, default=None: session if key == "session" else default
    return request


def _approval(resource=TARGET_A, scope="read", **changes):
    data = {
        "client_id": "uid",
        "redirect_uri": CALLBACK,
        "response_type": "code",
        "scope": scope,
        "state": "s1",
        "code_challenge": "A" * 43,
        "code_challenge_method": "S256",
    }
    if resource is not None:
        data["resource"] = resource
    return {**data, **changes}


async def _browser_review(provider, app, data):
    response = await provider.consent(_request(app, data, method="GET"))
    assert response.status == 200
    return provider.rendered_params[-1][1]["approval_handle"]


async def _browser_decide(provider, app, data, handle, **kwargs):
    """POST an approval; return the callback URL, or the refusing response."""
    form = {**data, "action": "approve", "approval_handle": handle}
    try:
        return await provider.consent(_request(app, form, **kwargs))
    except web.HTTPFound as found:
        return URL(found.location)


async def _authorize(provider, app, data) -> URL:
    with pytest.raises(web.HTTPFound) as found:
        await provider.authorize(_request(app, data, method="GET"))
    return URL(found.value.location)


async def _device_start(provider, app, resource=TARGET_B, scope="write"):
    form = {"client_id": "uid", "scope": scope, "code_challenge": "A" * 43, "code_challenge_method": "S256"}
    if resource is not None:
        form["resource"] = resource
    return await provider.device_authorization(_request(app, form))


async def _device_code(provider, app, **kwargs):
    response = await _device_start(provider, app, **kwargs)
    assert response.status == 200, response.body
    body = json.loads(response.body)
    return await provider.device_code_storage.get_by_device_code(body["device_code"])


async def _device_review(provider, app, dc, **kwargs) -> str:
    response = await provider.device_verification(
        _request(app, {"action": "review", "user_code": dc.user_code}, **kwargs)
    )
    assert response.status == 200, response.text
    return provider.rendered_params[-1][1]["decision_nonce"]


async def _device_decide(provider, app, dc, nonce, action="approve", **kwargs):
    form = {"action": action, "user_code": dc.user_code, "decision_nonce": nonce}
    return await provider.device_verification(_request(app, form, **kwargs))


async def _stored(provider, dc):
    return await provider.device_code_storage.get_by_device_code(dc.device_code)


@pytest.mark.asyncio
async def test_browser_session_and_replay() -> None:
    """A browser approval is single use and bound to its session, PKCE and target."""
    provider, app = _harness()
    data = _approval()

    # Parallel tabs keep separate handles.
    first = await _browser_review(provider, app, data)
    second = await _browser_review(provider, app, data)
    assert first != second
    for handle in (first, second):
        assert "code" in (await _browser_decide(provider, app, data, handle)).query
    assert len(provider.code_storage._codes) == 2

    assert (await _browser_decide(provider, app, data, first)).status == 400  # replay
    for change in ({"code_challenge": "B" * 43}, {"resource": TARGET_B}, {"scope": "read write"}):
        handle = await _browser_review(provider, app, data)
        assert (await _browser_decide(provider, app, {**data, **change}, handle)).status == 400
    handle = await _browser_review(provider, app, data)
    assert (await _browser_decide(provider, app, data, handle, session_id="sid-2")).status == 400
    handle = await _browser_review(provider, app, data)
    provider.flow_store._entries.clear()  # expired
    assert (await _browser_decide(provider, app, data, handle)).status == 400
    assert len(provider.code_storage._codes) == 2

    # An unknown target is refused in enforce mode and never reaches a review.
    rendered = len(provider.rendered_params)
    response = await provider.consent(_request(app, _approval(resource="https://unknown.example/api"), method="GET"))
    assert response.status in (302, 400, 403)
    assert len(provider.rendered_params) == rendered


@pytest.mark.asyncio
async def test_device_nonce_race() -> None:
    """A device decision needs the reviewing owner, session, origin, nonce and target."""
    provider, app = _harness()
    grants = provider.grant_storage._grants

    # Initiation checks the target and stores nothing on refusal.
    for resource in ("", "https://unknown.example/api", TARGET_A, "https://other.example/a pi"):
        response = await _device_start(provider, app, resource=resource)
        assert response.status == 400, resource
        assert json.loads(response.body)["error"] == "invalid_target"
    assert (await _device_start(provider, {}, resource=TARGET_B)).status == 503
    assert not provider.device_code_storage._by_device_code

    dc = await _device_code(provider, app)
    assert (dc.tenant_id, dc.resource, dc.user_id) == (1, TARGET_B, None)

    for change in ({"session_id": "sid-2"}, {"origin": "https://evil.example"}):
        nonce = await _device_review(provider, app, dc)
        assert (await _device_decide(provider, app, dc, nonce, **change)).status == 403
    assert provider.rendered_params[-1][0] == "oauth/device.html"
    nonce = await _device_review(provider, app, dc)
    assert (await _device_decide(provider, app, dc, "forged")).status == 403

    # A changed owner or target fails although each is authorized on its own.
    session = provider.check_session.return_value
    provider.check_session.return_value = session.replace('"user_id": 7', '"user_id": 8')
    assert provider.check_session.return_value != session
    assert (await _device_decide(provider, app, dc, nonce)).status == 403
    provider.check_session.return_value = session
    nonce = await _device_review(provider, app, dc)
    changed = dc.model_copy(update={"resource": TARGET_A})
    await provider.device_code_storage.save(changed)
    assert (await _device_decide(provider, app, changed, nonce)).status == 403
    await provider.device_code_storage.save(dc)
    assert (await _stored(provider, dc)).status == DeviceCodeStatus.PENDING
    assert not grants and not provider.code_storage._codes
    # Refused device requests are audited; no consent was recorded.
    assert {call.args[1].event for call in app.audit.await_args_list} == {"oauth.token.refused"}
    app.audit.reset_mock()

    # Competing approvals: one winner, one carrier, one consent, one event.
    nonces = [await _device_review(provider, app, dc) for _ in range(2)]
    responses = await asyncio.gather(*(_device_decide(provider, app, dc, nonce) for nonce in nonces))
    assert sorted(response.status for response in responses).count(200) == 1
    approved = await _stored(provider, dc)
    assert approved.status == DeviceCodeStatus.APPROVED
    assert list(provider.code_storage._codes) == [approved.auth_code]
    carrier = await provider.code_storage.get_code(approved.auth_code)
    assert (carrier.tenant_id, carrier.resource, carrier.scope) == (1, TARGET_B, "write")
    assert carrier.resource_consent is True and carrier.device_origin is True
    assert list(grants) == [(7, "uid", TARGET_B)]
    assert app.audit.await_count == 1

    # Approval against denial: consent exists only if the approval won.
    provider, app = _harness()
    dc = await _device_code(provider, app)
    nonces = [await _device_review(provider, app, dc) for _ in range(2)]
    await asyncio.gather(
        _device_decide(provider, app, dc, nonces[0], "deny"),
        _device_decide(provider, app, dc, nonces[1], "approve"),
    )
    current = await _stored(provider, dc)
    won = current.status == DeviceCodeStatus.APPROVED
    assert won or current.status == DeviceCodeStatus.DENIED
    assert len(provider.grant_storage._grants) == len(provider.code_storage._codes) == int(won)

    # Permission withdrawn after review: nothing is published.
    provider, app = _harness()
    dc = await _device_code(provider, app)
    nonce = await _device_review(provider, app, dc)
    async with provider._user_generation(None, 7) as (conn, _):
        conn.bindings[(1, 10, 101)] = "denied"
    assert (await _device_decide(provider, app, dc, nonce)).status == 403
    assert (await _stored(provider, dc)).status == DeviceCodeStatus.PENDING
    assert not provider.grant_storage._grants and not provider.code_storage._codes


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [RuntimeError("down"), False, asyncio.CancelledError()])
async def test_device_consent_failure_leaves_nothing_usable(failure) -> None:
    """An approval whose consent cannot be saved is withdrawn."""
    provider, app = _harness()
    dc = await _device_code(provider, app)
    nonce = await _device_review(provider, app, dc)
    outcome = {"return_value": failure} if failure is False else {"side_effect": failure}
    provider.grant_storage.save_grant = AsyncMock(**outcome)

    if isinstance(failure, asyncio.CancelledError):
        with pytest.raises(asyncio.CancelledError):
            await _device_decide(provider, app, dc, nonce)
    else:
        assert (await _device_decide(provider, app, dc, nonce)).status == 503

    assert (await _stored(provider, dc)).status == DeviceCodeStatus.CONSUMED
    assert not provider.code_storage._codes
    app.audit.assert_not_awaited()


@pytest.mark.asyncio
async def test_cross_target_consent() -> None:
    """A/read in the browser and B/write on a device stay separate buckets."""
    provider, app = _harness()
    data = _approval()
    await _browser_decide(provider, app, data, await _browser_review(provider, app, data))
    dc = await _device_code(provider, app)
    assert (await _device_decide(provider, app, dc, await _device_review(provider, app, dc))).status == 200

    grants = provider.grant_storage._grants
    assert {key[2]: grant.scopes for key, grant in grants.items()} == {TARGET_A: ["read"], TARGET_B: ["write"]}

    assert "code" in (await _authorize(provider, app, data)).query
    for changes in ({"scope": "write"}, {"prompt": "consent"}, {"resource": TARGET_B}):
        assert (await _authorize(provider, app, {**data, **changes})).path == "/oauth2/consent", changes

    await provider.grant_storage.revoke_grant(7, "uid")
    assert not grants
    assert (await _authorize(provider, app, data)).path == "/oauth2/consent"


@pytest.mark.asyncio
async def test_targetless_consent_never_covers_a_target(_settings) -> None:
    """A legacy grant without target skips only targetless requests."""
    _settings.setattr(resources, "OAUTH_RESOURCE_ENFORCEMENT", "audit")
    provider, app = _harness()
    legacy = _approval(resource=None)
    await _browser_decide(provider, app, legacy, await _browser_review(provider, app, legacy))
    assert "code" in (await _authorize(provider, app, legacy)).query
    assert (await _authorize(provider, app, _approval())).path == "/oauth2/consent"

    # A targetless device approval writes the targetless bucket only.
    dc = await _device_code(provider, app, resource=None, scope="write")
    assert (await _device_decide(provider, app, dc, await _device_review(provider, app, dc))).status == 200
    assert list(provider.grant_storage._grants) == [(7, "uid", None)]
    carrier = await provider.code_storage.get_code((await _stored(provider, dc)).auth_code)
    assert carrier.resource is None and carrier.resource_consent is False


def test_device_target_display_is_escaped() -> None:
    """The device page escapes the target, labels unknown ones and omits an absent one."""
    root = Path(__file__).resolve().parent.parent / "navigator_auth" / "assets" / "templates"
    template = jinja2.Environment(loader=jinja2.FileSystemLoader(str(root))).get_template("oauth/device_consent.html")
    evil = "<script>alert(1)</script>"
    context = {"scopes": ["read"], "user_code": "BCDF", "decision_nonce": "n", "action_url": "/oauth2/device"}

    out = template.render(**context, resource=f"https://x.example/{evil}", resource_name=evil)
    assert "<script>" not in out and out.count("&lt;script&gt;") == 2
    assert "Unregistered resource" in template.render(**context, resource=TARGET_A, resource_name=None)
    assert "Target:" not in template.render(**context, resource=None, resource_name=None)
