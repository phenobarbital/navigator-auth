"""AUTH_MFA_MINIMUM_MODE: the global floor under every tenant MFA policy."""

import logging
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from navigator_auth import AuthHandler
from navigator_auth import conf as auth_conf
from navigator_auth.exceptions import ConfigError, MFARefused
from navigator_auth.mfa.exceptions import MfaStorageError
from navigator_auth.mfa.login import SecondFactorGate
from navigator_auth.mfa.policy import MfaPolicyResolver, NO_TENANT_POLICY, minimum_mode
from navigator_auth.mfa.security import MfaSecurity
from navigator_auth.mfa.services import MfaServices, build_mfa_services
from navigator_auth.mfa.types import MfaMode
from tests.test_mfa_policy_state import SUPER, USER, _machine, _row, _ScriptedConn, _ScriptedPool

ORGS = "FROM auth.organization_users"


def _resolver(orgs=(), rows=(), table=True) -> MfaPolicyResolver:
    """Return a real resolver over scripted memberships and policy rows."""
    conn = _ScriptedConn(
        {
            "to_regclass": "auth.organization_users" if table else None,
            ORGS: [{"org_id": org} for org in orgs],
            "tenant_mfa_policy": list(rows),
        }
    )
    return MfaPolicyResolver(_ScriptedPool(conn))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "resolver",
    [_resolver(), _resolver(table=False), _resolver(orgs=[5]), _resolver(orgs=[5], rows=[_row(5, "off", 30)])],
    ids=["no-organization", "no-membership-table", "organization-without-policy", "organization-off"],
)
async def test_enforced_minimum_leaves_nobody_out(monkeypatch, resolver) -> None:
    """Every case that used to resolve to OFF is raised, with no device to remember."""
    assert (await resolver.effective(USER)).mode == MfaMode.OFF
    monkeypatch.setattr(auth_conf, "AUTH_MFA_MINIMUM_MODE", "enforced")
    policy = await resolver.effective(USER)
    assert policy.mode == MfaMode.ENFORCED
    assert policy.remember_days == 0


@pytest.mark.asyncio
async def test_minimum_raises_and_never_relaxes(monkeypatch) -> None:
    """A tenant can be stricter than the minimum, not weaker; its own remember_days is kept."""
    monkeypatch.setattr(auth_conf, "AUTH_MFA_MINIMUM_MODE", "enforced")
    raised = await _resolver(orgs=[5], rows=[_row(5, "optional", 30)]).effective(USER)
    assert (raised.org_id, raised.mode, raised.remember_days) == (5, MfaMode.ENFORCED, 30)
    monkeypatch.setattr(auth_conf, "AUTH_MFA_MINIMUM_MODE", "optional")
    stricter = await _resolver(orgs=[5], rows=[_row(5, "enforced", 14)]).effective(USER)
    assert (stricter.mode, stricter.remember_days) == (MfaMode.ENFORCED, 14)


@pytest.mark.asyncio
async def test_default_minimum_changes_nothing() -> None:
    """Without a minimum, a user without a tenant policy keeps NO_TENANT_POLICY."""
    assert await _resolver().effective(USER) == NO_TENANT_POLICY


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["enforce", "", None])
async def test_unknown_minimum_fails_closed(monkeypatch, caplog, value) -> None:
    """A typo or an empty value refuses logins instead of quietly meaning OFF."""
    monkeypatch.setattr(auth_conf, "AUTH_MFA_MINIMUM_MODE", value)
    with pytest.raises(MfaStorageError):
        await _resolver().effective(USER)
    monkeypatch.setattr(auth_conf, "AUTH_OTP_SECRET", b"x" * 32)
    app = web.Application()
    app["authdb"] = object()
    with caplog.at_level(logging.CRITICAL, logger="navigator.auth.mfa"):
        services = await build_mfa_services(app, object())
    assert not services.available and services.permanent
    assert "AUTH_MFA_MINIMUM_MODE" in caplog.text


def test_minimum_is_case_insensitive(monkeypatch) -> None:
    """Environment values may carry case or spaces."""
    monkeypatch.setattr(auth_conf, "AUTH_MFA_MINIMUM_MODE", " Enforced ")
    assert minimum_mode() == MfaMode.ENFORCED


@pytest.mark.parametrize("backend", ["BasicAuth", "Oauth2Provider"])
@pytest.mark.parametrize("mode,enabled", [("enforced", False), ("optional", False), ("enforce", True), ("", False)])
def test_password_application_refuses_to_start(monkeypatch, backend, mode, enabled) -> None:
    """A minimum that cannot be honoured stops the application instead of letting passwords in."""
    monkeypatch.setattr(auth_conf, "AUTH_MFA_MINIMUM_MODE", mode)
    monkeypatch.setattr(auth_conf, "AUTH_BASIC_2FA_ENABLED", enabled)
    with pytest.raises(ConfigError, match="AUTH_MFA_MINIMUM_MODE"):
        AuthHandler(backends=(f"navigator_auth.backends.{backend}",)).setup(web.Application())


@pytest.mark.parametrize(
    "backend,mode,enabled",
    [("BasicAuth", "enforced", True), ("BasicAuth", "off", False), ("TokenAuth", "enforced", False)],
    ids=["honoured", "default", "no-password-backend"],
)
def test_other_applications_start(monkeypatch, backend, mode, enabled) -> None:
    """A valid setting, the default, and an application that checks no password all start."""
    monkeypatch.setattr(auth_conf, "AUTH_MFA_MINIMUM_MODE", mode)
    monkeypatch.setattr(auth_conf, "AUTH_BASIC_2FA_ENABLED", enabled)
    AuthHandler(backends=(f"navigator_auth.backends.{backend}",)).setup(web.Application())


def _gate(user: dict) -> SecondFactorGate:
    """Return the login gate over the real evaluation for a user without organization or factor."""
    machine, conn = _machine(totp=False, passkeys=0)

    @asynccontextmanager
    async def user_lock(_user_id):
        """Yield the scripted connection as the lock connection."""
        yield conn

    resolver = _resolver()
    security = SimpleNamespace(
        user_lock=user_lock,
        commit_before_session=AsyncMock(),
        current_version=AsyncMock(return_value=0),
        context_digest=MfaSecurity(None, b"x" * 32).context_digest,
    )
    # The resolver keeps its own scripted pool: the lock connection only answers factor queries.
    memberships, effective = resolver.memberships, resolver.effective
    services = MfaServices(
        backend=SimpleNamespace(_idp=SimpleNamespace(user_from_id=AsyncMock(return_value=user))),
        available=True,
        state=machine,
        security=security,
        resolver=SimpleNamespace(
            memberships=lambda uid, conn=None: memberships(uid),
            effective=lambda who, conn=None, memberships=None: effective(who, memberships=memberships),
        ),
        store=SimpleNamespace(issue=AsyncMock(return_value=("challenge", object()))),
        providers={"email": SimpleNamespace(challenge=AsyncMock(return_value={"code_hash": "h"}))},
        user_limiter=SimpleNamespace(check=AsyncMock(return_value=True)),
        ip_limiter=SimpleNamespace(check=AsyncMock(return_value=True)),
    )
    return SecondFactorGate(services)


@pytest.mark.asyncio
async def test_login_without_organization_owes_a_code(monkeypatch) -> None:
    """End to end through the shared gate: a session before, an e-mail challenge with the minimum."""
    user = {**USER, "is_active": True, "password": "hash"}
    request = make_mocked_request("POST", "/api/v1/login")
    issue = AsyncMock(return_value={"token": "session"})
    result = await _gate(user).decide(request, user, issue)
    assert result.session == {"token": "session"} and result.challenge is None

    issue.reset_mock()
    monkeypatch.setattr(auth_conf, "AUTH_MFA_MINIMUM_MODE", "enforced")
    result = await _gate(user).decide(request, user, issue)
    assert result.session is None and result.challenge.providers == ("email",)
    issue.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "user,code",
    [({**SUPER, "password": "hash"}, "strong_factor_required"), ({**USER, "email": ""}, "no_factor_available")],
    ids=["superuser", "no-email"],
)
async def test_minimum_refuses_users_it_cannot_challenge(monkeypatch, user, code) -> None:
    """No usable factor means a refusal, never a session."""
    monkeypatch.setattr(auth_conf, "AUTH_MFA_MINIMUM_MODE", "enforced")
    issue = AsyncMock()
    with pytest.raises(MFARefused) as raised:
        await _gate(user).decide(make_mocked_request("POST", "/api/v1/login"), user, issue)
    assert raised.value.payload()["error"] == code
    issue.assert_not_awaited()
