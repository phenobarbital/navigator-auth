"""Authentication backend lifecycle event coverage."""

from datetime import datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from navigator_session import AUTH_SESSION_OBJECT

from navigator_auth.backends.abstract import BaseAuthBackend
from navigator_auth.backends.external import ExternalAuth
from navigator_auth.backends.oauth2.backend import Oauth2Provider
from navigator_auth.events import AuthEvents, ExternalUserCreated, UserLoggedIn
from navigator_auth.exceptions import UserNotFound


class _Backend(BaseAuthBackend):
    """Concrete host for the shared ``remember`` implementation."""

    async def on_startup(self, app):
        """Implement the abstract startup hook for the test host."""

    async def check_credentials(self, request):
        """Implement the abstract credential hook for the test host."""


class _ExternalBackend(ExternalAuth):
    """Concrete host for the shared external-user implementation."""

    async def auth_callback(self, request):
        """Implement the abstract callback hook for the test host."""

    async def authenticate(self, request):
        """Implement the abstract authentication hook for the test host."""

    async def check_credentials(self, request):
        """Implement the abstract credential hook for the test host."""

    async def finish_logout(self, request):
        """Implement the abstract logout-completion hook for the test host."""

    async def logout(self, request):
        """Implement the abstract logout hook for the test host."""


class _Session(dict):
    """Session returned by the patched navigator-session factory."""

    session_id = "session-id"

    async def save_encoded_data(self, request, key, value):
        """Accept the encoded identity write."""


class _Connection:
    """Minimal async database connection context."""

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class _Database:
    """Minimal database pool."""

    async def acquire(self):
        return _Connection()


class _InsertedUser:
    """External user model instance."""

    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error

    async def insert(self):
        if self.error:
            raise self.error
        return self.result


class _UserFactory:
    """Callable external user model with the legacy columns API."""

    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error
        self.Meta = MagicMock()

    def columns(self, model):
        return ("user_id", "username", "email")

    def __call__(self, **data):
        return _InsertedUser(self.result, self.error)


def _remember_backend(app) -> _Backend:
    """Build a configured concrete backend without invoking its heavy initializer."""
    backend = _Backend.__new__(_Backend)
    backend._app = app
    backend.logger = MagicMock()
    return backend


@pytest.mark.asyncio
async def test_remember_and_anonymous():
    """Remember emits once for users, skips anonymous users, and isolates subscribers."""
    events = AuthEvents()
    received = []

    async def raising_subscriber(event):
        received.append(event)
        raise RuntimeError("subscriber failed")

    events.subscribe(UserLoggedIn, raising_subscriber)
    backend = _remember_backend({"auth_events": events})
    session = _Session()
    userdata = {
        AUTH_SESSION_OBJECT: {"user_id": 3, "username": "alice"},
        "auth_method": "password",
    }
    request = MagicMock()
    request.__setitem__ = MagicMock()
    user = MagicMock()

    with patch("navigator_auth.backends.abstract.new_session", new=AsyncMock(return_value=session)):
        assert await backend.remember(request, "alice", userdata, user) is session
    await events.drain()

    assert len(received) == 1
    assert received[0].backend == "_Backend"
    assert received[0].auth_method == "password"

    anonymous_events = AuthEvents()
    anonymous_events.subscribe(UserLoggedIn, AsyncMock())
    anonymous_backend = _remember_backend({"auth_events": anonymous_events})
    anonymous = {AUTH_SESSION_OBJECT: {"user_id": None}}
    with patch("navigator_auth.backends.abstract.new_session", new=AsyncMock(return_value=session)):
        assert await anonymous_backend.remember(request, "anonymous", anonymous, user) is session
    assert not anonymous_events._tasks


@pytest.mark.asyncio
async def test_external_insert_success_failure():
    """External insert emits only after a successful database insert."""
    emitted = []
    dispatcher = MagicMock()
    dispatcher.publish.side_effect = emitted.append
    backend = _ExternalBackend.__new__(_ExternalBackend)
    backend._app = {"authdb": _Database(), "auth_events": dispatcher}
    backend.username_attribute = "username"
    backend.user_attribute = "username"
    backend._service_name = "example"
    backend.logger = MagicMock()
    backend._user_model = _UserFactory(result={"user_id": 4, "username": "external", "email": "external@example.test"})

    result = await backend.create_external_user(
        {"user_id": 4, "username": "external", "email": "external@example.test"}
    )
    assert result["user_id"] == 4
    assert len(emitted) == 1
    assert isinstance(emitted[0], ExternalUserCreated)
    assert emitted[0].provider == "example"

    backend._user_model = _UserFactory(error=RuntimeError("insert failed"))
    with pytest.raises(UserNotFound):
        await backend.create_external_user({"user_id": 5, "username": "failed"})
    assert len(emitted) == 1


@pytest.mark.asyncio
async def test_oauth2_login_sites():
    """The OAuth2 login publisher emits one event per call."""
    emitted = []
    dispatcher = MagicMock()
    dispatcher.publish.side_effect = emitted.append
    provider = Oauth2Provider.__new__(Oauth2Provider)
    provider._app = {"auth_events": dispatcher}
    provider._publish_login({"user_id": 9, "username": "oauth"})

    assert len(emitted) == 1
    assert isinstance(emitted[0], UserLoggedIn)
    assert emitted[0].backend == "Oauth2Provider"
    assert emitted[0].auth_method == "oauth2"


def _login_provider():
    """Build a provider whose login collaborators are all doubles."""
    emitted = []
    dispatcher = MagicMock()
    dispatcher.publish.side_effect = emitted.append
    provider = Oauth2Provider.__new__(Oauth2Provider)
    provider._app = {"auth_events": dispatcher}
    provider.logger = MagicMock()
    provider._idp = MagicMock()
    provider._idp.authenticate_credentials = AsyncMock(return_value={"user_id": 9, "username": "oauth"})
    provider.get_login_form = AsyncMock(return_value=("oauth", "secret", {}))
    provider._authorize_redirect = MagicMock(return_value=MagicMock())
    provider._create_user_session = AsyncMock(return_value=MagicMock())
    provider._oauth2_second_factor = AsyncMock(return_value=MagicMock())
    return provider, emitted


@pytest.mark.asyncio
@pytest.mark.parametrize("second_factor,expected", [(False, 1), (True, 0)])
async def test_oauth2_password_login_emits_only_with_a_session(second_factor, expected):
    """A password-only login emits; a pending second factor does not."""
    provider, emitted = _login_provider()
    request = MagicMock(method="POST")
    module = "navigator_auth.backends.oauth2.backend"
    with (
        patch(f"{module}.auth_conf.AUTH_BASIC_2FA_ENABLED", second_factor),
        patch(f"{module}.user_is_active", return_value=True),
    ):
        await provider.auth_login(request)
    assert len(emitted) == expected


@pytest.mark.asyncio
async def test_oauth2_second_factor_issuer_emits():
    """Completing the second factor creates the session and emits."""
    provider, emitted = _login_provider()
    issue = provider._second_factor_issuer(MagicMock(), MagicMock())
    await issue({"user_id": 9, "username": "oauth"}, {})
    assert len(emitted) == 1


def test_login_snapshot_with_default_mapping():
    """Renamed or unmapped session keys are recovered for the login event."""
    created = datetime(2026, 1, 2)
    userdata = {AUTH_SESSION_OBJECT: {"user_id": 3, "enabled": True}, "name": "Alice A"}
    record = {"user_id": 3, "created_at": created, "email": "a@example.test"}
    fields = BaseAuthBackend._login_fields(userdata, record)
    assert fields["is_active"] is True
    assert fields["display_name"] == "Alice A"
    assert fields["created_at"] == created
    assert fields["email"] == "a@example.test"
    assert BaseAuthBackend._login_fields({AUTH_SESSION_OBJECT: {}, "user_id": 3})["user_id"] == 3
