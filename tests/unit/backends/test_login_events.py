"""Authentication backend lifecycle event coverage."""

import inspect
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
    backend._user_model = _UserFactory(
        result={"user_id": 4, "username": "external", "email": "external@example.test"}
    )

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
    """OAuth2 browser login sites emit, while token session claims do not."""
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

    issuer_source = inspect.getsource(Oauth2Provider._second_factor_issuer)
    login_source = inspect.getsource(Oauth2Provider.auth_login)
    token_source = inspect.getsource(Oauth2Provider._token_session_claims)
    assert "self._publish_login(fresh)" in issuer_source
    assert "self._publish_login(user)" in login_source
    assert "_publish_login" not in token_source
