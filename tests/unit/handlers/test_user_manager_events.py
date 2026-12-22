"""User CRUD lifecycle event coverage."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from aiohttp.test_utils import make_mocked_request

from navigator_auth.events import ProfileUpdated, UserCreated, UserUpdated
from navigator_auth.handlers.handler import ModelHandler
from navigator_auth.handlers.users import user as user_module
from navigator_auth.handlers.users.user import UserManager

pytestmark = pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning")


def _manager(actor_id: int = 7) -> UserManager:
    """Build a direct response-hook host."""
    manager = UserManager.__new__(UserManager)
    manager._request = make_mocked_request("PATCH", "/api/v1/users/7", app={})
    manager.acting_user = AsyncMock(return_value=(actor_id, True))
    manager.logger = MagicMock()
    manager._guard_write_keys = frozenset({"last_name", "first_name"})
    return manager


@pytest.mark.asyncio
async def test_create_bulk_success():
    """Create bulk success publishes one event per row and preserves the response."""
    manager = _manager()
    rows = [
        {"user_id": 10, "email": "one@example.test", "password": "secret"},
        {"user_id": 11, "email": "two@example.test", "access_token": "secret"},
    ]
    emitted = []
    response = object()

    with (
        patch.object(user_module, "publish", side_effect=lambda app, event: emitted.append(event)),
        patch.object(ModelHandler, "_put_response", new=AsyncMock(return_value=response)) as parent,
    ):
        result = await manager._put_response(rows, status=201, fields=["user_id"])

    assert result is response
    parent.assert_awaited_once_with(rows, status=201, fields=["user_id"])
    assert [event.user_id for event in emitted] == [10, 11]
    assert all(isinstance(event, UserCreated) and event.created_by == 7 for event in emitted)
    assert all(not hasattr(event, "password") and not hasattr(event, "access_token") for event in emitted)


@pytest.mark.asyncio
async def test_update_actor_and_fields():
    """Update actor and fields distinguish owner profile edits from admin edits."""
    manager = _manager(actor_id=7)
    emitted = []
    response = object()

    with (
        patch.object(user_module, "publish", side_effect=lambda app, event: emitted.append(event)),
        patch.object(ModelHandler, "_patch_response", new=AsyncMock(return_value=response)),
        patch.object(ModelHandler, "_post_response", new=AsyncMock(return_value=response)),
    ):
        assert await manager._patch_response({"user_id": 7}, status=202) is response
        assert await manager._post_response({"user_id": 12}, status=202) is response

    assert isinstance(emitted[0], ProfileUpdated)
    assert isinstance(emitted[1], UserUpdated)
    assert not isinstance(emitted[1], ProfileUpdated)
    assert all(event.actor_user_id == 7 for event in emitted)
    assert all(event.changed_fields == ("first_name", "last_name") for event in emitted)


@pytest.mark.asyncio
async def test_failed_write_no_event():
    """Failed writes and event-construction errors do not change HTTP responses."""
    manager = _manager()
    response = object()

    with (
        patch.object(user_module, "publish") as publish,
        patch.object(ModelHandler, "_put_response", new=AsyncMock(return_value=response)),
    ):
        assert await manager._put_response({"user_id": 8}, status=400) is response
    publish.assert_not_called()

    with (
        patch.object(user_module, "new_trace", side_effect=RuntimeError("event failure")),
        patch.object(ModelHandler, "_put_response", new=AsyncMock(return_value=response)),
    ):
        assert await manager._put_response({"user_id": 8}, status=201) is response
    manager.logger.warning.assert_called_once()
