"""Audited, short-lived impersonation (FEAT-149): setting, record, rule, JWT profile and listeners."""

from unittest.mock import AsyncMock

import pytest

from navigator_auth import conf
from navigator_auth.exceptions import IdentityStoreUnavailable
from navigator_auth.security_state import active

pytestmark = pytest.mark.filterwarnings("ignore::aiohttp.web_exceptions.NotAppKeyWarning")


class _Conn:
    """A connection whose ``fetchval`` answers a fixed value or raises."""

    def __init__(self, result=None, error=None):
        self.fetchval = AsyncMock(return_value=result, side_effect=error)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def _app(result=None, error=None) -> dict:
    """An application mapping whose ``authdb`` pool has the ``async with await pool.acquire()`` shape."""
    conn = _Conn(result, error)
    pool = type("Pool", (), {"acquire": AsyncMock(return_value=conn)})()
    return {"authdb": pool, "conn": conn}


def test_issuer_groups_setting():
    """The setting is a frozenset of clean names and the issuer is not the ordinary one."""
    assert isinstance(conf.AUTH_IMPERSONATION_GROUPS, frozenset)
    assert conf.IMPERSONATION_ISSUER == "urn:Navigator:impersonation"
    assert conf.IMPERSONATION_ISSUER != conf.AUTH_TOKEN_ISSUER
    assert all(name and name == name.strip() for name in conf.AUTH_IMPERSONATION_GROUPS)


@pytest.mark.asyncio
@pytest.mark.parametrize("result, error", [(None, None), (1, None), (None, RuntimeError("private-detail"))])
async def test_stored_member_fails_closed(result, error, caplog):
    """A missing or non-boolean result and a store failure raise; nothing private is logged."""
    with pytest.raises(IdentityStoreUnavailable):
        await active.is_stored_member(_app(result, error), 7, {"superuser"})
    assert "private-detail" not in caplog.text


@pytest.mark.asyncio
async def test_stored_member_binds_the_groups():
    """The group list is bound as one array parameter, sorted and deduplicated; the id is an int."""
    app = _app(True)
    assert await active.is_stored_member(app, "7", ["b", "a", "b"]) is True
    sql, user_id, groups = app["conn"].fetchval.await_args.args
    assert (user_id, groups) == (7, ["a", "b"]) and "$2::text[]" in sql

    assert await active.is_stored_superuser(app, 7) is True
    app["conn"].fetchval.assert_awaited_with(sql, 7, ["superuser"])
