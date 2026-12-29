"""FEAT-108 M3 — APIKeyAuth declines bearers that are not API keys (S1)."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from navigator_auth.backends.api import APIKeyAuth
from navigator_auth.conf import IMPERSONATION_ISSUER
from navigator_auth.exceptions import InvalidAuth, InvalidIssuer


def _backend() -> APIKeyAuth:
    """Build APIKeyAuth without application wiring."""
    backend = object.__new__(APIKeyAuth)
    backend.logger = MagicMock()
    backend.get_payload = AsyncMock(return_value=("bearer", "jwt"))
    return backend


@pytest.mark.asyncio
@pytest.mark.parametrize("info", [False, None, {}])
async def test_authenticate_declines_non_apikey_bearer(info):
    backend = _backend()
    backend.get_token_info = AsyncMock(return_value=info)
    assert await backend.authenticate(MagicMock()) is None


@pytest.mark.asyncio
async def test_authenticate_never_accepts_a_bearer():
    """Even a bearer that resolves to information is declined: this backend no longer logs anyone in."""
    backend = _backend()
    backend.get_token_info = AsyncMock(return_value={"user_id": 7, "device_id": "d"})
    assert await backend.authenticate(MagicMock()) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("payload", [None, {}])
async def test_check_token_info_empty_payload(payload):
    backend = _backend()
    assert await backend.check_token_info(MagicMock(), payload) is False


@pytest.mark.asyncio
async def test_check_credentials_declines_impersonation_bearer():
    """A bearer verified under the dedicated issuer is declined, not refused and not authenticated."""
    backend = _backend()
    backend.get_token_info = AsyncMock(side_effect=InvalidIssuer("Invalid Token Issuer"))
    backend._idp = MagicMock()
    backend._idp.decode_token.return_value = [None, {"iss": IMPERSONATION_ISSUER}]
    assert await backend.check_credentials(MagicMock()) is False
    backend._idp.decode_token.assert_called_once_with("jwt", issuer=IMPERSONATION_ISSUER)


@pytest.mark.asyncio
async def test_check_credentials_keeps_unknown_issuer():
    """Any other issuer, and a token the dedicated decode also rejects, keeps the original error."""
    backend = _backend()
    original = InvalidIssuer("Invalid Token Issuer")
    backend.get_token_info = AsyncMock(side_effect=original)
    backend._idp = MagicMock()
    backend._idp.decode_token.side_effect = InvalidAuth("expired or forged")
    with pytest.raises(InvalidIssuer) as err:
        await backend.check_credentials(MagicMock())
    assert err.value is original


@pytest.mark.asyncio
async def test_check_credentials_keeps_other_errors():
    """An error other than InvalidIssuer is raised as is, without a second decode."""
    backend = _backend()
    original = InvalidAuth("revoked")
    backend.get_token_info = AsyncMock(side_effect=original)
    backend._idp = MagicMock()
    with pytest.raises(InvalidAuth) as err:
        await backend.check_credentials(MagicMock())
    assert err.value is original
    backend._idp.decode_token.assert_not_called()
