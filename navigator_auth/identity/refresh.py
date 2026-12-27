"""Serialized refresh of a linked identity's stored credential."""
from collections.abc import Awaitable, Callable
from typing import Any, Optional

from ..exceptions import ConfigError, UserNotFound
from .store import IdentityStore
from .types import TokenResponse


async def _refresh_locked(
    store: IdentityStore,
    refresher: Callable[[str], Awaitable[TokenResponse]],
    identity: Any,
    *,
    leeway: Optional[int] = None,
    enforce_scopes: bool = False,
) -> tuple[Any, TokenResponse]:
    """Reread one grant and refresh it if still needed.

    The caller holds the account guard.

    Args:
        store: Store the row was read from.
        refresher: Performs the refresh grant for a refresh token.
        identity: The row as the caller read it before waiting for the guard.
        leeway: As in ``refresh_linked_identity``.
        enforce_scopes: Reject a scope set broader than the stored one. Only for
            delegated grants: login providers rename scopes on refresh, and
            rejecting there would discard an already rotated token.

    Raises:
        UserNotFound: The grant was unlinked, disabled or re-bound while the
            caller waited.
        ConfigError: No refresh token is stored, or the provider answered for
            another account or, with ``enforce_scopes``, a broader scope.
    """
    provider = identity.auth_provider
    current = await store.get_one(identity.user_id, identity.identity_id)
    if current is None or not getattr(current, "enabled", True):
        raise UserNotFound(f"{provider}: identity {identity.identity_id} is no longer linked")
    if (
        getattr(current, "identity_id", None) != identity.identity_id
        or getattr(current, "user_id", None) != identity.user_id
        or getattr(current, "auth_provider", None) != provider
        or getattr(current, "provider_user_id", None) != identity.provider_user_id
    ):
        raise UserNotFound(f"{provider}: identity {identity.identity_id} is no longer linked")
    token = store.decrypt_credential(current)
    if leeway is None:
        if current.refreshed_at != identity.refreshed_at:
            return current, token
    elif not token.is_expiring(leeway=leeway):
        return current, token
    if not token.refresh_token:
        raise ConfigError(
            f"{provider}: credential expired and no refresh token stored; the identity must be re-linked."
        )
    rotated = await refresher(token.refresh_token)
    if rotated.provider_user_id and rotated.provider_user_id != current.provider_user_id:
        raise ConfigError(f"{provider}: refresh returned a different external account")
    stored_scopes = getattr(current, "scopes", token.scopes)
    if enforce_scopes and stored_scopes and rotated.scopes and not set(rotated.scopes).issubset(set(stored_scopes)):
        raise ConfigError(f"{provider}: refresh returned broader scopes")
    current = await store.update_tokens(current, rotated)
    return current, rotated


async def refresh_linked_identity(
    store: IdentityStore,
    backend: Any,
    identity: Any,
    *,
    leeway: Optional[int] = None,
) -> tuple[Any, TokenResponse]:
    """Refresh one linked identity's credential, one caller per account at a time.

    Takes the backend's per-(user, external account) refresh guard, the same
    one the session-refresh path (``ExternalAuth.get_live_provider_token``)
    uses, including the store's cross-process lock, and re-reads the row
    inside it. Without the guard, two concurrent callers (a double click, two
    consumers, two workers) both spend the same refresh token: a provider
    that rotates refresh tokens rejects the second call, or keeps only one of
    the two rotations.

    Args:
        store: Store the row was read from.
        backend: The provider's ``ExternalAuth`` backend; it owns the guard
            and the refresh grant.
        identity: The row as the caller read it.
        leeway: Refresh only when the credential expires within this many
            seconds. ``None`` is an explicit renew: refresh unless another
            caller already did while this one waited for the guard.

    Returns:
        ``(row, credential)``: the current row and its live credential.

    Raises:
        UserNotFound: The identity was unlinked or disabled meanwhile.
        ConfigError: No refresh token is stored.
        IdentityCredentialError: The stored credential cannot be decrypted.
        IdentityRefreshBusy: Another worker kept the credential locked past
            ``IDENTITY_REFRESH_LOCK_TIMEOUT``.
    """
    async with backend.refresh_guard(identity.user_id, identity.provider_user_id, store=store):
        return await _refresh_locked(
            store,
            backend.refresh_identity_tokens,
            identity,
            leeway=leeway,
        )
