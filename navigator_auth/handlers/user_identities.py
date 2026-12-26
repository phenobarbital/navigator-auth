"""
Identity Vault HTTP API.

Endpoints for linking external provider credentials to the current
session user, managing them (list / retrieve / renew / delete) and
serving the decrypted credential to authorized consumers.

Every endpoint operates on the authenticated session user's own identities.
``UserIdentitiesHandler`` additionally lets a superuser read (masked) and
delete another user's identities, governed by the ABAC policy
``user_identities_admin_access`` through ``OwnerOrSuperuserGuard``. Renewing,
linking and reading a decrypted credential stay owner-only for every role.
"""
from datetime import datetime, timezone
from typing import Any, NoReturn, Optional

from aiohttp import hdrs, web
from aiohttp_cors import CorsViewMixin
from asyncdb.exceptions import NoDataFound
from navconfig.logging import logging
from navigator_session import get_session

from ..decorators import first_party_only, user_session
from ..exceptions import AuthException, ConfigError, UserNotFound
from ..identity.crypto import IdentityCipher
from ..identity.refresh import refresh_linked_identity
from ..identity.store import (
    IdentityCredentialError,
    IdentityRefreshBusy,
    IdentityStore,
    cache_credential,
    cached_credential,
    invalidate_cached,
)
from ..identity.types import TokenResponse
from ..responses import JSONResponse, json_error as _json_error
from ..conf import AUTH_MECHANISM_KEY, IDENTITY_CREDENTIAL_SCOPE, IDENTITY_REFRESH_LEEWAY
from .guards import OwnerOrSuperuserGuard

logger = logging.getLogger("navigator.identity")




class BaseIdentityView(web.View, CorsViewMixin):
    """Shared helpers for the Identity Vault endpoints."""

    def _user_id(self):
        user = getattr(self, "user", None)
        if isinstance(user, dict):
            user_id = user.get("user_id")
        else:
            user_id = getattr(user, "user_id", None)
        if not user_id:
            session = getattr(self, "session", None)
            if session:
                try:
                    if "session" in session:
                        user_id = session["session"].get("user_id")
                    else:
                        user_id = session.get("user_id")
                except (TypeError, KeyError):
                    user_id = None
        if not user_id:
            _json_error(401, "User ID not found in session.")
        return user_id

    def _auth(self):
        auth = self.request.app.get("auth")
        if not auth:
            _json_error(500, "Auth system not configured.")
        return auth

    def _backend(self, provider: str):
        backend = self._auth().get_external_backend(provider)
        if not backend:
            _json_error(404, f"Unknown or disabled provider: {provider}")
        return backend

    def _decrypt(self, store: IdentityStore, identity) -> TokenResponse:
        """Decrypt a stored credential; unreadable tokens → 409 (re-link)."""
        try:
            return store.decrypt_credential(identity)
        except IdentityCredentialError as err:
            _json_error(
                409,
                f"{err.provider}: stored credential cannot be read; " "re-link the identity.",
            )

    def _store(self) -> IdentityStore:
        db_pool = self.request.app.get("authdb")
        if not db_pool:
            _json_error(500, "Database pool not configured.")
        try:
            return IdentityStore(db_pool, cipher=IdentityCipher())
        except ConfigError as err:
            _json_error(501, str(err))

    async def _session(self):
        try:
            return await get_session(self.request, new=False)
        except Exception:  # pylint: disable=W0703
            return None

    async def _refresh(
        self, store: IdentityStore, backend, identity, leeway: Optional[int] = None
    ) -> tuple:
        """Refresh under the per-account guard; map failures to HTTP errors.

        Returns:
            ``(row, credential)`` from ``refresh_linked_identity``.
        """
        provider = identity.auth_provider
        try:
            return await refresh_linked_identity(store, backend, identity, leeway=leeway)
        except (UserNotFound, NoDataFound):
            _json_error(404, f"{provider}: identity {identity.identity_id} is no longer linked.")
        except (ConfigError, IdentityCredentialError):
            _json_error(409, f"{provider}: stored credential cannot be refreshed; re-link the identity.")
        except IdentityRefreshBusy as err:
            _json_error(503, str(err))
        except AuthException as err:
            _json_error(502, f"Provider refresh failed: {err}")


@first_party_only()
@user_session()
class UserIdentitiesHandler(OwnerOrSuperuserGuard, BaseIdentityView):
    """
    /api/v1/user/identities            GET: list linked identities (masked)
                                       ?user_id=<id>: another user's (superuser)
    /api/v1/user/identities/{id}       GET: one identity (masked)
                                       PUT: renew via the refresh token (owner only)
                                       DELETE: remove the identity

    The owner needs no policy. A superuser reaches other users' rows only when
    ``user_identities_admin_access`` allows it; anyone else gets the same 404
    for a foreign identity as for one that does not exist.
    """

    owner_column = "user_id"
    policy_name = "user_identities_admin_access"
    #: Renewal is deliberately absent: it spends the owner's refresh token.
    superuser_actions = frozenset({"identity:read", "identity:delete"})

    def error(self, response: Optional[dict] = None, status: int = 400) -> NoReturn:
        """Raise the guard's refusals as this module's JSON errors."""
        _json_error(status, str((response or {}).get("error", "Bad Request")))

    async def _authorized_identity(self, store: IdentityStore, user_id: Any, action: str) -> tuple[Any, bool]:
        """Fetch the identity named in the URL, authorized for ``action``.

        Args:
            store: The identity store.
            user_id: The session user.
            action: ABAC action a non-owner must be allowed to take.

        Returns:
            ``(identity, is_owner)``.

        Raises:
            web.HTTPNotFound: No such identity, or the caller may not know of it.
        """
        identity_id = self.request.match_info.get("identity_id")
        if not identity_id:
            _json_error(400, "Identity ID is required.")
        identity = await store.get_one(user_id, identity_id)
        if identity:
            return identity, True
        identity = await store.get_by_id(identity_id)
        if not identity:
            self._refuse(not_found=True)
        await self.authorize_row(action, identity.user_id, not_found_on_deny=True)
        return identity, False

    async def get(self):
        user_id = self._user_id()
        store = self._store()
        if self.request.match_info.get("identity_id"):
            identity, _ = await self._authorized_identity(store, user_id, "identity:read")
            return JSONResponse(store.masked(identity))
        owner_id = user_id
        requested = self.request.query.get("user_id")
        if requested is not None and requested != str(user_id):
            try:
                owner_id = int(requested)
            except ValueError:
                _json_error(400, "Invalid user_id.")
            await self.authorize_row("identity:read", owner_id)
        identities = await store.list_for_user(owner_id)
        return JSONResponse({"identities": identities})

    async def put(self):
        """Renew the stored credential using its refresh token."""
        user_id = self._user_id()
        store = self._store()
        # "identity:renew" is outside superuser_actions: owner only.
        identity, _ = await self._authorized_identity(store, user_id, "identity:renew")
        current = self._decrypt(store, identity)
        if not current.refresh_token:
            _json_error(
                409,
                f"{identity.auth_provider}: no refresh token stored; "
                "re-link the identity instead.",
            )
        backend = self._backend(identity.auth_provider)
        identity, token = await self._refresh(store, backend, identity)
        session = await self._session()
        if session:
            await cache_credential(
                session, identity.auth_provider, token.credential()
            )
        return JSONResponse(store.masked(identity))

    async def delete(self):
        user_id = self._user_id()
        store = self._store()
        identity, is_owner = await self._authorized_identity(store, user_id, "identity:delete")
        identity_id = self.request.match_info["identity_id"]
        provider = identity.auth_provider
        await store.delete(user_id if is_owner else identity.user_id, identity_id)
        # The cache belongs to the session user: a superuser deleting someone
        # else's identity must not drop their own cached credential.
        if is_owner and (session := await self._session()):
            await invalidate_cached(session, provider)
        return JSONResponse(
            {"message": f"Identity {identity_id} deleted.", "provider": provider}
        )


@first_party_only()
@user_session()
class IdentityCredentialHandler(BaseIdentityView):
    """
    /api/v1/user/identities/{provider}/credential
    GET: serve the decrypted credential for a provider, auto-refreshing
    when it is expired/expiring. Session Vault caching avoids the
    database round-trip on repeated calls.

    An OAuth2 client's access token needs the ``identity:credential`` scope.
    The provider's refresh token is never returned: renewal happens here.
    """

    def _authorize_bearer(self, user_id: Any) -> None:
        """Check the claims of the bearer token, if the request carries one.

        Args:
            user_id: The session user whose credential is about to be served.

        Raises:
            web.HTTPUnauthorized: The token belongs to another user than the
                session, or a presented ``Authorization`` header was not
                resolved by any authentication middleware (fail closed).
            web.HTTPForbidden: An OAuth2 client's token lacks the
                ``identity:credential`` scope.
        """
        # published by the auth middleware once the token has been validated
        claims = self.request.get("userdata")
        if not claims:
            if hdrs.AUTHORIZATION in self.request.headers and not self.request.get(AUTH_MECHANISM_KEY):
                _json_error(401, "The bearer token could not be verified.")
            return  # cookie session or API key: no token claims to check
        token_user = claims.get("user_id")
        if token_user is not None and str(token_user) != str(user_id):
            logger.warning(
                "Identity: token user %s does not match session user %s; credential refused.", token_user, user_id
            )
            _json_error(401, "The token does not belong to the session user.")
        # only OAuth2 client tokens carry client_id; login tokens are first-party
        if claims.get("client_id"):
            scope = claims.get("scope") or ()
            granted = scope.split() if isinstance(scope, str) else scope
            if IDENTITY_CREDENTIAL_SCOPE not in granted:
                _json_error(403, f"insufficient_scope: {IDENTITY_CREDENTIAL_SCOPE} is required.")

    @staticmethod
    def _response(credential: dict) -> web.Response:
        """The credential as served to clients: without the refresh token."""
        return JSONResponse({key: value for key, value in credential.items() if key != "refresh_token"})

    async def get(self):
        user_id = self._user_id()
        self._authorize_bearer(user_id)
        provider = self.request.match_info.get("provider")
        session = await self._session()
        # 1) session-vault cache
        if session:
            cached = await cached_credential(session, provider)
            if cached:
                token = TokenResponse.from_credential(cached)
                if not token.is_expiring(leeway=IDENTITY_REFRESH_LEEWAY):
                    return self._response(cached)
        # 2) database (source of truth)
        store = self._store()
        identity = await store.get_by_provider(user_id, provider)
        if not identity:
            _json_error(404, f"No linked identity for provider: {provider}")
        token = self._decrypt(store, identity)
        # 3) auto-refresh when expiring
        if token.is_expiring(leeway=IDENTITY_REFRESH_LEEWAY):
            if not token.refresh_token:
                _json_error(
                    409,
                    f"{provider}: credential expired and no refresh token "
                    "stored; re-link the identity.",
                )
            backend = self._backend(provider)
            identity, token = await self._refresh(
                store, backend, identity, leeway=IDENTITY_REFRESH_LEEWAY
            )
        credential = token.credential()
        if session:
            await cache_credential(session, provider, credential)
        return self._response(credential)


@first_party_only()
@user_session()
class IdentityLinkHandler(BaseIdentityView):
    """
    /api/v1/user/identities/link/{provider}
    GET: start the identity-link authorization flow (302 to provider).

    Refused to OAuth2 clients: linking binds an external account to the user.
    """

    async def get(self):
        user_id = self._user_id()
        provider = self.request.match_info.get("provider")
        backend = self._backend(provider)
        finish_redirect = self.request.query.get(
            "redirect_uri", "/api/v1/user/identities/manage"
        )
        # ensure crypto is configured before sending the user away:
        try:
            IdentityCipher()
        except ConfigError as err:
            _json_error(501, str(err))
        return await backend.authorize_identity(
            self.request, user_id, finish_redirect
        )


@first_party_only()
@user_session()
class IdentitiesManageView(BaseIdentityView):
    """
    /api/v1/user/identities/manage
    GET: HTML page for managing the identities vault.
    """

    async def get(self):
        user_id = self._user_id()
        auth = self._auth()
        providers = [
            {
                "service": backend._service_name,
                "description": getattr(backend, "_description", ""),
            }
            for backend in auth.external_backends()
        ]
        store = self._store()
        identities = await store.list_for_user(user_id)
        parser = getattr(auth, "_parser", None)
        if not parser:
            _json_error(500, "Template parser not configured.")
        return await parser.view(
            "identity/manage.html",
            params={
                "providers": providers,
                "identities": identities,
                "generated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
