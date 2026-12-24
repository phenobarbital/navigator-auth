"""AzureAuth.

Description: Backend Authentication/Authorization using Microsoft authentication.
"""

import asyncio
import base64
import time
from datetime import datetime, timezone
from typing import Optional
import orjson
import jwt
from aiohttp import web
import msal
import redis.asyncio as aioredis
from msal.authority import AuthorityBuilder, AZURE_PUBLIC
from navconfig.logging import logging
from navigator_session import get_session
from ..exceptions import AuthException, UserNotFound, InvalidAuth
from ..identity.types import TokenResponse, mask_value
from ..conf import (
    AZURE_ADFS_CLIENT_ID,
    AZURE_ADFS_CLIENT_SECRET,
    AZURE_ADFS_DOMAIN,
    AZURE_ADFS_TENANT_ID,
    AZURE_SESSION_TIMEOUT,
    AZURE_FLOW_TTL,
    AZURE_LOGIN_PROMPT,
    AZURE_MAPPING,
    AZURE_TRUSTED_APPIDS,
)
from ..libs.json import json_encoder, json_decoder
from ..responses import JSONResponse
from .external import ExternalAuth

#: FEAT-096 TASK-049 — access-token audiences Azure/Graph issues that this
#: client may legitimately present (our own client id, or a Graph-audience
#: token whose `appid`/`azp` is still ours — see `_verify_access_token`).
_AZURE_GRAPH_AUDIENCES = frozenset(
    {
        AZURE_ADFS_CLIENT_ID,
        "https://graph.microsoft.com",
        "00000003-0000-0000-c000-000000000000",
    }
)
#: Application ids whose access tokens we accept: our own client id plus
#: any trusted caller declared through `AZURE_TRUSTED_APPIDS` (e.g. the
#: Teams bridge app presenting Graph tokens on behalf of users).
_AZURE_TRUSTED_APPIDS = frozenset({AZURE_ADFS_CLIENT_ID, *AZURE_TRUSTED_APPIDS})


logging.getLogger("msal").setLevel(logging.INFO)


def decode_part(raw, encoding="utf-8"):
    """decode_part.
    Decode a part of the JWT.
    JWT is encoded by padding-less base64url,
    based on `JWS specs <https://tools.ietf.org/html/rfc7515#appendix-C>`_.
    Args:
        raw (str): Data to be encoded-
        encoding (str, optional): If you are going to decode the first 2 parts of a JWT
        i.e. the header or the payload, the default value "utf-8" would work fine.
        If you are going to decode the last part i.e. the signature part,
        it is a binary string so you should use `None` as encoding here.

    Returns:
        str: part string decoded.
    """
    raw += "=" * (-len(raw) % 4)  # https://stackoverflow.com/a/32517907/728675
    raw = str(raw)
    output = base64.urlsafe_b64decode(raw)
    if encoding:
        output = output.decode(encoding)
    return output


#: MSAL adds these itself (application.py:832-851); they must never appear in
#: a scopes list we send back to Entra.
MSAL_RESERVED_SCOPES = frozenset({"openid", "profile", "offline_access"})


class AzureAuth(ExternalAuth):
    """AzureAuth.

    Authentication Backend for Microsoft Online Services.
    """

    user_attribute: str = "username"
    # username_attribute: str = "userPrincipalName"
    username_attribute: str = "username"
    userid_attribute: str = "id"
    pwd_atrribute: str = "password"
    _service_name: str = "azure"
    _description: str = "Microsoft Azure Authentication"

    def __init__(
        self,
        user_attribute: str = None,
        userid_attribute: str = None,
        password_attribute: str = None,
        **kwargs,
    ):
        super().__init__(user_attribute, userid_attribute, password_attribute, **kwargs)
        self.user_mapping = AZURE_MAPPING

    def configure(self, app):
        super(AzureAuth, self).configure(app)
        # TODO: build the callback URL and append to routes
        self.base_url: str = f"https://login.microsoftonline.com/{AZURE_ADFS_TENANT_ID}"
        self.authorize_uri = f"https://login.microsoftonline.com/{AZURE_ADFS_TENANT_ID}/oauth2/v2.0/authorize"  # noqa
        self.userinfo_uri = "https://graph.microsoft.com/v1.0/me"
        # issuer:
        self._issuer = f"https://login.microsoftonline.com/{AZURE_ADFS_TENANT_ID}"
        self._token_uri = f"https://login.microsoftonline.com/{AZURE_ADFS_TENANT_ID}/oauth2/v2.0/token"  # noqa
        self.authority = AuthorityBuilder(AZURE_PUBLIC, "contoso.onmicrosoft.com")
        self.users_info = "https://graph.microsoft.com/v1.0/users"

    async def on_startup(self, app: web.Application):
        """Used to initialize Backend requirements."""
        ## redis connection pool is created by ExternalAuth.on_startup
        await super(AzureAuth, self).on_startup(app)

    def get_msal_app(self, token_cache: msal.SerializableTokenCache = None):
        authority = self._issuer if self._issuer else self.authority
        return msal.ConfidentialClientApplication(
            AZURE_ADFS_CLIENT_ID,
            authority=authority,
            client_credential=AZURE_ADFS_CLIENT_SECRET,
            validate_authority=True,
            token_cache=token_cache,
        )

    def get_msal_client(self, token_cache: msal.SerializableTokenCache = None):
        """Public-client app used by the user/password (ROPC) grant.

        Takes an optional ``token_cache`` so the ROPC login can capture the
        refresh token, mirroring ``get_msal_app``. The grant itself is
        unchanged.
        """
        authority = self._issuer if self._issuer else self.authority
        return msal.ClientApplication(
            AZURE_ADFS_CLIENT_ID,
            authority=authority,
            client_credential=AZURE_ADFS_CLIENT_SECRET,
            validate_authority=True,
            token_cache=token_cache,
        )

    async def authenticate(self, request: web.Request):
        """Authenticate, refresh or return the user credentials."""
        try:
            user, pwd = await self.get_payload(request)
        except Exception as err:
            user = None
            pwd = None
            logging.error(err)
        ## getting Finish Redirect URL
        self.get_finish_redirect_url(request)
        if user and pwd:
            Default_SCOPE = ["User.ReadBasic.All"]
            # will use User/Pass Authentication
            cache = msal.SerializableTokenCache()
            app = self.get_msal_client(token_cache=cache)
            # Firstly, check the cache to see if this end user has signed in before
            accounts = app.get_accounts(username=user)
            result = None
            if accounts:
                result = app.acquire_token_silent(Default_SCOPE, account=accounts[0])
            if not result:
                # No cached token for this account: acquire a fresh one from AAD.
                # Whatever the source — silent cache hit or user/password grant —
                # execution continues into the shared login body below.
                result = app.acquire_token_by_username_password(user, pwd, Default_SCOPE)
            client_info = {}
            if "client_info" in result:
                # It happens when client_info and profile are in request
                client_info = json_decoder(decode_part(result["client_info"]))
            try:
                if "access_token" in result:
                    grant = self._token_from_msal_result(result, cache, requested_scopes=Default_SCOPE)
                    # MSAL may answer from its own cache: never publish a
                    # grant that is already inside the refresh leeway
                    # (issue:3fd80396c685).
                    grant = await self.ensure_fresh_login_grant(grant)
                    access_token = grant.access_token
                    data = await self.get(
                        url=self.userinfo_uri,
                        token=access_token,
                        token_type="Bearer",
                    )
                    data = {**data, **client_info}
                    # FEAT-103 Module 3: account id from the VERIFIED profile.
                    grant.provider_user_id = self.get_identity_userid(data)
                    userdata, uid = self.build_user_info(
                        userdata=data,
                        token=access_token,
                        mapping=self.user_mapping,
                        id_token=grant.id_token,
                        refresh_token=grant.refresh_token,
                        expires_at=grant.expires_at,
                        issued_at=grant.issued_at,
                        provider_user_id=grant.provider_user_id,
                    )
                    # also, user information:
                    data = await self.validate_user_info(request, uid, userdata, access_token)
                    await self.capture_login_credential(request, grant)
                    # Redirect User to HOME
                    return self.home_redirect(request, token=data["token"], token_type=self.scheme)
                else:
                    if 65001 in result.get("error_codes", []):
                        # AAD requires user consent for U/P flow
                        print(
                            "Visit this to consent:",
                            app.get_authorization_request_url(Default_SCOPE),
                        )
                    else:
                        error = result.get("error")
                        desc = result.get("error_description")
                        correlation = result.get("correlation_id")
                        message = f"Azure {error}: {desc}, correlation id: {correlation}"
                        logging.exception(message)
                        raise web.HTTPForbidden(reason=message)
            except web.HTTPServiceUnavailable:
                raise
            except Exception as err:
                raise web.HTTPForbidden(reason=f"Azure: Invalid Response from Server {err}.")
        else:
            qs = self.queryparams(request)
            redirect = None
            if "redirect_uri" in qs:
                redirect = qs.pop("redirect_uri")
            # FEAT-095 TASK-041: never mutate self.redirect_uri — backends are
            # process-wide singletons, so the old in-place .format() baked the
            # first caller's domain into every later login (and raced once the
            # AS started driving this flow concurrently).  get_redirect_uri()
            # is a pure per-request computation.
            redirect_uri = self.get_redirect_uri(request)
            self.logger.notice(f"Redirect URL: {redirect_uri}")
            SCOPE = ["https://graph.microsoft.com/.default"]
            app = self.get_msal_app()
            try:
                flow = app.initiate_auth_code_flow(
                    scopes=SCOPE,
                    redirect_uri=redirect_uri,
                    domain_hint=AZURE_ADFS_DOMAIN,
                    max_age=AZURE_SESSION_TIMEOUT,
                    # None (the default) keeps silent SSO; `login` makes Entra
                    # re-authenticate and ISSUE a token instead of serving the
                    # one it cached (issue:3fd80396c685). Opt-in: it costs a
                    # credential prompt on every login.
                    prompt=AZURE_LOGIN_PROMPT,
                )
                async with aioredis.Redis(connection_pool=self._pool) as redis:
                    state = flow["state"]
                    flow["internal_redirect"] = redirect
                    flow["_nav_device_resume"] = qs.get("device_resume")
                    await redis.setex(f"azure_auth_{state}", AZURE_FLOW_TTL, json_encoder(flow))
                login_url = flow["auth_uri"]
                return self.redirect(login_url)
            except Exception as err:
                raise AuthException(f"Azure: Client doesn't have info for Authentication: {err}") from err

    async def auth_callback(self, request: web.Request):
        try:
            auth_response = dict(request.rel_url.query.items())
            state = None
            try:
                state = auth_response["state"]
            except (TypeError, KeyError, ValueError):
                return self.failed_redirect(request, error="MISSING_AUTH_NONCE", message="Missing Auth Nonce")
            flow = {}
            try:
                async with aioredis.Redis(connection_pool=self._pool) as redis:
                    result = await redis.get(f"azure_auth_{state}")
                    flow = orjson.loads(result)
            except Exception:
                return self.failed_redirect(
                    request, error="ERROR_RATE_LIMIT_EXCEEDED", message="Lost Authentication Flow, please try again."
                )
            cache = msal.SerializableTokenCache()
            app = self.get_msal_app(token_cache=cache)
            internal_redirect = flow.pop("internal_redirect", None)
            await self._bind_device_resume(request, flow)
            flow.pop("_nav_device_resume", None)
            try:
                result = app.acquire_token_by_auth_code_flow(auth_code_flow=flow, auth_response=auth_response)
                if "token_type" not in result:
                    if "error" in result:
                        error = result["error"]
                        desc = result["error_description"]
                        message = f"Azure {error}: {desc}"
                        logging.exception(message)
                        return self.failed_redirect(
                            request, error="AUTHENTICATION_ERROR", message="Failed to generate session token"
                        )
                    else:
                        logging.error(f"Azure: unexpected MSAL auth response (keys: {sorted(result)})")
                        return self.failed_redirect(
                            request,
                            error="AUTHENTICATION_ERROR",
                            message="Authentication failed.",
                        )
                grant = self._token_from_msal_result(
                    result,
                    cache,
                    requested_scopes=["https://graph.microsoft.com/.default"],
                )
                # A silent round-trip at Entra returns the token it already
                # issued for the surviving SSO session — refresh it before it
                # reaches the Graph call or the session (issue:3fd80396c685).
                grant = await self.ensure_fresh_login_grant(grant)
                token_type = grant.token_type
                access_token = grant.access_token
                client_info = {}
                if "client_info" in result:
                    # It happens when client_info and profile are in request
                    client_info = orjson.loads(decode_part(result["client_info"]))
                # getting user information:
                try:
                    data = await self.get(
                        url=self.userinfo_uri,
                        token=access_token,
                        token_type=token_type,
                    )
                    # build user information:
                    data = {**data, **client_info}
                    # FEAT-103 Module 3: the external account id comes from the
                    # VERIFIED Graph profile, never from a request parameter.
                    grant.provider_user_id = self.get_identity_userid(data)
                    userdata, uid = self.build_user_info(
                        userdata=data,
                        token=access_token,
                        mapping=self.user_mapping,
                        id_token=grant.id_token,
                        refresh_token=grant.refresh_token,
                        expires_at=grant.expires_at,
                        issued_at=grant.issued_at,
                        provider_user_id=grant.provider_user_id,
                    )
                    data = await self.validate_user_info(request, uid, userdata, access_token)
                    # Vault the full grant AFTER the session exists — the
                    # ciphered write keys on the local user_id.
                    await self.capture_login_credential(request, grant)
                except web.HTTPServiceUnavailable:
                    raise
                except Exception as err:
                    logging.exception(f"Azure: Error getting User information: {err}")
                    return self.failed_redirect(
                        request,
                        error="ERROR_USER_NOT_FOUND",
                        message="Error getting user information.",
                    )
                # Redirect User to HOME
                try:
                    token = data["token"]
                except (KeyError, TypeError):
                    token = None
                device_resume = await self._finish_device_resume(request, flow)
                if device_resume is not None:
                    return device_resume
                return self.home_redirect(request, token=token, token_type=token_type, uri=internal_redirect)
            except web.HTTPServiceUnavailable:
                raise
            except Exception as err:
                logging.exception(f"Azure: invalid user information: {err}")
                return self.failed_redirect(
                    request,
                    error="ERROR_INVALID_REQUEST",
                    message="Invalid user information.",
                )
        except web.HTTPException:
            raise
        except web.HTTPServiceUnavailable:
            raise
        except Exception as err:
            logging.exception(f"Azure: authentication callback failed: {err}")
            return self.failed_redirect(request, error="ERROR_UNKNOWN", message="Authentication failed.")

    ### Identity-link flow (MSAL-based)
    def identity_scopes(self) -> list:
        from ..conf import AZURE_IDENTITY_SCOPES

        # MSAL adds openid/profile/offline_access reserved scopes itself
        return AZURE_IDENTITY_SCOPES

    def get_identity_userid(self, userinfo: dict):
        value = userinfo.get("id", userinfo.get("userPrincipalName"))
        return str(value) if value is not None else None

    @staticmethod
    def _refresh_token_from_cache(
        cache: msal.SerializableTokenCache,
    ) -> Optional[str]:
        """Read a refresh token out of an MSAL token cache.

        Verified against msal 1.38.0: the ``authorization_code`` and
        ``refresh_token`` grants DO return ``refresh_token`` in the result dict
        (``_clean_up`` strips only ``refresh_in`` and ``_``-prefixed keys,
        ``application.py:155-166``). Only ``acquire_token_silent`` hides it.
        This helper is therefore a FALLBACK for results that omit it, not the
        primary source — see ``_token_from_msal_result``.
        """
        try:
            tokens = cache.find(msal.TokenCache.CredentialType.REFRESH_TOKEN)
            for entry in tokens:
                secret = entry.get("secret")
                if secret:
                    return secret
        except Exception:  # pylint: disable=W0703
            pass
        return None

    @staticmethod
    def _token_from_msal_result(
        result: dict,
        cache: msal.SerializableTokenCache,
        requested_scopes: Optional[list] = None,
    ) -> TokenResponse:
        """Normalize an MSAL result dict into a ``TokenResponse``.

        Args:
            result: Raw MSAL result from any grant.
            cache: The cache the MSAL app was built with; used only as a
                refresh-token fallback.
            requested_scopes: Scopes this grant actually asked for, used when
                the result omits ``scope``. MSAL-reserved scopes
                (``openid``/``profile``/``offline_access``) are dropped — MSAL
                adds them itself and Entra rejects them in a scopes list.

        Raises:
            AuthException: when the result carries an error or no access token.
        """
        if "error" in result or "access_token" not in result:
            error = result.get("error", "unknown_error")
            desc = result.get("error_description", "")
            raise AuthException(f"azure: {error}: {desc}")
        scope = result.get("scope")
        scopes = scope.split() if isinstance(scope, str) else list(scope or [])
        if not scopes and requested_scopes:
            scopes = [s for s in requested_scopes if s not in MSAL_RESERVED_SCOPES]
        return TokenResponse(
            access_token=result["access_token"],
            token_type=result.get("token_type", "Bearer"),
            # msal 1.38.0 returns refresh_token on the authorization_code and
            # refresh_token grants; the cache is only a fallback (see
            # _refresh_token_from_cache).
            refresh_token=(result.get("refresh_token") or AzureAuth._refresh_token_from_cache(cache)),
            id_token=result.get("id_token"),
            expires_in=result.get("expires_in"),
            scopes=scopes,
            raw={k: v for k, v in result.items() if k != "refresh_token"},
        )

    async def authorize_identity(self, request: web.Request, user_id, finish_redirect: str):
        from ..conf import IDENTITY_LINK_TTL

        redirect_uri = self.get_redirect_uri(request)
        app = self.get_msal_app()
        flow = app.initiate_auth_code_flow(
            scopes=self.identity_scopes(),
            redirect_uri=redirect_uri,
        )
        # MSAL generates its own state: use it as the link-flow key.
        payload = {
            "user_id": user_id,
            "provider": self._service_name,
            "flow": "identity_link",
            "finish_redirect": finish_redirect,
            "redirect_uri": redirect_uri,
            "extra": {"msal_flow": flow},
        }
        await self._flow_store.start_link(flow["state"], payload, ttl=IDENTITY_LINK_TTL)
        return self.redirect(flow["auth_uri"])

    async def exchange_code_for_tokens(self, request: web.Request, flow: dict) -> TokenResponse:
        auth_response = dict(request.rel_url.query.items())
        cache = msal.SerializableTokenCache()
        app = self.get_msal_app(token_cache=cache)
        result = app.acquire_token_by_auth_code_flow(
            auth_code_flow=flow["extra"]["msal_flow"],
            auth_response=auth_response,
        )
        return self._token_from_msal_result(result, cache)

    async def refresh_identity_tokens(self, refresh_token: str) -> TokenResponse:
        cache = msal.SerializableTokenCache()
        scopes = self.identity_scopes()

        def _refresh() -> dict:
            # Building the app fetches tenant metadata and the grant is an
            # HTTP call: both are blocking, so neither runs on the event loop.
            app = self.get_msal_app(token_cache=cache)
            return app.acquire_token_by_refresh_token(refresh_token, scopes=scopes)

        result = await asyncio.to_thread(_refresh)
        token = self._token_from_msal_result(result, cache)
        if not token.refresh_token:
            token.refresh_token = refresh_token
        return token

    @staticmethod
    def _explicit_permissions(scopes: Optional[list]) -> set:
        """Explicitly granted permission names, normalized for comparison.

        Drops MSAL-reserved scopes and ``.default`` selectors (a request
        selector, never a granted permission) and strips any resource prefix
        (``https://graph.microsoft.com/Mail.Read`` -> ``mail.read``).
        """
        names = set()
        for scope in scopes or []:
            name = scope.rsplit("/", 1)[-1].lower()
            if name in MSAL_RESERVED_SCOPES or name == ".default":
                continue
            names.add(name)
        return names

    @staticmethod
    def _refresh_request_scopes(scopes: Optional[list]) -> list:
        """Scopes to send when refreshing a stored grant.

        A grant obtained with a ``<resource>/.default`` selector (the
        interactive login) is recorded by Entra as that selector PLUS every
        permission it expanded to. Entra rejects a request that combines
        ``.default`` with resource-specific scopes (``AADSTS70011``), so such a
        grant is refreshed with the selector alone — exactly what the login
        asked for, and it still yields every consented permission. Any other
        grant is refreshed with its own scopes. MSAL-reserved scopes are
        dropped either way: MSAL adds them itself.

        Args:
            scopes: The scopes recorded on the stored grant.

        Returns:
            The scopes list for ``acquire_token_by_refresh_token``; empty when
            the grant records nothing usable.
        """
        requested = [s for s in (scopes or []) if s not in MSAL_RESERVED_SCOPES]
        selectors = [s for s in requested if s.rsplit("/", 1)[-1] == ".default"]
        if selectors:
            return list(dict.fromkeys(selectors))
        return requested

    async def refresh_provider_tokens(self, token: TokenResponse) -> Optional[TokenResponse]:
        """Refresh an Azure LOGIN grant without downgrading its scopes.

        ``refresh_identity_tokens`` asks for ``AZURE_IDENTITY_SCOPES`` (default
        ``User.Read``), which is correct for an identity LINK and wrong for a
        login grant that may hold more. This override requests the stored
        grant's own scopes (see ``_refresh_request_scopes``: a ``.default``
        grant is re-requested through its selector alone).

        Returns:
            The rotated credential, or ``None`` when the refresh fails or comes
            back with an explicitly REDUCED permission set (which must not
            replace the session credential).
        """
        if not token.refresh_token:
            return None
        requested = self._refresh_request_scopes(token.scopes)
        if not requested:
            self.logger.warning(
                "azure: stored grant records no scopes; falling back to " "identity scopes for the refresh."
            )
            requested = self.identity_scopes()
        cache = msal.SerializableTokenCache()
        app = self.get_msal_app(token_cache=cache)
        # MSAL is synchronous and performs network I/O: keep it off the loop.
        result = await asyncio.to_thread(
            app.acquire_token_by_refresh_token,
            token.refresh_token,
            scopes=requested,
        )
        refreshed = self._token_from_msal_result(result, cache, requested_scopes=requested)
        if not refreshed.refresh_token:
            # Entra did not rotate: keep using the current one.
            refreshed.refresh_token = token.refresh_token
        held = self._explicit_permissions(token.scopes)
        granted = self._explicit_permissions(refreshed.scopes)
        if held and not held <= granted:
            self.logger.warning(
                "azure: refresh returned a reduced permission grant "
                f"(missing: {sorted(held - granted)}); not publishing it."
            )
            return None
        return refreshed

    async def logout(self, request):
        pass

    async def finish_logout(self, request):
        pass

    def get_auth(self, request):
        token = None
        try:
            if "Authorization" in request.headers:
                try:
                    token_type, token = request.headers.get("Authorization").strip().split(" ", 1)
                except ValueError as ex:
                    raise AuthException("Invalid authorization Header", status=400) from ex
            else:
                qs = {key: val for (key, val) in request.rel_url.query.items()}
                token_type = "Bearer"
                token = qs.get("token", None)
        except Exception as err:  # pylint: disable=W0703
            self.logger.exception(f"Azure: Error getting payload: {err}")
            return None
        return [token, token_type]

    # ------------------------------------------------------------------
    # FEAT-096 TASK-049: verify_external_token — the audience-bound
    # verifier used by the token-exchange login flow
    # (backends/exchange.py). Also closes the pre-existing gap in
    # check_credentials below: any Graph token from any application used
    # to be accepted.
    # ------------------------------------------------------------------

    def _accepted_id_token_issuers(self, tid: Optional[str] = None) -> tuple[list, str]:
        """Accepted `iss` values + tenant id to use for JWKS resolution.

        AZURE_ADFS_TENANT_ID may be a real tenant GUID, or the multi-tenant
        aliases `common`/`organizations`/`consumers` — in the latter case
        the accepted issuer is built from the token's own `tid` claim.
        """
        tenant = AZURE_ADFS_TENANT_ID
        if tenant in ("common", "organizations", "consumers") and tid:
            tenant = tid
        issuers = [
            f"https://login.microsoftonline.com/{tenant}/v2.0",
            f"https://sts.windows.net/{tenant}/",
        ]
        return issuers, tenant

    async def _verify_id_token(self, id_token: str) -> dict:
        """Verify an Azure OIDC id_token: signature, `aud`, `iss`, `exp`."""
        try:
            unverified = jwt.decode(id_token, options={"verify_signature": False})
        except jwt.PyJWTError as err:
            raise InvalidAuth("bad_signature") from err
        issuers, tenant = self._accepted_id_token_issuers(unverified.get("tid"))
        return await self._verify_jwt(
            id_token,
            audience=AZURE_ADFS_CLIENT_ID,
            issuer=issuers,
            tenant_id=tenant,
        )

    async def _verify_access_token(self, access_token: str) -> dict:
        """Best-effort verification for an access-token-only client.

        Azure access tokens minted for Graph are not meant to be validated
        by third parties (the signing key set may differ from the one
        published for id_tokens). This path requires `aud` to be one of
        the Graph-ish audiences *and* `appid`/`azp` to be this
        application's client id or one of the trusted application ids
        declared in `AZURE_TRUSTED_APPIDS`; a subsequent signature-verification
        failure is tolerated (logged at warning) as long as those checks
        passed — the Graph `/me` call the caller makes right after this
        acts as the liveness check.
        """
        try:
            unverified = jwt.decode(access_token, options={"verify_signature": False})
        except jwt.PyJWTError as err:
            raise InvalidAuth("bad_signature") from err
        aud = unverified.get("aud")
        appid = unverified.get("appid") or unverified.get("azp")
        if aud not in _AZURE_GRAPH_AUDIENCES:
            self.logger.warning(f"azure: access-token wrong audience aud={aud!r}")
            raise InvalidAuth("wrong_audience")
        if appid not in _AZURE_TRUSTED_APPIDS:
            self.logger.warning(f"azure: access-token appid/azp not trusted appid={appid!r}")
            raise InvalidAuth("wrong_audience")
        exp = unverified.get("exp")
        if exp is not None and exp < time.time():
            raise InvalidAuth("expired")
        issuers, tenant = self._accepted_id_token_issuers(unverified.get("tid"))
        try:
            await self._verify_jwt(
                access_token,
                audience=list(_AZURE_GRAPH_AUDIENCES),
                issuer=issuers,
                tenant_id=tenant,
            )
        except InvalidAuth as err:
            self.logger.warning(
                f"azure: access-token signature not independently verifiable "
                f"(weaker path, appid/aud already matched): {err}"
            )
        return unverified

    async def verify_external_token(
        self,
        token: str,
        token_type: str = "Bearer",
        id_token: Optional[str] = None,
    ) -> tuple[dict, TokenResponse]:
        """Verify a bearer token was minted for THIS Azure AD application.

        Prefers `id_token` (fully signature/aud/iss verified via JWKS);
        falls back to the weaker access-token-only path
        (`_verify_access_token`) otherwise. Either way, the profile is
        fetched from Graph `/me` with `token` (mirrors `auth_callback`).
        """
        if id_token:
            claims = await self._verify_id_token(id_token)
        else:
            claims = await self._verify_access_token(token)
        provider_user_id = claims.get("oid") or claims.get("sub")
        provider_user_id = str(provider_user_id) if provider_user_id is not None else None
        expires_at = None
        exp = claims.get("exp")
        if exp is not None:
            expires_at = datetime.fromtimestamp(exp, tz=timezone.utc)
        scope = claims.get("scp")
        scopes = scope.split() if isinstance(scope, str) else list(scope or [])
        try:
            userinfo = await self.get(url=self.userinfo_uri, token=token, token_type=token_type)
        except Exception as err:
            self.logger.warning(f"azure: Graph /me failed during token exchange: {err}")
            raise InvalidAuth("expired") from err
        if not provider_user_id:
            provider_user_id = self.get_identity_userid(userinfo)
        normalized = TokenResponse(
            access_token=token,
            token_type=token_type,
            id_token=id_token,
            expires_at=expires_at,
            provider_user_id=provider_user_id,
            scopes=scopes,
        )
        return userinfo, normalized

    async def check_credentials(self, request):
        """Authentication and create a session."""
        token, token_type = self.get_auth(request)
        try:
            data, _normalized = await self.verify_external_token(token, token_type=token_type)
            if not data:
                return self.auth_error(
                    reason={"message": "Access Denied", "error": "No user information available"}, status=403
                )
        except InvalidAuth as err:
            self.logger.warning(f"Azure: check_credentials rejected: {err}")
            # NOTE: `auth_error` has a pre-existing bug where a dict `reason`
            # with the default json content_type raises KeyError (it never
            # populates `args["reason"]` on that branch); use a plain string
            # here to sidestep it without touching backends/abstract.py.
            return self.auth_error(reason="Invalid or foreign token", status=401)
        except Exception as err:
            self.logger.exception(f"Azure: Error getting User information: {err}")
            return self.auth_error(
                reason={"message": "Access Denied", "error": f"Error getting User Information: {err}"}, status=403
            )
        # Creating User Session:
        try:
            userdata, uid = self.build_user_info(userdata=data, token=token, mapping=self.user_mapping)
        except ValueError as err:
            return self.auth_error(
                reason={"message": "Access Denied", "error": f"Invalid User Information: {err}"}, status=401
            )
        try:
            data = await self.validate_user_info(request, uid, userdata, token)
        except UserNotFound:
            return self.auth_error(reason={"message": "Access Denied", "error": f"User not Found: {uid}"}, status=401)
        # if redirect, then redirect to page, else, returns session:
        qs = {key: val for (key, val) in request.rel_url.query.items()}
        try:
            acc_token = data["token"]
        except (KeyError, TypeError):
            acc_token = None
        redirect = qs.pop("redirect", None)
        if not redirect:
            redirect = request.headers.get("redirect", None)
        if redirect is not None:
            # passing QS transparently to backend:
            return self.home_redirect(request, token=acc_token, token_type=token_type, uri=redirect, queryparams=qs)
        else:
            # return session information:
            try:
                session = await get_session(request)
                if not session:
                    # Empty Session
                    session = {}
                # FEAT-103 Module 6: never return the provider's tokens in the response
                # body. `auth_token` is the provider ACCESS token (build_user_info) and
                # `id_token` is the provider's OIDC token; both are secrets to the caller.
                # The session keeps them (get_live_provider_token reads them) — this only
                # redacts the HTTP body. `data["refresh_token"]` is NAVIGATOR's own refresh
                # token (the caller's own credential) and is deliberately left as is.
                sessioninfo = {**data, **userdata}
                for key in ("auth_token", "id_token"):
                    if key in sessioninfo:
                        sessioninfo[key] = mask_value(sessioninfo[key])
                return JSONResponse(sessioninfo, status=200)
            except RuntimeError as err:
                response = {"message": "Session Error", "error": str(err)}
                return JSONResponse(response, status=402)
