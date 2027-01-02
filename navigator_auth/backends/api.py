"""Token Auth Backend.

Navigator Authentication using an API Token.
description: Single API Token Authentication
"""

import asyncio
import base64
import binascii
import hmac
import re
from aiohttp import hdrs
from collections.abc import Callable, Awaitable
from types import SimpleNamespace
from typing import Any, Optional
from uuid import UUID
import orjson
from aiohttp import web
from navigator_session import get_session
from ..authorizations._client_ip import get_client_ip, parse_proxies
from ..libs.apikey_jwt import decode_apikey_jwt, is_apikey_jwt
from ..libs.cipher import Cipher
from ..libs.json import json_encoder
from ..exclusions import route_marked
from ..libs.sanitize import header_safe
from ..exceptions import AuthException, InvalidAuth, FailedAuth, AuthExpired, UserNotFound
from ..conf import (
    ALLOWED_IP_TRUSTED_PROXIES,
    AUTH_API_KEY_IDENTITY_KEY,
    AUTH_MECHANISM_APIKEY,
    AUTH_MECHANISM_ENTRA,
    AUTH_MECHANISM_KEY,
    AUTH_USERID_ATTRIBUTE,
    AUTH_SESSION_OBJECT,
)
from ..libs.hmac_keys import _independent_secret

# Authenticated Entity
from ..identities import AuthUser
from .abstract import BaseAuthBackend, user_is_active

#: FEAT-095 TASK-044 — request key marking a bearer (resource-server) request.
#: The auth middleware reads it to decide whether a 401 should carry the
#: RFC 9728 ``WWW-Authenticate: Bearer resource_metadata=...`` challenge, so
#: session/cookie 401s are not given a bearer challenge they cannot act on.
BEARER_CHALLENGE_KEY: str = "_oauth2_bearer_challenge"


#: Request key with what is known about the presented key: user_id, device_id, name. Read by the usage record.
_APIKEY_ROW: str = "_apikey_row"

#: FEAT-144: set only by ``AuthHandler.resource_middleware`` once a resource credential succeeded.
RESOURCE_AUTH_DONE: str = "_navauth_resource_auth_done"


class _ResourceIdentity(dict):
    """The verified identity of a resource credential, shaped like a session."""

    def __init__(self, userdata: dict, user: Any) -> None:
        super().__init__(userdata)
        self._user = user

    def decode(self, key: str) -> Any:
        """Return the verified user, or a stored value."""
        return self._user if key == "user" else self[key]


def resource_identity(request: web.Request) -> Optional[dict]:
    """Return the request-scoped identity of an API-key or Entra credential, else None.

    Such a credential has no session, so no check may read one for it, even beside a cookie.
    """
    mechanisms = (AUTH_MECHANISM_APIKEY, AUTH_MECHANISM_ENTRA)
    if request.get(RESOURCE_AUTH_DONE) is True and request.get(AUTH_MECHANISM_KEY) in mechanisms:
        return _ResourceIdentity(request["userdata"], request.user)
    return None


async def identity_or_session(
    request: web.Request, *, reader: Optional[Callable[..., Awaitable[Any]]] = None, **session_kwargs: Any
) -> Any:
    """Return the resource identity of the request, else its session.

    An API-key or Entra credential has no session, so its identity always wins, even beside a cookie.

    Args:
        request: The current request.
        reader: Session reader of the calling module; ``get_session`` when omitted.
        **session_kwargs: Passed to the reader when there is no resource identity.
    """
    identity = resource_identity(request)
    if identity is not None:
        return identity
    return await (reader or get_session)(request, **session_kwargs)


def _coded(err: AuthException, code: str) -> AuthException:
    """Attach a machine-readable code to an exception instance."""
    err.code = code
    return err


class APIKeyUser(AuthUser):
    token: str
    api_key: str


class APIKeyAuth(BaseAuthBackend):
    """API Token Authentication Handler."""

    _pool = None
    _ident: AuthUser = APIKeyUser
    _description: str = "API Key authentication"
    # APIKey delivers its credential via the ``apikey`` query param.
    BACKEND_QUERY_PARAMS: frozenset = frozenset({"apikey"})
    #: Built on first use when no PDP provides one.
    _auditlog: Any = None
    _proxies: Optional[set] = None
    #: Reverse-DNS lookups still holding an executor thread.
    _lookups: set
    _max_lookups: int = 4

    async def on_startup(self, app: web.Application):
        """Used to initialize Backend requirements."""
        self.cipher = Cipher(_independent_secret("AUTH_DEVICE_API_KEY"), type="AES")
        self._lookups = set()
        # Built here: its constructor blocks on a host name lookup, too slow for a request.
        try:
            # Local import: abac imports the handlers' stack, which imports the backends.
            from ..abac.audit import AuditLog

            self._auditlog = AuditLog()
        except Exception as err:  # pylint: disable=W0703  # a PDP may still provide one
            self.logger.warning(f"API Key Auth: audit log unavailable: {type(err).__name__}")

    async def on_cleanup(self, app: web.Application):
        """Used to cleanup and shutdown any db connection."""

    @staticmethod
    def _basic_password(header: str) -> str | None:
        """Extract a Basic password, returning None for malformed input."""
        words = header.split(None, 1)
        if len(words) != 2 or words[0].lower() != "basic":
            return None
        try:
            decoded = base64.b64decode(words[1].strip(), validate=True).decode("utf-8")
        except (binascii.Error, ValueError):
            return None
        _, separator, password = decoded.partition(":")
        return password if separator else None

    @staticmethod
    def _explicit_key(request: web.Request) -> tuple[str | None, str | None]:
        """Select an API key from ``X-API-KEY``, ``?apikey=``, or a typed bearer, in that order."""
        if "X-API-KEY" in request.headers:
            return "header", request.headers.get("X-API-KEY")
        if "apikey" in request.rel_url.query:
            return "query", request.rel_url.query["apikey"]
        authorization = request.headers.getall(hdrs.AUTHORIZATION, [])
        if len(authorization) == 1:
            words = authorization[0].split(None, 1)
            if len(words) == 2 and words[0].lower() == "bearer" and is_apikey_jwt(words[1].strip()):
                return "bearer", words[1].strip()
        return None, None

    def resource_key(self, request: web.Request, *, basic: bool) -> tuple[str | None, str | None]:
        """Return the resource key and its header, query, bearer or Basic transport as (transport, key).

        Raises:
            web.HTTPUnauthorized: Duplicate headers, an empty explicit key, a repeated query key,
                or a malformed Basic credential on a Basic-key route.
        """
        refusal = self._refusal(401, "apikey_invalid", "API Key: Invalid Token")
        authorization = request.headers.getall(hdrs.AUTHORIZATION, [])
        header_keys = request.headers.getall("X-API-KEY", [])
        query_keys = request.rel_url.query.getall("apikey", [])
        if len(authorization) > 1 or len(header_keys) > 1 or len(query_keys) > 1:
            raise refusal
        if any(not key.strip() for key in (*header_keys, *query_keys)):
            raise refusal
        transport, key = self._explicit_key(request)
        if transport:
            return transport, key
        words = authorization[0].split(None, 1) if authorization else []
        if not basic or not words or words[0].lower() != "basic":
            return None, None
        password = self._basic_password(authorization[0])
        if not password:
            raise refusal
        return "basic", password

    async def get_payload(self, request):
        token = None
        mech = None
        try:
            transport, key = self._explicit_key(request)
            if transport:
                token = key
                mech = "api"
            elif "Authorization" in request.headers:
                # Bearer Token (jwt)
                try:
                    scheme, token = request.headers.get("Authorization").strip().split(" ", 1)
                    mech = "bearer"
                except ValueError as ex:
                    raise AuthException("Invalid authorization Header", status=400) from ex
                if scheme != self.scheme:
                    raise AuthException("Invalid Authorization Scheme", status=400)
                if ":" in token:
                    # is an Partner Token, not API
                    return [None, None]
            else:
                return [None, None]
        except Exception as err:  # pylint: disable=W0703
            self.logger.exception(f"API Key Auth: Error getting payload: {err}")
            self.logger.exception(f"API Key Auth: Error getting payload: {err}")
            # Return the (mech, token) pair shape even on error: callers do
            # `mech, token = await self.get_payload(request)`, so returning a
            # bare `None` raises "cannot unpack non-iterable NoneType object",
            # which surfaces as a misleading 500/"API Auth Error" instead of
            # cleanly deferring to the next auth backend.
            return [None, None]
        return [mech, token]

    async def reconnect(self):
        if not self.connection or not self.connection.is_connected():
            await self.connection.connection()

    async def get_token_info(self, request: web.Request, mech: str, token: str) -> dict:
        """Decode and validate a token; populate OAuth2 bearer claims.

        TASK-029: for bearer (JWT) tokens, copy scopes, client_id, token_type
        (aud) into the payload so downstream ABAC can gate on them.
        Also enforces per-request jti revocation via AccessTokenStorage.
        """
        payload = None
        if mech == "bearer":
            # FEAT-095 TASK-044: mark this as a bearer request so any 401 the
            # middleware raises from here on carries the resource_metadata
            # challenge — including the revoked-jti rejection below.  The
            # marker leaks nothing about *why* a token failed.
            try:
                request[BEARER_CHALLENGE_KEY] = True
            except TypeError:  # pragma: no cover — non-mapping request stub
                pass
            try:
                _, payload = self._idp.decode_token(token)
            except (FailedAuth, AuthExpired, InvalidAuth):
                raise

            if payload:
                # TASK-029: Propagate OAuth2 bearer claims into userinfo.
                scopes_str = payload.get("scope", "")
                payload["scopes"] = scopes_str.split() if scopes_str else []
                # client_id here is the public client_uid string (not the int PK).
                payload["client_id"] = payload.get("client_id", None)
                payload["token_type"] = payload.get("aud", "user")

                # TASK-029: Per-request jti revocation check.
                jti = payload.get("jti")
                if jti:
                    access_token_storage = getattr(
                        request.app.get("auth", None), "_access_token_storage", None
                    ) or request.app.get("oauth2_access_token_storage", None)
                    if access_token_storage:
                        if await access_token_storage.is_revoked(jti):
                            raise InvalidAuth("Token has been revoked", status=401)

        row = await self.check_token_info(request, payload)
        if mech == "bearer" and row and not payload.get("jti"):
            raise _coded(InvalidAuth("Device tokens are no longer accepted", status=401), "device_token_disabled")
        return False if mech == "bearer" else row

    @staticmethod
    def _refusal(status: int, code: str, message: str) -> web.HTTPException:
        """Build the JSON refusal of a presented credential."""
        errors = {401: web.HTTPUnauthorized, 403: web.HTTPForbidden, 503: web.HTTPServiceUnavailable}
        return errors.get(status, web.HTTPUnauthorized)(
            text=json_encoder({"reason": message, "code": code}),
            content_type="application/json",
            headers={"X-AUTH": message},
        )

    def _decode_key(self, token: str) -> Optional[dict]:
        """Decode an opaque key or verify a typed bearer JWT, returning claims or None."""
        if is_apikey_jwt(token):
            # A typed token is verified as a JWT or refused.
            return decode_apikey_jwt(token)
        try:
            payload = orjson.loads(self.cipher.decode(token))
            return {"user_id": int(payload["user_id"]), "device_id": str(UUID(str(payload["device_id"])))}
        except Exception:  # pylint: disable=W0703  # attacker-supplied text: any failure means "not a key"
            return None

    async def _load_key_row(self, request: web.Request, payload: dict, any_state: bool = False) -> Optional[dict]:
        """Return the row of a key, or None. Raises when the database cannot be read.

        Only a live row is returned, unless ``any_state`` also asks for revoked ones.
        """
        live = "" if any_state else " AND revoked = FALSE"
        sql = f"""
         SELECT user_id, name, device_id, api_key, jti, duration_days, expires_at,
                (expires_at <= now()) AS expired
         FROM auth.api_keys WHERE user_id = $1 AND device_id = $2{live}
        """
        async with await request.app["authdb"].acquire() as conn:
            row = await conn.fetch_one(sql, payload["user_id"], payload["device_id"])
        return dict(row) if row else None

    async def authorize(self, request: web.Request, *, token: Optional[str] = None) -> Optional[dict]:
        """Validate the API key of one request. Writes nothing to the session store.

        Args:
            request: The request that may present an API key.
            token: The key already selected for this request; read from the request when omitted.

        Returns:
            None when the request carries no API key; otherwise the userdata of the key owner.

        Raises:
            InvalidAuth: 401 ``apikey_invalid`` — undecodable, unknown or revoked key, or an
                API-key JWT presented in ``?apikey=``.
            AuthExpired: 401 ``apikey_expired``.
            FailedAuth: 403 ``user_disabled`` — user missing or not active.
            web.HTTPServiceUnavailable: the key or its user could not be read.
        """
        if token is None:
            mech, token = await self.get_payload(request)
            if mech != "api":
                return None
        if not token:
            return None
        payload = self._decode_key(token)
        if payload is None:
            raise _coded(InvalidAuth("API Key: Invalid Token", status=401), "apikey_invalid")
        request[_APIKEY_ROW] = {**payload, "name": None}
        if is_apikey_jwt(token) and self._explicit_key(request)[0] == "query":
            # A URL ends up in access logs: the query takes opaque keys only.
            raise _coded(InvalidAuth("API Key: Invalid Token", status=401), "apikey_invalid")
        try:
            row = await self._load_key_row(request, payload)
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"API Key Auth: key lookup failed: {type(err).__name__}")
            raise self._refusal(503, "unavailable", "Authentication temporarily unavailable") from err
        # Decrypting to a live row is not enough: the key must be the issued one, when the row stores it.
        stored = row.pop("api_key", None) if row else None
        stored_jti = row.pop("jti", None) if row else None
        if "jti" in payload:
            # A JWT must match the jti issued with the row.
            issued = bool(stored_jti) and hmac.compare_digest(stored_jti.encode(), payload["jti"].encode())
        else:
            issued = not stored or hmac.compare_digest(stored.encode(), token.encode())
        if row is None or not issued:
            raise _coded(InvalidAuth("API Key: Invalid Token", status=401), "apikey_invalid")
        request[_APIKEY_ROW]["name"] = row["name"]
        if row["expired"] or payload.get("expired"):
            raise _coded(AuthExpired("API Key expired", status=401), "apikey_expired")
        try:
            user = await self.validate_user(userid=row["user_id"])
        except UserNotFound:
            user = None
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"API Key Auth: user lookup failed: {type(err).__name__}")
            raise self._refusal(503, "unavailable", "Authentication temporarily unavailable") from err
        if not user or not user_is_active(user):
            raise _coded(FailedAuth("User account is disabled", status=403), "user_disabled")
        userdata = self.get_userdata(user)
        device_id = str(row["device_id"])
        userdata[AUTH_SESSION_OBJECT] = {
            **userdata[AUTH_SESSION_OBJECT],
            "user_id": row["user_id"],
            "device_id": device_id,
            "duration_days": row["duration_days"],
            "expires_at": row["expires_at"],
            "apikey_name": row["name"],
        }
        userdata[AUTH_USERID_ATTRIBUTE] = row["user_id"]
        userdata[self.session_key_property] = device_id
        userdata["auth_method"] = "apikey"
        request[AUTH_API_KEY_IDENTITY_KEY] = (int(row["user_id"]), str(row["device_id"]).lower())
        return userdata

    async def authenticate(self, request):
        """Login entry point: an API key is never exchanged for a session or a token (FEAT-138)."""
        try:
            mech, token = await self.get_payload(request)
        except Exception as err:
            raise AuthException(str(err), status=400) from err
        if not token or not mech:
            return None
        if mech == "api":
            raise _coded(InvalidAuth("API Keys cannot be used to log in", status=403), "apikey_login_disabled")
        await self.get_token_info(request, mech, token)  # raises for a device JWT
        return None  # any other bearer: the next backend may try it

    async def check_token_info(self, request, payload):
        if not payload:
            # An empty/absent payload is "no API key", not a malformed one.
            return False
        try:
            user_id = payload["user_id"]
            device_id = payload["device_id"]
        except KeyError:
            return False
            ##
        try:
            # A device JWT is refused whatever the state of its row, so revoked rows count too.
            payload = {"user_id": user_id, "device_id": device_id}
            return await self._load_key_row(request, payload, any_state=True) or False
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"API Key Auth: key lookup failed: {type(err).__name__}")
            return False

    async def check_credentials(self, request: web.Request):
        """Refuse a device JWT or an invalid bearer; decline (False) every other request."""
        mech, token = await self.get_payload(request)
        if not token or mech != "bearer":
            return False
        try:
            await self.get_token_info(request, mech, token)
        except AuthException:
            raise
        except Exception as err:
            raise AuthException(str(err), status=500) from err
        return False

    @web.middleware
    async def auth_middleware(
        self,
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        if request.get(RESOURCE_AUTH_DONE) is True:
            return await handler(request)
        request.user = None
        # avoid check system routes
        # avoid authorization backend on OPTION method:
        if request.method == hdrs.METH_OPTIONS:
            return await handler(request)
        transport, token = self._explicit_key(request)
        if token:
            # A key is judged even if an earlier backend authenticated: only open routes skip it.
            earlier = request.pop("authenticated", False)
            if not await self.verify_exceptions(request):
                return await self._apikey_request(request, handler, token, transport=transport)
            request["authenticated"] = earlier
        if await self.verify_exceptions(request):
            return await handler(request)
        try:
            if request.get("authenticated", False) is True:
                # already authenticated
                return await handler(request)
        except KeyError:
            pass
        try:
            await self.check_credentials(request)
        except web.HTTPError:
            raise
        except (FailedAuth, InvalidAuth) as err:
            if err.code == "device_token_disabled":
                raise self._refusal(401, err.code, err.message) from err
            raise self.Unauthorized(reason=f"API Key: {err.message!s}", exception=err) from err
        except AuthExpired as err:
            raise self.Unauthorized(reason=f"API Key Expired: {err.message!s}", exception=err) from err
        except AuthException as err:
            self.logger.error(f"Invalid authorization token: {err!r}")
            raise self.Unauthorized(reason=f"API Key: Invalid authorization Key: {err!r}", exception=err) from err
        except Exception as err:
            self.logger.exception(f"Error on API Key Middleware: {err}")
            raise self.auth_error(reason="API Auth Error", exception=err) from err
        return await handler(self.sanitize(request))

    async def _apikey_request(
        self,
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
        token: str,
        *,
        transport: str = "header",
    ) -> web.StreamResponse:
        """Serve one request that presents an API key: opt-in, authorization, request-scoped identity."""
        outcome, status, userdata = "invalid", 500, None
        try:
            if transport == "basic":
                allowed = route_marked(request, "__allow_basic_apikeys__")
            else:
                # A method-level mark counts on resource routes only: other routes keep their behaviour.
                resource_route = route_marked(request, "__allow_basic_apikeys__") or route_marked(
                    request, "__allow_entra_bearer__"
                )
                allowed = getattr(request.match_info.handler, "__allow_apikeys__", False) or (
                    resource_route and route_marked(request, "__allow_apikeys__")
                )
            if not allowed:
                outcome = "not_allowed"
                # Attribute the refusal to what the key claims; an open route decodes it in authorize().
                request[_APIKEY_ROW] = {"name": None, **(self._decode_key(token) or {})}
                raise self._refusal(403, "apikey_not_allowed", "API Key: not allowed on this resource")
            try:
                userdata = await self.authorize(request, token=token)
                user = await self.create_user(dict(userdata[AUTH_SESSION_OBJECT]))
            except AuthException as err:
                outcome = {"apikey_expired": "expired", "user_disabled": "user_disabled"}.get(err.code, "invalid")
                raise self._refusal(err.status, err.code or "apikey_invalid", err.message) from err
            outcome = "allowed"
            self._set_user_request(request, user, AUTH_MECHANISM_APIKEY)
            request["userdata"] = userdata
            request[self.session_key_property] = userdata[self.session_key_property]
            response = await handler(self.sanitize(request))
            status = response.status
            return response
        except web.HTTPException as exc:
            status = exc.status
            raise
        finally:
            await self._record_usage(request, outcome, userdata, status, transport=transport)

    async def _remote_host(self, client_ip: Optional[str]) -> str:
        """Reverse-DNS name of ``client_ip``, or "" on any failure, after at most 0.5 s."""
        # shortcut: one lookup per request, no cache; add a TTL cache when it shows in latency.
        # A timeout does not stop the resolver thread: cap the lookups that are still running.
        if not client_ip or len(self._lookups) >= self._max_lookups:
            return ""
        try:
            loop = asyncio.get_running_loop()
            lookup = asyncio.ensure_future(loop.getnameinfo((client_ip, 0), 0))
            self._lookups.add(lookup)
            lookup.add_done_callback(self._lookup_done)
            name, _ = await asyncio.wait_for(asyncio.shield(lookup), timeout=0.5)
        except Exception:  # pylint: disable=W0703  # best effort
            return ""
        # The PTR record belongs to whoever owns the address: keep host name characters only.
        name = re.sub(r"[^A-Za-z0-9.-]", "", name)[:255]
        return "" if name == client_ip else name

    def _lookup_done(self, lookup: asyncio.Future) -> None:
        """Free the slot of a finished lookup and consume its error."""
        self._lookups.discard(lookup)
        if not lookup.cancelled():
            lookup.exception()

    async def _record_usage(
        self,
        request: web.Request,
        outcome: str,
        userdata: Optional[dict],
        status: int,
        *,
        transport: str = "header",
    ) -> None:
        """Write one ``apikey_usage`` audit record. Never raises.

        ``user_id`` and ``device_id`` of a refused request are the ones the key claims.
        Never records the key, the query string or any token.
        """
        # shortcut: details live in the message text, not in columns; move to a table when usage must be
        # filtered by key or address in SQL.
        try:
            # Local import: abac imports the handlers' stack, which imports the backends.
            from ..abac.policies import PolicyEffect
            from ..abac.policies.abstract import PolicyResponse

            row = request.get(_APIKEY_ROW) or {}
            if self._proxies is None:
                self._proxies = parse_proxies(ALLOWED_IP_TRUSTED_PROXIES)
            client_ip = get_client_ip(request, self._proxies)
            fields = {
                "outcome": outcome,
                "status": status,
                "transport": transport,
                "user_id": row.get("user_id"),
                "device_id": row.get("device_id"),
                "key_name": row.get("name"),
                "method": request.method,
                "path": request.path,
                "host": request.host,
                "client_ip": client_ip,
                "remote_host": await self._remote_host(client_ip),
                "peer": request.remote,
                "forwarded_for": request.headers.get("X-Forwarded-For"),
                "user_agent": request.headers.get("User-Agent"),
            }
            message = "apikey_usage " + " ".join(
                f"{key}={header_safe(value, 512).replace(' ', '_')}" for key, value in fields.items()
            )
            allowed = outcome == "allowed"
            answer = PolicyResponse(
                effect=PolicyEffect.ALLOW if allowed else PolicyEffect.DENY,
                response=message,
                rule="apikey_usage",
                actions=["apikey:use"],
            )
            pdp = request.app.get("abac") or getattr(request.app.get("security"), "pdp", None)
            auditlog = getattr(pdp, "_auditlog", None) or self._auditlog
            session = (userdata or {}).get(AUTH_SESSION_OBJECT) or {}
            user = SimpleNamespace(
                username=session.get("username") or row.get("user_id"),
                id=row.get("user_id"),
            )
            await auditlog.log(answer, "ALLOW" if allowed else "DENY", user)
        except Exception as err:  # pylint: disable=W0703  # audit must never break a request
            self.logger.warning(f"API Key Auth: usage record failed: {type(err).__name__}")
