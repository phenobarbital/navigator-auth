from typing import Union, Optional, Set
from collections.abc import Callable, Iterable, Mapping
from abc import ABC, abstractmethod
import asyncio
from functools import partial, wraps
from concurrent.futures import ThreadPoolExecutor
import importlib
from urllib.parse import urlparse
from requests.models import PreparedRequest
from aiohttp import web, hdrs
from ..responses import RedirectResponse
from aiohttp.web_urldispatcher import SystemRoute, StaticResource
from navconfig.logging import logging
from asyncdb.models import Model
from navigator_session import (
    new_session,
    AUTH_SESSION_OBJECT,
    SESSION_TIMEOUT,
    SESSION_KEY,
    SESSION_ID,
    SESSION_USER_PROPERTY,
)
from ..exceptions import AuthException, FailedAuth, InvalidAuth, UserNotFound
from ..conf import (
    AUTH_MECHANISM_KEY,
    AUTH_DEFAULT_SCHEME,
    AUTH_USERNAME_ATTRIBUTE,
    USER_MAPPING,
    AUTH_SUCCESSFUL_CALLBACKS,
    PREFERRED_AUTH_SCHEME,
    AUTH_REDIRECT_URI,
)
from ..exclusions import ANONYMOUS_MARKER, is_excluded, route_marked
from ..libs.json import json_encoder
from ..libs.sanitize import sanitize_request
from ..libs.redirect import safe_redirect_url, is_safe_redirect
from ..events import UserLoggedIn, publish
from ..events.dispatcher import new_trace
from ..events.types import user_fields

# Authenticated Identity
from ..identities import Identity, AuthBackend, AuthUser
from .idp import IdentityProvider

#: Private key of a stored session row: a completed login of the local user, not a password one, wrote it.
VERIFIED_LOGIN_KEY = "_verified_non_password_login"


def mark_verified_login(userdata: dict, identity: object, user: object) -> None:
    """Record in a session row that ``user`` completed a non-password login.

    Basic credential checks accept a row that replaced the one of a password login only with
    this mark. It is set only when the row is indexed by the username of that same local user:
    a provider account id or login name may equal the username of somebody else.

    Args:
        userdata: Session data about to be stored; any value it already carries is discarded.
        identity: The identity that indexes the session.
        user: The local user record the backend resolved, a mapping or an object.
    """
    userdata.pop(VERIFIED_LOGIN_KEY, None)
    try:
        username = user[AUTH_USERNAME_ATTRIBUTE]
    except (AttributeError, KeyError, TypeError):
        username = getattr(user, AUTH_USERNAME_ATTRIBUTE, None)
    if username and identity == username:
        userdata[VERIFIED_LOGIN_KEY] = True


def user_is_active(user) -> bool:
    """Return whether a user record may log in.

    ``False`` only when the record explicitly carries a false ``is_active``;
    a missing field (custom ``AUTH_USER_VIEW``) or ``None`` counts as active.

    Args:
        user: User record — a mapping or a model/object.

    Returns:
        bool: ``True`` unless ``is_active`` is present and false.
    """
    if isinstance(user, Mapping):
        value = user.get("is_active", None)
    else:
        value = getattr(user, "is_active", None)
    if value is None:
        return True
    return bool(value)


class BaseAuthBackend(ABC):
    """Abstract Base for all Authentication Backends."""

    user_attribute: str = "user"
    password_attribute: str = "password"
    userid_attribute: str = "user_id"
    username_attribute: str = AUTH_USERNAME_ATTRIBUTE
    session_key_property: str = SESSION_KEY
    session_id_property: str = SESSION_ID
    session_timeout: int = int(SESSION_TIMEOUT)
    _service: str = None
    _ident: Identity = Identity
    _info: AuthBackend = None
    _description: str = "Abstract Backend"
    _service_name: str = "abstract"
    _external_auth: bool = False
    #: True for backends that authenticate *anyone* (a guest). @is_authenticated never
    #: calls them; anonymous access goes through the exclude list / allow_anonymous.
    _anonymous_auth: bool = False
    _success_callbacks: Optional[list[str]] = AUTH_SUCCESSFUL_CALLBACKS
    _callbacks: Optional[list[Callable]] = None
    # Auth query params this backend owns and may strip before reaching the
    # handler. Each backend overrides with only the credential it consumes
    # (e.g. APIKey -> {"apikey"}, TrocToken -> {"auth"}) so it never removes a
    # param another backend still needs further down the middleware chain.
    # Empty (default) -> this backend performs no query sanitization.
    BACKEND_QUERY_PARAMS: frozenset = frozenset()
    # User Mapping:
    user_mapping: dict = USER_MAPPING

    def __init__(
        self,
        user_attribute: str = None,
        userid_attribute: str = None,
        password_attribute: str = None,
        template_parser: Callable = None,
        identity: IdentityProvider = None,
        **kwargs,
    ):
        self._service = self.__class__.__name__
        self._session = None
        self._app: web.Application = None  # reference for Application
        self.credentials_required: bool = True
        self._credentials = None
        self.user_property = SESSION_USER_PROPERTY
        if user_attribute:
            self.user_attribute = user_attribute
        if password_attribute:
            self.password_attribute = password_attribute
        if userid_attribute:
            self.userid_attribute = userid_attribute
        if not self.username_attribute:
            self.username_attribute = AUTH_USERNAME_ATTRIBUTE
        # authentication scheme
        self.scheme = kwargs.pop("scheme", AUTH_DEFAULT_SCHEME)
        # user and group models
        # getting User and Group Models
        self.user_model: Model = kwargs["user_model"]
        # starts the Executor
        self.executor = ThreadPoolExecutor(max_workers=2)
        # logger
        self.logger = logging.getLogger(f"Auth.{self._service}")
        ## Backend Info:
        self._info = AuthBackend()
        self._info.name = self._service
        self._info.uri = "/api/v1/login"
        self._info.description = self._description
        self._info.icon = f"/static/auth/icons/{self._service_name}.png"
        self._info.external = self._external_auth
        self._info.headers = {"x-auth-method": self._service}
        ## Custom User Attributes:
        self._user_attributes = kwargs.get("user_attributes", {})
        ## Identity Provider:
        self._idp = identity
        ## Template Parser:
        self._parser = template_parser
        # Keep track of background tasks to prevent them from being garbage collected
        self._background_tasks: Set[asyncio.Task] = set()

    def get_backend_info(self):
        return self._info

    @classmethod
    def authz_backends(cls):
        return cls._authz_backends

    @abstractmethod
    async def on_startup(self, app: web.Application):
        """Used to initialize Backend requirements."""

    async def on_cleanup(self, app: web.Application):
        """ "Cancel any pending background tasks on shutdown."""
        if hasattr(self, "_background_tasks"):
            # Cancel all pending background tasks
            for task in self._background_tasks:
                task.cancel()

            # Wait for all tasks to finish cancellation
            if self._background_tasks:
                await asyncio.gather(*self._background_tasks, return_exceptions=True)

    async def get_payload(self, request: web.Request):
        token = None
        if "Authorization" in request.headers:
            try:
                scheme, token = request.headers.get(hdrs.AUTHORIZATION).strip().split(" ", 1)
            except ValueError as e:
                raise AuthException("Invalid Authentication Header", status=400) from e
            if scheme != self.scheme:
                raise AuthException("Invalid Authentication Scheme", status=400)
        return token

    def queryparams(self, request: web.Request) -> dict:
        return {key: val for (key, val) in request.query.items()}

    async def create_user(self, userdata) -> Identity:
        try:
            usr = self._ident(data=userdata)
            self.logger.debug(f"User Created > {usr.username}")
            return usr
        except Exception as err:
            raise InvalidAuth(f"Unable to created Session User: {err}") from err

    def get_user_mapping(self, user: dict, mapping: dict) -> dict:
        udata = {}
        for key, val in mapping.items():
            if key != self.password_attribute:
                try:
                    udata[key] = user[val]
                except (KeyError, AttributeError):
                    self.logger.warning(f"Error UserData: asking for a non existing attribute: {key}")
        return udata

    def get_userdata(self, user: dict, **kwargs) -> dict:
        userdata = self.get_user_mapping(user=user, mapping=USER_MAPPING)
        ### getting custom user attributes.
        for obj in self._user_attributes:
            try:
                attr = obj()
                key, value = attr(user=user, userdata=userdata, **kwargs)
                if key:
                    userdata[key] = value
            except (KeyError, AttributeError):
                self.logger.warning(f"Error UserData: asking for a non-existing attribute: {key}")
        return {AUTH_SESSION_OBJECT: userdata} if AUTH_SESSION_OBJECT else userdata

    def configure(self, app):
        """Base configuration for Auth Backends, need to be extended
        to create Session Object."""
        self._app = app

    def default_headers(self, message: str, exception: BaseException = None) -> dict:
        headers = {
            "X-AUTH": message,
        }
        if exception:
            headers["X-ERROR"] = str(exception)
        return headers

    def auth_error(
        self,
        reason: dict = None,
        exception: Exception = None,
        status: int = 400,
        headers: dict = None,
        content_type: str = "application/json",
        **kwargs,
    ) -> web.HTTPError:
        if headers:
            headers = {**self.default_headers(message=str(reason), exception=exception), **headers}
        else:
            headers = self.default_headers(message=str(reason), exception=exception)
        # TODO: process the exception object
        response_obj = {}
        if exception:
            response_obj["error"] = str(exception)
        args = {"content_type": content_type, "headers": headers, **kwargs}
        # ``text=``, not ``body=``: aiohttp deprecates ``body`` for HTTP exceptions.
        if isinstance(reason, dict):
            response_obj = {**response_obj, **reason}
            args["content_type"] = "application/json"
            args["text"] = json_encoder(response_obj)
        else:
            response_obj["reason"] = reason
            args["reason"] = json_encoder(response_obj)
        # defining the error
        if args["content_type"] == "application/json":
            args["text"] = args["reason"]
            del args["reason"]
        if status == 400:  # bad request
            obj = web.HTTPBadRequest(**args)
        elif status == 401:  # unauthorized
            obj = web.HTTPUnauthorized(**args)
        elif status == 403:  # forbidden
            obj = web.HTTPForbidden(**args)
        elif status == 404:  # not found
            obj = web.HTTPNotFound(**args)
        elif status == 406:  # Not acceptable
            obj = web.HTTPNotAcceptable(**args)
        elif status == 412:
            obj = web.HTTPPreconditionFailed(**args)
        elif status == 428:
            obj = web.HTTPPreconditionRequired(**args)
        else:
            obj = web.HTTPBadRequest(**args)
        return obj

    def ForbiddenAccess(self, reason: Union[str, dict], **kwargs) -> web.HTTPError:
        return self.auth_error(reason=reason, status=403, **kwargs)

    def Unauthorized(self, reason: Union[str, dict], **kwargs) -> web.HTTPError:
        return self.auth_error(reason=reason, status=401, **kwargs)

    async def validate_user(self, login: str = None, userid: int = None):
        # get the user based on Model
        user = None
        try:
            if login:
                user = await self._idp.get_user(login)
            elif userid:
                user = await self._idp.user_from_id(userid)
            else:
                raise UserNotFound("Missing User Information")
            return user
        except UserNotFound:
            raise
        except Exception as err:
            self.logger.exception(err)
            raise

    @staticmethod
    def _login_fields(userdata: dict, record: object = None) -> Optional[dict]:
        """Build the login event snapshot from session data and the user record.

        The session mapping renames or omits some fields (``enabled``, ``name``,
        ``created_at``), so the record, when given, fills whatever is missing.
        """
        data = {**userdata, **userdata.get(AUTH_SESSION_OBJECT, {})}
        for field, alias in (("is_active", "enabled"), ("display_name", "name")):
            if field not in data and alias in data:
                data[field] = data[alias]
        stored = (user_fields(record) if record is not None else None) or {}
        return user_fields({**stored, **data})

    async def _reject_disabled(self, request: web.Request, userdata: dict, record: object) -> None:
        """Refuse to open a session for a disabled user.

        Args:
            request: The login request.
            userdata: Session data of the login; its ``user_id`` is checked against the store.
            record: User record or identity, checked for an explicit ``is_active``.

        Raises:
            FailedAuth: (403) the account is disabled.
        """
        # Local import: security_state.active imports user_is_active from this module.
        from ..security_state.active import forget_user, is_user_enabled

        enabled = user_is_active(record)
        app = request.app
        idp = getattr(self, "_idp", None)
        if enabled and app is not None and app.get("authdb") is not None and idp is not None:
            data = userdata if isinstance(userdata, Mapping) else {}
            user_id = data.get("user_id", (data.get(AUTH_SESSION_OBJECT) or {}).get("user_id"))
            if user_id is not None:
                forget_user(app, user_id)  # a login always reads the current state
                enabled = await is_user_enabled(app, idp, user_id)
        if not enabled:
            self.logger.warning("Rejected a disabled user")
            raise FailedAuth("User account is disabled", status=403)

    async def remember(
        self, request: web.Request, identity: str, userdata: dict, user: Identity, record: object = None
    ):
        """
        Saves User Identity into request Object and session.

        ``record`` is the stored user row, used only to complete the login event.
        """
        await self._reject_disabled(request, userdata, record if record is not None else user)
        try:
            request[self.session_key_property] = identity
            # saving the user
            request.user = user
            try:
                session = await new_session(request, userdata)
                user.is_authenticated = True  # if session, then, user is authenticated.
                session[self.session_key_property] = identity
                request[self.session_id_property] = session.session_id
                try:
                    await session.save_encoded_data(request, "user", user)
                except RuntimeError as ex:
                    self.logger.error(f"Error saving user in session: {ex}")
                try:
                    # An impersonation is not a login of that user; it publishes UserImpersonated.
                    impersonated = userdata.get("auth_method") == "impersonation"
                    fields = None if impersonated else self._login_fields(userdata, record)
                    if fields:
                        publish(
                            self._app,
                            UserLoggedIn(  # pylint: disable=E1123
                                trace_context=new_trace(),
                                backend=type(self).__name__,
                                auth_method=userdata.get("auth_method"),
                                **fields,
                            ),
                        )
                except Exception as exc:
                    self.logger.warning("Unable to publish login event: %s", type(exc).__name__)
                return session
            except Exception as err:
                raise web.HTTPForbidden(reason=f"Error Creating User Session: {err!s}")
            # to allowing request.user.is_authenticated
        except Exception as err:  # pylint: disable=W0703
            self.logger.exception(err)

    @abstractmethod
    async def check_credentials(self, request):
        """Authenticate against user credentials (token, user/password)."""

    def get_successful_callbacks(self) -> list[Callable]:
        fns = []
        for fn in self._success_callbacks:
            try:
                pkg, module = fn.rsplit(".", 1)
                mod = importlib.import_module(pkg)
                obj = getattr(mod, module)
                fns.append(obj)
            except ImportError as e:
                raise RuntimeError(f"Auth Callback: Error getting Callback Function: {fn}, {e!s}") from e
        self._callbacks = fns

    async def _safe_callback_wrapper(self, request: web.Request, fn, user, **kwargs) -> None:
        """Wrapper that handles exceptions for background callbacks."""
        try:
            await fn(request, user, self._user_model, **kwargs)
        except Exception as ex:
            self.logger.exception(f"Background Auth Callback Error in {fn.__name__}: {ex}", stack_info=False)

    async def _run_callbacks_sequentially(self, request: web.Request, user: Callable, **kwargs) -> None:
        """Run all auth callbacks sequentially in the background."""
        for fn in self._callbacks:
            try:
                await self._safe_callback_wrapper(request, fn, user, **kwargs)
            except Exception as ex:
                self.logger.exception(f"Background Auth Callback Error in {fn.__name__}: {ex}", stack_info=False)

    async def auth_successful_callback(self, request: web.Request, user: Callable, **kwargs) -> None:
        """Run callbacks in background sequentially without blocking login process."""
        if not self._callbacks:
            return

        task = asyncio.create_task(self._run_callbacks_sequentially(request, user, **kwargs))
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)

    def threaded_function(
        self,
        func: Callable,
        evt: asyncio.AbstractEventLoop = None,
        threaded: bool = True,
    ):
        """Wraps a Function into an Executor Thread."""

        @wraps(func)
        async def _wrap(*args, loop: asyncio.AbstractEventLoop = None, **kwargs):
            result = None
            loop = asyncio.get_event_loop() if evt is None else evt
            try:
                if threaded:
                    fn = partial(func, *args, **kwargs)
                    result = await loop.run_in_executor(self.executor, fn)
                else:
                    result = await func(*args, **kwargs)
                return result
            except Exception as err:  # pylint: disable=W0703
                self.logger.exception(err)

        return _wrap

    async def get_session_user(self, session: Iterable, name: str = "user") -> Iterable:
        """Rehydrate the user stored under *name* in *session*.

        Session payloads written before FEAT-102 may hold membership dicts;
        they are normalized here via ``normalize_memberships()``. A payload
        that cannot be normalized is treated like an undecodable session:
        a warning is logged and ``None`` is returned (fail closed).
        """
        try:
            user = None
            if session:
                user = session.decode(name)
                if user:
                    if isinstance(user, AuthUser):
                        user.normalize_memberships()
                    user.is_authenticated = True
            return user
        except (AttributeError, RuntimeError, ValueError, TypeError) as ex:
            self.logger.warning(f"NAV: Unable to decode User session: {ex}")

    async def verify_exceptions(self, request: web.Request) -> bool:
        # avoid authorization backend on OPTION method:
        if request.method == hdrs.METH_OPTIONS:
            return True

        # Check for explicit exclude list matches (per-app, not global):
        if is_excluded(request):
            return True

        # Check if it's a static route
        try:
            if isinstance(request.match_info.route.resource, StaticResource):
                return True
        except AttributeError:  # In case of missing attributes during routing
            pass

        # Check if the request is for a static resource
        if request.path.startswith("/static/"):
            return True

        # avoid check system routes
        try:
            if isinstance(request.match_info.route, SystemRoute):  # eg. 404
                return True
        except Exception:  # pylint: disable=W0703
            pass

        # A handler marked ``@allow_anonymous`` needs no credentials
        if route_marked(request, ANONYMOUS_MARKER):
            return True

        ## Already Authenticated
        if request.get("authenticated", False) is True:
            return True
        return False  # Assuming no authentication match by default

    def get_domain(self, request: web.Request) -> str:
        uri = urlparse(str(request.url))
        domain_url = f"{PREFERRED_AUTH_SCHEME}://{uri.netloc}"
        logging.debug(f"DOMAIN: {domain_url}")
        return domain_url

    def get_finish_redirect_url(self, request: web.Request) -> str:
        """Resolve where to send the browser once authentication finishes.

        ``?redirect_uri=`` is frontend-supplied and therefore untrusted: it
        is passed through :func:`safe_redirect_url`, which only honours
        relative paths, hosts under ``AUTH_TRUSTED_DOMAINS`` and mobile
        deep-link schemes, falling back to ``AUTH_REDIRECT_URI`` otherwise.
        """
        domain_url = self.get_domain(request)
        try:
            redirect_url = request.query["redirect_uri"]
        except (TypeError, KeyError):
            redirect_url = AUTH_REDIRECT_URI
        self.finish_redirect_url = safe_redirect_url(
            request, redirect_url, fallback=AUTH_REDIRECT_URI, domain_url=domain_url
        )
        return self.finish_redirect_url

    def validate_redirect_host(
        self,
        uri: Optional[str],
        extra_hosts: Iterable[str] = (),
        request: Optional[web.Request] = None,
    ) -> Optional[str]:
        """Return ``uri`` when it is a safe redirect target, else ``None``.

        Thin wrapper over :func:`navigator_auth.libs.redirect.is_safe_redirect`
        for callers that need a *verdict* rather than a resolved URL (ADFS
        relay, SAML RelayState / ``redirect_uri``): relative paths and mobile
        deep links are accepted; absolute ``http(s)`` targets only when their
        hostname is under ``AUTH_TRUSTED_DOMAINS``, the host serving
        ``request``, or ``extra_hosts`` the caller vouches for (e.g. a SAML
        SP's ACS host). The caller falls back to a safe default on ``None``.
        """
        if not uri:
            return None
        if is_safe_redirect(uri, request=request, extra_hosts=extra_hosts):
            return uri
        self.logger.warning(f"{self._service}: rejected redirect to untrusted target: {uri!r}")
        return None

    def prepare_url(self, url: str, params: dict = None):
        req = PreparedRequest()
        req.prepare_url(url, params)
        return req.url

    def _set_user_request(self, request: web.Request, user: Identity, mechanism: Optional[str] = None):
        """Mark ``request`` as authenticated as ``user``.

        ``mechanism`` (an ``AUTH_MECHANISM_*`` value) records which credential
        authenticated the request, so ``csrf_middleware`` can scope its check.
        """
        request[self.user_property] = user
        setattr(request, self.user_property, user)
        request[self.user_property].is_authenticated = True
        request["authenticated"] = True
        if mechanism:
            request[AUTH_MECHANISM_KEY] = mechanism

    def sanitize(self, request: web.Request) -> web.Request:
        """Strip only this backend's own auth query params from the request.

        Uses ``BACKEND_QUERY_PARAMS`` so each backend removes solely the
        credential it consumes. When ``BACKEND_QUERY_PARAMS`` is empty no
        sanitization is performed and the request is returned unchanged.
        """
        if not self.BACKEND_QUERY_PARAMS:
            return request
        return sanitize_request(request, self.BACKEND_QUERY_PARAMS)

    def uri_redirect(self, request: web.Request, token: str = None, token_type: str = "Bearer", uri: str = None):
        headers = {"x-authenticated": "true"}
        self.get_finish_redirect_url(request)
        params = {}
        if token:
            headers["x-auth-token-type"] = token_type
            params = {"token": token, "type": token_type}
        if uri is not None:
            redirect_url = safe_redirect_url(
                request,
                uri,
                fallback=self.finish_redirect_url,
                domain_url=self.get_domain(request),
            )
        else:
            redirect_url = self.finish_redirect_url
        url = self.prepare_url(redirect_url, params)
        return RedirectResponse(url, headers=headers)
