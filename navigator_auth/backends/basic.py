"""JWT Backend.

Navigator Authentication using JSON Web Tokens.
"""

import base64
import logging
import re
import uuid
from collections.abc import Mapping
from typing import Optional
from aiohttp import hdrs, web
from navigator_session import AUTH_SESSION_OBJECT, SESSION_ID, SESSION_KEY, SessionData, get_session
from datamodel.exceptions import ValidationError
from redis.exceptions import RedisError

# Authenticated Entity
from .. import conf as auth_conf
from ..conf import AUTH_EXCLUDE_LIST_KEY, BASIC_USER_MAPPING
from .abstract import VERIFIED_LOGIN_KEY, BaseAuthBackend, user_is_active
from .oauth2.code_backend import AccessTokenStorage
from .oauth2.dcr import parse_rate_limit
from ..exceptions import (
    AuthException,
    FailedAuth,
    UserNotFound,
    InvalidAuth,
    IdentityStoreUnavailable,
    MFARequired,
    MFARefused,
)
from ..responses import JSONResponse
from ..libs.expiry import expiry_fields
from navigator_auth.libs.passwords import run_password_work
from ..libs.credential_envelope import CredentialHandshake, ENVELOPE_FIELD, ENVELOPE_MAX_LENGTH
from ..libs.login_attempts import (
    Admission,
    LoginAttemptGuard,
    LoginProof,
    SECURITY_LOGGER,
    is_credential_text,
)
from ..libs.login_device import LOGIN_DEVICE_KEY
from ..authorizations._client_ip import limiter_client_ip, parse_proxies
from ..identities import AuthUser, strip_local_identity
from ..mfa.limiter import StrictRateLimiter
from ..mfa.login import SecondFactorGate
from ..mfa.services import MFA_APP_KEY, MfaServicesSlot, build_mfa_services, mfa_services_lease
from ..mfa.types import MFA_DEVICE_TOKEN_KEY

# FEAT-098 — per-user index of live jti's, so a password reset (or any
# future admin action) can find and revoke every outstanding JWT for a
# user without scanning the whole jti keyspace.
JTI_INDEX_PREFIX = "auth:user:jti:"

# FEAT-145 — login credentials in the Authorization header.
_BASIC_SCHEMES = ("basic", "basicencrypted")
_BASIC_FIELD = re.compile(r"(?:basic|basicencrypted) +([^\s,]+)", re.IGNORECASE)
#: A quoted string of an auth parameter; the group is empty when it is never closed.
_QUOTED = re.compile(r'"(?:\\.|[^"\\])*("?)')
#: Username of a Basic pair whose password is an encrypted envelope.
_BASIC_MARKER = "encrypted"
#: Base64 length of the marker, its colon and the longest envelope (5476).
_BASIC_TOKEN_MAX = 4 * ((ENVELOPE_MAX_LENGTH + len(_BASIC_MARKER) + 1 + 2) // 3)
_PROOF_FIELDS = frozenset(("pow", "unlock_code"))
#: Request key set by the login dispatcher: only then are header credentials read.
BASIC_HEADER_LOGIN = "navigator_auth.basic_header_login"


class BasicUser(AuthUser):
    """BasicAuth.

    Basic authenticated user.
    """


# "%s$%d$%s$%s" % (algorithm, iterations, salt, hash)
class BasicAuth(BaseAuthBackend):
    """Basic User/password Authentication."""

    user_attribute: str = "user"
    pwd_atrribute: str = "password"
    _ident: AuthUser = BasicUser
    _description: str = "Basic User/Password authentication"
    _service_name: str = "basic"
    # FEAT-135: AUTH_BASIC_SECURITY as read by configure(). False for a backend
    # that does not own the password path.
    _credentials_required: bool = False
    _handshake: Optional[CredentialHandshake] = None
    _handshake_limiter: Optional[StrictRateLimiter] = None

    def configure(self, app):
        router = app.router
        check_credentials = f"/auth/{self._service_name}/check_credentials"
        router.add_route(
            "GET",
            check_credentials,
            self.check_credentials,
            name=f"{self._service_name}_check_credentials",
        )
        app[AUTH_EXCLUDE_LIST_KEY].append(check_credentials)
        self._credentials_required = self._owns_handshake()
        if self._credentials_required:
            handshake = f"/auth/{self._service_name}/handshake"
            router.add_route("POST", handshake, self.handshake, name=f"{self._service_name}_handshake")
            app[AUTH_EXCLUDE_LIST_KEY].append(handshake)
        # FEAT-106 (D12): register the MFA slot while the app is still mutable.
        if self._owns_mfa() and MFA_APP_KEY not in app:
            app[MFA_APP_KEY] = MfaServicesSlot()
        super().configure(app)

    async def on_startup(self, app: web.Application):
        """Used to initialize Backend requirements."""
        # FEAT-098 — jti-based revocation storage. The attribute name is
        # load-bearing: AuthHandler._token_is_revoked (auth.py) looks up
        # every backend for exactly `access_token_storage`.
        self.access_token_storage = AccessTokenStorage()
        # Failed-login counter and lock, only for the backend that checks passwords.
        if type(self).authenticate is BasicAuth.authenticate:
            self._login_guard = LoginAttemptGuard()
        if self._credentials_required:
            rate = auth_conf.AUTH_BASIC_HANDSHAKE_RATE
            self._handshake = CredentialHandshake()
            self._handshake_limiter = StrictRateLimiter(self._handshake.pool, rate, "basic_handshake")
            self._handshake_window = parse_rate_limit(rate)[1]
            self._handshake_proxies = parse_proxies(auth_conf.ALLOWED_IP_TRUSTED_PROXIES)
        ## Using Startup for detecting and loading functions.
        if self._success_callbacks:
            # self._user_model = self.get_authmodel(AUTH_USER_MODEL)
            self._user_model = self._idp.user_model
            self.get_successful_callbacks()
        slot = app.get(MFA_APP_KEY)
        if self._owns_mfa() and isinstance(slot, MfaServicesSlot) and slot.services is None:
            slot.services = await build_mfa_services(app, self)
            self._mfa_slot = slot

    async def on_cleanup(self, app: web.Application):
        """Used to cleanup and shutdown any db connection."""
        storage = getattr(self, "access_token_storage", None)
        if storage is not None:
            try:
                await storage.redis.aclose()
            except Exception as ex:  # pylint: disable=W0703
                self.logger.warning(f"BasicAuth: error closing access_token_storage Redis: {ex}")
        guard = getattr(self, "_login_guard", None)
        if guard is not None:
            try:
                await guard.close()
            except Exception as ex:  # pylint: disable=W0703
                self.logger.warning(f"BasicAuth: error closing the login guard: {type(ex).__name__}")
        if self._handshake is not None:
            try:
                await self._handshake.close()
            except Exception as ex:  # pylint: disable=W0703
                self.logger.warning(f"BasicAuth: error closing the handshake store: {type(ex).__name__}")
        slot = getattr(self, "_mfa_slot", None)
        if slot is not None:
            try:
                await slot.close()
            except Exception as ex:  # pylint: disable=W0703
                self.logger.warning(f"BasicAuth: error closing MFA services: {type(ex).__name__}")

    def _owns_mfa(self) -> bool:
        """Return whether this backend executes the BasicAuth login path."""
        return bool(auth_conf.AUTH_BASIC_2FA_ENABLED) and type(self).authenticate is BasicAuth.authenticate

    def _owns_handshake(self) -> bool:
        """Return whether this backend requires encrypted credentials (AUTH_BASIC_SECURITY)."""
        return bool(auth_conf.AUTH_BASIC_SECURITY) and type(self).authenticate is BasicAuth.authenticate

    async def handshake(self, request: web.Request) -> web.Response:
        """Issue a single-use public key that encrypts the credentials of one login.

        Raises:
            web.HTTPTooManyRequests: The per-IP limit is exceeded or its store failed.
            web.HTTPServiceUnavailable: The handshake store is unavailable.
        """
        headers = {"Cache-Control": "no-store"}
        if self._handshake is None or self._handshake_limiter is None:
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable")
        client = limiter_client_ip(request, self._handshake_proxies)
        if not await self._handshake_limiter.check(client):
            raise web.HTTPTooManyRequests(headers={**headers, "Retry-After": str(self._handshake_window)})
        try:
            data = await self._handshake.create()
        except RedisError as err:
            self.logger.error(f"BasicAuth: handshake store unavailable: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from err
        return JSONResponse(data, status=200, headers=headers)

    async def _open_envelope(self, envelope) -> list:
        """Return ``[user, password]`` from an envelope; 503 when its store is down."""
        if self._handshake is None:
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable")
        try:
            return list(await self._handshake.open(envelope, (self.username_attribute, self.pwd_atrribute)))
        except RedisError as err:
            self.logger.error(f"BasicAuth: handshake store unavailable: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from err

    async def validate_user(self, login: str = None, password: str = None):
        # get the user based on Model
        try:
            # search = {self.username_attribute: }
            user = await self._idp.get_user(login)
        except ValidationError as ex:
            raise InvalidAuth(f"Invalid User Information: {ex.payload}") from ex
        except (InvalidAuth, FailedAuth, UserNotFound, IdentityStoreUnavailable):
            raise
        except Exception as err:
            raise InvalidAuth(f"{err}") from err
        try:
            # later, check the password
            pwd = user[self.pwd_atrribute]
        except KeyError as ex:
            raise InvalidAuth(f"Missing Password attribute on User {login}") from ex
        except (ValidationError, TypeError, ValueError) as ex:
            raise InvalidAuth(f"Invalid credentials on User {login}") from ex
        try:
            if not pwd:
                # No local password (NULL or empty): a failed login like any other.
                raise FailedAuth(f"User {login}: Invalid Credentials, no local password")
            if await run_password_work(self._idp.check_password, pwd, password, login=login):
                await self._idp.upgrade_password_hash(user, pwd, password)
                # return the user Object
                return user
            else:
                raise FailedAuth(f"User {login}: Invalid Credentials")
        except FailedAuth as err:
            self.logger.error(err)
            raise
        except InvalidAuth as err:
            self.logger.error(err)
            raise
        except Exception as err:
            raise InvalidAuth(f"Unknown Password Error: {err}") from err

    async def _login_proof(self, request: web.Request) -> LoginProof:
        """Read the proof fields from JSON and form POST bodies."""
        if request.method != "POST":
            return LoginProof()

        if request.content_type == "application/json":
            try:
                data = await request.json()
            except Exception:  # pylint: disable=W0703
                return LoginProof()
        elif request.content_type in (
            "multipart/mixed",
            "multipart/form-data",
            "application/x-www-form-urlencoded",
        ):
            try:
                data = await request.post()
            except Exception:  # pylint: disable=W0703
                return LoginProof()
        else:
            return LoginProof()

        return LoginProof.from_body(data)

    @staticmethod
    def _basic_login_scheme(request: web.Request) -> Optional[str]:
        """Return ``basic``, ``basicencrypted`` or None, recognizing malformed attempts too.

        Every field and every comma-separated member is inspected; nothing is decoded or consumed.
        A comma inside a closed quoted string separates nothing.
        """
        for value in request.headers.getall(hdrs.AUTHORIZATION, []):
            unquoted = _QUOTED.sub(lambda quoted: '""' if quoted[1] else quoted[0], value)
            for member in unquoted.split(","):
                words = member.split(None, 1)
                if words and words[0].lower() in _BASIC_SCHEMES:
                    return words[0].lower()
        return None

    @staticmethod
    def _basic_login_token(request: web.Request) -> str:
        """Return the token of the only Authorization field of a POST login.

        Raises:
            InvalidAuth: Status 400 for another method or a malformed or repeated field.
        """
        values = request.headers.getall(hdrs.AUTHORIZATION, [])
        value = values[0].strip(" \t") if len(values) == 1 else ""
        match = _BASIC_FIELD.fullmatch(value) if value.isascii() else None
        if request.method != hdrs.METH_POST or match is None:
            raise InvalidAuth("Invalid Authorization header", status=400)
        return match.group(1)

    async def _header_payload(self, request: web.Request, scheme: str) -> list[str]:
        """Return ``[user, password]`` from the Authorization header, the only source allowed.

        Args:
            request: The login request.
            scheme: The scheme found by :meth:`_basic_login_scheme`.

        Raises:
            InvalidAuth: Status 400 for a malformed, mixed or disabled credential.
            web.HTTPServiceUnavailable: The handshake store is unavailable.
        """
        token = self._basic_login_token(request)
        credential_keys = (
            "username",
            "password",
            ENVELOPE_FIELD,
            self.username_attribute,
            self.pwd_atrribute,
            auth_conf.AUTH_USERNAME_ATTRIBUTE,
            auth_conf.AUTH_PASSWORD_ATTRIBUTE,
        )
        if any(key in request.query for key in credential_keys):
            raise InvalidAuth("Conflicting login credentials", status=400)
        # Only proof fields may travel in the body. json() and post() cache it for _login_proof.
        try:
            data = {}
            if await request.read():
                if request.content_type == "application/json":
                    data = await request.json()
                elif request.content_type == "application/x-www-form-urlencoded":
                    data = await request.post()
                else:
                    data = None
        except Exception:  # pylint: disable=W0703
            data = None
        if not isinstance(data, Mapping) or not _PROOF_FIELDS.issuperset(data.keys()):
            raise InvalidAuth("Conflicting login credentials", status=400)
        if scheme == "basicencrypted":
            if not self._credentials_required:
                raise InvalidAuth("Encrypted credentials are not enabled", status=400)
            return await self._open_envelope(token)
        user, password = self._basic_pair(token)
        if not self._credentials_required:
            if user == _BASIC_MARKER and password.startswith("v1."):
                raise InvalidAuth("Encrypted credentials are not enabled", status=400)
            return [user, password]
        if user != _BASIC_MARKER:
            raise InvalidAuth("Encrypted credentials required", status=400)
        return await self._open_envelope(password)

    @staticmethod
    def _basic_pair(token: str) -> tuple[str, str]:
        """Decode a canonical Base64 ``username:password`` pair; InvalidAuth(400) for anything else."""
        if len(token) <= _BASIC_TOKEN_MAX:
            try:
                raw = base64.b64decode(token, validate=True)
                pair = raw.decode("utf-8")
            except ValueError:  # binascii.Error and UnicodeDecodeError included
                pass
            else:
                user, _, password = pair.partition(":")
                control = any(char < " " or "\x7f" <= char <= "\x9f" for char in pair)
                canonical = base64.b64encode(raw).decode("ascii") == token
                if canonical and not control and user and password:
                    return user, password
        raise InvalidAuth("Invalid Basic credentials", status=400) from None

    async def get_payload(self, request):
        """Return ``[user, password]`` from the request, or ``[None, None]``.

        GET never accepts a plaintext password. With AUTH_BASIC_SECURITY on, GET
        and POST accept only the encrypted envelope (field ``credentials``). At
        login, a ``Basic`` or ``BasicEncrypted`` Authorization header is the only
        source of a POST that carries one (see :meth:`_header_payload`). On other
        routes the header is not read.

        Raises:
            InvalidAuth: Status 400 for a refused plaintext password or an
                envelope that cannot be opened.
            web.HTTPServiceUnavailable: The handshake store is unavailable.
        """
        if request.get(BASIC_HEADER_LOGIN) and (scheme := self._basic_login_scheme(request)) is not None:
            # Terminal: a refused header never falls back to the body or the query.
            return await self._header_payload(request, scheme)
        ctype = request.content_type
        if request.method == "GET":
            if self.pwd_atrribute in request.query:
                logging.getLogger(SECURITY_LOGGER).warning(
                    "BasicAuth: refused a GET login with a plaintext password in the query string"
                )
                raise InvalidAuth("Plaintext credentials are not accepted in the query string", status=400)
            if self._credentials_required and ENVELOPE_FIELD in request.query:
                return await self._open_envelope(request.query[ENVELOPE_FIELD])
            return [None, None]
        elif ctype in (
            "multipart/mixed",
            "multipart/form-data",
            "application/x-www-form-urlencoded",
        ):
            data = await request.post()
            if len(data) <= 0:
                return [None, None]
            if self._credentials_required:
                return await self._encrypted_payload(data)
            user = data.get(self.username_attribute, None)
            password = data.get(self.pwd_atrribute, None)
            return [user, password]
        elif ctype == "application/json":
            try:
                data = await request.json()
            except Exception:  # pylint: disable=W0703
                return [None, None]
            if self._credentials_required:
                return await self._encrypted_payload(data)
            try:
                return [data[self.username_attribute], data[self.pwd_atrribute]]
            except Exception:  # pylint: disable=W0703
                return [None, None]
        else:
            return [None, None]

    async def _encrypted_payload(self, data) -> list:
        """Apply the POST rules of AUTH_BASIC_SECURITY to a parsed body."""
        if not isinstance(data, Mapping):
            return [None, None]
        if self.pwd_atrribute in data:
            raise InvalidAuth("Encrypted credentials required", status=400)
        if ENVELOPE_FIELD in data:
            return await self._open_envelope(data[ENVELOPE_FIELD])
        return [None, None]

    # Extra keys (when present in `extra`) that are also mirrored into the
    # JWT payload by `open_session`. Any other key in `extra` is only merged
    # into `userdata` / `AUTH_SESSION_OBJECT`.
    _JWT_EXTRA_KEYS = ("auth_method", "auth_origin", "external_expires_at", "mfa", "amr")

    async def _index_user_jti(self, user_id, jti: str, ttl: int) -> None:
        """SADD ``jti`` onto ``auth:user:jti:{user_id}`` and refresh the
        set's TTL to the longest member lifetime (never shrink it), so
        ``SessionRevoker`` can find every live jti for a user.

        Errors propagate: the caller fails closed, as a token missing from
        this index cannot be revoked.
        """
        key = f"{JTI_INDEX_PREFIX}{user_id}"
        redis_conn = self.access_token_storage.redis
        await redis_conn.sadd(key, jti)
        current_ttl = await redis_conn.ttl(key)
        new_ttl = max(current_ttl, ttl) if current_ttl and current_ttl > 0 else ttl
        await redis_conn.expire(key, new_ttl)

    def _is_password_login(self, extra: Optional[dict]) -> bool:
        """Tell whether ``open_session`` is completing a password or password/MFA login.

        Provenance comes only from the server-side caller: ``extra`` when given,
        otherwise the backend that owns the password ``authenticate()`` path.
        Token exchange reports ``auth_method="basic"`` but carries an external
        origin, so it is not eligible.

        Args:
            extra: The trusted ``extra`` passed to ``open_session``.

        Returns:
            True when the login may receive a Basic login generation.
        """
        extra = extra or {}
        if extra.get("auth_origin") or extra.get("external_expires_at"):
            return False
        if (method := extra.get("auth_method")) is not None:
            return method == "basic"
        return type(self).authenticate is BasicAuth.authenticate

    async def open_session(
        self,
        request: web.Request,
        user: dict,
        extra: Optional[dict] = None,
        expiration: Optional[int] = None,
    ) -> dict:
        """Open a Basic-style session for an already-validated user.

        Everything ``authenticate()`` does after credentials are validated:
        ``get_userdata``, ``BASIC_USER_MAPPING``, ``create_user``,
        ``remember``, JWT payload construction, ``idp.create_token`` and the
        success callbacks.

        ``extra`` (dict) is merged into ``userdata`` and into
        ``userdata[AUTH_SESSION_OBJECT]`` before ``remember()``. Keys present
        in ``extra`` that are also in ``_JWT_EXTRA_KEYS`` (``auth_method``,
        ``auth_origin``, ``external_expires_at``, ``mfa``, ``amr``) are additionally added to
        the JWT payload.

        ``expiration`` (int seconds), when given, is forwarded to
        ``idp.create_token(expiration=...)`` and used to cap the returned
        session's ``max_age`` so the Redis TTL and cookie ``Max-Age`` match
        the JWT lifetime.

        Raises on failure so the caller decides how to handle it (unlike
        ``authenticate()``, which logs and returns ``False``).

        Raises:
            FailedAuth: (403) when the user record has a false ``is_active``;
                no session is created and no callbacks fire.
        """
        if not user_is_active(user):
            self.logger.warning(f"BasicAuth: rejected login for disabled user {user[self.userid_attribute]}")
            raise FailedAuth("User account is disabled", status=403)
        userdata = self.get_userdata(user=user)
        username = user[self.username_attribute]
        uid = user[self.userid_attribute]
        # Extra attributes never set the local identity nor replace the account record.
        extra = strip_local_identity(extra or {})
        extra.pop(AUTH_SESSION_OBJECT, None)
        userdata[self.username_attribute] = username
        userdata[self.session_key_property] = username
        usr = await self.create_user(userdata[AUTH_SESSION_OBJECT])
        usr.id = uid
        usr.set(self.username_attribute, username)
        for key, val in BASIC_USER_MAPPING.items():
            userdata[key] = user[val]
        if extra:
            userdata.update(extra)
            userdata[AUTH_SESSION_OBJECT].update(extra)
        # The local account marker comes only from the record resolved above.
        userdata.pop("local_user_resolved", None)
        userdata[AUTH_SESSION_OBJECT].pop("local_user_resolved", None)
        if type(uid) is int and uid > 0:
            trusted = {"user_id": uid, "local_user_resolved": True}
            userdata.update(trusted)
            userdata[AUTH_SESSION_OBJECT].update(trusted)
            for key, value in trusted.items():
                usr.set(key, value)
        # Only the trusted backend-supplied method can establish provenance.
        userdata.pop(VERIFIED_LOGIN_KEY, None)
        userdata[AUTH_SESSION_OBJECT].pop(VERIFIED_LOGIN_KEY, None)
        login_extra = extra or {}
        if login_extra.get("auth_method") == "passkey" or (
            login_extra.get("auth_method") == "basic" and login_extra.get("auth_origin")
        ):
            userdata[VERIFIED_LOGIN_KEY] = True
        # FEAT-126 TASK-266 — a fresh random generation per eligible login is
        # bound to the session and the bearer proof, so a later refresh can
        # tell separate logins apart even when storage reuses a SID.
        generation = None
        if self._is_password_login(extra):
            generation = uuid.uuid4().hex
            userdata["login_generation"] = generation
            userdata[AUTH_SESSION_OBJECT]["login_generation"] = generation
        ### saving User data into session:
        session = await self.remember(request, username, userdata, usr, record=user)
        userdata = {**userdata}
        userdata.pop(VERIFIED_LOGIN_KEY, None)
        if generation is not None:
            session["login_generation"] = generation
        payload = {
            self.user_property: user[self.userid_attribute],
            self.username_attribute: username,
            "user_id": uid,
            self.session_key_property: username,
            self.session_id_property: session.session_id,
        }
        if generation is not None:
            payload["login_generation"] = generation
        if extra:
            for key in self._JWT_EXTRA_KEYS:
                if key in extra:
                    payload[key] = extra[key]
        # Create the User session and returned.
        token, refresh_token, exp, scheme = self._idp.create_token(data=payload, expiration=expiration)
        # A token that cannot be revoked later is not handed out: a failed index write answers 503.
        # Token-exchange and passkey sessions also come through here.
        await self._idp.index_token(token, uid, client_id="basic")
        _expiry = expiry_fields(exp)
        usr.access_token = token
        usr.token_type = scheme
        usr.expires_in = _expiry["expires_in"]
        usr.expires_at = _expiry["expires_at"]
        userdata["refresh_token"] = refresh_token
        userdata.update(_expiry)
        userdata["token_type"] = scheme
        if "auth_method" not in userdata:
            userdata["auth_method"] = "basic"
        if expiration is not None:
            try:
                # navigator_session's SessionData.__setattr__ routes any
                # non-underscore attribute (including "max_age") into the
                # session's own data dict, shadowing the `max_age` property
                # instead of invoking its setter. Call the property setter
                # directly (via the descriptor) so `session.max_age` (D9)
                # actually updates `_max_age`, which RedisStorage.save_session
                # and save_cookie honour as the TTL / Max-Age.
                max_age_prop = getattr(type(session), "max_age", None)
                if isinstance(max_age_prop, property) and max_age_prop.fset:
                    max_age_prop.fset(session, expiration)
                else:
                    session.max_age = expiration
            except Exception as ex:  # pylint: disable=W0703
                self.logger.warning(f"Unable to set session.max_age={expiration}: {ex}")
        # invoke callbacks to update user data:
        if user and self._callbacks:
            # construir e invocar callbacks para actualizar data de usuario
            args = {
                "username_attribute": self.username_attribute,
                "userid_attribute": self.userid_attribute,
                "userdata": userdata,
            }
            await self.auth_successful_callback(request, user, **args)
        ### check if any callbacks exists:
        result = {"token": token, **userdata}
        guard = getattr(self, "_login_guard", None)
        if guard is not None and guard.device_mode and self._is_password_login(extra):
            result[LOGIN_DEVICE_KEY] = username
        return result

    async def authenticate(self, request):
        """Authenticate, refresh or return the user credentials."""
        try:
            user, pwd = await self.get_payload(request)
        except (InvalidAuth, web.HTTPServiceUnavailable):
            raise
        except Exception as err:
            raise AuthException(str(err), status=400) from err
        if not pwd and not user:
            raise InvalidAuth("Basic Auth: Missing Credentials", status=401)
        elif any(value is not None and not is_credential_text(value) for value in (user, pwd)):
            raise InvalidAuth("Basic Auth: Invalid Credentials", status=400)
        else:
            # making validations
            login = user
            guard = getattr(self, "_login_guard", None)
            admission = None
            if guard is not None:
                admission = await guard.admit(request, login, await self._login_proof(request))
            try:
                user = await self._check_password(request, guard, admission, login, pwd)
            finally:
                if guard is not None:
                    # An outcome that was not counted must not keep the attempt in flight.
                    await guard.release(login, admission)
            session = None
            if auth_conf.AUTH_BASIC_2FA_ENABLED:
                try:
                    session = await self._second_factor(request, user)
                except MFARequired as owed:
                    if guard is not None:
                        await guard.second_factor_owed(login, admission, owed.payload()["challenge"])
                    raise
            if session is None:
                try:
                    session = await self.open_session(request, user)
                except (FailedAuth, InvalidAuth, web.HTTPServiceUnavailable):
                    raise
                except Exception as err:  # pylint: disable=W0703
                    self.logger.exception(f"BasicAuth: Authentication Error: {err}")
                    return False
            if guard is not None:
                await guard.login_completed(login, admission)
            return session

    async def _check_password(
        self,
        request: web.Request,
        guard: Optional[LoginAttemptGuard],
        admission: Optional[Admission],
        login: str,
        pwd: str,
    ) -> dict:
        """Validate the password of an admitted attempt and report the outcome to the guard."""
        try:
            user = await self.validate_user(login=login, password=pwd)
        except IdentityStoreUnavailable as err:
            # An outage, not a wrong password: never counted as a failed login.
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from err
        except (FailedAuth, UserNotFound) as err:
            if guard is not None:
                if guard.device_mode:
                    await guard.failure(
                        request,
                        login,
                        admission,
                        unknown_user=isinstance(err, UserNotFound),
                    )
                else:
                    await guard.failure(request, login)
            # One answer for an unknown user, a wrong password and a missing one:
            # the client must not learn which accounts exist.
            raise FailedAuth("Invalid Credentials") from err
        except InvalidAuth:  # pylint: disable=W0706
            raise
        except ValidationError as err:
            raise InvalidAuth(str(err), status=401) from err
        except Exception as err:
            raise AuthException(str(err), status=500) from err
        if guard is not None:
            if guard.device_mode:
                await guard.success(request, login, admission, user=user)
            else:
                await guard.success(request, login)
        return user

    async def _second_factor(self, request: web.Request, user) -> Optional[dict]:
        """Run the shared second-factor gate for this password login (spec §3 M5)."""
        if not user_is_active(user):
            raise FailedAuth("User account is disabled", status=403)
        async with mfa_services_lease(request.app) as services:
            if services is None or not services.available:
                raise MFARefused("mfa_unavailable", "Second factor is temporarily unavailable", status=503)
            gate = SecondFactorGate(
                services,
                userid_attribute=self.userid_attribute,
                password_attribute=self.pwd_atrribute,
            )

            async def _issue(fresh, extra: dict) -> dict:
                """Open the Basic session inside the gate's user lock."""
                session_extra = {"auth_method": "basic", **extra} if extra else None
                return await self.open_session(request, fresh, extra=session_extra)

            result = await gate.decide(request, user, _issue)
        if result.challenge is not None:
            raise MFARequired(
                challenge=result.challenge.token,
                providers=list(result.challenge.providers),
                preferred=result.challenge.preferred,
                expires_in=result.challenge.expires_in,
            )
        session = result.session
        if result.device is not None:
            session[MFA_DEVICE_TOKEN_KEY] = result.device
        return session

    async def check_credentials(self, request: web.Request) -> web.Response:
        """Report the user and the live session of a bearer token.

        A session that ended is never created again, and a live one is not rebuilt from the token.

        Raises:
            web.HTTPUnauthorized: The token is invalid, revoked or an impersonation, its user is
                unknown or disabled, or its session has ended.
            web.HTTPServiceUnavailable: The session storage or the identity store is not available.
        """
        try:
            token = await self._idp.get_payload(request)
            _, payload = self._idp.decode_token(code=token)
            # An impersonation is not the user's own login, and a revoked token proves nothing.
            if "act" in payload:
                raise InvalidAuth("Not available while impersonating", status=401)
            auth = request.app.get("auth")
            if auth is not None and await auth._token_is_revoked(payload):
                raise InvalidAuth("Token has been revoked", status=401)
            username = payload.get(self.username_attribute)
            user = await self._idp.get_user(username)
            if not user:
                raise UserNotFound(f"User {username} not found")
            await self._reject_disabled(request, {"user_id": user[self.userid_attribute]}, user)
        except UserNotFound as err:
            self.logger.error(f"User Not Found: {err}")
            raise self.Unauthorized(reason="User Not Found") from err
        except IdentityStoreUnavailable as err:
            self.logger.error(f"BasicAuth: identity store unavailable: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from err
        except web.HTTPException:
            raise
        except Exception as err:
            self.logger.error(f"Auth Middleware: Access Denied: {err}")
            raise self.Unauthorized(reason=err.message) from err
        session = await self._live_session(request, payload)
        if session is None:
            raise self.Unauthorized(reason="Session has ended")
        # User information:
        userdata = self.get_userdata(user=user)
        for key in (SESSION_KEY, SESSION_ID, "created", "last_visit"):
            if key in session:
                userdata[key] = session[key]
        usr = await self.create_user(userdata[AUTH_SESSION_OBJECT])
        usr.id = user[self.userid_attribute]
        usr.set(self.username_attribute, username)
        self._set_user_request(request, usr)
        return JSONResponse(
            {
                "status": "success",
                "message": "User Authenticated",
                "username": username,
                "session": userdata,
            },
            status=200,
        )

    async def _live_session(self, request: web.Request, claims: dict) -> Optional[SessionData]:
        """Return the stored session a token names, or None when it ended or is not that token's.

        Preserves multi-device logins sharing a ``session_id`` while rejecting
        fallback rows that carry no ``login_generation`` when ``claims`` has one.

        Args:
            request: The credential check request.
            claims: The verified claims of its bearer token.

        Raises:
            web.HTTPServiceUnavailable: The session storage is not available.
        """
        try:
            session = await get_session(request, claims, new=False)
            auth = request.app.get("auth")
            if not session and getattr(auth.session.storage, "_redis", None) is not None:
                # The storage swallows read errors: tell an outage from an ended session.
                await auth._session_redis_client().exists(f"session:{claims.get(SESSION_ID)}")
        except (RuntimeError, RedisError) as err:
            self.logger.error(f"BasicAuth: session storage unavailable: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Authentication temporarily unavailable") from err
        if not session:
            return None
        # The request may already hold another session, e.g. the one of a cookie.
        same = session.get(SESSION_KEY) == claims.get(SESSION_KEY) and session.session_id == claims.get(SESSION_ID)
        # Credential checks accept another completed login; renewal requires the matching generation.
        if claims.get("login_generation") is not None:
            same = same and (bool(session.get("login_generation")) or session.get(VERIFIED_LOGIN_KEY) is True)
        return session if same else None
