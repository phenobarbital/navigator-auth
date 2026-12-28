import time
from typing import Any, Optional, Union
from datetime import datetime, timedelta, timezone
from uuid import uuid4
import secrets
import importlib
import jwt
from aiohttp import web, hdrs
from asyncdb.exceptions import NoDataFound
from datamodel.exceptions import ValidationError
from navconfig.logging import logging
from navigator_session import SESSION_TIMEOUT
from ...identities import Identity
from ...conf import (
    AUTH_TOKEN_ISSUER,
    AUTH_USERID_ATTRIBUTE,
    AUTH_USERNAME_ATTRIBUTE,
    AUTH_PASSWORD_ATTRIBUTE,
    USER_MAPPING,
    AUTH_USER_VIEW,
    AUTH_USER_MODEL,
    AUTH_CODE_EXPIRATION,
    AUTH_JWT_ALGORITHM,
    SECRET_KEY,
    OAUTH_JWT_SIGNING_ALG,
    OAUTH_JWT_KEYS,
    AUTH_DEFAULT_SCHEME,
)
from ...exceptions import (
    UserNotFound,
    ConfigError,
    InvalidAuth,
    FailedAuth,
    AuthException,
    IdentityStoreUnavailable,
    InvalidAudience,
    InvalidIssuer,
    InvalidTokenSignature,
    MalformedToken,
    MissingTokenClaim,
    TokenExpired,
    TokenNotYetValid,
)
from ...libs import DefaultEncoder
from ...libs.safe_model import get_exact
from navigator_auth.conf import AUTH_DB_SCHEMA, AUTH_USERS_TABLE
from navigator_auth.libs.passwords import (
    hash_password,
    hash_with_overrides,
    needs_rehash,
    run_password_work,
    verify_password,
)


class IdentityProvider:
    """IdP.

    Identity Provider for Navigator.
    """

    userid_attribute: str = AUTH_USERID_ATTRIBUTE
    username_attribute: str = AUTH_USERNAME_ATTRIBUTE
    pwd_atrribute: str = AUTH_PASSWORD_ATTRIBUTE
    scheme: str = AUTH_DEFAULT_SCHEME
    session_timeout: int = int(SESSION_TIMEOUT)
    user_mapping = USER_MAPPING

    def __init__(self):
        ## List of Authorization codes emmited:
        self.authorization_codes: dict = {}
        # Application
        self.app: web.Application = None
        # logger
        self.logger = logging.getLogger("Auth.IdP")
        # Local import: backends.oauth2 imports the backends that import this module.
        from ..oauth2.code_backend import AccessTokenStorage

        self.access_token_storage = AccessTokenStorage()
        # get search model:
        try:
            self.user_search = self.get_usermodel(AUTH_USER_VIEW)
            self.logger.debug(f"User Model: {self.user_search}")
            # Get User Model:
            self.user_model = self.get_usermodel(AUTH_USER_MODEL)
        except Exception as ex:
            raise ConfigError(f"Error Getting Auth User Model: {ex}") from ex

    def setup(self, app: web.Application):
        self.app = app
        self.logger.notice(":: Initializing Identity Provider ::")
        app.on_cleanup.append(self._close_token_storage)
        # Code Management

    def get_usermodel(self, model: str):
        try:
            parts = model.split(".")
            name = parts[-1]
            classpath = ".".join(parts[:-1])
            module = importlib.import_module(classpath, package=name)
            obj = getattr(module, name)
            return obj
        except ImportError as ex:
            raise ConfigError(f"Auth: Error loading Auth User Model {model}: {ex}") from ex

    async def get_user_identity_credential(self, user_id, provider: str, *, auto_refresh: bool = True) -> dict:
        """Serve a user's linked-identity credential to in-process consumers.

        Decrypts the stored credential for (user, provider) from
        auth.user_identities; when it is expired/expiring and a refresh
        token is stored, refreshes it against the provider first.

        Raises UserNotFound when no identity is linked; ConfigError when
        the identity cipher is not configured.
        """
        from ...identity.crypto import IdentityCipher
        from ...identity.refresh import refresh_linked_identity
        from ...identity.store import IdentityStore
        from ...conf import IDENTITY_REFRESH_LEEWAY

        db = self.app["authdb"]
        store = IdentityStore(db, cipher=IdentityCipher())
        identity = await store.get_by_provider(user_id, provider)
        if not identity:
            raise UserNotFound(f"No linked identity for user {user_id} on {provider}")
        token = store.decrypt_credential(identity)
        if auto_refresh and token.is_expiring(leeway=IDENTITY_REFRESH_LEEWAY):
            if not token.refresh_token:
                raise ConfigError(
                    f"{provider}: credential expired and no refresh token " "stored; the identity must be re-linked."
                )
            auth = self.app.get("auth")
            backend = auth.get_external_backend(provider) if auth else None
            if backend is None:
                raise ConfigError(f"{provider}: backend not enabled; cannot refresh.")
            _, token = await refresh_linked_identity(store, backend, identity, leeway=IDENTITY_REFRESH_LEEWAY)
        return token.credential()

    async def user_from_id(self, uid: int, *, conn: Any = None) -> Identity:
        """Return the user with ``uid``.

        Args:
            uid: The user id.
            conn: When given, run the lookup on this connection without acquiring from the pool.

        Raises:
            UserNotFound: Confirmed missing user (``NoDataFound`` or an empty result).
            ValidationError: The stored row does not fit the user model.
            IdentityStoreUnavailable: Any other storage failure (FEAT-108); the original
                exception is chained and only logged, never put in the message.
        """
        user = None
        search = {self.userid_attribute: uid}
        try:
            if conn is not None:
                self.user_search.Meta.connection = conn
                user = await get_exact(self.user_search, conn, **search)
            else:
                db = self.app["authdb"]
                async with await db.acquire() as own:
                    self.user_search.Meta.connection = own
                    user = await get_exact(self.user_search, own, **search)
        except NoDataFound as ex:
            raise UserNotFound(f"Invalid credentials for User {search!s}") from ex
        except ValidationError as ex:
            self.logger.error(f"Invalid User Information {search!s}: {ex}")
            self.logger.warning(f"Error on User Model = {ex.payload!r}")
            raise
        except AuthException:
            raise
        except Exception as err:  # pylint: disable=W0703
            self.logger.error(f"IdP: user lookup failed for {search!s}: {err!s}")
            raise IdentityStoreUnavailable() from err
        # if not exists, return error of missing
        if not user:
            raise UserNotFound(f"Invalid credentials for User {search!s}")
        return user

    async def get_user(self, login: str) -> Identity:
        """Return the user whose username is exactly ``login``.

        ``login`` is client input: it is bound to the query, never written into it.

        Raises:
            UserNotFound: No such user, or ``login`` is not a single value.
            ValidationError: The stored row does not fit the user model.
            IdentityStoreUnavailable: Any other storage failure.
        """
        user = None
        if login is None or isinstance(login, (dict, list, tuple, set)):
            raise UserNotFound("Invalid Credentials")
        try:
            db = self.app["authdb"]
            async with await db.acquire() as conn:
                search = {self.username_attribute: login}
                self.user_search.Meta.connection = conn
                user = await get_exact(self.user_search, conn, **search)
                if user:
                    return user
                raise UserNotFound(f"Invalid Credentials for {search!s}")
        except UserNotFound:
            raise
        except NoDataFound as ex:
            self.logger.error(f"User {search!s} not found: {ex}")
            raise UserNotFound(f"Invalid Credentials for {search!s}") from ex
        except TypeError as ex:
            self.logger.error(f"Error on User Data {search!s}: {ex}")
            raise
        except ValidationError as ex:
            self.logger.error(f"Invalid User Information {search!s}: {ex}")
            self.logger.warning(f"{ex.payload!r}")
            raise
        except AuthException:
            raise
        except Exception as e:
            # An outage is not a missing user: callers must not answer "invalid credentials".
            self.logger.error(f"Error getting User {login!r}: {e!s}")
            raise IdentityStoreUnavailable() from e

    async def authenticate_credentials(self, login: str = None, password: str = None):
        try:
            user = await self.get_user(login)
        except ValidationError as ex:
            raise InvalidAuth(f"User: Invalid {ex.payload}") from ex
        except (UserNotFound, IdentityStoreUnavailable):
            raise
        except Exception as err:
            raise InvalidAuth(f"User: Auth Exception: {err}") from err
        try:
            # later, check the password
            pwd = user[self.pwd_atrribute]
        except (KeyError, ValidationError, TypeError, ValueError) as ex:
            raise InvalidAuth("Invalid credentials for User") from ex
        try:
            if not pwd:
                # No local password (NULL or empty): a failed login like any other.
                raise FailedAuth(f"Basic Auth: Invalid Credentials for user {login}, no local password")
            if await run_password_work(self.check_password, pwd, password, login=login):
                await self.upgrade_password_hash(user, pwd, password)
                # return the user Object
                return user
            else:
                raise FailedAuth(f"Basic Auth: Invalid Credentials for user {login}")
        except (InvalidAuth, FailedAuth, UserNotFound) as err:
            self.logger.error(err)
            raise
        except Exception as err:
            raise InvalidAuth(f"Unknown Error: {err}") from err

    async def upgrade_password_hash(self, user: Identity, stored: str, password: str) -> None:
        """Upgrade a verified legacy hash conditionally. Only cancellation propagates."""
        try:
            if not needs_rehash(stored):
                return
            # The row is keyed by user_id; userid_attribute may name another field.
            for name in ("user_id", self.userid_attribute):
                user_id = user.get(name) if isinstance(user, dict) else getattr(user, name, None)
                if user_id is not None:
                    break
            new_hash = await run_password_work(hash_password, password)
            async with await self.app["authdb"].acquire() as conn:
                updated = await conn.fetchval(
                    f"UPDATE {AUTH_DB_SCHEMA}.{AUTH_USERS_TABLE} SET password = $3 "
                    "WHERE user_id = $1 AND password = $2 RETURNING user_id",
                    user_id,
                    stored,
                    new_hash,
                )
                # Set inside the block: releasing the connection may fail after the commit.
                if updated is not None:
                    try:
                        user[self.pwd_atrribute] = new_hash
                    except TypeError:
                        if hasattr(user, "set"):
                            user.set(self.pwd_atrribute, new_hash)
                        else:
                            setattr(user, self.pwd_atrribute, new_hash)
        except Exception as err:
            self.logger.warning("Password upgrade failed: %s", type(err).__name__)

    def check_password(self, current_password: Optional[str], password: str, login: Optional[str] = None) -> bool:
        """Verify the stored password, raising InvalidAuth for absent or invalid data."""
        who = f" for user {login}" if login else ""
        if current_password is None:
            raise InvalidAuth(f"User: Password cannot be null{who}.", status=412)
        try:
            return verify_password(current_password, password)
        except AuthException as exc:
            raise InvalidAuth(f"Invalid Password{who}: stored password is unusable") from exc

    def set_password(
        self,
        password: str,
        token_num: int = 6,
        iterations: Optional[int] = None,
        salt: Optional[str] = None,
    ) -> str:
        """Use PBKDF2 for explicit iterations or salt, otherwise the configured writer."""
        return hash_with_overrides(password, token_num, iterations, salt)

    def generate_authorization_code(self, client_id, redirect_uri):
        ## TODO: add Client and Redirect URI Validation
        expiration_date = time.time() + AUTH_CODE_EXPIRATION
        payload = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "issuer": AUTH_TOKEN_ISSUER,
            "exp": expiration_date,
        }
        authzcode = jwt.encode(payload, SECRET_KEY, algorithm=AUTH_JWT_ALGORITHM)
        self.authorization_codes[authzcode] = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "exp": expiration_date,
        }
        return authzcode

    def check_authorization_code(self, code, client_id, redirect_uri):
        # First check if code exists in the dictionary
        # TODO: migrate to Redis
        if code not in self.authorization_codes:
            return False

        # Now let's validate the token
        try:
            # Decode the token, this will also automatically verify the token expiration
            payload = jwt.decode(code, SECRET_KEY, algorithms=[AUTH_JWT_ALGORITHM])

            if payload["issuer"] != AUTH_TOKEN_ISSUER:
                self.logger.error("User: Invalid Authorization Code Issuer")
                return False

            # Now let's check that the client_id and redirect_uri in
            # the payload match what we expect
            if payload["client_id"] != client_id:
                self.logger.error("User: Client ID mismatch")
                return False

            if payload["redirect_uri"] != redirect_uri:
                return False

        except jwt.ExpiredSignatureError:
            # Token is expired. Remove it from the dictionary and return False
            del self.authorization_codes[code]
            return False

        except jwt.InvalidTokenError:
            # Token is invalid. Remove it from the dictionary and return False
            del self.authorization_codes[code]
            return False

        # If we made it here, the token is valid!
        return True

    def create_refresh_token(self) -> str:
        # Generate a refresh token
        return secrets.token_urlsafe(32)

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

    async def _close_token_storage(self, app: web.Application) -> None:
        """Close the Redis client of the token storage."""
        try:
            await self.access_token_storage.redis.aclose()
        except Exception as err:  # pylint: disable=W0703
            self.logger.warning(f"IdP: error closing token storage: {type(err).__name__}")

    async def index_token(self, token: str, user_id: Any, client_id: str = "user") -> None:
        """Record the token's jti and add it to ``auth:user:jti:{user_id}``.

        The index TTL is never shortened. A ``user_id`` that is not an integer
        (partner or anonymous identity) is ignored.

        Args:
            token: The JWT just minted by :meth:`create_token`.
            user_id: Local user id that owns the token.
            client_id: Client label stored in the jti record.

        Raises:
            web.HTTPServiceUnavailable: the record or the index could not be written.
        """
        if not str(user_id).isdecimal():
            return
        from ..oauth2.models import OauthAccessTokenRecord

        try:
            _, claims = self.decode_token(token)
            uid, jti, exp = int(user_id), claims["jti"], claims["exp"]
            # AccessTokenStorage computes TTLs with a naive now(): keep expires_at naive.
            await self.access_token_storage.save(
                OauthAccessTokenRecord(
                    jti=jti, user_id=uid, client_id=client_id, expires_at=datetime.fromtimestamp(exp)
                )
            )
            # Same key as BasicAuth._index_user_jti and SessionRevoker.
            key = f"auth:user:jti:{uid}"
            redis = self.access_token_storage.redis
            await redis.sadd(key, jti)
            ttl = max(int(exp - time.time()), 1)
            await redis.expire(key, max(await redis.ttl(key), ttl))
        except Exception as err:
            self.logger.error(f"IdP: token could not be indexed: {type(err).__name__}")
            raise web.HTTPServiceUnavailable(reason="Token storage unavailable") from err

    def create_ephemeral_token(self, data: dict = None, expiration: int = 1800) -> tuple:
        """Create an Ephemeral Token (short-lived) for accessing resources.
        default expiration: 30 minutes.
        """
        return self.create_token(data=data, expiration=expiration)

    # ------------------------------------------------------------------
    # Signing keys (FEAT-095 TASK-043, decision D4)
    # ------------------------------------------------------------------

    @property
    def key_registry(self):
        """Lazily-loaded signing-key registry.

        Empty unless ``OAUTH_JWT_KEYS`` is configured, in which case every
        signing/verification decision below stays on the legacy HS256 path.
        """
        registry = getattr(self.__class__, "_key_registry", None)
        if registry is None:
            from .keys import load_registry

            registry = load_registry(OAUTH_JWT_KEYS)
            self.__class__._key_registry = registry
            if registry:
                self.logger.notice(f"Loaded {len(registry)} JWT signing key(s); " f"algorithm: {OAUTH_JWT_SIGNING_ALG}")
        return registry

    def signing_key(self):
        """The active asymmetric signer, or None to keep the HS256 path.

        Returns None unless ``OAUTH_JWT_SIGNING_ALG`` selects an asymmetric
        algorithm *and* a usable active key is loaded — the default config
        must never change token output.
        """
        from .keys import ASYMMETRIC_ALGORITHMS

        if OAUTH_JWT_SIGNING_ALG not in ASYMMETRIC_ALGORITHMS:
            return None
        return self.key_registry.signing_key()

    def _verification_key(self, jwt_token: str) -> tuple:
        """Pick the verification key for a token: ``(key, algorithms)``.

        Selection is driven by the token's own ``kid`` header, so tokens
        signed before a rotation keep verifying against the retired key.
        Anything without a known ``kid`` falls back to ``SECRET_KEY``/HS256,
        which is what makes a mixed-token migration window work.
        """
        registry = self.key_registry
        if not registry:
            return SECRET_KEY, [AUTH_JWT_ALGORITHM]
        try:
            kid = jwt.get_unverified_header(jwt_token).get("kid")
        except Exception:  # pylint: disable=W0703
            kid = None
        if not kid:
            return SECRET_KEY, [AUTH_JWT_ALGORITHM]
        key = registry.get(kid)
        if key is None or not key.public_key:
            self.logger.warning(f"Token references unknown signing key '{kid}'; " "falling back to the symmetric key.")
            return SECRET_KEY, [AUTH_JWT_ALGORITHM]
        return key.public_key, [key.algorithm]

    def create_token(
        self,
        data: dict = None,
        issuer: str = None,
        expiration: int = None,
        audience: str = None,
    ) -> tuple:
        """Creation of JWT tokens based on basic parameters.

        issuer:    default urn:Navigator
        expiration: in seconds
        audience:  optional ``aud`` claim value ('user' for 3LO, 'app' for 2LO).
                   When omitted the ``aud`` claim is NOT included (backward-compatible).
                   FEAT-093 TASK-029 — additive kwarg; existing callers unaffected.

        Returns: (jwt_token, refresh_token, exp, scheme) — 4-tuple; signature unchanged.
        """
        # Operate on a local copy to avoid mutating the caller's dict.
        data = dict(data) if data else {}
        for reserved in ("exp", "iat", "iss", "aud", "jti"):
            data.pop(reserved, None)
        if not expiration:
            expiration = self.session_timeout
        if not issuer:
            issuer = AUTH_TOKEN_ISSUER
        if not data:
            data = {}
        iat = datetime.now(timezone.utc)
        exp = (iat + timedelta(seconds=expiration)).timestamp()
        payload = {
            "exp": exp,
            "iat": iat,
            "iss": issuer,
            "jti": str(uuid4()),  # FEAT-098 — unique per token, enables revocation
            **data,
        }
        # TASK-029: only include aud when the caller explicitly requests it.
        if audience is not None:
            payload["aud"] = audience
        # FEAT-095 TASK-043 (D4): asymmetric signing when configured.
        # With no key registry this is skipped entirely and the HS256 call
        # below is byte-identical to pre-feature behaviour.
        signing_key = self.signing_key()
        try:
            if signing_key is not None:
                jwt_token = jwt.encode(
                    payload,
                    signing_key.private_pem(),
                    algorithm=signing_key.algorithm,
                    headers={"kid": signing_key.kid},
                    json_encoder=DefaultEncoder,
                )
            else:
                jwt_token = jwt.encode(payload, SECRET_KEY, AUTH_JWT_ALGORITHM, json_encoder=DefaultEncoder)
        except (TypeError, ValueError) as ex:
            raise AuthException(f"Cannot Create Session Token: {ex!s}") from ex
        refresh_token = self.create_refresh_token()
        return jwt_token, refresh_token, exp, self.scheme

    def decode_token(
        self,
        code: str,
        issuer: str = None,
        audience: Union[str, list[str], None] = None,
    ):
        """Decode a Navigator JWT.

        Args:
            code: the raw token (optionally prefixed with ``<tenant>:``).
            issuer: expected ``iss`` claim. Defaults to ``AUTH_TOKEN_ISSUER``.
                The issuer is always verified: a token with a different
                ``iss`` is rejected as ``InvalidIssuer``, one without it as
                ``MissingTokenClaim`` (both are ``InvalidAuth``).
            audience: expected ``aud`` claim. When omitted, the ``aud`` claim
                is *not* verified.

        Note:
            ``create_token(audience=...)`` mints tokens carrying an ``aud``
            claim (FEAT-093 TASK-029 uses ``'user'`` for 3LO access tokens and
            ``'app'`` for client-credentials tokens). PyJWT rejects any token
            with an ``aud`` claim when ``decode()`` is called without an
            ``audience`` argument, which made every OAuth2 access token
            undecodable by the auth middleware, ``/oauth2/userinfo``,
            ``/oauth2/revoke`` and ``/oauth2/introspect``. Audience is a
            token-class marker here, not a resource identifier, so validation
            is opt-in: callers that care pass ``audience`` explicitly.

        Raises:
            TokenExpired: past ``exp`` (an ``AuthExpired``).
            InvalidTokenSignature: signature mismatch (an ``InvalidAuth``).
            MalformedToken: not parseable as a JWT (a ``FailedAuth``).
            InvalidIssuer, InvalidAudience, MissingTokenClaim,
            TokenNotYetValid: claim checks (each an ``InvalidAuth``).
            InvalidAuth: any other token rejection.
            AuthException: unexpected failure while decoding.

            Every class above carries a stable ``code`` attribute.
        """
        payload = None
        tenant = None
        if not code:
            return [None, None]
        try:
            tenant, jwt_token = code.split(":")
        except (TypeError, ValueError, AttributeError):
            # normal Token:
            jwt_token = code
        if not jwt_token:
            return [None, None]
        # FEAT-095 TASK-043: dispatch on the `kid` header when the token was
        # signed asymmetrically; otherwise fall back to the SECRET_KEY HS256
        # path.  Both must work at once during an HS256→RS256 migration.
        verify_key, verify_algorithms = self._verification_key(jwt_token)
        try:
            payload = jwt.decode(
                jwt_token,
                verify_key,
                algorithms=verify_algorithms,
                issuer=issuer or AUTH_TOKEN_ISSUER,
                audience=audience,
                options={
                    "verify_aud": audience is not None,
                },
                leeway=30,
            )
            self.logger.debug(f"Decoded Token: {payload!s}")
            return [tenant, payload]
        except jwt.exceptions.ExpiredSignatureError as exc:
            raise TokenExpired(f"Token Expired: {exc!s}") from exc
        except jwt.exceptions.InvalidSignatureError as exc:
            raise InvalidTokenSignature(f"Invalid Token Signature: {exc!s}") from exc
        except jwt.exceptions.DecodeError as exc:
            raise MalformedToken(f"Token Decoding Error: {exc}") from exc
        except jwt.exceptions.InvalidIssuerError as exc:
            raise InvalidIssuer(f"Invalid Token Issuer: {exc!s}") from exc
        except jwt.exceptions.InvalidAudienceError as exc:
            raise InvalidAudience(f"Invalid Token Audience: {exc!s}") from exc
        except jwt.exceptions.MissingRequiredClaimError as exc:
            raise MissingTokenClaim(f"Missing Token Claim: {exc!s}") from exc
        except (jwt.exceptions.ImmatureSignatureError, jwt.exceptions.InvalidIssuedAtError) as exc:
            raise TokenNotYetValid(f"Token Not Yet Valid: {exc!s}") from exc
        except jwt.exceptions.InvalidTokenError as exc:
            raise InvalidAuth(f"Invalid authorization token {exc!s}") from exc
        except Exception as err:
            raise AuthException(str(err), status=501) from err
