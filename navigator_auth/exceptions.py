"""Navigator Auth Exceptions."""

from typing import Optional


class AuthException(Exception):
    """Base class for other exceptions.

    Attributes:
        status: HTTP status suggested for the error.
        code: stable machine-readable identifier of the failure, or ``None``
            when the exception does not name a specific one.
    """

    status: int = 400
    code: Optional[str] = None

    def __init__(self, message: str, status: int = 400, **kwargs):
        super().__init__(message)
        self.stacktrace = None
        if "stacktrace" in kwargs:
            self.stacktrace = kwargs["stacktrace"]
        self.message = message
        self.status = status

    def __repr__(self):
        return f"{self.message}"

    def __str__(self):
        return f"{self.message}"

    def get(self):
        return self.message


#### Exceptions:
class PolicyReloadError(AuthException):
    """A policy reload failed. The previous policies stay in force."""

    def __init__(self, source: str, cause: BaseException, status: int = 503):
        self.source = source
        super().__init__(f"{source}: {cause}", status=status)


class ConfigError(AuthException):

    def __init__(self, message: str = None, status=500):
        super().__init__(message or "Auth Configuration Error.", status=status)


#### Authentication / Authorization
class UserNotFound(AuthException):

    def __init__(self, message: str = None, status=404):
        super().__init__(message or "User doesn't exists.", status=status)


class IdentityStoreUnavailable(AuthException):
    """The identity store could not be queried (FEAT-108).

    Raised for infrastructure failures (pool, connection or query errors) so that callers
    never confuse an outage with a confirmed missing user (:class:`UserNotFound`).
    Custom IdPs must raise ``UserNotFound`` only for a confirmed missing user and this
    exception for infrastructure failures. The message stays generic; chain the original
    exception (``raise IdentityStoreUnavailable() from err``) and log details server-side.
    """

    def __init__(self, message: str = None, status=503):
        super().__init__(message or "Identity store unavailable.", status=status)


class Unauthorized(AuthException):

    def __init__(self, message: str = None, status=401):
        super().__init__(message or "Unauthorized", status=status)


class InvalidAuth(AuthException):

    def __init__(self, message: str = None, status=401):
        super().__init__(message or "Invalid Authentication", status=status)


class FailedAuth(AuthException):

    def __init__(self, message: str = None, status=403):
        super().__init__(message or "Failed Authorization", status=status)


class Forbidden(AuthException):

    def __init__(self, message: str = None, status=403):
        super().__init__(message or "Forbidden", status=status)


class TooManyAttempts(AuthException):
    """Too many failed logins: the client must wait before trying again.

    Attributes:
        retry_after: Seconds until a new attempt is accepted.
        unlock: Optional channel through which the client can leave the lock.
    """

    code = "too_many_attempts"

    def __init__(
        self,
        message: str = None,
        retry_after: int = 0,
        status=429,
        unlock: Optional[str] = None,
    ):
        """Initialize a lock response and its optional unlock channel."""
        super().__init__(message or "Too many failed login attempts, try again later.", status=status)
        self.retry_after = max(1, int(retry_after))
        self.unlock = unlock


class LoginChallengeRequired(AuthException):
    """The login must carry proof of work before evaluating the password."""

    code = "challenge_required"

    def __init__(self, challenge: dict, status: int = 401) -> None:
        super().__init__("Login challenge required", status=status)
        self.challenge = challenge

    def payload(self) -> dict:
        """Return the challenge fields of the HTTP body."""
        return dict(self.challenge)


class AuthExpired(AuthException):

    def __init__(self, message: str = None, status=410):
        super().__init__(message or "Gone: Authentication Expired.", status=status)


#### Token validation
# One class per reason a Navigator JWT is rejected. Each keeps the base class
# ``decode_token`` raised before the split, except a bad signature, which was
# reported as ``AuthExpired`` and is now an ``InvalidAuth``.
class TokenExpired(AuthExpired):
    """The token is past its ``exp`` claim."""

    code = "token_expired"


class InvalidTokenSignature(InvalidAuth):
    """The signature does not match the verification key."""

    code = "invalid_signature"


class MalformedToken(FailedAuth):
    """The token cannot be parsed as a JWT."""

    code = "malformed_token"


class InvalidIssuer(InvalidAuth):
    """The ``iss`` claim is not the expected issuer."""

    code = "invalid_issuer"


class InvalidAudience(InvalidAuth):
    """The ``aud`` claim does not include the expected audience."""

    code = "invalid_audience"


class MissingTokenClaim(InvalidAuth):
    """A required claim (``iss``, ``aud``, ...) is absent."""

    code = "missing_claim"


class TokenNotYetValid(InvalidAuth):
    """The token is used before its ``nbf`` or ``iat`` claim."""

    code = "token_not_yet_valid"


#### Second factor (FEAT-106)
class MfaSignal(AuthException):
    """Terminal outcome of the BasicAuth second-factor hook (FEAT-106, D1)."""

    def payload(self) -> dict:
        """Return the JSON body of the HTTP response without session material."""
        raise NotImplementedError


class MFARequired(MfaSignal):
    """Credentials are valid, but a second factor is owed."""

    def __init__(
        self,
        challenge: str,
        providers: list[str],
        preferred: str,
        expires_in: int,
        status: int = 401,
    ):
        super().__init__("Second factor required", status=status)
        self._challenge = challenge
        self.providers = list(providers)
        self.preferred = preferred
        self.expires_in = int(expires_in)

    def payload(self) -> dict:
        """Return the required-second-factor challenge envelope."""
        return {
            "mfa_required": True,
            "challenge": self._challenge,
            "providers": list(self.providers),
            "preferred": self.preferred,
            "expires_in": self.expires_in,
        }


class MFARefused(MfaSignal):
    """The MFA layer refused the login and therefore fails closed."""

    STRONG_FACTOR_REQUIRED = "strong_factor_required"
    NO_FACTOR_AVAILABLE = "no_factor_available"
    MFA_UNAVAILABLE = "mfa_unavailable"

    def __init__(self, code: str, message: str = None, status: int = 403):
        super().__init__(message or code, status=status)
        self.code = code

    def payload(self) -> dict:
        """Return the safe refusal response body."""
        return {"error": self.code, "message": self.message}
