"""Hash and verify local passwords and offload password work."""

import asyncio
import base64
import contextvars
import functools
import hashlib
import secrets
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Optional, TypeVar

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from navigator_auth.conf import AUTH_PWD_ALGORITHM, AUTH_PWD_DIGEST, AUTH_PWD_LENGTH
from navigator_auth.exceptions import AuthException

ARGON2ID = "argon2id"
PBKDF2_SHA256 = "pbkdf2_sha256"
T = TypeVar("T")
# Not bound to an event loop, so the limit of four holds for the whole process.
_workers = ThreadPoolExecutor(max_workers=4, thread_name_prefix="navauth-password")


def hash_pbkdf2(
    password: str,
    token_num: int = 6,
    iterations: int = 600000,
    salt: str | None = None,
) -> str:
    """Return a pbkdf2_sha256$iterations$salt$hash string."""
    if not salt:
        salt = secrets.token_hex(token_num)
    key = hashlib.pbkdf2_hmac(
        AUTH_PWD_DIGEST,
        password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
        dklen=AUTH_PWD_LENGTH,
    )
    encoded = base64.b64encode(key).decode("utf-8").strip()
    return f"{PBKDF2_SHA256}${iterations}${salt}${encoded}"


def hash_password(password: str) -> str:
    """Hash a password with the configured writer and a fresh random salt."""
    if AUTH_PWD_ALGORITHM == PBKDF2_SHA256:
        return hash_pbkdf2(password)
    if AUTH_PWD_ALGORITHM == ARGON2ID:
        kdf = Argon2id(
            salt=secrets.token_bytes(16),
            length=32,
            iterations=1,
            lanes=1,
            memory_cost=47104,
        )
        return kdf.derive_phc_encoded(password.encode("utf-8"))
    raise AuthException("Unsupported password algorithm")


def hash_with_overrides(
    password: str,
    token_num: int = 6,
    iterations: Optional[int] = None,
    salt: Optional[str] = None,
) -> str:
    """Use PBKDF2 for explicit iterations or salt, otherwise the configured writer."""
    if iterations is None and salt is None:
        return hash_password(password)
    return hash_pbkdf2(password, token_num, iterations=600000 if iterations is None else iterations, salt=salt)


def verify_password(stored: str, password: str) -> bool:
    """Check by stored prefix in constant time. Empty passwords never match.

    Raises:
        AuthException: The value is malformed or its algorithm is unknown.
    """
    if not isinstance(password, str) or not password:
        return False
    if not isinstance(stored, str) or not stored:
        raise AuthException("Invalid stored password")

    if stored.startswith(f"{PBKDF2_SHA256}$"):
        try:
            algorithm, encoded_iterations, salt, encoded_hash = stored.split("$")
            iterations = int(encoded_iterations)
            decoded_hash = base64.b64decode(encoded_hash, validate=True)
            if algorithm != PBKDF2_SHA256 or iterations <= 0 or not salt or len(decoded_hash) != AUTH_PWD_LENGTH:
                raise ValueError
            # An absurd iteration count only overflows once the key is derived.
            candidate = hash_pbkdf2(password, iterations=iterations, salt=salt)
        except (OverflowError, TypeError, ValueError) as exc:
            raise AuthException("Invalid stored password") from exc
        return secrets.compare_digest(stored, candidate)

    if stored.startswith(f"${ARGON2ID}$"):
        try:
            empty, algorithm, version_field, parameters, salt_field, hash_field = stored.split("$")
            version_name, encoded_version = version_field.split("=", 1)
            parameter_values = {}
            for parameter in parameters.split(","):
                name, value = parameter.split("=", 1)
                if name in parameter_values:
                    raise ValueError
                parameter_values[name] = int(value)
            if (
                empty
                or algorithm != ARGON2ID
                or version_name != "v"
                or int(encoded_version) != 19
                or set(parameter_values) != {"m", "t", "p"}
                or any(value <= 0 for value in parameter_values.values())
            ):
                raise ValueError
            padding = "=" * (-len(salt_field) % 4)
            salt = base64.b64decode(salt_field + padding, validate=True)
            padding = "=" * (-len(hash_field) % 4)
            expected = base64.b64decode(hash_field + padding, validate=True)
            if not salt or not expected:
                raise ValueError
            Argon2id(
                salt=salt,
                length=len(expected),
                iterations=parameter_values["t"],
                lanes=parameter_values["p"],
                memory_cost=parameter_values["m"],
            )
        except (OverflowError, TypeError, ValueError) as exc:
            raise AuthException("Invalid stored password") from exc
        try:
            Argon2id.verify_phc_encoded(password.encode("utf-8"), stored)
        except InvalidKey:
            return False
        return True

    raise AuthException("Invalid stored password")


def needs_rehash(stored: str) -> bool:
    """Return True only for PBKDF2 with the Argon2id writer selected."""
    return AUTH_PWD_ALGORITHM == ARGON2ID and isinstance(stored, str) and stored.startswith(f"{PBKDF2_SHA256}$")


async def run_password_work(func: Callable[..., T], *args: Any, **kwargs: Any) -> T:
    """Run a hashing function in a thread, at most four at a time per process."""
    call = functools.partial(contextvars.copy_context().run, func, *args, **kwargs)
    return await asyncio.get_running_loop().run_in_executor(_workers, call)
