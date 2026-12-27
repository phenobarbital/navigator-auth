from typing import Optional

from navigator_auth.libs.passwords import hash_with_overrides, verify_password


def set_basic_password(
    password: str,
    token_num: int = 6,
    iterations: Optional[int] = None,
    salt: Optional[str] = None,
) -> str:
    """Hash with the selected writer or PBKDF2 for explicit salt or iterations."""
    return hash_with_overrides(password, token_num, iterations, salt)


def check_password(current_password: str, password: str) -> bool:
    """Verify using the stored prefix and propagate AuthException for corrupt data."""
    return verify_password(current_password, password)
