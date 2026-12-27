from navigator_auth.libs.passwords import hash_password, hash_pbkdf2, verify_password


def set_basic_password(password, token_num=6, iterations=None, salt=None) -> str:
    """Hash with the selected writer or PBKDF2 for explicit salt or iterations."""
    if iterations is not None or salt is not None:
        return hash_pbkdf2(
            password,
            token_num,
            iterations=600000 if iterations is None else iterations,
            salt=salt,
        )
    return hash_password(password)


def check_password(current_password, password) -> bool:
    """Verify using the stored prefix and propagate AuthException for corrupt data."""
    return verify_password(current_password, password)
