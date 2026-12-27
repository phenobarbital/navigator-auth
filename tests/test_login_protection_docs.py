"""Keep the user guide aligned with the login contract."""

from pathlib import Path


def test_login_protection_page_lists_every_setting() -> None:
    """Document all six device settings, the global limit and client field names."""
    page = Path(__file__).resolve().parents[1] / "wiki/users/login-attack-protection.md"
    content = page.read_text(encoding="utf-8")

    for setting in (
        "AUTH_LOGIN_DEVICE_COOKIE",
        "AUTH_LOGIN_CHALLENGE_ATTEMPTS",
        "AUTH_LOGIN_POW_BITS",
        "AUTH_LOGIN_DEVICE_TTL",
        "AUTH_LOGIN_UNKNOWN_USERS",
        "AUTH_LOGIN_UNLOCK_TTL",
        "AUTH_LOGIN_MAX_ATTEMPTS",
    ):
        assert setting in content

    for client_name in ("nav_login_device", "pow", "unlock_code"):
        assert client_name in content
