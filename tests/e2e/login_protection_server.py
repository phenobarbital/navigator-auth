"""Test server for the live login-protection tests: BasicAuth only, device mode on.

Started by ``test_login_protection_live.py``, which passes the settings through
the environment. It refuses to start unless device mode is on and mail goes to
the loopback sink of the test, so a run can never send a real e-mail.
"""

import argparse
import sys

from aiohttp import web
from navconfig import config

from navigator_auth import AuthHandler, conf


def main() -> None:
    """Check the effective settings and serve on the loopback interface."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()

    if not conf.AUTH_LOGIN_DEVICE_COOKIE:
        sys.exit("AUTH_LOGIN_DEVICE_COOKIE is not on; the environment was overridden.")
    if config.get("EMAIL_SMTP_HOST", fallback="localhost") != "127.0.0.1":
        sys.exit("EMAIL_SMTP_HOST is not the local sink; refusing to send real mail.")

    app = web.Application()
    auth = AuthHandler(secure_cookies=True, backends=["navigator_auth.backends.BasicAuth"], authz_backends=[])
    auth.setup(app)
    web.run_app(app, host="127.0.0.1", port=args.port, print=None)


if __name__ == "__main__":
    main()
