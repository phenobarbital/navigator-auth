"""Release measurements for TrocToken v2 (FEAT-134, AC7).

Codec opening (key routing and claim checks, no I/O)::

    python scripts/troctoken_bench.py codec

Full login against a running deployment, one fresh ticket per sample (each one
consumes a unit of ``TROCTOKEN_ISSUE_BUDGET`` and opens a session)::

    TROCTOKEN_BENCH_COOKIE='<superuser cookie>' \\
    python scripts/troctoken_bench.py login --url https://staging.example.com --userid 42

Only timings and hardware facts are printed, never a credential.
"""
import argparse
import asyncio
import json
import os
import platform
import statistics
import time
from pathlib import Path

import aiohttp


def _report(label: str, samples: list[float], unit: str) -> None:
    cuts = statistics.quantiles(samples, n=100)
    print(f"{label}: n={len(samples)} p50={cuts[49]:.1f} {unit} p95={cuts[94]:.1f} {unit}")


def _hardware() -> str:
    cpuinfo = Path("/proc/cpuinfo")
    lines = cpuinfo.read_text(encoding="utf-8").splitlines() if cpuinfo.exists() else []
    model = next((line.split(":", 1)[1].strip() for line in lines if line.startswith("model name")), "")
    return f"{model or platform.machine()}, {os.cpu_count()} cpus, Python {platform.python_version()}"


def bench_codec(samples: int) -> None:
    """Time ``TrocTokenCodec.open`` over distinct 256 byte and 1 KiB access payloads."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from navigator_auth import conf
    from navigator_auth.libs.troc_keys import TrocKeyRing, _b64url_encode
    from navigator_auth.libs.troctoken import TrocTokenCodec

    key = os.urandom(32)  # throwaway key, used by this process only
    conf.TROCTOKEN_KEYRING = json.dumps(
        {
            "audience": "bench",
            "local_issuer": "nav",
            "keys": [
                {
                    "kid": "bench-1",
                    "issuer": "partner",
                    "purpose": "access",
                    "state": "active",
                    "key": _b64url_encode(key),
                    "subjects": [42],
                }
            ],
        }
    )
    conf.TROCTOKEN_ISSUE_BUDGET = None
    codec = TrocTokenCodec(TrocKeyRing.from_config(), 300)
    header = {"alg": "dir", "enc": "A256GCM", "typ": "troctoken-v2", "kid": "bench-1"}
    protected = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())

    def seal(size: int) -> str:
        now = int(time.time())
        claims = {"iss": "partner", "aud": "bench", "purpose": "access", "sub": "42", "iat": now, "exp": now + 300}
        claims |= {"jti": _b64url_encode(os.urandom(16)), "pad": ""}
        claims["pad"] = "x" * (size - len(json.dumps(claims)))
        iv = os.urandom(12)
        sealed = AESGCM(key).encrypt(iv, json.dumps(claims).encode(), protected.encode())
        return ".".join(
            (protected, "", _b64url_encode(iv), _b64url_encode(sealed[:-16]), _b64url_encode(sealed[-16:]))
        )

    for size in (256, 1024):
        tokens = [seal(size) for _ in range(samples)]
        timings = []
        for token in tokens:
            start = time.perf_counter_ns()
            codec.open(token, purpose="access")
            timings.append((time.perf_counter_ns() - start) / 1000)
        _report(f"codec open, {size} byte payload", timings, "us")


async def bench_login(url: str, userid: int, cookie: str, samples: int) -> None:
    """Issue a ticket per sample and time only ``POST /api/v1/login``."""
    timings = []
    base = url.rstrip("/")
    async with aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar()) as client:
        for _ in range(samples):
            issue = f"{base}/api/v2/user/gen_token/{userid}"
            async with client.post(issue, headers={"Cookie": cookie}, allow_redirects=False) as response:
                if response.status != 200:
                    raise SystemExit(f"gen_token answered {response.status}")
                ticket = (await response.json())["token"]
            headers = {"Authorization": f"TrocToken {ticket}", "X-Auth-Method": "TrocToken"}
            start = time.perf_counter_ns()
            async with client.post(f"{base}/api/v1/login", headers=headers, allow_redirects=False) as response:
                await response.read()
                elapsed = (time.perf_counter_ns() - start) / 1_000_000
                if response.status != 200:
                    raise SystemExit(f"login answered {response.status}")
            timings.append(elapsed)
    _report("full login (client side, network included)", timings, "ms")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    modes = parser.add_subparsers(dest="mode", required=True)
    codec = modes.add_parser("codec")
    codec.add_argument("--samples", type=int, default=10_000)
    login = modes.add_parser("login")
    login.add_argument("--url", required=True)
    login.add_argument("--userid", type=int, required=True)
    login.add_argument("--samples", type=int, default=200)
    args = parser.parse_args()
    if args.mode == "codec":
        bench_codec(args.samples)
    else:
        cookie = os.environ.get("TROCTOKEN_BENCH_COOKIE")
        if not cookie:
            raise SystemExit("Set TROCTOKEN_BENCH_COOKIE to a superuser session cookie.")
        asyncio.run(bench_login(args.url, args.userid, cookie, args.samples))
    print(f"hardware: {_hardware()}")


if __name__ == "__main__":
    main()
