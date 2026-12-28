"""Verify the server challenge format at small test difficulties."""

import hashlib

from navigator_auth.libs.login_pow import issue_challenge, leading_zero_bits, verify_solution


def solve(challenge: dict) -> str:
    """Find a bounded test solution for at most eight bits."""
    assert challenge["bits"] <= 8
    for counter in range(100_000):
        solution = f"{challenge['challenge']}.{counter}"
        digest = hashlib.sha256(solution.encode("ascii")).digest()
        if int.from_bytes(digest, "big") < 1 << (256 - challenge["bits"]):
            return solution
    raise AssertionError("fixture search exhausted")


def test_leading_zero_bits() -> None:
    """Boundaries: all-zero digest and first set bit in each of two bytes."""
    assert leading_zero_bits(b"\x00" * 32) == 256
    assert leading_zero_bits(b"\x80" + b"\x00" * 31) == 0
    assert leading_zero_bits(b"\x00\x80" + b"\x00" * 30) == 8


def test_solution_accepted_and_bound_to_username() -> None:
    """A brute-forced solution verifies only for its normalized username."""
    challenge = issue_challenge(" Alice ", 4, now=1_000)
    solution = solve(challenge)

    assert verify_solution("alice", solution, now=1_001) == challenge["challenge"].split(".")[1]
    assert verify_solution("bob", solution, now=1_001) is None


def test_solution_rejects_low_work_expired_tampered() -> None:
    """Reject low work, expiry, signed mutations, invalid counters, and oversized input."""
    challenge = issue_challenge("alice", 8, now=1_000)
    valid_solution = solve(challenge)

    low_work_solution = next(
        f"{challenge['challenge']}.{counter}"
        for counter in range(100)
        if int.from_bytes(
            hashlib.sha256(f"{challenge['challenge']}.{counter}".encode("ascii")).digest(),
            "big",
        )
        >= 1 << (256 - challenge["bits"])
    )
    changed_bits = valid_solution.split(".")
    changed_bits[2] = "7"

    assert verify_solution("alice", low_work_solution, now=1_001) is None
    assert verify_solution("alice", valid_solution, now=1_120) is None
    assert verify_solution("alice", ".".join(changed_bits), now=1_001) is None
    assert verify_solution("alice", f"{challenge['challenge']}.not-a-number", now=1_001) is None
    assert verify_solution("alice", "x" * 257, now=1_001) is None

    minimum = issue_challenge("alice", -1, now=1_000)
    maximum = issue_challenge("alice", 33, now=1_000)
    assert minimum["bits"] == 1
    assert maximum["bits"] == 32
    assert minimum["expires_in"] == 120
