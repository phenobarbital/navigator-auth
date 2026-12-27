---
title: Password hashing
summary: Choose the password writer and migrate BasicAuth and OAuth2 logins safely.
---

# Password hashing

## Purpose

navigator-auth reads a stored password by its prefix, not by the active writer. It accepts
legacy `pbkdf2_sha256$80000$<salt>$<base64>` hashes, newly written
`pbkdf2_sha256$600000$<salt>$<base64>` hashes, and Argon2id PHC strings. The active writer
only selects the format for a first password and for password changes, administrator resets,
self-service recovery, and first-access invitations.

After a correct local BasicAuth or OAuth2 password check, a stored PBKDF2 hash is upgraded
to Argon2id only when `AUTH_PWD_ALGORITHM=argon2id`. The conditional database update happens
before the MFA gate. An upgrade is not a password change: it does not revoke sessions, bump the
security generation, or remove trusted devices. MFA-management current-password checks use the
same prefix-selected verification, off the event loop.

## Public API

- [`hash_password` and `hash_pbkdf2`](ref:navigator_auth.libs.passwords) — write with the active
  writer or explicitly write PBKDF2.
- [`verify_password` and `needs_rehash`](ref:navigator_auth.libs.passwords) — verify from the
  stored prefix and decide whether a successful PBKDF2 login should upgrade.
- [`run_password_work`](ref:navigator_auth.libs.passwords) — await password work outside the
  event loop.

## Configuration & Parameters

`AUTH_PWD_ALGORITHM` defaults to `argon2id`. Its only valid values are `argon2id` and
`pbkdf2_sha256`; another value raises `ConfigError` while configuration is loaded.

Argon2id writes `$argon2id$v=19$m=47104,t=1,p=1$<salt>$<hash>`: 46 MiB (47104 KiB), one
iteration, one lane, a 16-byte random salt, and a 32-byte output. PBKDF2 writes use SHA-256,
a six-byte random salt, a 32-byte output, and 600,000 iterations. The reader also preserves
compatibility with the 80,000-iteration PBKDF2 format written through 1.0.0.

Use `hash_password(password)` when the configured writer is intended. Use
`hash_pbkdf2(password, token_num=6, iterations=600000, salt=None)` for an explicit PBKDF2
format; the compatibility `set_basic_password` and `IdentityProvider.set_password` helpers also
select PBKDF2 when an explicit iteration count or salt is supplied. `verify_password(stored,
password)` rejects malformed or unknown stored values, and `needs_rehash(stored)` is true only
for a PBKDF2 value while the Argon2id writer is active.

## Usage Examples

Deploy every node with the new reader before enabling the new writer. Keep the compatibility
stage short because new PBKDF2 hashes use 600,000 iterations and older nodes verify them on
their event loop.

```ini
# Step 1: deploy version 1.1.0 to every node with the compatible writer.
AUTH_PWD_ALGORITHM=pbkdf2_sha256

# Step 2: after every node can read both formats, switch the whole deployment.
AUTH_PWD_ALGORITHM=argon2id
```

Application code that calls the hashing API directly must await the bounded worker:

```python
from navigator_auth.libs.passwords import hash_password, run_password_work

stored_password = await run_password_work(hash_password, password)
```

## Gotchas

- Do not roll back to a release below 1.1.0 after users have upgraded to Argon2id: those older
  readers cannot read their hashes, so affected users remain locked out until a password reset.
  There is no automatic conversion back to PBKDF2 and no bulk rewrite of inactive users.
- Four password jobs may run concurrently. At 46 MiB per Argon2id job, reserve 184 MiB nominal
  process memory for hashing. The jobs run in a dedicated pool of four threads, so the limit
  also holds when requests are cancelled or several event loops run.
- A password upgrade changes the MFA challenge context digest. A challenge opened on one device
  can therefore return `stale_challenge` after a successful login on another device; retry the
  login to obtain a new challenge.
- Argon2id requires OpenSSL 3.2 or newer. The `cryptography` wheels include it, but a build
  linked to an older system OpenSSL raises `UnsupportedAlgorithm`. Argon2id is not FIPS-approved;
  deployments that require FIPS should keep `pbkdf2_sha256` selected.

## Related

- [First-access invitations](first-access-invitation.md) — a first-access completion writes the
  password with the active writer.
