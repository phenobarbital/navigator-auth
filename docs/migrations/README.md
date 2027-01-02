# Database migrations

navigator-auth ships its PostgreSQL DDL as an ordered catalog of idempotent SQL
files under `navigator_auth/migrations/sql/<set>/NNN_description.sql`. They are
applied by an explicit, operator-run command, never at application startup:

```bash
navauth self upgrade
```

## Running

```bash
navauth self upgrade                      # apply every pending file of every set
navauth self upgrade --set vault --set identity   # only some sets (repeatable)
navauth self upgrade --check              # change nothing; report applied/pending/changed
```

Flags: `--check`, `--dsn`, `--user`, `--set NAME` (repeatable), `--runtime-role`
(default `DBUSER`), `--reapply-changed`, `--fail-fast`, `--repair-vault`, `-v`.

**Credentials.** The command needs an *admin* principal able to create tables and
to grant privileges. The DSN is resolved in this order:

1. `--dsn`
2. `AUTH_ADMIN_DSN`
3. `--user` / `AUTH_ADMIN_USER` plus `AUTH_ADMIN_PWD` (or an interactive prompt)
4. the application's `default_dsn`, with a notice

Never put the password on the command line. The DSN and password are never printed.

**Runtime role and grants.** After the files are applied the command grants the
application role (`--runtime-role`, default `DBUSER`) `SELECT, INSERT, UPDATE,
DELETE` on the tables each set owns and `USAGE, SELECT` on their sequences. No
default privileges are assumed, so the admin principal must itself be able to
grant these. The applied-migration ledger is `<AUTH_DB_SCHEMA>.schema_migrations`
(`GRANT SELECT ... TO PUBLIC`).

**`--check` in CI.** Exit code `1` means something is pending, changed, or the
runtime role lacks access.

**Exit codes.**

| Code | Meaning |
|---|---|
| `0` | everything applied / nothing pending |
| `1` | `--check` found pending, changed or missing-access items |
| `2` | at least one file failed, or a grant could not be applied |
| `3` | configuration or connection error (DSN, unknown role, bad set) |

**Repairing blocked postconditions.** Some files refuse to be recorded until the
data is in a state they can handle; fix the data and simply re-run (an ordinary
re-run retries failed files):

- identity `006`: rows missing `identity_id`, views that depend on the legacy
  `uid` column, or duplicate rows.
- identity `008`: an existing `auth.vw_users` without an `organizations` column.
  Deployments customise this view, so it is never overwritten: append the column
  at the end of your own definition with `CREATE OR REPLACE VIEW`.
- OAuth2 `001`: rows with a NULL `client` or `client_name`.

A file whose checksum changed after being applied is skipped and reported; use
`--reapply-changed` to run it again.

**Repairing vault secrets.** The session vault only opens envelope v2 blobs. A
secret stored in any other format (a pre-1.0 v1 blob, a truncated value) logs
`Vault secret failed integrity check: ... error=UnsupportedFormatError` on every
login and is skipped. Every run, `--check` included, lists those rows (when the
`vault` set is selected) without changing them or the exit code:

```
unreadable  vault/user=35 key=account (unsupported format)
vault: 1 secret(s) in an unsupported format; run `navauth self upgrade --repair-vault` to quarantine them
```

`navauth self upgrade --repair-vault` quarantines them, all in one transaction:
the blob is kept, the row is soft-deleted (`deleted_at`) and an
`operation='quarantine'` row with `session_id = 'run:<run_id>'` is written to
`auth.user_vault_audit`. The user can then store the secret again. A failed
repair exits with code `2`.

- v1 blobs are still recoverable: if the master key that wrote them is
  configured, run `navigator-vault migrate` (navigator-session) **before**
  repairing, and the values are converted instead of quarantined.
- Rows failing with `UnknownKeyVersionError` or `VaultIntegrityError` are never
  touched; they point at a missing or wrong master key, not at bad data.
- Reserved `mfa:` keys are out of scope.
- To undo a quarantine, clear `deleted_at` on the row (possible while the user
  has not stored a new secret under the same key).

## Index

| Set | File | Feature | What it changes |
|---|---|---|---|
| vault | `001_create_vault_tables.sql` | FEAT-001 | Session Vault tables (`user_vault_secrets`, `user_vault_audit`, `vault_key_registry`) |
| vault | `002_vault_crypto_hardening.sql` | FEAT-099 | Schema changes for the v2 envelope format |
| identity | `001_identity_credentials.sql` | — | Credential columns on `auth.user_identities` |
| identity | `002_identity_id_token.sql` | FEAT-096 | `id_token` column |
| identity | `003_identity_key_version_integer.sql` | FEAT-099 | `key_version` widened to `INTEGER` |
| identity | `004_identity_base_columns.sql` | FEAT-103 | Base columns required by the `UserIdentity` model |
| identity | `005_identity_legacy_uid_default.sql` | FEAT-103 | Legacy `uid` column made self-filling |
| identity | `006_identity_drop_legacy_uid.sql` | — | Drops the legacy `uid` column (guarded by postconditions) |
| identity | `007_public_api_keys_expiration.sql` | FEAT-127 | `expiration` column on `public.api_keys` when the table exists without it; revoked keys are expired |
| identity | `008_vw_users.sql` | — | `auth.user_attributes` table and `auth.vw_users` view, each created only when absent; an existing view is never replaced |
| identity | `009_api_keys_expiration.sql` | FEAT-138 | `duration_days` and `expires_at` on `auth.api_keys` when the table exists without them; existing keys expire 180 days after the migration |
| identity | `010_api_keys_rotation.sql` | FEAT-144 | `rotated_from` and unique partial index `uq_api_keys_rotated_from` on `auth.api_keys` when the table exists |
| identity | `011_azure_identity_tenant.sql` | FEAT-144 | `azure_tenant_id` column and lookup index `idx_user_identities_azure_resource` on `auth.user_identities`; existing links stay unbound |
| identity | `012_api_keys_jti.sql` | FEAT-153 | Nullable `jti` column on `auth.api_keys` when the table exists; a key without it has no bearer JWT |
| passkey | `001_passkey_credentials.sql` | FEAT-101 | WebAuthn credential and handle tables |
| mfa | `001_mfa_tables.sql` | FEAT-106 | MFA policy, enrollment, backup-code, trusted-device, audit, and security tables |
| mfa | `002_mfa_secrets.sql` | FEAT-106 | Encrypted MFA seed storage and vault-seed relocation |
| oauth2 | `001_oauth2_schema.sql` | FEAT-110 | OAuth2 clients, policies, tokens, grants, device codes, client access (FEAT-093/094/095), no seed data |
| oauth2 | `002_oauth_clients.sql` | FEAT-136 | Moves OAuth2 registrations to `oauth_clients`; purges tokens, grants and DCR rows. Requires 001 applied |
| oauth2 | `003_oauth_resources.sql` | FEAT-152 | Adds tenant resource and client binding registries after 002 |
| invitations | `001_user_invitations.sql` | FEAT-125 | Hash-only, single-use user invitations |

Migration `oauth2/003_oauth_resources.sql` requires a recorded 002 and its
`oauth_clients` table. The runner verifies the resource and binding columns,
tenant keys, constraints, and indexes before recording 003. It grants the
runtime role SELECT on both tables and reports write privileges as an error.
Use the admin connection to change resources or bindings.

On disposable PostgreSQL, verify a fresh OAuth2 install and an upgrade from
recorded 002. Confirm both tables are readable by the runtime role, writes
fail, and a binding across tenants fails. Repeat the upgrade with an alternate
`AUTH_DB_SCHEMA` and verify that a second run applies no files and preserves data.

## Adding a migration

1. Create `NNN_description.sql` in the set directory under
   `navigator_auth/migrations/sql/<set>/`. The catalog discovers it; there is no
   registration step.
2. Make it idempotent: `IF NOT EXISTS`, and `DO` blocks guarded on `to_regclass`
   or catalog lookups. Model it on `identity/004_identity_base_columns.sql`.
3. Use the `{schema}` / `{users_table}` placeholders for templated objects.
4. Do not write `BEGIN` / `COMMIT`, and do not use `CREATE INDEX CONCURRENTLY`:
   each file runs in a single transaction.
5. A conditional early return must come with a postcondition in
   `navigator_auth/migrations/checks.py`, so a skipped file is never recorded as
   done.
6. New application tables must extend
   `navigator_auth/migrations/access.py::RUNTIME_TABLES` so the runtime role is
   granted access.
7. Add the row to the Index above (a test enforces it).

## Upgrading from <= 0.29

- Application startup no longer migrates. Until you run `navauth self upgrade`
  you get one warning at boot (and `PasskeyAuth` refuses to start without its
  tables). The warning covers only the sets your configuration uses: `vault` and
  `identity` always, `passkey` / `oauth2` when a configured backend names them, and
  `mfa` when `AUTH_BASIC_2FA_ENABLED` is on.
- Only one upgrade runs at a time. A second `navauth self upgrade` waits up to 30 s
  for the first to finish, then exits with code 2 ("another migration run holds the
  advisory lock").
- A failed file does not stop the run: later files are still attempted (they are
  idempotent and guarded) and the failed one is retried by the next run. Use
  `--fail-fast` to stop at the first failure.
- The first run on an existing database re-runs the idempotent files and
  records them in the ledger.
- The OAuth2 patch is now a managed migration with no seed data; rows with NULL
  `client` / `client_name` must be repaired before it can be recorded.
