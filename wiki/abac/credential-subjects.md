---
title: Credential constraints for ABAC resource policies
summary: Limit a resource rule to a verified request method, a key owner or one issued key.
---

# Credential constraints for ABAC resource policies

## Purpose

Use `subjects.auth_methods` and `subjects.api_keys` to narrow one resource rule to
requests that arrive with a verified credential of a given kind, owner or issued key.
A constraint applies only to the rule it sits on. It never opens a route to API keys,
and it never changes how other rules are read.

A rule that does not match a request has no effect on that request. So a constrained
rule cannot stop an independent grant that also matches. For exclusive access, start
with `defaults: effect: deny`, then remove or narrow every other rule that covers the
same resource and action.

## Public API

- [`SubjectSpec`](ref:navigator_auth.abac.policies.resources) validates the two selectors and matches a request against them.
- [`CredentialSubjectError`](ref:navigator_auth.abac.policies.resources) reports invalid configuration with a fixed message that never echoes the input.
- [`PolicyEvaluator`](ref:navigator_auth.abac.policies.evaluator) serializes constrained rules for the native engine and keys its cache on the verified credential.
- [`APIKeyAuth`](ref:navigator_auth.backends.api) validates each key request and publishes the verified owner and device.

## Configuration & Parameters

Both selectors go under `subjects` of a resource policy. A selector written at the top
of a policy entry is rejected. A classic row (`resource` in the singular, or a
`policy_type` other than `resource`) that carries a selector is rejected with
`Credential subject selectors require a resource policy`, and is never loaded with the
selector dropped.

| Field | Shape | Meaning |
|---|---|---|
| `subjects.auth_methods` | nonempty list | Exact values from `apikey`, `bearer`, `cookie`, `django`, `partner`, `token`. The request matches when its verified mechanism is listed. |
| `subjects.api_keys` | nonempty list of objects | Each entry has an integer `user_id` and an optional `device_id`. |

Rules for `api_keys` entries:

- `user_id` is an integer. Booleans, numeric strings and values outside the 64-bit range are rejected.
- `device_id` is optional. When present it must be a canonical hyphenated UUID. Uppercase is accepted and stored in lowercase. Surrounding whitespace, braces and UUIDs without hyphens are rejected. `device_id: null` is rejected: omit the field.
- An entry with both fields names one issued key. An entry with `user_id` alone names every key of that owner, so it survives key replacement.
- Entries are alternatives. A request matches the rule when any entry matches it. Two entries never combine into a requirement for two credentials.
- Duplicate entries collapse. Unknown keys inside an entry are rejected, and so are empty lists and empty mappings.
- When `auth_methods` is present and `api_keys` is present, `apikey` must be in `auth_methods`. This applies to owner-only entries too.

How a request is matched. Both engines use the same order:

1. Exclusions (`exclude_users`, `exclude_groups`) veto first.
2. Every credential constraint the rule carries must pass. The request must be authenticated. Its verified mechanism must be in `auth_methods`. For `api_keys`, the request must be an `apikey` request whose verified owner and device match one entry.
3. The existing inclusion predicate (`groups`, `users`, `roles`, and `"*"` for authenticated subjects) must pass. A constrained rule that names no groups, users or roles is decided by step 2 alone.

The mechanism is the one the backend verified for this request. It is not read from the login session's `auth_method`, from `userdata["auth_method"]`, from headers, query strings, or the unverified `_apikey_row` claim. A key request keeps the login `auth_method` unchanged, so select a key with `apikey` in `auth_methods` or with an `api_keys` entry.

Both effects use the same match. A constrained ALLOW grants only the requests it matches. A constrained DENY denies only the requests it matches. An anonymous request never matches a constrained DENY, so that DENY does not deny it.

Action names. `PDP.authorize` maps the HTTP method before evaluation: `GET` and `HEAD` become `uri:read`, `POST`, `PUT` and `PATCH` become `uri:write`, and `DELETE` becomes `uri:delete`. Any other method, such as `OPTIONS`, is evaluated as `uri:read`. Action strings in `actions` are compared verbatim, so write `uri:read`, not `read`.

Opt-in. A policy cannot open a route to API keys. The route must still be marked with `@allow_apikeys()` or `AllowAPIKeysMixin`, as described in [API keys](../users/api-keys.md). A route decorated only with `@apikey_required()` gets the verified owner and device, but no mechanism marker, so every constrained rule fails closed for it.

Native engine. Constrained rules need the native extension to report `CREDENTIAL_SUBJECTS_V1`. See the rollout steps below.

## Usage Examples

The examples below use the fixtures in `tests/test_scope_abac.py`
(`test_credential_subject_matrix`, `test_credential_cache_isolation`) and
`tests/test_pdp_add_policy.py` (`test_credential_policy_activation`). Owner 42 holds
device `a7b3c9d2-1234-5678-abcd-123456789abc` (called device A here) and device
`b7b3c9d2-1234-5678-abcd-123456789abc` (device B). Owner 43 holds device B.

The examples assume two things the policy does not provide. The application serves
`/api/reports/` and marks that route with `@allow_apikeys()`. The `device_id` values
are copied from the key record that the API-key handler lists at `/api/v1/api_keys`.
Replace them with values from your own keys.

### Pair: one issued key

```yaml
version: "1.0"
defaults:
  effect: deny
policies:
  - name: reports_integration
    effect: allow
    resources: ["uri:/api/reports/*"]
    actions: ["uri:read"]
    subjects:
      auth_methods: [apikey]
      api_keys:
        - user_id: 42
          device_id: "a7b3c9d2-1234-5678-abcd-123456789abc"
```

For `GET /api/reports/monthly`:

| Request | Outcome |
|---|---|
| Key of owner 42, device A | Allowed |
| Key of owner 42, device B | Denied by the default. This rule does not match. |
| Key of owner 43, device B | Denied by the default |
| Bearer user in any group | Denied by the default. This rule requires an `apikey` request. |

### Method only

```yaml
  - name: reports_session_users
    effect: allow
    resources: ["uri:/api/reports/*"]
    actions: ["uri:read"]
    subjects:
      auth_methods: [bearer, cookie]
```

A bearer or cookie request to `/api/reports/monthly` is allowed when the subject is
authenticated. Its groups are not checked, because the rule names none. An `apikey`
request is not allowed by this rule.

### Owner only

```yaml
  - name: reports_owner_keys
    effect: allow
    resources: ["uri:/api/reports/*"]
    actions: ["uri:read"]
    subjects:
      auth_methods: [apikey]
      api_keys:
        - user_id: 42
```

Keys of owner 42 on device A and on device B are both allowed. Owner 43 is denied.
When owner 42 receives a new key, the new key matches without any edit.

### Overlapping grant

```yaml
  - name: reports_staff
    effect: allow
    resources: ["uri:/api/reports/*"]
    actions: ["uri:read"]
    subjects:
      groups: ["staff"]
```

Loaded next to `reports_integration`, this rule still allows a bearer user in `staff`.
The pair rule does not match that user, and a rule that does not match has no effect.
Narrowing `reports_integration` cannot remove this grant. To make the key rule
exclusive, remove or narrow `reports_staff`. Otherwise give a matching DENY for those
subjects a priority at least as high as the ALLOW's priority. The native engine
compares the best matching allow and deny by priority. An allow wins only with a
strictly higher priority, so a tie goes to the deny.

### Constrained deny

```yaml
  - name: reports_device_b_blocked
    effect: deny
    resources: ["uri:/api/reports/*"]
    actions: ["uri:read"]
    subjects:
      auth_methods: [apikey]
      api_keys:
        - user_id: 42
          device_id: "b7b3c9d2-1234-5678-abcd-123456789abc"
```

With both rules at the default priority of 0, the key of owner 42 on device B is
denied, even though `reports_integration` covers the same path. The DENY wins the tie.
Owner 42 on device A and any anonymous request are not affected by this DENY.

### Mixed methods with a pair

```yaml
      auth_methods: [apikey, bearer]
      api_keys:
        - user_id: 42
          device_id: "a7b3c9d2-1234-5678-abcd-123456789abc"
```

This rule is valid, but no `bearer` request can match it. A pair requires an `apikey`
request, so `bearer` adds a method that the pair can never satisfy. Use `[apikey]` alone.

## Gotchas

- **Missing or unverified evidence never matches.** A request that is anonymous, has no verified mechanism or has an invalid pair does not match a constrained rule. A constrained ALLOW grants nothing to it. A constrained DENY does not deny it.
- **Login method is not a selector.** `auth_methods` never reads the login session's `auth_method`. A key request keeps the login method unchanged. Select a key request with `apikey`.
- **Decorator-only keys fail closed.** A route marked only with `@apikey_required()` carries the pair but no mechanism, so a constrained rule does not match it.
- **Owners, not usernames.** A pair or owner entry uses the numeric `user_id` of the key owner. The username is not used for these selectors.
- **Cache isolation.** The decision cache keys each credential by mechanism, owner, device and roles. It stores the owner and device IDs only, never the key. Changing any one of them is a cache miss. Repeating an identical request is a hit. In `test_credential_cache_isolation`, the sequence A, B, A produces two misses and one hit. Changing the device, the owner, the method or the roles produces a miss.
- **Batch and hierarchy calls.** Batch filtering (`filter_resources`) does not use the cache. A `check_access` call that passes `owner_reports_to` also skips the cache.
- **Replacing a key.** A full pair names one issued key. Replacing that key means editing the rule to name the new device. An owner-only entry survives the replacement.
- **Revocation.** `APIKeyAuth.authorize()` checks every key request against the live row before `PDP.authorize` runs. A revoked or expired key is refused on its next request, so a cached grant cannot be reused for it. To evict cached decisions by hand, call `PolicyEvaluator.invalidate_cache` with the username or the numeric owner ID. The owner match evicts every variant for that owner.
- **Successful loads clear the cache.** Each successful policy load clears the whole decision cache. A failed load keeps the cache and the active rules.
- **Fixed error text.** Errors use fixed messages such as `Invalid credential subject selector` and `Native credential subjects are unavailable`. Neither the message nor the log shows the rejected value.

## Rejected and failed loads

`subjects` of a resource policy must be a mapping that uses only `groups`, `users`,
`roles`, `exclude_groups`, `exclude_users`, `auth_methods` and `api_keys`, or be
omitted. A list, a string or a misspelled key such as `api_key` is never read as
an unrestricted ALLOW:

- `PolicyLoader`, `PolicyAdapter.adapt_batch` with a resource row, and
  `ResourcePolicy` raise `CredentialSubjectError`
  (`Policy subjects must be a mapping of known keys`), for ALLOW and DENY alike.
  Check existing files before upgrading: a policy that carried an extra key used to
  load through these and now stops the load.
- `YAMLStorage` skips such an ALLOW and keeps such a DENY, so it denies more than
  written. If the entry also carries `auth_methods` or `api_keys`, it raises.

Each membership key takes a name or a list of names. A blank value, a number or a
nested value is refused in the same way, and a DENY that `YAMLStorage` cannot read in
full applies to everyone. A key that looks like subjects placed outside `subjects`
(`Subjects`, `subject` or `users` at the top of an entry) is treated the same;
`PolicyLoader` also refuses a top-level `groups` or `roles`.

`POST /api/v1/abac/check` answers about the caller's own user. Only a superuser may
ask about another user, or pass `groups`, `roles`, `org_id` and `client_id`.

- Both YAML readers, `YAMLStorage` and `PolicyLoader`, raise `CredentialSubjectError` for a selector outside `subjects`, for a constrained entry without a name, for `conditions: null` on a constrained entry, and for a malformed selector. A constrained entry is never skipped silently.
- A batch that contains any rejected constrained row publishes nothing. Startup stages the database and YAML rows together, so a credential subject error in YAML keeps the database rows out too.
- A reload rejected for a credential subject error raises `CredentialSubjectError`. The previous decisions, the index and the tenant evaluators stay in place. The reload status records `Invalid credential subject policy`.
- `PDP.add_policy` re-raises the same error, and changes nothing.

## Rollout and rollback

Deploy the Python code and a rebuilt native extension together. Constrained rules require the rebuilt extension.

1. Rebuild the `rs_pep` extension for the interpreter you deploy. The build hint recorded in `pyproject.toml` is:

   ```bash
   uv run --no-sync --with 'setuptools-rust>=1.10.2' python setup.py build_ext --inplace
   ```

2. Deploy the matching Python code and the rebuilt extension.
3. Verify the capability before adding a constrained rule:

   ```python
   import navigator_auth.rs_pep as rs_pep

   assert getattr(rs_pep, "CREDENTIAL_SUBJECTS_V1", False) is True
   ```

4. Add constrained rules only after the check passes.

If the capability is missing, constrained rules are refused with `Native credential subjects are unavailable` at startup, `add_policy` and reload. Rules without selectors still load, so the existing policies keep working.

To roll back, remove every constrained rule from the YAML files and database first, then reload. Only after that, roll back the Python and native versions. Versions that predate this feature do not enforce these selectors. A rule written for a credential can then match more requests than it was written for.

## Related

- [API keys](../users/api-keys.md) covers route opt-in, key issuance, expiry and revocation.
