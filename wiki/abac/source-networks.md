---
title: Restrict QuerySource API keys to Power BI networks
summary: Require a verified API key, group membership and a trusted source network for one slug.
---

# Restrict QuerySource API keys to Power BI networks

The [example policy](../../examples/querysource_powerbi.yaml) covers GET and POST
on `/api/v1/service/queries/sales_report` through the QuerySource `slug:execute`
check. It also covers other paths that evaluate that same slug and action.
For a URL-only rule, use the exact `uri:/api/v1/service/queries/sales_report`
resource and the applicable `uri:read` and `uri:write` actions in both rules.
That requires the host to enforce ABAC on the URI. Keep the existing slug,
datasource and driver permissions in place.

## Deployment

1. Deploy navigator-auth with its rebuilt `rs_pep` extension. Verify that
   `navigator_auth.rs_pep.SOURCE_NETWORKS_V1` is true in every worker before
   loading network conditions. The new Python loader refuses these rules
   with an older extension.
2. Set `ABAC_POWERBI_ENABLED=true` on the host running `AuthHandler` and enable
   QuerySource policy checks with `QS_PBAC_ENABLED=true`. Keep `powerbi` and
   `authz_powerbi` out of `AUTHORIZATION_BACKENDS` when only key-based access
   is intended. Those entries independently grant sessionless access by IP.
3. Configure `ALLOWED_IP_TRUSTED_PROXIES` with the actual reverse proxy addresses.
   Ensure trusted proxies sanitize forwarding headers. Direct clients cannot
   select a network with a header. Test the observed outbound IP when using a
   gateway.
4. Choose `POWERBI_SERVICE_TAGS` under the auth configuration. The existing
   default includes both `PowerBI` and `PowerQueryOnline`. Set it to `PowerBI`
   to use that tag alone. The startup fetch adds prefixes to any static
   `POWERBI_ALLOWED_IPS` ranges. If it fails, only the configured static ranges
   remain. Service tags identify shared infrastructure and do not establish
   a tenant or workspace identity.
5. Replace `sales_report` in both example rules and install them together in
   the configured QuerySource policy directory. Review competing enforcing
   rules before selecting priorities. Restart workers to load network settings.
6. Send the credential in `X-API-KEY`. Test with the same key inside and outside
   the network, then with a key owned by someone outside `powerbi_users`.
   QuerySource can return 404 on a policy denial. Verify an existing session
   with its usual permissions as well.

## How the rules interact

The first matching enforcing rule wins in descending priority order. The
example grants a verified key owned by a member of `powerbi_users` on the
Power BI network at priority 201. Priority 200 denies all remaining API keys
for that slug. Both rules skip other authentication methods. A broader
enforcing grant that runs first would bypass the pair. Keep any mandatory
denials ahead of both rules and general grants below them.

`conditions.environment.source_networks` takes a nonempty list of registered
network names. Currently `powerbi` is the only name. At least one name must
match the effective client IP. No request, disabled classification or an empty
range set yields no match. The Python equivalent is
`ResourcePolicy(..., environment={"source_networks": ["powerbi"]})`.
The evaluator includes matched names in its cache key and ignores network
claims supplied through user data.

For rollback, remove both rules before reverting the extension. Keep a
separate API-key denial in place if general grants must remain restricted.
