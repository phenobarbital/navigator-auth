> Migration 002 moves OAuth2 columns off `auth.clients` into `auth.oauth_clients`.
> Use [the managed upgrade guide](../wiki/oauth2/oauth-clients.md).
> Do not run this historical patch manually.

The historical `ALTER TABLE auth.clients` patch was removed: running it would
add back columns that the tenant model no longer accepts.
