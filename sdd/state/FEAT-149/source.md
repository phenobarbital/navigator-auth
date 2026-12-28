---
kind: inline
jira_key: null
fetched_at: 2026-12-28T23:34:46Z
summary_oneline: Audited, short-lived JWT impersonation issued through gen_token with kind negotiation
---

short-lived-tokens -- For "Audited, short-lived user impersonation"

Summary: Support staff need to see what a user sees. Today the only way is the gen_token login ticket. The ticket is safe to carry since v2, but it opens an ordinary full-length session that does not say who is really acting. This proposal adds an impersonation token: a short JWT for the target user, with its own issuer, that names the administrator, depends on a server record that can be ended at any time, and is written to an audit table before it exists. The session is built in memory on each request and never stored, so it cannot outlive the record or lose the marker (reproduced, F007). Reusing BasicAuth.open_session is not possible: it overwrites the live session of the administrator or of the user (reproduced, F002).

Idea is re-using gen_token but with a selection between current TrocToken (with reduced duration to 1 hour by default) and short-lived jwt tokens used only for administrative purposes (Superuser or admin groups) returning things like impersonation_id, token, token_type, expires_at, actor, subject. Instead of a new endpoint, re-use the existing "gen_token()" with a new parameter for kind negotiation, used to generate a JWT token.

Token: a JWT with issuer urn:Navigator:impersonation, impersonated_by (the actor's user id) and impersonation_id, and no session id.

An event (tracked by AuditLog): ImpersonationStarted and ImpersonationEnded, without the token or the session id. If not built: applications must poll the table to notify or alert.

A potential audit table for recording the impersonation sessions for audit purposes.

> Note: F002 and F007 above are the requester's references to an earlier investigation that is not in this
> repository. They are treated as claims to verify, not as findings of this run.
