---
kind: inline
jira_key: null
fetched_at: 2026-12-30T02:10:00Z
summary_oneline: Bind OAuth2 clients to registered resources, carry resource in the device grant, audit client lifecycle and issuance
---

Write a proposal for the changes navigator-auth needs so that three critical ai-parrot issues
(FEAT-1089, "Adecuación de AI-Parrot a navigator-auth 1.0") can be closed, including the audit and the
registration nuances of OAuth clients.

- `issue:5a354ef8d09f` — a delegated OAuth identity is accepted without proof that the client is authorized
  for the resource. Issuance binds the requested `resource` into `aud` and checks only the URI format.
  Owner decision (2026-12-30): the evidence must come from navigator-auth, not from a host allowlist.
- `issue:b61844f4c23d` — device-flow logins (CLI and UI) are rejected on every protected HTTP route: device
  tokens carry `aud="user"` because the device grant has no `resource`. ai-parrot ships a host-listed
  workaround (`PARROT_AUTH_DEVICE_CLIENTS`).
- `issue:fb0475cfb6dd` — SSO users get 401: external backends publish the provider account id as `user.id`
  and the local id as `user.user_id`. ai-parrot now prefers `user_id`.

Owner answers for this proposal (2026-12-30): resource registry tables; a deployment ceiling for DCR
clients; rollout through an `off | audit | enforce` mode setting.
