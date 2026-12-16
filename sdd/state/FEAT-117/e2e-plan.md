---
schema_version: 1
feature_id: FEAT-117
spec_path: sdd/specs/oauth2-federated-device-authorization.spec.md
policy: required
targets: {}
scenarios:
  - id: federated-device-approval
    tier: deterministic
    target_ids: []
    required: true
    node_ids:
      - tests/test_oauth2_introspection_device_integration.py::test_full_device_flow[azure]
      - tests/test_oauth2_introspection_device_integration.py::test_full_device_flow[adfs]
    timeout_s: 120
    prerequisites: []
    assertions:
      - Device issuance, verification review, upstream login, the registered Azure or ADFS callback and the renewed review all run through real Navigator routes with a cookie jar, a fake clock and mocked upstream transports.
      - The ADFS node runs with SAML relay enabled, so handling only at the dispatcher cannot pass.
      - No bearer token travels in a browser redirect, a log line or a form field.
      - No token is issued before an explicit, session-bound Allow; the decision nonce is single-use.
      - Exactly one PKCE S256 token exchange succeeds; the public panel token lives at most 600 seconds and carries no refresh token.
      - Captured synthetic requests match the documented §10 integration fields.
run_timeout_s: 600
---

# FEAT-117 federated device approval: deterministic E2E plan

This plan is the canonical plan for spec
`sdd/specs/oauth2-federated-device-authorization.spec.md` (`e2e.policy: required`,
`e2e.scenario_ids: [federated-device-approval]`). The scenario ID and policy
match the spec frontmatter exactly.

## Scenario

`federated-device-approval` is the spec §4 deterministic scenario. Its node IDs are
the two parametrized cases TASK-232 froze for `test_full_device_flow`, one for each
upstream provider (`azure`, `adfs`). Both collect from the feature branch:

```
pytest --collect-only -q tests/test_oauth2_introspection_device_integration.py
```

The scenario runs in process, with no external target (`targets: {}`). It uses
in-memory storages, a fake clock and stubbed IdP transports, so it needs no live
credentials, no Redis and no network. It has no live tier, so the default
`budget` is never consumed.

## Not covered by this gate

These spec §4 deployment checks are exploratory, outside CI, and are recorded
separately before each supported deployment is enabled. They are not part of
this plan and can never satisfy or block it:

- Azure and the ADFS deployment on staging, with real provider round trips.
- Keyboard and screen-reader checks of the four device screens.
- The §10 browser and origin matrix (issuance, polling and protected API results
  for each supported origin).

The other tests in the module (`test_device_user_id_survives`,
`test_introspect_reflects_revocation`, `test_device_then_revoke_grant_cascade`)
are controls that the feature-tier test contract covers. They are left out of
this scenario so each node ID belongs to exactly one scenario.
