---
id: F010
query_id: Q010
type: git_log
intent: "history of resource handling"
executed_at: 2026-12-30T02:10:00Z
duration_ms: 0
parent_id: null
depth: 0
---

# F010 — Resource indicators arrived with FEAT-095 and the registry with FEAT-142

## Summary

RFC 8707 support landed in TASK-044 of FEAT-095 (OAuth 2.1 for MCP agents). The introspection resource registry landed with FEAT-142 (outbound identity). No later commit relates clients to resources.

## Citations

- path: `navigator_auth/backends/oauth2/backend.py`
  lines: 1-4666
  symbol: `git log`
  excerpt: |
    af51e88 feat(oauth2-for-mcp-agents): TASK-044 — OAuth 2.1 / Claude conformance hardening; cc49e2e fix(oauth2-outbound-identity): resolve the FEAT-142 ledger findings

## Notes

—
