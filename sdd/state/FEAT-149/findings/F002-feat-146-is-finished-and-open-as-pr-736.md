---
id: F002
query_id: Q018
type: git_log
intent: "Commits and review fixes of FEAT-146"
executed_at: 2026-12-28T23:37:42Z
parent_id: null
depth: 0
---

# F002 — FEAT-146 is finished and open as PR 736

## Summary

FEAT-146 (troctoken-impersonation) is implemented on origin/feat-FEAT-146-troctoken-impersonation: 23 commits, 27 files, 1603 insertions, all five tasks closed in f4d6bad (2026-12-29). PR #736 targets dev, is open, mergeable, with green checks and no review decision. Its spec records the user's decision of no audit table and no migration, which this request reverses.

## Citations

- path: `sdd/specs/troctoken-impersonation.spec.md`
  ref: 9fbed7a (dev)
  lines: 42-42
  symbol: `Non-Goals`
  excerpt: |
    - No audit table and no migration.

- path: `sdd/specs/troctoken-impersonation.spec.md`
  ref: 9fbed7a (dev)
  lines: 356-356
  symbol: `Open Questions`
  excerpt: |
    - [ ] Should impersonation also be written to `AuditLog` (`navigator_auth/abac/audit.py`), beyond the log and event? — *Owner: Jesus Lara*

## Notes

The statement "opens an ordinary full-length session that does not say who is really acting" holds on dev (F003 dev citation) and stops holding once #736 merges.
