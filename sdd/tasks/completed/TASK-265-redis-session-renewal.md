# TASK-265: Commit renewal and guard ordinary Redis session saves

**Status**: done

Delivered in navigator-session 1.2.0, commit b5241c3. The upstream task packet and implementation are part of the published revision.

- [Upstream task](https://github.com/phenobarbital/navigator-session/blob/1.2.0/sdd/tasks/completed/TASK-265-redis-session-renewal.md)
- [Release and distribution build](https://github.com/phenobarbital/navigator-session/actions/runs/51412603414)

Validated with `pytest -q tests` on the release sources using a private Redis 7 server: 380 passed. Verified wheel and sdist in the PyPI simple index.
