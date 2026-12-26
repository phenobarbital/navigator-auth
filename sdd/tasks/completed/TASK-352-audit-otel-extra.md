# TASK-352: Declare the optional OTLP extra and Grafana settings

**Feature**: FEAT-139 - Audit access decisions and failed logins with OpenTelemetry and Grafana
**Spec**: `sdd/specs/audit-log-otel.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: S (< 2h)
**Depends-on**: none
**Assigned-to**: unassigned

## Context

M1 separates packaging from export. The base install must keep its current dependencies even when a host already has the OpenTelemetry API installed. §8 leaves approval of the three version ranges with the maintainer.

## Scope

**Ladder**: R7 · reuses Extras at `pyproject.toml:63`. Does NOT Exist OTLP transport (query: `rg -i 'opentelemetry' navigator_auth pyproject.toml setup.py`). No stdlib, aiohttp or declared package supplies OTLP encoding and export. · est. ~205 LOC

Module estimate for M1: OTLP delivery (G1, G3, G5, AC3, AC4, AC7). Confirm §8 approval before changing dependencies. Declare only the §7 extra and read the four M1 values without connecting, validating credentials or enabling a sink.

**NOT in scope**: Installing into the shared environment, changing the release, lockfiles, login switches and transport logic.

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `pyproject.toml` | MODIFY | Optional otel dependency group |
| `navigator_auth/conf.py` | MODIFY | Inactive destination profile and credentials |

## Codebase Contract (Anti-Hallucination)

Verified on dev at `0e1b619` against §6. Recheck dependency-provided interfaces when their tasks land.

### Verified Imports

```python
from navconfig import config, BASE_DIR  # navigator_auth/conf.py:12
```

### Existing Signatures to Use

`pyproject.toml:39,63–66` separates required packages from optional groups. `navigator_auth/conf.py:770,777,789,801` provides ENABLE_AUDIT_LOG, AUDIT_BACKEND, AUDIT_DSN and the AUDIT_CREDENTIALS alias. The existing config.get(key, fallback=...) pattern reads optional values.

### Does NOT Exist

No `otel` extra or direct OpenTelemetry requirement in pyproject.toml or setup.py. No `AUDIT_GRAFANA_*` or `AUDIT_OTEL_TARGET` settings in navigator_auth.

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "pyproject.toml",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/conf.py",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/conf.py#ENABLE_AUDIT_LOG"
  ]
}
```

## Implementation Notes

Changes the dependency manifest pyproject.toml. Run exclusively and resolve packages in an isolated environment.

## Implementation Blueprint

### Steps (in order)

1. Record maintainer approval for all three ranges before editing the manifest. The approved feature still lists this separate decision in §8.
2. Check joint resolution and inspect the installed record, scope, trace and HTTP exporter signatures in an isolated enabled environment. Record exact package versions and import paths for the sink task so it can rely on real SDK APIs.
3. Keep raw settings inert at import time so disabled and standard OTLP profiles ignore incomplete Cloud settings.

### `pyproject.toml` (MODIFY)

```toml
# INSERT AFTER the anchor at pyproject.toml:63 (grep -Fxc, occurrences: 1)
# `[project.optional-dependencies]`
otel = [
    "opentelemetry-api>=1.46.2,<2",
    "opentelemetry-sdk>=1.46.2,<2",
    "opentelemetry-exporter-otlp-proto-http>=1.46.2,<2",
]
# FILL IN: verify approved joint resolution and wheel metadata against AC1 and §7.
```

**Why**: The exporter belongs to a separately selected extra. Preserve all existing groups and required dependencies.

### `navigator_auth/conf.py` (MODIFY)

```python
# INSERT AFTER at navigator_auth/conf.py:770 (grep -Fxc, occurrences: 1)
# `ENABLE_AUDIT_LOG = config.getboolean("ENABLE_AUDIT_LOG", fallback=True)`
AUDIT_OTEL_TARGET: str = config.get("AUDIT_OTEL_TARGET", fallback="otlp")
AUDIT_GRAFANA_OTLP_ENDPOINT: str | None = config.get("AUDIT_GRAFANA_OTLP_ENDPOINT")
AUDIT_GRAFANA_INSTANCE_ID: str | None = config.get("AUDIT_GRAFANA_INSTANCE_ID")
AUDIT_GRAFANA_API_TOKEN: str | None = config.get("AUDIT_GRAFANA_API_TOKEN")
# FILL IN: check raw ID and token handling with synthetic values per AC7.
```

**Why**: Keep the instance ID decimal text and preserve credential bytes. Defer validation to enabled sink construction.

### FILL IN checklist

- [ ] `pyproject.toml` — Optional otel dependency group. Confirm approval, versions and metadata under AC1 and §8.
- [ ] `navigator_auth/conf.py` — Inactive destination profile and credentials. Check absent values and credential preservation under AC7.

## Acceptance Criteria

- [ ] AC1, AC5. Base metadata stays unchanged outside the extra. Both isolated installs import the package and preserve legacy reads.
- [ ] AC7. The target defaults to otlp and three Cloud fields default to None. Importing configuration does no network work or secret logging.

## Validation Commands

- `pytest tests/test_audit_backends.py -q`

## Test Specification

Use the existing tenant and backend tests as a base-install smoke test. Inspect built dependency markers and exercise unset and synthetic Cloud values in separate processes. Record the approved SDK signatures without credentials. If approval or joint resolution is missing, report that prerequisite and leave dependencies unchanged.

## Agent Instructions

1. Use the FEAT-139 worktree provisioned by `$sdd-start TASK-352`. Read the approved spec and confirm dependencies are done in `sdd/tasks/index/audit-log-otel.json`.
2. Verify imports, signatures and anchor counts before editing. Refresh any stale contract first. Mark this task in-progress with its start time and commit only the index.
3. Complete every blueprint gap within the listed targets and §3 boundaries. Run the validation commands and save sanitized evidence in `artifacts/logs/`.
4. Commit only the declared changes. Use `parrot sdd task finalize` with real completion evidence and the exact implementation HEAD to record completion and move the task. Commit the resulting SDD state separately.

## Completion Note


- Task: TASK-352
- Feature: audit-log-otel
- Implementation SHA: 6abe06a292629306a7db6104d7deef2e49d66001
- Closed at (UTC): 2026-12-26T18:23:03+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| host_deferred | wheel metadata build and isolated base/enabled installs (AC1, AC5) :: command=build wheel, then install with and without [otel] in clean venvs :: prerequisite=PyPI access and a writable environment |
| lint | not performed by ruff (ruff_not_configured); black made no changes |
| reuse | R2: existing optional-dependencies table and config.get(key, fallback) pattern; no existing otel or AUDIT_GRAFANA symbols |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 98s · Tokens: 96487 total |
