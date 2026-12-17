# TASK-252: Carry every narrowing field through YAMLStorage

**Feature**: FEAT-124 — YAMLStorage keeps every field that narrows a policy
**Spec**: `sdd/specs/fixgroup-d9f95fc7e120.spec.md`
**Status**: done
**Priority**: high
**Estimated effort**: M (2-4h)
**Depends-on**: none
**Assigned-to**: unassigned
**Discovered-from**: `issue:d26745501bcd`

---

## Context

`YAMLStorage` drops subject, resource, object and tenant fields, which widens ALLOW policies. Implements spec §3 Module 1.
This is a security fix. The patch below was prototyped: it fixes every case in spec §1 and leaves all shipped packs unchanged.

---

## Scope

**Ladder**: R7 · reuses `PolicyAdapter._stored_restriction_error`, `SubjectSpec.from_dict` (`resources.py:137`) · est. 75 LOC

- Apply the patch to `yaml_storage.py` and `adapter.py`.
- Update the `_parse_file` and `save_policy` docstrings.
- Write the tests and the CHANGELOG entry.

**NOT in scope**: `documentation/pdp.md` (TASK-253), `PolicyLoader`, strict reload (FEAT-122), and the failing test
`tests/test_policy_adapter_invalid_resources.py::test_adapt_batch_keeps_valid_policies`, which already fails on `dev`.

---

## Files to Create / Modify

| File | Action | Description |
|---|---|---|
| `navigator_auth/abac/storages/yaml_storage.py` | MODIFY | lossless parsing, safe saving |
| `navigator_auth/abac/policies/adapter.py` | MODIFY | classic subjects |
| `tests/test_yaml_storage_lossless.py` | CREATE | tests |
| `CHANGELOG.md` | MODIFY | "Unreleased" entry |

---

## Codebase Contract (Anti-Hallucination)

### Verified Imports
```python
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies.adapter import PolicyAdapter
from navigator_auth.abac.policies.evaluator import PolicyEvaluator
from navigator_auth.abac.policies.resources import ResourceType
from navigator_auth.abac.storages.yaml_storage import YAMLStorage
```

### Existing Signatures to Use
```python
async def YAMLStorage.save_policy(self, policy: dict) -> None      # yaml_storage.py:68
def YAMLStorage._parse_file(path: Path) -> list[dict]              # yaml_storage.py:107, staticmethod
def PolicyAdapter.adapt(policy_dict: dict) -> AdapterResult        # truthy conditions: ALLOW skipped, DENY kept
def SubjectSpec.from_dict(data: dict) -> SubjectSpec               # resources.py:137; set() of each field
ResourcePolicy._subjects, ._resource_patterns, ._actions, ._env_conditions, .org_id, .client_id
```

### Does NOT Exist
- ~~`YAMLStorage._union`~~, ~~`YAMLStorage._infer_type`~~ — this task creates them
- ~~`roles` / `exclude_*` columns in the database table~~

---

## Complexity Contract

```json
{
  "schema_version": 1,
  "targets": [
    {
      "path": "navigator_auth/abac/storages/yaml_storage.py",
      "action": "MODIFY"
    },
    {
      "path": "navigator_auth/abac/policies/adapter.py",
      "action": "MODIFY"
    },
    {
      "path": "tests/test_yaml_storage_lossless.py",
      "action": "CREATE"
    },
    {
      "path": "CHANGELOG.md",
      "action": "MODIFY"
    }
  ],
  "contract_symbols": [
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage._parse_file",
    "sym:navigator_auth/abac/storages/yaml_storage.py#YAMLStorage.save_policy",
    "sym:navigator_auth/abac/policies/adapter.py#PolicyAdapter._adapt_classic",
    "sym:navigator_auth/abac/policies/resources.py#SubjectSpec.from_dict"
  ]
}
```

---

## Implementation Blueprint

### Steps (in order)
1. Apply the three patch blocks — *why*: the parser and the adapter must change together, or classic exclusions stay lost.
2. Update the docstrings — *why*: `_parse_file` documents the accepted keys.
3. Write the tests, then the CHANGELOG entry.

### `navigator_auth/abac/storages/yaml_storage.py` (MODIFY) — part 1
```diff
# occurrences: 1 (verified: grep -cF '    def _parse_file(path: Path) -> list[dict]:' and 'yaml.dump(data, f, default_flow_style=False, sort_keys=False)')
--- a/navigator_auth/abac/storages/yaml_storage.py
+++ b/navigator_auth/abac/storages/yaml_storage.py
@@ -83,8 +83,11 @@
             'version': '1.0',
             'policies': [policy],
         }
+        # safe_dump before opening: a value load_policies() could not read back must
+        # fail here, not leave a file that is silently ignored on load.
+        content = yaml.safe_dump(data, default_flow_style=False, sort_keys=False)
         with open(path, 'w') as f:
-            yaml.dump(data, f, default_flow_style=False, sort_keys=False)
+            f.write(content)
         logger.info(f"Saved policy '{name}' to {path}")
 
     async def reload(self) -> list[dict]:
@@ -103,6 +106,37 @@
     # Internal
     # ------------------------------------------------------------------
 
+    #: ``SubjectSpec`` field -> key of the flat (classic/DB) policy dict.
+    _SUBJECT_KEYS = {
+        'groups': 'groups',
+        'users': 'subject',
+        'roles': 'roles',
+        'exclude_groups': 'exclude_groups',
+        'exclude_users': 'exclude_users',
+    }
+
+    @staticmethod
+    def _union(*values) -> list:
+        """Merge scalar or collection values into one list, in order, without duplicates."""
+        merged = []
+        for value in values:
+            if not value:
+                continue
+            items = value if isinstance(value, (list, tuple, set)) else [value]
+            merged.extend(item for item in items if item not in merged)
+        return merged
+
+    @staticmethod
+    def _infer_type(policy_data: dict) -> str:
+        """Return the entry's policy type; flat classic keys mean a classic policy."""
+        if policy_data.get('policy_type'):
+            return policy_data['policy_type']
+        if policy_data.get('objects'):
+            return 'object'
+        if any(policy_data.get(key) for key in ('resource', 'groups', 'subject')):
+            return 'policy'
+        return 'resource'
+
     @staticmethod
     def _parse_file(path: Path) -> list[dict]:
         """Parse a YAML policy file into PDP-compatible policy dicts.
```
**Why**: `_union` treats a string as one value, so `exclude_users: bob` is no longer split into letters. `safe_dump` runs
before `open`, so a bad value cannot leave a file that loads as nothing.

### `navigator_auth/abac/storages/yaml_storage.py` (MODIFY) — part 2
```diff
# occurrences: 1 (verified: grep -cF "policy_type = policy_data.get('policy_type', 'resource')" navigator_auth/abac/storages/yaml_storage.py)
--- a/navigator_auth/abac/storages/yaml_storage.py
+++ b/navigator_auth/abac/storages/yaml_storage.py
@@ -136,9 +170,16 @@
                 effect_str = policy_data.get('effect', default_effect)
                 effect = 'ALLOW' if effect_str.lower() == 'allow' else 'DENY'
 
-                subjects = policy_data.get('subjects', {})
-                conditions = policy_data.get('conditions', {})
-                policy_type = policy_data.get('policy_type', 'resource')
+                policy_type = YAMLStorage._infer_type(policy_data)
+                raw_subjects = policy_data.get('subjects') or {}
+                subjects = {
+                    field: YAMLStorage._union(raw_subjects.get(field), policy_data.get(flat))
+                    for field, flat in YAMLStorage._SUBJECT_KEYS.items()
+                }
+                resources = YAMLStorage._union(policy_data.get('resources'), policy_data.get('resource'))
+                conditions = policy_data.get('conditions') or {}
+                context = conditions.get('context') or policy_data.get('context') or {}
+                environment = conditions.get('environment') or policy_data.get('environment') or {}
 
                 if policy_type == 'resource':
                     policy_dict = {
@@ -146,11 +187,11 @@
                         'policy_type': 'resource',
                         'effect': effect,
                         'description': policy_data.get('description', ''),
-                        'resources': policy_data.get('resources', []),
+                        'resources': resources,
                         'actions': policy_data.get('actions', []),
-                        'subjects': subjects,
-                        'conditions': conditions.get('context', {}),
-                        'environment': conditions.get('environment', {}),
+                        'subjects': {field: values for field, values in subjects.items() if values},
+                        'conditions': context,
+                        'environment': environment,
                         'priority': policy_data.get('priority', 0),
                         'enforcing': policy_data.get('enforcing', False),
                     }
@@ -160,16 +201,25 @@
                         'policy_type': policy_type,
                         'effect': effect,
                         'description': policy_data.get('description', ''),
-                        'resource': policy_data.get('resources', []),
+                        'resource': resources,
                         'actions': policy_data.get('actions', []),
-                        'groups': subjects.get('groups', []),
-                        'subject': subjects.get('users', []),
-                        'context': conditions.get('context', {}),
-                        'environment': conditions.get('environment', {}),
-                        'conditions': conditions.get('context', {}),
+                        'context': context,
+                        'environment': environment,
+                        'conditions': context,
                         'priority': policy_data.get('priority', 0),
                         'enforcing': policy_data.get('enforcing', False),
                     }
+                    policy_dict.update(
+                        {flat: subjects[field] for field, flat in YAMLStorage._SUBJECT_KEYS.items()}
+                    )
+                    # ObjectPolicy: the adapter builds the resources from these.
+                    policy_dict.update(
+                        {key: policy_data[key] for key in ('objects', 'type') if policy_data.get(key)}
+                    )
+                # Tenant scope: without it the adapter makes the policy global.
+                policy_dict.update(
+                    {key: policy_data[key] for key in ('org_id', 'client_id') if key in policy_data}
+                )
                 # PolicyAdapter decides what to do with restrictions the engine
                 # cannot enforce, so every one of them must reach it.
                 policy_dict['scopes'] = policy_data.get('scopes', [])
@@ -178,6 +228,22 @@
                     for key, value in conditions.items()
                     if key not in ('context', 'environment')
                 }
+                # A subject field nobody reads, or a second context/environment that
+                # differs, is a restriction that would be lost: report it as a condition, so
+                # the adapter skips an ALLOW and keeps a DENY.
+                # A blank field with nobody else included would mean "everyone".
+                included = subjects['groups'] or subjects['users'] or subjects['roles']
+                extra.update(
+                    {
+                        f'subjects.{key}': value
+                        for key, value in raw_subjects.items()
+                        if (value and key not in YAMLStorage._SUBJECT_KEYS) or (value is None and not included)
+                    }
+                )
+                for key, used in (('context', context), ('environment', environment)):
+                    flat_value = policy_data.get(key)
+                    if flat_value and flat_value != used:
+                        extra[key] = flat_value
                 if extra:
                     context = policy_dict['conditions'] or {}
                     if not isinstance(context, dict):
```
**Why this shape**: both entry shapes are merged, and whatever cannot be carried goes into `conditions`, where `adapt` already
skips an ALLOW and keeps a DENY. Do not raise for odd fields: that drops the entry, and dropping a DENY opens access. The
blank-field rule exists because a native ALLOW with a blank `groups:` is skipped today and must not become "everyone".

### `navigator_auth/abac/policies/adapter.py` (MODIFY)
```diff
# occurrences: 1 (verified: grep -cF '        subjects = SubjectSpec.from_dict(subjects_data)' navigator_auth/abac/policies/adapter.py)
--- a/navigator_auth/abac/policies/adapter.py
+++ b/navigator_auth/abac/policies/adapter.py
@@ -254,6 +254,9 @@
         if isinstance(raw_subject, str):
             raw_subject = [raw_subject]
         subjects_data = {"groups": set(policy_dict.get("groups") or []), "users": set(raw_subject)}
+        # Only YAML policies carry these: the DB table has no columns for them.
+        for key in ("roles", "exclude_groups", "exclude_users"):
+            subjects_data[key] = set(policy_dict.get(key) or [])
         subjects = SubjectSpec.from_dict(subjects_data)
 
         # 5. Conditions: none reach the engine; adapt() handles policies that carry them.
```
**Why**: the classic path read only groups and users.

### `tests/test_yaml_storage_lossless.py` (CREATE)
```python
"""YAMLStorage keeps every field that narrows a policy (FEAT-124 M1)."""

from types import SimpleNamespace

import pytest
import yaml

from navigator_auth.abac.policies.adapter import PolicyAdapter
from navigator_auth.abac.policies.evaluator import PolicyEvaluator
from navigator_auth.abac.policies.resources import ResourceType
from navigator_auth.abac.storages.yaml_storage import YAMLStorage

BASE = {"name": "p", "effect": "allow", "resources": ["uri:/a"], "actions": ["uri:read"]}


def _adapt(tmp_path, **entry):
    """Write one YAML entry, parse it and adapt it."""
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump({"version": "1.0", "policies": [{**BASE, **entry}]}))
    parsed = YAMLStorage._parse_file(path)
    assert len(parsed) == 1, "the parser dropped the entry"
    return PolicyAdapter.adapt(parsed[0])


def _allowed(policy, username: str, groups=(), roles=()) -> bool:
    """Ask the real engine whether the user may read uri:/a."""
    evaluator = PolicyEvaluator()
    evaluator.load_policies([policy])
    userinfo = {"username": username, "groups": list(groups), "roles": list(roles)}
    ctx = SimpleNamespace(userinfo=userinfo, store={"userinfo": userinfo}, org_id=1, client_id=1)
    return evaluator.check_access(
        ctx=ctx, resource_type=ResourceType.URI, resource_name="/a", action="uri:read"
    ).allowed


@pytest.mark.parametrize("policy_type", ["policy", "file", "resource"])
@pytest.mark.parametrize("excluded", ["bob", ["bob"]])
def test_yaml_exclude_users_is_enforced(tmp_path, policy_type, excluded):
    result = _adapt(tmp_path, policy_type=policy_type, subjects={"groups": ["*"], "exclude_users": excluded})
    assert not _allowed(result.policy, "bob")
    assert _allowed(result.policy, "alice")


# FILL IN: the same for exclude_groups, and for roles=["boss"] (a user without the role is denied; assert the role holder through
#   result.policy._subjects.roles if the evaluator does not read userinfo["roles"]) — bounded by G1
# FILL IN: test_yaml_object_policy_keeps_objects_and_type — objects=["w1"], type="widget", no resources: pattern widget:w1 — G1
# FILL IN: test_yaml_tenant_is_kept — org_id=5, client_id=3 on "policy" and "resource" — G1
# FILL IN: test_yaml_uncarried_fields_fail_closed — subjects={"user": ["bob"]}; subjects={"groups": None}; nested environment
#   {"hour": [9]} with flat {"dow": [1]}; nested context {"is_manager": True} with flat {"u": 1}. allow: skipped. deny: loaded — G2
# FILL IN: test_yaml_blank_group_with_a_user_still_loads — subjects={"groups": None, "users": ["al"]} allows only "al" — G2
# FILL IN: test_yaml_blank_conditions_keep_the_deny — effect deny, conditions=None: loaded — G2
# FILL IN: test_save_policy_round_trip — async, parametrized over dicts: classic with "!" resource, groups, subject; classic
#   without policy_type; environment; context (both skipped); object with objects/type; tenant; native with roles, is_manager and
#   environment. Compare effect, patterns, _actions, _subjects, _env_conditions, tenant, skipped and the names of
#   additional_policies with PolicyAdapter.adapt(original) — G3
# FILL IN: test_save_policy_rejects_unreadable_values — effect=PolicyEffect.ALLOW raises yaml.YAMLError; tmp_path stays empty
# FILL IN: test_pdp_denies_excluded_user_from_yaml — async; PDP(storage=AsyncMock returning [], yaml_storage=YAMLStorage(tmp_path));
#   "bob" denied after _load_policies() and after reload_policies(). Copy _stub_audit_log and _restore_event_loop from
#   tests/test_pdp_add_policy.py
```
**Why this shape**: asking the real engine proves the restriction is enforced, not just copied.

### `CHANGELOG.md` (MODIFY)
```markdown
# occurrences: 1 (verified: grep -cF '# Unreleased' CHANGELOG.md)
# AFTER — insert below the "# Unreleased" line and its blank line (verified: CHANGELOG.md:1)
- **Security fix — YAML policies lost the fields that restrict them (FEAT-124).** FILL IN: say that classic YAML policies ignored
  roles, exclude_groups and exclude_users; that objects, type, org_id and client_id were dropped; and that policies written by
  save_policy loaded back as "everything for everyone". **Behaviour change:** an ALLOW with an unknown or blank subject field
  is skipped with an ERROR log, and a classic DENY now honours its exclusions, so excluded users are no longer denied.
```
**Why**: both behaviour changes can surprise an operator.

### FILL IN checklist
- [ ] The nine tests listed in the test block
- [ ] `_parse_file` and `save_policy` docstrings
- [ ] CHANGELOG text

---

## Acceptance Criteria

- [ ] Every row of spec §1 is covered by a test.
- [ ] The round trip gives the same authorization for every dict shape.
- [ ] Existing YAML and policy pack tests pass unchanged.

---

## Validation Commands

- `pytest tests/test_yaml_storage_lossless.py -q`
- `pytest tests/test_yaml_storage_double_load.py tests/test_yaml_storage_restrictions.py -q`
- `pytest tests/test_policy_adapter_storage_restrictions.py tests/test_policy_adapter_from_policy.py -q`
- `pytest tests/test_mfa_policy_pack.py tests/unit/handlers/test_auth_crud_policy_pack.py tests/unit/handlers/test_auth_model_policy_pack.py -q`

---

## Agent Instructions

1. Work in the feature worktree, never on `dev` (`parrot sdd worktree ensure --slug fixgroup-d9f95fc7e120 --feature-id FEAT-124`).
2. Read the spec, then check every `Depends-on` task is `"done"` in `sdd/tasks/index/fixgroup-d9f95fc7e120.json`.
3. Verify the Codebase Contract before writing code; correct it first if something moved.
4. Implement from the blueprint, complete every `# FILL IN:` marker, and change no signature or path it fixes.
5. Run the Validation Commands, then commit only the files this task lists.
6. Close with `parrot sdd task close TASK-<NNN> fixgroup-d9f95fc7e120 verified` and fill in the Completion Note.

---

## Completion Note


- Task: TASK-252
- Feature: fixgroup-d9f95fc7e120
- Implementation SHA: 84c05cf94afd213d488e6257b82df0bbfe3a2e63
- Closed at (UTC): 2026-12-17T00:37:23+00:00
- Fix commits: none

| Metric | Value |
|---|---|
| validation_refs | 1 |
| fix_commits | 0 |
| seat_summary | Seat: sonnet · Backend: native · Model: sonnet · Attempts: 1 · Duration: 87s · Tokens: n/a |
