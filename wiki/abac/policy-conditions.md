---
title: Policy conditions
summary: How conditions of a ResourcePolicy are matched against request attributes
---

# Policy conditions

## Purpose

A **context condition** is an entry of `ResourcePolicy.conditions` other than `is_manager`.
Its key names a request attribute, read by name from the evaluation context, and its value is the
expected value. A resource policy applies only when every context condition holds for the request.

The primary decision enforces these conditions: `PolicyEvaluator.check_access` and
`filter_resources` send them to the Rust engine (`rs_pep`), so `PDP.is_allowed` and the
`ABACMixin` decision see them. The named path (`abac_policy = "<name>"`) also evaluates them in
Python, but it matches differently from the engine (see Gotchas). `ABACMixin` runs the primary
decision first, so the engine's rule decides first.

Context conditions are supported only on a `ResourcePolicy` built in code and registered with the
evaluator. Policies loaded from storage (DB or YAML) do not support them. See Gotchas.

## Public API

- [`ResourcePolicy`](ref:navigator_auth.abac.policies.resource_policy) — `conditions=` argument
- [`PolicyAdapter`](ref:navigator_auth.abac.policies.adapter) — rejects unsupported condition values

## Configuration & Parameters

**Supported values.** A condition value is one of:

- a scalar: `bool`, an `int` that fits in signed 64 bits, a finite `float`, or a `str` that can be
  encoded as UTF-8; or
- a non-empty `list` (or `tuple`) of those scalars, which matches when the attribute equals any item.

`PDP.add_policy` rejects any other value for both ALLOW and DENY policies and names the key in the
error. Rejected shapes include dicts (ranges), `None`, nested lists, an empty list and non-finite
floats. Conditions have no range, regex or negation operators. Use the `environment=` argument for
time-based ranges.

**Keys.** A key must be a non-empty string. `is_manager` is not a context condition: it is the
manager flag of the hierarchy check, and its value must be a `bool`.

**Attribute lookup.** The engine reads each attribute with `getattr(ctx, key, None)`. Only a `bool`,
`int`, `str` or finite `float` is sent. Any other value (a list, an object, `None`) counts as absent.

**Matching.** Each condition is checked against the attribute of the request:

| Attribute | ALLOW policy | DENY policy |
|---|---|---|
| absent | does not match | condition holds (the DENY still applies) |
| present, equal to `expected` (or contained in the list) | condition holds | condition holds |
| present, different | does not match | does not match |

Numbers compare exactly by value, so `1` equals `1.0` while `0.1 + 0.2` does not equal `0.3`. A
`bool` never equals a number or a string, so `True` is not `1`. Strings must match exactly,
including case. A request attribute integer beyond signed 64 bits counts as absent.

**Cache.** The evaluator cache key includes each attribute value together with its Python type
name. A cached decision is never reused for a different value, and `True` and `1` never share one.

**Native extension.** The engine must report `CONTEXT_CONDITIONS_V1 = True`. An extension built
before this feature does not, so loading a policy with context conditions raises
`ValueError` ("Native context conditions are unavailable") and the evaluator keeps its previous
policies.

## Usage Examples

```python
from navigator_auth.abac.pdp import PDP
from navigator_auth.abac.policies.resource_policy import ResourcePolicy

pdp = PDP(storage=storage)  # storage: an AbstractStorage instance

pdp.add_policy(
    ResourcePolicy(
        name="needs_mfa",
        resources=["uri:/secure**"],
        actions=["item:read"],
        subjects={"groups": ["members"]},
        conditions={"mfa": True},
    )
)
```

With this policy, a member of `members` whose token carries `mfa=False` does not match the
policy and is not allowed on `/secure`, and the same member with `mfa=True` is allowed. The attribute `mfa` is read from the
request's evaluation context. The context sets `mfa` to `False` when the token does not carry it.

## Gotchas

- **Named path differs from the engine.** `ResourcePolicy.evaluate_conditions` skips an absent
  attribute for both effects, so an ALLOW with a condition on an attribute the request does not
  carry still matches by name. It also compares with Python `==`, so `True == 1`. The engine
  stops a policy in both cases. Because `ABACMixin` checks the primary decision first, the
  engine's rule decides. Aligning the named path is not part of this feature.
- **A wrong type makes a DENY inert.** A DENY with `{"mfa": "true"}` never applies to `mfa=True`,
  because a string never equals a `bool`.
- **Keys are context attributes, not `userinfo` claims.** A claim such as `department` inside
  `userinfo` is not read by that name. An ALLOW on it never grants, and a DENY on it applies to
  everyone.
- **Other restrictions are rejected.** `PDP.add_policy` rejects a `ResourcePolicy` that has
  `context` or `scopes`, or a `conditions` or `context` value that is not a `dict`, because the
  evaluator would ignore it.
- **Unknown arguments are rejected.** Name who a policy applies to with `subjects=`, and what it
  covers with `resources=`. `groups=`, `subject=`, `objects=`, `resource=` and any other argument
  reject the policy.
- **`is_manager` on stored policies.** A value other than `True` never narrows a DENY to managers.
- **Absent attributes.** An ALLOW whose condition names an attribute the context does not carry never
  grants. For a dict `userinfo`, the context always sets `mfa` (default `False`). It sets
  `auth_method` only when the token has one. A `None` value is absent.
- **Attribute names are read with `getattr`.** A name such as `items` or `request` returns a
  method or object, which is not a scalar. It is not sent, so the condition behaves as absent.
- **Stored policies do not support context conditions.** A stored ALLOW with a context condition is
  not loaded (it is skipped and an error is logged). A stored DENY with one is loaded without its
  context conditions, so it denies more than written, and an error is logged. A boolean
  `is_manager` on a stored resource policy is not affected: it is loaded and enforced.
- **Rebuild the native extension.** Python and the native extension ship together. After a
  change to `navigator_auth/rs_pep`, rebuild the extension; an older build fails loudly with
  "Native context conditions are unavailable" instead of ignoring the conditions.
- **Unsupported values on a DENY.** `PDP.add_policy` rejects them. If a DENY with an unsupported
  value reaches the serializer without going through the adapter, it is loaded without that
  condition, which widens the DENY, and an error is logged.

## Related

- [Credential subjects](credential-subjects.md) — the other per-request restriction of a policy
