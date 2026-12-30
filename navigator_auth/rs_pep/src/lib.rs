//! High-performance PEP batch filter for navigator-auth PBAC.
//!
//! Provides `filter_resources_batch` — a PyO3 function that takes serialized
//! policies, a list of resources, user context, and environment, and returns
//! which resources are allowed/denied.

use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict};
use rayon::prelude::*;
use regex::Regex;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};

// ---------------------------------------------------------------------------
// Data models (deserialized from JSON/Python dicts)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct EvaluationResult {
    allowed: bool,
    effect: String,
    matched_policy: Option<String>,
    reason: String,
}

#[derive(Debug, Deserialize, Clone)]
struct PolicyDef {
    name: String,
    effect: String, // "allow" or "deny"
    resources: Vec<String>,
    actions: Vec<String>,
    #[serde(default)]
    subjects: SubjectSpec,
    #[serde(default)]
    conditions: ConditionSpec,
    #[serde(default)]
    priority: i32,
    #[serde(default)]
    enforcing: bool,
    // Tenant scope fields (FEAT-092). Default = 1 (global/inheritable).
    // Old JSON without these fields deserializes to global scope — backward compatible.
    #[serde(default = "default_tenant")]
    org_id: i64,
    #[serde(default = "default_tenant")]
    client_id: i64,
}

/// Serde default for tenant fields: 1 = global/inheritable sentinel.
fn default_tenant() -> i64 {
    1
}

/// One accepted API key: an owner, optionally narrowed to a single device.
#[derive(Debug, Deserialize, Clone)]
struct ApiKeySpec {
    user_id: i64,
    /// Absent means any device of that owner.
    #[serde(default)]
    device_id: Option<String>,
}

#[derive(Debug, Deserialize, Clone, Default)]
struct SubjectSpec {
    #[serde(default)]
    groups: HashSet<String>,
    #[serde(default)]
    users: HashSet<String>,
    #[serde(default)]
    roles: HashSet<String>,
    #[serde(default)]
    exclude_groups: HashSet<String>,
    #[serde(default)]
    exclude_users: HashSet<String>,
    // Credential constraints (FEAT-118). `None` means unconstrained; a present
    // but empty array stays `Some` and matches nothing.
    #[serde(default)]
    auth_methods: Option<HashSet<String>>,
    #[serde(default)]
    api_keys: Option<Vec<ApiKeySpec>>,
}

#[derive(Debug, Deserialize, Clone, Default)]
struct ConditionSpec {
    #[serde(default)]
    environment: std::collections::HashMap<String, serde_json::Value>,
    #[serde(default)]
    is_manager: bool,
    /// Request attributes a policy requires (key -> scalar or array of scalars).
    #[serde(default)]
    context: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize, Clone)]
struct UserContext {
    #[serde(default)]
    username: String,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    roles: Vec<String>,
    /// True when the caller vouches for a real, authenticated identity.
    /// Absent means false: the `"*"` group of an allow policy never matches.
    #[serde(default)]
    authenticated: bool,
    /// Mechanism verified for this request (FEAT-118).
    #[serde(default)]
    auth_mechanism: Option<String>,
    /// Verified API-key owner; only meaningful together with the device.
    #[serde(default)]
    api_key_user_id: Option<i64>,
    #[serde(default)]
    api_key_device_id: Option<String>,
    /// Scalar request attributes named by context conditions. Absent means none.
    #[serde(default)]
    attributes: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize, Clone)]
struct EnvironmentContext {
    #[serde(default)]
    hour: i32,
    #[serde(default)]
    dow: i32,
    #[serde(default)]
    is_business_hours: bool,
    #[serde(default)]
    is_weekend: bool,
    #[serde(default)]
    day_segment: String,
    #[serde(default)]
    source_networks: HashSet<String>,
}

// ---------------------------------------------------------------------------
// Pattern matching
// ---------------------------------------------------------------------------

/// Check if a pattern string contains regex metacharacters.
fn is_regex_pattern(pattern: &str) -> bool {
    pattern.contains('^')
        || pattern.contains('$')
        || pattern.contains('(')
        || pattern.contains(')')
        || pattern.contains('+')
        || pattern.contains('{')
        || pattern.contains('[')
        || pattern.contains(']')
        || pattern.contains('|')
}

/// Pre-compile all regex patterns found in the policy resource definitions.
fn build_regex_cache(policies: &[PolicyDef]) -> HashMap<String, Regex> {
    let mut cache = HashMap::new();
    for policy in policies {
        for pattern in &policy.resources {
            if let Some((_, pname)) = pattern.split_once(':') {
                if is_regex_pattern(pname) && !cache.contains_key(pname) {
                    if let Ok(re) = Regex::new(pname) {
                        cache.insert(pname.to_string(), re);
                    }
                }
            }
        }
    }
    cache
}

/// Match a resource name against a pattern (supports * wildcard, ? single char, and Regex).
fn matches_pattern(pattern: &str, name: &str, regex_cache: Option<&HashMap<String, Regex>>) -> bool {
    if pattern == "*" {
        return true;
    }

    if is_regex_pattern(pattern) {
        if let Some(cache) = regex_cache {
            if let Some(re) = cache.get(pattern) {
                return re.is_match(name);
            }
        }
        // Fallback: compile on-the-fly (should be avoided by caller)
        match Regex::new(pattern) {
            Ok(re) => re.is_match(name),
            Err(_) => false, // Invalid regex = no match
        }
    } else if pattern.contains('*') || pattern.contains('?') {
        // Use glob_match for wildcard patterns
        glob_match::glob_match(pattern, name)
    } else {
        pattern == name
    }
}

/// Check if a policy covers a specific resource string "type:name".
fn policy_covers_resource(
    policy: &PolicyDef,
    resource: &str,
    regex_cache: Option<&HashMap<String, Regex>>,
) -> bool {
    if policy.resources.is_empty() {
        return true; // No resource restriction
    }
    for pattern in &policy.resources {
        if pattern == "*" || pattern == "*:*" {
            return true;
        }
        if let Some((ptype, pname)) = pattern.split_once(':') {
            if let Some((rtype, rname)) = resource.split_once(':') {
                if (ptype == "*" || ptype == rtype) && matches_pattern(pname, rname, regex_cache) {
                    return true;
                }
            }
        }
    }
    false
}

/// Check if a policy covers a specific action.
fn policy_covers_action(policy: &PolicyDef, action: &str) -> bool {
    if policy.actions.is_empty() {
        return true;
    }
    policy.actions.iter().any(|a| a == "*" || a == action)
}

/// Check the policy's credential constraints against the request evidence.
///
/// A policy without `auth_methods` and `api_keys` always passes. A constrained
/// policy, allow or deny, needs an authenticated subject that satisfies every
/// supplied constraint; `api_keys` needs one entry matching the complete
/// verified pair of an `apikey` request.
fn matches_credentials(spec: &SubjectSpec, user: &UserContext) -> bool {
    if spec.auth_methods.is_none() && spec.api_keys.is_none() {
        return true;
    }
    if !user.authenticated {
        return false;
    }
    let mechanism = user.auth_mechanism.as_deref();
    if let Some(methods) = &spec.auth_methods {
        if !mechanism.is_some_and(|m| methods.contains(m)) {
            return false;
        }
    }
    if let Some(keys) = &spec.api_keys {
        let (Some("apikey"), Some(owner), Some(device)) = (
            mechanism,
            user.api_key_user_id,
            user.api_key_device_id.as_deref(),
        ) else {
            return false;
        };
        return keys.iter().any(|key| {
            key.user_id == owner && key.device_id.as_deref().is_none_or(|d| d == device)
        });
    }
    true
}

/// Check if a user matches the policy's subject specification.
fn matches_subject(policy: &PolicyDef, user: &UserContext) -> bool {
    let spec = &policy.subjects;

    // Check exclusions first
    if spec.exclude_users.contains(&user.username) {
        return false;
    }
    let user_groups: HashSet<&str> = user.groups.iter().map(|s| s.as_str()).collect();
    if spec
        .exclude_groups
        .iter()
        .any(|g| user_groups.contains(g.as_str()))
    {
        return false;
    }

    // Credential constraints (FEAT-118): checked before any inclusion, so no
    // wildcard or fallback can bypass them.
    if !matches_credentials(spec, user) {
        return false;
    }

    // Check inclusions.
    // "*" means "any authenticated user": an allow policy needs a subject the
    // caller marked as authenticated. A deny policy keeps matching everyone,
    // so an anonymous subject can never slip past a blanket deny.
    let is_allow = policy.effect.eq_ignore_ascii_case("allow");
    if spec.groups.iter().any(|g| g == "*") && (user.authenticated || !is_allow) {
        return true;
    }
    if spec.users.contains(&user.username) {
        return true;
    }
    if spec.groups.iter().any(|g| user_groups.contains(g.as_str())) {
        return true;
    }
    let user_roles: HashSet<&str> = user.roles.iter().map(|s| s.as_str()).collect();
    if spec.roles.iter().any(|r| user_roles.contains(r.as_str())) {
        return true;
    }

    // If no subjects specified at all, match everyone
    spec.groups.is_empty()
        && spec.users.is_empty()
        && spec.roles.is_empty()
}

/// Exact equality. Numbers compare by value (`1 == 1.0`) without rounding an
/// integer through f64; a bool or a string never equals a number.
fn compare_json_nums(v1: &serde_json::Value, v2: &serde_json::Value) -> bool {
    let integer = |v: &serde_json::Value| {
        v.as_i64()
            .map(i128::from)
            .or_else(|| v.as_u64().map(i128::from))
    };
    let is_integer = |f: f64, i: i128| f.fract() == 0.0 && f as i128 == i;
    match (integer(v1), integer(v2)) {
        (Some(i1), Some(i2)) => i1 == i2,
        (Some(i), None) => v2.as_f64().is_some_and(|f| is_integer(f, i)),
        (None, Some(i)) => v1.as_f64().is_some_and(|f| is_integer(f, i)),
        (None, None) => match (v1.as_f64(), v2.as_f64()) {
            (Some(f1), Some(f2)) => f1 == f2,
            _ => v1 == v2,
        },
    }
}

/// Check environment conditions.
fn matches_environment(policy: &PolicyDef, env: &EnvironmentContext) -> bool {
    for (key, expected) in &policy.conditions.environment {
        let current_value: serde_json::Value = match key.as_str() {
            "is_business_hours" => env.is_business_hours.into(),
            "is_weekend" => env.is_weekend.into(),
            "hour" => env.hour.into(),
            "dow" => env.dow.into(),
            "day_segment" => env.day_segment.clone().into(),
            "source_networks" => {
                let Some(names) = expected.as_array() else {
                    return false;
                };
                if !names.iter().any(|name| {
                    name.as_str().is_some_and(|s| env.source_networks.contains(s))
                }) {
                    return false;
                }
                continue;
            }
            _ => continue, // Unknown conditions are ignored
        };

        if expected.is_array() {
            // List match: current_value IN expected_list
            let list = expected.as_array().unwrap();
            if !list.iter().any(|item| compare_json_nums(&current_value, item)) {
                return false;
            }
        } else if expected.is_object() {
            // Range match: min <= current_value <= max
            let obj = expected.as_object().unwrap();
            if let Some(min) = obj.get("min") {
                if let (Some(c), Some(m)) = (current_value.as_f64(), min.as_f64()) {
                    if c < m {
                        return false;
                    }
                }
            }
            if let Some(max) = obj.get("max") {
                if let (Some(c), Some(m)) = (current_value.as_f64(), max.as_f64()) {
                    if c > m {
                        return false;
                    }
                }
            }
        } else {
            // Exact match
            if !compare_json_nums(&current_value, expected) {
                return false;
            }
        }
    }
    true
}

/// Check hierarchical conditions (e.g. Manager access)
fn matches_hierarchy(policy: &PolicyDef, user: &UserContext, owner_reports_to: Option<&str>) -> bool {
    if !policy.conditions.is_manager {
        return true; // No hierarchy check required
    }
    // If is_manager is true, the current user must be the manager of the resource owner
    if let Some(reports_to) = owner_reports_to {
        return reports_to == user.username;
    }
    false
}

/// Check context conditions. An absent attribute fails an allow policy and
/// holds for a deny policy; a present one must equal the expected value or
/// be in the expected array. An empty array never matches.
fn matches_context(policy: &PolicyDef, user: &UserContext) -> bool {
    let is_allow = policy.effect.to_lowercase() == "allow";
    for (key, expected) in &policy.conditions.context {
        let candidates = expected.as_array();
        if candidates.is_some_and(Vec::is_empty) {
            return false;
        }

        let Some(actual) = user.attributes.get(key) else {
            if is_allow {
                return false;
            }
            continue;
        };
        let matches = match candidates {
            Some(items) => items.iter().any(|item| compare_json_nums(actual, item)),
            None => compare_json_nums(actual, expected),
        };
        if !matches {
            return false;
        }
    }
    true
}

/// Check whether a policy's tenant scope matches the request tenant (FEAT-092).
///
/// A policy is in scope when its org_id / client_id is 1 (global/inheritable)
/// OR exactly matches the request tenant value.
/// Both dimensions must satisfy the predicate simultaneously.
///
/// This is the cheapest predicate (two integer comparisons) and must be applied
/// first in `evaluate_resource` to short-circuit before regex/glob matching.
fn matches_tenant(policy: &PolicyDef, req_org: i64, req_client: i64) -> bool {
    (policy.org_id == 1 || policy.org_id == req_org)
        && (policy.client_id == 1 || policy.client_id == req_client)
}

/// Evaluate whether a single resource is allowed by the policy set.
fn evaluate_resource(
    policies: &[PolicyDef],
    resource: &str,
    action: &str,
    user: &UserContext,
    env: &EnvironmentContext,
    regex_cache: Option<&HashMap<String, Regex>>,
    owner_reports_to: Option<&str>,
    default_effect: &str,
    req_org: i64,
    req_client: i64,
) -> EvaluationResult {
    let mut best_allow: Option<(i32, String)> = None;
    let mut best_deny: Option<(i32, String)> = None;

    for policy in policies {
        // Tenant check first — cheapest predicate, short-circuits before regex/glob (FEAT-092).
        if !matches_tenant(policy, req_org, req_client) {
            continue;
        }
        // Check conditions
        if !policy_covers_resource(policy, resource, regex_cache) {
            continue;
        }
        if !policy_covers_action(policy, action) {
            continue;
        }
        if !matches_subject(policy, user) {
            continue;
        }
        if !matches_environment(policy, env) {
            continue;
        }
        if !matches_hierarchy(policy, user, owner_reports_to) {
            continue;
        }
        if !matches_context(policy, user) {
            continue;
        }

        let is_allow = policy.effect.to_lowercase() == "allow";
        let priority = policy.priority;
        let policy_name = policy.name.clone();

        if policy.enforcing {
            return EvaluationResult {
                allowed: is_allow,
                effect: policy.effect.clone(),
                matched_policy: Some(policy_name.clone()),
                reason: format!("Enforcing policy '{}' matched", policy_name),
            };
        }

        if is_allow {
            if best_allow.is_none() || priority > best_allow.as_ref().unwrap().0 {
                best_allow = Some((priority, policy_name));
            }
        } else if best_deny.is_none() || priority >= best_deny.as_ref().unwrap().0 {
            // Deny takes precedence at equal priority, so we use >=
            best_deny = Some((priority, policy_name));
        }
    }

    // Determine outcome
    match (best_deny, best_allow) {
        (Some((dp, dn)), Some((ap, an))) => {
            if ap > dp {
                EvaluationResult {
                    allowed: true,
                    effect: "allow".into(),
                    matched_policy: Some(an),
                    reason: "Highest priority Allow policy won".into(),
                }
            } else {
                EvaluationResult {
                    allowed: false,
                    effect: "deny".into(),
                    matched_policy: Some(dn),
                    reason: "Deny policy wins on priority or tie".into(),
                }
            }
        }
        (None, Some((_, an))) => EvaluationResult {
            allowed: true,
            effect: "allow".into(),
            matched_policy: Some(an),
            reason: "Matched Allow policy".into(),
        },
        (Some((_, dn)), None) => EvaluationResult {
            allowed: false,
            effect: "deny".into(),
            matched_policy: Some(dn),
            reason: "Matched Deny policy".into(),
        },
        (None, None) => {
            let is_allow = default_effect.eq_ignore_ascii_case("allow");
            EvaluationResult {
                allowed: is_allow,
                effect: default_effect.to_lowercase(),
                matched_policy: None,
                reason: format!("No policies matched, default: {}", default_effect.to_lowercase()),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// PyO3 input parsing
// ---------------------------------------------------------------------------

/// Parse the same trusted request environment for single and batch decisions.
fn parse_environment(environment: &Bound<'_, PyDict>) -> PyResult<EnvironmentContext> {
    Ok(EnvironmentContext {
        source_networks: environment
            .get_item("source_networks")?
            .and_then(|v| v.extract::<Vec<String>>().ok())
            .unwrap_or_default()
            .into_iter()
            .collect(),
        hour: environment
            .get_item("hour")?
            .map(|v| v.extract::<i32>().unwrap_or(0))
            .unwrap_or(0),
        dow: environment
            .get_item("dow")?
            .map(|v| v.extract::<i32>().unwrap_or(0))
            .unwrap_or(0),
        is_business_hours: environment
            .get_item("is_business_hours")?
            .map(|v| v.extract::<bool>().unwrap_or(false))
            .unwrap_or(false),
        is_weekend: environment
            .get_item("is_weekend")?
            .map(|v| v.extract::<bool>().unwrap_or(false))
            .unwrap_or(false),
        day_segment: environment
            .get_item("day_segment")?
            .map(|v| v.extract::<String>().unwrap_or_default())
            .unwrap_or_default(),
    })
}

/// True for a lowercase, hyphenated, 36-character UUID string.
fn is_canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// Parse authenticated request evidence for either PyO3 entry point.
///
/// The API-key owner and device are accepted only as a complete, well-typed
/// pair; anything else clears both.
fn parse_user_context(user_context: &Bound<'_, PyDict>) -> PyResult<UserContext> {
    // Python `bool` subclasses `int`, so it is refused before extracting i64.
    let owner = match user_context.get_item("api_key_user_id")? {
        Some(v) if !v.is_instance_of::<PyBool>() => v.extract::<i64>().ok(),
        _ => None,
    };
    let device = user_context
        .get_item("api_key_device_id")?
        .and_then(|v| v.extract::<String>().ok())
        .filter(|d| is_canonical_uuid(d));
    let (api_key_user_id, api_key_device_id) = match (owner, device) {
        (Some(owner), Some(device)) => (Some(owner), Some(device)),
        _ => (None, None),
    };

    let mut attributes: HashMap<String, serde_json::Value> = HashMap::new();
    if let Some(values) = user_context
        .get_item("attributes")?
        .and_then(|value| value.cast_into::<PyDict>().ok())
        // Numeric conversion can run Python code. Iterate over a private copy.
        .and_then(|values| values.copy().ok())
    {
        for (key, value) in values {
            let Ok(key) = key.extract::<String>() else {
                continue;
            };
            let parsed = if value.is_instance_of::<PyBool>() {
                value.extract::<bool>().ok().map(serde_json::Value::Bool)
            } else if value.is_instance_of::<pyo3::types::PyInt>() {
                // Beyond i64 the value is left out, never rounded into a float.
                value.extract::<i64>().ok().map(serde_json::Value::from)
            } else if value.is_instance_of::<pyo3::types::PyFloat>() {
                value
                    .extract::<f64>()
                    .ok()
                    .and_then(serde_json::Number::from_f64)
                    .map(serde_json::Value::Number)
            } else {
                value.extract::<String>().ok().map(serde_json::Value::String)
            };
            if let Some(parsed) = parsed {
                attributes.insert(key, parsed);
            }
        }
    }

    Ok(UserContext {
        username: user_context
            .get_item("username")?
            .map(|v| v.extract::<String>().unwrap_or_default())
            .unwrap_or_default(),
        groups: user_context
            .get_item("groups")?
            .map(|v| v.extract::<Vec<String>>().unwrap_or_default())
            .unwrap_or_default(),
        roles: user_context
            .get_item("roles")?
            .map(|v| v.extract::<Vec<String>>().unwrap_or_default())
            .unwrap_or_default(),
        authenticated: user_context
            .get_item("authenticated")?
            .map(|v| v.extract::<bool>().unwrap_or(false))
            .unwrap_or(false),
        auth_mechanism: user_context
            .get_item("auth_mechanism")?
            .and_then(|v| v.extract::<String>().ok()),
        api_key_user_id,
        api_key_device_id,
        attributes,
    })
}

// ---------------------------------------------------------------------------
// PyO3 exposed function
// ---------------------------------------------------------------------------

/// Batch filter resources against policies.
///
/// Args:
///     policies_json: JSON string of policy definitions.
///     resources: List of resource strings (e.g. ["tool:jira_create", "tool:github_pr"]).
///     user_context: Dict with username, groups, roles and authenticated (bool;
///         absent means false, so the "*" group of an allow policy does not match).
///         Optional auth_mechanism, api_key_user_id and api_key_device_id carry
///         the verified credential; without them constrained policies never match.
///     environment: Dict with hour, dow, is_business_hours, is_weekend, day_segment.
///
/// Returns:
///     Dict with "allowed" and "denied" lists of resource strings.
#[pyfunction]
#[pyo3(signature = (policies_json, resources, user_context, environment, default_effect="deny"))]
fn filter_resources_batch(
    py: Python<'_>,
    policies_json: &str,
    resources: Vec<String>,
    user_context: &Bound<'_, PyDict>,
    environment: &Bound<'_, PyDict>,
    default_effect: &str,
) -> PyResult<Py<PyAny>> {
    // Parse policies
    let policies: Vec<PolicyDef> = serde_json::from_str(policies_json)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("Invalid policies JSON: {e}")))?;

    // Parse user context
    let user = parse_user_context(user_context)?;

    let env = parse_environment(environment)?;

    // Parse the action from user_context
    let action = user_context
        .get_item("action")?
        .map(|v| v.extract::<String>().unwrap_or_default())
        .unwrap_or_default();

    // Parse request tenant from user_context (FEAT-092). Default: 1 (global).
    let req_org: i64 = user_context
        .get_item("org_id")?
        .map(|v| v.extract::<i64>().unwrap_or(1))
        .unwrap_or(1);
    let req_client: i64 = user_context
        .get_item("client_id")?
        .map(|v| v.extract::<i64>().unwrap_or(1))
        .unwrap_or(1);

    // Pre-compile regexes for all patterns
    let regex_cache = build_regex_cache(&policies);

    // Parallel batch evaluation using rayon
    let results: Vec<(String, bool)> = py.detach(|| {
        resources
            .par_iter()
            .map(|resource| {
                let result = evaluate_resource(
                    &policies,
                    resource,
                    &action,
                    &user,
                    &env,
                    Some(&regex_cache),
                    None, // Batch filter doesn't support per-resource owner yet
                    default_effect,
                    req_org,
                    req_client,
                );
                (resource.clone(), result.allowed)
            })
            .collect()
    });

    // Build result dict
    let result_dict = PyDict::new(py);
    let mut allowed_list: Vec<String> = Vec::new();
    let mut denied_list: Vec<String> = Vec::new();

    for (resource, is_allowed) in results {
        if is_allowed {
            allowed_list.push(resource);
        } else {
            denied_list.push(resource);
        }
    }

    result_dict.set_item("allowed", allowed_list)?;
    result_dict.set_item("denied", denied_list)?;

    Ok(result_dict.into_any().unbind())
}

/// Evaluate a single resource against policies.
///
/// Returns:
///     Dict with {allowed: bool, effect: str, matched_policy: str, reason: str}
#[pyfunction]
#[pyo3(signature = (policies_json, resource, action, user_context, environment, owner_reports_to=None, default_effect="deny"))]
fn evaluate_single(
    py: Python<'_>,
    policies_json: &str,
    resource: &str,
    action: &str,
    user_context: &Bound<'_, PyDict>,
    environment: &Bound<'_, PyDict>,
    owner_reports_to: Option<String>,
    default_effect: &str,
) -> PyResult<Py<PyAny>> {
    // Parse policies
    let policies: Vec<PolicyDef> = serde_json::from_str(policies_json)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("Invalid policies JSON: {e}")))?;

    // Parse user context
    let user = parse_user_context(user_context)?;

    let env = parse_environment(environment)?;

    // Parse request tenant from user_context (FEAT-092). Default: 1 (global).
    let req_org: i64 = user_context
        .get_item("org_id")?
        .map(|v| v.extract::<i64>().unwrap_or(1))
        .unwrap_or(1);
    let req_client: i64 = user_context
        .get_item("client_id")?
        .map(|v| v.extract::<i64>().unwrap_or(1))
        .unwrap_or(1);

    // Pre-compile regexes for all patterns
    let regex_cache = build_regex_cache(&policies);

    // Single evaluation (no rayon needed)
    let result = py.detach(|| {
        evaluate_resource(
            &policies,
            resource,
            action,
            &user,
            &env,
            Some(&regex_cache),
            owner_reports_to.as_deref(),
            default_effect,
            req_org,
            req_client,
        )
    });

    // Build result dict
    let result_dict = PyDict::new(py);
    result_dict.set_item("allowed", result.allowed)?;
    result_dict.set_item("effect", result.effect)?;
    result_dict.set_item("matched_policy", result.matched_policy)?;
    result_dict.set_item("reason", result.reason)?;

    Ok(result_dict.into_any().unbind())
}

/// Navigator Auth PEP module — high-performance batch resource filtering.
#[pymodule]
fn rs_pep(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(filter_resources_batch, m)?)?;
    m.add_function(wrap_pyfunction!(evaluate_single, m)?)?;
    // Lets the Python loader refuse constrained policies on an older build.
    m.add("CREDENTIAL_SUBJECTS_V1", true)?;
    // Lets the Python serializer refuse context conditions on an older build.
    m.add("CONTEXT_CONDITIONS_V1", true)?;
    m.add("SOURCE_NETWORKS_V1", true)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pattern_matching() {
        assert!(matches_pattern("*", "anything", None));
        assert!(matches_pattern("jira_*", "jira_create", None));
        assert!(matches_pattern("jira_*", "jira_delete", None));
        assert!(!matches_pattern("jira_*", "github_pr", None));
        assert!(matches_pattern("exact", "exact", None));
        assert!(!matches_pattern("exact", "other", None));
    }

    #[test]
    fn test_regex_matching() {
        assert!(matches_pattern("epson.*$", "epson_lx350", None));
        assert!(matches_pattern("^/api/v[12]/.*", "/api/v1/users", None));
        assert!(matches_pattern("^/api/v[12]/.*", "/api/v2/admin", None));
        assert!(!matches_pattern("^/api/v[12]/.*", "/web/home", None));
    }

    #[test]
    fn test_invalid_regex_no_panic() {
        assert!(!matches_pattern("invalid(regex[", "anything", None));
    }

    /// Pin the glob semantics of `glob-match` over URI paths. This decides the
    /// shape of every `uri:` policy: a single `*` never crosses `/`, so
    /// `/api/v2/groups*` does NOT cover sub-routes. Use `**` (glob) or an
    /// anchored regex to cover a subtree.
    #[test]
    fn test_uri_glob_semantics() {
        // `*` matches within one path segment only.
        assert!(matches_pattern("/api/v2/groups*", "/api/v2/groups", None));
        assert!(matches_pattern("/api/v2/groups*", "/api/v2/groups_admin", None));
        assert!(matches_pattern("/api/v2/groups*", "/api/v2/groupsets", None));
        assert!(!matches_pattern("/api/v2/groups*", "/api/v2/groups/", None));
        assert!(!matches_pattern("/api/v2/groups*", "/api/v2/groups/123", None));
        assert!(!matches_pattern("/api/v2/groups*", "/api/v2/groups/123/members", None));

        // `/*` covers exactly one child segment, not the parent nor grandchildren.
        assert!(!matches_pattern("/api/v2/groups/*", "/api/v2/groups", None));
        assert!(matches_pattern("/api/v2/groups/*", "/api/v2/groups/", None));
        assert!(matches_pattern("/api/v2/groups/*", "/api/v2/groups/123", None));
        assert!(!matches_pattern("/api/v2/groups/*", "/api/v2/groups/123/members", None));

        // `**` crosses `/`: prefix form also matches the bare resource.
        assert!(matches_pattern("/api/v2/groups**", "/api/v2/groups", None));
        assert!(matches_pattern("/api/v2/groups**", "/api/v2/groups/123", None));
        assert!(matches_pattern("/api/v2/groups**", "/api/v2/groups/123/members", None));

        // `/**` covers the whole subtree but not the parent itself.
        assert!(!matches_pattern("/api/v2/groups/**", "/api/v2/groups", None));
        assert!(matches_pattern("/api/v2/groups/**", "/api/v2/groups/", None));
        assert!(matches_pattern("/api/v2/groups/**", "/api/v2/groups/123", None));
        assert!(matches_pattern("/api/v2/groups/**", "/api/v2/groups/123/members", None));

        // Trap: `.*` without regex metachars (^ $ ( ) + { [ ] |) is treated as a
        // glob, so `.` is a literal dot and the pattern matches nothing useful.
        assert!(!is_regex_pattern("/api/v2/groups.*"));
        assert!(!matches_pattern("/api/v2/groups.*", "/api/v2/groups", None));
        assert!(!matches_pattern("/api/v2/groups.*", "/api/v2/groups/123/members", None));

        // Anchored regex is the reliable way to cover a subtree.
        assert!(is_regex_pattern("^/api/v2/groups.*"));
        assert!(matches_pattern("^/api/v2/groups.*", "/api/v2/groups", None));
        assert!(matches_pattern("^/api/v2/groups.*", "/api/v2/groups/123/members", None));
        assert!(!matches_pattern("^/api/v2/groups.*", "/x/api/v2/groups", None));

        // Same semantics through the `uri:` type prefix at the policy level.
        let policy = PolicyDef {
            name: "groups_glob".into(),
            effect: "allow".into(),
            resources: vec!["uri:/api/v2/groups*".into()],
            actions: vec![],
            subjects: SubjectSpec::default(),
            conditions: ConditionSpec::default(),
            priority: 0,
            enforcing: false,
            org_id: 1,
            client_id: 1,
        };
        assert!(policy_covers_resource(&policy, "uri:/api/v2/groups", None));
        assert!(!policy_covers_resource(&policy, "uri:/api/v2/groups/123", None));
    }

    #[test]
    fn test_policy_covers_resource() {
        let policy = PolicyDef {
            name: "test".into(),
            effect: "allow".into(),
            resources: vec!["tool:jira_*".into(), "tool:github_*".into()],
            actions: vec![],
            subjects: SubjectSpec::default(),
            conditions: ConditionSpec::default(),
            priority: 0,
            enforcing: false,
            org_id: 1,
            client_id: 1,
        };
        assert!(policy_covers_resource(&policy, "tool:jira_create", None));
        assert!(policy_covers_resource(&policy, "tool:github_pr", None));
        assert!(!policy_covers_resource(&policy, "tool:slack_send", None));
        assert!(!policy_covers_resource(&policy, "kb:docs", None));
    }

    #[test]
    fn test_evaluate_resource_basic() {
        let policies = vec![PolicyDef {
            name: "allow_engineering".into(),
            effect: "allow".into(),
            resources: vec!["tool:*".into()],
            actions: vec!["tool:execute".into()],
            subjects: SubjectSpec {
                groups: ["engineering".to_string()].into_iter().collect(),
                ..Default::default()
            },
            conditions: ConditionSpec::default(),
            priority: 10,
            enforcing: false,
            org_id: 1,
            client_id: 1,
        }];

        let user = UserContext {
            username: "testuser".into(),
            groups: vec!["engineering".into()],
            roles: vec![],
            authenticated: true,
            auth_mechanism: None,
            api_key_user_id: None,
            api_key_device_id: None,
            attributes: HashMap::new(),
        };

        let env = EnvironmentContext {
            hour: 10,
            dow: 2,
            is_business_hours: true,
            is_weekend: false,
            day_segment: "morning".into(),
            source_networks: HashSet::new(),
        };

        let result = evaluate_resource(
            &policies,
            "tool:jira_create",
            "tool:execute",
            &user,
            &env,
            None,
            None,
            "deny",
            1, // req_org = global
            1, // req_client = global
        );
        assert!(result.allowed);
        assert_eq!(result.matched_policy, Some("allow_engineering".into()));
    }

    #[test]
    fn test_evaluate_resource_with_regex() {
        let policies = vec![PolicyDef {
            name: "block_printers".into(),
            effect: "deny".into(),
            resources: vec!["uri:epson.*$".into()],
            actions: vec![],
            subjects: SubjectSpec {
                groups: ["*".to_string()].into_iter().collect(),
                ..Default::default()
            },
            conditions: ConditionSpec::default(),
            priority: 100,
            enforcing: true,
            org_id: 1,
            client_id: 1,
        }];
        let user = UserContext {
            username: "testuser".into(),
            groups: vec!["engineering".into()],
            roles: vec![],
            authenticated: true,
            auth_mechanism: None,
            api_key_user_id: None,
            api_key_device_id: None,
            attributes: HashMap::new(),
        };
        let env = EnvironmentContext {
            hour: 10,
            dow: 2,
            is_business_hours: true,
            is_weekend: false,
            day_segment: "morning".into(),
            source_networks: HashSet::new(),
        };

        let result = evaluate_resource(&policies, "uri:epson_lx350", "uri:read", &user, &env, None, None, "deny", 1, 1);
        assert!(!result.allowed);
        assert_eq!(result.matched_policy, Some("block_printers".into()));
    }

    // -----------------------------------------------------------------------
    // Tenant-scoping tests (FEAT-092)
    // -----------------------------------------------------------------------

    #[test]
    fn test_matches_tenant_global() {
        // A policy with org_id=1 and client_id=1 matches ANY request tenant.
        let p = PolicyDef {
            name: "global".into(),
            effect: "allow".into(),
            resources: vec![],
            actions: vec![],
            subjects: SubjectSpec::default(),
            conditions: ConditionSpec::default(),
            priority: 0,
            enforcing: false,
            org_id: 1,
            client_id: 1,
        };
        assert!(matches_tenant(&p, 5, 3), "global policy must match tenant (5, 3)");
        assert!(matches_tenant(&p, 7, 9), "global policy must match tenant (7, 9)");
        assert!(matches_tenant(&p, 1, 1), "global policy must match global tenant");
    }

    #[test]
    fn test_matches_tenant_exact() {
        // org_id=5, client_id=1 (client still global): matches req_org=5, not req_org=7.
        let p = PolicyDef {
            name: "tenant5".into(),
            effect: "allow".into(),
            resources: vec![],
            actions: vec![],
            subjects: SubjectSpec::default(),
            conditions: ConditionSpec::default(),
            priority: 0,
            enforcing: false,
            org_id: 5,
            client_id: 1,
        };
        assert!(matches_tenant(&p, 5, 99), "should match req_org=5 with global client");
        assert!(!matches_tenant(&p, 7, 99), "should NOT match req_org=7");
        assert!(!matches_tenant(&p, 1, 99), "req_org=1 ≠ policy.org_id=5, 1 is NOT a wildcard for requests");
    }

    #[test]
    fn test_matches_tenant_both_dimensions_required() {
        // Both org AND client must match (or be global).
        let p = PolicyDef {
            name: "tenant5_client3".into(),
            effect: "allow".into(),
            resources: vec![],
            actions: vec![],
            subjects: SubjectSpec::default(),
            conditions: ConditionSpec::default(),
            priority: 0,
            enforcing: false,
            org_id: 5,
            client_id: 3,
        };
        assert!(matches_tenant(&p, 5, 3));
        assert!(!matches_tenant(&p, 5, 99), "client mismatch must exclude policy");
        assert!(!matches_tenant(&p, 99, 3), "org mismatch must exclude policy");
    }

    #[test]
    fn test_evaluate_resource_tenant_isolation() {
        // A tenant-5 deny should NOT affect tenant-7 requests.
        let policies = vec![
            PolicyDef {
                name: "global_allow".into(),
                effect: "allow".into(),
                resources: vec!["tool:*".into()],
                actions: vec!["tool:execute".into()],
                subjects: SubjectSpec {
                    groups: ["engineering".to_string()].into_iter().collect(),
                    ..Default::default()
                },
                conditions: ConditionSpec::default(),
                priority: 1,
                enforcing: false,
                org_id: 1,
                client_id: 1,
            },
            PolicyDef {
                name: "t5_block_jira".into(),
                effect: "deny".into(),
                resources: vec!["tool:jira_*".into()],
                actions: vec!["tool:execute".into()],
                subjects: SubjectSpec {
                    groups: ["engineering".to_string()].into_iter().collect(),
                    ..Default::default()
                },
                conditions: ConditionSpec::default(),
                priority: 10,
                enforcing: true,
                org_id: 5,
                client_id: 1,
            },
        ];

        let user = UserContext {
            username: "alice".into(),
            groups: vec!["engineering".into()],
            roles: vec![],
            authenticated: true,
            auth_mechanism: None,
            api_key_user_id: None,
            api_key_device_id: None,
            attributes: HashMap::new(),
        };
        let env = EnvironmentContext {
            hour: 10,
            dow: 2,
            is_business_hours: true,
            is_weekend: false,
            day_segment: "morning".into(),
            source_networks: HashSet::new(),
        };

        // Tenant 5 should be denied by the enforcing deny policy.
        let r5 = evaluate_resource(&policies, "tool:jira_create", "tool:execute", &user, &env, None, None, "deny", 5, 1);
        assert!(!r5.allowed, "tenant 5 must be denied jira by enforcing policy");

        // Tenant 7 should not see the tenant-5 deny — only the global allow applies.
        let r7 = evaluate_resource(&policies, "tool:jira_create", "tool:execute", &user, &env, None, None, "deny", 7, 1);
        assert!(r7.allowed, "tenant 7 must be allowed jira (only sees global allow)");
    }

    // -----------------------------------------------------------------------
    // Wildcard group requires an authenticated subject
    // -----------------------------------------------------------------------

    fn wildcard_policy(name: &str, effect: &str) -> PolicyDef {
        PolicyDef {
            name: name.into(),
            effect: effect.into(),
            resources: vec!["uri:*".into()],
            actions: vec!["uri:read".into()],
            subjects: SubjectSpec {
                groups: ["*".to_string()].into_iter().collect(),
                ..Default::default()
            },
            conditions: ConditionSpec::default(),
            priority: 1,
            enforcing: false,
            org_id: 1,
            client_id: 1,
        }
    }

    fn subject(username: &str, authenticated: bool) -> UserContext {
        UserContext {
            username: username.into(),
            groups: vec![],
            roles: vec![],
            authenticated,
            auth_mechanism: None,
            api_key_user_id: None,
            api_key_device_id: None,
            attributes: HashMap::new(),
        }
    }

    fn morning() -> EnvironmentContext {
        EnvironmentContext {
            hour: 10,
            dow: 2,
            is_business_hours: true,
            is_weekend: false,
            day_segment: "morning".into(),
            source_networks: HashSet::new(),
        }
    }

    #[test]
    fn test_wildcard_allow_requires_authenticated_subject() {
        let policies = vec![wildcard_policy("allow_uri_authenticated", "allow")];
        let env = morning();

        let anon = evaluate_resource(&policies, "uri:/api/v1/x", "uri:read", &subject("anonymous", false), &env, None, None, "deny", 1, 1);
        assert!(!anon.allowed, "an unauthenticated subject must not match the wildcard allow");
        assert_eq!(anon.matched_policy, None);

        let user = evaluate_resource(&policies, "uri:/api/v1/x", "uri:read", &subject("alice", true), &env, None, None, "deny", 1, 1);
        assert!(user.allowed);
        assert_eq!(user.matched_policy, Some("allow_uri_authenticated".into()));
    }

    #[test]
    fn test_wildcard_deny_matches_unauthenticated_subject() {
        // default_effect=allow: only the blanket deny stands between an anonymous subject and access.
        let policies = vec![wildcard_policy("deny_all", "deny")];
        let result = evaluate_resource(&policies, "uri:/api/v1/x", "uri:read", &subject("anonymous", false), &morning(), None, None, "allow", 1, 1);
        assert!(!result.allowed, "a wildcard deny must still cover unauthenticated subjects");
        assert_eq!(result.matched_policy, Some("deny_all".into()));
    }

    #[test]
    fn test_user_context_authenticated_defaults_to_false() {
        let user: UserContext = serde_json::from_str(r#"{"username": "alice"}"#).unwrap();
        assert!(!user.authenticated);
    }

    // -----------------------------------------------------------------------
    // Credential constraints (FEAT-118)
    // -----------------------------------------------------------------------

    const DEVICE_A: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const DEVICE_B: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

    /// Build a policy from the literal wire JSON of its `subjects` mapping.
    fn wire_policy(effect: &str, subjects: &str) -> PolicyDef {
        serde_json::from_str(&format!(
            r#"{{"name": "p", "effect": "{effect}", "resources": ["uri:*"],
                 "actions": ["uri:read"], "subjects": {subjects}}}"#
        ))
        .unwrap()
    }

    /// Build a policy from the literal wire JSON of its `conditions.context` mapping.
    fn context_policy(effect: &str, context: &str) -> PolicyDef {
        serde_json::from_str(&format!(
            r#"{{"name": "p", "effect": "{effect}", "resources": ["uri:*"], "actions": ["uri:read"],
                 "subjects": {{"groups": ["*"]}}, "conditions": {{"context": {context}}}}}"#
        ))
        .unwrap()
    }

    #[test]
    fn test_context_condition_contract() {
        for effect in ["allow", "deny"] {
            for (context, actual, matches) in [
                (r#"{"x": true}"#, None, effect == "deny"),
                (r#"{"x": true}"#, Some("true"), true),
                (r#"{"x": true}"#, Some("false"), false),
                (r#"{"x": ["otp", "passkey"]}"#, Some(r#""passkey""#), true),
                (r#"{"x": ["otp", "passkey"]}"#, Some(r#""bearer""#), false),
                (r#"{"x": []}"#, Some("1"), false),
                (r#"{"x": []}"#, None, false),
                (r#"{"x": true}"#, Some("1"), false),
                (r#"{"x": [1]}"#, Some("true"), false),
                (r#"{"x": 1.0}"#, Some("1"), true),
            ] {
                let policy = context_policy(effect, context);
                let mut user = subject("alice", true);
                if let Some(value) = actual {
                    user.attributes
                        .insert("x".into(), serde_json::from_str(value).unwrap());
                }
                assert_eq!(
                    matches_context(&policy, &user),
                    matches,
                    "{effect}: {context}, actual {actual:?}"
                );
            }
        }
    }

    #[test]
    fn test_numbers_compare_without_rounding() {
        for (left, right, equal) in [
            ("1", "1.0", true),
            ("9007199254740993", "9007199254740992.0", false),
            ("9007199254740992", "9007199254740992.0", true),
            ("9223372036854775807", "9223372036854775808.0", false),
            ("0.0", "1e-17", false),
            ("1", "1.5", false),
            ("true", "1", false),
            (r#""1""#, "1", false),
        ] {
            let l = serde_json::from_str(left).unwrap();
            let r = serde_json::from_str(right).unwrap();
            assert_eq!(compare_json_nums(&l, &r), equal, "{left} vs {right}");
            assert_eq!(compare_json_nums(&r, &l), equal, "{right} vs {left}");
        }
    }

    #[test]
    fn test_parsed_floats_match_the_written_value() {
        // Python writes these reprs into the policy JSON; the attribute arrives as the exact f64.
        for (text, value) in [
            ("0.9452706955539223", 0.9452706955539223_f64),
            ("0.30000000000000004", 0.1 + 0.2),
        ] {
            let parsed: serde_json::Value = serde_json::from_str(text).unwrap();
            assert!(compare_json_nums(&parsed, &value.into()), "{text}");
        }
    }

    #[test]
    fn test_context_defaults_are_empty() {
        let policy = wire_policy("allow", r#"{"groups": ["*"]}"#);
        assert!(policy.conditions.context.is_empty());
        assert!(matches_context(&policy, &subject("alice", true)));

        let user: UserContext =
            serde_json::from_str(r#"{"username": "alice", "authenticated": true}"#).unwrap();
        assert!(user.attributes.is_empty());
        assert!(matches_context(&policy, &user));
    }

    fn method_request(method: &str) -> UserContext {
        UserContext {
            auth_mechanism: Some(method.into()),
            ..subject("alice", true)
        }
    }

    fn key_request(owner: i64, device: &str) -> UserContext {
        UserContext {
            api_key_user_id: Some(owner),
            api_key_device_id: Some(device.into()),
            ..method_request("apikey")
        }
    }

    #[test]
    fn test_native_credential_contract() {
        // Absent selectors stay `None`; explicit empty arrays stay `Some`.
        let legacy = wire_policy("allow", "{}");
        assert!(legacy.subjects.auth_methods.is_none());
        assert!(legacy.subjects.api_keys.is_none());
        assert!(matches_subject(&legacy, &subject("anonymous", false)));

        for empty in [r#"{"auth_methods": []}"#, r#"{"api_keys": []}"#] {
            for effect in ["allow", "deny"] {
                let policy = wire_policy(effect, empty);
                assert!(!matches_subject(&policy, &key_request(42, DEVICE_A)), "{empty}");
            }
        }

        // Method only.
        let method = wire_policy("allow", r#"{"auth_methods": ["bearer", "cookie"]}"#);
        assert!(matches_subject(&method, &method_request("bearer")));
        assert!(matches_subject(&method, &method_request("cookie")));
        assert!(!matches_subject(&method, &method_request("token")));
        assert!(!matches_subject(&method, &subject("alice", true)));

        // Paired entries: crossed owner/device combinations fail.
        let paired = wire_policy(
            "allow",
            &format!(
                r#"{{"api_keys": [{{"user_id": 42, "device_id": "{DEVICE_A}"}},
                                  {{"user_id": 43, "device_id": "{DEVICE_B}"}}]}}"#
            ),
        );
        assert!(matches_subject(&paired, &key_request(42, DEVICE_A)));
        assert!(matches_subject(&paired, &key_request(43, DEVICE_B)));
        assert!(!matches_subject(&paired, &key_request(42, DEVICE_B)));
        assert!(!matches_subject(&paired, &key_request(43, DEVICE_A)));
        assert!(!matches_subject(&paired, &method_request("apikey")));
        let pair_over_bearer = UserContext {
            auth_mechanism: Some("bearer".into()),
            ..key_request(42, DEVICE_A)
        };
        assert!(!matches_subject(&paired, &pair_over_bearer));

        // Owner only: every device of that owner, but only with complete evidence.
        let owner = wire_policy("allow", r#"{"api_keys": [{"user_id": 42}]}"#);
        assert!(matches_subject(&owner, &key_request(42, DEVICE_A)));
        assert!(matches_subject(&owner, &key_request(42, DEVICE_B)));
        assert!(!matches_subject(&owner, &key_request(43, DEVICE_A)));
        let no_device = UserContext {
            api_key_device_id: None,
            ..key_request(42, DEVICE_A)
        };
        assert!(!matches_subject(&owner, &no_device));

        // A method list and a pair are conjunctive.
        let both = wire_policy(
            "allow",
            r#"{"auth_methods": ["apikey", "bearer"], "api_keys": [{"user_id": 42}]}"#,
        );
        assert!(matches_subject(&both, &key_request(42, DEVICE_A)));
        assert!(!matches_subject(&both, &method_request("bearer")));

        // Anonymous subjects never satisfy a constrained rule of either effect.
        let anonymous = UserContext {
            authenticated: false,
            ..key_request(42, DEVICE_A)
        };
        for effect in ["allow", "deny"] {
            let policy = wire_policy(effect, r#"{"groups": ["*"], "auth_methods": ["apikey"]}"#);
            assert!(!matches_subject(&policy, &anonymous));
            // Wildcard cannot bypass the constraint.
            assert!(!matches_subject(&policy, &method_request("bearer")));
            assert!(matches_subject(&policy, &key_request(42, DEVICE_A)));
        }

        // Inclusions still apply, and exclusions veto a satisfied constraint.
        let scoped = wire_policy("allow", r#"{"users": ["bob"], "auth_methods": ["apikey"]}"#);
        assert!(!matches_subject(&scoped, &key_request(42, DEVICE_A)));
        let excluded = wire_policy(
            "allow",
            r#"{"exclude_users": ["alice"], "api_keys": [{"user_id": 42}]}"#,
        );
        assert!(!matches_subject(&excluded, &key_request(42, DEVICE_A)));

        // The whole decision follows the predicate under a deny default.
        let policies = vec![paired];
        let decide = |user: &UserContext| {
            evaluate_resource(&policies, "uri:/x", "uri:read", user, &morning(), None, None, "deny", 1, 1)
                .allowed
        };
        assert!(decide(&key_request(42, DEVICE_A)));
        assert!(!decide(&key_request(42, DEVICE_B)));
    }

    #[test]
    fn test_canonical_uuid() {
        assert!(is_canonical_uuid(DEVICE_A));
        assert!(!is_canonical_uuid(""));
        assert!(!is_canonical_uuid(&DEVICE_A.to_uppercase()));
        assert!(!is_canonical_uuid(&DEVICE_A.replace('-', "")));
        assert!(!is_canonical_uuid(&format!(" {DEVICE_A}")));
        assert!(!is_canonical_uuid("aaaaaaaaaaaaa-4aaa-8aaa-aaaaaaaaaaaa"));
    }
}
