"""
YAML-based Policy Storage.

Loads policies from YAML files in a configurable directory.
Supports hot-reload and graceful error handling.
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

import yaml

from navigator_auth.abac.networks import valid_source_networks
from navigator_auth.abac.policies.resources import CredentialSubjectError, SubjectSpec
from navigator_auth.exceptions import ConfigError

from .abstract import AbstractStorage

logger = logging.getLogger(__name__)


class YAMLStorage(AbstractStorage):
    """Load policies from YAML files in a directory.

    Scans the given directory for ``.yaml`` and ``.yml`` files, parses them
    into policy dicts compatible with PDP loading, and supports hot-reload.

    Args:
        directory: Path to the directory containing YAML policy files.
    """

    def __init__(self, directory: str | Path):
        self._directory = Path(directory)
        self._policies: list[dict] = []
        self._loaded = False

    async def load_policies(self) -> list[dict]:
        """Load all policies from YAML files in the directory.

        Returns:
            List of policy dicts compatible with PDP._load_policies format.
            Each dict contains: name, effect, resource, actions, conditions,
            scopes, groups, context, environment, priority, enforcing,
            policy_type, etc. Extra YAML ``conditions`` keys are retained so
            PolicyAdapter can evaluate whether the engine supports them.
        """
        staged: list[dict] = []
        if not self._directory.exists():
            logger.warning(
                f"YAML policy directory does not exist: {self._directory}"
            )
            return self._policies

        for path in sorted(self._directory.iterdir()):
            if path.suffix not in ('.yaml', '.yml'):
                continue
            try:
                policies = self._parse_file(path)
                staged.extend(policies)
                logger.debug(f"Loaded {len(policies)} policies from {path.name}")
            except CredentialSubjectError:
                raise
            except Exception as exc:
                logger.error(f"Failed to load YAML policy file {path}: {exc}")
                continue

        self._policies = staged
        self._loaded = True
        logger.info(
            f"YAMLStorage loaded {len(self._policies)} policies "
            f"from {self._directory}"
        )
        return self._policies

    async def save_policy(self, policy: dict) -> None:
        """Save a policy dict to a new YAML file.

        Args:
            policy: Policy dict to persist.

        Raises:
            yaml.YAMLError: If the policy holds a value that ``safe_load`` could
                not read back (e.g. an enum); nothing is written then.
        """
        self._directory.mkdir(parents=True, exist_ok=True)
        name = policy.get('name', 'unnamed')
        filename = f"{name}.yaml"
        path = self._directory / filename

        # Wrap in standard YAML policy format
        data = {
            'version': '1.0',
            'policies': [policy],
        }
        # safe_dump before opening: a value load_policies() could not read back must
        # fail here, not leave a file that is silently ignored on load.
        content = yaml.safe_dump(data, default_flow_style=False, sort_keys=False)
        with open(path, 'w') as f:
            f.write(content)
        logger.info(f"Saved policy '{name}' to {path}")

    async def reload(self) -> list[dict]:
        """Stage every YAML file and report all failures together.

        Each document must be a mapping with a ``policies`` list. An explicit
        ``policies: []`` clears that file's policies. Empty documents, missing
        or malformed lists, and explicit null tenant IDs reject the reload and
        leave the cached policies in place.

        Returns:
            Freshly loaded list of policy dicts.

        Raises:
            ConfigError: If a previously loaded directory disappears or any
                YAML document or policy entry cannot be read completely.
        """
        errors: list[str] = []
        staged: list[dict] = []

        if not self._directory.exists():
            if self._loaded:
                errors.append(
                    f"YAML policy directory does not exist: {self._directory}"
                )
            else:
                return []
        else:
            try:
                paths = sorted(self._directory.iterdir())
            except Exception as exc:
                errors.append(
                    f"Failed to read YAML policy directory "
                    f"{self._directory}: {exc}"
                )
                paths = []

            for path in paths:
                if path.suffix not in ('.yaml', '.yml'):
                    continue
                staged.extend(self._parse_file(path, errors))

        if errors:
            raise ConfigError("\n".join(errors))

        self._policies = staged
        self._loaded = True
        return staged

    async def close(self) -> None:
        """No-op for file-based storage."""
        pass

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    #: ``SubjectSpec`` field -> key of the flat (classic/DB) policy dict.
    _SUBJECT_KEYS = {
        'groups': 'groups',
        'users': 'subject',
        'roles': 'roles',
        'exclude_groups': 'exclude_groups',
        'exclude_users': 'exclude_users',
    }

    @staticmethod
    def _check_subjects(policy_data: dict) -> bool:
        """Validate the subjects of one YAML entry, for both YAML readers.

        Args:
            policy_data: A raw policy entry.

        Returns:
            True when the entry carries a credential selector.

        Raises:
            CredentialSubjectError: The entry's subjects or selectors are invalid.
        """
        # Both YAML readers must see the same restriction. The direct loader
        # otherwise ignores a top-level environment, widening an ALLOW.
        from navigator_auth.abac.policies.adapter import PolicyAdapter

        flat = policy_data.get("environment")
        if "source_networks" in policy_data or (isinstance(flat, dict) and "source_networks" in flat):
            raise CredentialSubjectError("Source networks belong under conditions.environment")
        conditions = policy_data.get("conditions")
        env = conditions.get("environment") if isinstance(conditions, dict) else None
        # Both loading paths must bind the same typed attributes. Never flatten
        # a duplicate context key over a definition constraint on reload.
        keys = PolicyAdapter.QUERY_CONDITIONS
        nested = conditions.get("context") if isinstance(conditions, dict) else None
        for other in (policy_data, policy_data.get("context"), flat, nested, env):
            if isinstance(other, dict) and keys.intersection(other):
                raise CredentialSubjectError("Query attributes belong directly under conditions")
        if isinstance(conditions, dict) and keys.intersection(conditions):
            if YAMLStorage._infer_type(policy_data) != "resource":
                raise CredentialSubjectError("Query attributes require a resource policy")
            for key in keys.intersection(conditions):
                if not PolicyAdapter.valid_query_condition(key, conditions[key]):
                    raise CredentialSubjectError(f"Invalid query attribute condition: {key}")
        if isinstance(env, dict) and "source_networks" in env and not valid_source_networks(env["source_networks"]):
            raise CredentialSubjectError("Invalid source network condition")
        # Outside `subjects` a selector would be dropped, widening the rule.
        if any(key in policy_data for key in ("auth_methods", "api_keys")):
            raise CredentialSubjectError("Credential subject selectors belong under subjects")
        subjects = policy_data.get("subjects")
        if not isinstance(subjects, dict) or not any(key in subjects for key in ("auth_methods", "api_keys")):
            return False
        if YAMLStorage._infer_type(policy_data) != "resource":
            raise CredentialSubjectError("Credential subject selectors require a resource policy")
        if not policy_data.get("name"):
            raise CredentialSubjectError("Credential subject policy requires a name")
        if "conditions" in policy_data and policy_data["conditions"] is None:
            raise CredentialSubjectError("Credential subject policy conditions must be a mapping")
        SubjectSpec.from_dict(subjects)
        return True

    @staticmethod
    def _union(*values) -> list:
        """Merge scalar or collection values into one list, in order, without duplicates."""
        merged = []
        for value in values:
            if not value:
                continue
            items = value if isinstance(value, (list, tuple, set)) else [value]
            merged.extend(item for item in items if item not in merged)
        return merged

    @staticmethod
    def _infer_type(policy_data: dict) -> str:
        """Return the entry's policy type; flat classic keys mean a classic policy."""
        if policy_data.get('policy_type'):
            return policy_data['policy_type']
        if policy_data.get('objects'):
            return 'object'
        if any(policy_data.get(key) for key in ('resource', 'groups', 'subject')):
            return 'policy'
        return 'resource'

    @staticmethod
    def _parse_file(
        path: Path, errors: Optional[list[str]] = None
    ) -> list[dict]:
        """Parse a YAML policy file into PDP-compatible policy dicts.

        The YAML schema supports:
        - ``version``: schema version (currently "1.0")
        - ``defaults``: default values (e.g. ``effect: deny``)
        - ``policies``: list of policy definitions

        Each policy is converted into a dict whose keys match the
        ``policy_type`` routing in ``PolicyAdapter``:

        - ``policy_type='resource'`` (default for YAML): uses ``resources``
          (plural) and structured ``subjects`` dict — consumed by
          ``PolicyAdapter._adapt_resource()``.
        - ``policy_type='policy'`` (classic/DB format): uses ``resource``
          (singular) and flat ``groups``/``subject`` keys — consumed by
          ``PolicyAdapter._adapt_classic()``.

        Both the nested shape (``subjects``/``conditions``/``resources``) and
        the flat classic keys (``groups``, ``subject``, ``roles``,
        ``exclude_groups``, ``exclude_users``, ``resource``, ``context``,
        ``environment``) are accepted and merged; ``objects``/``type`` and the
        tenant keys ``org_id``/``client_id`` are carried through. A restriction
        that cannot be carried is reported as a condition so ``PolicyAdapter``
        skips an ALLOW and keeps a DENY.

        Args:
            path: YAML file to parse.
            errors: Optional accumulator enabling strict reload validation.

        Returns:
            Parsed policy dictionaries. Invalid entries are reported to the
            accumulator during strict reload, which discards the staged rows.
        """
        strict = errors is not None
        try:
            with open(path, 'r') as f:
                data = yaml.safe_load(f)
        except Exception as exc:
            if strict:
                errors.append(f"{path}: failed to read YAML document: {exc}")
                return []
            raise

        if strict and not isinstance(data, dict):
            errors.append(f"{path}: YAML document must be a mapping")
            return []
        if data is None:
            return []
        if strict and 'policies' not in data:
            errors.append(f"{path}: YAML document must contain 'policies'")
            return []
        if strict and not isinstance(data['policies'], list):
            errors.append(f"{path}: 'policies' must be a list")
            return []

        policies = []
        try:
            default_effect = data.get('defaults', {}).get('effect', 'deny')
        except Exception as exc:
            if strict:
                errors.append(f"{path}: invalid defaults: {exc}")
                return []
            raise

        for position, policy_data in enumerate(data.get('policies', []), 1):
            constrained = False
            try:
                if not isinstance(policy_data, dict):
                    raise TypeError("policy entry must be a mapping")

                constrained = YAMLStorage._check_subjects(policy_data)
                raw_subjects_value = policy_data.get("subjects", {})
                policy_type = YAMLStorage._infer_type(policy_data)

                if not policy_data.get('name'):
                    raise ValueError("policy entry must have a name")
                effect_str = policy_data.get('effect', default_effect)
                effect = 'ALLOW' if effect_str.lower() == 'allow' else 'DENY'

                tenant_keys = ("org_id", "client_id")
                null_scope = any(
                    key in policy_data and policy_data[key] is None
                    for key in tenant_keys
                )
                if null_scope and (strict or effect == "ALLOW"):
                    raise ValueError("Tenant IDs cannot be null")

                raw_subjects = raw_subjects_value or {}
                unreadable_subjects = None
                if not isinstance(raw_subjects, dict):
                    # Not a mapping: nothing can be read from it, so report it as a lost restriction.
                    unreadable_subjects, raw_subjects = raw_subjects, {}
                subjects = {
                    field: YAMLStorage._union(raw_subjects.get(field), policy_data.get(flat))
                    for field, flat in YAMLStorage._SUBJECT_KEYS.items()
                }
                # Only names can be matched. Anything else is a lost restriction.
                unreadable_names = {}
                for field, values in subjects.items():
                    names = [item for item in values if isinstance(item, str)]
                    if len(names) != len(values) or isinstance(raw_subjects.get(field), dict):
                        unreadable_names[f"subjects.{field}"] = True
                        subjects[field] = names
                # Keys that look like subjects but are read by nobody (`Subjects`, `users`).
                misplaced = [
                    key
                    for key in SubjectSpec.misplaced_keys(policy_data)
                    if key not in YAMLStorage._SUBJECT_KEYS.values()
                ]
                if (unreadable_names or misplaced or unreadable_subjects is not None) and effect == "DENY":
                    # What is left could deny less than written: deny everyone instead.
                    subjects = {field: [] for field in subjects}
                if constrained:
                    subjects.update(
                        {key: raw_subjects[key] for key in ("auth_methods", "api_keys") if key in raw_subjects}
                    )
                resources = YAMLStorage._union(policy_data.get('resources'), policy_data.get('resource'))
                conditions = policy_data.get('conditions') or {}
                context = conditions.get('context') or policy_data.get('context') or {}
                environment = conditions.get('environment') or policy_data.get('environment') or {}

                if policy_type == 'resource':
                    policy_dict = {
                        'name': policy_data['name'],
                        'policy_type': 'resource',
                        'effect': effect,
                        'description': policy_data.get('description', ''),
                        'resources': resources,
                        'actions': policy_data.get('actions', []),
                        'subjects': {field: values for field, values in subjects.items() if values},
                        'conditions': context,
                        'environment': environment,
                        'priority': policy_data.get('priority', 0),
                        'enforcing': policy_data.get('enforcing', False),
                    }
                else:
                    policy_dict = {
                        'name': policy_data['name'],
                        'policy_type': policy_type,
                        'effect': effect,
                        'description': policy_data.get('description', ''),
                        'resource': resources,
                        'actions': policy_data.get('actions', []),
                        'context': context,
                        'environment': environment,
                        'conditions': context,
                        'priority': policy_data.get('priority', 0),
                        'enforcing': policy_data.get('enforcing', False),
                    }
                    policy_dict.update(
                        {flat: subjects[field] for field, flat in YAMLStorage._SUBJECT_KEYS.items()}
                    )
                    # ObjectPolicy: the adapter builds the resources from these.
                    policy_dict.update(
                        {key: policy_data[key] for key in ('objects', 'type') if policy_data.get(key)}
                    )
                # Tolerant startup keeps a DENY across the null axis while
                # retaining any explicit scope on the other axis.
                policy_dict.update(
                    {
                        key: policy_data[key]
                        for key in tenant_keys
                        if policy_data.get(key) is not None
                    }
                )
                # PolicyAdapter decides what to do with restrictions the engine
                # cannot enforce, so every one of them must reach it.
                policy_dict['scopes'] = policy_data.get('scopes', [])
                extra = {
                    key: value
                    for key, value in conditions.items()
                    if key not in ('context', 'environment')
                }
                # A subject field nobody reads, or a second context/environment that
                # differs, is a restriction that would be lost: report it as a condition, so
                # the adapter skips an ALLOW and keeps a DENY.
                # A blank subject field, including exclude_users, is a lost
                # restriction when there are no positive subjects.
                included = subjects['groups'] or subjects['users'] or subjects['roles']
                recognized_subject_keys = set(YAMLStorage._SUBJECT_KEYS)
                if constrained:
                    recognized_subject_keys.update(("auth_methods", "api_keys"))
                if unreadable_subjects is not None:
                    extra['subjects'] = unreadable_subjects
                extra.update(unreadable_names)
                extra.update({key: True for key in misplaced})
                extra.update(
                    {
                        key: None
                        for key in YAMLStorage._SUBJECT_KEYS.values()
                        if key in policy_data and policy_data[key] is None and not included
                    }
                )
                extra.update(
                    {
                        f'subjects.{key}': value
                        for key, value in raw_subjects.items()
                        if (value and key not in recognized_subject_keys) or (value is None and not included)
                    }
                )
                for key, used in (('context', context), ('environment', environment)):
                    flat_value = policy_data.get(key)
                    if flat_value and flat_value != used:
                        extra[key] = flat_value
                if extra:
                    context = policy_dict['conditions'] or {}
                    if not isinstance(context, dict):
                        context = {'context': context}
                    policy_dict['conditions'] = {**context, **extra}
                policies.append(policy_dict)
            except CredentialSubjectError:
                raise
            except Exception as exc:
                if constrained:
                    logger.error(
                        "Failed to parse constrained policy '%s' in %s (%s)",
                        policy_data.get("name", "unknown"),
                        path,
                        type(exc).__name__,
                    )
                    raise CredentialSubjectError("Invalid credential subject policy") from None
                if strict:
                    errors.append(f"{path}: policy entry {position}: {exc}")
                    continue
                policy_name = (
                    policy_data.get('name', 'unknown')
                    if isinstance(policy_data, dict)
                    else 'unknown'
                )
                logger.error(
                    f"Failed to parse policy "
                    f"'{policy_name}' "
                    f"in {path}: {exc}"
                )
                continue

        return policies
