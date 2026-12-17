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
        self._policies = []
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
                self._policies.extend(policies)
                logger.debug(f"Loaded {len(policies)} policies from {path.name}")
            except Exception as exc:
                logger.error(f"Failed to load YAML policy file {path}: {exc}")
                continue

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
        with open(path, 'w') as f:
            yaml.dump(data, f, default_flow_style=False, sort_keys=False)
        logger.info(f"Saved policy '{name}' to {path}")

    async def reload(self) -> list[dict]:
        """Stage every YAML file and report all failures together.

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

        Args:
            path: YAML file to parse.
            errors: Optional accumulator enabling strict reload validation.

        Returns:
            Parsed policy dictionaries. Invalid entries are omitted only in
            tolerant startup mode.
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
            try:
                if not isinstance(policy_data, dict):
                    raise TypeError("policy entry must be a mapping")
                if not policy_data.get('name'):
                    raise ValueError("policy entry must have a name")
                effect_str = policy_data.get('effect', default_effect)
                effect = 'ALLOW' if effect_str.lower() == 'allow' else 'DENY'

                subjects = policy_data.get('subjects', {})
                conditions = policy_data.get('conditions', {})
                policy_type = policy_data.get('policy_type', 'resource')

                if policy_type == 'resource':
                    policy_dict = {
                        'name': policy_data['name'],
                        'policy_type': 'resource',
                        'effect': effect,
                        'description': policy_data.get('description', ''),
                        'resources': policy_data.get('resources', []),
                        'actions': policy_data.get('actions', []),
                        'subjects': subjects,
                        'conditions': conditions.get('context', {}),
                        'environment': conditions.get('environment', {}),
                        'priority': policy_data.get('priority', 0),
                        'enforcing': policy_data.get('enforcing', False),
                    }
                else:
                    policy_dict = {
                        'name': policy_data['name'],
                        'policy_type': policy_type,
                        'effect': effect,
                        'description': policy_data.get('description', ''),
                        'resource': policy_data.get('resources', []),
                        'actions': policy_data.get('actions', []),
                        'groups': subjects.get('groups', []),
                        'subject': subjects.get('users', []),
                        'context': conditions.get('context', {}),
                        'environment': conditions.get('environment', {}),
                        'conditions': conditions.get('context', {}),
                        'priority': policy_data.get('priority', 0),
                        'enforcing': policy_data.get('enforcing', False),
                    }
                # PolicyAdapter decides what to do with restrictions the engine
                # cannot enforce, so every one of them must reach it.
                policy_dict['scopes'] = policy_data.get('scopes', [])
                extra = {
                    key: value
                    for key, value in conditions.items()
                    if key not in ('context', 'environment')
                }
                if extra:
                    context = policy_dict['conditions'] or {}
                    if not isinstance(context, dict):
                        context = {'context': context}
                    policy_dict['conditions'] = {**context, **extra}
                policies.append(policy_dict)
            except Exception as exc:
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
