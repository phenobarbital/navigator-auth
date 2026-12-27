"""
Resource.

Evaluates a Resource Object.
"""
from typing import List, Optional, Set, Pattern, Dict, Any, Mapping
import logging
import re
import fnmatch
from uuid import UUID
from enum import Enum
from dataclasses import dataclass, field
from navigator_auth.libs.parser import is_parseable


class ResourceType(Enum):
    """Types of resources in System."""
    TOOL = "tool"
    KB = "kb"
    VECTOR = "vector"
    AGENT = "agent"
    MCP = "mcp"
    URI = "uri"
    DATASET = "dataset"
    WIDGET = "widget"
    CARD = "card"
    # ── FEAT-091 (QuerySource pbac-support) ─────────────────────────
    SLUG = "slug"
    DATASOURCE = "datasource"
    DRIVER = "driver"
    RAW_QUERY = "raw_query"


class ActionType(Enum):
    """Standard actions for AI-Parrot resources."""
    # Tool actions
    TOOL_EXECUTE = "tool:execute"
    TOOL_LIST = "tool:list"
    TOOL_CONFIGURE = "tool:configure"

    # KB actions
    KB_QUERY = "kb:query"
    KB_WRITE = "kb:write"
    KB_ADMIN = "kb:admin"

    # Vector actions
    VECTOR_SEARCH = "vector:search"
    VECTOR_INSERT = "vector:insert"
    VECTOR_DELETE = "vector:delete"

    # Agent actions
    AGENT_CHAT = "agent:chat"
    AGENT_QUERY = "agent:query"
    AGENT_CONFIGURE = "agent:configure"

    # Dataset actions
    DATASET_READ = "dataset:read"
    DATASET_WRITE = "dataset:write"
    DATASET_DELETE = "dataset:delete"

    # Widget and Card actions
    WIDGET_VIEW = "widget:view"
    WIDGET_EDIT = "widget:edit"
    CARD_VIEW = "card:view"
    CARD_EDIT = "card:edit"

    # ── FEAT-091 (QuerySource pbac-support) ─────────────────────────
    SLUG_EXECUTE = "slug:execute"
    SLUG_LIST = "slug:list"
    DATASOURCE_USE = "datasource:use"
    DATASOURCE_LIST = "datasource:list"
    DRIVER_USE = "driver:use"
    DRIVER_LIST = "driver:list"
    RAW_QUERY_EXECUTE = "raw_query:execute"


@dataclass(frozen=True, slots=True)
class ResourcePattern:
    """
    Immutable, hashable resource pattern for efficient matching.

    Supports:
    - Exact match: "tool:jira_create"
    - Wildcard: "tool:jira_*"
    - All: "tool:*"
    """
    resource_type: ResourceType
    pattern: str
    _regex: Pattern = field(default=None, compare=False, hash=False)

    def __post_init__(self):
        # Convert glob pattern to regex for efficient matching
        if '*' in self.pattern or '?' in self.pattern:
            regex_pattern = fnmatch.translate(self.pattern)
            object.__setattr__(self, '_regex', re.compile(regex_pattern))

    @classmethod
    def from_string(cls, resource_str: str) -> 'ResourcePattern':
        """Parse 'type:pattern' string into ResourcePattern."""
        try:
            if ':' in resource_str:
                type_str, pattern = resource_str.split(':', 1)
                try:
                    resource_type = ResourceType(type_str)
                except ValueError:
                    # Fallback for custom types or if defined as string
                    resource_type = type_str
            else:
                # Default to wildcard type if no colon present
                resource_type = "*"
                pattern = resource_str
            return cls(resource_type=resource_type, pattern=pattern)
        except (ValueError, KeyError) as e:
            raise ValueError(f"Invalid resource pattern: {resource_str}") from e

    def matches(self, resource_name: str) -> bool:
        """Check if resource_name matches this pattern."""
        if self.pattern == '*':
            return True
        if self._regex:
            return bool(self._regex.match(resource_name))
        return self.pattern == resource_name

    def __hash__(self):
        return hash((self.resource_type, self.pattern))


class CredentialSubjectError(ValueError):
    """Report invalid credential policy configuration without echoing input."""


_AUTH_METHODS = frozenset({"apikey", "bearer", "cookie", "django", "partner", "token"})
_I64_MIN = -(2 ** 63)
_I64_MAX = 2 ** 63 - 1
_CREDENTIAL_SUBJECT_ERROR = "Invalid credential subject selector"
_SUBJECTS_SHAPE_ERROR = "Policy subjects must be a mapping of known keys"
_MEMBERSHIP_KEYS = ("groups", "users", "roles", "exclude_groups", "exclude_users")
_SUBJECT_KEYS = frozenset({*_MEMBERSHIP_KEYS, "auth_methods", "api_keys"})


def _credential_error() -> CredentialSubjectError:
    """Create the constant error used for invalid credential selectors."""
    return CredentialSubjectError(_CREDENTIAL_SUBJECT_ERROR)


def _names(value: Any) -> set[str]:
    """Read one membership value: a name, or a collection of names.

    A scalar string is one name, never its characters. Anything else, including a
    blank ``groups:``, raises: reading it as empty would widen an ALLOW or lift a DENY.
    """
    if isinstance(value, str):
        return {value}
    if isinstance(value, (list, tuple, set, frozenset)) and all(isinstance(item, str) for item in value):
        return set(value)
    raise CredentialSubjectError(_SUBJECTS_SHAPE_ERROR)


def _normalize_api_key_identity(value: tuple) -> tuple[int, Optional[str]]:
    """Validate and normalize one owner/device selector or request identity."""
    if type(value) is not tuple or len(value) != 2:
        raise _credential_error()
    user_id, device_id = value
    if isinstance(user_id, bool) or not isinstance(user_id, int):
        raise _credential_error()
    if not _I64_MIN <= user_id <= _I64_MAX:
        raise _credential_error()
    if device_id is None:
        return user_id, None
    if not isinstance(device_id, str):
        raise _credential_error()
    try:
        normalized_device_id = str(UUID(device_id))
    except (AttributeError, TypeError, ValueError):
        raise _credential_error() from None
    if normalized_device_id != device_id.lower():
        raise _credential_error()
    return user_id, normalized_device_id


@dataclass
class SubjectSpec:
    """Specification for policy subjects (who the policy applies to)."""
    groups: Set[str] = field(default_factory=set)
    users: Set[str] = field(default_factory=set)
    roles: Set[str] = field(default_factory=set)
    exclude_groups: Set[str] = field(default_factory=set)
    exclude_users: Set[str] = field(default_factory=set)
    auth_methods: Optional[Set[str]] = None
    api_keys: Optional[Set[tuple[int, Optional[str]]]] = None

    def __post_init__(self) -> None:
        """Validate direct inputs and normalize owner and device alternatives."""
        if self.auth_methods is not None:
            if not isinstance(self.auth_methods, set) or not self.auth_methods:
                raise _credential_error()
            if any(not isinstance(method, str) or method not in _AUTH_METHODS for method in self.auth_methods):
                raise _credential_error()
            self.auth_methods = set(self.auth_methods)

        if self.api_keys is not None:
            if not isinstance(self.api_keys, set) or not self.api_keys:
                raise _credential_error()
            self.api_keys = {
                _normalize_api_key_identity(identity)
                for identity in self.api_keys
            }

        if self.api_keys is not None and self.auth_methods is not None and "apikey" not in self.auth_methods:
            raise _credential_error()

    @staticmethod
    def misplaced_keys(entry: Mapping) -> list:
        """Return the keys of a policy entry that look like subjects put outside ``subjects``.

        Args:
            entry: A raw policy entry.

        Returns:
            Flat membership keys and misspellings of ``subjects``, such as ``Subjects``.
        """
        near = {"subject", "subjects", *_MEMBERSHIP_KEYS}
        return [key for key in entry if key != "subjects" and str(key).lower() in near]

    @staticmethod
    def check_shape(data: Any) -> None:
        """Reject subjects that would not be read as written.

        A misspelled key or a list instead of a mapping would leave the rule
        without its restriction, so both are errors. ``None`` means no subjects.

        Args:
            data: The raw ``subjects`` value of a policy.

        Raises:
            CredentialSubjectError: ``data`` is not a mapping or has unknown keys.
        """
        if data is None:
            return
        if not isinstance(data, Mapping) or set(data) - _SUBJECT_KEYS:
            raise CredentialSubjectError(_SUBJECTS_SHAPE_ERROR)
        for key in _MEMBERSHIP_KEYS:
            if key in data:
                _names(data[key])

    @classmethod
    def from_dict(cls, data: dict) -> 'SubjectSpec':
        """Create SubjectSpec from YAML dict."""
        cls.check_shape(data)
        data = data or {}
        auth_methods = None
        if 'auth_methods' in data:
            raw_methods = data['auth_methods']
            if not isinstance(raw_methods, list) or not raw_methods:
                raise _credential_error()
            auth_methods = set()
            for method in raw_methods:
                if not isinstance(method, str):
                    raise _credential_error()
                auth_methods.add(method)

        api_keys = None
        if 'api_keys' in data:
            raw_api_keys = data['api_keys']
            if not isinstance(raw_api_keys, list) or not raw_api_keys:
                raise _credential_error()
            api_keys = set()
            for selector in raw_api_keys:
                if not isinstance(selector, dict):
                    raise _credential_error()
                if 'user_id' not in selector or set(selector) - {'user_id', 'device_id'}:
                    raise _credential_error()
                if 'device_id' in selector and selector['device_id'] is None:
                    raise _credential_error()
                api_keys.add(
                    _normalize_api_key_identity(
                        (selector['user_id'], selector.get('device_id'))
                    )
                )

        return cls(
            groups=_names(data.get('groups', ())),
            users=_names(data.get('users', ())),
            roles=_names(data.get('roles', ())),
            exclude_groups=_names(data.get('exclude_groups', ())),
            exclude_users=_names(data.get('exclude_users', ())),
            auth_methods=auth_methods,
            api_keys=api_keys,
        )

    def matches_user(
        self,
        username: str,
        user_groups: Set[str],
        user_roles: Set[str] = None,
        authenticated: bool = True,
        *,
        auth_mechanism: Optional[str] = None,
        api_key_identity: Optional[tuple[int, str]] = None,
    ) -> bool:
        """Check if user matches this subject specification.

        Args:
            username: Name of the subject.
            user_groups: Groups of the subject.
            user_roles: Roles of the subject.
            authenticated: Whether the subject is authenticated. The ``"*"`` group
                matches only when True; callers pass True for a deny policy so a
                blanket deny still covers anonymous subjects.

        Returns:
            True when the subject matches.
        """
        user_roles = user_roles or set()

        # Check exclusions first (deny takes precedence)
        if username in self.exclude_users:
            return False
        if self.exclude_groups & user_groups:
            return False

        constrained = self.auth_methods is not None or self.api_keys is not None
        if constrained:
            if not authenticated:
                return False
            if self.auth_methods is not None:
                if not isinstance(auth_mechanism, str) or auth_mechanism not in self.auth_methods:
                    return False
            if self.api_keys is not None:
                if auth_mechanism != 'apikey':
                    return False
                try:
                    owner, device_id = _normalize_api_key_identity(api_key_identity)
                except CredentialSubjectError:
                    return False
                if device_id is None:
                    return False
                if not any(
                    allowed_owner == owner and (allowed_device is None or allowed_device == device_id)
                    for allowed_owner, allowed_device in self.api_keys
                ):
                    return False

        # Check inclusions
        if constrained and not (self.groups or self.users or self.roles):
            return True

        # Wildcard group means any authenticated user
        if '*' in self.groups and authenticated:
            return True
        if username in self.users:
            return True
        if self.groups & user_groups:
            return True
        if self.roles & user_roles:
            return True

        # No explicit allow
        return False


class RequestResource:
    def __init__(self, value):
        self._negative = False
        self.namespace: str = None
        self.resource_subtype: str = None
        self.resource_parts: List[str] = []
        self.is_regex: bool = False
        try:
            self.resource_type, self.raw_value = value.split(':', 1)
        except (ValueError, TypeError):
            self.resource_type = 'uri'
            self.raw_value = value

        if self.resource_type == 'urn':
            if self.raw_value.startswith('uri:'):
                self.resource_type, self.namespace, *self.resource_parts = re.split('[:|::]', self.raw_value)
            else:
                self.namespace, self.resource_type, *self.resource_parts = re.split('[:|::]', self.raw_value)

        if self.resource_type == 'uri':
            if self.namespace is not None:
                self.raw_value = self.namespace
            self.resource_subtype = 'uri'
            self.value = self.raw_value
        else:
            ## converting "resource_parts" to objects
            elements = []
            for el in self.resource_parts:
                if el:
                    if (obj := is_parseable(el)):
                        try:
                            value = obj(el)
                        except ValueError:
                            value = el
                        elements += value
                    else:
                        if el == '*':
                            elements = el
                        else:
                            elements.append(el)
            self.value = elements

    def __str__(self) -> str:
        if self.raw_value is None:
            return ''
        return self.raw_value

    def __repr__(self) -> str:
        return f"<{type(self).__name__}({self.resource_type}: {self.value!r})>"

class Resource:
    def __init__(self, value):
        self._negative = False
        self.namespace: str = None
        self.resource_subtype: str = None
        self.resource_parts: List[str] = []
        self.is_regex: bool = False
        try:
            self.resource_type, self.raw_value = value.split(':', 1)
        except (ValueError, TypeError):
            self.resource_type = 'uri'
            self.raw_value = value

        if self.resource_type == 'urn':
            if self.raw_value.startswith('uri:'):
                self.resource_type, self.namespace, *self.resource_parts = re.split('[:|::]', self.raw_value)
            else:
                self.namespace, self.resource_type, *self.resource_parts = re.split('[:|::]', self.raw_value)

        if self.resource_type == 'uri':
            if self.namespace is not None:
                self.raw_value = self.namespace
            self.resource_subtype = 'uri'
            if self.raw_value.startswith('!'):
                self._negative = True
                self.raw_value = self.raw_value[1:]
        else:
            ## converting "resource_parts" to objects
            elements = []
            for el in self.resource_parts:
                if el:
                    if (obj := is_parseable(el)):
                        try:
                            value = obj(el)
                        except ValueError:
                            value = el
                        elements += value
                    else:
                        try:
                            val = re.compile(f'^{el}$')
                            self.is_regex = True
                            elements.append(val)
                        except re.error:
                            if el == '*':
                                elements = el
                            else:
                                elements.append(el)
            self.resource_parts = elements
            if elements:
                ## disable using raw value
                self.raw_value = None
                self.value = None
        try:
            if self.raw_value is not None:
                self.value = re.compile(f'^{self.raw_value}$')
                self.is_regex = True
        except re.error:
            logging.warning(f'Resource {value} is not a Regular Expression.')
            self.value = self.raw_value
        ##
        if not self.resource_parts:
            self.resource_parts = []

    def __str__(self) -> str:
        if self.raw_value is None:
            return ''
        return self.raw_value

    def __repr__(self) -> str:
        if self.resource_parts:
            return f"<{type(self).__name__}({self.resource_type}: {self.resource_parts!r})>"
        return f"<{type(self).__name__}({self.resource_type}: {self.value!r})>"

    def is_negative(self):
        return self._negative

    def match_uri(self, value):
        if self.is_regex:
            return self.value.match(value)
        elif self.raw_value == '*':
            return True
        else:
            return self.raw_value == value

    def match_generic(self, ctx):
        try:
            value = ctx.get(self.resource_type)
        except AttributeError:
            value = ctx
        except KeyError:
            ### this resource doesn't match with any objects
            return False
        if isinstance(value, list):
            # Check if there are any elements in 'value' that are not in
            # the negated elements of resource_parts and are
            # not in the non-negated elements of resource_parts
            non_negated_elements = []
            negated_elements = []

            for elem in self.resource_parts:
                if isinstance(elem, re.Pattern):
                    non_negated_elements.append(elem)
                elif elem.startswith('!'):
                    negated_elements.append(elem.lstrip('!'))
                else:
                    non_negated_elements.append(elem)

            # non_negated_elements = [elem for elem in self.resource_parts if not elem.startswith('!')]
            # negated_elements = [elem.lstrip('!') for elem in self.resource_parts if elem.startswith('!')]
            if any(elem not in negated_elements and elem in non_negated_elements for elem in value):
                return True
            elif self.resource_parts == '*':
                return True
            else:
                return False
        if isinstance(self.resource_parts, list) and value in self.resource_parts:
            return True

        # Check if value matches any regex in self.resource_parts
        for resource_part in self.resource_parts:
            val = value
            if value is None:
                val = ''
            if isinstance(resource_part, re.Pattern) and resource_part.match(val):
                return True
        # If value is not in self.resource_parts and doesn't match any regex
        return False

    def match(self, value):
        if self.resource_type == 'uri':
            return self.match_uri(value)
        else:
            return self.match_generic(value)
        return False
