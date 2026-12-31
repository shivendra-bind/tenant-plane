"""Code-first ABAC resource specs, policy rules, and fluent ``PolicyBuilder``."""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, Self

from tenant_plane.authz.conditions import ConditionError, canonicalize_condition

if TYPE_CHECKING:
    from tenant_plane.authz.registry import RoleTemplateSpec

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_VALID_EFFECTS = frozenset({"allow", "deny"})

PolicyEffect = Literal["allow", "deny"]


def normalize_field_list(
    fields: Iterable[str] | None,
    *,
    allowed_fields: Collection[str] | None = None,
    context_label: str = "fields",
) -> tuple[str, ...] | None:
    """Validate and canonically sort a field allowlist/denylist (``None`` = unrestricted)."""
    if fields is None:
        return None
    if isinstance(fields, (str, bytes)):
        raise ConditionError(f"{context_label} must be an iterable of field names, not a string")
    items = list(fields)
    if not items:
        raise ConditionError(f"{context_label} must be None or a non-empty collection of fields")
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, str) or "__" in item or not _IDENT_RE.match(item):
            raise ConditionError(f"Invalid field name {item!r} in {context_label}")
        if allowed_fields is not None and item not in allowed_fields:
            raise ConditionError(
                f"Field {item!r} in {context_label} is not in allowed data fields "
                f"{sorted(allowed_fields)}"
            )
        seen.add(item)
    return tuple(sorted(seen))


@dataclass(frozen=True, slots=True)
class ResourceSpec:
    """Schema metadata for a host-app resource used by ABAC conditions and field permissions.

    ``condition_fields`` may be a tuple of model field names (e.g. ``("status", "is_locked")``)
    or a mapping from logical condition field names to plain model column/attribute names.
    ``data_fields`` lists the full set of readable/writable fields for field-level rules.
    """

    resource_type: str
    condition_fields: tuple[str, ...] | Mapping[str, str] = ()
    data_fields: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.resource_type or "." in self.resource_type or "__" in self.resource_type:
            raise ValueError(f"Invalid resource_type: {self.resource_type!r}")
        if isinstance(self.condition_fields, Mapping):
            for logical, target in self.condition_fields.items():
                if not isinstance(logical, str) or "__" in logical or not _IDENT_RE.match(logical):
                    raise ValueError(f"Invalid condition field name: {logical!r}")
                if not isinstance(target, str) or "__" in target or not _IDENT_RE.match(target):
                    raise ValueError(f"Invalid mapped model field name: {target!r}")
        else:
            for name in self.condition_fields:
                if not isinstance(name, str) or "__" in name or not _IDENT_RE.match(name):
                    raise ValueError(f"Invalid condition field name: {name!r}")
        for name in self.data_fields:
            if not isinstance(name, str) or "__" in name or not _IDENT_RE.match(name):
                raise ValueError(f"Invalid data field name: {name!r}")

    def allowed_condition_fields(self) -> frozenset[str]:
        if isinstance(self.condition_fields, Mapping):
            return frozenset(self.condition_fields.keys())
        return frozenset(self.condition_fields)

    def field_map(self) -> dict[str, str]:
        if isinstance(self.condition_fields, Mapping):
            return dict(self.condition_fields)
        return {name: name for name in self.condition_fields}

    def allowed_data_fields(self) -> frozenset[str]:
        return frozenset(self.data_fields)


@dataclass(frozen=True, slots=True)
class PolicyRuleSpec:
    """One declarative allow/deny ABAC rule attached to a role template or DB ``Role``."""

    permission: str
    effect: PolicyEffect = "allow"
    condition: Mapping[str, Any] | None = None
    fields: tuple[str, ...] | frozenset[str] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.permission, str) or not self.permission:
            raise ConditionError("PolicyRuleSpec.permission must be a non-empty string")
        if self.effect not in _VALID_EFFECTS:
            raise ConditionError(
                f"Invalid policy effect {self.effect!r}; expected 'allow' or 'deny'"
            )
        norm_cond = canonicalize_condition(self.condition) or None
        norm_fields = normalize_field_list(self.fields, context_label="PolicyRuleSpec.fields")
        object.__setattr__(self, "condition", norm_cond)
        object.__setattr__(self, "fields", norm_fields)

    def to_dict(self) -> dict[str, Any]:
        fields_norm = normalize_field_list(self.fields, context_label="PolicyRuleSpec.fields")
        return {
            "permission": self.permission,
            "effect": self.effect,
            "condition": canonicalize_condition(self.condition),
            "fields": list(fields_norm) if fields_norm is not None else None,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> PolicyRuleSpec:
        if not isinstance(raw, Mapping):
            raise ConditionError("Each policy rule must be a dict")
        allowed_keys = {"permission", "effect", "condition", "fields"}
        unknown = set(raw.keys()) - allowed_keys
        if unknown:
            raise ConditionError(f"Unknown key(s) in policy rule: {sorted(unknown)}")
        permission = raw.get("permission")
        if not isinstance(permission, str) or not permission:
            raise ConditionError("Policy rule requires a non-empty string 'permission'")
        effect_raw = raw.get("effect", "allow")
        if effect_raw not in _VALID_EFFECTS:
            raise ConditionError(
                f"Invalid policy effect {effect_raw!r}; expected 'allow' or 'deny'"
            )
        effect: PolicyEffect = "deny" if effect_raw == "deny" else "allow"
        condition = canonicalize_condition(raw.get("condition"))
        fields = normalize_field_list(raw.get("fields"), context_label="policy_rule.fields")
        return cls(
            permission=permission,
            effect=effect,
            condition=condition or None,
            fields=fields,
        )


def validate_policy_rules_json(raw: Any) -> list[dict[str, Any]]:
    """Validate and canonicalize a JSON list of policy rule dicts (for ``Role.policy_rules``)."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ConditionError("policy_rules must be a list of rule dicts")
    specs = [PolicyRuleSpec.from_dict(item) for item in raw]
    effects_by_perm: dict[str, set[str]] = {}
    for spec in specs:
        effects_by_perm.setdefault(spec.permission, set()).add(spec.effect)
    for perm, effects in effects_by_perm.items():
        if "deny" in effects and "allow" not in effects:
            raise ConditionError(
                f"policy_rules for permission {perm!r} cannot contain only 'deny' rules "
                "without at least one 'allow' rule"
            )
    return [spec.to_dict() for spec in specs]


class PolicyBuilder:
    """Fluent builder for composing role-template ABAC & field-level rules in Python code."""

    def __init__(self) -> None:
        self._rules: list[PolicyRuleSpec] = []

    def allow(
        self,
        permission: str,
        *,
        condition: Mapping[str, Any] | None = None,
        fields: Iterable[str] | None = None,
    ) -> Self:
        norm_fields = normalize_field_list(fields, context_label="allow.fields")
        norm_cond = canonicalize_condition(condition) or None
        self._rules.append(
            PolicyRuleSpec(
                permission=permission,
                effect="allow",
                condition=norm_cond,
                fields=norm_fields,
            )
        )
        return self

    def deny(
        self,
        permission: str,
        *,
        condition: Mapping[str, Any] | None = None,
        fields: Iterable[str] | None = None,
    ) -> Self:
        norm_fields = normalize_field_list(fields, context_label="deny.fields")
        norm_cond = canonicalize_condition(condition) or None
        self._rules.append(
            PolicyRuleSpec(
                permission=permission,
                effect="deny",
                condition=norm_cond,
                fields=norm_fields,
            )
        )
        return self

    @property
    def rules(self) -> tuple[PolicyRuleSpec, ...]:
        return tuple(self._rules)

    @property
    def permissions(self) -> tuple[str, ...]:
        seen: list[str] = []
        for rule in self._rules:
            if rule.effect == "allow" and rule.permission not in seen:
                seen.append(rule.permission)
        return tuple(seen)

    def build_role_template(
        self,
        name: str,
        *,
        permissions: Iterable[str] | None = None,
        max_delegable: Iterable[str] = (),
        tenant_wide: bool = False,
    ) -> RoleTemplateSpec:
        from tenant_plane.authz.registry import RoleTemplateSpec

        derived_perms = tuple(permissions) if permissions is not None else self.permissions
        return RoleTemplateSpec(
            name=name,
            permissions=derived_perms,
            max_delegable=tuple(max_delegable),
            tenant_wide=tenant_wide,
            rules=self.rules,
        )
