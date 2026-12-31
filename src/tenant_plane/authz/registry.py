from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from django.db import transaction

from tenant_plane.authz.conditions import canonicalize_condition, validate_condition
from tenant_plane.authz.policy import PolicyRuleSpec, ResourceSpec, normalize_field_list

Predicate = Callable[[Any, Any], bool]


@dataclass(frozen=True, slots=True)
class PermissionSpec:
    code: str
    delegable: bool = True
    sensitive: bool = False
    description: str = ""


@dataclass(frozen=True, slots=True)
class RoleTemplateSpec:
    name: str
    permissions: tuple[str, ...]
    max_delegable: tuple[str, ...] = ()
    tenant_wide: bool = False
    rules: tuple[PolicyRuleSpec, ...] = ()


@dataclass(frozen=True, slots=True)
class PermissionConflictSpec:
    permission_a: str
    permission_b: str
    scope_mode: str = "overlapping_scope"
    reason: str = ""


_VALID_SOD_SCOPE_MODES = frozenset({"overlapping_scope", "membership", "tenant_user"})


def _canonical_pair(code_a: str, code_b: str) -> tuple[str, str]:
    return (code_a, code_b) if code_a <= code_b else (code_b, code_a)


class PermissionRegistry:
    def __init__(self) -> None:
        self._namespaces: dict[str, set[str]] = {}
        self._permissions: dict[str, PermissionSpec] = {}
        # Keyed by (namespace, resource_type): two apps may each have a "document".
        self._resources: dict[tuple[str, str], ResourceSpec] = {}
        self._role_templates: dict[str, tuple[str, RoleTemplateSpec]] = {}
        self._predicates: dict[str, tuple[str, Predicate]] = {}
        self._conditions: dict[str, tuple[str, dict[str, Any]]] = {}
        self._conflicts: list[tuple[str, PermissionConflictSpec]] = []

    def register(
        self,
        *,
        namespace: str,
        permissions: Iterable[PermissionSpec] = (),
        resources: Iterable[ResourceSpec] = (),
        role_templates: Mapping[str, RoleTemplateSpec] | None = None,
        predicates: Mapping[str, Predicate] | None = None,
        conditions: Mapping[str, Mapping[str, Any]] | None = None,
        conflicts: Iterable[PermissionConflictSpec] = (),
    ) -> None:
        if not namespace or "." in namespace:
            raise ValueError(f"Invalid namespace {namespace!r}")
        if namespace in self._namespaces:
            raise ValueError(f"Namespace {namespace!r} is already registered")

        seen_codes: set[str] = set()
        new_permissions: dict[str, PermissionSpec] = {}
        for spec in permissions:
            parts = spec.code.split(".")
            if len(parts) != 3 or any(not p for p in parts):
                raise ValueError(
                    f"Permission code {spec.code!r} must have format '<namespace>.<resource>.<action>'"
                )
            if parts[0] != namespace:
                raise ValueError(
                    f"Permission code {spec.code!r} does not match namespace {namespace!r}"
                )
            if spec.code in seen_codes or spec.code in self._permissions:
                raise ValueError(f"Duplicate permission code {spec.code!r}")
            seen_codes.add(spec.code)
            new_permissions[spec.code] = spec

        new_resources: dict[tuple[str, str], ResourceSpec] = {}
        for item_spec in resources:
            resource_key = (namespace, item_spec.resource_type)
            if resource_key in new_resources:
                raise ValueError(f"Duplicate resource spec {item_spec.resource_type!r}")
            new_resources[resource_key] = item_spec

        known_codes = set(self._permissions) | seen_codes
        known_resources = {**self._resources, **new_resources}

        def _resource_spec_for_perm(perm_code: str) -> ResourceSpec | None:
            parts = perm_code.split(".")
            if len(parts) == 3:
                return known_resources.get((parts[0], parts[1]))
            return None

        new_templates: dict[str, tuple[str, RoleTemplateSpec]] = {}
        if role_templates:
            for key, tmpl in role_templates.items():
                if key in self._role_templates:
                    raise ValueError(f"Duplicate role template {key!r}")
                tmpl_perm_set = set(tmpl.permissions)
                for perm_code in tmpl.permissions:
                    if perm_code not in known_codes:
                        raise ValueError(
                            f"Role template {key!r} references unknown permission {perm_code!r}"
                        )
                for perm_code in tmpl.max_delegable:
                    if perm_code not in known_codes:
                        raise ValueError(
                            f"Role template {key!r} max_delegable references unknown permission {perm_code!r}"
                        )
                rules_by_perm: dict[str, list[PolicyRuleSpec]] = {}
                for rule in tmpl.rules:
                    if rule.permission not in tmpl_perm_set:
                        raise ValueError(
                            f"Role template {key!r} rule references permission {rule.permission!r} "
                            "which is not in template permissions"
                        )
                    res_spec = _resource_spec_for_perm(rule.permission)
                    allowed_cond_fields = (
                        res_spec.allowed_condition_fields()
                        if res_spec is not None and res_spec.condition_fields
                        else None
                    )
                    allowed_data_fields = (
                        res_spec.allowed_data_fields()
                        if res_spec is not None and res_spec.data_fields
                        else None
                    )
                    validate_condition(rule.condition, allowed_resource_fields=allowed_cond_fields)
                    normalize_field_list(
                        rule.fields,
                        allowed_fields=allowed_data_fields,
                        context_label=f"role template {key!r} rule fields",
                    )
                    rules_by_perm.setdefault(rule.permission, []).append(rule)
                for perm_code, perm_rules in rules_by_perm.items():
                    allow_rules = [r for r in perm_rules if r.effect == "allow"]
                    if not allow_rules:
                        raise ValueError(
                            f"Role template {key!r} has deny-only rules for {perm_code!r}; "
                            "at least one allow rule is required"
                        )
                    has_field_deny = any(
                        r.effect == "deny" and r.fields is not None for r in perm_rules
                    )
                    if has_field_deny:
                        res_spec = _resource_spec_for_perm(perm_code)
                        has_universe = res_spec is not None and bool(res_spec.data_fields)
                        all_allows_explicit = all(r.fields is not None for r in allow_rules)
                        if not has_universe and not all_allows_explicit:
                            raise ValueError(
                                f"Role template {key!r} has a field-level deny rule for "
                                f"{perm_code!r} without ResourceSpec.data_fields or explicit "
                                "allow fields"
                            )
                new_templates[key] = (namespace, tmpl)

        new_predicates: dict[str, tuple[str, Predicate]] = {}
        if predicates:
            for perm_code, predicate in predicates.items():
                if perm_code not in known_codes:
                    raise ValueError(f"Predicate registered for unknown permission {perm_code!r}")
                if perm_code in self._predicates:
                    raise ValueError(f"Duplicate predicate for permission {perm_code!r}")
                new_predicates[perm_code] = (namespace, predicate)

        new_conditions: dict[str, tuple[str, dict[str, Any]]] = {}
        if conditions:
            for perm_code, raw_cond in conditions.items():
                if perm_code not in known_codes:
                    raise ValueError(f"Condition registered for unknown permission {perm_code!r}")
                if perm_code in self._conditions:
                    raise ValueError(f"Duplicate condition for permission {perm_code!r}")
                res_spec = _resource_spec_for_perm(perm_code)
                allowed_cond_fields = (
                    res_spec.allowed_condition_fields()
                    if res_spec is not None and res_spec.condition_fields
                    else None
                )
                canonical = canonicalize_condition(
                    raw_cond, allowed_resource_fields=allowed_cond_fields
                )
                new_conditions[perm_code] = (namespace, canonical)

        existing_pairs = {
            _canonical_pair(spec.permission_a, spec.permission_b) for _, spec in self._conflicts
        }
        new_conflicts: list[tuple[str, PermissionConflictSpec]] = []
        for conflict in conflicts:
            if conflict.permission_a == conflict.permission_b:
                raise ValueError(
                    f"Permission conflict cannot pair {conflict.permission_a!r} with itself"
                )
            if conflict.permission_a not in known_codes:
                raise ValueError(
                    f"Permission conflict references unknown permission {conflict.permission_a!r}"
                )
            if conflict.permission_b not in known_codes:
                raise ValueError(
                    f"Permission conflict references unknown permission {conflict.permission_b!r}"
                )
            if conflict.scope_mode not in _VALID_SOD_SCOPE_MODES:
                raise ValueError(
                    f"Invalid SoD scope_mode {conflict.scope_mode!r}; "
                    f"expected one of {sorted(_VALID_SOD_SCOPE_MODES)}"
                )
            pair = _canonical_pair(conflict.permission_a, conflict.permission_b)
            if pair in existing_pairs:
                raise ValueError(f"Duplicate permission conflict for {pair[0]!r} and {pair[1]!r}")
            existing_pairs.add(pair)
            new_conflicts.append((namespace, conflict))

        self._namespaces[namespace] = seen_codes
        self._permissions.update(new_permissions)
        self._resources.update(new_resources)
        self._role_templates.update(new_templates)
        self._predicates.update(new_predicates)
        self._conditions.update(new_conditions)
        self._conflicts.extend(new_conflicts)

    def unregister(self, namespace: str) -> None:
        codes = self._namespaces.pop(namespace, set())
        for code in codes:
            self._permissions.pop(code, None)
        for resource_key in [k for k in self._resources if k[0] == namespace]:
            self._resources.pop(resource_key, None)
        for key in [k for k, (ns, _) in self._role_templates.items() if ns == namespace]:
            self._role_templates.pop(key, None)
        for key in [k for k, (ns, _) in self._predicates.items() if ns == namespace]:
            self._predicates.pop(key, None)
        for key in [k for k, (ns, _) in self._conditions.items() if ns == namespace]:
            self._conditions.pop(key, None)
        self._conflicts = [
            (ns, spec)
            for ns, spec in self._conflicts
            if ns != namespace and spec.permission_a not in codes and spec.permission_b not in codes
        ]

    def get_permission(self, code: str) -> PermissionSpec:
        return self._permissions[code]

    def has_permission(self, code: str) -> bool:
        return code in self._permissions

    def all_permissions(self) -> tuple[PermissionSpec, ...]:
        return tuple(self._permissions.values())

    def get_resource(
        self, resource_type: str, *, namespace: str | None = None
    ) -> ResourceSpec | None:
        """Return the spec ``namespace`` registered for ``resource_type``.

        Without ``namespace``, return the spec only if a single app registered that type.
        """
        if namespace is not None:
            return self._resources.get((namespace, resource_type))
        matches = [spec for (_, rt), spec in self._resources.items() if rt == resource_type]
        return matches[0] if len(matches) == 1 else None

    def get_predicate(self, code: str) -> Predicate | None:
        entry = self._predicates.get(code)
        return entry[1] if entry is not None else None

    def get_condition(self, code: str) -> dict[str, Any] | None:
        entry = self._conditions.get(code)
        return entry[1] if entry is not None else None

    def get_role_template(self, name: str) -> RoleTemplateSpec | None:
        entry = self._role_templates.get(name)
        return entry[1] if entry is not None else None

    def get_role_templates(self) -> dict[str, RoleTemplateSpec]:
        return {k: tmpl for k, (_, tmpl) in self._role_templates.items()}

    def get_conflicts(self) -> tuple[PermissionConflictSpec, ...]:
        return tuple(spec for _, spec in self._conflicts)


registry = PermissionRegistry()

# Built-in tenant_plane permissions
registry.register(
    namespace="tenant_plane",
    permissions=(
        PermissionSpec(
            code="tenant_plane.assignment.create",
            delegable=True,
            sensitive=True,
            description="Create role assignments within covered scopes.",
        ),
        PermissionSpec(
            code="tenant_plane.assignment.revoke",
            delegable=True,
            sensitive=True,
            description="Revoke role assignments within covered scopes.",
        ),
        PermissionSpec(
            code="tenant_plane.sod.manage",
            delegable=False,
            sensitive=True,
            description="Create and delete tenant separation-of-duties rules.",
        ),
        PermissionSpec(
            code="tenant_plane.group.manage",
            delegable=True,
            sensitive=True,
            description="Create and manage groups and group memberships.",
        ),
        PermissionSpec(
            code="tenant_plane.delegation.invite",
            delegable=True,
            sensitive=True,
            description="Invite a membership to a host unit with a delegated role.",
        ),
        PermissionSpec(
            code="tenant_plane.delegation.release",
            delegable=True,
            sensitive=True,
            description="Approve home-unit release for a pending guest invitation.",
        ),
        PermissionSpec(
            code="tenant_plane.delegation.revoke",
            delegable=True,
            sensitive=True,
            description="Revoke a pending or accepted guest invitation.",
        ),
    ),
)


@transaction.atomic
def sync_permissions(reg: PermissionRegistry | None = None) -> tuple[int, int]:
    from tenant_plane.authz.models import Permission, PermissionConflict, Role

    target = reg or registry
    perm_map: dict[str, Permission] = {}
    synced_perms = 0
    for spec in target.all_permissions():
        perm, _ = Permission.objects.update_or_create(
            code=spec.code,
            defaults={
                "delegable": spec.delegable,
                "sensitive": spec.sensitive,
                "description": spec.description,
            },
        )
        perm_map[spec.code] = perm
        synced_perms += 1

    synced_roles = 0
    for tmpl in target.get_role_templates().values():
        serialized_rules = [rule.to_dict() for rule in tmpl.rules]
        role, _ = Role.objects.update_or_create(
            tenant=None,
            name=tmpl.name,
            defaults={
                "tenant_wide": tmpl.tenant_wide,
                "policy_rules": serialized_rules,
            },
        )
        role.permissions.set([perm_map[code] for code in tmpl.permissions if code in perm_map])
        role.max_delegable.set([perm_map[code] for code in tmpl.max_delegable if code in perm_map])
        synced_roles += 1

    synced_conflict_ids: list[int] = []
    for conflict in target.get_conflicts():
        perm_a = perm_map.get(conflict.permission_a)
        perm_b = perm_map.get(conflict.permission_b)
        if perm_a is None or perm_b is None:
            continue
        if perm_a.pk > perm_b.pk:
            perm_a, perm_b = perm_b, perm_a
        conflict_row, _ = PermissionConflict.objects.update_or_create(
            tenant=None,
            permission_a=perm_a,
            permission_b=perm_b,
            defaults={
                "scope_mode": conflict.scope_mode,
                "reason": conflict.reason,
            },
        )
        synced_conflict_ids.append(conflict_row.pk)

    PermissionConflict.objects.filter(tenant__isnull=True).exclude(
        pk__in=synced_conflict_ids
    ).delete()

    return synced_perms, synced_roles
