from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from django.db import transaction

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
        self._role_templates: dict[str, tuple[str, RoleTemplateSpec]] = {}
        self._predicates: dict[str, tuple[str, Predicate]] = {}
        self._conflicts: list[tuple[str, PermissionConflictSpec]] = []

    def register(
        self,
        *,
        namespace: str,
        permissions: Iterable[PermissionSpec] = (),
        role_templates: Mapping[str, RoleTemplateSpec] | None = None,
        predicates: Mapping[str, Predicate] | None = None,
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

        known_codes = set(self._permissions) | seen_codes

        new_templates: dict[str, tuple[str, RoleTemplateSpec]] = {}
        if role_templates:
            for key, tmpl in role_templates.items():
                if key in self._role_templates:
                    raise ValueError(f"Duplicate role template {key!r}")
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
                new_templates[key] = (namespace, tmpl)

        new_predicates: dict[str, tuple[str, Predicate]] = {}
        if predicates:
            for perm_code, predicate in predicates.items():
                if perm_code not in known_codes:
                    raise ValueError(f"Predicate registered for unknown permission {perm_code!r}")
                if perm_code in self._predicates:
                    raise ValueError(f"Duplicate predicate for permission {perm_code!r}")
                new_predicates[perm_code] = (namespace, predicate)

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
        self._role_templates.update(new_templates)
        self._predicates.update(new_predicates)
        self._conflicts.extend(new_conflicts)

    def unregister(self, namespace: str) -> None:
        codes = self._namespaces.pop(namespace, set())
        for code in codes:
            self._permissions.pop(code, None)
        for key in [k for k, (ns, _) in self._role_templates.items() if ns == namespace]:
            self._role_templates.pop(key, None)
        for key in [k for k, (ns, _) in self._predicates.items() if ns == namespace]:
            self._predicates.pop(key, None)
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

    def get_predicate(self, code: str) -> Predicate | None:
        entry = self._predicates.get(code)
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
        role, _ = Role.objects.update_or_create(
            tenant=None,
            name=tmpl.name,
            defaults={"tenant_wide": tmpl.tenant_wide},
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
