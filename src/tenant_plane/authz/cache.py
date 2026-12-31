from __future__ import annotations

import logging
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from django.core.cache import caches
from django.db import router, transaction
from django.db.models import Q

from tenant_plane.authz.conditions import ConditionError, canonicalize_condition
from tenant_plane.authz.models import RoleAssignment
from tenant_plane.authz.policy import PolicyEffect, PolicyRuleSpec
from tenant_plane.authz.registry import registry
from tenant_plane.org.services.versions import get_grants_version
from tenant_plane.tenancy.context import Context, current_context
from tenant_plane.tenancy.models import TenantMismatchError

logger = logging.getLogger(__name__)

_CACHE_SCHEMA_VERSION = "v2"

_group_audit_ctx: ContextVar[Context | None] = ContextVar(
    "tenant_plane_group_audit_ctx", default=None
)
_suppress_group_m2m_audit: ContextVar[bool] = ContextVar(
    "tenant_plane_suppress_group_m2m_audit", default=False
)


@dataclass(frozen=True, slots=True)
class CachedPolicyRule:
    permission: str
    effect: PolicyEffect
    condition: dict[str, Any]
    fields: frozenset[str] | None


@dataclass(frozen=True, slots=True)
class CachedGrant:
    assignment_id: Any
    role_id: Any
    tenant_wide: bool
    permissions: frozenset[str]
    scope_type: str
    unit_id: Any
    unit_path: str | None
    include_descendants: bool
    resource_type: str
    resource_id: str
    valid_lower: datetime | None
    valid_upper: datetime | None
    revoked_at: datetime | None
    source: str
    valid_lower_inc: bool = True
    valid_upper_inc: bool = False
    role_name: str = ""
    conditions: dict[str, Any] = field(default_factory=dict)
    allowed_fields: frozenset[str] | None = None
    policy_rules: tuple[CachedPolicyRule, ...] = ()


def _cached_rules_for_role(role: Any) -> tuple[CachedPolicyRule, ...]:
    raw_rules = getattr(role, "policy_rules", None)
    parsed: list[CachedPolicyRule] = []
    if raw_rules:
        for item in raw_rules:
            spec = PolicyRuleSpec.from_dict(item)
            parsed.append(
                CachedPolicyRule(
                    permission=spec.permission,
                    effect=spec.effect,
                    condition=canonicalize_condition(spec.condition),
                    fields=frozenset(spec.fields) if spec.fields is not None else None,
                )
            )
        return tuple(parsed)
    if getattr(role, "tenant_id", None) is None:
        tmpl = registry.get_role_template(role.name)
        if tmpl is not None and tmpl.rules:
            for spec in tmpl.rules:
                parsed.append(
                    CachedPolicyRule(
                        permission=spec.permission,
                        effect=spec.effect,
                        condition=canonicalize_condition(spec.condition),
                        fields=frozenset(spec.fields) if spec.fields is not None else None,
                    )
                )
    return tuple(parsed)


def _cache_key(tenant_id: Any, grants_version: int, membership_id: Any) -> str:
    return (
        f"tenant_plane:grants:{_CACHE_SCHEMA_VERSION}:{tenant_id}:{grants_version}:{membership_id}"
    )


def get_membership_grants(
    tenant: Any,
    membership: Any,
    *,
    cache_backend: Any = None,
) -> tuple[CachedGrant, ...]:
    cache = cache_backend if cache_backend is not None else caches["default"]
    version = get_grants_version(tenant)
    key = _cache_key(tenant.pk, version, membership.pk)
    cached: tuple[CachedGrant, ...] | None = cache.get(key)
    if cached is not None:
        return cached

    qs = (
        RoleAssignment._base_manager.filter(
            tenant_id=tenant.pk,
            revoked_at__isnull=True,
        )
        .filter(Q(membership_id=membership.pk) | Q(group__memberships=membership.pk))
        .select_related("role", "unit")
        .prefetch_related("role__permissions")
        .distinct()
    )

    grants: list[CachedGrant] = []
    for assignment in qs:
        valid = assignment.valid
        # An empty (or missing) range is never active. Without this check its None bounds
        # would be read as "unbounded" and grant indefinite access.
        if valid is None or getattr(valid, "isempty", False):
            continue
        valid_lower = getattr(valid, "lower", None) if valid is not None else None
        valid_upper = getattr(valid, "upper", None) if valid is not None else None
        valid_lower_inc = bool(getattr(valid, "lower_inc", True))
        valid_upper_inc = bool(getattr(valid, "upper_inc", False))
        perm_codes = frozenset(p.code for p in assignment.role.permissions.all())
        raw_conditions = getattr(assignment, "conditions", None) or {}
        raw_allowed_fields = getattr(assignment, "allowed_fields", None)
        try:
            canon_conditions = canonicalize_condition(raw_conditions) if raw_conditions else {}
            if raw_allowed_fields is None:
                parsed_allowed_fields: frozenset[str] | None = None
            elif isinstance(raw_allowed_fields, (list, tuple, set, frozenset)) and all(
                isinstance(item, str) for item in raw_allowed_fields
            ):
                parsed_allowed_fields = frozenset(raw_allowed_fields)
            else:
                raise ValueError(f"Invalid allowed_fields value: {raw_allowed_fields!r}")
            parsed_policy_rules = _cached_rules_for_role(assignment.role)
        except (ConditionError, ValueError, TypeError):
            logger.warning(
                "Skipping RoleAssignment %s due to invalid ABAC configuration",
                assignment.pk,
                exc_info=True,
            )
            continue
        grants.append(
            CachedGrant(
                assignment_id=assignment.pk,
                role_id=assignment.role_id,
                tenant_wide=bool(assignment.role.tenant_wide),
                permissions=perm_codes,
                scope_type=assignment.scope_type,
                unit_id=assignment.unit_id,
                unit_path=assignment.unit.path if assignment.unit is not None else None,
                include_descendants=bool(assignment.include_descendants),
                resource_type=assignment.resource_type,
                resource_id=assignment.resource_id,
                valid_lower=valid_lower,
                valid_upper=valid_upper,
                revoked_at=assignment.revoked_at,
                source=assignment.source,
                valid_lower_inc=valid_lower_inc,
                valid_upper_inc=valid_upper_inc,
                role_name=assignment.role.name,
                conditions=canon_conditions,
                allowed_fields=parsed_allowed_fields,
                policy_rules=parsed_policy_rules,
            )
        )

    result = tuple(grants)
    db = router.db_for_read(RoleAssignment)
    conn = transaction.get_connection(using=db)
    if conn.in_atomic_block:
        transaction.on_commit(lambda: cache.set(key, result), using=db)
    elif conn.get_autocommit():
        cache.set(key, result)
    return result


def _bump_tenants_for_role(role: Any) -> None:
    from tenant_plane.org.services.versions import bump_grants_version
    from tenant_plane.tenancy.models import get_tenant_model

    if role.tenant_id is not None:
        bump_grants_version(role.tenant)
        return

    # System role: any tenant may hold assignments of it. Do not discover them by querying
    # RoleAssignment: it is protected by FORCE RLS, so without a tenant context (e.g. in
    # ``sync_permissions``) that query sees nothing and no cache would be invalidated.
    tenant_model = get_tenant_model()
    for tenant in tenant_model._base_manager.all():
        bump_grants_version(tenant)


def _other_side_ids(through: Any, instance: Any, field: str, other: str) -> set[Any]:
    """Ids linked to ``instance``, read before a reverse ``clear()`` removes the rows."""
    return set(
        through._default_manager.filter(**{f"{field}_id": instance.pk}).values_list(
            f"{other}_id", flat=True
        )
    )


def _on_group_memberships_changed(
    sender: Any,
    instance: Any,
    action: str,
    reverse: bool = False,
    pk_set: set[Any] | None = None,
    **kwargs: Any,
) -> None:
    """Handle both ``group.memberships`` and the reverse ``membership.authz_groups``."""
    from tenant_plane.authz.models import Group
    from tenant_plane.authz.signals import group_membership_changed
    from tenant_plane.org.models import get_membership_model
    from tenant_plane.org.services.versions import bump_grants_version

    if action == "pre_add" and pk_set:
        other: Any = Group if reverse else get_membership_model()
        same_tenant = other._base_manager.filter(pk__in=pk_set, tenant_id=instance.tenant_id)
        if same_tenant.count() != len(pk_set):
            raise TenantMismatchError("A group and its members must belong to the same tenant")
        return
    if action == "pre_clear" and reverse:
        field: Any = Group._meta.get_field("memberships")
        instance._tp_cleared_ids = _other_side_ids(
            sender, instance, field.m2m_reverse_field_name(), field.m2m_field_name()
        )
        return
    if action not in {"post_add", "post_remove", "post_clear"}:
        return

    if getattr(instance, "tenant_id", None) is not None:
        bump_grants_version(instance.tenant)

    if _suppress_group_m2m_audit.get():
        return
    if reverse:
        ids = instance.__dict__.pop("_tp_cleared_ids", set()) if pk_set is None else pk_set
        changes = [(group, [instance.pk]) for group in Group._base_manager.filter(pk__in=ids)]
    else:
        changes = [(instance, sorted(pk_set or ()))]
    for group, membership_ids in changes:
        group_membership_changed.send(
            sender=Group,
            ctx=_group_audit_ctx.get() or current_context(),
            group=group,
            action=action.removeprefix("post_"),
            membership_ids=membership_ids,
        )


def _emit_role_permissions_changed(
    role: Any,
    *,
    field: str,
    action: str,
    pk_set: set[Any] | None,
) -> None:
    from tenant_plane.authz.models import Permission, Role
    from tenant_plane.authz.signals import role_permissions_changed

    permission_codes = (
        sorted(Permission.objects.filter(pk__in=pk_set).values_list("code", flat=True))
        if pk_set
        else []
    )
    role_permissions_changed.send(
        sender=Role,
        ctx=current_context(),
        role=role,
        field=field,
        action=action.removeprefix("post_"),
        permission_codes=permission_codes,
    )


def _role_m2m_changed(
    field_name: str,
    sender: Any,
    instance: Any,
    action: str,
    reverse: bool,
    pk_set: set[Any] | None,
) -> None:
    """Handle ``role.<field>`` and its reverse (``permission.roles`` and friends)."""
    from tenant_plane.authz.models import Role

    if action == "pre_clear" and reverse:
        field: Any = Role._meta.get_field(field_name)
        instance._tp_cleared_ids = _other_side_ids(
            sender, instance, field.m2m_reverse_field_name(), field.m2m_field_name()
        )
        return
    if action not in {"post_add", "post_remove", "post_clear"}:
        return

    changes: list[tuple[Any, set[Any] | None]]
    if reverse:
        ids = instance.__dict__.pop("_tp_cleared_ids", set()) if pk_set is None else pk_set
        changes = [(role, {instance.pk}) for role in Role._base_manager.filter(pk__in=ids)]
    else:
        changes = [(instance, pk_set)]
    for role, permission_ids in changes:
        # max_delegable is read live by the governance checks, so only permissions are cached.
        if field_name == "permissions":
            _bump_tenants_for_role(role)
        _emit_role_permissions_changed(role, field=field_name, action=action, pk_set=permission_ids)


def _on_role_permissions_changed(
    sender: Any,
    instance: Any,
    action: str,
    reverse: bool = False,
    pk_set: set[Any] | None = None,
    **kwargs: Any,
) -> None:
    _role_m2m_changed("permissions", sender, instance, action, reverse, pk_set)


def _on_role_max_delegable_changed(
    sender: Any,
    instance: Any,
    action: str,
    reverse: bool = False,
    pk_set: set[Any] | None = None,
    **kwargs: Any,
) -> None:
    _role_m2m_changed("max_delegable", sender, instance, action, reverse, pk_set)


def _before_role_save(sender: Any, instance: Any, update_fields: Any = None, **kwargs: Any) -> None:
    """Remember the stored rules so ``_on_role_saved`` can audit what changed."""
    if update_fields is not None and "policy_rules" not in update_fields:
        return
    stored = sender._base_manager.filter(pk=instance.pk).values_list("policy_rules", flat=True)
    instance._tp_old_policy_rules = list(stored.first() or [])


def _on_role_saved(sender: Any, instance: Any, created: bool, **kwargs: Any) -> None:
    from tenant_plane.authz.signals import role_permissions_changed

    if not created:
        _bump_tenants_for_role(instance)
    old = instance.__dict__.pop("_tp_old_policy_rules", None)
    new = list(instance.policy_rules or [])
    if old is None or old == new:
        return
    changed = [rule for rule in old if rule not in new] + [rule for rule in new if rule not in old]
    role_permissions_changed.send(
        sender=sender,
        ctx=current_context(),
        role=instance,
        field="policy_rules",
        action="changed",
        permission_codes=sorted({str(rule.get("permission", "")) for rule in changed}),
        old_policy_rules=old,
        new_policy_rules=new,
    )


def _on_assignment_saved(sender: Any, instance: Any, **kwargs: Any) -> None:
    from tenant_plane.org.services.versions import bump_grants_version

    bump_grants_version(instance.tenant)


def _on_tenant_authz_deleted(sender: Any, instance: Any, **kwargs: Any) -> None:
    from tenant_plane.org.services.versions import bump_grants_version

    if getattr(instance, "tenant_id", None) is not None:
        bump_grants_version(instance.tenant)


def connect_cache_invalidation_signals() -> None:
    from django.db.models.signals import m2m_changed, post_delete, post_save, pre_save

    from tenant_plane.authz.models import Group, Role

    m2m_changed.connect(
        _on_group_memberships_changed,
        sender=Group.memberships.through,
        dispatch_uid="tenant_plane_authz_group_memberships_changed",
    )
    m2m_changed.connect(
        _on_role_permissions_changed,
        sender=Role.permissions.through,
        dispatch_uid="tenant_plane_authz_role_permissions_changed",
    )
    m2m_changed.connect(
        _on_role_max_delegable_changed,
        sender=Role.max_delegable.through,
        dispatch_uid="tenant_plane_authz_role_max_delegable_changed",
    )
    pre_save.connect(
        _before_role_save,
        sender=Role,
        dispatch_uid="tenant_plane_authz_role_before_save",
    )
    post_save.connect(
        _on_role_saved,
        sender=Role,
        dispatch_uid="tenant_plane_authz_role_saved",
    )
    post_save.connect(
        _on_assignment_saved,
        sender=RoleAssignment,
        dispatch_uid="tenant_plane_authz_roleassignment_saved",
    )
    post_delete.connect(
        _on_tenant_authz_deleted,
        sender=Group,
        dispatch_uid="tenant_plane_authz_group_deleted",
    )
    post_delete.connect(
        _on_tenant_authz_deleted,
        sender=RoleAssignment,
        dispatch_uid="tenant_plane_authz_roleassignment_deleted",
    )
