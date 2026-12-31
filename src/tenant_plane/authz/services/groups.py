from __future__ import annotations

from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime
from typing import Any, cast

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from tenant_plane import conf
from tenant_plane.authz.backend import DefaultPolicyBackend
from tenant_plane.authz.cache import _group_audit_ctx, _suppress_group_m2m_audit
from tenant_plane.authz.models import Group, GroupMode, RoleAssignment
from tenant_plane.authz.rules import (
    GroupRuleError,
    compile_group_rule,
    rule_uses_unit_subtree,
    validate_group_rule,
)
from tenant_plane.authz.services.grants import (
    REVOKE_PERMISSION,
    _granter_covers_scope,
    _lock_memberships,
    _target_resource_for_scope,
    assert_can_grant,
)
from tenant_plane.authz.services.sod import (
    GrantGovernanceError,
    SeparationOfDutiesError,
    check_sod_for_permissions,
)
from tenant_plane.authz.signals import group_rule_updated, group_synced
from tenant_plane.authz.types import ResourceRef
from tenant_plane.org.models import get_membership_model
from tenant_plane.tenancy.context import Context, context, current_context

GROUP_MANAGE_PERMISSION = "tenant_plane.group.manage"


@dataclass(frozen=True, slots=True)
class GroupSyncResult:
    group_id: Any
    added: tuple[Any, ...]
    removed: tuple[Any, ...]
    sod_skipped: tuple[Any, ...]


def _active_group_assignments(group: Group) -> list[RoleAssignment]:
    return list(
        RoleAssignment._base_manager.filter(
            tenant_id=group.tenant_id,
            group_id=group.pk,
            revoked_at__isnull=True,
        )
        .select_related("role", "unit")
        .prefetch_related("role__permissions")
    )


def _check_membership_sod_for_group(
    group: Group,
    membership_id: Any,
    assignments: list[RoleAssignment],
    *,
    now: datetime,
) -> None:
    for assignment in assignments:
        check_sod_for_permissions(
            group.tenant_id,
            target_membership_ids=[membership_id],
            candidate_permissions={p.code for p in assignment.role.permissions.all()},
            scope_type=assignment.scope_type,
            unit=assignment.unit,
            include_descendants=bool(assignment.include_descendants),
            resource_type=assignment.resource_type,
            resource_id=assignment.resource_id,
            valid=assignment.valid,
            now=now,
            exclude_assignment_id=assignment.pk,
        )


def _assert_actor_can_confer(
    backend: DefaultPolicyBackend,
    ctx: Context,
    assignments: list[RoleAssignment],
) -> None:
    """Joining a group confers its roles, so the actor must be able to grant each of them.

    That includes the time window: a group membership has no end date of its own, so an actor whose
    authority ends cannot hand out a role that outlasts it.
    """
    _lock_memberships(ctx.membership.pk)
    ctx.membership.refresh_from_db()
    now = backend.clock()
    for assignment in assignments:
        ends = getattr(assignment.valid, "upper", None)
        if getattr(assignment.valid, "isempty", False) or (ends is not None and ends <= now):
            continue
        authority_ends = assert_can_grant(
            backend,
            ctx,
            assignment.role,
            scope_type=assignment.scope_type,
            unit=assignment.unit,
            include_descendants=bool(assignment.include_descendants),
            target_res=_target_resource_for_scope(
                tenant_id=assignment.tenant_id,
                scope_type=assignment.scope_type,
                unit=assignment.unit,
                resource_type=assignment.resource_type,
                resource_id=assignment.resource_id,
            ),
            target_conditions=assignment.conditions,
            target_allowed_fields=assignment.allowed_fields,
        )
        if authority_ends is not None and (ends is None or ends > authority_ends):
            raise GrantGovernanceError(
                "A role held by this group outlasts the actor's authority to grant it"
            )


def _assert_actor_can_strip(
    backend: DefaultPolicyBackend,
    ctx: Context,
    assignments: list[RoleAssignment],
) -> None:
    """Leaving a group loses its roles, so the actor must be able to revoke each of them."""
    _lock_memberships(ctx.membership.pk)
    ctx.membership.refresh_from_db()
    now = backend.clock()
    for assignment in assignments:
        ends = getattr(assignment.valid, "upper", None)
        if getattr(assignment.valid, "isempty", False) or (ends is not None and ends <= now):
            continue
        if not _granter_covers_scope(
            backend,
            ctx,
            REVOKE_PERMISSION,
            scope_type=assignment.scope_type,
            unit=assignment.unit,
            include_descendants=bool(assignment.include_descendants),
            target_res=_target_resource_for_scope(
                tenant_id=assignment.tenant_id,
                scope_type=assignment.scope_type,
                unit=assignment.unit,
                resource_type=assignment.resource_type,
                resource_id=assignment.resource_id,
            ),
        ):
            raise GrantGovernanceError(
                f"Actor lacks revoke permission {REVOKE_PERMISSION!r} for a role this group holds"
            )


def _unit_resource_for_membership(membership: Any) -> ResourceRef | None:
    unit = getattr(membership, "unit", None)
    if unit is None:
        return None
    return ResourceRef(
        type="orgunit",
        id=str(unit.pk),
        tenant_id=unit.tenant_id,
        unit_id=unit.pk,
        unit_path=str(unit.path),
    )


@transaction.atomic
def create_group(
    ctx: Context | None,
    *,
    name: str,
    mode: str = GroupMode.MANUAL,
    rule: dict[str, Any] | None = None,
    clock: Callable[[], datetime] = timezone.now,
    cache_backend: Any = None,
) -> Group:
    """Create a manual or rule-based group in the active tenant."""
    if ctx is None or ctx.membership is None:
        raise GrantGovernanceError(
            "An active context with a membership is required to create a group"
        )
    backend = DefaultPolicyBackend(clock=clock, cache_backend=cache_backend)
    if not backend.evaluate(ctx, GROUP_MANAGE_PERMISSION, None).allowed:
        raise GrantGovernanceError(
            f"Actor lacks permission {GROUP_MANAGE_PERMISSION!r} at tenant scope"
        )
    if mode not in GroupMode.values:
        raise GroupRuleError(f"Unknown group mode: {mode!r}")
    if mode == GroupMode.MANUAL and rule is not None:
        raise GroupRuleError("Manual groups cannot have a rule")
    if mode == GroupMode.RULE:
        if rule is None:
            raise GroupRuleError("Rule-based groups require a rule")
        validate_group_rule(ctx.tenant.pk, rule)

    group = cast(
        Group,
        Group.objects.create(
            tenant=ctx.tenant,
            name=name,
            mode=mode,
            rule=rule,
        ),
    )
    if mode == GroupMode.RULE:
        sync_group(group, ctx=ctx, clock=clock)
    return group


@transaction.atomic
def update_group_rule(
    ctx: Context | None,
    group: Group,
    *,
    rule: dict[str, Any],
    clock: Callable[[], datetime] = timezone.now,
    cache_backend: Any = None,
) -> tuple[Group, GroupSyncResult]:
    """Update the rule of a rule-based group and immediately reconcile membership."""
    if ctx is None or ctx.membership is None:
        raise GrantGovernanceError(
            "An active context with a membership is required to update a group rule"
        )
    if group.tenant_id != ctx.tenant.pk:
        raise GrantGovernanceError("Group does not belong to the active tenant")

    backend = DefaultPolicyBackend(clock=clock, cache_backend=cache_backend)
    if not backend.evaluate(ctx, GROUP_MANAGE_PERMISSION, None).allowed:
        raise GrantGovernanceError(
            f"Actor lacks permission {GROUP_MANAGE_PERMISSION!r} at tenant scope"
        )

    locked = Group._base_manager.select_for_update().get(pk=group.pk)
    if locked.tenant_id != ctx.tenant.pk:
        raise GrantGovernanceError("Group does not belong to the active tenant")
    if locked.mode != GroupMode.RULE:
        raise GroupRuleError("Cannot set a rule on a manual group")

    validate_group_rule(ctx.tenant.pk, rule)
    _assert_actor_can_confer(backend, ctx, _active_group_assignments(locked))
    locked.rule = rule
    locked.save(update_fields=["rule"])
    group_rule_updated.send(sender=Group, ctx=ctx, group=locked)
    result = sync_group(locked, ctx=ctx, clock=clock)
    return locked, result


@transaction.atomic
def add_group_member(
    ctx: Context | None,
    group: Group,
    membership: Any,
    *,
    clock: Callable[[], datetime] = timezone.now,
    cache_backend: Any = None,
) -> None:
    """Manually add ``membership`` to a manual group, enforcing governance and SoD."""
    if ctx is None or ctx.membership is None:
        raise GrantGovernanceError(
            "An active context with a membership is required to modify group membership"
        )
    if group.tenant_id != ctx.tenant.pk:
        raise GrantGovernanceError("Group does not belong to the active tenant")
    if membership.tenant_id != ctx.tenant.pk:
        raise GrantGovernanceError("Membership does not belong to the active tenant")

    backend = DefaultPolicyBackend(clock=clock, cache_backend=cache_backend)
    target_res = _unit_resource_for_membership(membership)
    if not backend.evaluate(ctx, GROUP_MANAGE_PERMISSION, target_res).allowed:
        raise GrantGovernanceError(
            f"Actor lacks permission {GROUP_MANAGE_PERMISSION!r} for the target scope"
        )

    locked = Group._base_manager.select_for_update().get(pk=group.pk)
    if locked.tenant_id != ctx.tenant.pk:
        raise GrantGovernanceError("Group does not belong to the active tenant")
    if locked.mode == GroupMode.RULE:
        raise GrantGovernanceError("Cannot manually add members to a rule-based group")

    assignments = _active_group_assignments(locked)
    _assert_actor_can_confer(backend, ctx, assignments)
    _check_membership_sod_for_group(locked, membership.pk, assignments, now=clock())
    token = _group_audit_ctx.set(ctx)
    try:
        locked.memberships.add(membership)
    finally:
        _group_audit_ctx.reset(token)


@transaction.atomic
def remove_group_member(
    ctx: Context | None,
    group: Group,
    membership: Any,
    *,
    clock: Callable[[], datetime] = timezone.now,
    cache_backend: Any = None,
) -> None:
    """Manually remove ``membership`` from a manual group."""
    if ctx is None or ctx.membership is None:
        raise GrantGovernanceError(
            "An active context with a membership is required to modify group membership"
        )
    if group.tenant_id != ctx.tenant.pk:
        raise GrantGovernanceError("Group does not belong to the active tenant")
    if membership.tenant_id != ctx.tenant.pk:
        raise GrantGovernanceError("Membership does not belong to the active tenant")

    backend = DefaultPolicyBackend(clock=clock, cache_backend=cache_backend)
    target_res = _unit_resource_for_membership(membership)
    if not backend.evaluate(ctx, GROUP_MANAGE_PERMISSION, target_res).allowed:
        raise GrantGovernanceError(
            f"Actor lacks permission {GROUP_MANAGE_PERMISSION!r} for the target scope"
        )

    locked = Group._base_manager.select_for_update().get(pk=group.pk)
    if locked.tenant_id != ctx.tenant.pk:
        raise GrantGovernanceError("Group does not belong to the active tenant")
    if locked.mode == GroupMode.RULE:
        raise GrantGovernanceError("Cannot manually remove members from a rule-based group")

    _assert_actor_can_strip(backend, ctx, _active_group_assignments(locked))
    token = _group_audit_ctx.set(ctx)
    try:
        locked.memberships.remove(membership)
    finally:
        _group_audit_ctx.reset(token)


def _tenant_context(tenant_id: Any, load_tenant: Callable[[], Any]) -> Any:
    """The active context when it is already for ``tenant_id``, otherwise one for that tenant.

    Enter it before querying tenant-owned tables: without it, row-level security hides every row.
    """
    active = current_context()
    if active is not None and active.tenant.pk == tenant_id:
        return nullcontext()
    return context(load_tenant())


@transaction.atomic
def sync_group(
    group: Group,
    *,
    ctx: Context | None = None,
    clock: Callable[[], datetime] = timezone.now,
    dry_run: bool = False,
) -> GroupSyncResult:
    """Reconcile a rule-based group's materialized memberships against its rule."""
    with _tenant_context(group.tenant_id, lambda: group.tenant):
        locked = Group._base_manager.select_related("tenant").select_for_update().get(pk=group.pk)
        if locked.mode != GroupMode.RULE:
            raise GroupRuleError("Only rule-based groups can be synced")
        query = compile_group_rule(locked.tenant_id, locked.rule)
        membership_model = get_membership_model()
        desired_ids = set(membership_model._base_manager.filter(query).values_list("pk", flat=True))
        current_ids = set(locked.memberships.values_list("pk", flat=True))

        candidate_adds = sorted(desired_ids - current_ids)
        to_remove = sorted(current_ids - desired_ids)

        now = clock()
        assignments = _active_group_assignments(locked) if candidate_adds else []
        to_add: list[Any] = []
        sod_skipped: list[Any] = []
        for mid in candidate_adds:
            try:
                _check_membership_sod_for_group(locked, mid, assignments, now=now)
            except SeparationOfDutiesError:
                sod_skipped.append(mid)
                continue
            to_add.append(mid)

        result = GroupSyncResult(
            group_id=locked.pk,
            added=tuple(to_add),
            removed=tuple(to_remove),
            sod_skipped=tuple(sod_skipped),
        )

        if not dry_run and (to_add or to_remove or sod_skipped):
            token = _suppress_group_m2m_audit.set(True)
            try:
                if to_add:
                    locked.memberships.add(*to_add)
                if to_remove:
                    locked.memberships.remove(*to_remove)
            finally:
                _suppress_group_m2m_audit.reset(token)
            group_synced.send(sender=Group, ctx=ctx, group=locked, result=result)

    return result


@transaction.atomic
def sync_membership_groups(
    membership: Any,
    *,
    clock: Callable[[], datetime] = timezone.now,
) -> list[GroupSyncResult]:
    """Reconcile all rule-based groups in ``membership.tenant_id`` for one membership."""
    with _tenant_context(membership.tenant_id, lambda: membership.tenant):
        groups = list(
            Group._base_manager.filter(
                tenant_id=membership.tenant_id, mode=GroupMode.RULE
            ).order_by("pk")
        )
        if not groups:
            return []

        membership_model = get_membership_model()
        now = clock()
        results: list[GroupSyncResult] = []
        for group in groups:
            locked = Group._base_manager.select_for_update().get(pk=group.pk)
            query = compile_group_rule(locked.tenant_id, locked.rule) & Q(pk=membership.pk)
            should_be_member = membership_model._base_manager.filter(query).exists()
            is_member = locked.memberships.filter(pk=membership.pk).exists()
            if should_be_member == is_member:
                continue

            added: tuple[Any, ...] = ()
            removed: tuple[Any, ...] = ()
            sod_skipped: tuple[Any, ...] = ()
            if should_be_member:
                assignments = _active_group_assignments(locked)
                try:
                    _check_membership_sod_for_group(locked, membership.pk, assignments, now=now)
                except SeparationOfDutiesError:
                    sod_skipped = (membership.pk,)
                else:
                    token = _suppress_group_m2m_audit.set(True)
                    try:
                        locked.memberships.add(membership.pk)
                    finally:
                        _suppress_group_m2m_audit.reset(token)
                    added = (membership.pk,)
            else:
                token = _suppress_group_m2m_audit.set(True)
                try:
                    locked.memberships.remove(membership.pk)
                finally:
                    _suppress_group_m2m_audit.reset(token)
                removed = (membership.pk,)

            result = GroupSyncResult(
                group_id=locked.pk,
                added=added,
                removed=removed,
                sod_skipped=sod_skipped,
            )
            group_synced.send(sender=Group, ctx=None, group=locked, result=result)
            results.append(result)

    return results


@transaction.atomic
def sync_tenant_groups(
    tenant: Any,
    *,
    clock: Callable[[], datetime] = timezone.now,
    dry_run: bool = False,
) -> list[GroupSyncResult]:
    """Reconcile every rule-based group belonging to ``tenant``."""
    with _tenant_context(tenant.pk, lambda: tenant):
        groups = list(
            Group._base_manager.filter(tenant_id=tenant.pk, mode=GroupMode.RULE).order_by("pk")
        )
        return [sync_group(group, clock=clock, dry_run=dry_run) for group in groups]


def _on_membership_saved(sender: Any, instance: Any, **kwargs: Any) -> None:
    if not conf.get("AUTO_SYNC_RULE_GROUPS"):
        return
    if getattr(instance, "tenant_id", None) is None:
        return
    sync_membership_groups(instance)


def _on_unit_moved(sender: Any, *, unit: Any, **kwargs: Any) -> None:
    if not conf.get("AUTO_SYNC_RULE_GROUPS"):
        return
    tenant_id = getattr(unit, "tenant_id", None)
    if tenant_id is None:
        return
    groups = Group._base_manager.filter(tenant_id=tenant_id, mode=GroupMode.RULE).order_by("pk")
    for group in groups:
        if rule_uses_unit_subtree(group.rule):
            sync_group(group)


def connect_rule_group_signals() -> None:
    from django.db.models.signals import post_save

    from tenant_plane.org.signals import unit_moved

    membership_model = get_membership_model()
    post_save.connect(
        _on_membership_saved,
        sender=membership_model,
        dispatch_uid="tenant_plane_authz_rule_group_membership_saved",
    )
    unit_moved.connect(
        _on_unit_moved,
        dispatch_uid="tenant_plane_authz_rule_group_unit_moved",
    )
