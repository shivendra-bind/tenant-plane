from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from django.db import IntegrityError, transaction
from django.db.models import Q
from django.utils import timezone

from tenant_plane.authz.backend import DefaultPolicyBackend
from tenant_plane.authz.evaluator import MAX_SPONSOR_DEPTH
from tenant_plane.authz.models import (
    Permission,
    PermissionConflict,
    RoleAssignment,
    ScopeType,
    SoDScopeMode,
)
from tenant_plane.authz.signals import sod_rule_created, sod_rule_deleted
from tenant_plane.org.models import OrgUnit, get_membership_model
from tenant_plane.tenancy.context import Context

SOD_MANAGE_PERMISSION = "tenant_plane.sod.manage"


class GrantGovernanceError(PermissionError):
    """Raised when a role grant, revocation, or SoD rule change violates governance rules."""


class SeparationOfDutiesError(GrantGovernanceError):
    """Raised when granting or assigning permissions violates a separation-of-duties rule."""

    def __init__(
        self,
        message: str,
        *,
        permission_a: str,
        permission_b: str,
        scope_mode: str,
        membership_id: Any = None,
        conflicting_assignment_id: Any = None,
    ) -> None:
        super().__init__(message)
        self.permission_a = permission_a
        self.permission_b = permission_b
        self.scope_mode = scope_mode
        self.membership_id = membership_id
        self.conflicting_assignment_id = conflicting_assignment_id


@dataclass(frozen=True, slots=True)
class _ScopeDesc:
    scope_type: str
    unit_id: Any
    unit_path: str | None
    include_descendants: bool
    resource_type: str
    resource_id: str


def _extract_bounds(valid: Any) -> tuple[bool, datetime | None, datetime | None, bool, bool]:
    if valid is None:
        return False, None, None, True, False
    if getattr(valid, "isempty", False):
        return True, None, None, False, False
    lower = getattr(valid, "lower", None)
    upper = getattr(valid, "upper", None)
    lower_inc = bool(getattr(valid, "lower_inc", True))
    upper_inc = bool(getattr(valid, "upper_inc", False))
    return False, lower, upper, lower_inc, upper_inc


def _ranges_overlap(range_a: Any, range_b: Any, now: datetime) -> bool:
    """Return True if two validity ranges are both non-expired (at ``now``) and overlap."""
    empty_a, l1, u1, li1, ui1 = _extract_bounds(range_a)
    empty_b, l2, u2, li2, ui2 = _extract_bounds(range_b)
    if empty_a or empty_b:
        return False
    if u1 is not None and (u1 < now or (u1 == now and not ui1)):
        return False
    if u2 is not None and (u2 < now or (u2 == now and not ui2)):
        return False
    if u1 is not None and l2 is not None and (l2 > u1 or (l2 == u1 and not (ui1 and li2))):
        return False
    return not (u2 is not None and l1 is not None and (l1 > u2 or (l1 == u2 and not (ui2 and li1))))


def _scopes_overlap(scope_a: _ScopeDesc, scope_b: _ScopeDesc) -> bool:
    if scope_a.scope_type == ScopeType.TENANT or scope_b.scope_type == ScopeType.TENANT:
        return True
    if scope_a.scope_type == ScopeType.UNIT and scope_b.scope_type == ScopeType.UNIT:
        if scope_a.unit_id == scope_b.unit_id:
            return True
        if (
            scope_a.include_descendants
            and scope_a.unit_path
            and scope_b.unit_path
            and scope_b.unit_path.startswith(f"{scope_a.unit_path}.")
        ):
            return True
        return bool(
            scope_b.include_descendants
            and scope_a.unit_path
            and scope_b.unit_path
            and scope_a.unit_path.startswith(f"{scope_b.unit_path}.")
        )
    if scope_a.scope_type == ScopeType.RESOURCE and scope_b.scope_type == ScopeType.RESOURCE:
        return scope_a.resource_type == scope_b.resource_type and str(scope_a.resource_id) == str(
            scope_b.resource_id
        )
    # RoleAssignment does not carry a unit_id on resource-scoped grants, so UNIT vs RESOURCE
    # overlap cannot be determined structurally; fail closed by treating them as overlapping.
    return scope_a.scope_type in (ScopeType.UNIT, ScopeType.RESOURCE) and scope_b.scope_type in (
        ScopeType.UNIT,
        ScopeType.RESOURCE,
    )


def get_tenant_conflicts(tenant_id: Any) -> list[PermissionConflict]:
    """Return all system and tenant-specific SoD rules applicable to ``tenant_id``."""
    return list(
        PermissionConflict.objects.filter(
            Q(tenant__isnull=True) | Q(tenant_id=tenant_id)
        ).select_related("permission_a", "permission_b")
    )


def _collect_sponsor_chains(
    membership_model: Any,
    tenant_id: Any,
    target_ids: list[Any],
) -> dict[Any, set[Any]]:
    """Return ``{target_id: {target_id, sponsor_id, ...}}`` within ``tenant_id``."""
    chains: dict[Any, set[Any]] = {mid: {mid} for mid in target_ids}
    frontier: dict[Any, set[Any]] = {mid: {mid} for mid in target_ids}
    for _ in range(MAX_SPONSOR_DEPTH):
        if not frontier:
            break
        sponsor_map = dict(
            membership_model._base_manager.filter(
                tenant_id=tenant_id,
                pk__in=list(frontier),
                sponsor_id__isnull=False,
            ).values_list("pk", "sponsor_id")
        )
        if not sponsor_map:
            break
        next_frontier: dict[Any, set[Any]] = {}
        for current_id, roots in frontier.items():
            sponsor_id = sponsor_map.get(current_id)
            if sponsor_id is None:
                continue
            unseen_roots = {r for r in roots if sponsor_id not in chains[r]}
            if not unseen_roots:
                continue
            for root in unseen_roots:
                chains[root].add(sponsor_id)
            next_frontier.setdefault(sponsor_id, set()).update(unseen_roots)
        frontier = next_frontier
    return chains


def check_sod_for_permissions(
    tenant_id: Any,
    *,
    target_membership_ids: Iterable[Any],
    candidate_permissions: Iterable[str],
    scope_type: str,
    unit: OrgUnit | None,
    include_descendants: bool,
    resource_type: str,
    resource_id: str,
    valid: Any,
    now: datetime,
    exclude_assignment_id: Any = None,
) -> None:
    """Raise ``SeparationOfDutiesError`` if adding ``candidate_permissions`` violates any SoD rule.

    ``overlapping_scope`` and ``membership`` include each target membership's same-tenant sponsor
    chain (up to ``MAX_SPONSOR_DEPTH``), so sponsored access cannot sidestep SoD rules held on a
    sponsor or home membership. ``tenant_user`` spans all memberships of the same user in the
    tenant.
    """
    candidate_set = frozenset(candidate_permissions)
    if not candidate_set:
        return

    conflicts = get_tenant_conflicts(tenant_id)
    if not conflicts:
        return

    # 1. Self-conflict: the candidate permission set itself contains both sides of a rule.
    relevant: list[tuple[str, str, str]] = []
    for rule in conflicts:
        code_a = rule.permission_a.code
        code_b = rule.permission_b.code
        in_a = code_a in candidate_set
        in_b = code_b in candidate_set
        if in_a and in_b:
            raise SeparationOfDutiesError(
                f"Role/grant contains conflicting permissions {code_a!r} and {code_b!r} "
                f"(mode={rule.scope_mode})",
                permission_a=code_a,
                permission_b=code_b,
                scope_mode=rule.scope_mode,
            )
        if not (in_a or in_b):
            continue
        relevant.append((code_a, code_b, rule.scope_mode))

    if not relevant:
        return

    target_ids = sorted({mid for mid in target_membership_ids if mid is not None})
    if not target_ids:
        return

    has_tenant_user = any(mode == SoDScopeMode.TENANT_USER for _, _, mode in relevant)
    membership_model = get_membership_model()

    target_rows = list(
        membership_model._base_manager.filter(tenant_id=tenant_id, pk__in=target_ids).values_list(
            "pk", "user_id"
        )
    )
    if not target_rows:
        return
    target_user_by_mem: dict[Any, Any] = {pk: uid for pk, uid in target_rows}
    sponsor_chain_by_target = _collect_sponsor_chains(
        membership_model, tenant_id, list(target_user_by_mem)
    )
    check_ids: set[Any] = set()
    for chain in sponsor_chain_by_target.values():
        check_ids.update(chain)

    if has_tenant_user:
        user_ids = {uid for _, uid in target_rows}
        locked_rows = list(
            membership_model._base_manager.filter(
                Q(pk__in=check_ids) | Q(user_id__in=user_ids),
                tenant_id=tenant_id,
            )
            .order_by("pk")
            .select_for_update()
            .values_list("pk", "user_id")
        )
    else:
        locked_rows = list(
            membership_model._base_manager.filter(tenant_id=tenant_id, pk__in=check_ids)
            .order_by("pk")
            .select_for_update()
            .values_list("pk", "user_id")
        )

    locked_id_set = {pk for pk, _ in locked_rows}
    user_by_locked_mem = {pk: uid for pk, uid in locked_rows}

    qs = (
        RoleAssignment._base_manager.filter(tenant_id=tenant_id, revoked_at__isnull=True)
        .filter(Q(membership_id__in=locked_id_set) | Q(group__memberships__in=locked_id_set))
        .select_related("role", "unit")
        .prefetch_related("role__permissions", "group__memberships")
        .distinct()
    )
    if exclude_assignment_id is not None:
        qs = qs.exclude(pk=exclude_assignment_id)

    candidate_scope = _ScopeDesc(
        scope_type=scope_type,
        unit_id=unit.pk if unit is not None else None,
        unit_path=str(unit.path) if unit is not None else None,
        include_descendants=bool(include_descendants),
        resource_type=resource_type,
        resource_id=resource_id,
    )

    existing_assignments: list[tuple[Any, frozenset[str], _ScopeDesc, Any, set[Any]]] = []
    for assignment in qs:
        if not _ranges_overlap(valid, assignment.valid, now):
            continue
        perm_codes = frozenset(p.code for p in assignment.role.permissions.all())
        if not perm_codes:
            continue
        existing_scope = _ScopeDesc(
            scope_type=assignment.scope_type,
            unit_id=assignment.unit_id,
            unit_path=str(assignment.unit.path) if assignment.unit is not None else None,
            include_descendants=bool(assignment.include_descendants),
            resource_type=assignment.resource_type,
            resource_id=assignment.resource_id,
        )
        if assignment.membership_id is not None:
            member_ids = {assignment.membership_id}
        elif assignment.group is not None:
            member_ids = {m.pk for m in assignment.group.memberships.all() if m.pk in locked_id_set}
        else:
            continue
        existing_assignments.append(
            (assignment.pk, perm_codes, existing_scope, assignment.valid, member_ids)
        )

    for (
        assignment_pk,
        existing_perms,
        existing_scope,
        _existing_valid,
        member_ids,
    ) in existing_assignments:
        existing_user_ids = {
            user_by_locked_mem[mid] for mid in member_ids if mid in user_by_locked_mem
        }
        for code_a, code_b, mode in relevant:
            opposing = code_b if code_a in candidate_set else code_a
            if opposing not in existing_perms:
                continue
            if mode == SoDScopeMode.OVERLAPPING_SCOPE and not _scopes_overlap(
                candidate_scope, existing_scope
            ):
                continue
            for target_mid, target_uid in target_user_by_mem.items():
                if mode == SoDScopeMode.TENANT_USER:
                    hit = target_uid in existing_user_ids
                else:
                    hit = bool(sponsor_chain_by_target[target_mid] & member_ids)
                if hit:
                    raise SeparationOfDutiesError(
                        f"Assignment conflicts with separation-of-duties rule "
                        f"({code_a!r} vs {code_b!r}, mode={mode})",
                        permission_a=code_a,
                        permission_b=code_b,
                        scope_mode=mode,
                        membership_id=target_mid,
                        conflicting_assignment_id=assignment_pk,
                    )


@transaction.atomic
def create_sod_rule(
    ctx: Context | None,
    *,
    permission_a: str,
    permission_b: str,
    scope_mode: str = SoDScopeMode.OVERLAPPING_SCOPE,
    reason: str = "",
    clock: Callable[[], datetime] = timezone.now,
    cache_backend: Any = None,
) -> PermissionConflict:
    """Create a tenant-scoped separation-of-duties rule.

    Scope modes:
    - ``overlapping_scope`` (default): blocks grants whose validity windows and scopes overlap
      (including the target membership's same-tenant sponsor chain). ``UNIT`` vs ``RESOURCE`` is
      treated as overlapping because resource-scoped assignments do not store a resource's unit.
    - ``membership``: blocks grants anywhere in the tenant for the same membership (or its
      same-tenant sponsor chain).
    - ``tenant_user``: blocks grants across all memberships of the same user in the tenant.

    Rules are **not retroactive**: they govern future role grants and invitations, not existing
    assignments.
    """
    if ctx is None or ctx.membership is None:
        raise GrantGovernanceError(
            "An active context with a membership is required to manage SoD rules"
        )
    backend = DefaultPolicyBackend(clock=clock, cache_backend=cache_backend)
    if not backend.evaluate(ctx, SOD_MANAGE_PERMISSION, None).allowed:
        raise GrantGovernanceError(
            f"Actor lacks permission {SOD_MANAGE_PERMISSION!r} at tenant scope"
        )
    if scope_mode not in SoDScopeMode.values:
        raise GrantGovernanceError(f"Unknown SoD scope_mode: {scope_mode!r}")
    if permission_a == permission_b:
        raise GrantGovernanceError("A permission cannot conflict with itself")

    perms = {p.code: p for p in Permission.objects.filter(code__in=(permission_a, permission_b))}
    perm_a = perms.get(permission_a)
    perm_b = perms.get(permission_b)
    if perm_a is None:
        raise GrantGovernanceError(f"Unknown permission {permission_a!r}")
    if perm_b is None:
        raise GrantGovernanceError(f"Unknown permission {permission_b!r}")

    if perm_a.pk > perm_b.pk:
        perm_a, perm_b = perm_b, perm_a

    existing = PermissionConflict.objects.filter(
        Q(tenant__isnull=True) | Q(tenant_id=ctx.tenant.pk),
        permission_a=perm_a,
        permission_b=perm_b,
    ).first()
    if existing is not None:
        if existing.tenant_id is None:
            raise GrantGovernanceError(
                "A system separation-of-duties rule for this permission pair already exists"
            )
        raise GrantGovernanceError(
            "A separation-of-duties rule for this permission pair already exists"
        )

    try:
        with transaction.atomic():
            rule = PermissionConflict.objects.create(
                tenant_id=ctx.tenant.pk,
                permission_a=perm_a,
                permission_b=perm_b,
                scope_mode=scope_mode,
                reason=reason,
            )
    except IntegrityError as exc:
        raise GrantGovernanceError(
            "A separation-of-duties rule for this permission pair already exists"
        ) from exc
    rule.permission_a = perm_a
    rule.permission_b = perm_b
    sod_rule_created.send(sender=PermissionConflict, ctx=ctx, rule=rule)
    return rule


@transaction.atomic
def delete_sod_rule(
    ctx: Context | None,
    rule: PermissionConflict,
    *,
    clock: Callable[[], datetime] = timezone.now,
    cache_backend: Any = None,
) -> None:
    """Delete a tenant-scoped separation-of-duties rule."""
    if ctx is None or ctx.membership is None:
        raise GrantGovernanceError(
            "An active context with a membership is required to manage SoD rules"
        )
    backend = DefaultPolicyBackend(clock=clock, cache_backend=cache_backend)
    if not backend.evaluate(ctx, SOD_MANAGE_PERMISSION, None).allowed:
        raise GrantGovernanceError(
            f"Actor lacks permission {SOD_MANAGE_PERMISSION!r} at tenant scope"
        )
    try:
        locked = (
            PermissionConflict.objects.select_for_update(of=("self",))
            .select_related("permission_a", "permission_b")
            .get(pk=rule.pk)
        )
    except PermissionConflict.DoesNotExist:
        raise GrantGovernanceError("Separation-of-duties rule does not exist") from None
    if locked.tenant_id is None:
        raise GrantGovernanceError("Cannot delete a system separation-of-duties rule")
    if locked.tenant_id != ctx.tenant.pk:
        raise GrantGovernanceError("Cannot delete a SoD rule belonging to another tenant")

    sod_rule_deleted.send(sender=PermissionConflict, ctx=ctx, rule=locked)
    locked.delete()
