from __future__ import annotations

from collections.abc import Callable, Collection, Mapping
from datetime import datetime
from typing import Any, cast

from django.db import transaction
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange
from django.utils import timezone

from tenant_plane.authz.backend import DefaultPolicyBackend
from tenant_plane.authz.cache import CachedGrant, _cached_rules_for_role, get_membership_grants
from tenant_plane.authz.conditions import (
    ConditionError,
    canonicalize_condition,
    condition_uses_subject_ref,
)
from tenant_plane.authz.evaluator import (
    MAX_SPONSOR_DEPTH,
    _scope_covers,
    check_global_condition,
    check_membership,
    check_namespace_enabled,
    check_predicate,
    check_tenant,
    evaluate_grant_fields,
    is_within_range,
    resolve_resource_spec,
)
from tenant_plane.authz.models import AssignmentSource, Group, Role, RoleAssignment, ScopeType
from tenant_plane.authz.policy import normalize_field_list
from tenant_plane.authz.services.sod import GrantGovernanceError, check_sod_for_permissions
from tenant_plane.authz.signals import assignment_granted, assignment_revoked
from tenant_plane.authz.types import ResourceRef
from tenant_plane.org.models import OrgUnit, always_valid, get_membership_model
from tenant_plane.tenancy.context import Context

ASSIGN_PERMISSION = "tenant_plane.assignment.create"
REVOKE_PERMISSION = "tenant_plane.assignment.revoke"


def _lock_memberships(*membership_ids: Any) -> None:
    """Lock membership rows in ascending PK order to serialize grant/revoke authority checks."""
    unique_ids = sorted({mid for mid in membership_ids if mid is not None})
    if not unique_ids:
        return
    list(
        get_membership_model()
        ._base_manager.filter(pk__in=unique_ids)
        .order_by("pk")
        .select_for_update()
    )


def _target_resource_for_scope(
    *,
    tenant_id: Any,
    scope_type: str,
    unit: OrgUnit | None,
    resource_type: str,
    resource_id: str,
) -> ResourceRef | None:
    if scope_type == ScopeType.UNIT:
        if unit is None:
            raise GrantGovernanceError("Unit scope requires a unit")
        return ResourceRef(
            type="orgunit",
            id=str(unit.pk),
            tenant_id=unit.tenant_id,
            unit_id=unit.pk,
            unit_path=unit.path,
        )
    if scope_type == ScopeType.RESOURCE:
        return ResourceRef(
            type=resource_type,
            id=resource_id,
            tenant_id=tenant_id,
        )
    if scope_type == ScopeType.TENANT:
        return None
    raise GrantGovernanceError(f"Unknown scope_type: {scope_type!r}")


def _canonical_role_rules_for_perm(
    rules: tuple[Any, ...],
    permission: str,
) -> tuple[tuple[str, str, tuple[str, ...] | None], ...]:
    """Deterministic comparable signature for a role's policy_rules on ``permission``."""
    import json

    items = [
        (
            r.effect,
            json.dumps(r.condition, sort_keys=True),
            tuple(sorted(r.fields)) if r.fields is not None else None,
        )
        for r in rules
        if r.permission == permission
    ]
    items.sort(key=lambda t: (t[0], t[1], t[2] or ()))
    return tuple(items)


def _role_rules_are_unrestricted(rules: tuple[Any, ...], permission: str) -> bool:
    """Return True if ``rules`` place no condition, field, or deny restriction on ``permission``."""
    perm_rules = [r for r in rules if r.permission == permission]
    if not perm_rules:
        return True
    if any(r.effect == "deny" for r in perm_rules):
        return False
    return any(r.effect == "allow" and not r.condition and r.fields is None for r in perm_rules)


def _grant_dominates_restrictions(
    grant: CachedGrant,
    permission: str,
    *,
    target_conditions: dict[str, Any],
    target_allowed_fields: frozenset[str] | None,
    target_role_rules_sig: tuple[tuple[str, str, tuple[str, ...] | None], ...],
) -> bool:
    """Return True if ``grant`` is at least as permissive as the target assignment's restrictions.

    Prevents privilege escalation: a granter holding only conditional, field-restricted, or
    rule-restricted authority for ``permission`` cannot mint an unconditional or wider grant,
    and cannot delegate a ``subject.*``-relative condition that would rebind to another subject.
    """
    if grant.conditions:
        if condition_uses_subject_ref(grant.conditions):
            return False
        if grant.conditions != target_conditions:
            return False
    if grant.allowed_fields is not None and (
        target_allowed_fields is None or not target_allowed_fields.issubset(grant.allowed_fields)
    ):
        return False
    if _role_rules_are_unrestricted(grant.policy_rules, permission):
        return True
    perm_rules = [r for r in grant.policy_rules if r.permission == permission]
    if any(condition_uses_subject_ref(r.condition) for r in perm_rules):
        return False
    granter_rules_sig = _canonical_role_rules_for_perm(grant.policy_rules, permission)
    return granter_rules_sig == target_role_rules_sig


def evaluate_grant_coverage(
    backend: DefaultPolicyBackend,
    ctx: Context,
    permission: str,
    *,
    scope_type: str,
    unit: OrgUnit | None,
    include_descendants: bool,
    target_res: ResourceRef | None,
    target_conditions: Mapping[str, Any] | None = None,
    target_allowed_fields: Collection[str] | None = None,
    target_role_rules: tuple[Any, ...] = (),
    conferring: bool = False,
) -> tuple[bool, list[CachedGrant]]:
    """Verify actor context/namespace/conditions/predicates and return covering grants.

    ``conferring=True`` asks whether the actor may pass ``permission`` on rather than use it now.
    A scope has no resource attributes, so the ``resource.*`` part of the permission's registered
    condition is left to apply to the recipient on each later check.
    """
    if check_tenant(ctx, target_res) is not None:
        return (False, [])
    now = backend.clock()
    if check_membership(ctx, now) is not None:
        return (False, [])
    if check_namespace_enabled(ctx, permission, target_res) is not None:
        return (False, [])
    res_spec = resolve_resource_spec(permission, target_res)
    field_map = res_spec.field_map() if res_spec is not None else None
    if (
        check_global_condition(
            ctx,
            permission,
            target_res,
            now,
            field_map=field_map,
            ignore_unresolved_resource=conferring,
        )
        is not None
    ):
        return (False, [])
    if check_predicate(ctx, permission, target_res) is not None:
        return (False, [])

    canon_cond = canonicalize_condition(target_conditions) if target_conditions else {}
    target_fields_set = (
        frozenset(target_allowed_fields) if target_allowed_fields is not None else None
    )
    target_rules_sig = _canonical_role_rules_for_perm(target_role_rules, permission)

    grants = get_membership_grants(
        ctx.tenant,
        ctx.membership,
        cache_backend=backend.cache_backend,
    )
    covering = [
        grant
        for grant in grants
        if grant.revoked_at is None
        and permission in grant.permissions
        and is_within_range(
            now,
            grant.valid_lower,
            grant.valid_upper,
            lower_inc=grant.valid_lower_inc,
            upper_inc=grant.valid_upper_inc,
        )
        and _grant_covers(
            grant,
            scope_type=scope_type,
            unit=unit,
            include_descendants=include_descendants,
            target_res=target_res,
        )
        and _grant_dominates_restrictions(
            grant,
            permission,
            target_conditions=canon_cond,
            target_allowed_fields=target_fields_set,
            target_role_rules_sig=target_rules_sig,
        )
    ]
    return (bool(covering), covering)


def _granter_covers_scope(
    backend: DefaultPolicyBackend,
    ctx: Context,
    permission: str,
    *,
    scope_type: str,
    unit: OrgUnit | None,
    include_descendants: bool,
    target_res: ResourceRef | None,
    target_conditions: Mapping[str, Any] | None = None,
    target_allowed_fields: Collection[str] | None = None,
    target_role_rules: tuple[Any, ...] = (),
) -> bool:
    ok, _ = evaluate_grant_coverage(
        backend,
        ctx,
        permission,
        scope_type=scope_type,
        unit=unit,
        include_descendants=include_descendants,
        target_res=target_res,
        target_conditions=target_conditions,
        target_allowed_fields=target_allowed_fields,
        target_role_rules=target_role_rules,
    )
    return ok


def actor_may_revoke(
    backend: DefaultPolicyBackend, ctx: Context, assignment: RoleAssignment
) -> bool:
    """Return True if the actor's revoke permission applies now to ``assignment``'s scope.

    Revoking passes nothing on, so a conditional or rule-restricted grant counts whenever its
    conditions hold for the actor; it does not have to be unrestricted.
    """
    target_res = _target_resource_for_scope(
        tenant_id=assignment.tenant_id,
        scope_type=assignment.scope_type,
        unit=assignment.unit,
        resource_type=assignment.resource_type,
        resource_id=assignment.resource_id,
    )
    now = backend.clock()
    if (
        check_tenant(ctx, target_res) is not None
        or check_membership(ctx, now) is not None
        or check_namespace_enabled(ctx, REVOKE_PERMISSION, target_res) is not None
    ):
        return False
    spec = resolve_resource_spec(REVOKE_PERMISSION, target_res)
    field_map = spec.field_map() if spec is not None else None
    if (
        check_global_condition(ctx, REVOKE_PERMISSION, target_res, now, field_map=field_map)
        is not None
        or check_predicate(ctx, REVOKE_PERMISSION, target_res) is not None
    ):
        return False
    return any(
        grant.revoked_at is None
        and REVOKE_PERMISSION in grant.permissions
        and is_within_range(
            now,
            grant.valid_lower,
            grant.valid_upper,
            lower_inc=grant.valid_lower_inc,
            upper_inc=grant.valid_upper_inc,
        )
        and _grant_covers(
            grant,
            scope_type=assignment.scope_type,
            unit=assignment.unit,
            include_descendants=bool(assignment.include_descendants),
            target_res=target_res,
        )
        and evaluate_grant_fields(
            grant,
            permission=REVOKE_PERMISSION,
            ctx=ctx,
            resource=target_res,
            now=now,
            field_map=field_map,
        )[0]
        for grant in get_membership_grants(
            ctx.tenant, ctx.membership, cache_backend=backend.cache_backend
        )
    )


def role_rule_problem(role: Role, permission_codes: Collection[str]) -> str | None:
    """Describe why ``role.policy_rules`` cannot be enforced as written, or return ``None``.

    A rule for a permission the role lacks restricts nothing, which usually means the code was
    mistyped and the intended permission is unrestricted.
    """
    try:
        rules = _cached_rules_for_role(role)
    except ConditionError as exc:
        return f"Role {role.name!r} has invalid policy rules: {exc}"
    extra = sorted({r.permission for r in rules} - set(permission_codes))
    if extra:
        return f"Role {role.name!r} has policy rules for permissions it does not hold: {extra}"
    return None


def _grant_covers(
    grant: Any,
    *,
    scope_type: str,
    unit: OrgUnit | None,
    include_descendants: bool,
    target_res: ResourceRef | None,
) -> bool:
    """Same coverage rule as ``_granter_covers_scope`` but for one cached grant."""
    if scope_type == ScopeType.UNIT and include_descendants:
        if unit is None:
            return False
        if grant.scope_type == ScopeType.TENANT and grant.tenant_wide:
            return True
        if grant.scope_type == ScopeType.UNIT and grant.include_descendants:
            if grant.unit_id == unit.pk:
                return True
            return bool(
                grant.unit_path and unit.path and unit.path.startswith(f"{grant.unit_path}.")
            )
        return False
    return bool(_scope_covers(grant, target_res))


def authority_upper_bound(
    backend: DefaultPolicyBackend,
    ctx: Context,
    permissions: list[str],
    *,
    authorizing_permission: str,
    scope_type: str,
    unit: OrgUnit | None,
    include_descendants: bool,
    target_res: ResourceRef | None,
    target_conditions: Mapping[str, Any] | None = None,
    target_allowed_fields: Collection[str] | None = None,
    target_role_rules: tuple[Any, ...] = (),
    granter_max_delegable: Mapping[Any, frozenset[str]] | None = None,
) -> datetime | None:
    """Latest instant at which the actor may still confer every permission for the target scope.

    ``authorizing_permission`` is the one that lets the actor grant or invite at all. The actor
    only has to hold it; every one of ``permissions`` must also be the actor's to delegate, even
    when it is itself an assign or invite permission.

    For each permission, the best (latest-ending) currently-valid covering grant counts; the
    result is the earliest of those, further capped by the actor's membership (and sponsor)
    validity. ``None`` means the authority is open-ended.
    """
    now = backend.clock()
    grants = get_membership_grants(ctx.tenant, ctx.membership, cache_backend=backend.cache_backend)
    canon_cond = canonicalize_condition(target_conditions) if target_conditions else {}
    target_fields_set = (
        frozenset(target_allowed_fields) if target_allowed_fields is not None else None
    )
    resolved_max_delegable: Mapping[Any, frozenset[str]]
    if granter_max_delegable is not None:
        resolved_max_delegable = granter_max_delegable
    elif permissions:
        role_ids = {g.role_id for g in grants if g.revoked_at is None}
        loaded: dict[Any, frozenset[str]] = {}
        if role_ids:
            for granter_role in Role._base_manager.filter(pk__in=role_ids).prefetch_related(
                "max_delegable"
            ):
                loaded[granter_role.pk] = frozenset(
                    p.code for p in granter_role.max_delegable.all()
                )
        resolved_max_delegable = loaded
    else:
        resolved_max_delegable = {}

    bounds: list[datetime] = []
    needed = [(authorizing_permission, True), *((code, False) for code in permissions)]
    for permission, is_authorizing in needed:
        target_sig = (
            () if is_authorizing else _canonical_role_rules_for_perm(target_role_rules, permission)
        )
        uppers: list[datetime | None] = [
            g.valid_upper
            for g in grants
            if g.revoked_at is None
            and permission in g.permissions
            and is_within_range(
                now,
                g.valid_lower,
                g.valid_upper,
                lower_inc=g.valid_lower_inc,
                upper_inc=g.valid_upper_inc,
            )
            and _grant_covers(
                g,
                scope_type=scope_type,
                unit=unit,
                include_descendants=include_descendants,
                target_res=target_res,
            )
            and (
                (
                    is_authorizing
                    and _grant_dominates_restrictions(
                        g,
                        permission,
                        target_conditions={},
                        target_allowed_fields=None,
                        target_role_rules_sig=(),
                    )
                )
                or (
                    not is_authorizing
                    and permission in resolved_max_delegable.get(g.role_id, frozenset())
                    and _grant_dominates_restrictions(
                        g,
                        permission,
                        target_conditions=canon_cond,
                        target_allowed_fields=target_fields_set,
                        target_role_rules_sig=target_sig,
                    )
                )
            )
        ]
        if not uppers:
            # Fail closed: never treat missing authority as open-ended.
            bounds.append(now)
        elif all(u is not None for u in uppers):
            bounds.append(max(u for u in uppers if u is not None))
    current: Any = ctx.membership
    seen_ids: set[Any] = set()
    hops = 0
    while current is not None:
        current_pk = getattr(current, "pk", None)
        if current_pk is not None:
            if current_pk in seen_ids:
                break
            seen_ids.add(current_pk)
        upper = getattr(getattr(current, "valid", None), "upper", None)
        if upper is not None:
            bounds.append(upper)
        if getattr(current, "sponsor_id", None) is None or hops >= MAX_SPONSOR_DEPTH:
            break
        hops += 1
        current = current.sponsor
    return min(bounds) if bounds else None


def clamp_valid(valid: Any, upper: datetime | None) -> Any:
    """Return ``valid`` with its upper bound capped at ``upper`` (``None`` leaves it as is)."""
    if upper is None:
        return valid
    if valid is None:
        return DateTimeTZRange(None, upper)
    current = getattr(valid, "upper", None)
    if current is not None and current <= upper:
        return valid
    lower = valid.lower
    if lower is not None and lower >= upper:
        return DateTimeTZRange(empty=True)
    return DateTimeTZRange(lower, upper, getattr(valid, "_bounds", "[)"))


def assert_can_grant(
    backend: DefaultPolicyBackend,
    ctx: Context,
    role: Role,
    *,
    scope_type: str,
    unit: OrgUnit | None,
    include_descendants: bool,
    target_res: ResourceRef | None,
    target_conditions: Mapping[str, Any] | None = None,
    target_allowed_fields: Collection[str] | None = None,
) -> datetime | None:
    """Raise unless the actor may confer ``role`` at this scope.

    Returns the latest instant the actor's own authority reaches (``None`` means open-ended).
    Every path that gives someone a role's permissions must go through this.
    """
    # 1. Granter must hold assign permission covering the target scope (including subtree if requested)
    if not _granter_covers_scope(
        backend,
        ctx,
        ASSIGN_PERMISSION,
        scope_type=scope_type,
        unit=unit,
        include_descendants=include_descendants,
        target_res=target_res,
    ):
        raise GrantGovernanceError(
            f"Granter lacks assign permission {ASSIGN_PERMISSION!r} for the target scope"
        )

    # 2. Role permissions must be delegable and within role.max_delegable
    role_perms = list(role.permissions.all())
    max_delegable_codes = set(role.max_delegable.values_list("code", flat=True))
    for perm in role_perms:
        if not perm.delegable:
            raise GrantGovernanceError(f"Permission {perm.code!r} is not delegable")
        if perm.code not in max_delegable_codes:
            raise GrantGovernanceError(f"Permission {perm.code!r} exceeds role's max_delegable set")

    # 3. Granter must hold every permission in the role covering the target scope (without
    # escalating past their own conditions, allowed_fields, or role policy_rules), and each
    # permission must be within the max_delegable set of a covering granter role.
    problem = role_rule_problem(role, {p.code for p in role_perms})
    if problem is not None:
        raise GrantGovernanceError(problem)
    target_role_rules = _cached_rules_for_role(role)
    try:
        canon_cond = canonicalize_condition(target_conditions) if target_conditions else {}
    except ConditionError as exc:
        raise GrantGovernanceError(
            f"The assignment of role {role.name!r} has invalid conditions: {exc}"
        ) from exc
    target_fields_set = (
        frozenset(target_allowed_fields) if target_allowed_fields is not None else None
    )

    now = backend.clock()
    grants = get_membership_grants(
        ctx.tenant,
        ctx.membership,
        cache_backend=backend.cache_backend,
    )
    covering_grants = [
        g
        for g in grants
        if g.revoked_at is None
        and is_within_range(
            now,
            g.valid_lower,
            g.valid_upper,
            lower_inc=g.valid_lower_inc,
            upper_inc=g.valid_upper_inc,
        )
        and _grant_covers(
            g,
            scope_type=scope_type,
            unit=unit,
            include_descendants=include_descendants,
            target_res=target_res,
        )
    ]
    role_ids = {g.role_id for g in covering_grants}
    granter_max_delegable: dict[Any, frozenset[str]] = {}
    if role_ids:
        for granter_role in Role._base_manager.filter(pk__in=role_ids).prefetch_related(
            "max_delegable"
        ):
            granter_max_delegable[granter_role.pk] = frozenset(
                p.code for p in granter_role.max_delegable.all()
            )
    for perm in role_perms:
        ok, perm_covering = evaluate_grant_coverage(
            backend,
            ctx,
            perm.code,
            scope_type=scope_type,
            unit=unit,
            include_descendants=include_descendants,
            target_res=target_res,
            target_conditions=canon_cond,
            target_allowed_fields=target_fields_set,
            target_role_rules=target_role_rules,
            conferring=True,
        )
        if not ok:
            raise GrantGovernanceError(
                f"Granter does not hold permission {perm.code!r} for the target scope "
                "and restrictions"
            )
        if not any(
            perm.code in granter_max_delegable.get(g.role_id, frozenset()) for g in perm_covering
        ):
            raise GrantGovernanceError(
                f"Permission {perm.code!r} exceeds granter roles' max_delegable set"
            )

    return authority_upper_bound(
        backend,
        ctx,
        [p.code for p in role_perms],
        authorizing_permission=ASSIGN_PERMISSION,
        scope_type=scope_type,
        unit=unit,
        include_descendants=include_descendants,
        target_res=target_res,
        target_conditions=canon_cond,
        target_allowed_fields=target_fields_set,
        target_role_rules=target_role_rules,
        granter_max_delegable=granter_max_delegable,
    )


@transaction.atomic
def grant_role(
    ctx: Context | None,
    *,
    role: Role,
    scope_type: str,
    subject_membership: Any = None,
    subject_group: Group | None = None,
    unit: OrgUnit | None = None,
    include_descendants: bool = False,
    resource_type: str = "",
    resource_id: str = "",
    valid: Any = None,
    source: str = AssignmentSource.DIRECT,
    conditions: Mapping[str, Any] | None = None,
    allowed_fields: Collection[str] | None = None,
    clock: Callable[[], datetime] = timezone.now,
    cache_backend: Any = None,
) -> RoleAssignment:
    """Grant ``role`` to a membership or group.

    The assignment's ``valid`` upper bound is clamped to the granter's own authority window (the
    authorizing grants and the granter's membership), so a time-boxed granter cannot create a
    longer-lived assignment. The bound is fixed at grant time; it is not re-evaluated later.
    Delegated grants are non-cascading in 0.x: revoking the granter's own assignment or
    authority later does not cascade-revoke downstream grants that were already issued.
    """
    if ctx is None or ctx.membership is None:
        raise GrantGovernanceError("An active context with a membership is required to grant roles")

    # Cross-tenant input validation
    if role.tenant_id is not None and role.tenant_id != ctx.tenant.pk:
        raise GrantGovernanceError("Role does not belong to the active tenant")
    if valid is not None and getattr(valid, "isempty", False):
        raise GrantGovernanceError("valid must not be an empty range")
    if unit is not None and unit.tenant_id != ctx.tenant.pk:
        raise GrantGovernanceError("Unit does not belong to the active tenant")
    if subject_membership is not None and subject_membership.tenant_id != ctx.tenant.pk:
        raise GrantGovernanceError("Subject membership does not belong to the active tenant")
    if subject_group is not None and subject_group.tenant_id != ctx.tenant.pk:
        raise GrantGovernanceError("Subject group does not belong to the active tenant")

    if (subject_membership is None) == (subject_group is None):
        raise GrantGovernanceError("Exactly one of subject_membership or subject_group is required")
    if scope_type == ScopeType.UNIT:
        if unit is None or resource_type or resource_id:
            raise GrantGovernanceError("Unit scope requires a unit and no resource")
    elif scope_type == ScopeType.RESOURCE:
        if unit is not None or include_descendants or not resource_type or not resource_id:
            raise GrantGovernanceError("Resource scope requires resource_type and resource_id only")
    elif scope_type == ScopeType.TENANT:
        if unit is not None or include_descendants or resource_type or resource_id:
            raise GrantGovernanceError("Tenant scope takes no unit or resource")
    else:
        raise GrantGovernanceError(f"Unknown scope_type: {scope_type!r}")

    if scope_type == ScopeType.TENANT and not role.tenant_wide:
        raise GrantGovernanceError("Tenant-wide scope requires a role with tenant_wide=True")

    try:
        canonical_conditions = canonicalize_condition(conditions) if conditions else {}
        norm_fields = normalize_field_list(allowed_fields, context_label="allowed_fields")
    except ConditionError as exc:
        raise GrantGovernanceError(str(exc)) from exc

    # Serialize concurrent grant/revoke operations involving the granter's membership.
    _lock_memberships(ctx.membership.pk)
    ctx.membership.refresh_from_db()

    backend = DefaultPolicyBackend(clock=clock, cache_backend=cache_backend)
    target_res = _target_resource_for_scope(
        tenant_id=ctx.tenant.pk,
        scope_type=scope_type,
        unit=unit,
        resource_type=resource_type,
        resource_id=resource_id,
    )

    upper = assert_can_grant(
        backend,
        ctx,
        role,
        scope_type=scope_type,
        unit=unit,
        include_descendants=include_descendants,
        target_res=target_res,
        target_conditions=canonical_conditions,
        target_allowed_fields=norm_fields,
    )
    role_perms = list(role.permissions.all())
    now = backend.clock()
    valid = clamp_valid(valid, upper)
    if valid is not None and getattr(valid, "isempty", False):
        raise GrantGovernanceError("valid must not be an empty range")

    effective_valid = valid if valid is not None else always_valid()
    if subject_membership is not None:
        target_membership_ids: list[Any] = [subject_membership.pk]
    else:
        assert subject_group is not None
        target_membership_ids = list(subject_group.memberships.values_list("pk", flat=True))

    check_sod_for_permissions(
        ctx.tenant.pk,
        target_membership_ids=target_membership_ids,
        candidate_permissions={p.code for p in role_perms},
        scope_type=scope_type,
        unit=unit,
        include_descendants=include_descendants,
        resource_type=resource_type,
        resource_id=resource_id,
        valid=effective_valid,
        now=now,
    )

    assignment = RoleAssignment.objects.create(
        tenant=ctx.tenant,
        membership=subject_membership,
        group=subject_group,
        role=role,
        scope_type=scope_type,
        unit=unit,
        include_descendants=include_descendants,
        resource_type=resource_type,
        resource_id=resource_id,
        valid=effective_valid,
        source=source,
        granted_by=ctx.membership,
        conditions=canonical_conditions,
        allowed_fields=list(norm_fields) if norm_fields is not None else None,
    )
    assignment_granted.send(
        sender=RoleAssignment,
        ctx=ctx,
        assignment=assignment,
    )
    return cast(RoleAssignment, assignment)


@transaction.atomic
def revoke_assignment(
    ctx: Context | None,
    assignment: RoleAssignment,
    *,
    clock: Callable[[], datetime] = timezone.now,
    cache_backend: Any = None,
) -> RoleAssignment:
    if ctx is None or ctx.membership is None:
        raise GrantGovernanceError("An active context with a membership is required to revoke")
    if assignment.tenant_id != ctx.tenant.pk:
        raise GrantGovernanceError("Cannot revoke an assignment belonging to another tenant")

    # Lock memberships in ascending PK order before locking the assignment row to avoid deadlocks
    # with concurrent grant_role() calls and close the grant/revoke TOCTOU window.
    lock_ids: list[Any] = [ctx.membership.pk]
    if assignment.membership_id is not None:
        lock_ids.append(assignment.membership_id)
    if assignment.group_id is not None:
        lock_ids.extend(
            Group._base_manager.filter(pk=assignment.group_id).values_list(
                "memberships__pk", flat=True
            )
        )
    _lock_memberships(*lock_ids)
    ctx.membership.refresh_from_db()

    # Re-read under lock: the caller's instance may be stale, and revoking must be idempotent.
    assignment = RoleAssignment._base_manager.select_for_update().get(pk=assignment.pk)
    if assignment.tenant_id != ctx.tenant.pk:
        raise GrantGovernanceError("Cannot revoke an assignment belonging to another tenant")

    # Serialize concurrent grant/revoke operations involving the granter's membership.
    _lock_memberships(ctx.membership.pk)
    ctx.membership.refresh_from_db()

    backend = DefaultPolicyBackend(clock=clock, cache_backend=cache_backend)
    if not actor_may_revoke(backend, ctx, assignment):
        raise GrantGovernanceError(
            f"Actor lacks revoke permission {REVOKE_PERMISSION!r} for the assignment's scope"
        )

    if assignment.revoked_at is not None:
        return assignment

    now = clock()
    assignment.revoked_at = now
    assignment.save(update_fields=["revoked_at"])
    assignment_revoked.send(
        sender=RoleAssignment,
        ctx=ctx,
        assignment=assignment,
    )
    return assignment
