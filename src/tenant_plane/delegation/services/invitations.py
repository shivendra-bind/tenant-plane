from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from typing import Any, cast

from django.db import IntegrityError, transaction
from django.utils import timezone

from tenant_plane import conf
from tenant_plane.authz.backend import DefaultPolicyBackend
from tenant_plane.authz.cache import CachedGrant, get_membership_grants
from tenant_plane.authz.evaluator import (
    MAX_SPONSOR_DEPTH,
    _is_membership_active,
    _scope_covers,
    is_within_range,
)
from tenant_plane.authz.models import (
    AssignmentSource,
    Role,
    RoleAssignment,
    ScopeType,
)
from tenant_plane.authz.services.grants import (
    _lock_memberships,
    authority_upper_bound,
    clamp_valid,
)
from tenant_plane.authz.services.sod import check_sod_for_permissions
from tenant_plane.authz.signals import assignment_granted, assignment_revoked
from tenant_plane.authz.types import ResourceRef
from tenant_plane.delegation.models import Invitation, InvitationState
from tenant_plane.delegation.signals import (
    invitation_accepted,
    invitation_created,
    invitation_declined,
    invitation_home_approved,
    invitation_revoked,
)
from tenant_plane.org.models import OrgUnit, get_membership_model
from tenant_plane.org.services.versions import bump_grants_version
from tenant_plane.tenancy.context import Context

INVITE_PERMISSION = "tenant_plane.delegation.invite"
RELEASE_PERMISSION = "tenant_plane.delegation.release"
REVOKE_PERMISSION = "tenant_plane.delegation.revoke"

_MEMBERSHIP_OVERLAP_CONSTRAINT = "tenant_plane_org_membership_no_overlap"


class DelegationGovernanceError(PermissionError):
    """Raised when a delegation action violates permission, tenant, or actor rules."""


class DelegationStateError(ValueError):
    """Raised when a delegation action is invalid for the invitation's state or parameters."""


class DelegationConflictError(RuntimeError):
    """Raised when accepting an invitation conflicts with an existing overlapping membership."""


def requires_home_approval(tenant: Any) -> bool:
    """Return True if the tenant requires home-unit approval before invitation acceptance."""
    settings_dict = getattr(tenant, "settings", None) or {}
    namespace = settings_dict.get("tenant_plane") or {}
    return bool(namespace.get("require_home_approval", False))


def _unit_resource(unit: OrgUnit) -> ResourceRef:
    return ResourceRef(
        type="orgunit",
        id=str(unit.pk),
        tenant_id=unit.tenant_id,
        unit_id=unit.pk,
        unit_path=unit.path,
    )


def _target_resource(
    *,
    host_unit: OrgUnit,
    scope_type: str,
    resource_type: str,
    resource_id: str,
    resource_unit: OrgUnit | None = None,
) -> ResourceRef:
    if scope_type == ScopeType.UNIT:
        return _unit_resource(host_unit)
    if scope_type == ScopeType.RESOURCE:
        if resource_unit is not None:
            return ResourceRef(
                type=resource_type,
                id=resource_id,
                tenant_id=host_unit.tenant_id,
                unit_id=resource_unit.pk,
                unit_path=resource_unit.path,
            )
        return ResourceRef(
            type=resource_type,
            id=resource_id,
            tenant_id=host_unit.tenant_id,
        )
    raise DelegationStateError(f"Unsupported invitation scope_type: {scope_type!r}")


def _grant_covers_target(
    grant: CachedGrant,
    *,
    scope_type: str,
    unit: OrgUnit,
    include_descendants: bool,
    target_res: ResourceRef,
) -> bool:
    if scope_type == ScopeType.UNIT and include_descendants:
        if grant.scope_type == ScopeType.TENANT and grant.tenant_wide:
            return True
        if grant.scope_type == ScopeType.UNIT and grant.include_descendants:
            if grant.unit_id == unit.pk:
                return True
            if grant.unit_path and unit.path and unit.path.startswith(f"{grant.unit_path}."):
                return True
        return False
    return _scope_covers(grant, target_res)


def _actor_covers_scope(
    backend: DefaultPolicyBackend,
    ctx: Context,
    permission: str,
    *,
    scope_type: str,
    unit: OrgUnit,
    include_descendants: bool,
    target_res: ResourceRef,
) -> bool:
    if not backend.evaluate(ctx, permission, target_res).allowed:
        return False
    if scope_type == ScopeType.UNIT and include_descendants:
        now = backend.clock()
        grants = get_membership_grants(
            ctx.tenant,
            ctx.membership,
            cache_backend=backend.cache_backend,
        )
        return any(
            grant.revoked_at is None
            and permission in grant.permissions
            and is_within_range(
                now,
                grant.valid_lower,
                grant.valid_upper,
                lower_inc=grant.valid_lower_inc,
                upper_inc=grant.valid_upper_inc,
            )
            and _grant_covers_target(
                grant,
                scope_type=scope_type,
                unit=unit,
                include_descendants=True,
                target_res=target_res,
            )
            for grant in grants
        )
    return True


def _validate_inviter_delegable_permissions(
    backend: DefaultPolicyBackend,
    ctx: Context,
    role: Role,
    *,
    scope_type: str,
    host_unit: OrgUnit,
    include_descendants: bool,
    target_res: ResourceRef,
) -> None:
    role_perms = list(role.permissions.all())
    if not role_perms:
        return

    now = backend.clock()
    grants = get_membership_grants(
        ctx.tenant,
        ctx.membership,
        cache_backend=backend.cache_backend,
    )
    covering_grants = [
        grant
        for grant in grants
        if grant.revoked_at is None
        and is_within_range(
            now,
            grant.valid_lower,
            grant.valid_upper,
            lower_inc=grant.valid_lower_inc,
            upper_inc=grant.valid_upper_inc,
        )
        and _grant_covers_target(
            grant,
            scope_type=scope_type,
            unit=host_unit,
            include_descendants=include_descendants,
            target_res=target_res,
        )
    ]
    role_ids = {grant.role_id for grant in covering_grants}
    role_max_delegable: dict[Any, frozenset[str]] = {}
    if role_ids:
        for inviter_role in Role._base_manager.filter(pk__in=role_ids).prefetch_related(
            "max_delegable"
        ):
            role_max_delegable[inviter_role.pk] = frozenset(
                p.code for p in inviter_role.max_delegable.all()
            )

    for perm in role_perms:
        if not perm.delegable:
            raise DelegationGovernanceError(f"Permission {perm.code!r} is not delegable")
        if not _actor_covers_scope(
            backend,
            ctx,
            perm.code,
            scope_type=scope_type,
            unit=host_unit,
            include_descendants=include_descendants,
            target_res=target_res,
        ):
            raise DelegationGovernanceError(
                f"Inviter does not hold permission {perm.code!r} for the target scope"
            )
        if not any(
            perm.code in grant.permissions
            and perm.code in role_max_delegable.get(grant.role_id, frozenset())
            for grant in covering_grants
        ):
            raise DelegationGovernanceError(
                f"Permission {perm.code!r} exceeds inviter roles' max_delegable set"
            )


def _clamp_to_authority(
    backend: DefaultPolicyBackend,
    ctx: Context,
    role: Role,
    valid: Any,
    *,
    scope_type: str,
    host_unit: OrgUnit,
    include_descendants: bool,
    target_res: ResourceRef,
) -> Any:
    """Cap ``valid`` at the end of the inviter's own authority for this invitation."""
    upper = authority_upper_bound(
        backend,
        ctx,
        [INVITE_PERMISSION, *(p.code for p in role.permissions.all())],
        scope_type=scope_type,
        unit=host_unit,
        include_descendants=include_descendants,
        target_res=target_res,
    )
    clamped = clamp_valid(valid, upper)
    if getattr(clamped, "isempty", False):
        raise DelegationStateError("Invitation validity window lies beyond the inviter's authority")
    return clamped


def _revalidate_inviter(
    invitation: Invitation,
    ctx: Context,
    *,
    backend: DefaultPolicyBackend,
    now: datetime,
) -> Any:
    """Re-check at accept time that the inviter can still issue this invitation.

    ``invite()`` validates authority once; the inviter may lose a grant or their membership before
    the invitee accepts, and the invitation must not outlive that authority.
    """
    inviter = invitation.invited_by
    _lock_memberships(invitation.invited_by_id)
    inviter.refresh_from_db()
    if not _is_membership_active(inviter, ctx.tenant.pk, now):
        raise DelegationGovernanceError("The inviter's membership is no longer active")
    inviter_ctx = Context(tenant=ctx.tenant, membership=inviter)
    host_unit = invitation.host_unit
    target_res = _target_resource(
        host_unit=host_unit,
        scope_type=invitation.scope_type,
        resource_type=invitation.resource_type,
        resource_id=invitation.resource_id,
        resource_unit=invitation.resource_unit,
    )
    if not _actor_covers_scope(
        backend,
        inviter_ctx,
        INVITE_PERMISSION,
        scope_type=invitation.scope_type,
        unit=host_unit,
        include_descendants=invitation.include_descendants,
        target_res=target_res,
    ):
        raise DelegationGovernanceError("The inviter no longer holds the invite permission")
    _validate_inviter_delegable_permissions(
        backend,
        inviter_ctx,
        invitation.role,
        scope_type=invitation.scope_type,
        host_unit=host_unit,
        include_descendants=invitation.include_descendants,
        target_res=target_res,
    )
    return _clamp_to_authority(
        backend,
        inviter_ctx,
        invitation.role,
        invitation.valid,
        scope_type=invitation.scope_type,
        host_unit=host_unit,
        include_descendants=invitation.include_descendants,
        target_res=target_res,
    )


def _sponsor_depth(membership: Any) -> int | None:
    """Return the sponsor chain depth, or ``None`` if it cycles or exceeds ``MAX_SPONSOR_DEPTH``."""
    seen_ids: set[Any] = {getattr(membership, "pk", None)}
    current = membership
    depth = 0
    while getattr(current, "sponsor_id", None) is not None:
        depth += 1
        if depth > MAX_SPONSOR_DEPTH:
            return None
        sponsor_id = current.sponsor_id
        if sponsor_id in seen_ids:
            return None
        sponsor = current.sponsor
        if sponsor is None:
            return None
        seen_ids.add(sponsor_id)
        current = sponsor
    return depth


@transaction.atomic
def invite(
    ctx: Context | None,
    *,
    home_membership: Any,
    host_unit: OrgUnit,
    role: Role,
    scope_type: str,
    valid: Any,
    include_descendants: bool = False,
    resource: Any = None,
    resource_type: str = "",
    resource_id: str = "",
    membership_kind: str = "guest",
    clock: Callable[[], datetime] = timezone.now,
    cache_backend: Any = None,
) -> Invitation:
    """Create a sponsored-access invitation for ``home_membership`` at ``host_unit``."""
    if ctx is None or ctx.membership is None:
        raise DelegationGovernanceError(
            "An active context with a membership is required to create an invitation"
        )

    # Cross-tenant validation
    if home_membership.tenant_id != ctx.tenant.pk:
        raise DelegationGovernanceError("Home membership does not belong to the active tenant")
    if host_unit.tenant_id != ctx.tenant.pk:
        raise DelegationGovernanceError("Host unit does not belong to the active tenant")
    if role.tenant_id is not None and role.tenant_id != ctx.tenant.pk:
        raise DelegationGovernanceError("Role does not belong to the active tenant")

    allowed_kinds = tuple(conf.get("GUEST_MEMBERSHIP_KINDS"))
    if membership_kind not in allowed_kinds:
        raise DelegationStateError(
            f"membership_kind {membership_kind!r} is not allowed; "
            f"allowed kinds: {', '.join(allowed_kinds)}"
        )

    # Scope & validity validation
    resolved_resource_unit: OrgUnit | None = None
    if scope_type == ScopeType.UNIT:
        if resource is not None or resource_type or resource_id:
            raise DelegationStateError("Unit scope cannot specify resource_type or resource_id")
    elif scope_type == ScopeType.RESOURCE:
        if include_descendants:
            raise DelegationStateError(
                "Resource scope requires resource_type and resource_id and forbids include_descendants"
            )
        if resource is not None:
            ref = ResourceRef.from_object(resource, resource_type=resource_type or None)
            if ref.tenant_id is None or ref.tenant_id != ctx.tenant.pk:
                raise DelegationGovernanceError("Resource does not belong to the active tenant")
            if resource_type and ref.type != resource_type:
                raise DelegationStateError("resource_type does not match resource")
            if resource_id and str(ref.id) != str(resource_id):
                raise DelegationStateError("resource_id does not match resource")
            resource_type = ref.type
            resource_id = str(ref.id)
            if ref.unit_id is not None:
                if ref.unit_id == host_unit.pk:
                    resolved_resource_unit = host_unit
                else:
                    resolved_resource_unit = OrgUnit._base_manager.filter(
                        pk=ref.unit_id, tenant_id=ctx.tenant.pk
                    ).first()
                    if resolved_resource_unit is None or not (
                        host_unit.path
                        and resolved_resource_unit.path.startswith(f"{host_unit.path}.")
                    ):
                        raise DelegationGovernanceError("Resource does not belong to host_unit")
        if not resource_type or not resource_id:
            raise DelegationStateError(
                "Resource scope requires resource_type and resource_id and forbids include_descendants"
            )
    else:
        raise DelegationStateError(f"Unsupported invitation scope_type: {scope_type!r}")

    if valid is None or getattr(valid, "isempty", False):
        raise DelegationStateError("Invitation validity window must not be empty")

    now = clock()
    valid_upper = getattr(valid, "upper", None)
    if valid_upper is not None and now >= valid_upper:
        raise DelegationStateError("Invitation validity window has already ended")

    # Serialize concurrent invite/revoke operations involving the inviter's membership.
    _lock_memberships(ctx.membership.pk)
    ctx.membership.refresh_from_db()

    if not _is_membership_active(home_membership, ctx.tenant.pk, now):
        raise DelegationStateError("Home membership must be active to receive an invitation")

    depth = _sponsor_depth(home_membership)
    if depth is None or depth >= MAX_SPONSOR_DEPTH:
        raise DelegationGovernanceError(
            f"Sponsor chain cannot exceed maximum depth of {MAX_SPONSOR_DEPTH}"
        )

    backend = DefaultPolicyBackend(clock=clock, cache_backend=cache_backend)
    target_res = _target_resource(
        host_unit=host_unit,
        scope_type=scope_type,
        resource_type=resource_type,
        resource_id=resource_id,
        resource_unit=resolved_resource_unit,
    )

    if not _actor_covers_scope(
        backend,
        ctx,
        INVITE_PERMISSION,
        scope_type=scope_type,
        unit=host_unit,
        include_descendants=include_descendants,
        target_res=target_res,
    ):
        raise DelegationGovernanceError(
            f"Inviter lacks permission {INVITE_PERMISSION!r} for the target scope"
        )

    _validate_inviter_delegable_permissions(
        backend,
        ctx,
        role,
        scope_type=scope_type,
        host_unit=host_unit,
        include_descendants=include_descendants,
        target_res=target_res,
    )
    valid = _clamp_to_authority(
        backend,
        ctx,
        role,
        valid,
        scope_type=scope_type,
        host_unit=host_unit,
        include_descendants=include_descendants,
        target_res=target_res,
    )

    check_sod_for_permissions(
        ctx.tenant.pk,
        target_membership_ids=[home_membership.pk],
        candidate_permissions={p.code for p in role.permissions.all()},
        scope_type=scope_type,
        unit=host_unit if scope_type == ScopeType.UNIT else None,
        include_descendants=include_descendants,
        resource_type=resource_type,
        resource_id=resource_id,
        valid=valid,
        now=now,
    )

    initial_state = (
        InvitationState.AWAITING_HOME_APPROVAL
        if requires_home_approval(ctx.tenant)
        else InvitationState.PENDING
    )

    invitation = cast(
        Invitation,
        Invitation.objects.create(
            tenant=ctx.tenant,
            home_membership=home_membership,
            host_unit=host_unit,
            role=role,
            scope_type=scope_type,
            include_descendants=include_descendants,
            resource_unit=resolved_resource_unit,
            resource_type=resource_type,
            resource_id=resource_id,
            valid=valid,
            state=initial_state,
            membership_kind=membership_kind,
            invited_by=ctx.membership,
        ),
    )
    invitation_created.send(sender=Invitation, ctx=ctx, invitation=invitation)
    return invitation


@transaction.atomic
def approve_home(
    ctx: Context | None,
    invitation: Invitation,
    *,
    clock: Callable[[], datetime] = timezone.now,
    cache_backend: Any = None,
) -> Invitation:
    """Approve an invitation from the guest's home unit (``awaiting_home_approval -> pending``)."""
    if ctx is None or ctx.membership is None:
        raise DelegationGovernanceError(
            "An active context with a membership is required to approve an invitation"
        )
    if invitation.tenant_id != ctx.tenant.pk:
        raise DelegationGovernanceError("Cannot approve an invitation from another tenant")

    locked = (
        Invitation._base_manager.select_for_update(of=("self",))
        .select_related("home_membership__unit")
        .get(pk=invitation.pk)
    )
    if locked.tenant_id != ctx.tenant.pk:
        raise DelegationGovernanceError("Cannot approve an invitation from another tenant")

    backend = DefaultPolicyBackend(clock=clock, cache_backend=cache_backend)
    home_unit = locked.home_membership.unit
    if not backend.evaluate(ctx, RELEASE_PERMISSION, _unit_resource(home_unit)).allowed:
        raise DelegationGovernanceError(
            f"Actor lacks permission {RELEASE_PERMISSION!r} for the home unit"
        )

    if locked.state != InvitationState.AWAITING_HOME_APPROVAL:
        raise DelegationStateError(
            f"Cannot approve invitation in state {locked.state!r}; expected 'awaiting_home_approval'"
        )

    now = clock()
    valid_upper = getattr(locked.valid, "upper", None)
    if valid_upper is not None and now >= valid_upper:
        raise DelegationStateError("Cannot approve an expired invitation")

    locked.state = InvitationState.PENDING
    locked.home_approved_by = ctx.membership
    locked.home_approved_at = now
    locked.save(update_fields=["state", "home_approved_by", "home_approved_at"])
    invitation_home_approved.send(sender=Invitation, ctx=ctx, invitation=locked)
    return locked


@transaction.atomic
def accept(
    ctx: Context | None,
    invitation: Invitation,
    *,
    clock: Callable[[], datetime] = timezone.now,
    cache_backend: Any = None,
) -> Invitation:
    """Accept a pending invitation, creating the sponsored membership and role assignment."""
    if ctx is None or ctx.membership is None:
        raise DelegationGovernanceError(
            "An active context with a membership is required to accept an invitation"
        )
    if invitation.tenant_id != ctx.tenant.pk:
        raise DelegationGovernanceError("Cannot accept an invitation from another tenant")

    locked = (
        Invitation._base_manager.select_for_update(of=("self",))
        .select_related(
            "home_membership__user", "invited_by__user", "host_unit", "resource_unit", "role"
        )
        .get(pk=invitation.pk)
    )
    if locked.tenant_id != ctx.tenant.pk:
        raise DelegationGovernanceError("Cannot accept an invitation from another tenant")

    if ctx.membership.pk != locked.home_membership_id:
        raise DelegationGovernanceError(
            "Only the invited home membership may accept this invitation"
        )

    if locked.state != InvitationState.PENDING:
        raise DelegationStateError(
            f"Cannot accept invitation in state {locked.state!r}; expected 'pending'"
        )

    now = clock()
    if not _is_membership_active(locked.home_membership, ctx.tenant.pk, now):
        raise DelegationStateError("Home membership must be active to accept an invitation")

    valid_upper = getattr(locked.valid, "upper", None)
    if valid_upper is not None and now >= valid_upper:
        raise DelegationStateError("Cannot accept an expired invitation")

    effective_valid = _revalidate_inviter(
        locked, ctx, backend=DefaultPolicyBackend(clock=clock, cache_backend=cache_backend), now=now
    )

    membership_model = get_membership_model()
    try:
        with transaction.atomic():
            sponsored: Any = membership_model._default_manager.create(
                tenant=ctx.tenant,
                user=locked.home_membership.user,
                unit=locked.host_unit,
                kind=locked.membership_kind,
                status="active",
                valid=effective_valid,
                sponsor=locked.home_membership,
                created_by=locked.invited_by.user,
            )
    except IntegrityError as exc:
        if _MEMBERSHIP_OVERLAP_CONSTRAINT in str(exc):
            raise DelegationConflictError(
                "An overlapping membership already exists for this user, kind, and host unit"
            ) from exc
        raise

    check_sod_for_permissions(
        ctx.tenant.pk,
        target_membership_ids=[sponsored.pk],
        candidate_permissions={p.code for p in locked.role.permissions.all()},
        scope_type=locked.scope_type,
        unit=locked.host_unit if locked.scope_type == ScopeType.UNIT else None,
        include_descendants=locked.include_descendants,
        resource_type=locked.resource_type,
        resource_id=locked.resource_id,
        valid=effective_valid,
        now=now,
    )

    assignment = cast(
        RoleAssignment,
        RoleAssignment.objects.create(
            tenant=ctx.tenant,
            membership=sponsored,
            role=locked.role,
            scope_type=locked.scope_type,
            unit=locked.host_unit if locked.scope_type == ScopeType.UNIT else None,
            include_descendants=locked.include_descendants,
            resource_type=locked.resource_type,
            resource_id=locked.resource_id,
            valid=effective_valid,
            source=AssignmentSource.SPONSORED,
            granted_by=locked.invited_by,
        ),
    )

    locked.state = InvitationState.ACCEPTED
    locked.accepted_at = now
    locked.sponsored_membership = sponsored
    locked.role_assignment = assignment
    locked.save(
        update_fields=[
            "state",
            "accepted_at",
            "sponsored_membership",
            "role_assignment",
        ]
    )

    assignment_granted.send(sender=RoleAssignment, ctx=ctx, assignment=assignment)
    invitation_accepted.send(sender=Invitation, ctx=ctx, invitation=locked)
    return locked


@transaction.atomic
def decline(
    ctx: Context | None,
    invitation: Invitation,
    *,
    clock: Callable[[], datetime] = timezone.now,
    cache_backend: Any = None,
) -> Invitation:
    """Decline a pending or awaiting-home-approval invitation."""
    if ctx is None or ctx.membership is None:
        raise DelegationGovernanceError(
            "An active context with a membership is required to decline an invitation"
        )
    if invitation.tenant_id != ctx.tenant.pk:
        raise DelegationGovernanceError("Cannot decline an invitation from another tenant")

    locked = Invitation._base_manager.select_for_update().get(pk=invitation.pk)
    if locked.tenant_id != ctx.tenant.pk:
        raise DelegationGovernanceError("Cannot decline an invitation from another tenant")

    if ctx.membership.pk != locked.home_membership_id:
        raise DelegationGovernanceError(
            "Only the invited home membership may decline this invitation"
        )

    if locked.state not in {InvitationState.PENDING, InvitationState.AWAITING_HOME_APPROVAL}:
        raise DelegationStateError(f"Cannot decline invitation in state {locked.state!r}")

    locked.state = InvitationState.DECLINED
    locked.save(update_fields=["state"])
    invitation_declined.send(sender=Invitation, ctx=ctx, invitation=locked)
    return locked


@transaction.atomic
def revoke(
    ctx: Context | None,
    invitation: Invitation,
    *,
    clock: Callable[[], datetime] = timezone.now,
    cache_backend: Any = None,
) -> Invitation:
    """Revoke an invitation from either the host unit or the home unit."""
    if ctx is None or ctx.membership is None:
        raise DelegationGovernanceError(
            "An active context with a membership is required to revoke an invitation"
        )
    if invitation.tenant_id != ctx.tenant.pk:
        raise DelegationGovernanceError("Cannot revoke an invitation from another tenant")

    locked = (
        Invitation._base_manager.select_for_update(of=("self",))
        .select_related(
            "home_membership__unit",
            "host_unit",
            "sponsored_membership",
            "role_assignment",
        )
        .get(pk=invitation.pk)
    )
    if locked.tenant_id != ctx.tenant.pk:
        raise DelegationGovernanceError("Cannot revoke an invitation from another tenant")

    backend = DefaultPolicyBackend(clock=clock, cache_backend=cache_backend)
    can_revoke_host = backend.evaluate(
        ctx, REVOKE_PERMISSION, _unit_resource(locked.host_unit)
    ).allowed
    can_revoke_home = backend.evaluate(
        ctx, REVOKE_PERMISSION, _unit_resource(locked.home_membership.unit)
    ).allowed
    if not (can_revoke_host or can_revoke_home):
        raise DelegationGovernanceError(
            f"Actor lacks permission {REVOKE_PERMISSION!r} for either the host unit or home unit"
        )

    if locked.state == InvitationState.REVOKED:
        return locked

    if locked.state in {InvitationState.DECLINED, InvitationState.EXPIRED}:
        raise DelegationStateError(f"Cannot revoke invitation in terminal state {locked.state!r}")

    now = clock()
    if locked.state == InvitationState.ACCEPTED:
        if locked.sponsored_membership is not None:
            locked.sponsored_membership.status = "revoked"
            locked.sponsored_membership.save(update_fields=["status"])
        if locked.role_assignment is not None and locked.role_assignment.revoked_at is None:
            locked.role_assignment.revoked_at = now
            locked.role_assignment.save(update_fields=["revoked_at"])
            assignment_revoked.send(
                sender=RoleAssignment,
                ctx=ctx,
                assignment=locked.role_assignment,
            )
        else:
            bump_grants_version(ctx.tenant)

    locked.state = InvitationState.REVOKED
    locked.revoked_by = ctx.membership
    locked.revoked_at = now
    locked.save(update_fields=["state", "revoked_by", "revoked_at"])
    invitation_revoked.send(sender=Invitation, ctx=ctx, invitation=locked)
    return locked
