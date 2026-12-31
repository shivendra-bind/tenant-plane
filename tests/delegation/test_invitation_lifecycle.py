"""Lifecycle, governance, isolation, expiry, and revocation tests for Delegation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from io import StringIO
from typing import Any

import pytest
from django.core.cache.backends.locmem import LocMemCache
from django.core.management import call_command
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange

from tenant_plane.api import (
    DelegationConflictError,
    DelegationGovernanceError,
    DelegationStateError,
    Invitation,
    InvitationState,
    ResourceRef,
    accept,
    approve_home,
    check,
    context,
    decline,
    expire_invitations,
    invite,
    requires_home_approval,
    revoke,
)
from tenant_plane.authz.backend import DefaultPolicyBackend
from tenant_plane.authz.models import (
    AssignmentSource,
    Permission,
    Role,
    RoleAssignment,
    ScopeType,
)
from tenant_plane.delegation.services.invitations import (
    INVITE_PERMISSION,
    RELEASE_PERMISSION,
    REVOKE_PERMISSION,
)
from tenant_plane.org.models import Membership
from tenant_plane.org.services.units import create_unit
from tests.nonowner import as_owner

T0 = datetime(2026, 9, 1, 0, 0, tzinfo=UTC)
T1 = datetime(2026, 12, 31, 0, 0, tzinfo=UTC)
MID = datetime(2026, 10, 15, 0, 0, tzinfo=UTC)


def _window(start: datetime = T0, end: datetime = T1) -> DateTimeTZRange:
    return DateTimeTZRange(start, end)


@pytest.fixture
def delegation_world(db: object, tenants: list[Any], users: list[Any]) -> dict[str, Any]:
    from django.contrib.auth import get_user_model
    from django.contrib.auth.hashers import make_password

    tenant_a, tenant_b = tenants
    alice, bob = users
    user_model = get_user_model()
    pwd = make_password("test")
    carol = user_model.objects.create(username="carol", password=pwd)
    dave = user_model.objects.create(username="dave", password=pwd)

    inst = create_unit(tenant=tenant_a, kind="institution", name="Uni")
    science = create_unit(tenant=tenant_a, parent=inst, kind="faculty", name="Science")
    cs = create_unit(tenant=tenant_a, parent=science, kind="department", name="CS")
    math = create_unit(tenant=tenant_a, parent=science, kind="department", name="Math")
    arts = create_unit(tenant=tenant_a, parent=inst, kind="faculty", name="Arts")
    history = create_unit(tenant=tenant_a, parent=arts, kind="department", name="History")
    other_unit = create_unit(tenant=tenant_b, kind="department", name="Other Dept")

    p_invite, _ = Permission.objects.get_or_create(
        code=INVITE_PERMISSION, defaults={"delegable": False}
    )
    p_release, _ = Permission.objects.get_or_create(
        code=RELEASE_PERMISSION, defaults={"delegable": False}
    )
    p_revoke, _ = Permission.objects.get_or_create(
        code=REVOKE_PERMISSION, defaults={"delegable": False}
    )
    p_read = Permission.objects.create(code="deleg_test.course.read", delegable=True)
    p_grade = Permission.objects.create(code="deleg_test.grade.write", delegable=True)
    p_secret = Permission.objects.create(code="deleg_test.hr.secret", delegable=False)

    # Host inviter role (holds course.read & grade.write in max_delegable, plus invite & revoke)
    host_head_role = Role.objects.create(tenant=tenant_a, name="Host Head")
    host_head_role.permissions.add(p_invite, p_revoke, p_read, p_grade, p_secret)
    host_head_role.max_delegable.add(p_read, p_grade)

    # Guest role (max_delegable=() so guests cannot re-delegate)
    guest_role = Role.objects.create(tenant=tenant_a, name="Guest Instructor")
    guest_role.permissions.add(p_read, p_grade)

    # Home dean role (holds release + revoke on home unit)
    home_dean_role = Role.objects.create(tenant=tenant_a, name="Home Dean")
    home_dean_role.permissions.add(p_release, p_revoke)

    # Home faculty role (read courses in History)
    home_faculty_role = Role.objects.create(tenant=tenant_a, name="Home Faculty")
    home_faculty_role.permissions.add(p_read)

    with context(tenant_a):
        host_head = Membership.objects.create(
            user=alice, tenant=tenant_a, unit=science, kind="faculty", status="active"
        )
        guest_home = Membership.objects.create(
            user=bob, tenant=tenant_a, unit=history, kind="faculty", status="active"
        )
        home_dean = Membership.objects.create(
            user=carol, tenant=tenant_a, unit=arts, kind="faculty", status="active"
        )
        bystander = Membership.objects.create(
            user=dave, tenant=tenant_a, unit=math, kind="faculty", status="active"
        )

        RoleAssignment.objects.create(
            tenant=tenant_a,
            membership=host_head,
            role=host_head_role,
            scope_type=ScopeType.UNIT,
            unit=science,
            include_descendants=True,
        )
        RoleAssignment.objects.create(
            tenant=tenant_a,
            membership=home_dean,
            role=home_dean_role,
            scope_type=ScopeType.UNIT,
            unit=arts,
            include_descendants=True,
        )
        RoleAssignment.objects.create(
            tenant=tenant_a,
            membership=guest_home,
            role=home_faculty_role,
            scope_type=ScopeType.UNIT,
            unit=history,
        )

    with context(tenant_b):
        other_mem = Membership.objects.create(
            user=bob, tenant=tenant_b, unit=other_unit, kind="faculty", status="active"
        )

    return {
        "tenant_a": tenant_a,
        "tenant_b": tenant_b,
        "inst": inst,
        "science": science,
        "cs": cs,
        "math": math,
        "arts": arts,
        "history": history,
        "other_unit": other_unit,
        "host_head": host_head,
        "guest_home": guest_home,
        "home_dean": home_dean,
        "bystander": bystander,
        "other_mem": other_mem,
        "guest_role": guest_role,
        "p_invite": p_invite,
        "p_release": p_release,
        "p_revoke": p_revoke,
        "p_read": p_read,
        "p_grade": p_grade,
        "p_secret": p_secret,
    }


# --- Governance & escalation denials (negative tests first) -----------------------------------


@pytest.mark.django_db
def test_invite_denied_without_context_or_invite_permission(delegation_world: dict[str, Any]):
    w = delegation_world
    with pytest.raises(DelegationGovernanceError):
        invite(
            None,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.UNIT,
            valid=_window(),
            clock=lambda: MID,
        )

    with context(w["tenant_a"], w["bystander"]) as ctx, pytest.raises(DelegationGovernanceError):
        invite(
            ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.UNIT,
            valid=_window(),
            clock=lambda: MID,
        )


@pytest.mark.django_db
def test_invite_denied_on_sibling_or_parent_unit_or_missing_descendants(
    delegation_world: dict[str, Any],
):
    w = delegation_world
    with context(w["tenant_a"], w["host_head"]) as ctx:
        # Sibling faculty unit (history) is outside science subtree
        with pytest.raises(DelegationGovernanceError):
            invite(
                ctx,
                home_membership=w["guest_home"],
                host_unit=w["history"],
                role=w["guest_role"],
                scope_type=ScopeType.UNIT,
                valid=_window(),
                clock=lambda: MID,
            )
        # Parent unit (inst) is above science subtree
        with pytest.raises(DelegationGovernanceError):
            invite(
                ctx,
                home_membership=w["guest_home"],
                host_unit=w["inst"],
                role=w["guest_role"],
                scope_type=ScopeType.UNIT,
                valid=_window(),
                clock=lambda: MID,
            )

    # Non-descendant inviter on cs cannot invite with include_descendants=True
    with context(w["tenant_a"]):
        cs_only_role = Role.objects.create(tenant=w["tenant_a"], name="CS Only Inviter")
        cs_only_role.permissions.add(w["p_invite"], w["p_read"], w["p_grade"])
        cs_only_role.max_delegable.add(w["p_read"], w["p_grade"])
        RoleAssignment.objects.create(
            tenant=w["tenant_a"],
            membership=w["bystander"],
            role=cs_only_role,
            scope_type=ScopeType.UNIT,
            unit=w["cs"],
            include_descendants=False,
        )
    with context(w["tenant_a"], w["bystander"]) as ctx, pytest.raises(DelegationGovernanceError):
        invite(
            ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.UNIT,
            include_descendants=True,
            valid=_window(),
            clock=lambda: MID,
        )


@pytest.mark.django_db
def test_invite_denied_for_non_delegable_or_above_max_delegable_permissions(
    delegation_world: dict[str, Any],
):
    w = delegation_world
    # 1. Role contains delegable=False permission (even though inviter holds it)
    non_delegable_role = Role.objects.create(tenant=w["tenant_a"], name="Secret Role")
    non_delegable_role.permissions.add(w["p_secret"])

    with context(w["tenant_a"], w["host_head"]) as ctx, pytest.raises(DelegationGovernanceError):
        invite(
            ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=non_delegable_role,
            scope_type=ScopeType.UNIT,
            valid=_window(),
            clock=lambda: MID,
        )

    # 2. Inviter holds permission, but NOT in their role's max_delegable
    no_max_role = Role.objects.create(tenant=w["tenant_a"], name="No Max Delegable")
    no_max_role.permissions.add(w["p_invite"], w["p_read"], w["p_grade"])
    # intentionally empty max_delegable
    with context(w["tenant_a"]):
        RoleAssignment.objects.create(
            tenant=w["tenant_a"],
            membership=w["bystander"],
            role=no_max_role,
            scope_type=ScopeType.UNIT,
            unit=w["cs"],
        )
    with context(w["tenant_a"], w["bystander"]) as ctx, pytest.raises(DelegationGovernanceError):
        invite(
            ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.UNIT,
            valid=_window(),
            clock=lambda: MID,
        )

    # 3. Role contains permission inviter does not hold at all
    extra_perm = Permission.objects.create(code="deleg_test.finance.pay", delegable=True)
    extra_role = Role.objects.create(tenant=w["tenant_a"], name="Finance Role")
    extra_role.permissions.add(extra_perm)
    with context(w["tenant_a"], w["host_head"]) as ctx, pytest.raises(DelegationGovernanceError):
        invite(
            ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=extra_role,
            scope_type=ScopeType.UNIT,
            valid=_window(),
            clock=lambda: MID,
        )


@pytest.mark.django_db
def test_invite_rejects_cross_tenant_inputs_and_invalid_scope_or_window(
    delegation_world: dict[str, Any],
):
    w = delegation_world
    other_role = Role.objects.create(tenant=w["tenant_b"], name="Other Role")

    with context(w["tenant_a"], w["host_head"]) as ctx:
        with pytest.raises(DelegationGovernanceError):
            invite(
                ctx,
                home_membership=w["other_mem"],
                host_unit=w["cs"],
                role=w["guest_role"],
                scope_type=ScopeType.UNIT,
                valid=_window(),
                clock=lambda: MID,
            )
        with pytest.raises(DelegationGovernanceError):
            invite(
                ctx,
                home_membership=w["guest_home"],
                host_unit=w["other_unit"],
                role=w["guest_role"],
                scope_type=ScopeType.UNIT,
                valid=_window(),
                clock=lambda: MID,
            )
        with pytest.raises(DelegationGovernanceError):
            invite(
                ctx,
                home_membership=w["guest_home"],
                host_unit=w["cs"],
                role=other_role,
                scope_type=ScopeType.UNIT,
                valid=_window(),
                clock=lambda: MID,
            )
        with pytest.raises(DelegationStateError):
            invite(
                ctx,
                home_membership=w["guest_home"],
                host_unit=w["cs"],
                role=w["guest_role"],
                scope_type=ScopeType.TENANT,
                valid=_window(),
                clock=lambda: MID,
            )
        with pytest.raises(DelegationStateError):
            invite(
                ctx,
                home_membership=w["guest_home"],
                host_unit=w["cs"],
                role=w["guest_role"],
                scope_type=ScopeType.UNIT,
                valid=DateTimeTZRange(empty=True),
                clock=lambda: MID,
            )
        # Already expired at invite time
        with pytest.raises(DelegationStateError):
            invite(
                ctx,
                home_membership=w["guest_home"],
                host_unit=w["cs"],
                role=w["guest_role"],
                scope_type=ScopeType.UNIT,
                valid=_window(T0, MID),
                clock=lambda: MID,
            )


# --- Wrong actors & wrong state transitions ---------------------------------------------------


@pytest.mark.django_db
def test_wrong_actors_rejected_for_approve_accept_decline_revoke(delegation_world: dict[str, Any]):
    w = delegation_world
    w["tenant_a"].settings = {"tenant_plane": {"require_home_approval": True}}
    w["tenant_a"].save(update_fields=["settings"])
    assert requires_home_approval(w["tenant_a"]) is True

    cs101 = ResourceRef(
        type="course_offering",
        id="101",
        tenant_id=w["tenant_a"].pk,
        unit_id=w["cs"].pk,
        unit_path=w["cs"].path,
    )
    with context(w["tenant_a"], w["host_head"]) as host_ctx:
        inv = invite(
            host_ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.RESOURCE,
            resource=cs101,
            valid=_window(),
            clock=lambda: MID,
        )
        assert inv.state == InvitationState.AWAITING_HOME_APPROVAL

        # Host head lacks release permission on home unit
        with pytest.raises(DelegationGovernanceError):
            approve_home(host_ctx, inv, clock=lambda: MID)
        # Host head cannot accept or decline on guest's behalf
        with pytest.raises(DelegationGovernanceError):
            accept(host_ctx, inv, clock=lambda: MID)
        with pytest.raises(DelegationGovernanceError):
            decline(host_ctx, inv, clock=lambda: MID)

    # Guest cannot accept while still awaiting_home_approval
    with context(w["tenant_a"], w["guest_home"]) as guest_ctx, pytest.raises(DelegationStateError):
        accept(guest_ctx, inv, clock=lambda: MID)

    # Bystander cannot approve_home or revoke
    with context(w["tenant_a"], w["bystander"]) as by_ctx:
        with pytest.raises(DelegationGovernanceError):
            approve_home(by_ctx, inv, clock=lambda: MID)
        with pytest.raises(DelegationGovernanceError):
            revoke(by_ctx, inv, clock=lambda: MID)


@pytest.mark.django_db
def test_wrong_state_and_expired_transitions_rejected(delegation_world: dict[str, Any]):
    w = delegation_world
    with context(w["tenant_a"], w["host_head"]) as host_ctx:
        inv = invite(
            host_ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.UNIT,
            valid=_window(),
            clock=lambda: MID,
        )
        assert inv.state == InvitationState.PENDING

    # approve_home fails when already pending
    with context(w["tenant_a"], w["home_dean"]) as dean_ctx, pytest.raises(DelegationStateError):
        approve_home(dean_ctx, inv, clock=lambda: MID)

    # accept fails when expired (clock == valid.upper)
    with context(w["tenant_a"], w["guest_home"]) as guest_ctx:
        with pytest.raises(DelegationStateError):
            accept(guest_ctx, inv, clock=lambda: T1)
        # decline succeeds from pending
        declined = decline(guest_ctx, inv, clock=lambda: MID)
        assert declined.state == InvitationState.DECLINED
        # cannot accept or decline again
        with pytest.raises(DelegationStateError):
            accept(guest_ctx, declined, clock=lambda: MID)
        with pytest.raises(DelegationStateError):
            decline(guest_ctx, declined, clock=lambda: MID)

    # cannot revoke a declined invitation
    with context(w["tenant_a"], w["host_head"]) as host_ctx, pytest.raises(DelegationStateError):
        revoke(host_ctx, declined, clock=lambda: MID)


# --- Happy paths, D7 isolation, expiry boundaries, sponsor check, dual-side revoke ------------


@pytest.mark.django_db
def test_full_lifecycle_without_and_with_home_approval_and_d7_isolation(
    delegation_world: dict[str, Any],
):
    w = delegation_world
    cache = LocMemCache("deleg-lifecycle", {})
    backend = DefaultPolicyBackend(clock=lambda: MID, cache_backend=cache)

    cs101 = ResourceRef(
        type="course_offering",
        id="101",
        tenant_id=w["tenant_a"].pk,
        unit_id=w["cs"].pk,
        unit_path=w["cs"].path,
    )
    hist101 = ResourceRef(
        type="course_offering",
        id="201",
        tenant_id=w["tenant_a"].pk,
        unit_id=w["history"].pk,
        unit_path=w["history"].path,
    )

    # Require home approval = True
    w["tenant_a"].settings = {"tenant_plane": {"require_home_approval": True}}
    w["tenant_a"].save(update_fields=["settings"])

    with context(w["tenant_a"], w["host_head"]) as host_ctx:
        inv = invite(
            host_ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.RESOURCE,
            resource=cs101,
            valid=_window(),
            clock=lambda: MID,
            cache_backend=cache,
        )
    assert inv.state == InvitationState.AWAITING_HOME_APPROVAL

    with context(w["tenant_a"], w["home_dean"]) as dean_ctx:
        inv = approve_home(dean_ctx, inv, clock=lambda: MID, cache_backend=cache)
    assert inv.state == InvitationState.PENDING
    assert inv.home_approved_by_id == w["home_dean"].pk

    with context(w["tenant_a"], w["guest_home"]) as guest_ctx:
        inv = accept(guest_ctx, inv, clock=lambda: MID, cache_backend=cache)
    assert inv.state == InvitationState.ACCEPTED
    assert inv.sponsored_membership is not None
    assert inv.role_assignment is not None
    assert inv.sponsored_membership.sponsor_id == w["guest_home"].pk
    assert inv.role_assignment.source == AssignmentSource.SPONSORED
    assert inv.role_assignment.membership_id == inv.sponsored_membership.pk

    # D7 isolation BOTH directions:
    # 1. Under home_membership: can read hist101, CANNOT read cs101
    with context(w["tenant_a"], w["guest_home"]) as home_ctx:
        assert backend.evaluate(home_ctx, "deleg_test.course.read", hist101).allowed is True
        assert backend.evaluate(home_ctx, "deleg_test.course.read", cs101).allowed is False

    # 2. Under sponsored_membership: can read/grade cs101, CANNOT read hist101
    with context(w["tenant_a"], inv.sponsored_membership) as sponsored_ctx:
        assert backend.evaluate(sponsored_ctx, "deleg_test.course.read", cs101).allowed is True
        assert backend.evaluate(sponsored_ctx, "deleg_test.grade.write", cs101).allowed is True
        assert backend.evaluate(sponsored_ctx, "deleg_test.course.read", hist101).allowed is False

    # Expiry boundaries (before any expiry task runs):
    with context(w["tenant_a"], inv.sponsored_membership) as sponsored_ctx:
        # Before start -> denied
        b_before = DefaultPolicyBackend(
            clock=lambda: T0 - timedelta(seconds=1), cache_backend=cache
        )
        assert b_before.evaluate(sponsored_ctx, "deleg_test.course.read", cs101).allowed is False
        # Exact start (now == valid_from) -> allowed
        b_start = DefaultPolicyBackend(clock=lambda: T0, cache_backend=cache)
        assert b_start.evaluate(sponsored_ctx, "deleg_test.course.read", cs101).allowed is True
        # Exact end (now == valid_to, exclusive) -> denied
        b_end = DefaultPolicyBackend(clock=lambda: T1, cache_backend=cache)
        assert b_end.evaluate(sponsored_ctx, "deleg_test.course.read", cs101).allowed is False


@pytest.mark.django_db
def test_sponsor_inactive_denies_immediately(delegation_world: dict[str, Any]):
    w = delegation_world
    cache = LocMemCache("deleg-sponsor", {})
    cs101 = ResourceRef(
        type="course_offering",
        id="101",
        tenant_id=w["tenant_a"].pk,
        unit_id=w["cs"].pk,
        unit_path=w["cs"].path,
    )

    with context(w["tenant_a"], w["host_head"]) as host_ctx:
        inv = invite(
            host_ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.RESOURCE,
            resource=cs101,
            valid=_window(),
            clock=lambda: MID,
            cache_backend=cache,
        )
    with context(w["tenant_a"], w["guest_home"]) as guest_ctx:
        inv = accept(guest_ctx, inv, clock=lambda: MID, cache_backend=cache)
    assert inv.sponsored_membership is not None

    backend = DefaultPolicyBackend(clock=lambda: MID, cache_backend=cache)
    with context(w["tenant_a"], inv.sponsored_membership) as sponsored_ctx:
        # Warm cache allow
        assert backend.evaluate(sponsored_ctx, "deleg_test.course.read", cs101).allowed is True

        # Revoke home membership (sponsor)
        w["guest_home"].status = "revoked"
        w["guest_home"].save(update_fields=["status"])
        inv.sponsored_membership.refresh_from_db()

    with context(w["tenant_a"], inv.sponsored_membership) as sponsored_ctx:
        decision = backend.evaluate(sponsored_ctx, "deleg_test.course.read", cs101)
        assert decision.allowed is False
        assert decision.reason == "sponsor_inactive"


@pytest.mark.django_db
@pytest.mark.parametrize("revoker_key", ["host_head", "home_dean"])
def test_dual_side_revoke_post_acceptance_denies_immediately_with_warm_cache(
    delegation_world: dict[str, Any], revoker_key: str
):
    w = delegation_world
    cache = LocMemCache(f"deleg-revoke-{revoker_key}", {})
    cs101 = ResourceRef(
        type="course_offering",
        id="101",
        tenant_id=w["tenant_a"].pk,
        unit_id=w["cs"].pk,
        unit_path=w["cs"].path,
    )

    with context(w["tenant_a"], w["host_head"]) as host_ctx:
        inv = invite(
            host_ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.RESOURCE,
            resource=cs101,
            valid=_window(),
            clock=lambda: MID,
            cache_backend=cache,
        )
    with context(w["tenant_a"], w["guest_home"]) as guest_ctx:
        inv = accept(guest_ctx, inv, clock=lambda: MID, cache_backend=cache)
    assert inv.sponsored_membership is not None

    backend = DefaultPolicyBackend(clock=lambda: MID, cache_backend=cache)
    with context(w["tenant_a"], inv.sponsored_membership) as sponsored_ctx:
        assert backend.evaluate(sponsored_ctx, "deleg_test.course.read", cs101).allowed is True

    # Revoke from either host or home side
    with context(w["tenant_a"], w[revoker_key]) as revoker_ctx:
        revoked = revoke(revoker_ctx, inv, clock=lambda: MID, cache_backend=cache)
        assert revoked.state == InvitationState.REVOKED
        assert revoked.revoked_by_id == w[revoker_key].pk
        assert revoked.revoked_at == MID
        # Idempotent second call succeeds
        revoked_again = revoke(revoker_ctx, revoked, clock=lambda: MID, cache_backend=cache)
        assert revoked_again.state == InvitationState.REVOKED

    # Unauthorized actor still gets denied even on already-revoked invitation
    with context(w["tenant_a"], w["bystander"]) as by_ctx, pytest.raises(DelegationGovernanceError):
        revoke(by_ctx, revoked, clock=lambda: MID, cache_backend=cache)

    # Warm-cache check immediately denies (even with stale in-memory membership object,
    # because role_assignment.revoked_at bumped grants_version!)
    with context(w["tenant_a"], inv.sponsored_membership) as sponsored_ctx:
        decision = backend.evaluate(sponsored_ctx, "deleg_test.course.read", cs101)
        assert decision.allowed is False

    # And membership itself is marked revoked in DB
    with as_owner():
        inv.sponsored_membership.refresh_from_db()
    assert inv.sponsored_membership.status == "revoked"


@pytest.mark.django_db
def test_revoke_pre_acceptance_from_both_sides(delegation_world: dict[str, Any]):
    w = delegation_world
    for revoker_key in ("host_head", "home_dean"):
        with context(w["tenant_a"], w["host_head"]) as host_ctx:
            inv = invite(
                host_ctx,
                home_membership=w["guest_home"],
                host_unit=w["cs"],
                role=w["guest_role"],
                scope_type=ScopeType.UNIT,
                valid=_window(),
                clock=lambda: MID,
            )
        with context(w["tenant_a"], w[revoker_key]) as revoker_ctx:
            revoked = revoke(revoker_ctx, inv, clock=lambda: MID)
        assert revoked.state == InvitationState.REVOKED
        assert revoked.sponsored_membership is None
        assert revoked.role_assignment is None


@pytest.mark.django_db
def test_accept_overlapping_guest_membership_raises_conflict_error(
    delegation_world: dict[str, Any],
):
    w = delegation_world
    cs101 = ResourceRef(
        type="course_offering",
        id="101",
        tenant_id=w["tenant_a"].pk,
        unit_id=w["cs"].pk,
        unit_path=w["cs"].path,
    )
    cs102 = ResourceRef(
        type="course_offering",
        id="102",
        tenant_id=w["tenant_a"].pk,
        unit_id=w["cs"].pk,
        unit_path=w["cs"].path,
    )
    with context(w["tenant_a"], w["host_head"]) as host_ctx:
        inv1 = invite(
            host_ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.RESOURCE,
            resource=cs101,
            valid=_window(),
            clock=lambda: MID,
        )
        inv2 = invite(
            host_ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.RESOURCE,
            resource=cs102,
            valid=_window(),
            clock=lambda: MID,
        )

    with context(w["tenant_a"], w["guest_home"]) as guest_ctx:
        accept(guest_ctx, inv1, clock=lambda: MID)
        with pytest.raises(DelegationConflictError):
            accept(guest_ctx, inv2, clock=lambda: MID)

    with as_owner():
        inv2.refresh_from_db()
    assert inv2.state == InvitationState.PENDING
    assert inv2.sponsored_membership is None
    assert inv2.role_assignment is None


@pytest.mark.django_db
def test_check_via_public_api_after_acceptance(delegation_world: dict[str, Any]):
    w = delegation_world
    cs101 = ResourceRef(
        type="course_offering",
        id="101",
        tenant_id=w["tenant_a"].pk,
        unit_id=w["cs"].pk,
        unit_path=w["cs"].path,
    )
    now = datetime.now(tz=UTC)
    window = _window(now - timedelta(hours=1), now + timedelta(hours=1))

    with context(w["tenant_a"], w["host_head"]) as host_ctx:
        inv = invite(
            host_ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.RESOURCE,
            resource=cs101,
            valid=window,
        )
    with context(w["tenant_a"], w["guest_home"]) as guest_ctx:
        inv = accept(guest_ctx, inv)

    with context(w["tenant_a"], inv.sponsored_membership) as sponsored_ctx:
        assert check(sponsored_ctx, "deleg_test.course.read", cs101).allowed is True


@pytest.mark.django_db
def test_expire_invitations_multi_tenant_and_management_command(
    delegation_world: dict[str, Any],
):
    w = delegation_world
    past_end = MID
    future_end = max(T1, datetime.now(tz=UTC) + timedelta(days=30))

    role_b = Role.objects.create(tenant=w["tenant_b"], name="Tenant B Guest")

    with context(w["tenant_a"]):
        inv_pending_overdue = Invitation.objects.create(
            tenant=w["tenant_a"],
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.UNIT,
            valid=_window(T0, past_end),
            state=InvitationState.PENDING,
            invited_by=w["host_head"],
        )
        inv_awaiting_overdue = Invitation.objects.create(
            tenant=w["tenant_a"],
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.UNIT,
            valid=_window(T0, past_end),
            state=InvitationState.AWAITING_HOME_APPROVAL,
            invited_by=w["host_head"],
        )
        inv_accepted_overdue = Invitation.objects.create(
            tenant=w["tenant_a"],
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.UNIT,
            valid=_window(T0, past_end),
            state=InvitationState.ACCEPTED,
            invited_by=w["host_head"],
        )
        inv_still_active = Invitation.objects.create(
            tenant=w["tenant_a"],
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.UNIT,
            valid=_window(T0, future_end),
            state=InvitationState.PENDING,
            invited_by=w["host_head"],
        )

    with context(w["tenant_b"]):
        inv_tenant_b_overdue = Invitation.objects.create(
            tenant=w["tenant_b"],
            home_membership=w["other_mem"],
            host_unit=w["other_unit"],
            role=role_b,
            scope_type=ScopeType.UNIT,
            valid=_window(T0, past_end),
            state=InvitationState.PENDING,
            invited_by=w["other_mem"],
        )

    count = expire_invitations(now=MID)
    assert count == 3

    checks: tuple[tuple[Any, InvitationState], ...] = (
        (inv_pending_overdue, InvitationState.EXPIRED),
        (inv_awaiting_overdue, InvitationState.EXPIRED),
        (inv_tenant_b_overdue, InvitationState.EXPIRED),
        (inv_accepted_overdue, InvitationState.ACCEPTED),
        (inv_still_active, InvitationState.PENDING),
    )
    for obj, expected in checks:
        with as_owner():
            obj.refresh_from_db()
        assert obj.state == expected

    from tenant_plane.audit.models import ChangeLog

    logged = set(
        ChangeLog.objects.filter(event_type="invitation.expired").values_list(
            "target_id", flat=True
        )
    )
    assert logged == {
        str(inv_pending_overdue.pk),
        str(inv_awaiting_overdue.pk),
        str(inv_tenant_b_overdue.pk),
    }

    # Management command runs cleanly and reports count
    out = StringIO()
    call_command("expire_invitations", stdout=out)
    assert "Expired 0 invitation(s)." in out.getvalue()


@pytest.mark.django_db
def test_accept_rejected_when_inviter_lost_authority(delegation_world: dict[str, Any]):
    w = delegation_world
    cache = LocMemCache("deleg-stale-inviter", {})

    with context(w["tenant_a"], w["host_head"]) as host_ctx:
        inv = invite(
            host_ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.UNIT,
            valid=_window(),
            clock=lambda: MID,
            cache_backend=cache,
        )

    # The inviter's grant is revoked after the invitation was issued.
    with context(w["tenant_a"]):
        RoleAssignment.objects.filter(membership=w["host_head"]).update(revoked_at=MID)
        from tenant_plane.org.services.versions import bump_grants_version

        bump_grants_version(w["tenant_a"])

    with (
        context(w["tenant_a"], w["guest_home"]) as guest_ctx,
        pytest.raises(DelegationGovernanceError),
    ):
        accept(guest_ctx, inv, clock=lambda: MID, cache_backend=cache)
    with as_owner():
        inv.refresh_from_db()
    assert inv.state == InvitationState.PENDING

    # An inactive inviter membership is rejected too.
    with context(w["tenant_a"]):
        RoleAssignment.objects.filter(membership=w["host_head"]).update(revoked_at=None)
        bump_grants_version(w["tenant_a"])
        Membership.objects.filter(pk=w["host_head"].pk).update(status="revoked")
    with (
        context(w["tenant_a"], w["guest_home"]) as guest_ctx,
        pytest.raises(DelegationGovernanceError, match="no longer active"),
    ):
        accept(guest_ctx, inv, clock=lambda: MID, cache_backend=cache)


@pytest.mark.django_db
def test_invite_rejects_disallowed_membership_kind(delegation_world: dict[str, Any]):
    w = delegation_world
    with (
        context(w["tenant_a"], w["host_head"]) as host_ctx,
        pytest.raises(DelegationStateError, match="not allowed"),
    ):
        invite(
            host_ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.UNIT,
            valid=_window(),
            membership_kind="staff",
            clock=lambda: MID,
        )

    from django.test import override_settings

    with (
        override_settings(TENANT_PLANE={"GUEST_MEMBERSHIP_KINDS": ("guest", "visitor")}),
        context(w["tenant_a"], w["host_head"]) as host_ctx,
    ):
        inv = invite(
            host_ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.UNIT,
            valid=_window(),
            membership_kind="visitor",
            clock=lambda: MID,
        )
    assert inv.membership_kind == "visitor"


@pytest.mark.django_db
def test_invitation_valid_is_clamped_to_inviter_authority(delegation_world: dict[str, Any]):
    w = delegation_world
    cache = LocMemCache("deleg-clamp", {})
    ends = MID + timedelta(days=5)
    with context(w["tenant_a"]):
        RoleAssignment.objects.filter(membership=w["host_head"]).update(
            valid=DateTimeTZRange(T0, ends)
        )
        from tenant_plane.org.services.versions import bump_grants_version

        bump_grants_version(w["tenant_a"])

    with context(w["tenant_a"], w["host_head"]) as host_ctx:
        inv = invite(
            host_ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.UNIT,
            valid=_window(),
            clock=lambda: MID,
            cache_backend=cache,
        )
    assert inv.valid.upper == ends

    with context(w["tenant_a"], w["guest_home"]) as guest_ctx:
        accepted = accept(guest_ctx, inv, clock=lambda: MID, cache_backend=cache)
    with as_owner():
        accepted.refresh_from_db()
        assert accepted.role_assignment is not None
        assert accepted.sponsored_membership is not None
        assert accepted.role_assignment.valid.upper == ends
        assert accepted.sponsored_membership.valid.upper == ends


# --- F2: resource-scope invitation authorization ----------------------------------------------


@pytest.mark.django_db
def test_unit_scoped_inviter_cannot_forge_resource_invitation_for_sibling_unit(
    delegation_world: dict[str, Any],
):
    w = delegation_world
    hist101 = ResourceRef(
        type="course_offering",
        id="201",
        tenant_id=w["tenant_a"].pk,
        unit_id=w["history"].pk,
        unit_path=w["history"].path,
    )
    other_res = ResourceRef(
        type="course_offering",
        id="999",
        tenant_id=w["tenant_b"].pk,
        unit_id=w["other_unit"].pk,
        unit_path=w["other_unit"].path,
    )

    with context(w["tenant_a"], w["host_head"]) as host_ctx:
        # Bare (resource_type, resource_id) without resource must NOT borrow host_unit's unit_id.
        with pytest.raises(DelegationGovernanceError):
            invite(
                host_ctx,
                home_membership=w["guest_home"],
                host_unit=w["cs"],
                role=w["guest_role"],
                scope_type=ScopeType.RESOURCE,
                resource_type="course_offering",
                resource_id="201",
                valid=_window(),
                clock=lambda: MID,
            )

        # Sibling unit's resource passed with inviter's own host_unit must be rejected.
        with pytest.raises(DelegationGovernanceError, match="host_unit"):
            invite(
                host_ctx,
                home_membership=w["guest_home"],
                host_unit=w["cs"],
                role=w["guest_role"],
                scope_type=ScopeType.RESOURCE,
                resource=hist101,
                valid=_window(),
                clock=lambda: MID,
            )

        # Sibling unit's resource passed with sibling host_unit must be rejected.
        with pytest.raises(DelegationGovernanceError):
            invite(
                host_ctx,
                home_membership=w["guest_home"],
                host_unit=w["history"],
                role=w["guest_role"],
                scope_type=ScopeType.RESOURCE,
                resource=hist101,
                valid=_window(),
                clock=lambda: MID,
            )

        # Cross-tenant resource must be rejected.
        with pytest.raises(DelegationGovernanceError, match="active tenant"):
            invite(
                host_ctx,
                home_membership=w["guest_home"],
                host_unit=w["cs"],
                role=w["guest_role"],
                scope_type=ScopeType.RESOURCE,
                resource=other_res,
                valid=_window(),
                clock=lambda: MID,
            )


@pytest.mark.django_db
def test_tenant_wide_and_resource_scoped_inviters_can_invite_bare_resource(
    delegation_world: dict[str, Any],
):
    w = delegation_world
    cache = LocMemCache("f2-bare-resource", {})

    with context(w["tenant_a"]):
        tenant_role = Role.objects.create(
            tenant=w["tenant_a"], name="Tenant Inviter", tenant_wide=True
        )
        tenant_role.permissions.add(w["p_invite"], w["p_read"], w["p_grade"])
        tenant_role.max_delegable.add(w["p_read"], w["p_grade"])
        tenant_grant: Any = RoleAssignment.objects.create(
            tenant=w["tenant_a"],
            membership=w["bystander"],
            role=tenant_role,
            scope_type=ScopeType.TENANT,
        )

    # Tenant-wide inviter can invite bare (resource_type, resource_id).
    with context(w["tenant_a"], w["bystander"]) as inv_ctx:
        inv_tenant = invite(
            inv_ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.RESOURCE,
            resource_type="course_offering",
            resource_id="301",
            valid=_window(),
            clock=lambda: MID,
            cache_backend=cache,
        )
    assert inv_tenant.resource_unit_id is None

    with context(w["tenant_a"], w["guest_home"]) as guest_ctx:
        accepted = accept(guest_ctx, inv_tenant, clock=lambda: MID, cache_backend=cache)
    assert accepted.state == InvitationState.ACCEPTED

    # Direct RESOURCE-scoped inviter can invite that exact bare resource.
    with context(w["tenant_a"]):
        res_role = Role.objects.create(tenant=w["tenant_a"], name="Resource Inviter")
        res_role.permissions.add(w["p_invite"], w["p_read"], w["p_grade"])
        res_role.max_delegable.add(w["p_read"], w["p_grade"])
        RoleAssignment.objects.create(
            tenant=w["tenant_a"],
            membership=w["bystander"],
            role=res_role,
            scope_type=ScopeType.RESOURCE,
            resource_type="course_offering",
            resource_id="302",
        )
        # Demote bystander from tenant-wide to only resource 302.
        tenant_grant.revoked_at = MID
        tenant_grant.save(update_fields=["revoked_at"])

    with context(w["tenant_a"], w["bystander"]) as inv_ctx:
        inv_res = invite(
            inv_ctx,
            home_membership=w["guest_home"],
            host_unit=w["math"],
            role=w["guest_role"],
            scope_type=ScopeType.RESOURCE,
            resource_type="course_offering",
            resource_id="302",
            valid=_window(),
            clock=lambda: MID,
            cache_backend=cache,
        )
    with context(w["tenant_a"], w["guest_home"]) as guest_ctx:
        accepted_res = accept(guest_ctx, inv_res, clock=lambda: MID, cache_backend=cache)
    assert accepted_res.state == InvitationState.ACCEPTED

    # If a tenant-wide inviter creates a bare invitation and is then demoted to unit-scoped
    # before accept(), revalidation must reject acceptance.
    with context(w["tenant_a"]):
        tenant_grant.revoked_at = None
        tenant_grant.save(update_fields=["revoked_at"])
    with context(w["tenant_a"], w["bystander"]) as inv_ctx:
        inv_demoted = invite(
            inv_ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.RESOURCE,
            resource_type="course_offering",
            resource_id="303",
            valid=_window(),
            clock=lambda: MID,
            cache_backend=cache,
        )
    with context(w["tenant_a"]):
        tenant_grant.revoked_at = MID
        tenant_grant.save(update_fields=["revoked_at"])
        unit_role = Role.objects.create(tenant=w["tenant_a"], name="Unit Only Inviter")
        unit_role.permissions.add(w["p_invite"], w["p_read"], w["p_grade"])
        unit_role.max_delegable.add(w["p_read"], w["p_grade"])
        RoleAssignment.objects.create(
            tenant=w["tenant_a"],
            membership=w["bystander"],
            role=unit_role,
            scope_type=ScopeType.UNIT,
            unit=w["cs"],
        )
    with (
        context(w["tenant_a"], w["guest_home"]) as guest_ctx,
        pytest.raises(DelegationGovernanceError),
    ):
        accept(guest_ctx, inv_demoted, clock=lambda: MID, cache_backend=cache)
