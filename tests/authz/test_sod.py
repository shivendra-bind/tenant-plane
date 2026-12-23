from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange

from tenant_plane.api import (
    GrantGovernanceError,
    PermissionConflict,
    PermissionConflictSpec,
    PermissionSpec,
    SeparationOfDutiesError,
    SoDScopeMode,
    accept,
    context,
    create_sod_rule,
    current_context,
    delete_sod_rule,
    grant_role,
    invite,
)
from tenant_plane.audit.models import ChangeLog
from tenant_plane.authz.models import Group, Permission, Role, RoleAssignment, ScopeType
from tenant_plane.authz.registry import PermissionRegistry, sync_permissions
from tenant_plane.org.models import Membership
from tenant_plane.org.services.units import create_unit
from tenant_plane.org.services.versions import bump_grants_version


def _make_role(tenant: Any, name: str, perms: Any, *, tenant_wide: bool = False) -> Role:
    role = Role.objects.create(tenant=tenant, name=name, tenant_wide=tenant_wide)
    role.permissions.add(*perms)
    role.max_delegable.add(*perms)
    return role


def _setup_sod_world(tenants: Any, units: Any, users: Any) -> dict[str, Any]:
    tenant_a, tenant_b = tenants
    unit_a, unit_b = units
    user_a, user_b = users

    assign_perm, _ = Permission.objects.get_or_create(
        code="tenant_plane.assignment.create", defaults={"delegable": True, "sensitive": True}
    )
    invite_perm, _ = Permission.objects.get_or_create(
        code="tenant_plane.delegation.invite", defaults={"delegable": True, "sensitive": True}
    )
    sod_manage_perm, _ = Permission.objects.get_or_create(
        code="tenant_plane.sod.manage", defaults={"delegable": False, "sensitive": True}
    )
    req_perm, _ = Permission.objects.get_or_create(
        code="fin.invoice.request", defaults={"delegable": True}
    )
    app_perm, _ = Permission.objects.get_or_create(
        code="fin.invoice.approve", defaults={"delegable": True}
    )
    read_perm, _ = Permission.objects.get_or_create(
        code="fin.invoice.read", defaults={"delegable": True}
    )

    with context(tenant_a):
        admin_m = Membership.objects.create(user=user_a, unit=unit_a, kind="admin")
        target_m = Membership.objects.create(user=user_b, unit=unit_a, kind="staff")
        admin_role = _make_role(
            tenant_a,
            "AdminA",
            (assign_perm, invite_perm, sod_manage_perm, req_perm, app_perm, read_perm),
            tenant_wide=True,
        )
        RoleAssignment.objects.create(
            membership=admin_m,
            role=admin_role,
            scope_type=ScopeType.TENANT,
        )
        requester_role = _make_role(tenant_a, "Requester", (req_perm,), tenant_wide=True)
        approver_role = _make_role(tenant_a, "Approver", (app_perm,), tenant_wide=True)
        both_role = _make_role(tenant_a, "Both", (req_perm, app_perm), tenant_wide=True)
        reader_role = _make_role(tenant_a, "Reader", (read_perm,), tenant_wide=True)
        bump_grants_version(tenant_a)

    return {
        "tenant_a": tenant_a,
        "tenant_b": tenant_b,
        "unit_a": unit_a,
        "unit_b": unit_b,
        "user_a": user_a,
        "user_b": user_b,
        "admin_m": admin_m,
        "target_m": target_m,
        "req_perm": req_perm,
        "app_perm": app_perm,
        "read_perm": read_perm,
        "assign_perm": assign_perm,
        "sod_manage_perm": sod_manage_perm,
        "requester_role": requester_role,
        "approver_role": approver_role,
        "both_role": both_role,
        "reader_role": reader_role,
    }


@pytest.mark.django_db
def test_sod_model_validation_and_canonical_order(tenants):
    tenant_a, _ = tenants
    perm_1 = Permission.objects.create(code="sodm.a.read")
    perm_2 = Permission.objects.create(code="sodm.b.write")

    with pytest.raises(ValidationError):
        PermissionConflict.objects.create(tenant=tenant_a, permission_a=perm_1, permission_b=perm_1)

    # Save with reversed PKs -> canonicalized so permission_a_id < permission_b_id
    low, high = (perm_1, perm_2) if perm_1.pk < perm_2.pk else (perm_2, perm_1)
    rule = PermissionConflict.objects.create(tenant=tenant_a, permission_a=high, permission_b=low)
    assert rule.permission_a_id == low.pk
    assert rule.permission_b_id == high.pk

    # Duplicate canonical pair rejected by unique constraint
    with pytest.raises(IntegrityError), transaction.atomic():
        PermissionConflict.objects.create(tenant=tenant_a, permission_a=low, permission_b=high)

    # DB constraint enforces canonical ordering even when save() is bypassed (e.g. bulk_create)
    with pytest.raises(IntegrityError), transaction.atomic():
        PermissionConflict.objects.bulk_create(
            [PermissionConflict(tenant=tenant_a, permission_a=high, permission_b=low)]
        )


@pytest.mark.django_db
def test_sod_registry_validation_and_sync_permissions(tenants):
    reg = PermissionRegistry()
    reg.register(
        namespace="pay",
        permissions=(
            PermissionSpec("pay.order.create"),
            PermissionSpec("pay.order.approve"),
        ),
        conflicts=(
            PermissionConflictSpec(
                permission_a="pay.order.approve",
                permission_b="pay.order.create",
                scope_mode="membership",
                reason="Maker-checker separation",
            ),
        ),
    )
    assert len(reg.get_conflicts()) == 1

    # Duplicate conflict (even reversed) rejected
    with pytest.raises(ValueError, match="Duplicate permission conflict"):
        reg.register(
            namespace="pay2",
            permissions=(PermissionSpec("pay2.x.y"),),
            conflicts=(PermissionConflictSpec("pay.order.create", "pay.order.approve"),),
        )

    # Unknown permission / self-pair / bad scope_mode rejected
    with pytest.raises(ValueError, match="unknown permission"):
        reg.register(
            namespace="bad1",
            permissions=(PermissionSpec("bad1.a.b"),),
            conflicts=(PermissionConflictSpec("bad1.a.b", "bad1.missing.c"),),
        )
    with pytest.raises(ValueError, match="with itself"):
        reg.register(
            namespace="bad2",
            permissions=(PermissionSpec("bad2.a.b"),),
            conflicts=(PermissionConflictSpec("bad2.a.b", "bad2.a.b"),),
        )
    with pytest.raises(ValueError, match="Invalid SoD scope_mode"):
        reg.register(
            namespace="bad3",
            permissions=(PermissionSpec("bad3.a.b"), PermissionSpec("bad3.c.d")),
            conflicts=(PermissionConflictSpec("bad3.a.b", "bad3.c.d", scope_mode="bogus"),),
        )

    sync_permissions(reg)
    row = PermissionConflict.objects.get(tenant=None)
    assert row.scope_mode == SoDScopeMode.MEMBERSHIP
    assert row.reason == "Maker-checker separation"
    assert row.permission_a_id < row.permission_b_id

    # unregister cleans up conflicts, and re-sync removes stale system rules while keeping tenant rules
    tenant_rule_perm_a = Permission.objects.create(code="keep.a.read")
    tenant_rule_perm_b = Permission.objects.create(code="keep.b.write")
    tenant_rule = PermissionConflict.objects.create(
        tenant=tenants[0],
        permission_a=tenant_rule_perm_a,
        permission_b=tenant_rule_perm_b,
    )
    reg.unregister("pay")
    assert reg.get_conflicts() == ()
    sync_permissions(reg)
    assert not PermissionConflict.objects.filter(tenant=None).exists()
    assert PermissionConflict.objects.filter(pk=tenant_rule.pk).exists()


@pytest.mark.django_db
def test_sod_governance_audit_and_system_rule_protection(tenants, units, users):
    w = _setup_sod_world(tenants, units, users)
    sys_rule = PermissionConflict.objects.create(
        tenant=None,
        permission_a=w["req_perm"],
        permission_b=w["read_perm"],
        scope_mode=SoDScopeMode.MEMBERSHIP,
    )

    # Actor without sod.manage cannot create or delete rules
    with context(w["tenant_a"], w["target_m"]):
        with pytest.raises(GrantGovernanceError, match="sod.manage"):
            create_sod_rule(
                current_context(),
                permission_a="fin.invoice.request",
                permission_b="fin.invoice.approve",
            )
        with pytest.raises(GrantGovernanceError, match="sod.manage"):
            delete_sod_rule(current_context(), sys_rule)

    # Admin with sod.manage can create & delete tenant rule, audited in ChangeLog
    with context(w["tenant_a"], w["admin_m"]):
        with pytest.raises(GrantGovernanceError, match="system"):
            delete_sod_rule(current_context(), sys_rule)
        with pytest.raises(GrantGovernanceError, match="itself"):
            create_sod_rule(
                current_context(),
                permission_a="fin.invoice.request",
                permission_b="fin.invoice.request",
            )
        with pytest.raises(GrantGovernanceError, match="Unknown permission"):
            create_sod_rule(
                current_context(),
                permission_a="fin.invoice.request",
                permission_b="fin.invoice.nope",
            )

        rule = create_sod_rule(
            current_context(),
            permission_a="fin.invoice.approve",
            permission_b="fin.invoice.request",
            scope_mode=SoDScopeMode.OVERLAPPING_SCOPE,
            reason="Dual control",
        )
        assert rule.tenant_id == w["tenant_a"].pk
        assert ChangeLog.objects.filter(
            event_type="sod.rule_created",
            target_id=str(rule.pk),
            tenant_id=str(w["tenant_a"].pk),
        ).exists()

        delete_sod_rule(current_context(), rule)
        assert not PermissionConflict.objects.filter(pk=rule.pk).exists()
        assert ChangeLog.objects.filter(
            event_type="sod.rule_deleted",
            target_id=str(rule.pk),
            tenant_id=str(w["tenant_a"].pk),
        ).exists()

        # Deleting an already-deleted rule raises GrantGovernanceError (not DoesNotExist)
        with pytest.raises(GrantGovernanceError, match="does not exist"):
            delete_sod_rule(current_context(), rule)

        # Duplicating a system rule raises GrantGovernanceError
        with pytest.raises(GrantGovernanceError, match="system"):
            create_sod_rule(
                current_context(),
                permission_a="fin.invoice.request",
                permission_b="fin.invoice.read",
            )

        # Duplicating an existing tenant rule raises GrantGovernanceError
        create_sod_rule(
            current_context(),
            permission_a="fin.invoice.approve",
            permission_b="fin.invoice.read",
        )
        with pytest.raises(GrantGovernanceError, match="already exists"):
            create_sod_rule(
                current_context(),
                permission_a="fin.invoice.read",
                permission_b="fin.invoice.approve",
            )


@pytest.mark.django_db
def test_sod_self_conflict_and_overlapping_scopes(tenants, units, users):
    w = _setup_sod_world(tenants, units, users)
    child_a1 = create_unit(tenant=w["tenant_a"], kind="dept", name="A1", parent=w["unit_a"])
    child_a2 = create_unit(tenant=w["tenant_a"], kind="dept", name="A2", parent=w["unit_a"])

    with context(w["tenant_a"], w["admin_m"]):
        create_sod_rule(
            current_context(),
            permission_a="fin.invoice.request",
            permission_b="fin.invoice.approve",
            scope_mode=SoDScopeMode.OVERLAPPING_SCOPE,
        )

        # Self-conflicting role rejected even on empty group
        empty_group = cast(Group, Group.objects.create(tenant=w["tenant_a"], name="Empty"))
        with pytest.raises(SeparationOfDutiesError) as exc_info:
            grant_role(
                current_context(),
                role=w["both_role"],
                scope_type=ScopeType.UNIT,
                unit=child_a1,
                subject_group=empty_group,
            )
        assert exc_info.value.scope_mode == SoDScopeMode.OVERLAPPING_SCOPE

        # Grant requester on child_a1 (exact)
        grant_role(
            current_context(),
            role=w["requester_role"],
            scope_type=ScopeType.UNIT,
            unit=child_a1,
            subject_membership=w["target_m"],
        )

        # Same unit -> blocked
        with pytest.raises(SeparationOfDutiesError):
            grant_role(
                current_context(),
                role=w["approver_role"],
                scope_type=ScopeType.UNIT,
                unit=child_a1,
                subject_membership=w["target_m"],
            )

        # Parent with include_descendants -> overlaps child_a1 -> blocked
        with pytest.raises(SeparationOfDutiesError):
            grant_role(
                current_context(),
                role=w["approver_role"],
                scope_type=ScopeType.UNIT,
                unit=w["unit_a"],
                include_descendants=True,
                subject_membership=w["target_m"],
            )

        # Tenant-wide -> overlaps everything -> blocked
        with pytest.raises(SeparationOfDutiesError):
            grant_role(
                current_context(),
                role=w["approver_role"],
                scope_type=ScopeType.TENANT,
                subject_membership=w["target_m"],
            )

        # Sibling unit child_a2 -> allowed under overlapping_scope
        grant_role(
            current_context(),
            role=w["approver_role"],
            scope_type=ScopeType.UNIT,
            unit=child_a2,
            subject_membership=w["target_m"],
        )

        # UNIT vs RESOURCE overlap cannot be determined structurally -> fails closed
        with pytest.raises(SeparationOfDutiesError):
            grant_role(
                current_context(),
                role=w["approver_role"],
                scope_type=ScopeType.RESOURCE,
                resource_type="invoice",
                resource_id="inv-99",
                subject_membership=w["target_m"],
            )


@pytest.mark.django_db
def test_sod_sponsored_access_cannot_sidestep_default_modes(tenants, units, users):
    w = _setup_sod_world(tenants, units, users)
    child_a1 = create_unit(tenant=w["tenant_a"], kind="dept", name="A1", parent=w["unit_a"])
    child_a2 = create_unit(tenant=w["tenant_a"], kind="dept", name="A2", parent=w["unit_a"])
    now = datetime(2026, 2, 1, tzinfo=UTC)
    window = DateTimeTZRange(now - timedelta(days=1), now + timedelta(days=30))
    clock = lambda: now

    with context(w["tenant_a"], w["admin_m"]):
        overlap_rule = create_sod_rule(
            current_context(),
            permission_a="fin.invoice.request",
            permission_b="fin.invoice.approve",
            scope_mode=SoDScopeMode.OVERLAPPING_SCOPE,
            clock=clock,
        )
        grant_role(
            current_context(),
            role=w["requester_role"],
            scope_type=ScopeType.UNIT,
            unit=child_a1,
            valid=window,
            subject_membership=w["target_m"],
            clock=clock,
        )

        # Same unit under overlapping_scope -> blocked at invite() via sponsor chain
        with pytest.raises(SeparationOfDutiesError):
            invite(
                current_context(),
                home_membership=w["target_m"],
                host_unit=child_a1,
                role=w["approver_role"],
                scope_type=ScopeType.UNIT,
                valid=window,
                clock=clock,
            )

        # Sibling unit under overlapping_scope -> allowed
        inv_sibling = invite(
            current_context(),
            home_membership=w["target_m"],
            host_unit=child_a2,
            role=w["approver_role"],
            scope_type=ScopeType.UNIT,
            valid=window,
            clock=clock,
        )

        # Upgrade rule to membership mode before accept() -> blocked at accept() via sponsor chain
        delete_sod_rule(current_context(), overlap_rule, clock=clock)
        create_sod_rule(
            current_context(),
            permission_a="fin.invoice.request",
            permission_b="fin.invoice.approve",
            scope_mode=SoDScopeMode.MEMBERSHIP,
            clock=clock,
        )

    with context(w["tenant_a"], w["target_m"]):
        with pytest.raises(SeparationOfDutiesError):
            accept(current_context(), inv_sibling, clock=clock)
        assert not Membership.objects.filter(sponsor=w["target_m"]).exists()


@pytest.mark.django_db
def test_sod_resource_overlap_and_time_windows(tenants, units, users):
    w = _setup_sod_world(tenants, units, users)
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    t1 = t0 + timedelta(days=30)
    t2 = t0 + timedelta(days=60)
    t3 = t0 + timedelta(days=90)
    clock = lambda: t0

    with context(w["tenant_a"], w["admin_m"]):
        create_sod_rule(
            current_context(),
            permission_a="fin.invoice.request",
            permission_b="fin.invoice.approve",
            scope_mode=SoDScopeMode.OVERLAPPING_SCOPE,
            clock=clock,
        )

        # Term 1: [t0, t1)
        a1 = grant_role(
            current_context(),
            role=w["requester_role"],
            scope_type=ScopeType.RESOURCE,
            resource_type="invoice",
            resource_id="inv-1",
            valid=DateTimeTZRange(t0, t1),
            subject_membership=w["target_m"],
            clock=clock,
        )

        # Overlapping window on same resource -> blocked
        with pytest.raises(SeparationOfDutiesError):
            grant_role(
                current_context(),
                role=w["approver_role"],
                scope_type=ScopeType.RESOURCE,
                resource_type="invoice",
                resource_id="inv-1",
                valid=DateTimeTZRange(t0 + timedelta(days=10), t2),
                subject_membership=w["target_m"],
                clock=clock,
            )

        # Different resource -> allowed
        grant_role(
            current_context(),
            role=w["approver_role"],
            scope_type=ScopeType.RESOURCE,
            resource_type="invoice",
            resource_id="inv-2",
            valid=DateTimeTZRange(t0, t1),
            subject_membership=w["target_m"],
            clock=clock,
        )

        # Non-overlapping window [t1, t2) on same resource -> allowed
        grant_role(
            current_context(),
            role=w["approver_role"],
            scope_type=ScopeType.RESOURCE,
            resource_type="invoice",
            resource_id="inv-1",
            valid=DateTimeTZRange(t1, t2),
            subject_membership=w["target_m"],
            clock=clock,
        )

        # Revoked assignment no longer blocks
        a1.revoked_at = t0
        a1.save(update_fields=["revoked_at"])
        bump_grants_version(w["tenant_a"])
        grant_role(
            current_context(),
            role=w["approver_role"],
            scope_type=ScopeType.RESOURCE,
            resource_type="invoice",
            resource_id="inv-1",
            valid=DateTimeTZRange(t0, t3),
            subject_membership=w["target_m"],
            clock=clock,
        )


@pytest.mark.django_db
def test_sod_membership_mode_and_group_grant(tenants, units, users):
    w = _setup_sod_world(tenants, units, users)
    child_a1 = create_unit(tenant=w["tenant_a"], kind="dept", name="A1", parent=w["unit_a"])
    child_a2 = create_unit(tenant=w["tenant_a"], kind="dept", name="A2", parent=w["unit_a"])

    with context(w["tenant_a"], w["admin_m"]):
        create_sod_rule(
            current_context(),
            permission_a="fin.invoice.request",
            permission_b="fin.invoice.approve",
            scope_mode=SoDScopeMode.MEMBERSHIP,
        )

        group = cast(Group, Group.objects.create(tenant=w["tenant_a"], name="Requesters"))
        group.memberships.add(w["target_m"])

        # Grant requester via group on child_a1
        grant_role(
            current_context(),
            role=w["requester_role"],
            scope_type=ScopeType.UNIT,
            unit=child_a1,
            subject_group=group,
        )

        # Even on sibling unit child_a2, membership mode blocks it
        with pytest.raises(SeparationOfDutiesError) as exc_info:
            grant_role(
                current_context(),
                role=w["approver_role"],
                scope_type=ScopeType.UNIT,
                unit=child_a2,
                subject_membership=w["target_m"],
            )
        assert exc_info.value.scope_mode == SoDScopeMode.MEMBERSHIP

        # Granting approver to a group containing target_m also blocked
        group2 = cast(Group, Group.objects.create(tenant=w["tenant_a"], name="Approvers"))
        group2.memberships.add(w["target_m"])
        with pytest.raises(SeparationOfDutiesError):
            grant_role(
                current_context(),
                role=w["approver_role"],
                scope_type=ScopeType.UNIT,
                unit=child_a2,
                subject_group=group2,
            )


@pytest.mark.django_db
def test_sod_tenant_user_mode_and_delegation(tenants, units, users):
    w = _setup_sod_world(tenants, units, users)
    child_a1 = create_unit(tenant=w["tenant_a"], kind="dept", name="A1", parent=w["unit_a"])
    now = datetime(2026, 2, 1, tzinfo=UTC)
    window = DateTimeTZRange(now - timedelta(days=1), now + timedelta(days=30))
    clock = lambda: now

    with context(w["tenant_a"]):
        second_m = Membership.objects.create(user=w["user_b"], unit=child_a1, kind="contractor")

    with context(w["tenant_a"], w["admin_m"]):
        create_sod_rule(
            current_context(),
            permission_a="fin.invoice.request",
            permission_b="fin.invoice.approve",
            scope_mode=SoDScopeMode.TENANT_USER,
            clock=clock,
        )

        # Self-conflicting role rejected at invite()
        with pytest.raises(SeparationOfDutiesError):
            invite(
                current_context(),
                home_membership=w["target_m"],
                host_unit=child_a1,
                role=w["both_role"],
                scope_type=ScopeType.UNIT,
                valid=window,
                clock=clock,
            )

        # Grant requester to target_m
        grant_role(
            current_context(),
            role=w["requester_role"],
            scope_type=ScopeType.UNIT,
            unit=w["unit_a"],
            valid=window,
            subject_membership=w["target_m"],
            clock=clock,
        )

        # Second membership of same user in same tenant blocked
        with pytest.raises(SeparationOfDutiesError) as exc_info:
            grant_role(
                current_context(),
                role=w["approver_role"],
                scope_type=ScopeType.UNIT,
                unit=child_a1,
                valid=window,
                subject_membership=second_m,
                clock=clock,
            )
        assert exc_info.value.scope_mode == SoDScopeMode.TENANT_USER

        # Delegation invite() blocked for tenant_user conflict against home_membership
        with pytest.raises(SeparationOfDutiesError):
            invite(
                current_context(),
                home_membership=w["target_m"],
                host_unit=child_a1,
                role=w["approver_role"],
                scope_type=ScopeType.UNIT,
                valid=window,
                clock=clock,
            )

        # Invite reader first (no conflict), then add SoD rule before accept()
        inv = invite(
            current_context(),
            home_membership=w["target_m"],
            host_unit=child_a1,
            role=w["reader_role"],
            scope_type=ScopeType.UNIT,
            valid=window,
            clock=clock,
        )
        create_sod_rule(
            current_context(),
            permission_a="fin.invoice.request",
            permission_b="fin.invoice.read",
            scope_mode=SoDScopeMode.TENANT_USER,
            clock=clock,
        )

    with context(w["tenant_a"], w["target_m"]):
        with pytest.raises(SeparationOfDutiesError):
            accept(current_context(), inv, clock=clock)
        # Atomic rollback: no sponsored membership left behind
        assert not Membership.objects.filter(sponsor=w["target_m"]).exists()


@pytest.mark.django_db
def test_sod_tenant_rule_isolation(tenants, units, users):
    w = _setup_sod_world(tenants, units, users)

    with context(w["tenant_a"], w["admin_m"]):
        rule_a = create_sod_rule(
            current_context(),
            permission_a="fin.invoice.request",
            permission_b="fin.invoice.approve",
            scope_mode=SoDScopeMode.MEMBERSHIP,
        )

    # Tenant B has no SoD rule -> can hold both permissions
    with context(w["tenant_b"]):
        admin_b = Membership.objects.create(user=w["user_a"], unit=w["unit_b"], kind="admin")
        target_b = Membership.objects.create(user=w["user_b"], unit=w["unit_b"], kind="staff")
        admin_role_b = _make_role(
            w["tenant_b"],
            "AdminB",
            (w["assign_perm"], w["sod_manage_perm"], w["req_perm"], w["app_perm"]),
            tenant_wide=True,
        )
        RoleAssignment.objects.create(
            membership=admin_b,
            role=admin_role_b,
            scope_type=ScopeType.TENANT,
        )
        req_b = _make_role(w["tenant_b"], "ReqB", (w["req_perm"],), tenant_wide=True)
        app_b = _make_role(w["tenant_b"], "AppB", (w["app_perm"],), tenant_wide=True)
        bump_grants_version(w["tenant_b"])

    with context(w["tenant_b"], admin_b):
        # Cannot delete tenant A's rule from tenant B
        with pytest.raises(GrantGovernanceError, match="another tenant"):
            delete_sod_rule(current_context(), rule_a)

        grant_role(
            current_context(),
            role=req_b,
            scope_type=ScopeType.UNIT,
            unit=w["unit_b"],
            subject_membership=target_b,
        )
        grant_role(
            current_context(),
            role=app_b,
            scope_type=ScopeType.UNIT,
            unit=w["unit_b"],
            subject_membership=target_b,
        )
