from __future__ import annotations

from typing import Any

import pytest
from django.test import override_settings

from tenant_plane.api import (
    PermissionSpec,
    ResourceRef,
    check,
    context,
    grant_role,
    move_unit,
    registry,
    revoke_assignment,
)
from tenant_plane.audit.models import ChangeLog, DecisionLog
from tenant_plane.authz.models import Permission, Role, RoleAssignment, ScopeType
from tenant_plane.authz.services.grants import ASSIGN_PERMISSION, REVOKE_PERMISSION
from tenant_plane.org.models import OrgUnit
from tenant_plane.org.services.units import create_unit
from tenant_plane.org.services.versions import bump_grants_version


@pytest.mark.django_db
def test_decision_made_signal_creates_decision_log_rows(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    mem_a, _ = memberships

    perm = Permission.objects.create(code="audit_sig.doc.read", delegable=True, sensitive=False)
    role = Role.objects.create(tenant=tenant_a, name="Audit Reader")
    role.permissions.add(perm)

    resource = ResourceRef(
        type="doc",
        id="42",
        tenant_id=tenant_a.pk,
        unit_id=unit_a.pk,
        unit_path=unit_a.path,
    )

    # Denial without context
    DecisionLog.objects.count()
    before = DecisionLog.objects.count()
    decision_no_ctx = check(None, "audit_sig.doc.read", resource)
    assert not decision_no_ctx.allowed
    assert DecisionLog.objects.count() == before + 1
    no_ctx_row = DecisionLog.objects.order_by("-id").first()
    assert no_ctx_row is not None
    assert no_ctx_row.tenant_id == ""
    assert no_ctx_row.membership_id == ""
    assert no_ctx_row.permission == "audit_sig.doc.read"
    assert no_ctx_row.allowed is False
    assert no_ctx_row.reason == "no_context"
    assert no_ctx_row.resource_type == "doc"
    assert no_ctx_row.resource_id == "42"

    # Denial with context (no assignment yet)
    with context(tenant_a, mem_a) as ctx:
        decision_denied = check(ctx, "audit_sig.doc.read", resource)
        assert not decision_denied.allowed

        denied_row = DecisionLog.objects.order_by("-id").first()
        assert denied_row is not None
        assert denied_row.tenant_id == str(tenant_a.pk)
        assert denied_row.membership_id == str(mem_a.pk)
        assert denied_row.allowed is False
        assert denied_row.reason == "no_matching_assignment"
        assert denied_row.matched_assignment_id == ""

        # Now grant and check allow
        assignment = RoleAssignment.objects.create(
            tenant=tenant_a,
            membership=mem_a,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )
        bump_grants_version(tenant_a)
        decision_allowed = check(ctx, "audit_sig.doc.read", resource)
        assert decision_allowed.allowed

        allowed_row = DecisionLog.objects.order_by("-id").first()
        assert allowed_row is not None
        assert allowed_row.tenant_id == str(tenant_a.pk)
        assert allowed_row.membership_id == str(mem_a.pk)
        assert allowed_row.allowed is True
        assert allowed_row.reason == "allowed"
        assert allowed_row.matched_assignment_id == str(assignment.pk)


@pytest.mark.django_db
def test_assignment_granted_and_revoked_signals_create_change_logs(tenants, units, users):
    tenant_a, _ = tenants
    unit_a, _ = units
    alice, bob = users

    from tenant_plane.org.models import Membership

    with context(tenant_a):
        granter_mem = Membership.objects.create(
            user=alice, tenant=tenant_a, unit=unit_a, kind="admin", status="active"
        )
        target_mem = Membership.objects.create(
            user=bob, tenant=tenant_a, unit=unit_a, kind="member", status="active"
        )

        p_assign, _ = Permission.objects.get_or_create(
            code=ASSIGN_PERMISSION, defaults={"delegable": True}
        )
        p_revoke, _ = Permission.objects.get_or_create(
            code=REVOKE_PERMISSION, defaults={"delegable": True}
        )
        p_read = Permission.objects.create(code="audit_chg.item.read", delegable=True)

        admin_role = Role.objects.create(tenant=tenant_a, name="Admin", tenant_wide=True)
        admin_role.permissions.add(p_assign, p_revoke, p_read)
        admin_role.max_delegable.add(p_read)
        RoleAssignment.objects.create(
            tenant=tenant_a,
            membership=granter_mem,
            role=admin_role,
            scope_type=ScopeType.TENANT,
        )

        reader_role = Role.objects.create(tenant=tenant_a, name="Reader")
        reader_role.permissions.add(p_read)
        reader_role.max_delegable.add(p_read)

    with context(tenant_a, granter_mem) as ctx:
        assignment = grant_role(
            ctx,
            role=reader_role,
            scope_type=ScopeType.UNIT,
            subject_membership=target_mem,
            unit=unit_a,
        )

        granted_log = ChangeLog.objects.filter(
            event_type="assignment.granted",
            target_id=str(assignment.pk),
        ).first()
        assert granted_log is not None
        assert granted_log.tenant_id == str(tenant_a.pk)
        assert granted_log.actor_membership_id == str(granter_mem.pk)
        assert granted_log.target_type == "role_assignment"
        assert granted_log.payload["role_id"] == str(reader_role.pk)
        assert granted_log.payload["scope_type"] == ScopeType.UNIT

        revoke_assignment(ctx, assignment)

        revoked_log = ChangeLog.objects.filter(
            event_type="assignment.revoked",
            target_id=str(assignment.pk),
        ).first()
        assert revoked_log is not None
        assert revoked_log.tenant_id == str(tenant_a.pk)
        assert revoked_log.actor_membership_id == str(granter_mem.pk)
        assert revoked_log.target_type == "role_assignment"
        assert revoked_log.payload["revoked_at"] is not None


@pytest.mark.django_db
def test_unit_moved_signal_creates_change_log(tenants):
    tenant_a, _ = tenants
    root = create_unit(tenant=tenant_a, kind="institution", name="Root")
    target = create_unit(tenant=tenant_a, kind="department", name="Target")
    child = create_unit(tenant=tenant_a, kind="team", name="Child", parent=root)

    move_unit(child, new_parent=target)

    log = ChangeLog.objects.filter(
        event_type="unit.moved",
        target_id=str(child.pk),
    ).first()
    assert log is not None
    assert log.tenant_id == str(tenant_a.pk)
    assert log.target_type == "org_unit"
    assert log.payload["old_parent_id"] == str(root.pk)
    assert log.payload["new_parent_id"] == str(target.pk)
    child_refreshed = OrgUnit._base_manager.get(pk=child.pk)
    assert log.payload["path"] == str(child_refreshed.path)


@pytest.mark.django_db
@override_settings(TENANT_PLANE={"AUDIT_ENABLED": False})
def test_audit_enabled_false_suppresses_signal_logging(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    mem_a, _ = memberships

    before_decisions = DecisionLog.objects.count()
    before_changes = ChangeLog.objects.count()

    with context(tenant_a, mem_a) as ctx:
        check(ctx, "audit_disabled.doc.read")

    other = create_unit(tenant=tenant_a, kind="department", name="Other")
    move_unit(unit_a, new_parent=other)

    assert DecisionLog.objects.count() == before_decisions
    assert ChangeLog.objects.count() == before_changes


@pytest.mark.django_db
def test_sensitive_permission_flag_is_recorded_on_decision_log(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    mem_a, _ = memberships

    ns = "audit_sens_test"
    if not registry.has_permission(f"{ns}.secret.read"):
        registry.register(
            namespace=ns,
            permissions=[PermissionSpec(code=f"{ns}.secret.read", sensitive=True)],
        )

    perm = Permission.objects.create(code=f"{ns}.secret.read", sensitive=True)
    role = Role.objects.create(tenant=tenant_a, name="Secret Reader")
    role.permissions.add(perm)
    with context(tenant_a, mem_a) as ctx:
        RoleAssignment.objects.create(
            tenant=tenant_a,
            membership=mem_a,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )
        res = ResourceRef(type="secret", id="1", tenant_id=tenant_a.pk, unit_id=unit_a.pk)
        dec = check(ctx, f"{ns}.secret.read", res)
        assert dec.allowed

    row = DecisionLog.objects.filter(permission=f"{ns}.secret.read").order_by("-id").first()
    assert row is not None
    assert row.sensitive is True
    assert row.allowed is True


@pytest.mark.django_db
def test_role_permissions_group_membership_and_membership_status_are_audited(tenants, units, users):
    from tenant_plane.api import (
        Group,
        add_group_member,
        remove_group_member,
    )
    from tenant_plane.authz.services.groups import GROUP_MANAGE_PERMISSION
    from tenant_plane.org.models import Membership

    tenant_a, _ = tenants
    unit_a, _ = units
    alice, bob = users

    p_manage, _ = Permission.objects.get_or_create(code=GROUP_MANAGE_PERMISSION)
    p_read = Permission.objects.create(code="audit_f7.doc.read", delegable=True)
    p_write = Permission.objects.create(code="audit_f7.doc.write", delegable=True)

    with context(tenant_a):
        admin_mem: Any = Membership.objects.create(
            user=alice, tenant=tenant_a, unit=unit_a, kind="admin", status="active"
        )
        member_mem: Any = Membership.objects.create(
            user=bob, tenant=tenant_a, unit=unit_a, kind="member", status="active"
        )
        admin_role = Role.objects.create(tenant=tenant_a, name="F7 Admin", tenant_wide=True)
        admin_role.permissions.add(p_manage)
        RoleAssignment.objects.create(
            tenant=tenant_a, membership=admin_mem, role=admin_role, scope_type=ScopeType.TENANT
        )
        role = Role.objects.create(tenant=tenant_a, name="F7 Role")
        group: Any = Group.objects.create(tenant=tenant_a, name="F7 Group")

    with context(tenant_a, admin_mem) as ctx:
        role.permissions.add(p_read, p_write)
        role.permissions.remove(p_write)
        role.max_delegable.add(p_read)
        role.permissions.clear()

        add_group_member(ctx, group, member_mem)
        remove_group_member(ctx, group, member_mem)
        group.memberships.add(member_mem)

        member_mem.status = "suspended"
        member_mem.save(update_fields=["status"])

    perm_logs = list(
        ChangeLog.objects.filter(
            event_type="role.permissions_changed",
            target_id=str(role.pk),
        ).order_by("id")
    )
    assert [(log.payload["field"], log.payload["action"]) for log in perm_logs] == [
        ("permissions", "add"),
        ("permissions", "remove"),
        ("max_delegable", "add"),
        ("permissions", "clear"),
    ]
    assert perm_logs[0].payload["permission_codes"] == [
        "audit_f7.doc.read",
        "audit_f7.doc.write",
    ]
    assert perm_logs[0].actor_membership_id == str(admin_mem.pk)

    group_logs = list(
        ChangeLog.objects.filter(
            event_type="group.membership_changed",
            target_id=str(group.pk),
        ).order_by("id")
    )
    assert [log.payload["action"] for log in group_logs] == ["add", "remove", "add"]
    assert group_logs[0].payload["membership_ids"] == [str(member_mem.pk)]
    assert group_logs[0].actor_membership_id == str(admin_mem.pk)

    status_log = ChangeLog.objects.get(
        event_type="membership.status_changed",
        target_id=str(member_mem.pk),
    )
    assert status_log.tenant_id == str(tenant_a.pk)
    assert status_log.actor_membership_id == str(admin_mem.pk)
    assert status_log.payload == {"old_status": "active", "new_status": "suspended"}
