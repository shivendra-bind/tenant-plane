"""Audit ChangeLog tests for delegation lifecycle signals."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange
from django.test import override_settings

from tenant_plane.api import (
    ResourceRef,
    accept,
    approve_home,
    context,
    decline,
    invite,
    revoke,
)
from tenant_plane.audit.models import ChangeLog
from tenant_plane.authz.models import Permission, Role, RoleAssignment, ScopeType
from tenant_plane.delegation.services.invitations import (
    INVITE_PERMISSION,
    RELEASE_PERMISSION,
    REVOKE_PERMISSION,
)
from tenant_plane.org.models import Membership
from tenant_plane.org.services.units import create_unit

T0 = datetime(2026, 9, 1, 0, 0, tzinfo=UTC)
T1 = datetime(2026, 12, 31, 0, 0, tzinfo=UTC)
MID = datetime(2026, 10, 15, 0, 0, tzinfo=UTC)


def _setup_actors(tenants: list[Any], users: list[Any]) -> dict[str, Any]:
    from django.contrib.auth import get_user_model
    from django.contrib.auth.hashers import make_password

    tenant_a, _ = tenants
    alice, bob = users
    carol = get_user_model().objects.create(username="audit_carol", password=make_password("test"))

    host_unit = create_unit(tenant=tenant_a, kind="department", name="CS")
    home_unit = create_unit(tenant=tenant_a, kind="department", name="History")

    p_invite, _ = Permission.objects.get_or_create(code=INVITE_PERMISSION)
    p_release, _ = Permission.objects.get_or_create(code=RELEASE_PERMISSION)
    p_revoke, _ = Permission.objects.get_or_create(code=REVOKE_PERMISSION)
    p_read = Permission.objects.create(code="deleg_audit.course.read", delegable=True)

    host_role = Role.objects.create(tenant=tenant_a, name="Audit Host")
    host_role.permissions.add(p_invite, p_revoke, p_read)
    host_role.max_delegable.add(p_read)

    dean_role = Role.objects.create(tenant=tenant_a, name="Audit Dean")
    dean_role.permissions.add(p_release, p_revoke)

    guest_role = Role.objects.create(tenant=tenant_a, name="Audit Guest")
    guest_role.permissions.add(p_read)

    with context(tenant_a):
        host_mem = Membership.objects.create(
            user=alice, tenant=tenant_a, unit=host_unit, kind="faculty", status="active"
        )
        guest_mem = Membership.objects.create(
            user=bob, tenant=tenant_a, unit=home_unit, kind="faculty", status="active"
        )
        dean_mem = Membership.objects.create(
            user=carol, tenant=tenant_a, unit=home_unit, kind="faculty", status="active"
        )
        RoleAssignment.objects.create(
            tenant=tenant_a,
            membership=host_mem,
            role=host_role,
            scope_type=ScopeType.UNIT,
            unit=host_unit,
        )
        RoleAssignment.objects.create(
            tenant=tenant_a,
            membership=dean_mem,
            role=dean_role,
            scope_type=ScopeType.UNIT,
            unit=home_unit,
        )

    return {
        "tenant": tenant_a,
        "host_unit": host_unit,
        "home_unit": home_unit,
        "host_mem": host_mem,
        "guest_mem": guest_mem,
        "dean_mem": dean_mem,
        "guest_role": guest_role,
    }


@pytest.mark.django_db
def test_delegation_lifecycle_signals_create_change_logs(tenants, users):
    w = _setup_actors(tenants, users)
    tenant = w["tenant"]
    tenant.settings = {"tenant_plane": {"require_home_approval": True}}
    tenant.save(update_fields=["settings"])

    # 1. invite -> invitation.created
    with context(tenant, w["host_mem"]) as host_ctx:
        inv = invite(
            host_ctx,
            home_membership=w["guest_mem"],
            host_unit=w["host_unit"],
            role=w["guest_role"],
            scope_type=ScopeType.RESOURCE,
            resource=ResourceRef(
                type="course_offering",
                id="101",
                tenant_id=tenant.pk,
                unit_id=w["host_unit"].pk,
                unit_path=w["host_unit"].path,
            ),
            valid=DateTimeTZRange(T0, T1),
            clock=lambda: MID,
        )
    created_log = ChangeLog.objects.filter(
        event_type="invitation.created",
        target_type="invitation",
        target_id=str(inv.pk),
    ).first()
    assert created_log is not None
    assert created_log.tenant_id == str(tenant.pk)
    assert created_log.actor_membership_id == str(w["host_mem"].pk)
    assert created_log.payload["state"] == "awaiting_home_approval"
    assert created_log.payload["host_unit_id"] == str(w["host_unit"].pk)

    # 2. approve_home -> invitation.home_approved
    with context(tenant, w["dean_mem"]) as dean_ctx:
        inv = approve_home(dean_ctx, inv, clock=lambda: MID)
    approved_log = ChangeLog.objects.filter(
        event_type="invitation.home_approved",
        target_type="invitation",
        target_id=str(inv.pk),
    ).first()
    assert approved_log is not None
    assert approved_log.actor_membership_id == str(w["dean_mem"].pk)
    assert approved_log.payload["state"] == "pending"

    # 3. accept -> invitation.accepted + assignment.granted
    with context(tenant, w["guest_mem"]) as guest_ctx:
        inv = accept(guest_ctx, inv, clock=lambda: MID)
    accepted_log = ChangeLog.objects.filter(
        event_type="invitation.accepted",
        target_type="invitation",
        target_id=str(inv.pk),
    ).first()
    assert accepted_log is not None
    assert accepted_log.actor_membership_id == str(w["guest_mem"].pk)
    assert accepted_log.payload["sponsored_membership_id"] == str(inv.sponsored_membership_id)
    assert accepted_log.payload["role_assignment_id"] == str(inv.role_assignment_id)

    assert ChangeLog.objects.filter(
        event_type="assignment.granted",
        target_type="role_assignment",
        target_id=str(inv.role_assignment_id),
    ).exists()

    # 4. revoke -> invitation.revoked + assignment.revoked
    with context(tenant, w["dean_mem"]) as dean_ctx:
        inv = revoke(dean_ctx, inv, clock=lambda: MID)
    revoked_log = ChangeLog.objects.filter(
        event_type="invitation.revoked",
        target_type="invitation",
        target_id=str(inv.pk),
    ).first()
    assert revoked_log is not None
    assert revoked_log.actor_membership_id == str(w["dean_mem"].pk)
    assert revoked_log.payload["revoked_at"] is not None

    assert ChangeLog.objects.filter(
        event_type="assignment.revoked",
        target_type="role_assignment",
        target_id=str(inv.role_assignment_id),
    ).exists()

    # 5. decline -> invitation.declined
    with context(tenant, w["host_mem"]) as host_ctx:
        inv2 = invite(
            host_ctx,
            home_membership=w["guest_mem"],
            host_unit=w["host_unit"],
            role=w["guest_role"],
            scope_type=ScopeType.UNIT,
            valid=DateTimeTZRange(T0, T1),
            clock=lambda: MID,
        )
    with context(tenant, w["guest_mem"]) as guest_ctx:
        decline(guest_ctx, inv2, clock=lambda: MID)
    declined_log = ChangeLog.objects.filter(
        event_type="invitation.declined",
        target_type="invitation",
        target_id=str(inv2.pk),
    ).first()
    assert declined_log is not None
    assert declined_log.actor_membership_id == str(w["guest_mem"].pk)
    assert declined_log.payload["state"] == "declined"


@pytest.mark.django_db
@override_settings(TENANT_PLANE={"AUDIT_ENABLED": False})
def test_audit_disabled_suppresses_delegation_change_logs(tenants, users):
    w = _setup_actors(tenants, users)
    before = ChangeLog.objects.count()
    with context(w["tenant"], w["host_mem"]) as host_ctx:
        inv = invite(
            host_ctx,
            home_membership=w["guest_mem"],
            host_unit=w["host_unit"],
            role=w["guest_role"],
            scope_type=ScopeType.UNIT,
            valid=DateTimeTZRange(T0, T1),
            clock=lambda: MID,
        )
    with context(w["tenant"], w["guest_mem"]) as guest_ctx:
        decline(guest_ctx, inv, clock=lambda: MID)
    assert ChangeLog.objects.count() == before
