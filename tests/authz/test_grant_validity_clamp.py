from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange
from tests.nonowner import as_owner

from tenant_plane.api import context, current_context, grant_role
from tenant_plane.authz.models import Permission, Role, RoleAssignment, ScopeType
from tenant_plane.org.models import Membership
from tenant_plane.org.services.versions import bump_grants_version

NOW = datetime(2026, 6, 1, tzinfo=UTC)


def _setup(tenants: Any, units: Any, users: Any, granter_valid: DateTimeTZRange):
    tenant_a, _ = tenants
    unit_a, _ = units
    user_a, user_b = users
    assign_perm, _ = Permission.objects.get_or_create(code="tenant_plane.assignment.create")
    read_perm, _ = Permission.objects.get_or_create(
        code="clamp.doc.read", defaults={"delegable": True}
    )
    with context(tenant_a):
        granter = Membership.objects.create(user=user_a, unit=unit_a, kind="manager")
        target = Membership.objects.create(user=user_b, unit=unit_a, kind="staff")
        role = Role.objects.create(tenant=tenant_a, name="Reader")
        role.permissions.add(read_perm)
        role.max_delegable.add(read_perm)
        granter_role = Role.objects.create(tenant=tenant_a, name="Mgr")
        granter_role.permissions.add(assign_perm, read_perm)
        granter_role.max_delegable.add(read_perm)
        RoleAssignment.objects.create(
            membership=granter,
            role=granter_role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            valid=granter_valid,
        )
        bump_grants_version(tenant_a)
    return tenant_a, unit_a, granter, target, role


@pytest.mark.django_db
@pytest.mark.parametrize("requested", [None, "later", "earlier"])
def test_grant_valid_is_clamped_to_granter_authority(tenants, units, users, requested):
    ends = NOW + timedelta(days=10)
    tenant_a, unit_a, granter, target, role = _setup(
        tenants, units, users, DateTimeTZRange(NOW - timedelta(days=1), ends)
    )
    valid = {
        None: None,
        "later": DateTimeTZRange(NOW, NOW + timedelta(days=365)),
        "earlier": DateTimeTZRange(NOW, NOW + timedelta(days=3)),
    }[requested]
    with context(tenant_a, granter):
        assignment = grant_role(
            current_context(),
            subject_membership=target,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            valid=valid,
            clock=lambda: NOW,
        )
    with as_owner():
        assignment.refresh_from_db()
    expected = NOW + timedelta(days=3) if requested == "earlier" else ends
    assert assignment.valid.upper == expected


@pytest.mark.django_db
def test_grant_clamped_by_granter_membership_validity(tenants, units, users):
    tenant_a, unit_a, granter, target, role = _setup(
        tenants, units, users, DateTimeTZRange(None, None)
    )
    ends = NOW + timedelta(days=5)
    with context(tenant_a):
        Membership.objects.filter(pk=granter.pk).update(valid=DateTimeTZRange(None, ends))
    with as_owner():
        granter.refresh_from_db()
    with context(tenant_a, granter):
        assignment = grant_role(
            current_context(),
            subject_membership=target,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            clock=lambda: NOW,
        )
    assert assignment.valid.upper == ends


@pytest.mark.django_db
def test_open_ended_granter_leaves_valid_untouched(tenants, units, users):
    tenant_a, unit_a, granter, target, role = _setup(
        tenants, units, users, DateTimeTZRange(None, None)
    )
    with context(tenant_a, granter):
        assignment = grant_role(
            current_context(),
            subject_membership=target,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            clock=lambda: NOW,
        )
    assert assignment.valid.upper is None
