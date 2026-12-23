from __future__ import annotations

from typing import Any

import pytest
from django.db import IntegrityError, transaction

from tenant_plane.api import context
from tenant_plane.authz.models import Group, Permission, Role, RoleAssignment, ScopeType


@pytest.mark.django_db
def test_role_assignment_requires_exactly_one_subject(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships

    with context(tenant_a):
        role = Role.objects.create(tenant=tenant_a, name="Reader")
        group = Group.objects.create(name="Staff")

        with pytest.raises(IntegrityError), transaction.atomic():
            RoleAssignment.objects.create(
                role=role,
                scope_type=ScopeType.UNIT,
                unit=unit_a,
            )

        with pytest.raises(IntegrityError), transaction.atomic():
            RoleAssignment.objects.create(
                membership=membership_a,
                group=group,
                role=role,
                scope_type=ScopeType.UNIT,
                unit=unit_a,
            )


@pytest.mark.django_db
def test_role_assignment_scope_constraints(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships

    with context(tenant_a):
        role = Role.objects.create(tenant=tenant_a, name="Reader", tenant_wide=True)

        # Unit scope without unit fails
        with pytest.raises(IntegrityError), transaction.atomic():
            RoleAssignment.objects.create(
                membership=membership_a,
                role=role,
                scope_type=ScopeType.UNIT,
            )

        # Resource scope without resource_type/id fails
        with pytest.raises(IntegrityError), transaction.atomic():
            RoleAssignment.objects.create(
                membership=membership_a,
                role=role,
                scope_type=ScopeType.RESOURCE,
                resource_type="course",
            )

        # Tenant scope with unit fails
        with pytest.raises(IntegrityError), transaction.atomic():
            RoleAssignment.objects.create(
                membership=membership_a,
                role=role,
                scope_type=ScopeType.TENANT,
                unit=unit_a,
            )


@pytest.mark.django_db
def test_group_and_assignment_are_tenant_scoped(tenants, units, memberships):
    tenant_a, tenant_b = tenants
    unit_a, _ = units
    membership_a, _ = memberships

    perm, _ = Permission.objects.get_or_create(code="test.doc.read")

    with context(tenant_a):
        role = Role.objects.create(tenant=tenant_a, name="Doc Reader")
        role.permissions.add(perm)
        group: Any = Group.objects.create(name="Group A")
        group.memberships.add(membership_a)
        RoleAssignment.objects.create(
            group=group,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )
        assert Group.objects.count() == 1
        assert RoleAssignment.objects.count() == 1

    with context(tenant_b):
        assert Group.objects.count() == 0
        assert RoleAssignment.objects.count() == 0
