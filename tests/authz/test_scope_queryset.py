from __future__ import annotations

from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from tests.project.models import UnitRecord

from tenant_plane.api import context, current_context
from tenant_plane.authz.backend import check, scope_queryset
from tenant_plane.authz.models import Permission, Role, RoleAssignment, ScopeType
from tenant_plane.org.models import OrgUnit
from tenant_plane.org.services.versions import bump_grants_version


@pytest.mark.django_db
def test_scope_queryset_returns_empty_without_context_or_grants(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships

    with context(tenant_a):
        UnitRecord.objects.create(unit=unit_a, name="R1")
        assert scope_queryset(None, "scope.unitrecord.read", UnitRecord.objects.all()).count() == 0

    with context(tenant_a, membership_a):
        assert (
            scope_queryset(
                current_context(), "scope.unitrecord.read", UnitRecord.objects.all()
            ).count()
            == 0
        )


@pytest.mark.django_db
def test_scope_queryset_ignores_unparseable_resource_ids(tenants, units, memberships, caplog):
    import logging

    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    perm, _ = Permission.objects.get_or_create(code="scope.unitrecord.read")

    with context(tenant_a, membership_a):
        rec = UnitRecord.objects.create(unit=unit_a, name="Valid")
        role = Role.objects.create(tenant=tenant_a, name="Res Reader")
        role.permissions.add(perm)
        RoleAssignment.objects.create(
            membership=membership_a,
            role=role,
            scope_type=ScopeType.RESOURCE,
            resource_type="unitrecord",
            resource_id="not-an-integer",
        )
        RoleAssignment.objects.create(
            membership=membership_a,
            role=role,
            scope_type=ScopeType.RESOURCE,
            resource_type="unitrecord",
            resource_id=str(rec.pk),
        )
        bump_grants_version(tenant_a)

        with caplog.at_level(logging.WARNING, logger="tenant_plane.authz.backend"):
            ids = list(
                scope_queryset(
                    current_context(), "scope.unitrecord.read", UnitRecord.objects.all()
                ).values_list("pk", flat=True)
            )
        assert ids == [rec.pk]
        assert any("not-an-integer" in record.message for record in caplog.records)


@pytest.mark.django_db
def test_scope_queryset_warns_when_permission_has_python_predicate(
    tenants, units, memberships, caplog
):
    import logging

    from tenant_plane.api import PermissionSpec, registry

    tenant_a, _ = tenants
    membership_a, _ = memberships

    ns = "scope_pred_warn"
    code = f"{ns}.unitrecord.read"
    registry.register(
        namespace=ns,
        permissions=[PermissionSpec(code=code)],
        predicates={code: lambda ctx, res: True},
    )
    try:
        with (
            context(tenant_a, membership_a),
            caplog.at_level(logging.WARNING, logger="tenant_plane.authz.backend"),
        ):
            scope_queryset(current_context(), code, UnitRecord.objects.all())
        assert any(
            code in record.message and "predicate" in record.message for record in caplog.records
        )
    finally:
        registry.unregister(ns)


@settings(
    max_examples=20,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(
    # Generate a random tree of 4 to 7 nodes: parent_idx[i] is None or in [0, i-1]
    tree_parents=st.lists(st.integers(min_value=-1, max_value=5), min_size=4, max_size=7),
    # Assignments: list of (scope_kind, target_idx, include_descendants)
    grants_spec=st.lists(
        st.tuples(
            st.sampled_from(["unit", "resource", "tenant"]),
            st.integers(min_value=0, max_value=6),
            st.booleans(),
        ),
        min_size=0,
        max_size=4,
    ),
)
@pytest.mark.django_db
def test_scope_queryset_matches_per_row_check_property(
    tenants,
    memberships,
    tree_parents: list[int],
    grants_spec: list[tuple[str, int, bool]],
):
    tenant_a, _ = tenants
    membership_a, _ = memberships
    perm, _ = Permission.objects.get_or_create(code="prop.unitrecord.read")

    with context(tenant_a, membership_a):
        # Clean up previous hypothesis example state
        RoleAssignment.objects.all().delete()
        UnitRecord.objects.all().delete()

        # Build random tree
        created_units: list[Any] = []
        for idx, raw_parent in enumerate(tree_parents):
            parent = created_units[raw_parent % idx] if idx > 0 and raw_parent >= 0 else None
            created_units.append(OrgUnit.objects.create(parent=parent, kind="node", name=f"U{idx}"))

        # Create one UnitRecord per unit
        records = [
            UnitRecord.objects.create(unit=u, name=f"Rec-{i}") for i, u in enumerate(created_units)
        ]

        role_scoped, _ = Role.objects.get_or_create(
            tenant=tenant_a, name="Prop Scoped", defaults={"tenant_wide": False}
        )
        role_scoped.permissions.add(perm)
        role_tenant, _ = Role.objects.get_or_create(
            tenant=tenant_a, name="Prop Tenant", defaults={"tenant_wide": True}
        )
        role_tenant.permissions.add(perm)

        for scope_kind, target_idx, include_desc in grants_spec:
            if scope_kind == "unit":
                u = created_units[target_idx % len(created_units)]
                RoleAssignment.objects.create(
                    membership=membership_a,
                    role=role_scoped,
                    scope_type=ScopeType.UNIT,
                    unit=u,
                    include_descendants=include_desc,
                )
            elif scope_kind == "resource":
                r = records[target_idx % len(records)]
                RoleAssignment.objects.create(
                    membership=membership_a,
                    role=role_scoped,
                    scope_type=ScopeType.RESOURCE,
                    resource_type="unitrecord",
                    resource_id=str(r.pk),
                )
            else:
                RoleAssignment.objects.create(
                    membership=membership_a,
                    role=role_tenant,
                    scope_type=ScopeType.TENANT,
                )

        bump_grants_version(tenant_a)

        ctx = current_context()
        qs_ids = set(
            scope_queryset(ctx, "prop.unitrecord.read", UnitRecord.objects.all()).values_list(
                "pk", flat=True
            )
        )
        checked_ids = {
            r.pk
            for r in UnitRecord.objects.select_related("unit").all()
            if check(ctx, "prop.unitrecord.read", r).allowed
        }
        assert qs_ids == checked_ids
