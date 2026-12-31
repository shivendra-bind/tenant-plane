from __future__ import annotations

from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from tests.project.models import UnitRecord

from tenant_plane.api import (
    Permission,
    PermissionSpec,
    PolicyBuilder,
    ResourceSpec,
    Role,
    RoleAssignment,
    ScopeType,
    check,
    context,
    current_context,
    permitted_fields,
    pick_permitted_fields,
    registry,
)
from tenant_plane.org.services.versions import bump_grants_version


@pytest.mark.django_db
def test_single_rule_intersection_prevents_cross_rule_field_leak(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships

    code = "fld.unitrecord.update"
    perm, _ = Permission.objects.get_or_create(code=code)

    builder = (
        PolicyBuilder()
        .allow(code, condition={"name": "draft"}, fields=("name",))
        .allow(code, condition={"name": "published"}, fields=("unit_id",))
    )

    with context(tenant_a, membership_a):
        draft = UnitRecord.objects.create(unit=unit_a, name="draft")
        role = Role.objects.create(
            tenant=tenant_a,
            name="SplitFieldRole",
            policy_rules=[r.to_dict() for r in builder.rules],
        )
        role.permissions.add(perm)
        RoleAssignment.objects.create(
            membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
        )
        bump_grants_version(tenant_a)
        ctx = current_context()

        # Rule 1 matches draft -> allows 'name', denies 'unit_id' (must not leak from Rule 2!)
        assert check(ctx, code, draft, field="name").allowed is True
        denied = check(ctx, code, draft, field="unit_id")
        assert denied.allowed is False
        assert denied.reason == "field_denied"
        assert permitted_fields(ctx, code, draft) == frozenset({"name"})
        assert pick_permitted_fields(
            ctx, code, {"name": "new", "unit_id": 999}, resource=draft
        ) == {"name": "new"}


@pytest.mark.django_db
def test_assignment_allowed_fields_narrows_and_multiple_grants_union(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships

    code = "fld2.unitrecord.read"
    perm, _ = Permission.objects.get_or_create(code=code)

    with context(tenant_a, membership_a):
        rec = UnitRecord.objects.create(unit=unit_a, name="item")
        role = Role.objects.create(tenant=tenant_a, name="FullRole")
        role.permissions.add(perm)

        # Grant 1 narrows to ["id", "name"]
        ra1: Any = RoleAssignment.objects.create(
            membership=membership_a,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            allowed_fields=["id", "name"],
        )
        bump_grants_version(tenant_a)
        ctx = current_context()

        assert permitted_fields(ctx, code, rec) == frozenset({"id", "name"})
        assert pick_permitted_fields(
            ctx, code, {"id": 1, "name": "item", "unit_id": unit_a.pk}, resource=rec
        ) == {"id": 1, "name": "item"}

        # Grant 2 adds "unit_id" -> union becomes {"id", "name", "unit_id"}
        RoleAssignment.objects.create(
            membership=membership_a,
            role=role,
            scope_type=ScopeType.RESOURCE,
            resource_type="unitrecord",
            resource_id=str(rec.pk),
            allowed_fields=["unit_id"],
        )
        bump_grants_version(tenant_a)
        # Grant 2 adds "unit_id" (which aliases FK "unit") -> union includes both
        assert permitted_fields(ctx, code, rec) == frozenset({"id", "name", "unit", "unit_id"})

        # Removing Grant 1 restriction makes it unrestricted (None)
        ra1.allowed_fields = None
        ra1.save(update_fields=["allowed_fields"])
        bump_grants_version(tenant_a)
        assert permitted_fields(ctx, code, rec) is None


@pytest.mark.django_db
def test_field_level_deny_subtracts_from_allowed_fields(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships

    ns = "fld_deny_ns"
    code = f"{ns}.unitrecord.read"
    tmpl = (
        PolicyBuilder()
        .allow(code)
        .deny(code, fields=("secret",))
        .build_role_template(name=f"{ns}.reader")
    )
    registry.register(
        namespace=ns,
        permissions=[PermissionSpec(code=code)],
        resources=[
            ResourceSpec(
                resource_type="unitrecord",
                condition_fields=("name",),
                data_fields=("id", "name", "unit_id", "secret"),
            )
        ],
        role_templates={f"{ns}.reader": tmpl},
    )
    try:
        perm, _ = Permission.objects.get_or_create(code=code)
        with context(tenant_a, membership_a):
            rec = UnitRecord.objects.create(unit=unit_a, name="doc")
            role = Role.objects.create(
                tenant=None,
                name=f"{ns}.reader",
                policy_rules=[r.to_dict() for r in tmpl.rules],
            )
            role.permissions.add(perm)
            RoleAssignment.objects.create(
                membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
            )
            bump_grants_version(tenant_a)
            ctx = current_context()

            assert check(ctx, code, rec).allowed is True
            assert check(ctx, code, rec, field="name").allowed is True
            assert check(ctx, code, rec, field="secret").allowed is False
            assert permitted_fields(ctx, code, rec) == frozenset({"id", "name", "unit_id"})
            assert pick_permitted_fields(
                ctx, code, {"id": rec.pk, "name": "doc", "secret": "top-secret"}, resource=rec
            ) == {"id": rec.pk, "name": "doc"}
    finally:
        registry.unregister(ns)


@settings(
    max_examples=20,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(
    g1_fields=st.one_of(
        st.none(),
        st.lists(st.sampled_from(["f1", "f2", "f3", "f4"]), min_size=1, max_size=4, unique=True),
    ),
    g2_fields=st.one_of(
        st.none(),
        st.lists(st.sampled_from(["f1", "f2", "f3", "f4"]), min_size=1, max_size=4, unique=True),
    ),
    deny_field=st.one_of(st.none(), st.sampled_from(["f1", "f2", "f3", "f4"])),
)
@pytest.mark.django_db
def test_permitted_fields_matches_per_field_check_property(
    tenants,
    units,
    memberships,
    g1_fields: list[str] | None,
    g2_fields: list[str] | None,
    deny_field: str | None,
):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    code = "propfld.unitrecord.read"
    perm, _ = Permission.objects.get_or_create(code=code)
    universe = ("f1", "f2", "f3", "f4")

    with context(tenant_a, membership_a):
        RoleAssignment.objects.all().delete()
        rec, _ = UnitRecord.objects.get_or_create(unit=unit_a, name="prop")

        b1 = PolicyBuilder().allow(code, fields=g1_fields)
        if deny_field is not None:
            b1.deny(code, fields=(deny_field,))
        r1, _ = Role.objects.update_or_create(
            tenant=tenant_a,
            name="PropFld1",
            defaults={"policy_rules": [r.to_dict() for r in b1.rules]},
        )
        r1.permissions.set([perm])

        r2, _ = Role.objects.update_or_create(
            tenant=tenant_a,
            name="PropFld2",
            defaults={"policy_rules": []},
        )
        r2.permissions.set([perm])

        RoleAssignment.objects.create(
            membership=membership_a, role=r1, scope_type=ScopeType.UNIT, unit=unit_a
        )
        RoleAssignment.objects.create(
            membership=membership_a,
            role=r2,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            allowed_fields=g2_fields,
        )
        bump_grants_version(tenant_a)
        ctx = current_context()

        allowed = permitted_fields(ctx, code, rec, all_fields=universe)
        for field_name in universe:
            expected = allowed is None or field_name in allowed
            assert check(ctx, code, rec, field=field_name).allowed is expected


@pytest.mark.django_db
def test_field_deny_without_known_fields_fails_closed_and_deny_only_rejected(
    tenants, units, memberships
):
    from django.core.exceptions import ValidationError

    from tenant_plane.api import ResourceRef

    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    code = "fldfail.unitrecord.read"
    perm, _ = Permission.objects.get_or_create(code=code)

    # Deny-only policy_rules are rejected by Role.clean()
    bad_role = Role(
        tenant=tenant_a,
        name="DenyOnly",
        policy_rules=[{"permission": code, "effect": "deny", "fields": ["secret"]}],
    )
    with pytest.raises(ValidationError):
        bad_role.clean()

    # Field-level deny with unrestricted allow + ResourceRef(obj=None) & no ResourceSpec -> fail closed
    builder = PolicyBuilder().allow(code).deny(code, fields=("secret",))
    with context(tenant_a, membership_a):
        role = Role.objects.create(
            tenant=tenant_a,
            name="DenyNoUniverse",
            policy_rules=[r.to_dict() for r in builder.rules],
        )
        role.permissions.add(perm)
        RoleAssignment.objects.create(
            membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
        )
        bump_grants_version(tenant_a)
        ctx = current_context()
        bare_ref = ResourceRef(
            type="unknown_res", id="1", tenant_id=tenant_a.pk, unit_id=unit_a.pk, obj=None
        )
        assert permitted_fields(ctx, code, bare_ref) == frozenset()
