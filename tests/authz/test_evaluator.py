from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from django.core.cache import caches
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange

from tenant_plane.api import context, current_context
from tenant_plane.authz.backend import DefaultPolicyBackend, check
from tenant_plane.authz.models import Group, Permission, Role, RoleAssignment, ScopeType
from tenant_plane.authz.registry import PermissionSpec, registry
from tenant_plane.authz.types import ResourceRef
from tenant_plane.org.models import Membership, OrgUnit
from tenant_plane.org.services.versions import bump_grants_version


class FakeClock:
    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


@pytest.mark.django_db
def test_default_deny_without_context_membership_or_assignments(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    res = ResourceRef(
        type="doc", id="1", tenant_id=tenant_a.pk, unit_id=unit_a.pk, unit_path=unit_a.path
    )

    assert check(None, "eval.doc.read", resource=res).allowed is False

    with context(tenant_a):
        assert check(current_context(), "eval.doc.read", resource=res).allowed is False

    with context(tenant_a, membership_a):
        decision = check(current_context(), "eval.doc.read", resource=res)
        assert decision.allowed is False
        assert decision.reason == "no_matching_assignment"


@pytest.mark.django_db
def test_cross_tenant_grant_never_allows_other_tenant_resource(tenants, units, memberships):
    tenant_a, tenant_b = tenants
    _, unit_b = units
    membership_a, _ = memberships
    perm, _ = Permission.objects.get_or_create(code="eval.doc.read")

    with context(tenant_a, membership_a):
        role = Role.objects.create(tenant=tenant_a, name="Tenant Admin", tenant_wide=True)
        role.permissions.add(perm)
        RoleAssignment.objects.create(
            membership=membership_a,
            role=role,
            scope_type=ScopeType.TENANT,
        )

        res_b = ResourceRef(
            type="doc", id="99", tenant_id=tenant_b.pk, unit_id=unit_b.pk, unit_path=unit_b.path
        )
        decision = check(current_context(), "eval.doc.read", resource=res_b)
        assert decision.allowed is False
        assert decision.reason == "tenant_mismatch"


@pytest.mark.django_db
def test_sibling_parent_and_descendant_unit_scoping(tenants, memberships):
    tenant_a, _ = tenants
    membership_a, _ = memberships
    perm, _ = Permission.objects.get_or_create(code="eval.doc.read")

    with context(tenant_a, membership_a):
        parent = OrgUnit.objects.create(kind="college", name="College")
        unit_x = OrgUnit.objects.create(parent=parent, kind="dept", name="Dept X")
        sibling_y = OrgUnit.objects.create(parent=parent, kind="dept", name="Dept Y")
        child_z = OrgUnit.objects.create(parent=unit_x, kind="lab", name="Lab Z")

        role = Role.objects.create(tenant=tenant_a, name="Dept Reader")
        role.permissions.add(perm)

        # Grant on unit_x WITHOUT descendants
        assignment: Any = RoleAssignment.objects.create(
            membership=membership_a,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_x,
            include_descendants=False,
        )

        def ref(u: Any) -> ResourceRef:
            return ResourceRef(
                type="doc", id=str(u.pk), tenant_id=tenant_a.pk, unit_id=u.pk, unit_path=u.path
            )

        assert check(current_context(), "eval.doc.read", resource=ref(unit_x)).allowed is True
        assert check(current_context(), "eval.doc.read", resource=ref(sibling_y)).allowed is False
        assert check(current_context(), "eval.doc.read", resource=ref(parent)).allowed is False
        assert check(current_context(), "eval.doc.read", resource=ref(child_z)).allowed is False

        # Enable include_descendants
        assignment.include_descendants = True
        assignment.save(update_fields=["include_descendants"])
        bump_grants_version(tenant_a)

        assert check(current_context(), "eval.doc.read", resource=ref(child_z)).allowed is True
        assert check(current_context(), "eval.doc.read", resource=ref(sibling_y)).allowed is False
        assert check(current_context(), "eval.doc.read", resource=ref(parent)).allowed is False


@pytest.mark.django_db
def test_membership_isolation_for_same_user(tenants, units, users):
    tenant_a, _ = tenants
    unit_a, _ = units
    user_a, _ = users
    perm, _ = Permission.objects.get_or_create(code="eval.doc.read")

    with context(tenant_a):
        m1 = Membership.objects.create(user=user_a, unit=unit_a, kind="faculty")
        m2 = Membership.objects.create(user=user_a, unit=unit_a, kind="student")
        role = Role.objects.create(tenant=tenant_a, name="Faculty Reader")
        role.permissions.add(perm)
        RoleAssignment.objects.create(
            membership=m1,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )

        res = ResourceRef(
            type="doc", id="1", tenant_id=tenant_a.pk, unit_id=unit_a.pk, unit_path=unit_a.path
        )

    with context(tenant_a, m2):
        assert check(current_context(), "eval.doc.read", resource=res).allowed is False

    with context(tenant_a, m1):
        assert check(current_context(), "eval.doc.read", resource=res).allowed is True


@pytest.mark.django_db
def test_time_boundaries_and_warm_cache_recheck(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    perm, _ = Permission.objects.get_or_create(code="eval.doc.read")

    t0 = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    t_start = t0 + timedelta(hours=1)
    t_end = t0 + timedelta(hours=2)
    clock = FakeClock(t0)
    backend = DefaultPolicyBackend(clock=clock, cache_backend=caches["default"])

    with context(tenant_a, membership_a):
        role = Role.objects.create(tenant=tenant_a, name="Timed Reader")
        role.permissions.add(perm)
        RoleAssignment.objects.create(
            membership=membership_a,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            valid=DateTimeTZRange(t_start, t_end),
        )
        res = ResourceRef(
            type="doc", id="1", tenant_id=tenant_a.pk, unit_id=unit_a.pk, unit_path=unit_a.path
        )

        # Before start: denied (and warms cache)
        assert backend.check(current_context(), "eval.doc.read", resource=res).allowed is False

        # Exact start: allowed
        clock.now = t_start
        assert backend.check(current_context(), "eval.doc.read", resource=res).allowed is True

        # Exact end (exclusive): denied even with warm cache!
        clock.now = t_end
        assert backend.check(current_context(), "eval.doc.read", resource=res).allowed is False


@pytest.mark.django_db
def test_sponsor_inactive_denies_sponsored_membership(tenants, units, users):
    tenant_a, _ = tenants
    unit_a, _ = units
    user_a, _ = users
    perm, _ = Permission.objects.get_or_create(code="eval.doc.read")

    with context(tenant_a):
        sponsor = Membership.objects.create(
            user=user_a, unit=unit_a, kind="faculty", status="revoked"
        )
        sponsored = Membership.objects.create(
            user=user_a, unit=unit_a, kind="guest", status="active", sponsor=sponsor
        )
        role = Role.objects.create(tenant=tenant_a, name="Guest Reader")
        role.permissions.add(perm)
        RoleAssignment.objects.create(
            membership=sponsored,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )
        res = ResourceRef(
            type="doc", id="1", tenant_id=tenant_a.pk, unit_id=unit_a.pk, unit_path=unit_a.path
        )

    with context(tenant_a, sponsored):
        decision = check(current_context(), "eval.doc.read", resource=res)
        assert decision.allowed is False
        assert decision.reason == "sponsor_inactive"


@pytest.mark.django_db
def test_predicate_narrows_allow_and_cannot_turn_deny_into_allow(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    ns = "pred_test"
    code = f"{ns}.doc.read"
    perm, _ = Permission.objects.get_or_create(code=code)

    try:
        registry.register(
            namespace=ns,
            permissions=[PermissionSpec(code)],
            predicates={code: lambda ctx, resource: getattr(resource, "id", None) == "allowed-id"},
        )

        with context(tenant_a, membership_a):
            res_allowed = ResourceRef(
                type="doc",
                id="allowed-id",
                tenant_id=tenant_a.pk,
                unit_id=unit_a.pk,
                unit_path=unit_a.path,
            )
            res_denied = ResourceRef(
                type="doc",
                id="other-id",
                tenant_id=tenant_a.pk,
                unit_id=unit_a.pk,
                unit_path=unit_a.path,
            )

            # No assignment: predicate returning True still cannot turn deny into allow
            assert check(current_context(), code, resource=res_allowed).allowed is False

            role = Role.objects.create(tenant=tenant_a, name="Pred Reader")
            role.permissions.add(perm)
            RoleAssignment.objects.create(
                membership=membership_a,
                role=role,
                scope_type=ScopeType.UNIT,
                unit=unit_a,
            )
            bump_grants_version(tenant_a)

            # With assignment: predicate narrows allow
            assert check(current_context(), code, resource=res_allowed).allowed is True
            denied = check(current_context(), code, resource=res_denied)
            assert denied.allowed is False
            assert denied.reason == "predicate_denied"
    finally:
        registry.unregister(ns)


@pytest.mark.django_db
def test_group_and_resource_scope_assignments(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    perm, _ = Permission.objects.get_or_create(code="eval.course.read")

    with context(tenant_a, membership_a):
        role = Role.objects.create(tenant=tenant_a, name="Course Guest")
        role.permissions.add(perm)
        group: Any = Group.objects.create(name="Guests")
        group.memberships.add(membership_a)
        RoleAssignment.objects.create(
            group=group,
            role=role,
            scope_type=ScopeType.RESOURCE,
            resource_type="course",
            resource_id="42",
        )

        res_match = ResourceRef(
            type="course", id="42", tenant_id=tenant_a.pk, unit_id=unit_a.pk, unit_path=unit_a.path
        )
        res_other = ResourceRef(
            type="course", id="43", tenant_id=tenant_a.pk, unit_id=unit_a.pk, unit_path=unit_a.path
        )

        assert check(current_context(), "eval.course.read", resource=res_match).allowed is True
        assert check(current_context(), "eval.course.read", resource=res_other).allowed is False
