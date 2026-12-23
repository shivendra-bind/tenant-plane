from __future__ import annotations

from typing import Any

import pytest
from django.core.cache.backends.locmem import LocMemCache
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange

from tenant_plane.api import (
    GrantGovernanceError,
    ResourceRef,
    check,
    context,
    current_context,
    grant_role,
)
from tenant_plane.authz.backend import DefaultPolicyBackend
from tenant_plane.authz.cache import _cache_key, get_membership_grants
from tenant_plane.authz.models import Permission, Role, RoleAssignment, ScopeType
from tenant_plane.org.models import OrgUnit
from tenant_plane.org.services.versions import bump_grants_version, get_grants_version

EMPTY = DateTimeTZRange(empty=True)


def _res(tenant: Any, unit: Any) -> ResourceRef:
    return ResourceRef(
        type="doc", id="1", tenant_id=tenant.pk, unit_id=unit.pk, unit_path=unit.path
    )


def _role(tenant: Any, code: str) -> Role:
    perm, _ = Permission.objects.get_or_create(code=code)
    role = Role.objects.create(tenant=tenant, name=f"role-{code}")
    role.permissions.add(perm)
    return role


@pytest.mark.django_db
def test_empty_valid_rejected_by_clean(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    with context(tenant_a):
        role = _role(tenant_a, "ac.doc.read")
        assignment = RoleAssignment(
            tenant=tenant_a,
            membership=membership_a,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
            valid=EMPTY,
        )
        with pytest.raises(ValidationError):
            assignment.clean()


@pytest.mark.django_db
def test_grant_role_rejects_empty_valid(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    with context(tenant_a, membership_a):
        role = _role(tenant_a, "ac.doc.read")
        with pytest.raises(GrantGovernanceError, match="empty range"):
            grant_role(
                current_context(),
                subject_membership=membership_a,
                role=role,
                scope_type=ScopeType.UNIT,
                unit=unit_a,
                valid=EMPTY,
            )


@pytest.mark.django_db
def test_raw_empty_valid_row_is_inactive(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    with context(tenant_a, membership_a):
        role = _role(tenant_a, "ac.doc.read")
        # Bypass clean()/services: bulk_create sends no signals and runs no validation.
        RoleAssignment.objects.bulk_create(
            [
                RoleAssignment(
                    tenant=tenant_a,
                    membership=membership_a,
                    role=role,
                    scope_type=ScopeType.UNIT,
                    unit=unit_a,
                    valid=EMPTY,
                )
            ]
        )
        assert get_membership_grants(tenant_a, membership_a) == ()
        assert (
            check(current_context(), "ac.doc.read", resource=_res(tenant_a, unit_a)).allowed
            is False
        )


@pytest.mark.django_db
def test_direct_create_visible_after_warm_cache(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    with context(tenant_a, membership_a):
        role = _role(tenant_a, "ac.doc.read")
        res = _res(tenant_a, unit_a)
        assert check(current_context(), "ac.doc.read", resource=res).allowed is False
        RoleAssignment.objects.create(
            membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
        )
        assert check(current_context(), "ac.doc.read", resource=res).allowed is True


@pytest.mark.django_db
def test_direct_modify_and_revoke_invalidate_warm_cache(tenants, units, memberships):
    from django.utils import timezone

    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    with context(tenant_a, membership_a):
        other_unit = OrgUnit.objects.create(name="Other", kind="team", parent=None)
        role = _role(tenant_a, "ac.doc.read")
        assignment: Any = RoleAssignment.objects.create(
            membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
        )
        res = _res(tenant_a, unit_a)
        assert check(current_context(), "ac.doc.read", resource=res).allowed is True

        # Scope change: now covers a different unit.
        assignment.unit = other_unit
        assignment.save()
        assert check(current_context(), "ac.doc.read", resource=res).allowed is False

        assignment.unit = unit_a
        assignment.save()
        assert check(current_context(), "ac.doc.read", resource=res).allowed is True

        # Revocation through a plain save().
        assignment.revoked_at = timezone.now()
        assignment.save(update_fields=["revoked_at"])
        assert check(current_context(), "ac.doc.read", resource=res).allowed is False


@pytest.mark.django_db
def test_assignment_write_bumps_only_its_tenant(tenants, units, memberships):
    tenant_a, tenant_b = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    with context(tenant_a):
        role = _role(tenant_a, "ac.doc.read")
    a_before = get_grants_version(tenant_a)
    b_before = get_grants_version(tenant_b)
    with context(tenant_a):
        RoleAssignment.objects.create(
            membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
        )
    assert get_grants_version(tenant_a) == a_before + 1
    assert get_grants_version(tenant_b) == b_before


@pytest.mark.django_db
def test_system_role_assignment_bumps_assignment_tenant_only(tenants, units, memberships):
    tenant_a, tenant_b = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    perm, _ = Permission.objects.get_or_create(code="ac.sys.read")
    system_role = Role.objects.create(tenant=None, name="ac-system")
    system_role.permissions.add(perm)
    a_before = get_grants_version(tenant_a)
    b_before = get_grants_version(tenant_b)
    with context(tenant_a):
        RoleAssignment.objects.create(
            membership=membership_a, role=system_role, scope_type=ScopeType.UNIT, unit=unit_a
        )
    assert get_grants_version(tenant_a) == a_before + 1
    assert get_grants_version(tenant_b) == b_before


@pytest.mark.django_db
def test_grant_role_bumps_version_exactly_once(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    assign_perm, _ = Permission.objects.get_or_create(code="tenant_plane.assignment.create")
    with context(tenant_a):
        granter_role = Role.objects.create(tenant=tenant_a, name="granter")
        granter_role.permissions.add(assign_perm)
        RoleAssignment.objects.create(
            membership=membership_a,
            role=granter_role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )
        target_role = Role.objects.create(tenant=tenant_a, name="target")
    before = get_grants_version(tenant_a)
    with context(tenant_a, membership_a):
        grant_role(
            current_context(),
            subject_membership=membership_a,
            role=target_role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )
    assert get_grants_version(tenant_a) == before + 1


# --- F3: cache writes deferred to transaction commit ------------------------------------------


@pytest.mark.django_db(transaction=True)
def test_rolled_back_transaction_does_not_cache_phantom_grant(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    cache = LocMemCache("f3-rollback", {})
    backend = DefaultPolicyBackend(cache_backend=cache)
    res = _res(tenant_a, unit_a)

    with context(tenant_a):
        role = _role(tenant_a, "ac.phantom.read")

    v0 = get_grants_version(tenant_a)
    with pytest.raises(RuntimeError, match="abort"), context(tenant_a, membership_a) as ctx:
        RoleAssignment.objects.create(
            membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
        )
        assert get_grants_version(tenant_a) == v0 + 1
        assert backend.evaluate(ctx, "ac.phantom.read", res).allowed is True
        raise RuntimeError("abort")

    assert get_grants_version(tenant_a) == v0
    # Reusing version v0 + 1 in a later committed transaction must not serve the phantom grant.
    assert bump_grants_version(tenant_a) == v0 + 1
    with context(tenant_a, membership_a) as ctx:
        assert backend.evaluate(ctx, "ac.phantom.read", res).allowed is False


@pytest.mark.django_db(transaction=True)
def test_rolled_back_savepoint_does_not_cache_phantom_grant(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    cache = LocMemCache("f3-savepoint", {})
    backend = DefaultPolicyBackend(cache_backend=cache)
    res = _res(tenant_a, unit_a)

    with context(tenant_a):
        role = _role(tenant_a, "ac.savepoint.read")

    v0 = get_grants_version(tenant_a)
    with (
        context(tenant_a, membership_a),
        pytest.raises(RuntimeError, match="savepoint abort"),
        transaction.atomic(),
    ):
        RoleAssignment.objects.create(
            membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
        )
        assert get_grants_version(tenant_a) == v0 + 1
        grants = get_membership_grants(tenant_a, membership_a, cache_backend=cache)
        assert any("ac.savepoint.read" in g.permissions for g in grants)
        raise RuntimeError("savepoint abort")

    assert get_grants_version(tenant_a) == v0
    assert bump_grants_version(tenant_a) == v0 + 1
    with context(tenant_a, membership_a) as ctx:
        assert backend.evaluate(ctx, "ac.savepoint.read", res).allowed is False


@pytest.mark.django_db(transaction=True)
def test_committed_transaction_populates_grants_cache(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    cache = LocMemCache("f3-committed", {})

    with context(tenant_a, membership_a):
        role = _role(tenant_a, "ac.commit.read")
        RoleAssignment.objects.create(
            membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
        )
        get_membership_grants(tenant_a, membership_a, cache_backend=cache)
        version = get_grants_version(tenant_a)
        key = _cache_key(tenant_a.pk, version, membership_a.pk)
        assert cache.get(key) is None

    assert cache.get(key) is not None
