"""Model constraints, cross-tenant triggers, and PostgreSQL RLS for Delegation Invitation."""

from __future__ import annotations

from datetime import UTC, datetime
from io import StringIO
from typing import Any

import psycopg
import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import IntegrityError, connection, transaction
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange

from tenant_plane.api import TenantMismatchError, context
from tenant_plane.authz.models import Role, ScopeType
from tenant_plane.delegation.models import Invitation, InvitationState
from tenant_plane.org.models import Membership
from tenant_plane.org.services.units import create_unit
from tests.nonowner import as_owner
from tests.tenancy.conftest import AppRole

INVITATIONS = "tenant_plane_delegation_invitation"
COMMAND_MODULE = "tenant_plane.tenancy.management.commands.tenant_plane_check_rls"

T0 = datetime(2026, 9, 1, 0, 0, tzinfo=UTC)
T1 = datetime(2026, 12, 31, 0, 0, tzinfo=UTC)


def _valid_window() -> DateTimeTZRange:
    return DateTimeTZRange(T0, T1)


def _set_tenant(conn: psycopg.Connection[Any], tenant_id: object) -> None:
    conn.execute("SELECT set_config('tenant_plane.tenant_id', %s, true)", [str(tenant_id)])


def _ids(role: AppRole, tenant_id: object | None) -> list[int]:
    with role.connect() as conn:
        if tenant_id is not None:
            _set_tenant(conn, tenant_id)
        return [row[0] for row in conn.execute(f"SELECT id FROM {INVITATIONS} ORDER BY id")]


def _make_base_invitation(tenants: list[Any], units: list[Any], memberships: list[Any]) -> Any:
    tenant_a, _ = tenants
    mem_a, _ = memberships
    host_unit = create_unit(tenant=tenant_a, kind="department", name="Host Dept")
    role, _ = Role.objects.get_or_create(tenant=tenant_a, name="Guest Role")
    with context(tenant_a):
        return Invitation.objects.create(
            tenant=tenant_a,
            home_membership=mem_a,
            host_unit=host_unit,
            role=role,
            scope_type=ScopeType.UNIT,
            valid=_valid_window(),
            invited_by=mem_a,
        )


@pytest.mark.django_db
def test_cross_tenant_fks_rejected_by_orm_and_database(tenants, units, memberships):
    tenant_a, tenant_b = tenants
    unit_a, unit_b = units
    mem_a, mem_b = memberships
    role, _ = Role.objects.get_or_create(tenant=tenant_a, name="Guest Role")

    # ORM rejections
    with context(tenant_a):
        with pytest.raises(TenantMismatchError):
            Invitation.objects.create(
                tenant=tenant_a,
                home_membership=mem_b,
                host_unit=unit_a,
                role=role,
                scope_type=ScopeType.UNIT,
                valid=_valid_window(),
                invited_by=mem_a,
            )

        with pytest.raises(TenantMismatchError):
            Invitation.objects.create(
                tenant=tenant_a,
                home_membership=mem_a,
                host_unit=unit_b,
                role=role,
                scope_type=ScopeType.UNIT,
                valid=_valid_window(),
                invited_by=mem_a,
            )

        with pytest.raises(TenantMismatchError):
            Invitation.objects.create(
                tenant=tenant_a,
                home_membership=mem_a,
                host_unit=unit_a,
                role=role,
                scope_type=ScopeType.UNIT,
                valid=_valid_window(),
                invited_by=mem_b,
            )

    # DB trigger rejections bypassing ORM
    inv = _make_base_invitation(tenants, units, memberships)
    with as_owner():
        for col, bad_id in (
            ("home_membership_id", mem_b.pk),
            ("host_unit_id", unit_b.pk),
            ("invited_by_id", mem_b.pk),
            ("tenant_id", tenant_b.pk),
        ):
            with pytest.raises(IntegrityError), transaction.atomic(), connection.cursor() as cursor:
                cursor.execute(
                    f"UPDATE {INVITATIONS} SET {col} = %s WHERE id = %s",
                    [bad_id, inv.pk],
                )


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("scope_type", "include_descendants", "resource_type", "resource_id"),
    [
        (ScopeType.TENANT, False, "", ""),
        (ScopeType.RESOURCE, False, "", "123"),
        (ScopeType.RESOURCE, False, "course_offering", ""),
        (ScopeType.RESOURCE, True, "course_offering", "123"),
        (ScopeType.UNIT, False, "course_offering", ""),
        (ScopeType.UNIT, False, "", "123"),
    ],
)
def test_invalid_scope_combinations_rejected_by_check_constraint(
    tenants, units, memberships, scope_type, include_descendants, resource_type, resource_id
):
    tenant_a, _ = tenants
    unit_a, _ = units
    mem_a, _ = memberships
    role, _ = Role.objects.get_or_create(tenant=tenant_a, name="Guest Role")

    with context(tenant_a), pytest.raises(IntegrityError), transaction.atomic():
        Invitation.objects.create(
            tenant=tenant_a,
            home_membership=mem_a,
            host_unit=unit_a,
            role=role,
            scope_type=scope_type,
            include_descendants=include_descendants,
            resource_type=resource_type,
            resource_id=resource_id,
            valid=_valid_window(),
            invited_by=mem_a,
        )


@pytest.mark.django_db
def test_empty_valid_range_rejected_by_orm_and_database(tenants, units, memberships):
    tenant_a, _ = tenants
    unit_a, _ = units
    mem_a, _ = memberships
    role, _ = Role.objects.get_or_create(tenant=tenant_a, name="Guest Role")

    with context(tenant_a), pytest.raises(ValueError, match="empty"):
        Invitation.objects.create(
            tenant=tenant_a,
            home_membership=mem_a,
            host_unit=unit_a,
            role=role,
            scope_type=ScopeType.UNIT,
            valid=DateTimeTZRange(empty=True),
            invited_by=mem_a,
        )

    inv = _make_base_invitation(tenants, units, memberships)
    with (
        as_owner(),
        pytest.raises(IntegrityError),
        transaction.atomic(),
        connection.cursor() as cursor,
    ):
        cursor.execute(
            f"UPDATE {INVITATIONS} SET valid = 'empty'::tstzrange WHERE id = %s",
            [inv.pk],
        )


@pytest.mark.django_db(transaction=True)
def test_rls_isolates_invitations_between_tenants(app_role, tenants, units, memberships):
    tenant_a, tenant_b = tenants
    unit_a, unit_b = units
    mem_a, mem_b = memberships

    role = Role.objects.create(tenant=None, name="System Guest Role")
    with context(tenant_a):
        inv_a = Invitation.objects.create(
            tenant=tenant_a,
            home_membership=mem_a,
            host_unit=unit_a,
            role=role,
            scope_type=ScopeType.UNIT,
            valid=_valid_window(),
            invited_by=mem_a,
            state=InvitationState.PENDING,
        )
    with context(tenant_b):
        inv_b = Invitation.objects.create(
            tenant=tenant_b,
            home_membership=mem_b,
            host_unit=unit_b,
            role=role,
            scope_type=ScopeType.UNIT,
            valid=_valid_window(),
            invited_by=mem_b,
            state=InvitationState.PENDING,
        )

    # Tenant isolation
    assert _ids(app_role, tenant_a.pk) == [inv_a.pk]
    assert _ids(app_role, tenant_b.pk) == [inv_b.pk]
    # Fail-closed without tenant setting
    assert _ids(app_role, None) == []

    # Cross-tenant update/delete silently affect 0 rows
    with app_role.connect() as conn:
        _set_tenant(conn, tenant_a.pk)
        upd = conn.execute(
            f"UPDATE {INVITATIONS} SET state = 'revoked' WHERE tenant_id = %s",
            [tenant_b.pk],
        )
        assert upd.rowcount == 0
        dl = conn.execute(f"DELETE FROM {INVITATIONS} WHERE tenant_id = %s", [tenant_b.pk])
        assert dl.rowcount == 0

    # Re-homing row to another tenant fails RLS
    with app_role.connect() as conn:
        _set_tenant(conn, tenant_a.pk)
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            conn.execute(
                f"UPDATE {INVITATIONS} SET tenant_id = %s WHERE tenant_id = %s",
                [tenant_b.pk, tenant_a.pk],
            )


def _run_check(monkeypatch: pytest.MonkeyPatch, role: AppRole) -> str:
    wrapper = role.django_connection()
    monkeypatch.setattr(f"{COMMAND_MODULE}.connections", {"app": wrapper})
    stdout = StringIO()
    try:
        call_command("tenant_plane_check_rls", database="app", stdout=stdout)
    finally:
        wrapper.close()
    return stdout.getvalue()


@pytest.mark.django_db(transaction=True)
def test_check_rls_covers_invitation_table(app_role, monkeypatch):
    assert "All tenant-scoped tables have forced RLS" in _run_check(monkeypatch, app_role)

    with connection.cursor() as cursor:
        cursor.execute(f"ALTER TABLE {INVITATIONS} NO FORCE ROW LEVEL SECURITY")
    try:
        with pytest.raises(CommandError, match=r"tenant_plane_delegation\.Invitation"):
            _run_check(monkeypatch, app_role)
    finally:
        with connection.cursor() as cursor:
            cursor.execute(f"ALTER TABLE {INVITATIONS} FORCE ROW LEVEL SECURITY")


@pytest.mark.django_db
def test_invitation_valid_unit_and_resource_creation(tenants, units, users):
    tenant_a, _ = tenants
    unit_a, _ = units
    alice, bob = users
    host_unit = create_unit(tenant=tenant_a, kind="department", name="CS")
    role = Role.objects.create(tenant=tenant_a, name="Guest")
    with context(tenant_a):
        inviter = Membership.objects.create(
            user=alice, tenant=tenant_a, unit=host_unit, kind="faculty", status="active"
        )
        guest = Membership.objects.create(
            user=bob, tenant=tenant_a, unit=unit_a, kind="faculty", status="active"
        )
        inv_res: Any = Invitation.objects.create(
            tenant=tenant_a,
            home_membership=guest,
            host_unit=host_unit,
            role=role,
            scope_type=ScopeType.RESOURCE,
            resource_type="course_offering",
            resource_id="42",
            valid=_valid_window(),
            invited_by=inviter,
        )
        assert inv_res.state == InvitationState.PENDING
        assert inv_res.membership_kind == "guest"
