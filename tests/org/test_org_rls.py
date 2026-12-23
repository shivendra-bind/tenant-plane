"""Row-level security on the org tables, verified as a non-owner, non-superuser role.

The default test connection is a superuser and bypasses RLS even when it is forced, so these
tests read and write over a second connection that logs in as the `app_role` fixture.
"""

from __future__ import annotations

from io import StringIO
from typing import Any

import psycopg
import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection
from tests.tenancy.conftest import AppRole

UNITS = "tenant_plane_org_orgunit"
MEMBERSHIPS = "tenant_plane_org_membership"
COMMAND_MODULE = "tenant_plane.tenancy.management.commands.tenant_plane_check_rls"


def _set_tenant(conn: psycopg.Connection[Any], tenant_id: object) -> None:
    conn.execute("SELECT set_config('tenant_plane.tenant_id', %s, true)", [str(tenant_id)])


def _ids(role: AppRole, table: str, tenant_id: object | None) -> list[int]:
    with role.connect() as conn:
        if tenant_id is not None:
            _set_tenant(conn, tenant_id)
        return [row[0] for row in conn.execute(f"SELECT id FROM {table} ORDER BY id")]


@pytest.mark.django_db(transaction=True)
def test_each_tenant_sees_only_its_own_units_and_memberships(app_role, tenants, units, memberships):
    tenant_a, tenant_b = tenants

    assert _ids(app_role, UNITS, tenant_a.pk) == [units[0].pk]
    assert _ids(app_role, UNITS, tenant_b.pk) == [units[1].pk]
    assert _ids(app_role, MEMBERSHIPS, tenant_a.pk) == [memberships[0].pk]
    assert _ids(app_role, MEMBERSHIPS, tenant_b.pk) == [memberships[1].pk]


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("table", [UNITS, MEMBERSHIPS])
def test_org_tables_fail_closed_without_a_tenant_setting(app_role, memberships, table):
    assert _ids(app_role, table, None) == []


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("table", [UNITS, MEMBERSHIPS])
def test_other_tenants_org_rows_cannot_be_changed_or_deleted(
    app_role, tenants, units, memberships, table
):
    tenant_a, tenant_b = tenants
    column = "name" if table == UNITS else "kind"

    with app_role.connect() as conn:
        _set_tenant(conn, tenant_a.pk)
        update = conn.execute(
            f"UPDATE {table} SET {column} = 'hijacked' WHERE tenant_id = %s", [tenant_b.pk]
        )
        assert update.rowcount == 0
        delete = conn.execute(f"DELETE FROM {table} WHERE tenant_id = %s", [tenant_b.pk])
        assert delete.rowcount == 0

    assert len(_ids(app_role, table, tenant_b.pk)) == 1


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("table", [UNITS, MEMBERSHIPS])
def test_a_row_cannot_be_handed_to_another_tenant(app_role, tenants, units, memberships, table):
    tenant_a, tenant_b = tenants

    with app_role.connect() as conn:
        _set_tenant(conn, tenant_a.pk)
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            conn.execute(
                f"UPDATE {table} SET tenant_id = %s WHERE tenant_id = %s",
                [tenant_b.pk, tenant_a.pk],
            )


# --- tenant_plane_check_rls covers the org tables ---------------------------------------------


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
def test_check_rls_passes_with_the_org_tables_installed(app_role, monkeypatch):
    assert "All tenant-scoped tables have forced RLS" in _run_check(monkeypatch, app_role)


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize(
    ("table", "label"),
    [(UNITS, "tenant_plane_org.OrgUnit"), (MEMBERSHIPS, "tenant_plane_org.Membership")],
)
def test_check_rls_fails_when_an_org_table_loses_forced_rls(app_role, monkeypatch, table, label):
    with connection.cursor() as cursor:
        cursor.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
    try:
        with pytest.raises(CommandError, match=label.replace(".", r"\.")):
            _run_check(monkeypatch, app_role)
    finally:
        with connection.cursor() as cursor:
            cursor.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")


@pytest.mark.django_db(transaction=True)
def test_model_cross_tenant_fk_checks_fail_closed_under_non_owner_role(
    app_role, tenants, units, users
):
    from datetime import UTC, datetime, timedelta

    from django.db.backends.postgresql.psycopg_any import DateTimeTZRange
    from tests.project.models import UnitRecord

    from tenant_plane.api import TenantMismatchError, context
    from tenant_plane.authz.models import Role, RoleAssignment, ScopeType
    from tenant_plane.delegation.models import Invitation
    from tenant_plane.org.models import Membership

    tenant_a, tenant_b = tenants
    unit_a, unit_b = units
    user_a, user_b = users

    with context(tenant_a):
        role_a = Role.objects.create(tenant=tenant_a, name="RlsCheckRoleA")
        mem_a = Membership.objects.create(user=user_a, unit=unit_a, kind="staff")
    with context(tenant_b):
        mem_b = Membership.objects.create(user=user_b, unit=unit_b, kind="staff")

    # Ensure the non-owner role is active and tenant_b context is set so tenant_a rows are hidden.
    from django.db import transaction

    role_name = connection.ops.quote_name(app_role.name)
    with transaction.atomic(), connection.cursor() as cursor:
        cursor.execute(f"SET LOCAL ROLE {role_name}")
        try:
            with context(tenant_b):
                cursor.execute(
                    "SELECT set_config('tenant_plane.tenant_id', %s, true)",
                    [str(tenant_b.pk)],
                )
                with pytest.raises(TenantMismatchError):
                    UnitRecord(name="x", tenant=tenant_b, unit_id=unit_a.pk).save()
                with pytest.raises(TenantMismatchError):
                    Membership(user=user_b, tenant=tenant_b, unit_id=unit_a.pk, kind="staff").save()
                with pytest.raises(TenantMismatchError):
                    RoleAssignment(
                        tenant=tenant_b,
                        membership_id=mem_b.pk,
                        role_id=role_a.pk,
                        scope_type=ScopeType.UNIT,
                        unit_id=unit_b.pk,
                    ).save()
                now = datetime.now(tz=UTC)
                with pytest.raises(TenantMismatchError):
                    Invitation(
                        tenant=tenant_b,
                        home_membership_id=mem_a.pk,
                        host_unit_id=unit_b.pk,
                        role_id=role_a.pk,
                        scope_type=ScopeType.UNIT,
                        valid=DateTimeTZRange(now, now + timedelta(days=1)),
                        invited_by_id=mem_b.pk,
                    ).save()
        finally:
            cursor.execute("RESET ROLE")


@pytest.mark.owner_only
@pytest.mark.django_db(transaction=True)
def test_enable_tenant_rls_adds_composite_unit_fk_backstop(tenants, units):
    _, tenant_b = tenants
    unit_a, _ = units

    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT conname FROM pg_constraint
            WHERE conrelid = 'tests_project_unitrecord'::regclass
              AND contype = 'f'
              AND conname LIKE 'tp_unit_fk_%'
            """
        )
        constraints = [row[0] for row in cursor.fetchall()]
    assert constraints == ["tp_unit_fk_tests_project_unitrecord_unit_id"]

    # Disable the custom test trigger to prove the composite FK alone blocks cross-tenant inserts.
    with connection.cursor() as cursor:
        cursor.execute(
            "ALTER TABLE tests_project_unitrecord DISABLE TRIGGER tenant_plane_check_unit_record"
        )
    from django.db import IntegrityError

    try:
        with pytest.raises(IntegrityError), connection.cursor() as cursor:
            cursor.execute(
                "INSERT INTO tests_project_unitrecord (name, tenant_id, unit_id) "
                "VALUES ('bypass', %s, %s)",
                [tenant_b.pk, unit_a.pk],
            )
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
    finally:
        with connection.cursor() as cursor:
            cursor.execute(
                "ALTER TABLE tests_project_unitrecord ENABLE TRIGGER tenant_plane_check_unit_record"
            )
