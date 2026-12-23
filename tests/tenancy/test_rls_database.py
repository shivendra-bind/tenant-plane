"""Row-level security behaviour, verified over a real non-superuser connection."""

from __future__ import annotations

from typing import Any

import psycopg
import pytest
from django.db import connections
from tests.tenancy.conftest import AppRole

from tenant_plane.api import context

TABLE = '"tests_project_tenantrecord"'


def _seed(tenants: list[Any]) -> None:
    from tests.project.models import TenantRecord

    tenant_a, tenant_b = tenants
    with context(tenant_a):
        TenantRecord.objects.create(name="A1")
        TenantRecord.objects.create(name="A2")
    with context(tenant_b):
        TenantRecord.objects.create(name="B1")


def _set_tenant(conn: psycopg.Connection[Any], tenant_id: object) -> None:
    conn.execute("SELECT set_config('tenant_plane.tenant_id', %s, true)", [str(tenant_id)])


def _names(role: AppRole, tenant_id: object | None) -> list[str]:
    """Run a raw SELECT as the app role, optionally with the tenant setting applied."""
    with role.connect() as conn:
        if tenant_id is not None:
            _set_tenant(conn, tenant_id)
        return [row[0] for row in conn.execute(f"SELECT name FROM {TABLE} ORDER BY name")]


@pytest.mark.django_db(transaction=True)
def test_app_role_is_subject_to_rls(app_role):
    with app_role.connect() as conn:
        row = conn.execute(
            "SELECT r.rolsuper, r.rolbypassrls, t.tableowner = current_user "
            "FROM pg_roles r JOIN pg_tables t ON t.tablename = 'tests_project_tenantrecord' "
            "WHERE r.rolname = current_user"
        ).fetchone()

    assert row == (False, False, False)


@pytest.mark.django_db(transaction=True)
def test_rls_hides_other_tenants_rows_from_raw_sql(app_role, tenants):
    tenant_a, tenant_b = tenants
    _seed(tenants)

    assert _names(app_role, tenant_a.pk) == ["A1", "A2"]
    assert _names(app_role, tenant_b.pk) == ["B1"]


@pytest.mark.django_db(transaction=True)
def test_rls_fails_closed_without_tenant_setting(app_role, tenants):
    _seed(tenants)

    assert _names(app_role, None) == []


@pytest.mark.django_db(transaction=True)
def test_tenant_setting_does_not_leak_to_the_next_transaction(app_role, tenants):
    """SET LOCAL semantics: a reused (pooled) connection must not keep the old tenant."""
    tenant_a, _ = tenants
    _seed(tenants)

    with app_role.connect() as conn:
        with conn.transaction():
            _set_tenant(conn, tenant_a.pk)
            assert conn.execute(f"SELECT count(*) FROM {TABLE}").fetchone() == (2,)
        with conn.transaction():
            setting = conn.execute("SELECT current_setting('tenant_plane.tenant_id', true)")
            assert setting.fetchone()[0] in (None, "")
            assert conn.execute(f"SELECT count(*) FROM {TABLE}").fetchone() == (0,)


@pytest.mark.django_db(transaction=True)
def test_rls_rejects_cross_tenant_insert(app_role, tenants):
    tenant_a, tenant_b = tenants

    with app_role.connect() as conn:
        _set_tenant(conn, tenant_a.pk)
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            conn.execute(
                f"INSERT INTO {TABLE} (name, tenant_id) VALUES ('cross', %s)", [tenant_b.pk]
            )


@pytest.mark.django_db(transaction=True)
def test_rls_allows_own_tenant_insert(app_role, tenants):
    tenant_a, _ = tenants

    with app_role.connect() as conn:
        _set_tenant(conn, tenant_a.pk)
        conn.execute(f"INSERT INTO {TABLE} (name, tenant_id) VALUES ('own', %s)", [tenant_a.pk])

    assert _names(app_role, tenant_a.pk) == ["own"]


@pytest.mark.django_db(transaction=True)
def test_rls_blocks_update_and_delete_of_other_tenants_rows(app_role, tenants):
    tenant_a, tenant_b = tenants
    _seed(tenants)

    with app_role.connect() as conn:
        _set_tenant(conn, tenant_a.pk)
        update = conn.execute(
            f"UPDATE {TABLE} SET name = 'hijacked' WHERE tenant_id = %s", [tenant_b.pk]
        )
        assert update.rowcount == 0
        delete = conn.execute(f"DELETE FROM {TABLE} WHERE tenant_id = %s", [tenant_b.pk])
        assert delete.rowcount == 0

    assert _names(app_role, tenant_b.pk) == ["B1"]


@pytest.mark.django_db(transaction=True)
def test_rls_blocks_moving_a_row_to_another_tenant(app_role, tenants):
    """WITH CHECK must reject an UPDATE that would hand a row to a different tenant."""
    tenant_a, tenant_b = tenants
    _seed(tenants)

    with app_role.connect() as conn:
        _set_tenant(conn, tenant_a.pk)
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            conn.execute(f"UPDATE {TABLE} SET tenant_id = %s WHERE name = 'A1'", [tenant_b.pk])


@pytest.mark.django_db(transaction=True)
def test_default_connection_visibility_matches_its_rls_privileges(tenants):
    """Documents why tenant_plane_check_rls refuses a superuser or BYPASSRLS role."""
    _seed(tenants)

    with connections["default"].cursor() as cursor:
        cursor.execute("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user")
        bypasses_rls = cursor.fetchone()[0]
        cursor.execute(f"SELECT count(*) FROM {TABLE}")
        visible_without_tenant_setting = cursor.fetchone()[0]

    # A superuser or BYPASSRLS role sees every row; any other role sees none without a tenant.
    assert visible_without_tenant_setting == (3 if bypasses_rls else 0)
