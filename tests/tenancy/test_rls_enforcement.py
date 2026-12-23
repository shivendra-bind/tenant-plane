"""`tenant_plane_check_rls` and `EnableTenantRLS` against a real PostgreSQL database."""

from __future__ import annotations

from collections.abc import Iterator
from io import StringIO

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from tests.tenancy.conftest import AppRole

from tenant_plane.api import EnableTenantRLS

COMMAND_MODULE = "tenant_plane.tenancy.management.commands.tenant_plane_check_rls"
TABLE = "tests_project_tenantrecord"
POLICY = "tenant_plane_tenant_isolation"
PREDICATE = "tenant_id = (NULLIF(current_setting('tenant_plane.tenant_id', true), ''))::bigint"

# Migration operations and schema tampering need table ownership.
pytestmark = pytest.mark.owner_only


def _rls_state() -> tuple[bool, bool, int]:
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT c.relrowsecurity, c.relforcerowsecurity, "
            "(SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid) "
            "FROM pg_class c WHERE c.oid = to_regclass(%s)",
            [TABLE],
        )
        row = cursor.fetchone()
    return bool(row[0]), bool(row[1]), int(row[2])


@pytest.fixture
def restore_rls() -> Iterator[None]:
    """Re-run the RLS migration after a test that altered the table's RLS configuration."""
    yield
    call_command("migrate", "tests_project", "0001", verbosity=0)
    call_command("migrate", "tests_project", verbosity=0)


def _run_check(monkeypatch: pytest.MonkeyPatch, role: AppRole) -> str:
    wrapper = role.django_connection()
    monkeypatch.setattr(f"{COMMAND_MODULE}.connections", {"app": wrapper})
    stdout = StringIO()
    try:
        call_command("tenant_plane_check_rls", database="app", stdout=stdout)
    finally:
        wrapper.close()
    return stdout.getvalue()


def _alter(*statements: str) -> None:
    with connection.cursor() as cursor:
        for statement in statements:
            cursor.execute(statement)


@pytest.mark.django_db(transaction=True)
def test_check_rls_passes_for_correctly_configured_tables(app_role, monkeypatch):
    assert "All tenant-scoped tables have forced RLS" in _run_check(monkeypatch, app_role)


BROKEN_CONFIGURATIONS = {
    # The pre-index-friendly form: casting the column defeats an index on tenant_id.
    "column cast to text": [
        f"DROP POLICY {POLICY} ON {TABLE}",
        (
            f"CREATE POLICY {POLICY} ON {TABLE} USING (tenant_id::text = "
            "NULLIF(current_setting('tenant_plane.tenant_id', true), '')) "
            "WITH CHECK (tenant_id::text = "
            "NULLIF(current_setting('tenant_plane.tenant_id', true), ''))"
        ),
    ],
    "policy dropped": [f"DROP POLICY {POLICY} ON {TABLE}"],
    "force removed": [f"ALTER TABLE {TABLE} NO FORCE ROW LEVEL SECURITY"],
    "rls disabled": [f"ALTER TABLE {TABLE} DISABLE ROW LEVEL SECURITY"],
    "permissive policy": [
        f"DROP POLICY {POLICY} ON {TABLE}",
        f"CREATE POLICY {POLICY} ON {TABLE} USING (true) WITH CHECK (true)",
    ],
    "select-only policy": [
        f"DROP POLICY {POLICY} ON {TABLE}",
        f"CREATE POLICY {POLICY} ON {TABLE} FOR SELECT USING ({PREDICATE})",
    ],
    "missing WITH CHECK": [
        f"DROP POLICY {POLICY} ON {TABLE}",
        f"CREATE POLICY {POLICY} ON {TABLE} USING ({PREDICATE})",
    ],
}


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("statements", BROKEN_CONFIGURATIONS.values(), ids=BROKEN_CONFIGURATIONS)
def test_check_rls_fails_for_removed_or_incomplete_configuration(
    app_role, monkeypatch, restore_rls, statements
):
    _alter(*statements)

    with pytest.raises(CommandError, match=r"tests_project\.TenantRecord"):
        _run_check(monkeypatch, app_role)


@pytest.mark.django_db(transaction=True)
@pytest.mark.django_db(transaction=True)
def test_policy_compares_the_unmodified_tenant_column(restore_rls):
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT pg_get_expr(p.polqual, p.polrelid) FROM pg_policy p "
            "JOIN pg_class c ON c.oid = p.polrelid WHERE c.relname = %s AND p.polname = %s",
            [TABLE, POLICY],
        )
        (expression,) = cursor.fetchone()

    assert "tenant_id = " in expression
    assert "tenant_id)" not in expression


@pytest.mark.django_db(transaction=True)
def test_migration_round_trip_removes_and_restores_rls(restore_rls):
    assert _rls_state() == (True, True, 1)

    call_command("migrate", "tests_project", "0001", verbosity=0)
    assert _rls_state() == (False, False, 0)

    call_command("migrate", "tests_project", verbosity=0)
    assert _rls_state() == (True, True, 1)


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize(
    ("model_name", "app_label"),
    [
        ("tests_project.TenantRecord", "unrelated_app"),
        ("TenantRecord", "tests_project"),
    ],
)
def test_operation_is_idempotent_and_resolves_model_names(model_name, app_label):
    state = MigrationExecutor(connection).loader.project_state()
    operation = EnableTenantRLS(model_name)

    with connection.schema_editor() as editor:
        operation.database_forwards(app_label, editor, state, state)
        operation.database_forwards(app_label, editor, state, state)

    assert _rls_state() == (True, True, 1)


@pytest.mark.django_db(transaction=True)
def test_operation_rejects_model_without_exactly_one_tenant_relation():
    state = MigrationExecutor(connection).loader.project_state()

    with (
        pytest.raises(ValueError, match="exactly one tenant relation"),
        connection.schema_editor() as editor,
    ):
        EnableTenantRLS("tests_project_users.User").database_forwards(
            "tests_project", editor, state, state
        )
