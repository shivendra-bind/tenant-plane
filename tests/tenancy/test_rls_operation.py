from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest
from django.db import connections
from tests.project.models import TenantRecord

from tenant_plane.api import EnableTenantRLS


def _migration_state() -> Any:
    return SimpleNamespace(
        apps=SimpleNamespace(get_model=lambda app_label, model_name: TenantRecord)
    )


def _schema_editor(vendor: str = "postgresql") -> Any:
    editor = Mock()
    editor.connection.vendor = vendor
    editor.connection.alias = "default"
    # Field.db_type(connection) reads the backend's type map; use Postgres's real one.
    editor.connection.data_types = connections["default"].data_types
    editor.quote_name.side_effect = lambda value: f'"{value}"'
    return editor


def test_enable_tenant_rls_forward_and_backward_are_idempotent():
    operation = EnableTenantRLS("tests_project.TenantRecord")
    editor = _schema_editor()
    state = _migration_state()

    operation.database_forwards("tests_project", editor, state, state)
    operation.database_forwards("tests_project", editor, state, state)
    forward_sql = [call.args[0] for call in editor.execute.call_args_list]

    assert sum(sql.startswith("DROP POLICY IF EXISTS") for sql in forward_sql) == 2
    predicates = [sql for sql in forward_sql if sql.startswith("CREATE POLICY")]
    # Applied twice above (idempotence), so two identical policies are created.
    assert len(predicates) == 2
    for predicate in predicates:
        assert '"tenant_id" = (NULLIF(current_setting(' in predicate
        assert "::bigint" in predicate
        # The column itself must never be cast, or Postgres cannot use an index on tenant_id.
        assert '"tenant_id"::' not in predicate

    editor.execute.reset_mock()
    operation.database_backwards("tests_project", editor, state, state)
    backward_sql = [call.args[0] for call in editor.execute.call_args_list]

    assert backward_sql[0].startswith("DROP POLICY IF EXISTS")
    assert backward_sql[-1].endswith("DISABLE ROW LEVEL SECURITY")
    assert operation.deconstruct() == (
        "EnableTenantRLS",
        ["tests_project.TenantRecord"],
        {},
    )


@pytest.mark.parametrize(
    ("vendor", "router_allows"),
    [("sqlite", True), ("postgresql", False)],
    ids=["non-postgresql-vendor", "router-disallows-migration"],
)
def test_enable_tenant_rls_skips_unavailable_database_operations(
    monkeypatch, vendor, router_allows
):
    # The migration router decides per database; the schema editor has no such hook.
    monkeypatch.setattr(
        "tenant_plane.tenancy.rls.operations.router.allow_migrate_model",
        lambda alias, model: router_allows,
    )
    state = _migration_state()
    editor = _schema_editor(vendor=vendor)
    operation = EnableTenantRLS("tests_project.TenantRecord")

    operation.database_forwards("tests_project", editor, state, state)
    operation.database_backwards("tests_project", editor, state, state)

    editor.execute.assert_not_called()
