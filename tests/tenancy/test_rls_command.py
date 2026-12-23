from typing import Any
from unittest.mock import MagicMock, Mock

import pytest
from django.core.management.base import CommandError
from django.db import connections as django_connections

from tenant_plane.tenancy.management.commands import tenant_plane_check_rls
from tenant_plane.tenancy.management.commands.tenant_plane_check_rls import Command


def _connection(vendor: str, role: tuple[bool, bool] | None) -> Any:
    connection = Mock()
    connection.vendor = vendor
    connection.data_types = django_connections["default"].data_types
    connection.cursor.return_value = MagicMock()
    cursor = connection.cursor.return_value.__enter__.return_value
    cursor.fetchone.return_value = role
    return connection


def test_check_rls_rejects_non_postgresql_database(monkeypatch):
    connection = _connection("sqlite", None)
    monkeypatch.setattr(
        "tenant_plane.tenancy.management.commands.tenant_plane_check_rls.connections",
        {"replica": connection},
    )

    with pytest.raises(CommandError, match="requires PostgreSQL"):
        Command().handle(database="replica")


@pytest.mark.parametrize("role", [(True, False), (False, True)])
def test_check_rls_rejects_superuser_or_bypass_role(monkeypatch, role):
    connection = _connection("postgresql", role)
    monkeypatch.setattr(
        "tenant_plane.tenancy.management.commands.tenant_plane_check_rls.connections",
        {"replica": connection},
    )

    with pytest.raises(CommandError, match="neither a superuser nor have BYPASSRLS"):
        Command().handle(database="replica")


EXPECTED_EXPRESSION = (
    "(tenant_id = (NULLIF(current_setting('tenant_plane.tenant_id'::text, true), "
    "''::text))::bigint)"
)


def test_check_rls_accepts_the_expected_forced_policy(monkeypatch):
    from tests.project.models import TenantRecord

    connection = _connection("postgresql", (False, False))
    cursor = connection.cursor.return_value.__enter__.return_value
    policy_expression = EXPECTED_EXPRESSION
    cursor.fetchone.side_effect = [
        (False, False),
        (True, True, True, "*", policy_expression, policy_expression),
    ]
    connection.ops.quote_name.side_effect = lambda name: f'"{name}"'
    monkeypatch.setattr(tenant_plane_check_rls, "connections", {"replica": connection})
    monkeypatch.setattr("django.apps.apps.get_models", lambda: [TenantRecord])
    monkeypatch.setattr(
        tenant_plane_check_rls,
        "get_tenant_model",
        lambda: TenantRecord._meta.get_field("tenant").related_model,
    )

    Command().handle(database="replica")

    assert cursor.execute.call_args_list[-1].args[1] == [f'"{TenantRecord._meta.db_table}"']


def test_check_rls_rejects_a_policy_that_casts_the_column(monkeypatch):
    from tests.project.models import TenantRecord

    connection = _connection("postgresql", (False, False))
    cursor = connection.cursor.return_value.__enter__.return_value
    old_form = (
        "(tenant_id)::text = NULLIF(current_setting('tenant_plane.tenant_id'::text, true), "
        "''::text)"
    )
    cursor.fetchone.side_effect = [
        (False, False),
        (True, True, True, "*", old_form, old_form),
    ]
    connection.ops.quote_name.side_effect = lambda name: f'"{name}"'
    monkeypatch.setattr(tenant_plane_check_rls, "connections", {"replica": connection})
    monkeypatch.setattr("django.apps.apps.get_models", lambda: [TenantRecord])
    monkeypatch.setattr(
        tenant_plane_check_rls,
        "get_tenant_model",
        lambda: TenantRecord._meta.get_field("tenant").related_model,
    )

    with pytest.raises(CommandError, match="Tenant RLS is missing or incomplete"):
        Command().handle(database="replica")


def test_check_rls_rejects_a_broad_policy_expression(monkeypatch):
    from tests.project.models import TenantRecord

    connection = _connection("postgresql", (False, False))
    cursor = connection.cursor.return_value.__enter__.return_value
    cursor.fetchone.side_effect = [
        (False, False),
        (True, True, True, "*", "true", "true"),
    ]
    connection.ops.quote_name.side_effect = lambda name: f'"{name}"'
    monkeypatch.setattr(tenant_plane_check_rls, "connections", {"replica": connection})
    monkeypatch.setattr("django.apps.apps.get_models", lambda: [TenantRecord])
    monkeypatch.setattr(
        tenant_plane_check_rls,
        "get_tenant_model",
        lambda: TenantRecord._meta.get_field("tenant").related_model,
    )

    with pytest.raises(CommandError, match="Tenant RLS is missing or incomplete"):
        Command().handle(database="replica")
