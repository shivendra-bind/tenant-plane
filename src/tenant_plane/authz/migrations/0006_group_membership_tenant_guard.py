from __future__ import annotations

from typing import Any

from django.conf import settings
from django.db import migrations

from tenant_plane.tenancy.rls.operations import AddTenantUnitConstraints

POLICY = "tenant_plane_tenant_isolation"
FUNCTION = "tenant_plane_authz_check_group_membership"
TRIGGER = "tenant_plane_authz_group_membership_check"


def _membership_model_label() -> str:
    return str(getattr(settings, "TENANT_PLANE_MEMBERSHIP_MODEL", "tenant_plane_org.Membership"))


def _tables(apps: Any, schema_editor: Any) -> tuple[Any, ...]:
    group = apps.get_model("tenant_plane_authz", "Group")
    membership = apps.get_model(*_membership_model_label().split(".", maxsplit=1))
    field = group._meta.get_field("memberships")
    quote = schema_editor.quote_name
    tenant_field = group._meta.get_field("tenant")
    return (
        quote(field.remote_field.through._meta.db_table),
        quote(group._meta.db_table),
        quote(membership._meta.db_table),
        quote(field.m2m_column_name()),
        quote(field.m2m_reverse_name()),
        tenant_field.target_field.db_type(schema_editor.connection),
    )


def create_guard(apps: Any, schema_editor: Any) -> None:
    if schema_editor.connection.vendor != "postgresql":
        return
    through, group, membership, group_col, membership_col, pk_type = _tables(apps, schema_editor)
    predicate = (
        f"EXISTS (SELECT 1 FROM {group} g WHERE g.id = {through}.{group_col} AND g.tenant_id = "
        f"(NULLIF(current_setting('tenant_plane.tenant_id', true), ''))::{pk_type})"
    )
    schema_editor.execute(
        f"""
        CREATE OR REPLACE FUNCTION {FUNCTION}() RETURNS trigger AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM {group} g JOIN {membership} m ON m.tenant_id = g.tenant_id
                WHERE g.id = NEW.{group_col} AND m.id = NEW.{membership_col}
            ) THEN
                RAISE EXCEPTION 'a group member must belong to the group tenant'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;

        CREATE TRIGGER {TRIGGER}
        AFTER INSERT OR UPDATE ON {through}
        FOR EACH ROW EXECUTE FUNCTION {FUNCTION}();
        """
    )
    schema_editor.execute(f"ALTER TABLE {through} ENABLE ROW LEVEL SECURITY")
    schema_editor.execute(f"ALTER TABLE {through} FORCE ROW LEVEL SECURITY")
    schema_editor.execute(
        f"CREATE POLICY {POLICY} ON {through} USING ({predicate}) WITH CHECK ({predicate})"
    )


def drop_guard(apps: Any, schema_editor: Any) -> None:
    if schema_editor.connection.vendor != "postgresql":
        return
    through = _tables(apps, schema_editor)[0]
    schema_editor.execute(f"DROP POLICY IF EXISTS {POLICY} ON {through}")
    schema_editor.execute(f"ALTER TABLE {through} NO FORCE ROW LEVEL SECURITY")
    schema_editor.execute(f"ALTER TABLE {through} DISABLE ROW LEVEL SECURITY")
    schema_editor.execute(f"DROP TRIGGER IF EXISTS {TRIGGER} ON {through}")
    schema_editor.execute(f"DROP FUNCTION IF EXISTS {FUNCTION}()")


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012
        ("tenant_plane_authz", "0005_group_mode_group_rule_and_more"),
        migrations.swappable_dependency(_membership_model_label()),
    ]

    operations = [  # noqa: RUF012
        migrations.RunPython(create_guard, drop_guard),
        AddTenantUnitConstraints("tenant_plane_authz.RoleAssignment"),
    ]
