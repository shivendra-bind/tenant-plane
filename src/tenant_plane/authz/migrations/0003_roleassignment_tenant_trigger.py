from __future__ import annotations

from typing import Any

from django.conf import settings
from django.db import migrations


def _membership_model_label() -> str:
    return str(getattr(settings, "TENANT_PLANE_MEMBERSHIP_MODEL", "tenant_plane_org.Membership"))


def create_trigger(apps: Any, schema_editor: Any) -> None:
    if schema_editor.connection.vendor != "postgresql":
        return
    mem_app, mem_name = _membership_model_label().split(".", maxsplit=1)
    quote = schema_editor.quote_name
    membership_table = quote(apps.get_model(mem_app, mem_name)._meta.db_table)
    group_table = quote(apps.get_model("tenant_plane_authz", "Group")._meta.db_table)
    unit_table = quote(apps.get_model("tenant_plane_org", "OrgUnit")._meta.db_table)
    role_table = quote(apps.get_model("tenant_plane_authz", "Role")._meta.db_table)
    ra_table = quote(apps.get_model("tenant_plane_authz", "RoleAssignment")._meta.db_table)

    schema_editor.execute(
        f"""
        CREATE OR REPLACE FUNCTION tenant_plane_authz_check_roleassignment() RETURNS trigger AS $$
        DECLARE
            role_tenant_id BIGINT;
        BEGIN
            IF NEW.membership_id IS NOT NULL AND (
                SELECT tenant_id FROM {membership_table} WHERE id = NEW.membership_id
            ) IS DISTINCT FROM NEW.tenant_id THEN
                RAISE EXCEPTION 'role assignment membership must belong to the assignment tenant' USING ERRCODE = '23514';
            END IF;
            IF NEW.granted_by_id IS NOT NULL AND (
                SELECT tenant_id FROM {membership_table} WHERE id = NEW.granted_by_id
            ) IS DISTINCT FROM NEW.tenant_id THEN
                RAISE EXCEPTION 'role assignment granted_by must belong to the assignment tenant' USING ERRCODE = '23514';
            END IF;
            IF NEW.group_id IS NOT NULL AND (
                SELECT tenant_id FROM {group_table} WHERE id = NEW.group_id
            ) IS DISTINCT FROM NEW.tenant_id THEN
                RAISE EXCEPTION 'role assignment group must belong to the assignment tenant' USING ERRCODE = '23514';
            END IF;
            IF NEW.unit_id IS NOT NULL AND (
                SELECT tenant_id FROM {unit_table} WHERE id = NEW.unit_id
            ) IS DISTINCT FROM NEW.tenant_id THEN
                RAISE EXCEPTION 'role assignment unit must belong to the assignment tenant' USING ERRCODE = '23514';
            END IF;
            SELECT tenant_id INTO role_tenant_id FROM {role_table} WHERE id = NEW.role_id;
            IF role_tenant_id IS NOT NULL AND role_tenant_id IS DISTINCT FROM NEW.tenant_id THEN
                RAISE EXCEPTION 'role assignment role must be a system role or belong to the assignment tenant' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;

        CREATE TRIGGER tenant_plane_authz_roleassignment_check
        AFTER INSERT OR UPDATE OF
            tenant_id,
            membership_id,
            group_id,
            unit_id,
            role_id,
            granted_by_id
        ON {ra_table}
        FOR EACH ROW EXECUTE FUNCTION tenant_plane_authz_check_roleassignment();
        """
    )


def drop_trigger(apps: Any, schema_editor: Any) -> None:
    if schema_editor.connection.vendor != "postgresql":
        return
    ra_table = schema_editor.quote_name(
        apps.get_model("tenant_plane_authz", "RoleAssignment")._meta.db_table
    )
    schema_editor.execute(
        f"""
        DROP TRIGGER IF EXISTS tenant_plane_authz_roleassignment_check ON {ra_table};
        DROP FUNCTION IF EXISTS tenant_plane_authz_check_roleassignment();
        """
    )


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012
        ("tenant_plane_authz", "0002_rls"),
        migrations.swappable_dependency(_membership_model_label()),
    ]

    operations = [  # noqa: RUF012
        migrations.RunPython(create_trigger, drop_trigger),
    ]
