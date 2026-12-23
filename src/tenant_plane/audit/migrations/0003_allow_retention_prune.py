from django.db import migrations

ALLOW_PRUNE_FUNCTION_SQL = """
CREATE OR REPLACE FUNCTION tenant_plane_audit_reject_mutation()
RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE'
       AND current_setting('tenant_plane.audit_allow_prune', true) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'Audit table % is append-only: % operations are forbidden', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;
"""

RESTORE_STRICT_FUNCTION_SQL = """
CREATE OR REPLACE FUNCTION tenant_plane_audit_reject_mutation()
RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'Audit table % is append-only: % operations are forbidden', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;
"""


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012
        ("tenant_plane_audit", "0002_append_only_triggers"),
    ]

    operations = [  # noqa: RUF012
        migrations.RunSQL(
            sql=ALLOW_PRUNE_FUNCTION_SQL,
            reverse_sql=RESTORE_STRICT_FUNCTION_SQL,
        ),
    ]
