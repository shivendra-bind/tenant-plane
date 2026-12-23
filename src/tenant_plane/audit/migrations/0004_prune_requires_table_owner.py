from django.db import migrations

# The prune flag is an ordinary setting that any role can switch on, so it cannot authorize a delete
# by itself. The role must also be the table owner (or a member of the owning role).
OWNER_ONLY_SQL = """
CREATE OR REPLACE FUNCTION tenant_plane_audit_reject_mutation()
RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE'
       AND current_setting('tenant_plane.audit_allow_prune', true) = 'on'
       AND pg_has_role(
           current_user, (SELECT relowner FROM pg_class WHERE oid = TG_RELID), 'USAGE'
       ) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'Audit table % is append-only: % operations are forbidden', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;
"""

FLAG_ONLY_SQL = """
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


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012
        ("tenant_plane_audit", "0003_allow_retention_prune"),
    ]

    operations = [  # noqa: RUF012
        migrations.RunSQL(sql=OWNER_ONLY_SQL, reverse_sql=FLAG_ONLY_SQL),
    ]
