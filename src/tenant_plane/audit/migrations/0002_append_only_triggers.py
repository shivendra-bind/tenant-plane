from django.db import migrations

CREATE_APPEND_ONLY_TRIGGERS_SQL = """
CREATE OR REPLACE FUNCTION tenant_plane_audit_reject_mutation()
RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'Audit table % is append-only: % operations are forbidden', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER tenant_plane_audit_decisionlog_append_only
    BEFORE UPDATE OR DELETE ON "tenant_plane_audit_decisionlog"
    FOR EACH ROW EXECUTE FUNCTION tenant_plane_audit_reject_mutation();

CREATE TRIGGER tenant_plane_audit_changelog_append_only
    BEFORE UPDATE OR DELETE ON "tenant_plane_audit_changelog"
    FOR EACH ROW EXECUTE FUNCTION tenant_plane_audit_reject_mutation();
"""

DROP_APPEND_ONLY_TRIGGERS_SQL = """
DROP TRIGGER IF EXISTS tenant_plane_audit_decisionlog_append_only
    ON "tenant_plane_audit_decisionlog";
DROP TRIGGER IF EXISTS tenant_plane_audit_changelog_append_only
    ON "tenant_plane_audit_changelog";
DROP FUNCTION IF EXISTS tenant_plane_audit_reject_mutation();
"""


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012
        ("tenant_plane_audit", "0001_initial"),
    ]

    operations = [  # noqa: RUF012
        migrations.RunSQL(
            sql=CREATE_APPEND_ONLY_TRIGGERS_SQL,
            reverse_sql=DROP_APPEND_ONLY_TRIGGERS_SQL,
        ),
    ]
