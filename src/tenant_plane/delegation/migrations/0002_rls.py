from django.db import migrations

from tenant_plane.tenancy.rls.operations import EnableTenantRLS


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012
        ("tenant_plane_delegation", "0001_initial"),
    ]

    operations = [  # noqa: RUF012
        migrations.RunSQL(
            sql="""
            ALTER TABLE tenant_plane_delegation_invitation
            ADD CONSTRAINT tenant_plane_delegation_invitation_valid_not_empty
            CHECK (NOT isempty(valid));

            CREATE OR REPLACE FUNCTION tenant_plane_delegation_check_invitation() RETURNS trigger AS $$
            DECLARE
                role_tenant_id BIGINT;
            BEGIN
                IF (SELECT tenant_id FROM tenant_plane_org_orgunit WHERE id = NEW.host_unit_id) IS DISTINCT FROM NEW.tenant_id THEN
                    RAISE EXCEPTION 'invitation host_unit must belong to the invitation tenant' USING ERRCODE = '23514';
                END IF;
                IF (SELECT tenant_id FROM tenant_plane_org_membership WHERE id = NEW.home_membership_id) IS DISTINCT FROM NEW.tenant_id THEN
                    RAISE EXCEPTION 'invitation home_membership must belong to the invitation tenant' USING ERRCODE = '23514';
                END IF;
                IF (SELECT tenant_id FROM tenant_plane_org_membership WHERE id = NEW.invited_by_id) IS DISTINCT FROM NEW.tenant_id THEN
                    RAISE EXCEPTION 'invitation invited_by must belong to the invitation tenant' USING ERRCODE = '23514';
                END IF;
                IF NEW.home_approved_by_id IS NOT NULL AND (
                    SELECT tenant_id FROM tenant_plane_org_membership WHERE id = NEW.home_approved_by_id
                ) IS DISTINCT FROM NEW.tenant_id THEN
                    RAISE EXCEPTION 'invitation home_approved_by must belong to the invitation tenant' USING ERRCODE = '23514';
                END IF;
                IF NEW.revoked_by_id IS NOT NULL AND (
                    SELECT tenant_id FROM tenant_plane_org_membership WHERE id = NEW.revoked_by_id
                ) IS DISTINCT FROM NEW.tenant_id THEN
                    RAISE EXCEPTION 'invitation revoked_by must belong to the invitation tenant' USING ERRCODE = '23514';
                END IF;
                IF NEW.sponsored_membership_id IS NOT NULL AND (
                    SELECT tenant_id FROM tenant_plane_org_membership WHERE id = NEW.sponsored_membership_id
                ) IS DISTINCT FROM NEW.tenant_id THEN
                    RAISE EXCEPTION 'invitation sponsored_membership must belong to the invitation tenant' USING ERRCODE = '23514';
                END IF;
                SELECT tenant_id INTO role_tenant_id FROM tenant_plane_authz_role WHERE id = NEW.role_id;
                IF role_tenant_id IS NOT NULL AND role_tenant_id IS DISTINCT FROM NEW.tenant_id THEN
                    RAISE EXCEPTION 'invitation role must be a system role or belong to the invitation tenant' USING ERRCODE = '23514';
                END IF;
                IF NEW.role_assignment_id IS NOT NULL AND (
                    SELECT tenant_id FROM tenant_plane_authz_roleassignment WHERE id = NEW.role_assignment_id
                ) IS DISTINCT FROM NEW.tenant_id THEN
                    RAISE EXCEPTION 'invitation role_assignment must belong to the invitation tenant' USING ERRCODE = '23514';
                END IF;
                RETURN NEW;
            END;
            $$ LANGUAGE plpgsql;

            CREATE TRIGGER tenant_plane_delegation_invitation_check
            AFTER INSERT OR UPDATE OF
                tenant_id,
                host_unit_id,
                home_membership_id,
                invited_by_id,
                home_approved_by_id,
                revoked_by_id,
                sponsored_membership_id,
                role_id,
                role_assignment_id
            ON tenant_plane_delegation_invitation
            FOR EACH ROW EXECUTE FUNCTION tenant_plane_delegation_check_invitation();
            """,
            reverse_sql="""
            DROP TRIGGER IF EXISTS tenant_plane_delegation_invitation_check ON tenant_plane_delegation_invitation;
            DROP FUNCTION IF EXISTS tenant_plane_delegation_check_invitation();
            ALTER TABLE tenant_plane_delegation_invitation
            DROP CONSTRAINT IF EXISTS tenant_plane_delegation_invitation_valid_not_empty;
            """,
        ),
        EnableTenantRLS("tenant_plane_delegation.Invitation"),
    ]
