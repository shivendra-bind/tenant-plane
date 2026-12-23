from django.db import migrations

from tenant_plane.tenancy.rls.operations import AddTenantUnitConstraints


class Migration(migrations.Migration):
    """Backfill the unit foreign keys on databases migrated before ``EnableTenantRLS`` added them."""

    dependencies = [  # noqa: RUF012
        ("tenant_plane_org", "0003_alter_membership_valid"),
    ]

    operations = [  # noqa: RUF012
        AddTenantUnitConstraints("tenant_plane_org.Membership"),
    ]
