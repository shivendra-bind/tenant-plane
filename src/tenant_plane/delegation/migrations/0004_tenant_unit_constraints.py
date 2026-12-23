from django.db import migrations

from tenant_plane.tenancy.rls.operations import AddTenantUnitConstraints


class Migration(migrations.Migration):
    """Backfill the unit foreign keys on databases migrated before ``EnableTenantRLS`` added them."""

    dependencies = [  # noqa: RUF012
        ("tenant_plane_delegation", "0003_invitation_resource_unit"),
    ]

    operations = [  # noqa: RUF012
        AddTenantUnitConstraints("tenant_plane_delegation.Invitation"),
    ]
