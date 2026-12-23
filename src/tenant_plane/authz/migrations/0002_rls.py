from django.db import migrations

from tenant_plane.tenancy.rls.operations import EnableTenantRLS


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012
        ("tenant_plane_authz", "0001_initial"),
    ]

    operations = [  # noqa: RUF012
        EnableTenantRLS("tenant_plane_authz.Group"),
        EnableTenantRLS("tenant_plane_authz.RoleAssignment"),
    ]
