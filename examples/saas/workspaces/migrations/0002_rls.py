from django.db import migrations

from tenant_plane.api import EnableTenantRLS


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012
        ("workspaces", "0001_initial"),
    ]

    operations = [  # noqa: RUF012
        EnableTenantRLS("workspaces.Project"),
        EnableTenantRLS("workspaces.Invoice"),
    ]
