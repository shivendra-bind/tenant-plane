from django.db import migrations

from tenant_plane.api import EnableTenantRLS


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012
        ("tests_project", "0001_initial"),
    ]

    operations = [  # noqa: RUF012
        EnableTenantRLS("tests_project.TenantRecord"),
    ]
