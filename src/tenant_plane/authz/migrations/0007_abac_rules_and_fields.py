from __future__ import annotations

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012
        ("tenant_plane_authz", "0006_group_membership_tenant_guard"),
    ]

    operations = [  # noqa: RUF012
        migrations.AddField(
            model_name="role",
            name="policy_rules",
            field=models.JSONField(blank=True, default=list),
        ),
        migrations.AddField(
            model_name="roleassignment",
            name="allowed_fields",
            field=models.JSONField(blank=True, default=None, null=True),
        ),
    ]
