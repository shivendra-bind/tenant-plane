from __future__ import annotations

import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012
        ("workspaces", "0002_rls"),
        ("tenant_plane_org", "0003_alter_membership_valid"),
        migrations.swappable_dependency(
            getattr(settings, "TENANT_PLANE_TENANT_MODEL", "tenant_plane_tenancy.Tenant")
        ),
        migrations.swappable_dependency(
            getattr(settings, "TENANT_PLANE_MEMBERSHIP_MODEL", "tenant_plane_org.Membership")
        ),
    ]

    operations = [  # noqa: RUF012
        migrations.CreateModel(
            name="Document",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name="ID",
                    ),
                ),
                ("title", models.CharField(max_length=200)),
                ("content", models.TextField(blank=True, default="")),
                (
                    "status",
                    models.CharField(
                        choices=[
                            ("draft", "Draft"),
                            ("published", "Published"),
                            ("archived", "Archived"),
                        ],
                        default="draft",
                        max_length=20,
                    ),
                ),
                ("is_locked", models.BooleanField(default=False)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "creator",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name="+",
                        to=getattr(
                            settings,
                            "TENANT_PLANE_MEMBERSHIP_MODEL",
                            "tenant_plane_org.Membership",
                        ),
                    ),
                ),
                (
                    "tenant",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name="+",
                        to=getattr(
                            settings,
                            "TENANT_PLANE_TENANT_MODEL",
                            "tenant_plane_tenancy.Tenant",
                        ),
                    ),
                ),
                (
                    "unit",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name="+",
                        to="tenant_plane_org.orgunit",
                    ),
                ),
            ],
            options={
                "abstract": False,
            },
        ),
    ]
