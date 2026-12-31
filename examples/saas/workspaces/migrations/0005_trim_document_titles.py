from __future__ import annotations

from typing import Any

from django.conf import settings
from django.db import migrations
from django.db.models.functions import Trim

from tenant_plane.api import context


def trim_titles(apps: Any, schema_editor: Any) -> None:
    """Strip spaces around document titles, one tenant at a time.

    The migrator owns the tables, but row-level security is forced, so it applies here too. Without
    ``context(tenant)`` the update would match no rows, raise nothing, and be recorded as applied.
    """
    document_model = apps.get_model("workspaces", "Document")
    for tenant in apps.get_model(settings.TENANT_PLANE_TENANT_MODEL).objects.all():
        with context(tenant):
            document_model.objects.update(title=Trim("title"))


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012
        ("workspaces", "0004_document_rls"),
    ]

    operations = [  # noqa: RUF012
        migrations.RunPython(trim_titles, migrations.RunPython.noop),
    ]
