from django.contrib.postgres.operations import CreateExtension
from django.db import migrations


class EnsureExtension(CreateExtension):
    """Create a PostgreSQL extension if missing, and never drop it on reverse.

    Extensions are database-wide and may be used by other schemas or apps, so
    unapplying this migration must not remove them.
    """

    def database_backwards(self, app_label, schema_editor, from_state, to_state):  # type: ignore[no-untyped-def]
        return None


class Migration(migrations.Migration):
    initial = True

    dependencies = []  # noqa: RUF012

    operations = [  # noqa: RUF012
        EnsureExtension("btree_gist"),
        EnsureExtension("ltree"),
    ]
