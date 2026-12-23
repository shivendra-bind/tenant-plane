from typing import Any

from django.apps import apps
from django.core.management.base import BaseCommand, CommandError
from django.db import connections, models

from tenant_plane.tenancy.models import TenantScopedModel, get_tenant_model


class Command(BaseCommand):
    help = "Check that every tenant-scoped table has forced RLS and a tenant policy."

    def handle(self, *args: Any, **options: Any) -> None:
        connection = connections[options["database"]]
        if connection.vendor != "postgresql":
            raise CommandError("tenant_plane_check_rls requires PostgreSQL.")

        failures = []
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT rolsuper, rolbypassrls
                FROM pg_roles
                WHERE rolname = current_user
                """
            )
            role = cursor.fetchone()
            if role is None or any(role):
                raise CommandError(
                    "The database role must be neither a superuser nor have BYPASSRLS."
                )
            tenant_model = get_tenant_model()
            for model in apps.get_models():
                if (
                    model._meta.abstract
                    or model._meta.proxy
                    or not model._meta.managed
                    or not issubclass(model, TenantScopedModel)
                ):
                    continue
                tenant_fields = [
                    field
                    for field in model._meta.fields
                    if isinstance(field, models.ForeignKey) and field.related_model == tenant_model
                ]
                if not tenant_fields:
                    continue
                cursor.execute(
                    """
                    SELECT c.relrowsecurity, c.relforcerowsecurity,
                           c.relowner <> (SELECT oid FROM pg_roles WHERE rolname = current_user),
                           p.polcmd,
                           pg_get_expr(p.polqual, p.polrelid),
                           pg_get_expr(p.polwithcheck, p.polrelid)
                    FROM pg_class c
                    LEFT JOIN pg_policy p
                      ON p.polrelid = c.oid
                     AND p.polname = 'tenant_plane_tenant_isolation'
                    WHERE c.oid = to_regclass(%s)
                    """,
                    [connection.ops.quote_name(model._meta.db_table)],
                )
                row = cursor.fetchone()
                tenant_column = tenant_fields[0].column
                key_type = tenant_fields[0].target_field.db_type(connection)
                if (
                    row is None
                    or row[0] is not True
                    or row[1] is not True
                    or row[2] is not True
                    or row[3] != "*"
                    or not all(
                        expression
                        and tenant_column in expression
                        and "current_setting('tenant_plane.tenant_id'" in expression
                        and "nullif(" in expression.lower()
                        and f"::{key_type}" in expression
                        and expression.count("=") == 1
                        and " or " not in expression.lower()
                        for expression in row[4:]
                    )
                    or row[4] != row[5]
                ):
                    failures.append(model._meta.label)
        if failures:
            raise CommandError(
                "Tenant RLS is missing or incomplete for: " + ", ".join(sorted(failures))
            )
        self.stdout.write(self.style.SUCCESS("All tenant-scoped tables have forced RLS."))

    def add_arguments(self, parser: Any) -> None:
        parser.add_argument("--database", default="default")
