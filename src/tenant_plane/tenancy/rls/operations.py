from __future__ import annotations

import hashlib
from typing import Any

from django.apps import apps
from django.conf import settings
from django.db import models, router
from django.db.migrations.operations.base import Operation


class EnableTenantRLS(Operation):
    reduces_to_sql = True
    reversible = True

    def __init__(self, model_name: str) -> None:
        self.model_name = model_name

    def state_forwards(self, app_label: str, state: Any) -> None:
        return None

    def _model(self, app_label: str, state: Any) -> type[models.Model]:
        if "." in self.model_name:
            model_app_label, model_name = self.model_name.split(".", maxsplit=1)
        else:
            model_app_label, model_name = app_label, self.model_name
        model = state.apps.get_model(model_app_label, model_name)
        if not isinstance(model, type) or not issubclass(model, models.Model):
            raise TypeError(f"Unable to resolve model {model_app_label}.{model_name}")
        return model

    @staticmethod
    def _tenant_field(model: type[models.Model]) -> models.ForeignKey[Any, Any]:
        tenant_model = apps.get_model(
            getattr(settings, "TENANT_PLANE_TENANT_MODEL", "tenant_plane_tenancy.Tenant")
        )
        tenant_fields = [
            field
            for field in model._meta.fields
            if isinstance(field, models.ForeignKey)
            and field.related_model is not None
            and field.related_model._meta.label_lower == tenant_model._meta.label_lower
        ]
        if len(tenant_fields) != 1:
            raise ValueError(f"{model._meta.label} must have exactly one tenant relation")
        return tenant_fields[0]

    @staticmethod
    def _unit_fields(model: type[models.Model]) -> list[models.ForeignKey[Any, Any]]:
        if model._meta.label_lower == "tenant_plane_org.orgunit":
            return []
        return [
            field
            for field in model._meta.fields
            if isinstance(field, models.ForeignKey)
            and field.related_model is not None
            and field.related_model._meta.label_lower == "tenant_plane_org.orgunit"
        ]

    @staticmethod
    def _unit_fk_constraint_name(db_table: str, column: str) -> str:
        name = f"tp_unit_fk_{db_table}_{column}"
        if len(name) <= 63:
            return name
        digest = hashlib.md5(name.encode("utf-8"), usedforsecurity=False).hexdigest()[:8]
        return f"{name[:54]}_{digest}"

    def _add_unit_constraints(self, schema_editor: Any, model: type[models.Model]) -> None:
        unit_fields = self._unit_fields(model)
        if not unit_fields:
            return
        table = schema_editor.quote_name(model._meta.db_table)
        table_literal = table.replace("'", "''")
        tenant_column = schema_editor.quote_name(self._tenant_field(model).column)
        for unit_field in unit_fields:
            unit_col = schema_editor.quote_name(unit_field.column)
            orgunit_table = schema_editor.quote_name(unit_field.related_model._meta.db_table)
            name = self._unit_fk_constraint_name(model._meta.db_table, unit_field.column)
            name_literal = name.replace("'", "''")
            orgunit_literal = orgunit_table.replace("'", "''")
            # Postgres checks existing rows with a query that forced RLS also applies to when the
            # owner is a plain role. It would see no rows and accept the key whatever they hold, so
            # FORCE is lifted for this one statement, which restores it or rolls back as a whole.
            schema_editor.execute(
                f"""
                DO $$
                DECLARE
                    forced regclass[];
                    target regclass;
                BEGIN
                    IF NOT EXISTS (
                        SELECT 1 FROM pg_constraint
                        WHERE conname = '{name_literal}'
                          AND conrelid = to_regclass('{table_literal}')
                    ) THEN
                        SELECT coalesce(array_agg(c.oid::regclass), '{{}}') INTO forced
                        FROM pg_class c
                        WHERE c.oid IN (
                                to_regclass('{table_literal}'), to_regclass('{orgunit_literal}')
                            )
                          AND c.relforcerowsecurity
                          AND pg_has_role(current_user, c.relowner, 'USAGE');
                        FOREACH target IN ARRAY forced LOOP
                            EXECUTE 'ALTER TABLE ' || target || ' NO FORCE ROW LEVEL SECURITY';
                        END LOOP;
                        ALTER TABLE {table}
                        ADD CONSTRAINT {schema_editor.quote_name(name)}
                        FOREIGN KEY ({tenant_column}, {unit_col})
                        REFERENCES {orgunit_table} (tenant_id, id)
                        DEFERRABLE INITIALLY DEFERRED;
                        FOREACH target IN ARRAY forced LOOP
                            EXECUTE 'ALTER TABLE ' || target || ' FORCE ROW LEVEL SECURITY';
                        END LOOP;
                    END IF;
                END $$;
                """
            )

    def _drop_unit_constraints(self, schema_editor: Any, model: type[models.Model]) -> None:
        table = schema_editor.quote_name(model._meta.db_table)
        for unit_field in self._unit_fields(model):
            name = self._unit_fk_constraint_name(model._meta.db_table, unit_field.column)
            schema_editor.execute(
                f"ALTER TABLE {table} DROP CONSTRAINT IF EXISTS {schema_editor.quote_name(name)}"
            )

    def database_forwards(
        self,
        app_label: str,
        schema_editor: Any,
        from_state: Any,
        to_state: Any,
    ) -> None:
        model = self._model(app_label, to_state)
        if schema_editor.connection.vendor != "postgresql":
            return
        if not router.allow_migrate_model(schema_editor.connection.alias, model):
            return
        table = schema_editor.quote_name(model._meta.db_table)
        policy = schema_editor.quote_name("tenant_plane_tenant_isolation")
        tenant_field = self._tenant_field(model)
        tenant_column = schema_editor.quote_name(tenant_field.column)
        # Cast the setting to the tenant key's type, never the column: a cast on the column
        # would stop Postgres from using an index on tenant_id.
        pk_type = tenant_field.target_field.db_type(schema_editor.connection)
        predicate = (
            f"{tenant_column} = "
            f"(NULLIF(current_setting('tenant_plane.tenant_id', true), ''))::{pk_type}"
        )
        schema_editor.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        schema_editor.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        schema_editor.execute(f"DROP POLICY IF EXISTS {policy} ON {table}")
        schema_editor.execute(
            f"CREATE POLICY {policy} ON {table} USING ({predicate}) WITH CHECK ({predicate})"
        )
        self._add_unit_constraints(schema_editor, model)

    def database_backwards(
        self,
        app_label: str,
        schema_editor: Any,
        from_state: Any,
        to_state: Any,
    ) -> None:
        model = self._model(app_label, from_state)
        if schema_editor.connection.vendor != "postgresql":
            return
        if not router.allow_migrate_model(schema_editor.connection.alias, model):
            return
        table = schema_editor.quote_name(model._meta.db_table)
        policy = schema_editor.quote_name("tenant_plane_tenant_isolation")
        self._drop_unit_constraints(schema_editor, model)
        schema_editor.execute(f"DROP POLICY IF EXISTS {policy} ON {table}")
        schema_editor.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
        schema_editor.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")

    def describe(self) -> str:
        return f"Enable forced tenant row-level security on {self.model_name}."

    def deconstruct(self) -> tuple[str, list[object], dict[str, object]]:
        return self.__class__.__name__, [self.model_name], {}


class AddTenantUnitConstraints(EnableTenantRLS):
    """Add only the ``(tenant_id, unit_id)`` foreign keys.

    For tables that ran ``EnableTenantRLS`` before it added them. Fails if a row already points at
    another tenant's unit, which has to be repaired first.
    """

    def database_forwards(
        self, app_label: str, schema_editor: Any, from_state: Any, to_state: Any
    ) -> None:
        model = self._model(app_label, to_state)
        if schema_editor.connection.vendor != "postgresql":
            return
        if router.allow_migrate_model(schema_editor.connection.alias, model):
            self._add_unit_constraints(schema_editor, model)

    def database_backwards(
        self, app_label: str, schema_editor: Any, from_state: Any, to_state: Any
    ) -> None:
        model = self._model(app_label, from_state)
        if schema_editor.connection.vendor != "postgresql":
            return
        if router.allow_migrate_model(schema_editor.connection.alias, model):
            self._drop_unit_constraints(schema_editor, model)

    def describe(self) -> str:
        return f"Add tenant-matched unit foreign keys on {self.model_name}."
