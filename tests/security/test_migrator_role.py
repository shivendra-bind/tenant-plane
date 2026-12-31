"""The migrations run as a table owner that is not a superuser, as the README recommends.

Forced row-level security applies to such an owner, and it may not create extensions. The
development and CI database user is a superuser, so nothing else in the suite would notice a
migration that needs more rights or that quietly skips tenants' rows.
"""

from __future__ import annotations

import os
import secrets
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg
import pytest
from django.db import connections
from psycopg import sql

ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Database:
    name: str
    migrator: str
    app: str
    password: str

    def manage(self, user: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "manage.py", *args],
            cwd=ROOT,
            env={
                **os.environ,
                "POSTGRES_DB": self.name,
                "POSTGRES_USER": user,
                "POSTGRES_PASSWORD": self.password,
            },
            capture_output=True,
            text=True,
            check=False,
        )

    def migrate(self, *args: str) -> None:
        result = self.manage(self.migrator, "migrate", "-v0", *args)
        assert result.returncode == 0, result.stderr


def _superuser(dbname: str) -> psycopg.Connection[Any]:
    settings = connections["default"].settings_dict
    return psycopg.connect(
        dbname=dbname,
        user=settings["USER"],
        password=settings["PASSWORD"],
        host=settings["HOST"] or None,
        port=settings["PORT"] or None,
        autocommit=True,
    )


@pytest.fixture
def database() -> Iterator[Database]:
    """An empty database set up with the README's role SQL, then migrated as the migrator."""
    token = secrets.token_hex(6)
    db = Database(
        f"tp_roles_{token}", f"tp_migrator_{token}", f"tp_web_{token}", secrets.token_hex(16)
    )
    names = {
        "db": sql.Identifier(db.name),
        "migrator": sql.Identifier(db.migrator),
        "app": sql.Identifier(db.app),
        "password": sql.Literal(db.password),
    }

    def run(connection: psycopg.Connection[Any], *statements: str) -> None:
        for statement in statements:
            connection.execute(sql.SQL(statement).format(**names))

    role = "LOGIN PASSWORD {password} NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE"
    with _superuser("postgres") as admin:
        try:
            run(
                admin,
                f"CREATE ROLE {{migrator}} {role}",
                f"CREATE ROLE {{app}} {role}",
                "CREATE DATABASE {db}",
            )
            with _superuser(db.name) as connection:
                run(
                    connection,
                    "CREATE EXTENSION btree_gist",
                    "CREATE EXTENSION ltree",
                    "GRANT USAGE, CREATE ON SCHEMA public TO {migrator}",
                    "GRANT USAGE ON SCHEMA public TO {app}",
                    "ALTER DEFAULT PRIVILEGES FOR ROLE {migrator} IN SCHEMA public "
                    "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {app}",
                    "ALTER DEFAULT PRIVILEGES FOR ROLE {migrator} IN SCHEMA public "
                    "GRANT USAGE, SELECT ON SEQUENCES TO {app}",
                )
            db.migrate()
            yield db
        finally:
            run(
                admin,
                "DROP DATABASE IF EXISTS {db} WITH (FORCE)",
                "DROP ROLE IF EXISTS {migrator}",
                "DROP ROLE IF EXISTS {app}",
            )


def test_a_restricted_owner_can_migrate_and_the_app_role_is_subject_to_rls(
    database: Database,
) -> None:
    with _superuser(database.name) as connection:
        owners = connection.execute(
            "SELECT DISTINCT tableowner FROM pg_tables WHERE schemaname = 'public'"
        ).fetchall()
    assert owners == [(database.migrator,)]

    as_app = database.manage(database.app, "tenant_plane_check_rls")
    assert as_app.returncode == 0, as_app.stderr
    as_owner = database.manage(database.migrator, "tenant_plane_check_rls")
    assert as_owner.returncode != 0


def test_a_restricted_owner_validates_every_tenants_existing_rows(database: Database) -> None:
    """Upgrading a populated database must notice bad rows that RLS hides from the migrator."""
    database.migrate("tenant_plane_org", "0003")
    with _superuser(database.name) as connection:
        # Triggers off: this row predates the constraint, and its tenant does not own its unit.
        connection.execute("SET session_replication_role = replica")
        connection.execute(
            """
            INSERT INTO tenant_plane_org_membership
                (kind, status, valid, external_ref, tenant_id, user_id, unit_id)
            VALUES ('member', 'active', tstzrange(NULL, NULL), '', 1, 1, 1)
            """
        )

    failed = database.manage(database.migrator, "migrate", "-v0")
    assert failed.returncode != 0
    assert "violates foreign key constraint" in failed.stderr

    with _superuser(database.name) as connection:
        connection.execute("DELETE FROM tenant_plane_org_membership")
    database.migrate()

    # Adding the key lifts forced RLS for a moment; it has to be back on afterwards.
    as_app = database.manage(database.app, "tenant_plane_check_rls")
    assert as_app.returncode == 0, as_app.stderr
