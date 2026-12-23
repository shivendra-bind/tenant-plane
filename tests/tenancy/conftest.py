"""Fixtures for tenancy tests that need a database role subject to RLS.

The development and CI database user is a superuser, and superusers bypass row-level security
even when it is forced. RLS behaviour is therefore verified over a second connection that logs in
as a dedicated non-owner, non-superuser role.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import psycopg
import pytest
from django.db import connections
from django.db.backends.base.base import NO_DB_ALIAS


@dataclass(frozen=True)
class AppRole:
    """A login role that is subject to RLS, reachable through psycopg or a Django wrapper."""

    name: str
    password: str
    settings: dict[str, Any]

    def connect(self) -> psycopg.Connection[Any]:
        """Open a raw psycopg connection (use as a context manager; commits on clean exit)."""
        return psycopg.connect(
            dbname=self.settings["NAME"],
            user=self.name,
            password=self.password,
            host=self.settings["HOST"] or None,
            port=self.settings["PORT"] or None,
        )

    def django_connection(self) -> Any:
        """Return a Django connection wrapper that is not registered in ``connections``."""
        wrapper_class = type(connections["default"])
        return wrapper_class(
            {**self.settings, "USER": self.name, "PASSWORD": self.password}, NO_DB_ALIAS
        )


@pytest.fixture
def app_role(transactional_db: None) -> Iterator[AppRole]:
    """Create a plain application role (no ownership, superuser, or BYPASSRLS) for one test.

    Tests that use it must be transactional so that committed rows are visible to the role.
    """
    default = connections["default"]
    role = f"tp_app_{secrets.token_hex(6)}"
    password = secrets.token_hex(16)

    with default.cursor() as cursor:
        cursor.execute(
            f"CREATE ROLE {role} LOGIN PASSWORD '{password}' "
            "NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE"
        )

    try:
        with default.cursor() as cursor:
            cursor.execute(f"GRANT USAGE ON SCHEMA public TO {role}")
            cursor.execute(
                f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role}"
            )
            cursor.execute(f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role}")
        yield AppRole(name=role, password=password, settings=dict(default.settings_dict))
    finally:
        with default.cursor() as cursor:
            cursor.execute(f"DROP OWNED BY {role}")
            cursor.execute(f"DROP ROLE {role}")
