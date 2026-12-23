"""A plain database role that is subject to row-level security.

The development and CI database user is usually a superuser or the table owner, and both bypass
RLS. RLS checks therefore run over a second connection that logs in as this role.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from django.db import connections


@dataclass(frozen=True)
class AppRole:
    name: str
    password: str
    settings: dict[str, Any]

    def connect(self) -> Any:
        """Open a raw psycopg connection (use as a context manager; commits on clean exit)."""
        import psycopg

        return psycopg.connect(
            dbname=self.settings["NAME"],
            user=self.name,
            password=self.password,
            host=self.settings["HOST"] or None,
            port=self.settings["PORT"] or None,
        )


@contextmanager
def app_role() -> Iterator[AppRole]:
    """Create a no-superuser, no-BYPASSRLS login role with DML rights, and drop it afterwards.

    Rows are only visible to the role once committed, so use it from a transactional test.
    """
    default = connections["default"]
    name = f"tp_app_{secrets.token_hex(6)}"
    password = secrets.token_hex(16)
    with default.cursor() as cursor:
        cursor.execute(
            f"CREATE ROLE {name} LOGIN PASSWORD '{password}' "
            "NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE"
        )
    try:
        with default.cursor() as cursor:
            cursor.execute(f"GRANT USAGE ON SCHEMA public TO {name}")
            cursor.execute(
                f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {name}"
            )
            cursor.execute(f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {name}")
        yield AppRole(name=name, password=password, settings=dict(default.settings_dict))
    finally:
        with default.cursor() as cursor:
            cursor.execute(f"DROP OWNED BY {name}")
            cursor.execute(f"DROP ROLE {name}")
