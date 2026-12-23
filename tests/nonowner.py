"""Run the suite's Django connection as a role that is subject to row-level security.

The development and CI database user is a superuser, which bypasses RLS even when it is forced.
With ``TENANT_PLANE_TEST_AS_APP_ROLE=1`` every connection to the test database runs ``SET ROLE``
to a non-owner role, so the ORM code under test meets the same policies a deployment would.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from django.db import connections
from django.db.backends.signals import connection_created

ROLE = "tp_suite_app"


def _set_role(sender: Any, connection: Any, **kwargs: Any) -> None:
    if connection.alias != "default" or not connection.settings_dict["NAME"].startswith("test_"):
        return
    with connection.cursor() as cursor:
        cursor.execute(f"SET ROLE {ROLE}")


def enable() -> None:
    """Create the role, grant it table access, and switch new connections to it."""
    with connections["default"].cursor() as cursor:
        # Roles are cluster-wide, so parallel test workers race to create this one.
        cursor.execute(
            f"DO $$ BEGIN CREATE ROLE {ROLE} NOLOGIN NOSUPERUSER NOBYPASSRLS; "
            "EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$"
        )
        cursor.execute(f"GRANT USAGE ON SCHEMA public TO {ROLE}")
        cursor.execute(
            "GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA public "
            f"TO {ROLE}"
        )
        cursor.execute(f"GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO {ROLE}")
    connection_created.connect(_set_role)
    connections["default"].close()
    with connections["default"].cursor() as cursor:
        cursor.execute("SELECT current_user")
        if cursor.fetchone()[0] != ROLE:
            raise RuntimeError("the test connection did not switch to the non-owner role")


def disable() -> None:
    connection_created.disconnect(_set_role)
    connections["default"].close()


@contextmanager
def as_owner() -> Iterator[None]:
    """Run a block of test setup or verification as the owner, outside row-level security.

    For reads that must see several tenants' rows, or see rows without a tenant context. A no-op
    in the normal run, where the connection is the owner already. Keep the code under test out.
    """
    with connections["default"].cursor() as cursor:
        cursor.execute("SELECT current_user")
        switched = cursor.fetchone()[0] == ROLE
        if switched:
            cursor.execute("RESET ROLE")
    try:
        yield
    finally:
        if switched:
            with connections["default"].cursor() as cursor:
                cursor.execute(f"SET ROLE {ROLE}")
