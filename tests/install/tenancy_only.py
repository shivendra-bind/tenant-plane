"""Smoke test of an installed wheel in a project that uses only ``tenancy``.

Run with the interpreter of a virtualenv that holds the built wheel and nothing else, from
``make tenancy-only-check``. It creates a throwaway database, then drops it.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import django
import psycopg
from django.conf import settings
from django.core.management import call_command
from django.db import connections
from django.http import HttpRequest, HttpResponse
from django.test import RequestFactory
from psycopg import sql

DATABASE = f"tp_tenancy_only_{os.getpid()}"
OTHER_APPS = ("org", "authz", "delegation", "audit", "contrib", "testing", "api")

SERVER = {
    "host": os.environ.get("POSTGRES_HOST", "localhost"),
    "port": os.environ.get("POSTGRES_PORT", "5432"),
    "user": os.environ.get("POSTGRES_USER", "tenant_plane"),
    "password": os.environ.get("POSTGRES_PASSWORD", ""),
}


def _admin(statement: str) -> None:
    dbname = os.environ.get("POSTGRES_DB", "tenant_plane")
    with psycopg.connect(
        host=SERVER["host"],
        port=SERVER["port"],
        user=SERVER["user"],
        password=SERVER["password"],
        dbname=dbname,
        autocommit=True,
    ) as connection:
        connection.execute(sql.SQL(statement).format(sql.Identifier(DATABASE)))


def _smoke() -> None:
    import tenant_plane
    from tenant_plane.tenancy.context import current_context
    from tenant_plane.tenancy.middleware import TenantMiddleware
    from tenant_plane.tenancy.models import get_tenant_model

    if "site-packages" not in Path(tenant_plane.__file__).parts:
        raise SystemExit(f"tenant_plane was not imported from a wheel: {tenant_plane.__file__}")

    call_command("check")
    call_command("migrate", verbosity=0)
    call_command("makemigrations", "tenant_plane_tenancy", check=True, dry_run=True)
    get_tenant_model()._default_manager.create(slug="acme", name="Acme", status="active")

    def view(request: HttpRequest) -> HttpResponse:
        context = current_context()
        assert context is not None
        return HttpResponse(getattr(context.tenant, "slug", ""))

    request = RequestFactory().get("/", HTTP_HOST="acme.example.test")
    assert TenantMiddleware(view)(request).content == b"acme"

    loaded = [app for app in OTHER_APPS if f"tenant_plane.{app}" in sys.modules]
    if loaded:
        raise SystemExit(f"tenancy pulled in other modules: {', '.join(loaded)}")


def main() -> None:
    settings.configure(
        ALLOWED_HOSTS=[".example.test"],
        INSTALLED_APPS=["tenant_plane.tenancy"],
        DATABASES={
            "default": {
                "ENGINE": "django.db.backends.postgresql",
                "NAME": DATABASE,
                **{key.upper(): value for key, value in SERVER.items()},
            }
        },
        TENANT_PLANE={"BASE_DOMAIN": "example.test"},
        TENANT_PLANE_TENANT_MODEL="tenant_plane_tenancy.Tenant",
        USE_TZ=True,
    )
    _admin("CREATE DATABASE {}")
    try:
        django.setup()
        _smoke()
    finally:
        connections.close_all()
        _admin("DROP DATABASE {}")
    print("tenancy-only install: OK")


if __name__ == "__main__":
    main()
