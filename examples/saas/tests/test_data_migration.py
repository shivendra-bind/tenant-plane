"""The title clean-up migration, run as a table owner that row-level security applies to."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from importlib import import_module
from typing import Any

import pytest
from django.apps import apps
from django.contrib.auth import get_user_model
from django.db import connection
from django.db.models.functions import Trim
from workspaces.models import Document

from tenant_plane.api import context, create_unit

migration = import_module("workspaces.migrations.0005_trim_document_titles")


@contextmanager
def _as_restricted_owner() -> Iterator[None]:
    """Own the document table as a plain role. The test's rollback removes the role again."""
    with connection.cursor() as cursor:
        cursor.execute("CREATE ROLE saas_test_migrator NOLOGIN NOSUPERUSER NOBYPASSRLS")
        cursor.execute("GRANT SELECT ON tenant_plane_tenancy_tenant TO saas_test_migrator")
        cursor.execute("ALTER TABLE workspaces_document OWNER TO saas_test_migrator")
        cursor.execute("SET LOCAL ROLE saas_test_migrator")
        yield
        cursor.execute("RESET ROLE")


@pytest.fixture
def tenants(db: object) -> list[Any]:
    """Two tenants with one untidy document title each."""
    tenant_model = apps.get_model("tenant_plane_tenancy", "Tenant")
    user = get_user_model().objects.create(username="author")
    created = []
    for slug in ("acme", "globex"):
        tenant = tenant_model.objects.create(slug=slug, name=slug, status="active")
        unit = create_unit(tenant=tenant, kind="account", name=slug)
        with context(tenant):
            author = apps.get_model("tenant_plane_org", "Membership").objects.create(
                user=user, tenant=tenant, unit=unit, kind="employee"
            )
            Document.objects.create(unit=unit, title=f"  {slug} plan ", creator=author)
        # Constraint checks still pending on the table would block the change of owner.
        with connection.cursor() as cursor:
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
        created.append(tenant)
    return created


def _titles(tenants: list[Any]) -> list[str]:
    titles = []
    for tenant in tenants:
        with context(tenant):
            titles.append(Document.objects.get().title)
    return titles


def test_migration_updates_every_tenant(tenants: list[Any]) -> None:
    with _as_restricted_owner():
        migration.trim_titles(apps, None)

    assert _titles(tenants) == ["acme plan", "globex plan"]


def test_the_same_update_without_a_context_silently_changes_nothing(tenants: list[Any]) -> None:
    with _as_restricted_owner():
        changed = Document._base_manager.update(title=Trim("title"))

    assert changed == 0
    assert _titles(tenants) == ["  acme plan ", "  globex plan "]
