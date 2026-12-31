import os
from collections.abc import Iterator
from copy import copy
from typing import Any

import pytest
from django.apps import apps
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import make_password

from tenant_plane.api import context
from tests import nonowner

AS_APP_ROLE = os.environ.get("TENANT_PLANE_TEST_AS_APP_ROLE") == "1"


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Skip, in the non-owner run, tests that need the owner or a superuser by nature."""
    if not AS_APP_ROLE:
        return
    skip = pytest.mark.skip(reason="needs the owner database role")
    role_fixtures = {"app_role", "non_bypass_role"}
    for item in items:
        # These fixtures create a database role; their tests already exercise RLS in the normal run.
        creates_role = role_fixtures & set(getattr(item, "fixturenames", ()))
        if item.get_closest_marker("owner_only") or creates_role:
            item.add_marker(skip)


@pytest.fixture(scope="session")
def django_db_setup(django_db_setup: None, django_db_blocker: Any) -> Iterator[None]:
    """pytest-django's database setup, optionally switched to a non-owner role afterwards."""
    if not AS_APP_ROLE:
        yield
        return
    with django_db_blocker.unblock():
        nonowner.enable()
    yield
    with django_db_blocker.unblock():
        nonowner.disable()


@pytest.fixture(autouse=True)
def _isolated_registry() -> Iterator[None]:
    """Undo permission registrations after each test, so results do not depend on test order."""
    from tenant_plane.api import registry

    saved = {name: copy(value) for name, value in vars(registry).items()}
    yield
    vars(registry).update(saved)


@pytest.fixture
def users(db: object) -> list[Any]:
    user_model = get_user_model()
    return [
        user_model.objects.create(username="alice", password=make_password("test")),
        user_model.objects.create(username="bob", password=make_password("test")),
    ]


@pytest.fixture
def tenants(db: object) -> list[Any]:
    tenant_model = apps.get_model("tenant_plane_tenancy", "Tenant")
    return [
        tenant_model.objects.create(slug="tenant-a", name="Tenant A", status="active"),
        tenant_model.objects.create(slug="tenant-b", name="Tenant B", status="active"),
    ]


@pytest.fixture
def units(db: object, tenants: list[Any]) -> list[Any]:
    from tenant_plane.org.services.units import create_unit

    tenant_a, tenant_b = tenants
    return [
        create_unit(
            tenant=tenant_a,
            kind="department",
            name="Department A",
        ),
        create_unit(
            tenant=tenant_b,
            kind="department",
            name="Department B",
        ),
    ]


@pytest.fixture
def memberships(
    db: object,
    users: list[Any],
    tenants: list[Any],
    units: list[Any],
) -> list[Any]:
    membership_model = apps.get_model("tenant_plane_org", "Membership")
    created = []
    # Tenant-scoped managers refuse to run without a context, so each row is created inside its
    # own tenant's context.
    for user, tenant, unit in zip(users, tenants, units, strict=True):
        with context(tenant):
            created.append(
                membership_model.objects.create(
                    user=user,
                    tenant=tenant,
                    unit=unit,
                    kind="member",
                    status="active",
                )
            )
    return created
