"""Fixtures for org tests."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from django.apps import apps
from tests.nonowner import as_owner
from tests.tenancy.conftest import app_role  # noqa: F401  (re-exported so org tests can use it)

from tenant_plane.api import context


@pytest.fixture
def make_membership() -> Callable[..., Any]:
    """Create a membership inside its own tenant's context.

    Pass ``valid`` to set a window. Leaving it out exercises the model's default.
    """

    def _make(
        *,
        user: Any,
        tenant: Any,
        unit: Any,
        kind: str = "member",
        status: str = "active",
        valid: Any = None,
        **extra: Any,
    ) -> Any:
        model = apps.get_model("tenant_plane_org", "Membership")
        kwargs: dict[str, Any] = {
            "user": user,
            "tenant": tenant,
            "unit": unit,
            "kind": kind,
            "status": status,
            **extra,
        }
        if valid is not None:
            kwargs["valid"] = valid
        with context(tenant):
            return model.objects.create(**kwargs)

    return _make


@pytest.fixture
def assert_tree_consistent() -> Callable[[Any], None]:
    """Check every unit's ``path`` against its parent chain, for one tenant.

    A root's path is its own label (``u<pk>``); any other path is its parent's path plus its own
    label. This is the tree invariant every move must preserve.
    """

    def _check(tenant: Any) -> None:
        unit_model = apps.get_model("tenant_plane_org", "OrgUnit")
        with as_owner():
            rows: dict[Any, Any] = {
                unit.pk: unit for unit in unit_model.objects.unscoped().filter(tenant=tenant)
            }
        assert rows, "the tenant has no units to check"
        for unit in rows.values():
            label = f"u{unit.pk}"
            if unit.parent_id is None:
                expected = label
            else:
                expected = f"{rows[unit.parent_id].path}.{label}"
            assert str(unit.path) == expected, f"unit {unit.pk} has an inconsistent path"

    return _check
