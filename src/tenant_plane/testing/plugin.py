"""pytest plugin: fixtures for the isolation conformance suite.

Registered through the ``pytest11`` entry point, or explicitly with
``pytest_plugins = ["tenant_plane.testing.plugin"]``.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from tenant_plane.testing.roles import AppRole
    from tenant_plane.testing.world import World


@pytest.fixture
def tp_world(db: object) -> World:
    # Imported here: this module loads before Django is configured.
    from tenant_plane.testing.world import build_world

    return build_world()


@pytest.fixture
def conformance_permission() -> str:
    """Permission code the suite exercises. Override to use one registered by the host app.

    It must have no registered row predicate, because the suite uses synthetic resources.
    """
    return "tenant_plane.conformance.read"


@pytest.fixture
def tp_app_role(transactional_db: None) -> Iterator[AppRole]:
    """A non-owner database role that is subject to RLS (needs a transactional test)."""
    from tenant_plane.testing.roles import app_role

    with app_role() as role:
        yield role
