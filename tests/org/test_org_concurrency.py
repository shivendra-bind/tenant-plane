"""Concurrent tree moves and version bumps, each on its own database connection.

A race either happens or it does not, so a passing run cannot prove the lock is there. These
tests make the race likely (a barrier releases the threads together, and the opposing-move test
repeats), so removing the per-tenant lock or the persisted-state re-check makes them fail.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Any

import pytest
from django.db import connections

THREAD_TIMEOUT = 30
from tests.nonowner import as_owner


def _run_together(jobs: list[Callable[[], Any]]) -> list[tuple[str, Any]]:
    """Run each job in its own thread and connection, released at the same moment."""
    barrier = threading.Barrier(len(jobs))
    results: list[tuple[str, Any]] = [("unfinished", None)] * len(jobs)

    def worker(index: int, job: Callable[[], Any]) -> None:
        try:
            barrier.wait(timeout=THREAD_TIMEOUT)
            results[index] = ("ok", job())
        except BaseException as exc:  # noqa: BLE001  (recorded and asserted on by the test)
            results[index] = ("error", exc)
        finally:
            connections.close_all()

    threads = [threading.Thread(target=worker, args=(i, job)) for i, job in enumerate(jobs)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(THREAD_TIMEOUT)
    assert not any(thread.is_alive() for thread in threads), "a move deadlocked"
    return results


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("attempt", range(5))
def test_opposing_concurrent_moves_cannot_create_a_cycle(attempt, tenants, assert_tree_consistent):
    from tenant_plane.org.services.units import create_unit, move_unit

    tenant_a, _ = tenants
    x = create_unit(tenant=tenant_a, kind="department", name="X")
    y = create_unit(tenant=tenant_a, kind="department", name="Y")

    results = _run_together(
        [lambda: move_unit(x, new_parent=y), lambda: move_unit(y, new_parent=x)]
    )

    outcomes = sorted(kind for kind, _ in results)
    assert outcomes == ["error", "ok"], results
    (error,) = (value for kind, value in results if kind == "error")
    assert isinstance(error, ValueError), error
    with as_owner():
        x.refresh_from_db()
        y.refresh_from_db()
    assert (x.parent_id is None) != (y.parent_id is None), "exactly one unit must have moved"
    assert_tree_consistent(tenant_a)


@pytest.mark.django_db(transaction=True)
def test_concurrent_moves_of_disjoint_units_both_succeed(tenants, assert_tree_consistent):
    from tenant_plane.org.services.units import create_unit, move_unit
    from tenant_plane.org.services.versions import get_grants_version

    tenant_a, _ = tenants
    left = create_unit(tenant=tenant_a, kind="department", name="Left")
    right = create_unit(tenant=tenant_a, kind="department", name="Right")
    a = create_unit(tenant=tenant_a, parent=left, kind="team", name="a")
    b = create_unit(tenant=tenant_a, parent=right, kind="team", name="b")

    results = _run_together(
        [lambda: move_unit(a, new_parent=right), lambda: move_unit(b, new_parent=left)]
    )

    assert [kind for kind, _ in results] == ["ok", "ok"], results
    assert get_grants_version(tenant_a) == 2
    assert_tree_consistent(tenant_a)


@pytest.mark.django_db(transaction=True)
def test_concurrent_bumps_do_not_lose_updates(tenants):
    from tenant_plane.org.services.versions import bump_grants_version, get_grants_version

    tenant_a, _ = tenants
    tenant_model = type(tenant_a)
    count = 8

    def bump() -> int:
        return int(bump_grants_version(tenant_model.objects.get(pk=tenant_a.pk)))

    results = _run_together([bump] * count)

    assert all(kind == "ok" for kind, _ in results), results
    assert sorted(value for _, value in results) == list(range(1, count + 1))
    assert get_grants_version(tenant_a) == count
