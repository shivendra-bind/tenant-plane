"""Query budgets: membership lookup is one query, and a subtree move does not scale with size."""

from __future__ import annotations

from typing import Any

import pytest
from django.db import connection
from django.http import HttpResponse
from django.test.utils import CaptureQueriesContext
from tests.org.helpers import SESSION_KEY, build_request

from tenant_plane.api import context

MEMBERSHIPS = "tenant_plane_org_membership"


def _membership_selects(captured: CaptureQueriesContext) -> list[str]:
    return [
        query["sql"]
        for query in captured.captured_queries
        if MEMBERSHIPS in query["sql"] and query["sql"].lstrip().upper().startswith("SELECT")
    ]


def _call_middleware(tenant: Any, request: Any) -> None:
    from tenant_plane.org.middleware import MembershipMiddleware

    with context(tenant):
        MembershipMiddleware(lambda r: HttpResponse())(request)


@pytest.mark.django_db
def test_a_valid_membership_costs_one_membership_query(tenants, users, units, make_membership):
    tenant_a, _ = tenants
    membership = make_membership(user=users[0], tenant=tenant_a, unit=units[0])
    request = build_request(users[0], {SESSION_KEY: membership.pk})

    with CaptureQueriesContext(connection) as captured:
        _call_middleware(tenant_a, request)

    assert len(_membership_selects(captured)) == 1


@pytest.mark.django_db
def test_no_session_membership_costs_no_membership_query(tenants, users):
    request = build_request(users[0])

    with CaptureQueriesContext(connection) as captured:
        _call_middleware(tenants[0], request)

    assert _membership_selects(captured) == []


@pytest.mark.django_db
def test_move_query_count_does_not_grow_with_subtree_size(tenants):
    from tenant_plane.org.services.units import create_unit, move_unit

    tenant_a, _ = tenants

    def build(size: int) -> tuple[Any, Any]:
        old_parent = create_unit(tenant=tenant_a, kind="department", name="old")
        new_parent = create_unit(tenant=tenant_a, kind="department", name="new")
        top = create_unit(tenant=tenant_a, parent=old_parent, kind="team", name="top")
        parent = top
        for index in range(size):
            parent = create_unit(tenant=tenant_a, parent=parent, kind="team", name=f"n{index}")
        return top, new_parent

    def queries_for_move(size: int) -> int:
        top, new_parent = build(size)
        with CaptureQueriesContext(connection) as captured:
            move_unit(top, new_parent=new_parent)
        return len(captured)

    small, large = queries_for_move(1), queries_for_move(15)

    assert small == large, f"moving 1 descendant took {small} queries but 15 took {large}"
