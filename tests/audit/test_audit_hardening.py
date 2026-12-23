from __future__ import annotations

from datetime import timedelta
from unittest import mock

import pytest
from django.core.management import call_command
from django.db import connection
from django.utils import timezone

from tenant_plane.api import check, context, move_unit
from tenant_plane.audit.models import ChangeLog, DecisionLog
from tenant_plane.audit.partitions import ensure_future_partitions, list_decision_log_partitions
from tenant_plane.org.services.units import create_unit


def _drop(names: list[str]) -> None:
    with connection.cursor() as cursor:
        for n in names:
            cursor.execute(f"DROP TABLE IF EXISTS {connection.ops.quote_name(n)}")


@pytest.mark.django_db(transaction=True)
def test_ensure_future_partitions_creates_days_idempotently():
    start = (timezone.now() + timedelta(days=400)).date()
    names = ensure_future_partitions(days_ahead=2, start=start)
    try:
        assert len(names) == 3
        assert ensure_future_partitions(days_ahead=2, start=start) == names
        existing = {p.name for p in list_decision_log_partitions()}
        assert set(names) <= existing
    finally:
        _drop(names)


@pytest.mark.django_db(transaction=True)
def test_audit_partitions_command():
    from io import StringIO

    out = StringIO()
    call_command("audit_partitions", days_ahead=1, stdout=out)
    today_names = ensure_future_partitions(days_ahead=1)
    try:
        assert "Ensured 2 partition(s)" in out.getvalue()
        assert {p.name for p in list_decision_log_partitions()} >= set(today_names)
    finally:
        _drop(today_names)


@pytest.mark.django_db
def test_failing_audit_writer_does_not_break_check(tenants, memberships):
    tenant_a, _ = tenants
    mem_a, _ = memberships
    with context(tenant_a, mem_a) as ctx:
        with mock.patch(
            "tenant_plane.audit.handlers.get_audit_writer", side_effect=RuntimeError("boom")
        ):
            decision = check(ctx, "hard.doc.read")
        # Transaction is still usable after the failed audit write.
        assert DecisionLog.objects.count() >= 0
    assert decision.allowed is False


@pytest.mark.django_db
def test_move_unit_records_actor_when_ctx_given(tenants, memberships):
    tenant_a, _ = tenants
    mem_a, _ = memberships
    root = create_unit(tenant=tenant_a, kind="institution", name="R")
    target = create_unit(tenant=tenant_a, kind="department", name="T")
    child = create_unit(tenant=tenant_a, kind="team", name="C", parent=root)
    with context(tenant_a, mem_a) as ctx:
        move_unit(child, new_parent=target, ctx=ctx)
    log = ChangeLog.objects.get(event_type="unit.moved", target_id=str(child.pk))
    assert log.actor_membership_id == str(mem_a.pk)
