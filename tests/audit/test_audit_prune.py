from __future__ import annotations

from datetime import timedelta
from io import StringIO

import pytest
from django.core.management import call_command
from django.db import connection
from django.test import override_settings
from django.utils import timezone

from tenant_plane.audit.models import DecisionLog
from tenant_plane.audit.partitions import (
    ensure_decision_log_partition,
    list_decision_log_partitions,
)


@pytest.mark.django_db(transaction=True)
def test_audit_prune_drops_only_partitions_past_retention_window():
    now = timezone.now()
    old_day = (now - timedelta(days=40)).date()
    older_day = (now - timedelta(days=60)).date()
    recent_day = (now - timedelta(days=2)).date()

    old_part = ensure_decision_log_partition(old_day)
    older_part = ensure_decision_log_partition(older_day)
    recent_part = ensure_decision_log_partition(recent_day)

    try:
        DecisionLog.objects.create(
            created_at=now - timedelta(days=60),
            tenant_id="1",
            permission="prune.old.read",
            allowed=False,
            reason="no_matching_assignment",
        )
        DecisionLog.objects.create(
            created_at=now - timedelta(days=40),
            tenant_id="1",
            permission="prune.mid.read",
            allowed=False,
            reason="no_matching_assignment",
        )
        DecisionLog.objects.create(
            created_at=now - timedelta(days=2),
            tenant_id="1",
            permission="prune.recent.read",
            allowed=False,
            reason="no_matching_assignment",
        )

        # Dry run drops nothing
        out = StringIO()
        call_command("audit_prune", retention_days=30, dry_run=True, stdout=out)
        existing = {p.name for p in list_decision_log_partitions()}
        assert old_part in existing
        assert older_part in existing
        assert recent_part in existing
        assert DecisionLog.objects.filter(permission="prune.old.read").exists()

        # Real prune drops old and older partitions, keeps recent and default
        out = StringIO()
        call_command("audit_prune", retention_days=30, stdout=out)
        remaining = {p.name for p in list_decision_log_partitions()}
        assert old_part not in remaining
        assert older_part not in remaining
        assert recent_part in remaining
        assert "tenant_plane_audit_decisionlog_default" in remaining

        assert not DecisionLog.objects.filter(permission="prune.old.read").exists()
        assert not DecisionLog.objects.filter(permission="prune.mid.read").exists()
        assert DecisionLog.objects.filter(permission="prune.recent.read").exists()
    finally:
        # Clean up any created test partitions
        with connection.cursor() as cursor:
            for part in (old_part, older_part, recent_part):
                cursor.execute(f"DROP TABLE IF EXISTS {connection.ops.quote_name(part)}")


@pytest.mark.django_db(transaction=True)
@override_settings(TENANT_PLANE={"AUDIT_RETENTION_DAYS": 15})
def test_audit_prune_uses_configured_retention_days_default():
    now = timezone.now()
    old_day = (now - timedelta(days=20)).date()
    recent_day = (now - timedelta(days=5)).date()

    old_part = ensure_decision_log_partition(old_day)
    recent_part = ensure_decision_log_partition(recent_day)

    try:
        call_command("audit_prune")
        remaining = {p.name for p in list_decision_log_partitions()}
        assert old_part not in remaining
        assert recent_part in remaining
    finally:
        with connection.cursor() as cursor:
            for part in (old_part, recent_part):
                cursor.execute(f"DROP TABLE IF EXISTS {connection.ops.quote_name(part)}")


@pytest.mark.django_db(transaction=True)
def test_audit_prune_cleans_default_partition_and_changelog_while_preserving_append_only():
    from django.db import DatabaseError

    from tenant_plane.audit.models import ChangeLog

    now = timezone.now()
    old_ts = now - timedelta(days=120)
    recent_ts = now - timedelta(days=5)

    old_dec = DecisionLog.objects.create(
        created_at=old_ts,
        tenant_id="1",
        permission="prune.default.old",
        allowed=False,
        reason="no_matching_assignment",
    )
    DecisionLog.objects.create(
        created_at=recent_ts,
        tenant_id="1",
        permission="prune.default.recent",
        allowed=False,
        reason="no_matching_assignment",
    )
    old_chg = ChangeLog.objects.create(
        created_at=old_ts,
        event_type="prune.chg.old",
        tenant_id="1",
    )
    ChangeLog.objects.create(
        created_at=recent_ts,
        event_type="prune.chg.recent",
        tenant_id="1",
    )

    # Normal DELETE/UPDATE remain forbidden by append-only triggers (and ORM guard).
    with pytest.raises(DatabaseError, match="append-only"), connection.cursor() as cursor:
        cursor.execute("DELETE FROM tenant_plane_audit_decisionlog WHERE id = %s", [old_dec.pk])
    with pytest.raises(DatabaseError, match="append-only"), connection.cursor() as cursor:
        cursor.execute("DELETE FROM tenant_plane_audit_changelog WHERE id = %s", [old_chg.pk])
    with pytest.raises(DatabaseError, match="append-only"), connection.cursor() as cursor:
        cursor.execute(
            "UPDATE tenant_plane_audit_changelog SET event_type = 'tampered' WHERE id = %s",
            [old_chg.pk],
        )

    # Dry run deletes nothing.
    out = StringIO()
    call_command(
        "audit_prune",
        retention_days=30,
        changelog_retention_days=30,
        dry_run=True,
        stdout=out,
    )
    assert DecisionLog.objects.filter(permission="prune.default.old").exists()
    assert ChangeLog.objects.filter(event_type="prune.chg.old").exists()

    # Real prune removes expired rows from DEFAULT partition and ChangeLog only.
    out = StringIO()
    call_command(
        "audit_prune",
        retention_days=30,
        changelog_retention_days=30,
        stdout=out,
    )
    assert not DecisionLog.objects.filter(permission="prune.default.old").exists()
    assert DecisionLog.objects.filter(permission="prune.default.recent").exists()
    assert not ChangeLog.objects.filter(event_type="prune.chg.old").exists()
    assert ChangeLog.objects.filter(event_type="prune.chg.recent").exists()
