from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta

from django.db import connections, transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime

DECISION_LOG_TABLE = "tenant_plane_audit_decisionlog"
DECISION_LOG_DEFAULT_PARTITION = "tenant_plane_audit_decisionlog_default"
CHANGE_LOG_TABLE = "tenant_plane_audit_changelog"
_RANGE_BOUND_RE = re.compile(r"FOR VALUES FROM \('([^']+)'\) TO \('([^']+)'\)")


@dataclass(frozen=True, slots=True)
class PartitionInfo:
    name: str
    is_default: bool
    lower_bound: datetime | None
    upper_bound: datetime | None


def partition_name_for_date(target_date: date) -> str:
    return f"{DECISION_LOG_TABLE}_p{target_date:%Y_%m_%d}"


def ensure_decision_log_partition(
    target_date: date,
    *,
    using: str = "default",
) -> str:
    """Create the daily range partition for ``target_date`` if it does not already exist."""
    connection = connections[using]
    part_name = partition_name_for_date(target_date)
    start_dt = datetime.combine(target_date, time.min, tzinfo=UTC)
    end_dt = start_dt + timedelta(days=1)

    quoted_parent = connection.ops.quote_name(DECISION_LOG_TABLE)
    quoted_part = connection.ops.quote_name(part_name)
    start_iso = start_dt.isoformat()
    end_iso = end_dt.isoformat()

    with connection.cursor() as cursor:
        cursor.execute(
            f"CREATE TABLE IF NOT EXISTS {quoted_part} "
            f"PARTITION OF {quoted_parent} "
            f"FOR VALUES FROM ('{start_iso}') TO ('{end_iso}')"
        )
    return part_name


def ensure_future_partitions(
    *,
    days_ahead: int,
    start: date | None = None,
    using: str = "default",
) -> list[str]:
    """Create daily partitions for ``start`` (default today, UTC) through ``days_ahead`` days on.

    Run this on a schedule (see ``audit_partitions``) *before* the days arrive: rows written
    while no partition exists fall into ``DEFAULT``, and Postgres then refuses to create a
    range partition overlapping rows already held there.
    """
    if days_ahead < 0:
        raise ValueError("days_ahead must be non-negative")
    first = start if start is not None else timezone.now().astimezone(UTC).date()
    return [
        ensure_decision_log_partition(first + timedelta(days=i), using=using)
        for i in range(days_ahead + 1)
    ]


def list_decision_log_partitions(*, using: str = "default") -> list[PartitionInfo]:
    """Return metadata for all child partitions of ``DecisionLog``."""
    connection = connections[using]
    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT child.relname, pg_get_expr(child.relpartbound, child.oid)
            FROM pg_inherits
            JOIN pg_class parent ON pg_inherits.inhparent = parent.oid
            JOIN pg_class child ON pg_inherits.inhrelid = child.oid
            WHERE parent.oid = to_regclass(%s)
            ORDER BY child.relname
            """,
            [DECISION_LOG_TABLE],
        )
        rows = cursor.fetchall()

    partitions: list[PartitionInfo] = []
    for name, expr in rows:
        if expr == "DEFAULT":
            partitions.append(
                PartitionInfo(name=name, is_default=True, lower_bound=None, upper_bound=None)
            )
            continue
        match = _RANGE_BOUND_RE.match(expr or "")
        lower: datetime | None = None
        upper: datetime | None = None
        if match:
            lower = parse_datetime(match.group(1))
            upper = parse_datetime(match.group(2))
        partitions.append(
            PartitionInfo(name=name, is_default=False, lower_bound=lower, upper_bound=upper)
        )
    return partitions


def prune_decision_log_partitions(
    *,
    retention_days: int,
    now: datetime | None = None,
    dry_run: bool = False,
    using: str = "default",
) -> list[str]:
    """Drop range partitions whose upper bound is at or before ``now - retention_days``.

    The ``DEFAULT`` partition is never dropped.
    """
    if retention_days < 0:
        raise ValueError("retention_days must be non-negative")
    reference = now if now is not None else timezone.now()
    cutoff = reference - timedelta(days=retention_days)

    connection = connections[using]
    dropped: list[str] = []
    for part in list_decision_log_partitions(using=using):
        if part.is_default or part.upper_bound is None:
            continue
        if part.upper_bound <= cutoff:
            dropped.append(part.name)
            if not dry_run:
                quoted = connection.ops.quote_name(part.name)
                with connection.cursor() as cursor:
                    cursor.execute(f"DROP TABLE IF EXISTS {quoted}")
    return dropped


def _prune_table_rows(
    table_name: str,
    *,
    retention_days: int,
    now: datetime | None = None,
    dry_run: bool = False,
    using: str = "default",
) -> int:
    if retention_days < 0:
        raise ValueError("retention_days must be non-negative")
    reference = now if now is not None else timezone.now()
    cutoff = reference - timedelta(days=retention_days)
    connection = connections[using]
    quoted = connection.ops.quote_name(table_name)
    if dry_run:
        with connection.cursor() as cursor:
            cursor.execute(f"SELECT COUNT(*) FROM {quoted} WHERE created_at <= %s", [cutoff])
            row = cursor.fetchone()
            return int(row[0]) if row is not None else 0
    with transaction.atomic(using=using), connection.cursor() as cursor:
        cursor.execute("SELECT set_config('tenant_plane.audit_allow_prune', 'on', true)")
        cursor.execute(f"DELETE FROM {quoted} WHERE created_at <= %s", [cutoff])
        return int(cursor.rowcount)


def prune_decision_log_default_partition(
    *,
    retention_days: int,
    now: datetime | None = None,
    dry_run: bool = False,
    using: str = "default",
) -> int:
    """Delete rows from the ``DecisionLog`` ``DEFAULT`` partition older than ``retention_days``."""
    return _prune_table_rows(
        DECISION_LOG_DEFAULT_PARTITION,
        retention_days=retention_days,
        now=now,
        dry_run=dry_run,
        using=using,
    )


def prune_change_log(
    *,
    retention_days: int,
    now: datetime | None = None,
    dry_run: bool = False,
    using: str = "default",
) -> int:
    """Delete ``ChangeLog`` rows older than ``retention_days``."""
    return _prune_table_rows(
        CHANGE_LOG_TABLE,
        retention_days=retention_days,
        now=now,
        dry_run=dry_run,
        using=using,
    )
