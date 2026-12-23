from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from typing import Any, Protocol, runtime_checkable

from django.db import router, transaction
from django.utils import timezone
from django.utils.module_loading import import_string

from tenant_plane import conf
from tenant_plane.audit.models import ChangeLog, DecisionLog

logger = logging.getLogger(__name__)


@runtime_checkable
class AuditWriter(Protocol):
    def write_decision(self, record: dict[str, Any]) -> None: ...

    def write_change(self, record: dict[str, Any]) -> None: ...

    def flush(self) -> None: ...


class SyncAuditWriter:
    """Synchronous writer that persists each audit event immediately."""

    def write_decision(self, record: dict[str, Any]) -> None:
        DecisionLog.objects.create(**record)

    def write_change(self, record: dict[str, Any]) -> None:
        ChangeLog.objects.create(**record)

    def flush(self) -> None:
        return None


class BatchedAuditWriter:
    """Thread-safe buffered writer that persists records in bulk batches."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._decisions: list[DecisionLog] = []
        self._changes: list[ChangeLog] = []

    def _batch_size(self) -> int:
        size = int(conf.get("AUDIT_BATCH_SIZE"))
        return max(1, size)

    def _enqueue_decision(self, record: dict[str, Any]) -> None:
        to_flush: list[DecisionLog] = []
        with self._lock:
            self._decisions.append(DecisionLog(**record))
            if len(self._decisions) >= self._batch_size():
                to_flush = self._decisions
                self._decisions = []
        if to_flush:
            DecisionLog.objects.bulk_create(to_flush)

    def _enqueue_change(self, record: dict[str, Any]) -> None:
        to_flush: list[ChangeLog] = []
        with self._lock:
            self._changes.append(ChangeLog(**record))
            if len(self._changes) >= self._batch_size():
                to_flush = self._changes
                self._changes = []
        if to_flush:
            ChangeLog.objects.bulk_create(to_flush)

    def write_decision(self, record: dict[str, Any]) -> None:
        db = router.db_for_write(DecisionLog)
        conn = transaction.get_connection(using=db)
        if conn.in_atomic_block:
            transaction.on_commit(lambda: self._enqueue_decision(record), using=db)
        else:
            self._enqueue_decision(record)

    def write_change(self, record: dict[str, Any]) -> None:
        db = router.db_for_write(ChangeLog)
        conn = transaction.get_connection(using=db)
        if conn.in_atomic_block:
            transaction.on_commit(lambda: self._enqueue_change(record), using=db)
        else:
            self._enqueue_change(record)

    def flush(self) -> None:
        with self._lock:
            decisions = self._decisions
            changes = self._changes
            self._decisions = []
            self._changes = []
        if decisions:
            DecisionLog.objects.bulk_create(decisions)
        if changes:
            ChangeLog.objects.bulk_create(changes)


class CallableAuditWriter:
    """Adapter wrapping a ``(model_cls, record) -> None`` callable (e.g. async task enqueue)."""

    def __init__(self, fn: Callable[[type[Any], dict[str, Any]], Any]) -> None:
        self._fn = fn

    def write_decision(self, record: dict[str, Any]) -> None:
        self._fn(DecisionLog, record)

    def write_change(self, record: dict[str, Any]) -> None:
        self._fn(ChangeLog, record)

    def flush(self) -> None:
        return None


_SYNC_WRITER = SyncAuditWriter()
_BATCHED_WRITER = BatchedAuditWriter()


def get_audit_writer() -> AuditWriter:
    configured = conf.get("AUDIT_WRITER")
    if configured == "sync":
        return _SYNC_WRITER
    if configured == "batched":
        return _BATCHED_WRITER
    if isinstance(configured, str):
        target = import_string(configured)
        if isinstance(target, type):
            instance = target()
            if isinstance(instance, AuditWriter):
                return instance
            raise TypeError(
                f"Configured AUDIT_WRITER {configured!r} does not implement AuditWriter"
            )
        configured = target
    if isinstance(configured, AuditWriter):
        return configured
    if callable(configured):
        return CallableAuditWriter(configured)
    raise TypeError(f"Unsupported AUDIT_WRITER configuration: {configured!r}")


class _Uncommitted(threading.local):
    """Denials written inside a transaction that has not committed yet, per thread."""

    def __init__(self) -> None:
        self.denials: dict[object, dict[str, Any]] = {}


_UNCOMMITTED = _Uncommitted()


def track_denial(writer: AuditWriter, record: dict[str, Any]) -> None:
    """Remember a denial until its transaction commits, so a rollback cannot erase it.

    Only the built-in writers are tracked: they write through the request's connection. A custom
    writer decides its own durability.
    """
    if writer is not _SYNC_WRITER and writer is not _BATCHED_WRITER:
        return
    db = router.db_for_write(DecisionLog)
    if not transaction.get_connection(using=db).in_atomic_block:
        return
    token = object()
    _UNCOMMITTED.denials[token] = {**record, "created_at": timezone.now()}
    transaction.on_commit(lambda: _UNCOMMITTED.denials.pop(token, None), using=db)


def _write_rolled_back_denials() -> None:
    # Outside any transaction, whatever is still tracked was rolled back.
    db = router.db_for_write(DecisionLog)
    if not _UNCOMMITTED.denials or transaction.get_connection(using=db).in_atomic_block:
        return
    records = list(_UNCOMMITTED.denials.values())
    _UNCOMMITTED.denials.clear()
    DecisionLog.objects.bulk_create([DecisionLog(**record) for record in records])


def flush_audit_buffers() -> None:
    """Flush buffered audit records on both the default batched writer and active writer."""
    _write_rolled_back_denials()
    _BATCHED_WRITER.flush()
    writer = get_audit_writer()
    if writer is not _BATCHED_WRITER:
        writer.flush()


def flush_audit_buffers_safe() -> None:
    """Flush buffered audit records, logging instead of raising on shutdown/teardown errors."""
    try:
        flush_audit_buffers()
    except Exception:
        logger.warning("Failed to flush buffered audit records", exc_info=True)
