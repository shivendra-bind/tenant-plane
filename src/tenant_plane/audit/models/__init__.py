from __future__ import annotations

from collections.abc import Iterable
from typing import Any, TypeVar

from django.db import models
from django.utils import timezone

M = TypeVar("M", bound="AppendOnlyAuditModel")


class AuditImmutabilityError(PermissionError):
    """Raised when attempting to update or delete an append-only audit log row."""


class AppendOnlyQuerySet(models.QuerySet[M]):
    def update(self, **kwargs: Any) -> int:
        raise AuditImmutabilityError("Audit logs are append-only and cannot be updated.")

    def delete(self) -> tuple[int, dict[str, int]]:
        raise AuditImmutabilityError("Audit logs are append-only and cannot be deleted.")


class AppendOnlyManager(models.Manager[M]):
    def get_queryset(self) -> AppendOnlyQuerySet[M]:
        return AppendOnlyQuerySet(self.model, using=self._db)

    def bulk_update(
        self,
        objs: Iterable[M],
        fields: Iterable[str],
        batch_size: int | None = None,
    ) -> int:
        raise AuditImmutabilityError("Audit logs are append-only and cannot be updated.")


class AppendOnlyAuditModel(models.Model):
    objects: AppendOnlyManager[Any] = AppendOnlyManager()

    class Meta:
        abstract = True

    def save(self, *args: Any, **kwargs: Any) -> None:
        if not self._state.adding or kwargs.get("force_update"):
            raise AuditImmutabilityError("Audit logs are append-only and cannot be updated.")
        super().save(*args, **kwargs)

    def delete(self, *args: Any, **kwargs: Any) -> tuple[int, dict[str, int]]:
        raise AuditImmutabilityError("Audit logs are append-only and cannot be deleted.")


class DecisionLog(AppendOnlyAuditModel):
    """Append-only, time-partitioned authorization decision audit log."""

    created_at = models.DateTimeField(default=timezone.now, db_index=True)
    request_id = models.CharField(max_length=64, blank=True, default="")
    tenant_id = models.CharField(max_length=64, blank=True, default="", db_index=True)
    membership_id = models.CharField(max_length=64, blank=True, default="", db_index=True)
    permission = models.CharField(max_length=150, db_index=True)
    resource_type = models.CharField(max_length=100, blank=True, default="")
    resource_id = models.CharField(max_length=128, blank=True, default="")
    allowed = models.BooleanField()
    sensitive = models.BooleanField(default=False)
    reason = models.CharField(max_length=64, blank=True, default="")
    matched_assignment_id = models.CharField(max_length=64, blank=True, default="")

    objects = AppendOnlyManager()

    class Meta:
        db_table = "tenant_plane_audit_decisionlog"
        indexes = [  # noqa: RUF012
            models.Index(fields=("tenant_id", "created_at"), name="tp_audit_declog_t_ts_idx"),
            models.Index(fields=("permission", "created_at"), name="tp_audit_declog_p_ts_idx"),
        ]

    def __str__(self) -> str:
        outcome = "allow" if self.allowed else "deny"
        return f"{self.permission}:{outcome} ({self.reason})"


class ChangeLog(AppendOnlyAuditModel):
    """Append-only audit log for authorization and org structure mutations."""

    created_at = models.DateTimeField(default=timezone.now, db_index=True)
    event_type = models.CharField(max_length=64, db_index=True)
    tenant_id = models.CharField(max_length=64, blank=True, default="", db_index=True)
    actor_membership_id = models.CharField(max_length=64, blank=True, default="", db_index=True)
    target_type = models.CharField(max_length=64, blank=True, default="")
    target_id = models.CharField(max_length=64, blank=True, default="", db_index=True)
    payload = models.JSONField(default=dict, blank=True)

    objects = AppendOnlyManager()

    class Meta:
        db_table = "tenant_plane_audit_changelog"
        indexes = [  # noqa: RUF012
            models.Index(fields=("tenant_id", "created_at"), name="tp_audit_chglog_t_ts_idx"),
            models.Index(fields=("event_type", "created_at"), name="tp_audit_chglog_e_ts_idx"),
        ]

    def __str__(self) -> str:
        return f"{self.event_type}:{self.target_type}:{self.target_id}"


__all__ = [
    "AppendOnlyAuditModel",
    "AppendOnlyManager",
    "AppendOnlyQuerySet",
    "AuditImmutabilityError",
    "ChangeLog",
    "DecisionLog",
]
