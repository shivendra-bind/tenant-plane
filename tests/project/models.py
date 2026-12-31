from django.db import models

from tenant_plane.api import TenantScopedModel, UnitScopedModel


class TenantRecord(TenantScopedModel):
    name = models.CharField(max_length=100)


class UnitRecord(UnitScopedModel):
    name = models.CharField(max_length=100)


class AbacRecord(TenantScopedModel):
    """Column types ABAC conditions must handle, plus a ``unit`` that is not an ``OrgUnit``."""

    region = models.CharField(max_length=32, null=True, blank=True)
    unit = models.CharField(max_length=16, default="kg")
    due_on = models.DateField(null=True, blank=True)
    starts_at = models.DateTimeField(null=True, blank=True)
    external_id = models.UUIDField(null=True, blank=True)
    price = models.DecimalField(max_digits=20, decimal_places=2, null=True, blank=True)
