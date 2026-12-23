from django.db import models

from tenant_plane.api import TenantScopedModel, UnitScopedModel


class TenantRecord(TenantScopedModel):
    name = models.CharField(max_length=100)


class UnitRecord(UnitScopedModel):
    name = models.CharField(max_length=100)
