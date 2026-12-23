from __future__ import annotations

from typing import ClassVar

from django.db import models

from tenant_plane.api import TenantScopedModel, UnitScopedModel


class Project(UnitScopedModel):
    """A project owned by one brand (an org unit) of a customer account."""

    resource_type = "project"

    name = models.CharField(max_length=200)
    archived = models.BooleanField(default=False)

    class Meta:
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(
                fields=["tenant", "unit", "name"],
                name="workspaces_unique_project_name_per_brand",
            ),
        ]

    def __str__(self) -> str:
        return self.name


class Invoice(TenantScopedModel):
    """A billing record. Account-level: it belongs to the tenant, not to any brand."""

    resource_type = "invoice"

    number = models.CharField(max_length=32)
    amount_cents = models.PositiveIntegerField()

    class Meta:
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(
                fields=["tenant", "number"],
                name="workspaces_unique_invoice_number_per_tenant",
            ),
        ]

    def __str__(self) -> str:
        return self.number
