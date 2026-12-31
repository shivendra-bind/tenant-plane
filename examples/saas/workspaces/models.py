from __future__ import annotations

from typing import ClassVar

from django.conf import settings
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


class DocumentStatus(models.TextChoices):
    DRAFT = "draft", "Draft"
    PUBLISHED = "published", "Published"
    ARCHIVED = "archived", "Archived"


class Document(UnitScopedModel):
    """A unit-scoped document demonstrating ABAC, environment rules, and field permissions."""

    resource_type = "document"

    title = models.CharField(max_length=200)
    content = models.TextField(blank=True, default="")
    status = models.CharField(
        max_length=20,
        choices=DocumentStatus.choices,
        default=DocumentStatus.DRAFT,
    )
    is_locked = models.BooleanField(default=False)
    creator = models.ForeignKey(
        settings.TENANT_PLANE_MEMBERSHIP_MODEL,
        on_delete=models.PROTECT,
        related_name="+",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return self.title
