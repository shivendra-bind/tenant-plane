from __future__ import annotations

from typing import Any

from django.apps import apps
from django.conf import settings
from django.contrib.postgres.fields import DateTimeRangeField
from django.db import models, transaction
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange

from tenant_plane.tenancy.context import current_context
from tenant_plane.tenancy.models import TenantMismatchError, TenantScopedModel


def _effective_tenant_id(obj: Any) -> Any:
    tenant_id = obj.tenant_id or getattr(getattr(obj, "tenant", None), "pk", None)
    if tenant_id is None:
        ctx = current_context()
        if ctx is not None:
            tenant_id = ctx.tenant.pk
    return tenant_id


class LTreeField(models.Field):
    def db_type(self, connection: Any) -> str:
        return "ltree"


@LTreeField.register_lookup
class LTreeDescendantOf(models.Lookup):
    lookup_name = "descendant_of"

    def as_sql(self, compiler: Any, connection: Any) -> tuple[str, tuple[Any, ...]]:
        lhs, lhs_params = self.process_lhs(compiler, connection)
        rhs, rhs_params = self.process_rhs(compiler, connection)
        return f"{lhs} <@ CAST({rhs} AS ltree)", (*lhs_params, *rhs_params)


def always_valid() -> DateTimeTZRange:
    return DateTimeTZRange(None, None)


class OrgUnit(TenantScopedModel):
    parent = models.ForeignKey(
        "self",
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="children",
    )
    kind = models.CharField(max_length=64)
    name = models.CharField(max_length=255)
    path = LTreeField(editable=False, default="u0")
    status = models.CharField(max_length=32, default="active")
    attrs = models.JSONField(default=dict, blank=True)
    valid = DateTimeRangeField(null=True, blank=True)

    class Meta:
        db_table = "tenant_plane_org_orgunit"
        constraints = [  # noqa: RUF012
            models.UniqueConstraint(
                fields=("tenant", "id"),
                name="tenant_plane_org_orgunit_tenant_id_unique",
            ),
        ]

    def save(self, *args: Any, **kwargs: Any) -> None:
        is_new = self.pk is None
        if is_new and self.__dict__.get("path") not in (None, "", "u0"):
            raise ValueError("OrgUnit.path is derived and cannot be supplied")
        tenant_id = _effective_tenant_id(self)
        parent_path: str | None = None
        if self.parent_id is not None:
            parent_row = (
                type(self)
                ._base_manager.filter(pk=self.parent_id)
                .values_list("tenant_id", "path")
                .first()
            )
            if parent_row is None:
                raise TenantMismatchError("A unit parent must belong to the same tenant")
            parent_tenant_id, parent_path = parent_row
            if tenant_id is not None and tenant_id != parent_tenant_id:
                raise TenantMismatchError("A unit parent must belong to the same tenant")
        if is_new:
            with transaction.atomic():
                super().save(*args, **kwargs)
                label = f"u{self.pk}"
                derived_path = label if parent_path is None else f"{parent_path}.{label}"
                type(self)._base_manager.filter(pk=self.pk).update(path=derived_path)
                self.path = derived_path
        else:
            super().save(*args, **kwargs)


class AbstractMembership(TenantScopedModel):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="+",
    )
    unit = models.ForeignKey(
        "tenant_plane_org.OrgUnit",
        on_delete=models.PROTECT,
        related_name="+",
    )
    kind = models.CharField(max_length=64, default="member")
    status = models.CharField(max_length=32, default="active")
    valid = DateTimeRangeField(default=always_valid, blank=True)
    external_ref = models.CharField(max_length=255, blank=True, default="")
    sponsor = models.ForeignKey(
        "self",
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="+",
    )
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="+",
    )

    class Meta:
        abstract = True

    @property
    def valid_from(self) -> Any:
        return None if self.valid is None else self.valid.lower

    @property
    def valid_to(self) -> Any:
        return None if self.valid is None else self.valid.upper

    def save(self, *args: Any, **kwargs: Any) -> None:
        if self.valid is not None and self.valid.isempty:
            raise ValueError("Membership.valid cannot be empty")
        tenant_id = _effective_tenant_id(self)
        if tenant_id is not None:
            if self.unit_id is not None:
                unit_tenant_id = (
                    OrgUnit._base_manager.filter(pk=self.unit_id)
                    .values_list("tenant_id", flat=True)
                    .first()
                )
                if unit_tenant_id != tenant_id:
                    raise TenantMismatchError(
                        "A membership unit must belong to the membership tenant"
                    )
            sponsor_id = getattr(self, "sponsor_id", None)
            if sponsor_id is not None:
                sponsor_tenant_id = (
                    type(self)
                    ._base_manager.filter(pk=sponsor_id)
                    .values_list("tenant_id", flat=True)
                    .first()
                )
                if sponsor_tenant_id != tenant_id:
                    raise TenantMismatchError("A sponsor must belong to the same tenant")
        super().save(*args, **kwargs)


class Membership(AbstractMembership):
    class Meta(AbstractMembership.Meta):
        swappable = "TENANT_PLANE_MEMBERSHIP_MODEL"
        db_table = "tenant_plane_org_membership"


class UnitScopedModel(TenantScopedModel):
    unit = models.ForeignKey(
        "tenant_plane_org.OrgUnit",
        on_delete=models.PROTECT,
        related_name="+",
    )

    class Meta:
        abstract = True

    def save(self, *args: Any, **kwargs: Any) -> None:
        tenant_id = _effective_tenant_id(self)
        if self.unit_id is not None and tenant_id is not None:
            unit_tenant_id = (
                OrgUnit._base_manager.filter(pk=self.unit_id)
                .values_list("tenant_id", flat=True)
                .first()
            )
            if unit_tenant_id != tenant_id:
                raise TenantMismatchError("A unit-scoped row must use a unit from the same tenant")
        super().save(*args, **kwargs)


def get_membership_model() -> type[models.Model]:
    model_setting = getattr(
        settings,
        "TENANT_PLANE_MEMBERSHIP_MODEL",
        "tenant_plane_org.Membership",
    )
    app_label, model_name = model_setting.split(".", maxsplit=1)
    return apps.get_model(app_label, model_name, require_ready=False)
