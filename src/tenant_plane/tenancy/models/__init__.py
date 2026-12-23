from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from django.apps import apps
from django.conf import settings
from django.db import models

from tenant_plane.tenancy.managers import TenantManager


class TenantMismatchError(ValueError):
    pass


class AbstractTenant(models.Model):
    slug = models.SlugField(unique=True)
    name = models.CharField(max_length=255)
    status = models.CharField(max_length=32, default="active")
    settings = models.JSONField(default=dict, blank=True)
    grants_version = models.BigIntegerField(default=0, editable=False)

    class Meta:
        abstract = True

    def save(
        self,
        *args: Any,
        force_insert: Any = False,
        force_update: bool = False,
        using: str | None = None,
        update_fields: Iterable[str] | None = None,
    ) -> None:
        if not self._state.adding and not force_insert and update_fields is None:
            deferred = self.get_deferred_fields()
            update_fields = [
                f.name
                for f in self._meta.concrete_fields
                if not f.primary_key
                and not getattr(f, "generated", False)
                and f.name != "grants_version"
                and f.attname not in deferred
            ]
        super().save(
            *args,
            force_insert=force_insert,
            force_update=force_update,
            using=using,
            update_fields=update_fields,
        )


class Tenant(AbstractTenant):
    class Meta(AbstractTenant.Meta):
        swappable = "TENANT_PLANE_TENANT_MODEL"
        verbose_name = "tenant"
        verbose_name_plural = "tenants"


class TenantScopedModel(models.Model):
    tenant = models.ForeignKey(
        getattr(settings, "TENANT_PLANE_TENANT_MODEL", "tenant_plane_tenancy.Tenant"),
        on_delete=models.PROTECT,
        related_name="+",
    )
    objects = TenantManager()

    class Meta:
        abstract = True

    def save(self, *args: Any, **kwargs: Any) -> None:
        from tenant_plane.tenancy.context import get_context

        active_tenant_id = get_context().tenant.pk
        if active_tenant_id is None:
            raise ValueError("The active tenant must have a primary key")
        tenant_id = self.__dict__.get("tenant_id")
        if tenant_id is None:
            self.tenant_id = active_tenant_id
        elif tenant_id != active_tenant_id:
            raise TenantMismatchError("Cannot save a tenant-scoped row in a different tenant")
        if self.pk is not None:
            # Django's save() issues an UPDATE by primary key through the unscoped base manager,
            # so a foreign pk would overwrite another tenant's row. Check the stored owner first.
            # RLS blocks this for the application role; this guard also covers superusers.
            owner = type(self)._base_manager.filter(pk=self.pk).values_list("tenant_id", flat=True)
            stored_tenant_id = owner.first()
            if stored_tenant_id is not None and stored_tenant_id != active_tenant_id:
                raise TenantMismatchError("Cannot overwrite a row that belongs to another tenant")
        super().save(*args, **kwargs)


def get_tenant_model() -> type[models.Model]:
    model_setting = getattr(
        settings,
        "TENANT_PLANE_TENANT_MODEL",
        "tenant_plane_tenancy.Tenant",
    )
    app_label, model_name = model_setting.split(".", maxsplit=1)
    return apps.get_model(app_label, model_name, require_ready=False)
