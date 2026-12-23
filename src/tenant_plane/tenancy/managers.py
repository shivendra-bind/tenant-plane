from __future__ import annotations

from collections.abc import Collection, Iterable
from typing import Any, Protocol, cast

from django.db import models

from tenant_plane.tenancy.context import get_context


class TenantOwned(Protocol):
    tenant_id: Any


class TenantQuerySet(models.QuerySet["models.Model"]):
    def _active_tenant_id(self) -> object:
        tenant = get_context().tenant
        if tenant is None:
            raise ValueError("The active tenant is not set")
        tenant_id = tenant.pk
        if tenant_id is None:
            raise ValueError("The active tenant must have a primary key")
        return tenant_id

    @staticmethod
    def _tenant_owned(obj: models.Model) -> TenantOwned:
        if not hasattr(obj, "tenant_id"):
            raise TypeError("TenantQuerySet can only write tenant-scoped models")
        return cast(TenantOwned, obj)

    def delete(self) -> tuple[int, dict[str, int]]:
        # Same rule as update(): even an unscoped queryset only deletes the active tenant's rows.
        scoped_queryset = self.filter(tenant_id=self._active_tenant_id())
        return super(TenantQuerySet, scoped_queryset).delete()

    def update(self, **kwargs: Any) -> int:
        active_tenant_id = self._active_tenant_id()
        for key in ("tenant_id", "tenant"):
            if key in kwargs:
                val = kwargs[key]
                if val is not None and hasattr(val, "pk"):
                    val = val.pk
                if val != active_tenant_id:
                    from tenant_plane.tenancy.models import TenantMismatchError

                    raise TenantMismatchError("Cannot update rows for a different tenant")
        scoped_queryset = self.filter(tenant_id=active_tenant_id)
        return super(TenantQuerySet, scoped_queryset).update(**kwargs)

    def bulk_create(
        self,
        objs: Iterable[models.Model],
        batch_size: int | None = None,
        ignore_conflicts: bool = False,
        update_conflicts: bool = False,
        update_fields: Collection[str] | None = None,
        unique_fields: Collection[str] | None = None,
    ) -> list[models.Model]:
        tenant_id = self._active_tenant_id()
        from tenant_plane.tenancy.models import TenantMismatchError

        objs = list(objs)
        for item in objs:
            obj = self._tenant_owned(item)
            if obj.tenant_id is None:
                obj.tenant_id = tenant_id
            elif obj.tenant_id != tenant_id:
                raise TenantMismatchError("Cannot create rows for a different tenant")
        kwargs: dict[str, Any] = {
            "batch_size": batch_size,
            "ignore_conflicts": ignore_conflicts,
        }
        if update_conflicts:
            kwargs.update(
                update_conflicts=True,
                update_fields=update_fields,
                unique_fields=unique_fields,
            )
        return super().bulk_create(objs, **kwargs)

    def bulk_update(
        self,
        objs: Iterable[models.Model],
        fields: Iterable[str],
        batch_size: int | None = None,
    ) -> int:
        tenant_id = self._active_tenant_id()
        from tenant_plane.tenancy.models import TenantMismatchError

        objs = list(objs)
        for item in objs:
            obj = self._tenant_owned(item)
            if obj.tenant_id is None:
                raise TenantMismatchError("Cannot update a row without a tenant")
            if obj.tenant_id != tenant_id:
                raise TenantMismatchError("Cannot update rows for a different tenant")
        return super().bulk_update(objs, fields, batch_size=batch_size)


class TenantManager(models.Manager["models.Model"]):
    def get_queryset(self) -> TenantQuerySet:
        context = get_context()
        tenant_id = context.tenant.pk
        if tenant_id is None:
            raise ValueError("The active tenant must have a primary key")
        return TenantQuerySet(self.model, using=self._db).filter(tenant_id=tenant_id)

    def unscoped(self) -> TenantQuerySet:
        return TenantQuerySet(self.model, using=self._db)
