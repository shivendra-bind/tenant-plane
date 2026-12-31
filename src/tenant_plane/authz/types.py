from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar

from django.db.models import Model, QuerySet

from tenant_plane.tenancy.context import Context

M = TypeVar("M", bound=Model)


@dataclass(frozen=True, slots=True)
class ResourceRef:
    type: str
    id: str | int | None = None
    tenant_id: Any = None
    unit_id: Any = None
    unit_path: str | None = None
    obj: Any = None

    @classmethod
    def from_object(cls, obj: Any, *, resource_type: str | None = None) -> ResourceRef:
        if isinstance(obj, cls):
            return obj
        if isinstance(obj, Mapping):
            r_type = resource_type or str(obj.get("resource_type") or "resource")
            return cls(
                type=str(r_type),
                id=obj.get("id", obj.get("pk")),
                tenant_id=obj.get("tenant_id"),
                unit_id=obj.get("unit_id"),
                unit_path=obj.get("unit_path"),
                obj=obj,
            )
        described = getattr(obj, "resource_type", None) or (
            resource_type and (hasattr(obj, "pk") or hasattr(obj, "id"))
        )
        # A bare id, queryset or class has no tenant to check, so it must not pass as a resource.
        if isinstance(obj, type) or not (isinstance(obj, Model) or described):
            raise TypeError(
                f"Cannot use {type(obj).__name__} as a resource: pass a model instance, a mapping, "
                "a ResourceRef, or an object with a 'resource_type'"
            )
        meta = getattr(obj, "_meta", None)
        r_type = (
            resource_type
            or getattr(obj, "resource_type", None)
            or (meta.model_name if meta is not None else type(obj).__name__.lower())
        )
        tenant_id = getattr(obj, "tenant_id", None)
        unit_id = getattr(obj, "unit_id", None)
        unit_path: str | None = None
        state = getattr(obj, "_state", None)
        fields_cache = getattr(state, "fields_cache", None)
        if isinstance(fields_cache, dict) and "unit" in fields_cache:
            cached_unit = fields_cache["unit"]
            if cached_unit is not None:
                unit_path = getattr(cached_unit, "path", None)
                if unit_id is None:
                    unit_id = getattr(cached_unit, "pk", None)
        elif unit_id is not None:
            unit = getattr(obj, "unit", None)
            if unit is not None:
                unit_path = getattr(unit, "path", None)
        return cls(
            type=str(r_type),
            id=getattr(obj, "pk", getattr(obj, "id", None)),
            tenant_id=tenant_id,
            unit_id=unit_id,
            unit_path=unit_path,
            obj=obj,
        )


@dataclass(frozen=True, slots=True)
class Decision:
    allowed: bool
    reason: str
    permission: str
    matched_assignment_id: Any = None


class PolicyBackend(Protocol):
    def check(
        self,
        ctx: Context | None,
        permission: str,
        resource: ResourceRef | Any = None,
        *,
        field: str | None = None,
    ) -> Decision: ...

    def scope_queryset(
        self,
        ctx: Context | None,
        permission: str,
        queryset: QuerySet[M],
    ) -> QuerySet[M]: ...
