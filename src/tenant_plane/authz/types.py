from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, TypeVar

from django.db.models import Model, QuerySet

from tenant_plane.tenancy.context import Context

M = TypeVar("M", bound=Model)


@dataclass(frozen=True, slots=True)
class ResourceRef:
    type: str
    id: str | int
    tenant_id: Any = None
    unit_id: Any = None
    unit_path: str | None = None
    obj: Any = None

    @classmethod
    def from_object(cls, obj: Any, *, resource_type: str | None = None) -> ResourceRef:
        if isinstance(obj, cls):
            return obj
        r_type = resource_type or getattr(obj, "resource_type", None) or obj._meta.model_name
        tenant_id = getattr(obj, "tenant_id", None)
        unit_id = getattr(obj, "unit_id", None)
        unit_path: str | None = None
        if unit_id is not None:
            unit = getattr(obj, "unit", None)
            if unit is not None:
                unit_path = getattr(unit, "path", None)
        return cls(
            type=str(r_type),
            id=obj.pk,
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
    ) -> Decision: ...

    def scope_queryset(
        self,
        ctx: Context | None,
        permission: str,
        queryset: QuerySet[M],
    ) -> QuerySet[M]: ...
