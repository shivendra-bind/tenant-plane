from __future__ import annotations

from typing import Any

from django.db.models import QuerySet
from rest_framework.filters import BaseFilterBackend
from rest_framework.request import Request
from rest_framework.views import APIView

from tenant_plane.api import check, scope_queryset
from tenant_plane.authz.registry import registry
from tenant_plane.contrib.drf.permissions import active_context, required_permission


class TenantPlaneFilterBackend(BaseFilterBackend):
    """Narrow a queryset to the rows the active membership may reach.

    Uses ``scope_queryset``, which does not run Python predicates. When the required permission
    has a registered predicate, every remaining row is also run through ``check`` and only the
    allowed rows are kept (``pk__in``), so a list never shows a row a detail request would deny.
    That costs one evaluation per row; a view whose queryset already enforces the predicate in SQL
    can set ``predicates_applied_in_queryset = True`` to skip it.

    Fails closed: with no usable context or no declared permission, the result is empty.
    """

    def filter_queryset(self, request: Request, queryset: QuerySet[Any], view: APIView) -> Any:
        ctx = active_context(request)
        code = required_permission(view, request)
        if ctx is None or code is None:
            return queryset.none()
        scoped = scope_queryset(ctx, code, queryset)
        if registry.get_predicate(code) is None or getattr(
            view, "predicates_applied_in_queryset", False
        ):
            return scoped
        allowed = [row.pk for row in scoped if check(ctx, code, row).allowed]
        return queryset.filter(pk__in=allowed)
