from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from django.core.exceptions import ValidationError
from rest_framework.generics import GenericAPIView
from rest_framework.mixins import (
    CreateModelMixin,
    DestroyModelMixin,
    RetrieveModelMixin,
    UpdateModelMixin,
)
from rest_framework.permissions import SAFE_METHODS, BasePermission
from rest_framework.request import Request
from rest_framework.views import APIView

from tenant_plane.api import OrgUnit, ResourceRef, check, current_context, has_any_grant
from tenant_plane.tenancy.context import Context

_OBJECT_ACTIONS = frozenset({"retrieve", "update", "partial_update", "destroy"})
_OBJECT_MIXINS: dict[str, type] = {
    "GET": RetrieveModelMixin,
    "HEAD": RetrieveModelMixin,
    "PUT": UpdateModelMixin,
    "PATCH": UpdateModelMixin,
    "DELETE": DestroyModelMixin,
}


def required_permission(view: Any, request: Request) -> str | None:
    """Resolve the permission code a view requires for this request, or ``None``.

    A view declares either ``required_permission = "ns.res.action"`` (all methods) or
    ``required_permissions = {"get": ..., "post": ..., "update": ...}`` keyed by lower-case HTTP
    method or by viewset action. Anything not declared resolves to ``None`` and is denied.
    """
    mapping = getattr(view, "required_permissions", None)
    if mapping:
        action = getattr(view, "action", None)
        if action and action in mapping:
            return str(mapping[action])
        method = (request.method or "").lower()
        if method in mapping:
            return str(mapping[method])
        return None
    code = getattr(view, "required_permission", None)
    return str(code) if code else None


def active_context(request: Request) -> Context | None:
    """The tenant-plane context for ``request``, or ``None`` if it is unusable.

    The context comes from the tenancy and membership middleware, not from DRF authentication.
    A membership that belongs to a different user than the one DRF authenticated is rejected.
    """
    ctx = current_context()
    if ctx is None or ctx.membership is None:
        return None
    user = request.user
    if not getattr(user, "is_authenticated", False):
        return None
    if ctx.membership.user_id != user.pk:
        return None
    return ctx


def _has_tenant_filter_backend(view: Any) -> bool:
    if not isinstance(view, GenericAPIView):
        return False
    from tenant_plane.contrib.drf.filters import TenantPlaneFilterBackend

    return any(
        isinstance(b, type) and issubclass(b, TenantPlaneFilterBackend)
        for b in getattr(view, "filter_backends", ())
    )


def _uses_tenant_serializer_mixin(view: Any) -> bool:
    if not isinstance(view, GenericAPIView):
        return False
    from tenant_plane.contrib.drf.serializers import TenantPlaneSerializerMixin

    cls = getattr(view, "serializer_class", None)
    if isinstance(cls, type) and issubclass(cls, TenantPlaneSerializerMixin):
        return True
    get_cls = getattr(view, "get_serializer_class", None)
    if callable(get_cls):
        try:
            resolved = get_cls()
        except (AssertionError, AttributeError, TypeError):
            return False
        return isinstance(resolved, type) and issubclass(resolved, TenantPlaneSerializerMixin)
    return False


def _saves_through_serializer(view: Any) -> bool:
    """Return True if DRF's own create code runs, which always saves through the serializer."""
    return (
        type(view).create is CreateModelMixin.create
        and type(view).perform_create is CreateModelMixin.perform_create
    )


def _unit_resource_from_request(
    request: Request,
    view: APIView,
    ctx: Context,
    unit_field: str,
) -> ResourceRef | None:
    data = getattr(request, "data", None)
    if not isinstance(data, Mapping):
        return None
    raw_unit_id = data.get(unit_field)
    if raw_unit_id in (None, "") or isinstance(raw_unit_id, bool):
        return None
    try:
        unit = OrgUnit._base_manager.filter(pk=raw_unit_id, tenant_id=ctx.tenant.pk).first()
    except (ValueError, TypeError, ValidationError):
        return None
    if unit is None:
        return None
    model = getattr(getattr(view, "queryset", None), "model", None)
    if model is None:
        ser_cls = getattr(view, "serializer_class", None)
        model = getattr(getattr(ser_cls, "Meta", None), "model", None)
    r_type = (
        getattr(model, "resource_type", None) or model._meta.model_name
        if model is not None
        else "orgunit"
    )
    return ResourceRef(
        type=str(r_type),
        id=None,
        tenant_id=ctx.tenant.pk,
        unit_id=unit.pk,
        unit_path=unit.path,
    )


def _is_create_action(request: Request, view: APIView) -> bool:
    if request.method != "POST":
        return False
    action = getattr(view, "action", None)
    if action is not None:
        return bool(action == "create") and isinstance(view, CreateModelMixin)
    return isinstance(view, CreateModelMixin)


class TenantPlanePermission(BasePermission):
    """Delegates to ``tenant_plane.check``. Default deny.

    - No usable context, or no declared permission for the request: denied.
    - Detail requests (DRF's retrieve/update/destroy mixins, viewset detail actions, or a view
      that sets ``object_level_permission = True`` because it calls ``get_object()``): ``has_object_permission`` runs ``check``
      against the object, including Python predicates. Views (including custom
      ``@action(detail=True)`` handlers and overridden ``retrieve``/``update``/``destroy`` methods)
      **must** call ``self.get_object()`` or ``self.check_object_permissions(request, obj)``;
      skipping them bypasses object-level authorization.
    - List-style safe requests on views with :class:`TenantPlaneFilterBackend`: allowed here; the
      filter backend narrows rows with ``scope_queryset``.
    - Creates on views whose serializer uses :class:`TenantPlaneSerializerMixin`: the member only
      needs the permission somewhere, and the serializer authorizes the new row. This is automatic
      while the view keeps DRF's ``create`` and ``perform_create``. A view that overrides either
      sets ``defer_create_check_to_serializer = True`` to promise that it still saves through that
      serializer; without it the check below applies.
    - Other requests (creates, or plain ``APIView`` views without generic object/filter hooks):
      ``check`` against ``view.get_permission_resource()`` if the view defines it, otherwise a
      tenant-level check (so unit-scoped grants do not authorise creates or unguarded views).
    """

    def has_permission(self, request: Request, view: APIView) -> bool:
        ctx = active_context(request)
        code = required_permission(view, request)
        if ctx is None or code is None:
            return False
        if isinstance(view, GenericAPIView) and self._is_detail(request, view):
            return True  # decided in has_object_permission
        if request.method in SAFE_METHODS and _has_tenant_filter_backend(view):
            return True  # rows narrowed by the filter backend
        getter = getattr(view, "get_permission_resource", None)
        if callable(getter):
            resource = getter(request)
            return check(ctx, code, resource).allowed
        if request.method == "POST" and (
            getattr(view, "defer_create_check_to_serializer", False)
            or (
                _is_create_action(request, view)
                and _uses_tenant_serializer_mixin(view)
                and _saves_through_serializer(view)
            )
        ):
            request._tp_create_deferred = True
            return has_any_grant(ctx, code)
        unit_field = getattr(view, "permission_unit_field", None)
        if isinstance(unit_field, str) and unit_field:
            unit_res = _unit_resource_from_request(request, view, ctx, unit_field)
            if unit_res is None:
                return False
            return check(ctx, code, unit_res).allowed
        return check(ctx, code, None).allowed

    def has_object_permission(self, request: Request, view: APIView, obj: Any) -> bool:
        ctx = active_context(request)
        code = required_permission(view, request)
        if ctx is None or code is None:
            return False
        return check(ctx, code, obj).allowed

    @staticmethod
    def _is_detail(request: Request, view: APIView) -> bool:
        lookup = getattr(view, "lookup_url_kwarg", None) or getattr(view, "lookup_field", "pk")
        if lookup not in getattr(view, "kwargs", {}):
            return False
        # A "pk" in the URL may name a parent (nested routes), so require evidence that the
        # handler loads the object, which is what runs has_object_permission.
        if getattr(view, "object_level_permission", False):
            return True
        action = getattr(view, "action", None)
        if action is not None:  # viewsets
            return bool(getattr(view, "detail", False)) or action in _OBJECT_ACTIONS
        mixin = _OBJECT_MIXINS.get(request.method or "")
        return mixin is not None and isinstance(view, mixin)
