from __future__ import annotations

from typing import Any

from rest_framework.generics import GenericAPIView
from rest_framework.mixins import DestroyModelMixin, RetrieveModelMixin, UpdateModelMixin
from rest_framework.permissions import SAFE_METHODS, BasePermission
from rest_framework.request import Request
from rest_framework.views import APIView

from tenant_plane.api import check, current_context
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
        resource = getter(request) if callable(getter) else None
        return check(ctx, code, resource).allowed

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
