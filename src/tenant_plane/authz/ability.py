"""Request-scoped ``PermissionSet`` ability object and ``AuthorizationError``."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, TypeVar

from django.core.exceptions import PermissionDenied
from django.db.models import Model, QuerySet

from tenant_plane.authz.backend import DefaultPolicyBackend, get_policy_backend
from tenant_plane.authz.types import Decision, PolicyBackend, ResourceRef
from tenant_plane.tenancy.context import Context, current_context

M = TypeVar("M", bound=Model)

_UNSET: Any = object()


class AuthorizationError(PermissionDenied):
    """Raised when an authorization check fails (subclasses Django's ``PermissionDenied``)."""

    def __init__(
        self,
        message: str = "Missing permission",
        *,
        decision: Decision | None = None,
    ) -> None:
        super().__init__(message)
        self.decision = decision


class PermissionSet:
    """Bound ability object for a single ``Context``, sharing one backend instance.

    - ``.can(...)`` defaults to ``audit=False`` so UI visibility and field-redaction probes
      do not flood ``DecisionLog``.
    - ``.check(...)`` and ``.authorize(...)`` always emit ``decision_made`` audit events.
    """

    def __init__(
        self,
        ctx: Context | None,
        *,
        backend: PolicyBackend | None = None,
    ) -> None:
        self.ctx = ctx
        self._backend: PolicyBackend = backend if backend is not None else get_policy_backend()

    def check(
        self,
        permission: str,
        resource: ResourceRef | Any = None,
        *,
        field: str | None = None,
    ) -> Decision:
        if field is None:
            return self._backend.check(self.ctx, permission, resource=resource)
        return self._backend.check(self.ctx, permission, resource=resource, field=field)

    def can(
        self,
        permission: str,
        resource: ResourceRef | Any = None,
        *,
        field: str | None = None,
        audit: bool = False,
    ) -> bool:
        if audit:
            return self.check(permission, resource=resource, field=field).allowed
        if isinstance(self._backend, DefaultPolicyBackend):
            return self._backend.evaluate(
                self.ctx, permission, resource=resource, field=field
            ).allowed
        return self.check(permission, resource=resource, field=field).allowed

    def can_any(self, permission: str) -> bool:
        if isinstance(self._backend, DefaultPolicyBackend):
            return self._backend.has_any_grant(self.ctx, permission)
        return self.can(permission, resource=None, audit=False)

    def authorize(
        self,
        permission: str,
        resource: ResourceRef | Any = None,
        *,
        field: str | None = None,
    ) -> Decision:
        decision = self.check(permission, resource=resource, field=field)
        if not decision.allowed:
            raise AuthorizationError(
                f"Permission {permission!r} denied ({decision.reason})",
                decision=decision,
            )
        return decision

    def permitted_fields(
        self,
        permission: str,
        resource: ResourceRef | Any = None,
        *,
        all_fields: Iterable[str] | None = None,
    ) -> frozenset[str] | None:
        if isinstance(self._backend, DefaultPolicyBackend):
            return self._backend.permitted_fields(
                self.ctx, permission, resource=resource, all_fields=all_fields
            )
        if self.can(permission, resource=resource, audit=False):
            return None
        return frozenset()

    def pick_permitted_fields(
        self,
        permission: str,
        data: Mapping[str, Any],
        resource: ResourceRef | Any = None,
    ) -> dict[str, Any]:
        if isinstance(self._backend, DefaultPolicyBackend):
            return self._backend.pick_permitted_fields(
                self.ctx, permission, data, resource=resource
            )
        if self.can(permission, resource=resource, audit=False):
            return dict(data)
        return {}

    def scope_queryset(self, permission: str, queryset: QuerySet[M]) -> QuerySet[M]:
        return self._backend.scope_queryset(self.ctx, permission, queryset)


def permissions_for(
    ctx: Context | None = _UNSET,
    *,
    backend: PolicyBackend | None = None,
) -> PermissionSet:
    """Return a bound :class:`PermissionSet` for ``ctx`` (defaulting to ``current_context()``)."""
    resolved = current_context() if ctx is _UNSET else ctx
    return PermissionSet(resolved, backend=backend)
