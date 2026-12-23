from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime
from typing import Any, TypeVar

from django.core.exceptions import ValidationError
from django.db.models import Model, Q, QuerySet
from django.utils import timezone
from django.utils.module_loading import import_string

from tenant_plane import conf
from tenant_plane.authz.cache import get_membership_grants
from tenant_plane.authz.evaluator import (
    check_membership,
    check_namespace_enabled,
    check_predicate,
    check_tenant,
    is_within_range,
    match_assignment,
)
from tenant_plane.authz.models import ScopeType
from tenant_plane.authz.registry import registry
from tenant_plane.authz.signals import decision_made
from tenant_plane.authz.types import Decision, PolicyBackend, ResourceRef
from tenant_plane.tenancy.context import Context

M = TypeVar("M", bound=Model)


def _normalize_resource(resource: ResourceRef | Any) -> ResourceRef | None:
    if resource is None:
        return None
    if isinstance(resource, ResourceRef):
        return resource
    return ResourceRef.from_object(resource)


logger = logging.getLogger(__name__)


class DefaultPolicyBackend:
    def __init__(
        self,
        *,
        clock: Callable[[], datetime] = timezone.now,
        cache_backend: Any = None,
    ) -> None:
        self.clock = clock
        self.cache_backend = cache_backend

    def _emit(
        self,
        ctx: Context | None,
        decision: Decision,
        resource: ResourceRef | None,
    ) -> Decision:
        sensitive = (
            registry.get_permission(decision.permission).sensitive
            if registry.has_permission(decision.permission)
            else False
        )
        # send_robust: a failing receiver (e.g. the audit writer) must not turn an
        # already-computed decision into an exception.
        for receiver, result in decision_made.send_robust(
            sender=type(self),
            ctx=ctx,
            decision=decision,
            resource=resource,
            sensitive=sensitive,
        ):
            if isinstance(result, Exception):
                logger.error("decision_made receiver %r failed", receiver, exc_info=result)
        return decision

    def check(
        self,
        ctx: Context | None,
        permission: str,
        resource: ResourceRef | Any = None,
    ) -> Decision:
        res = _normalize_resource(resource)
        return self._emit(ctx, self.evaluate(ctx, permission, res), res)

    def evaluate(
        self,
        ctx: Context | None,
        permission: str,
        resource: ResourceRef | None = None,
    ) -> Decision:
        """Compute a decision without emitting ``decision_made`` (for internal probes)."""
        res = resource
        if ctx is None:
            return Decision(False, "no_context", permission)

        # 1. Tenant
        err = check_tenant(ctx, res)
        if err is not None:
            return Decision(False, err, permission)

        # 2. Membership (and sponsor)
        now = self.clock()
        err = check_membership(ctx, now)
        if err is not None:
            return Decision(False, err, permission)

        # 3. Namespace enabled
        err = check_namespace_enabled(ctx, permission, res)
        if err is not None:
            return Decision(False, err, permission)

        # 4. Assignment match
        grants = get_membership_grants(
            ctx.tenant,
            ctx.membership,
            cache_backend=self.cache_backend,
        )
        matched = match_assignment(grants, permission, res, now)
        if matched is None:
            return Decision(False, "no_matching_assignment", permission)

        # 5. Predicate
        err = check_predicate(ctx, permission, res)
        if err is not None:
            return Decision(False, err, permission, matched_assignment_id=matched.assignment_id)

        # 6. Allow
        return Decision(True, "allowed", permission, matched_assignment_id=matched.assignment_id)

    def scope_queryset(
        self,
        ctx: Context | None,
        permission: str,
        queryset: QuerySet[M],
    ) -> QuerySet[M]:
        """Filter ``queryset`` to rows reachable by ``ctx`` for ``permission``.

        Note: Python predicates registered via ``registry.register(..., predicates=...)``
        are not translated to SQL and are not evaluated here. Callers that rely on
        row-level predicates must still call ``check()`` on individual objects.
        """
        if ctx is None:
            return queryset.none()

        if check_tenant(ctx, None) is not None:
            return queryset.none()

        now = self.clock()
        if check_membership(ctx, now) is not None:
            return queryset.none()

        if check_namespace_enabled(ctx, permission, None) is not None:
            return queryset.none()

        if registry.get_predicate(permission) is not None:
            logger.warning(
                "scope_queryset() for permission %r does not evaluate its registered Python "
                "predicate; callers must filter or check() rows individually",
                permission,
            )

        grants = get_membership_grants(
            ctx.tenant,
            ctx.membership,
            cache_backend=self.cache_backend,
        )

        active_grants = [
            g
            for g in grants
            if g.revoked_at is None
            and permission in g.permissions
            and is_within_range(
                now,
                g.valid_lower,
                g.valid_upper,
                lower_inc=g.valid_lower_inc,
                upper_inc=g.valid_upper_inc,
            )
        ]
        if not active_grants:
            return queryset.none()

        model = queryset.model
        has_unit_field = any(f.name == "unit" for f in model._meta.fields)
        model_resource_type = getattr(model, "resource_type", None) or model._meta.model_name

        # Tenant-wide grant covers all rows of the active tenant
        for g in active_grants:
            if g.scope_type == ScopeType.TENANT and g.tenant_wide:
                return queryset.filter(tenant_id=ctx.tenant.pk)

        q = Q()
        has_clause = False

        exact_unit_ids: set[Any] = set()
        subtree_paths: set[str] = set()
        resource_ids: set[str] = set()

        for g in active_grants:
            if g.scope_type == ScopeType.UNIT and has_unit_field:
                if g.include_descendants and g.unit_path:
                    subtree_paths.add(g.unit_path)
                elif g.unit_id is not None:
                    exact_unit_ids.add(g.unit_id)
            elif g.scope_type == ScopeType.RESOURCE and g.resource_type == model_resource_type:
                resource_ids.add(g.resource_id)

        if exact_unit_ids:
            q |= Q(unit_id__in=exact_unit_ids)
            has_clause = True
        for path in subtree_paths:
            q |= Q(unit__path__descendant_of=path)
            has_clause = True
        if resource_ids:
            pk_field = model._meta.pk
            parsed_ids: list[Any] = []
            for raw_id in resource_ids:
                try:
                    parsed_ids.append(
                        pk_field.to_python(raw_id) if pk_field is not None else raw_id
                    )
                except (ValueError, TypeError, ValidationError):
                    logger.warning(
                        "scope_queryset() skipped unparseable resource_id %r for permission %r "
                        "on model %s",
                        raw_id,
                        permission,
                        model._meta.label,
                    )
                    continue
            if parsed_ids:
                q |= Q(pk__in=parsed_ids)
                has_clause = True

        if not has_clause:
            return queryset.none()

        return queryset.filter(tenant_id=ctx.tenant.pk).filter(q)


def get_policy_backend() -> PolicyBackend:
    backend_setting = conf.get("POLICY_BACKEND")
    if isinstance(backend_setting, str):
        cls = import_string(backend_setting)
        return cls()  # type: ignore[no-any-return]
    return backend_setting  # type: ignore[no-any-return]


def check(
    ctx: Context | None,
    permission: str,
    resource: ResourceRef | Any = None,
) -> Decision:
    return get_policy_backend().check(ctx, permission, resource=resource)


def scope_queryset(
    ctx: Context | None,
    permission: str,
    queryset: QuerySet[M],
) -> QuerySet[M]:
    return get_policy_backend().scope_queryset(ctx, permission, queryset)
