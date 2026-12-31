from __future__ import annotations

import logging
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime
from typing import Any, TypeVar

from django.core.exceptions import ValidationError
from django.db.models import Model, Q, QuerySet
from django.utils import timezone
from django.utils.module_loading import import_string

from tenant_plane import conf
from tenant_plane.authz.cache import CachedGrant, get_membership_grants
from tenant_plane.authz.conditions import (
    ConstBool,
    and_q,
    compile_condition_to_q,
    evaluate_condition,
    negate_condition_q,
    or_q,
)
from tenant_plane.authz.evaluator import (
    _expand_fields,
    check_global_condition,
    check_membership,
    check_namespace_enabled,
    check_predicate,
    check_tenant,
    evaluate_grant_fields,
    is_within_range,
    match_assignment_abac,
    resolve_resource_spec,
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


def _infer_known_fields(
    permission: str,
    resource: ResourceRef | None,
    all_fields: Iterable[str] | None,
) -> frozenset[str] | None:
    if all_fields is not None:
        return frozenset(all_fields)
    spec = resolve_resource_spec(permission, resource)
    if spec is not None and spec.data_fields:
        return spec.allowed_data_fields()
    if resource is not None and resource.obj is not None:
        obj = resource.obj
        if isinstance(obj, Model):
            names: set[str] = set()
            for f in obj._meta.concrete_fields:
                names.add(f.name)
                if getattr(f, "attname", None):
                    names.add(f.attname)
            return frozenset(names)
        if isinstance(obj, Mapping):
            return frozenset(str(k) for k in obj)
    return None


def _model_field_aliases(model_or_obj: Any) -> dict[str, frozenset[str]]:
    """Map Django FK/concrete ``name`` and ``attname`` pairs (e.g. ``unit`` <-> ``unit_id``)."""
    if model_or_obj is None:
        return {}
    model = (
        model_or_obj
        if isinstance(model_or_obj, type) and issubclass(model_or_obj, Model)
        else (model_or_obj.__class__ if isinstance(model_or_obj, Model) else None)
    )
    if model is None:
        return {}
    aliases: dict[str, frozenset[str]] = {}
    for f in model._meta.concrete_fields:
        attname = getattr(f, "attname", None)
        if attname and attname != f.name:
            group = frozenset({f.name, attname})
            aliases[f.name] = group
            aliases[attname] = group
    return aliases


def _merge_field_aliases(
    base: Mapping[str, frozenset[str]],
    extra: Mapping[str, Iterable[str]] | None,
) -> dict[str, frozenset[str]]:
    if not extra:
        return dict(base)
    merged: dict[str, set[str]] = {k: set(v) for k, v in base.items()}
    for key, values in extra.items():
        group = set(values)
        group.add(key)
        for member in list(group):
            if member in merged:
                group.update(merged[member])
        for member in group:
            merged.setdefault(member, set()).update(group)
    return {k: frozenset(v) for k, v in merged.items()}


def _compile_role_rules_to_q(
    grant: CachedGrant,
    *,
    permission: str,
    ctx: Context,
    now: datetime,
    model: type[Model],
    field_map: Mapping[str, str] | None,
) -> ConstBool | Q:
    role_rules = [r for r in grant.policy_rules if r.permission == permission]
    if not role_rules:
        return ConstBool(True)

    model_aliases = _model_field_aliases(model)
    # Classify field-level deny rules into unconditional (ConstBool(True)) vs conditional.
    unconditional_denied_fields: set[str] = set()
    cond_deny_negations: dict[str, list[ConstBool | Q]] = {}
    for r in role_rules:
        if r.effect == "deny" and r.fields is not None:
            compiled_deny = compile_condition_to_q(
                r.condition,
                ctx=ctx,
                now=now,
                model=model,
                field_map=field_map,
                undecidable=True,
            )
            expanded_deny = _expand_fields(r.fields, model_aliases)
            if isinstance(compiled_deny, ConstBool) and compiled_deny.value:
                unconditional_denied_fields.update(expanded_deny)
            elif not (isinstance(compiled_deny, ConstBool) and not compiled_deny.value):
                neg_q = negate_condition_q(
                    r.condition, ctx=ctx, now=now, model=model, field_map=field_map
                )
                for fname in expanded_deny:
                    cond_deny_negations.setdefault(fname, []).append(neg_q)

    expanded_grant_fields = (
        _expand_fields(grant.allowed_fields, model_aliases)
        if grant.allowed_fields is not None
        else None
    )
    if expanded_grant_fields is not None and not (
        expanded_grant_fields - unconditional_denied_fields
    ):
        return ConstBool(False)

    allow_parts: list[ConstBool | Q] = []
    all_model_fields: set[str] | None = None
    for r in role_rules:
        if r.effect != "allow":
            continue
        effective_fields = _expand_fields(r.fields, model_aliases) if r.fields is not None else None
        if expanded_grant_fields is not None:
            effective_fields = (
                expanded_grant_fields
                if effective_fields is None
                else (effective_fields & expanded_grant_fields)
            )
        allow_cond_q = compile_condition_to_q(
            r.condition, ctx=ctx, now=now, model=model, field_map=field_map
        )
        if isinstance(allow_cond_q, ConstBool) and not allow_cond_q.value:
            continue

        if effective_fields is not None:
            effective_fields = effective_fields - unconditional_denied_fields
            if not effective_fields:
                continue
            if cond_deny_negations:
                any_survives: ConstBool | Q
                survives_parts: list[ConstBool | Q] = []
                unrestricted_field = False
                for fname in effective_fields:
                    if fname not in cond_deny_negations:
                        unrestricted_field = True
                        break
                    survives_parts.append(and_q(*cond_deny_negations[fname]))
                any_survives = ConstBool(True) if unrestricted_field else or_q(*survives_parts)
                allow_parts.append(and_q(allow_cond_q, any_survives))
            else:
                allow_parts.append(allow_cond_q)
        elif cond_deny_negations:
            if all_model_fields is None:
                all_model_fields = {
                    f.name for f in model._meta.concrete_fields
                } - unconditional_denied_fields
            if not all_model_fields:
                continue
            if all(fname in cond_deny_negations for fname in all_model_fields):
                any_survives = or_q(
                    *(and_q(*cond_deny_negations[fname]) for fname in all_model_fields)
                )
                allow_parts.append(and_q(allow_cond_q, any_survives))
            else:
                allow_parts.append(allow_cond_q)
        else:
            allow_parts.append(allow_cond_q)
    if not allow_parts:
        return ConstBool(False)
    allow_q = or_q(*allow_parts)
    if isinstance(allow_q, ConstBool) and not allow_q.value:
        return ConstBool(False)

    # Row-level deny rules (fields is None) exclude entire rows from scope_queryset.
    deny_negations: list[ConstBool | Q] = [
        negate_condition_q(r.condition, ctx=ctx, now=now, model=model, field_map=field_map)
        for r in role_rules
        if r.effect == "deny" and r.fields is None
    ]
    if not deny_negations:
        return allow_q
    return and_q(allow_q, *deny_negations)


logger = logging.getLogger(__name__)


class DefaultPolicyBackend:
    def __init__(
        self,
        *,
        clock: Callable[[], datetime] | None = None,
        cache_backend: Any = None,
    ) -> None:
        self.clock: Callable[[], datetime] = (
            clock if clock is not None else (lambda: timezone.now())
        )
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
        *,
        field: str | None = None,
    ) -> Decision:
        res = _normalize_resource(resource)
        return self._emit(ctx, self.evaluate(ctx, permission, res, field=field), res)

    def evaluate(
        self,
        ctx: Context | None,
        permission: str,
        resource: ResourceRef | None = None,
        *,
        field: str | None = None,
    ) -> Decision:
        """Compute a decision without emitting ``decision_made`` (for internal/UI probes)."""
        res = _normalize_resource(resource)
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

        # 4. Assignment + ABAC condition + role policy_rules + field match (with backtracking)
        grants = get_membership_grants(
            ctx.tenant,
            ctx.membership,
            cache_backend=self.cache_backend,
        )
        res_spec = resolve_resource_spec(permission, res)
        field_map = res_spec.field_map() if res_spec is not None else None
        model_aliases = _model_field_aliases(res.obj if res is not None else None)
        matched, match_reason = match_assignment_abac(
            grants,
            ctx=ctx,
            permission=permission,
            resource=res,
            now=now,
            field=field,
            field_map=field_map,
            known_fields=None,
            field_aliases=model_aliases,
        )
        if matched is None:
            return Decision(False, match_reason, permission)

        # 5. Global declarative condition & legacy Python predicate
        err = check_global_condition(ctx, permission, res, now, field_map=field_map)
        if err is not None:
            return Decision(False, err, permission, matched_assignment_id=matched.assignment_id)

        err = check_predicate(ctx, permission, res)
        if err is not None:
            return Decision(False, err, permission, matched_assignment_id=matched.assignment_id)

        # 6. Allow
        return Decision(True, "allowed", permission, matched_assignment_id=matched.assignment_id)

    def permitted_fields(
        self,
        ctx: Context | None,
        permission: str,
        resource: ResourceRef | Any = None,
        *,
        all_fields: Iterable[str] | None = None,
        field_aliases: Mapping[str, Iterable[str]] | None = None,
    ) -> frozenset[str] | None:
        """Return permitted fields for ``(ctx, permission, resource)`` without emitting audit logs.

        - ``None``: unrestricted (all fields are permitted).
        - ``frozenset()``: denied (no fields permitted).
        - non-empty ``frozenset[str]``: exact allowlist of permitted fields.
        """
        res = _normalize_resource(resource)
        if ctx is None:
            return frozenset()
        if check_tenant(ctx, res) is not None:
            return frozenset()
        now = self.clock()
        if check_membership(ctx, now) is not None:
            return frozenset()
        if check_namespace_enabled(ctx, permission, res) is not None:
            return frozenset()

        res_spec = resolve_resource_spec(permission, res)
        field_map = res_spec.field_map() if res_spec is not None else None
        if check_global_condition(ctx, permission, res, now, field_map=field_map) is not None:
            return frozenset()
        if check_predicate(ctx, permission, res) is not None:
            return frozenset()

        known_fields = _infer_known_fields(permission, res, all_fields)
        merged_aliases = _merge_field_aliases(
            _model_field_aliases(res.obj if res is not None else None),
            field_aliases,
        )
        grants = get_membership_grants(
            ctx.tenant,
            ctx.membership,
            cache_backend=self.cache_backend,
        )

        from tenant_plane.authz.evaluator import _scope_covers

        unrestricted = False
        union_allowed: set[str] = set()
        for grant in grants:
            if grant.revoked_at is not None or permission not in grant.permissions:
                continue
            if not is_within_range(
                now,
                grant.valid_lower,
                grant.valid_upper,
                lower_inc=grant.valid_lower_inc,
                upper_inc=grant.valid_upper_inc,
            ):
                continue
            if not _scope_covers(grant, res):
                continue

            matched, allow_fields, denied_fields = evaluate_grant_fields(
                grant,
                permission=permission,
                ctx=ctx,
                resource=res,
                now=now,
                field_map=field_map,
                known_fields=known_fields,
                field_aliases=merged_aliases,
            )
            if not matched:
                continue
            if allow_fields is None and not denied_fields:
                unrestricted = True
                break
            if allow_fields is not None:
                union_allowed.update(allow_fields)
            elif known_fields is not None:
                union_allowed.update(known_fields - denied_fields)
            # Fail closed: if denied_fields is non-empty and known_fields is unknown, do not
            # treat this grant as unrestricted.

        if unrestricted:
            return None
        return frozenset(union_allowed)

    def pick_permitted_fields(
        self,
        ctx: Context | None,
        permission: str,
        data: Mapping[str, Any],
        resource: ResourceRef | Any = None,
    ) -> dict[str, Any]:
        """Strip keys from ``data`` that ``ctx`` is not permitted to act on for ``resource``."""
        allowed = self.permitted_fields(
            ctx,
            permission,
            resource=resource,
            all_fields=tuple(data.keys()),
        )
        if allowed is None:
            return dict(data)
        if not allowed:
            return {}
        return {k: v for k, v in data.items() if k in allowed}

    def has_any_grant(
        self,
        ctx: Context | None,
        permission: str,
    ) -> bool:
        """Return True if ``ctx`` holds at least one active grant for ``permission``.

        Evaluates tenant, membership/sponsor, namespace, and ``env.*``/``subject.*`` conditions
        (ignoring unresolved ``resource.*`` conditions). Intended for coarse UI visibility and
        pre-query capability gates; never use as a substitute for resource-level ``check()``.
        """
        if ctx is None:
            return False
        if check_tenant(ctx, None) is not None:
            return False
        now = self.clock()
        if check_membership(ctx, now) is not None:
            return False
        if check_namespace_enabled(ctx, permission, None) is not None:
            return False

        perm_cond = registry.get_condition(permission)
        if perm_cond and not evaluate_condition(
            perm_cond,
            ctx=ctx,
            resource=None,
            now=now,
            ignore_unresolved_resource=True,
            undecidable=False,
        ):
            return False

        grants = get_membership_grants(
            ctx.tenant,
            ctx.membership,
            cache_backend=self.cache_backend,
        )
        for grant in grants:
            if grant.revoked_at is not None or permission not in grant.permissions:
                continue
            if not is_within_range(
                now,
                grant.valid_lower,
                grant.valid_upper,
                lower_inc=grant.valid_lower_inc,
                upper_inc=grant.valid_upper_inc,
            ):
                continue
            if grant.scope_type == ScopeType.TENANT and not grant.tenant_wide:
                continue
            if grant.conditions and not evaluate_condition(
                grant.conditions,
                ctx=ctx,
                resource=None,
                now=now,
                ignore_unresolved_resource=True,
                undecidable=False,
            ):
                continue
            role_rules = [r for r in grant.policy_rules if r.permission == permission]
            if not role_rules:
                return True
            # Reject grant if any unconditional or env/subject-matched row-level deny rule applies
            if any(
                r.effect == "deny"
                and r.fields is None
                and evaluate_condition(
                    r.condition,
                    ctx=ctx,
                    resource=None,
                    now=now,
                    ignore_unresolved_resource=False,
                    undecidable=True,
                )
                for r in role_rules
            ):
                continue
            # Check if any allow rule is satisfiable under current env/subject attributes
            if any(
                r.effect == "allow"
                and evaluate_condition(
                    r.condition,
                    ctx=ctx,
                    resource=None,
                    now=now,
                    ignore_unresolved_resource=True,
                    undecidable=False,
                )
                for r in role_rules
            ):
                return True
        return False

    def scope_queryset(
        self,
        ctx: Context | None,
        permission: str,
        queryset: QuerySet[M],
    ) -> QuerySet[M]:
        """Filter ``queryset`` to rows reachable by ``ctx`` for ``permission``.

        Compiles scope bounds (tenant, unit/ltree subtree, explicit resource PKs) together with
        declarative ABAC conditions (``RoleAssignment.conditions``, ``Role.policy_rules`` allow
        and row-level deny rules, and permission-level ``conditions``) into a single Django ``Q``.

        Note: Legacy Python callables registered via ``registry.register(..., predicates=...)``
        are not translated to SQL. Prefer declarative ``conditions`` or ``PolicyBuilder`` rules.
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

        model = queryset.model
        has_unit_field = any(f.name == "unit" for f in model._meta.fields)
        model_resource_type = str(getattr(model, "resource_type", None) or model._meta.model_name)
        res_spec = resolve_resource_spec(permission, ResourceRef(type=model_resource_type))
        field_map = res_spec.field_map() if res_spec is not None else None

        perm_cond = registry.get_condition(permission)
        perm_q: ConstBool | Q = (
            compile_condition_to_q(perm_cond, ctx=ctx, now=now, model=model, field_map=field_map)
            if perm_cond
            else ConstBool(True)
        )
        if isinstance(perm_q, ConstBool) and not perm_q.value:
            return queryset.none()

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

        pk_field = model._meta.pk
        exact_unit_ids: set[Any] = set()
        subtree_paths: set[str] = set()
        unconditional_resource_ids: list[Any] = []
        conditional_clauses: list[ConstBool | Q] = []
        tenant_unrestricted = False

        for g in active_grants:
            # 1. Scope clause
            scope_q: ConstBool | Q
            parsed_resource_id: Any = None
            if g.scope_type == ScopeType.TENANT:
                scope_q = ConstBool(True) if g.tenant_wide else ConstBool(False)
            elif g.scope_type == ScopeType.UNIT and has_unit_field:
                if g.include_descendants and g.unit_path:
                    scope_q = Q(unit__path__descendant_of=g.unit_path)
                elif g.unit_id is not None:
                    scope_q = Q(unit_id=g.unit_id)
                else:
                    scope_q = ConstBool(False)
            elif g.scope_type == ScopeType.RESOURCE and g.resource_type == model_resource_type:
                try:
                    parsed_resource_id = (
                        pk_field.to_python(g.resource_id) if pk_field is not None else g.resource_id
                    )
                except (ValueError, TypeError, ValidationError):
                    logger.warning(
                        "scope_queryset() skipped unparseable resource_id %r for permission %r "
                        "on model %s",
                        g.resource_id,
                        permission,
                        model._meta.label,
                    )
                    continue
                scope_q = Q(pk=parsed_resource_id)
            else:
                scope_q = ConstBool(False)

            if isinstance(scope_q, ConstBool) and not scope_q.value:
                continue

            # 2. Assignment conditions & role policy_rules
            assign_q = (
                compile_condition_to_q(
                    g.conditions, ctx=ctx, now=now, model=model, field_map=field_map
                )
                if g.conditions
                else ConstBool(True)
            )
            role_q = _compile_role_rules_to_q(
                g,
                permission=permission,
                ctx=ctx,
                now=now,
                model=model,
                field_map=field_map,
            )
            cond_q = and_q(assign_q, role_q)
            if isinstance(cond_q, ConstBool) and not cond_q.value:
                continue

            # Fast path when this grant has no row-level condition (pure RBAC)
            if isinstance(cond_q, ConstBool) and cond_q.value:
                if g.scope_type == ScopeType.TENANT and g.tenant_wide:
                    tenant_unrestricted = True
                    break
                if g.scope_type == ScopeType.UNIT:
                    if g.include_descendants and g.unit_path:
                        subtree_paths.add(g.unit_path)
                    elif g.unit_id is not None:
                        exact_unit_ids.add(g.unit_id)
                elif g.scope_type == ScopeType.RESOURCE:
                    unconditional_resource_ids.append(parsed_resource_id)
            else:
                conditional_clauses.append(and_q(scope_q, cond_q))

        qs = queryset.filter(tenant_id=ctx.tenant.pk)
        if tenant_unrestricted:
            if isinstance(perm_q, Q):
                qs = qs.filter(perm_q)
            return qs

        or_parts: list[ConstBool | Q] = list(conditional_clauses)
        if exact_unit_ids:
            or_parts.append(Q(unit_id__in=exact_unit_ids))
        for path in subtree_paths:
            or_parts.append(Q(unit__path__descendant_of=path))
        if unconditional_resource_ids:
            or_parts.append(Q(pk__in=unconditional_resource_ids))

        combined = or_q(*or_parts)
        if isinstance(combined, ConstBool):
            if not combined.value:
                return queryset.none()
        else:
            qs = qs.filter(combined)

        if isinstance(perm_q, Q):
            qs = qs.filter(perm_q)
        return qs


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
    *,
    field: str | None = None,
) -> Decision:
    backend = get_policy_backend()
    if field is None:
        return backend.check(ctx, permission, resource=resource)
    return backend.check(ctx, permission, resource=resource, field=field)


def scope_queryset(
    ctx: Context | None,
    permission: str,
    queryset: QuerySet[M],
) -> QuerySet[M]:
    return get_policy_backend().scope_queryset(ctx, permission, queryset)


def permitted_fields(
    ctx: Context | None,
    permission: str,
    resource: ResourceRef | Any = None,
    *,
    all_fields: Iterable[str] | None = None,
    field_aliases: Mapping[str, Iterable[str]] | None = None,
) -> frozenset[str] | None:
    backend = get_policy_backend()
    if isinstance(backend, DefaultPolicyBackend):
        return backend.permitted_fields(
            ctx,
            permission,
            resource=resource,
            all_fields=all_fields,
            field_aliases=field_aliases,
        )
    if backend.check(ctx, permission, resource=resource).allowed:
        return None
    return frozenset()


def pick_permitted_fields(
    ctx: Context | None,
    permission: str,
    data: Mapping[str, Any],
    resource: ResourceRef | Any = None,
) -> dict[str, Any]:
    backend = get_policy_backend()
    if isinstance(backend, DefaultPolicyBackend):
        return backend.pick_permitted_fields(ctx, permission, data, resource=resource)
    if backend.check(ctx, permission, resource=resource).allowed:
        return dict(data)
    return {}


def has_any_grant(
    ctx: Context | None,
    permission: str,
) -> bool:
    backend = get_policy_backend()
    if isinstance(backend, DefaultPolicyBackend):
        return backend.has_any_grant(ctx, permission)
    return backend.check(ctx, permission, resource=None).allowed
