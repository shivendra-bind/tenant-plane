from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any

from django.db.models import Model
from django.utils.module_loading import import_string

from tenant_plane import conf
from tenant_plane.authz.cache import CachedGrant
from tenant_plane.authz.conditions import evaluate_condition
from tenant_plane.authz.models import ScopeType
from tenant_plane.authz.policy import ResourceSpec
from tenant_plane.authz.registry import registry
from tenant_plane.authz.types import ResourceRef
from tenant_plane.tenancy.context import Context

MAX_SPONSOR_DEPTH = 5


def is_within_range(
    now: datetime,
    lower: datetime | None,
    upper: datetime | None,
    *,
    lower_inc: bool = True,
    upper_inc: bool = False,
) -> bool:
    if lower is not None:
        if lower_inc:
            if now < lower:
                return False
        elif now <= lower:
            return False
    if upper is not None:
        if upper_inc:
            if now > upper:
                return False
        elif now >= upper:
            return False
    return True


def check_tenant(ctx: Context, resource: ResourceRef | None) -> str | None:
    if getattr(ctx.tenant, "status", "active") != "active":
        return "tenant_inactive"
    if (
        resource is not None
        and resource.tenant_id is not None
        and resource.tenant_id != ctx.tenant.pk
    ):
        return "tenant_mismatch"
    return None


def _is_membership_active(membership: Any, tenant_id: Any, now: datetime) -> bool:
    if getattr(membership, "tenant_id", None) != tenant_id:
        return False
    if getattr(membership, "status", None) != "active":
        return False
    valid = getattr(membership, "valid", None)
    if valid is not None:
        if getattr(valid, "isempty", False):
            return False
        lower = getattr(valid, "lower", None)
        upper = getattr(valid, "upper", None)
        lower_inc = bool(getattr(valid, "lower_inc", True))
        upper_inc = bool(getattr(valid, "upper_inc", False))
        if not is_within_range(now, lower, upper, lower_inc=lower_inc, upper_inc=upper_inc):
            return False
    return True


def check_membership(ctx: Context, now: datetime) -> str | None:
    membership = ctx.membership
    if membership is None:
        return "no_membership"
    if not _is_membership_active(membership, ctx.tenant.pk, now):
        return "membership_inactive"
    seen_ids: set[Any] = {getattr(membership, "pk", None)}
    current = membership
    hops = 0
    while getattr(current, "sponsor_id", None) is not None:
        hops += 1
        if hops > MAX_SPONSOR_DEPTH:
            return "sponsor_inactive"
        sponsor_id = current.sponsor_id
        if sponsor_id in seen_ids:
            return "sponsor_inactive"
        sponsor = current.sponsor
        if sponsor is None or not _is_membership_active(sponsor, ctx.tenant.pk, now):
            return "sponsor_inactive"
        seen_ids.add(sponsor_id)
        current = sponsor
    return None


def check_namespace_enabled(
    ctx: Context,
    permission: str,
    resource: ResourceRef | None,
) -> str | None:
    hook = conf.get("NAMESPACE_ENABLED_CHECK")
    if hook is None:
        return None
    fn = import_string(hook) if isinstance(hook, str) else hook
    namespace = permission.split(".", 1)[0]
    if not fn(ctx, namespace, resource):
        return "namespace_disabled"
    return None


def resolve_resource_spec(
    permission: str,
    resource: ResourceRef | None = None,
) -> ResourceSpec | None:
    """Return the spec for ``resource`` registered by the namespace that owns ``permission``."""
    parts = permission.split(".")
    if resource is not None:
        spec = registry.get_resource(resource.type, namespace=parts[0])
        if spec is not None:
            return spec
    if len(parts) == 3:
        return registry.get_resource(parts[1], namespace=parts[0])
    return None


def _scope_covers(grant: CachedGrant, resource: ResourceRef | None) -> bool:
    if grant.scope_type == ScopeType.TENANT:
        return grant.tenant_wide
    if resource is None:
        return False
    if grant.scope_type == ScopeType.UNIT:
        if resource.unit_id is None:
            return False
        if resource.unit_id == grant.unit_id:
            return True
        if grant.include_descendants and grant.unit_path and resource.unit_path:
            return resource.unit_path.startswith(f"{grant.unit_path}.")
        return False
    if grant.scope_type == ScopeType.RESOURCE:
        if resource.id is None or resource.id == "":
            return False
        return resource.type == grant.resource_type and str(resource.id) == str(grant.resource_id)
    return False


def _expand_fields(
    fields: frozenset[str],
    field_aliases: Mapping[str, frozenset[str]] | None,
) -> frozenset[str]:
    if not field_aliases or not fields:
        return fields
    expanded: set[str] = set()
    for name in fields:
        expanded.add(name)
        alias_group = field_aliases.get(name)
        if alias_group:
            expanded.update(alias_group)
    return frozenset(expanded)


def _expand_denied_fields(
    fields: frozenset[str],
    field_aliases: Mapping[str, frozenset[str]] | None,
    resource: ResourceRef | None,
) -> frozenset[str]:
    """Expand denied fields, covering both names of a foreign key (``unit`` and ``unit_id``).

    Without a model instance there is no way to know which names are foreign keys, so every
    denied name also denies its counterpart.
    """
    expanded = _expand_fields(fields, field_aliases)
    if resource is not None and isinstance(resource.obj, Model):
        return expanded
    counterparts = {f.removesuffix("_id") if f.endswith("_id") else f"{f}_id" for f in expanded}
    return expanded | counterparts


def evaluate_grant_fields(
    grant: CachedGrant,
    *,
    permission: str,
    ctx: Context,
    resource: ResourceRef | None,
    now: datetime,
    field_map: Mapping[str, str] | None,
    known_fields: frozenset[str] | None = None,
    field_aliases: Mapping[str, frozenset[str]] | None = None,
) -> tuple[bool, frozenset[str] | None, frozenset[str]]:
    """Evaluate assignment conditions and role ``policy_rules`` for one scope-matched grant.

    Returns ``(matched, allowed_fields_or_none, denied_fields)``:
    - ``matched=False``: grant's conditions or row-level deny rules rejected the resource.
    - ``matched=True, allowed_fields=None``: all fields permitted except ``denied_fields``.
    - ``matched=True, allowed_fields=frozenset(...)``: exact permitted field set for this grant.
    """
    if grant.conditions and not evaluate_condition(
        grant.conditions,
        ctx=ctx,
        resource=resource,
        now=now,
        field_map=field_map,
    ):
        return (False, None, frozenset())

    role_rules = [r for r in grant.policy_rules if r.permission == permission]
    denied_fields: set[str] = set()
    allow_fields: frozenset[str] | None = None

    if role_rules:
        for rule in role_rules:
            if rule.effect != "deny":
                continue
            # Fail closed on deny rules: if resource or resource.obj is missing, unresolved
            # resource predicates evaluate to True so the deny rule cannot be bypassed.
            if evaluate_condition(
                rule.condition,
                ctx=ctx,
                resource=resource,
                now=now,
                field_map=field_map,
                ignore_unresolved_resource=True,
            ):
                if rule.fields is None:
                    return (False, None, frozenset())
                denied_fields.update(rule.fields)

        matching_allows = [
            rule
            for rule in role_rules
            if rule.effect == "allow"
            and evaluate_condition(
                rule.condition,
                ctx=ctx,
                resource=resource,
                now=now,
                field_map=field_map,
            )
        ]
        if not matching_allows:
            return (False, None, frozenset())

        if any(rule.fields is None for rule in matching_allows):
            allow_fields = None
        else:
            union_fields: set[str] = set()
            for rule in matching_allows:
                if rule.fields is not None:
                    union_fields.update(_expand_fields(rule.fields, field_aliases))
            allow_fields = frozenset(union_fields)

    if grant.allowed_fields is not None:
        expanded_grant_fields = _expand_fields(grant.allowed_fields, field_aliases)
        if allow_fields is None:
            allow_fields = expanded_grant_fields
        else:
            allow_fields = allow_fields & expanded_grant_fields

    frozen_denied = _expand_denied_fields(frozenset(denied_fields), field_aliases, resource)
    if frozen_denied:
        if allow_fields is not None:
            allow_fields = allow_fields - frozen_denied
            frozen_denied = frozenset()
        elif known_fields is not None:
            allow_fields = known_fields - frozen_denied
            frozen_denied = frozenset()

    if allow_fields is not None and not allow_fields:
        return (False, frozenset(), frozenset())

    return (True, allow_fields, frozen_denied)


def match_assignment(
    grants: tuple[CachedGrant, ...],
    permission: str,
    resource: ResourceRef | None,
    now: datetime,
) -> CachedGrant | None:
    """Scope-and-validity match without ABAC conditions (preserved for direct callers/tests)."""
    for grant in grants:
        if grant.revoked_at is not None:
            continue
        if permission not in grant.permissions:
            continue
        if not is_within_range(
            now,
            grant.valid_lower,
            grant.valid_upper,
            lower_inc=grant.valid_lower_inc,
            upper_inc=grant.valid_upper_inc,
        ):
            continue
        if _scope_covers(grant, resource):
            return grant
    return None


def match_assignment_abac(
    grants: tuple[CachedGrant, ...],
    *,
    ctx: Context,
    permission: str,
    resource: ResourceRef | None,
    now: datetime,
    field: str | None = None,
    field_map: Mapping[str, str] | None = None,
    known_fields: frozenset[str] | None = None,
    field_aliases: Mapping[str, frozenset[str]] | None = None,
) -> tuple[CachedGrant | None, str]:
    """Match the first active grant satisfying scope, ABAC conditions, deny rules, and ``field``.

    Returns ``(grant, "allowed")`` on match, or ``(None, denial_reason)`` where ``denial_reason``
    distinguishes ``"no_matching_assignment"``, ``"condition_denied"``, and ``"field_denied"``.
    """
    saw_condition_denial = False
    saw_field_denial = False

    for grant in grants:
        if grant.revoked_at is not None:
            continue
        if permission not in grant.permissions:
            continue
        if not is_within_range(
            now,
            grant.valid_lower,
            grant.valid_upper,
            lower_inc=grant.valid_lower_inc,
            upper_inc=grant.valid_upper_inc,
        ):
            continue
        if not _scope_covers(grant, resource):
            continue

        matched, allow_fields, denied_fields = evaluate_grant_fields(
            grant,
            permission=permission,
            ctx=ctx,
            resource=resource,
            now=now,
            field_map=field_map,
            known_fields=known_fields,
            field_aliases=field_aliases,
        )
        if not matched:
            if allow_fields is not None and not allow_fields:
                saw_field_denial = True
            else:
                saw_condition_denial = True
            continue

        if field is not None:
            if allow_fields is None:
                if field in denied_fields:
                    saw_field_denial = True
                    continue
            elif field not in allow_fields:
                saw_field_denial = True
                continue

        return (grant, "allowed")

    if saw_field_denial:
        return (None, "field_denied")
    if saw_condition_denial:
        return (None, "condition_denied")
    return (None, "no_matching_assignment")


def check_global_condition(
    ctx: Context,
    permission: str,
    resource: ResourceRef | None,
    now: datetime,
    *,
    field_map: Mapping[str, str] | None = None,
    ignore_unresolved_resource: bool = False,
) -> str | None:
    cond = registry.get_condition(permission)
    if not cond:
        return None
    if not evaluate_condition(
        cond,
        ctx=ctx,
        resource=resource,
        now=now,
        field_map=field_map,
        ignore_unresolved_resource=ignore_unresolved_resource,
        undecidable=False,
    ):
        return "condition_denied"
    return None


def check_predicate(
    ctx: Context,
    permission: str,
    resource: ResourceRef | None,
) -> str | None:
    predicate = registry.get_predicate(permission)
    if predicate is None:
        return None
    if not predicate(ctx, resource):
        return "predicate_denied"
    return None
