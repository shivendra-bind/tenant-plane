from __future__ import annotations

from datetime import datetime
from typing import Any

from django.utils.module_loading import import_string

from tenant_plane import conf
from tenant_plane.authz.cache import CachedGrant
from tenant_plane.authz.models import ScopeType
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
        return resource.type == grant.resource_type and str(resource.id) == str(grant.resource_id)
    return False


def match_assignment(
    grants: tuple[CachedGrant, ...],
    permission: str,
    resource: ResourceRef | None,
    now: datetime,
) -> CachedGrant | None:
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
