from __future__ import annotations

from typing import Any, cast

from django.utils import timezone

from tenant_plane.org.models import get_membership_model
from tenant_plane.tenancy.context import context


def is_valid_at(valid: Any, now: Any) -> bool:
    if valid is None:
        return True
    if valid.isempty:
        return False
    if valid.lower is not None:
        if valid.lower_inc:
            if now < valid.lower:
                return False
        elif now <= valid.lower:
            return False
    if valid.upper is not None:
        if valid.upper_inc:
            if now > valid.upper:
                return False
        elif now >= valid.upper:
            return False
    return True


def membership_header_validator(request: Any, tenant: Any) -> bool:
    user = getattr(request, "user", None)
    if not getattr(user, "is_authenticated", False):
        return False
    user_id = getattr(user, "pk", None)
    if user_id is None:
        return False
    now = timezone.now()
    with context(tenant):
        memberships = (
            cast(Any, get_membership_model())
            .objects.unscoped()
            .filter(
                user_id=user_id,
                tenant_id=tenant.pk,
                status="active",
            )
        )
        return any(is_valid_at(membership.valid, now) for membership in memberships)
