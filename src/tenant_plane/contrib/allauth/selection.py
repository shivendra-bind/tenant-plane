"""Membership selection for a logged-in user.

Authentication proves who the user is; it never grants access. Selecting a membership stores its
id in the session and updates the active context. ``MembershipMiddleware`` re-validates it (user, tenant, status, validity) on
every request, so a stale or forged session value yields no membership.
"""

from __future__ import annotations

from typing import Any, cast

from django.utils import timezone

from tenant_plane.conf import get
from tenant_plane.org.models import get_membership_model
from tenant_plane.org.validators import is_valid_at
from tenant_plane.tenancy.context import current_context, set_membership


class MembershipSelectionError(PermissionError):
    """The membership cannot be selected by this request's user in this tenant."""


def eligible_memberships(user: Any, tenant: Any) -> list[Any]:
    """Active, currently valid memberships of ``user`` in ``tenant``."""
    if not getattr(user, "is_authenticated", False):
        return []
    now = timezone.now()
    rows = (
        cast(Any, get_membership_model())
        .objects.unscoped()
        .filter(user_id=user.pk, tenant_id=tenant.pk, status="active")
        .order_by("pk")
    )
    return [m for m in rows if is_valid_at(m.valid, now)]


def select_membership(request: Any, membership: Any) -> None:
    """Make ``membership`` the active one for the session, after re-checking eligibility."""
    user = getattr(request, "user", None)
    active = current_context()
    tenant = active.tenant if active is not None else None
    if tenant is None:
        raise MembershipSelectionError("No tenant is resolved for this request")
    if not any(m.pk == membership.pk for m in eligible_memberships(user, tenant)):
        raise MembershipSelectionError("Membership is not available to this user in this tenant")
    request.session[str(get("MEMBERSHIP_SESSION_KEY"))] = membership.pk
    set_membership(membership)


def clear_membership(request: Any) -> None:
    request.session.pop(str(get("MEMBERSHIP_SESSION_KEY")), None)
    if current_context() is not None:
        set_membership(None)
