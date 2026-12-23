"""Accepting a delegation invitation from a web request."""

from __future__ import annotations

from typing import Any

from tenant_plane.delegation.models import Invitation
from tenant_plane.delegation.services.invitations import DelegationGovernanceError, accept
from tenant_plane.tenancy.context import context


def accept_invitation(request: Any, invitation: Invitation, **kwargs: Any) -> Invitation:
    """Accept ``invitation`` as the logged-in user, acting as the invited home membership.

    The user must own the invitation's home membership. The service re-checks everything else.
    Works whichever membership the session currently has selected, because the invitation names
    the membership that must accept.
    """
    user = getattr(request, "user", None)
    if not getattr(user, "is_authenticated", False):
        raise DelegationGovernanceError("Login is required to accept an invitation")
    if getattr(invitation.tenant, "status", "active") != "active":
        raise DelegationGovernanceError("Invitation tenant is not active")
    home = invitation.home_membership
    if user is None or home.user_id != user.pk:
        raise DelegationGovernanceError("This invitation was not issued to you")
    with context(invitation.tenant, home) as ctx:
        return accept(ctx, invitation, **kwargs)
