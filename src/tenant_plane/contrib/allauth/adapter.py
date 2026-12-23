"""allauth account adapter: pick a membership after login.

If the user has exactly one eligible membership in the resolved tenant it is selected. With none or
several, nothing is selected and the user has no tenant access until the host app calls
``select_membership`` (for example from a chooser view).
"""

from __future__ import annotations

from typing import Any

from allauth.account.adapter import DefaultAccountAdapter

from tenant_plane.contrib.allauth.selection import (
    clear_membership,
    eligible_memberships,
    select_membership,
)
from tenant_plane.tenancy.context import current_context


class TenantPlaneAccountAdapter(DefaultAccountAdapter):
    def post_login(self, request: Any, user: Any, **kwargs: Any) -> Any:
        # Select first: the parent sends ``user_logged_in`` and builds the redirect, and both
        # should see the membership the user will actually have.
        clear_membership(request)
        active = current_context()
        if active is not None:
            options = eligible_memberships(user, active.tenant)
            if len(options) == 1:
                select_membership(request, options[0])
        return super().post_login(request, user, **kwargs)
