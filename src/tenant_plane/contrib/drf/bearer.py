"""Membership resolution for bearer-token API requests.

``MembershipMiddleware`` needs to know the user, but DRF authenticates tokens later, inside the
view. Two pieces close the gap, and neither grants access by itself:

- :class:`BearerAuthenticationMiddleware` (place it after ``AuthenticationMiddleware`` and before
  ``MembershipMiddleware``) runs the authenticators named in ``TENANT_PLANE["BEARER_AUTHENTICATORS"]``
  for a request with an ``Authorization: Bearer`` header and no logged-in user. The token's user is
  used to pick a membership only. ``request.user`` is left anonymous, so a token is never mistaken
  for a login session; the view must authenticate it with its own ``authentication_classes``.
- :func:`bearer_membership_resolver` (set it as ``TENANT_PLANE["MEMBERSHIP_RESOLVER"]``) names the
  membership to try. ``MembershipMiddleware`` still requires it to belong to that user, be in the
  resolved tenant, be active and be currently valid.

Set ``TENANT_PLANE["BEARER_REQUIRED_SCOPES"]`` to select a membership only for tokens that carry
those scopes.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from django.utils.module_loading import import_string

from tenant_plane.conf import get
from tenant_plane.contrib.allauth.selection import eligible_memberships
from tenant_plane.org.middleware import session_membership_resolver
from tenant_plane.tenancy.context import current_context

MEMBERSHIP_HEADER = "X-Membership-Id"
_MEMBERSHIP_META = "HTTP_X_MEMBERSHIP_ID"


def _is_bearer(request: Any) -> bool:
    header = str(request.META.get("HTTP_AUTHORIZATION", ""))
    scheme, _, token = header.partition(" ")
    return scheme.lower() == "bearer" and bool(token.strip())


def _authenticated(user: Any) -> bool:
    return bool(getattr(user, "is_authenticated", False))


def _has_required_scopes(token: Any) -> bool:
    required = set(get("BEARER_REQUIRED_SCOPES"))
    if not required:
        return True
    get_scopes = getattr(token, "get_scopes", None)
    return callable(get_scopes) and required <= set(get_scopes())


class BearerAuthenticationMiddleware:
    def __init__(self, get_response: Callable[[Any], Any]) -> None:
        self.get_response = get_response
        self.authenticators = [
            (import_string(a) if isinstance(a, str) else a)() for a in get("BEARER_AUTHENTICATORS")
        ]

    def __call__(self, request: Any) -> Any:
        if self.authenticators and _is_bearer(request) and not _authenticated(request.user):
            user = self._authenticate(request)
            if user is not None:
                request._tenant_plane_bearer_user = user
        return self.get_response(request)

    def _authenticate(self, request: Any) -> Any:
        from rest_framework.exceptions import APIException
        from rest_framework.request import Request

        drf_request = Request(request)
        for authenticator in self.authenticators:
            try:
                result = authenticator.authenticate(drf_request)
            except APIException:
                return None
            if result is not None:
                user, token = result
                if not _authenticated(user) or not _has_required_scopes(token):
                    return None
                return user
        return None


def bearer_membership_resolver(request: Any) -> Any:
    """Return the membership id to try for ``request``, or ``None``.

    Session requests behave as before. For a bearer-authenticated request, the
    ``X-Membership-Id`` header names the membership; without it, the user's only eligible
    membership in the tenant is used. With several eligible and no header, nothing is selected.
    """
    user = getattr(request, "_tenant_plane_bearer_user", None)
    if user is None:
        return session_membership_resolver(request)
    raw = request.META.get(_MEMBERSHIP_META)
    if raw:
        return str(raw).strip() or None
    active = current_context()
    if active is None:
        return None
    options = eligible_memberships(user, active.tenant)
    return options[0].pk if len(options) == 1 else None
