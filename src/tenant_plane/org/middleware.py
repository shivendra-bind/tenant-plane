from __future__ import annotations

from collections.abc import Callable
from typing import Any, cast
from uuid import UUID

from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.utils import timezone
from django.utils.module_loading import import_string

from tenant_plane.conf import get
from tenant_plane.org.models import get_membership_model
from tenant_plane.org.validators import is_valid_at
from tenant_plane.tenancy.context import context, current_context


def session_membership_resolver(request: Any) -> Any:
    session = getattr(request, "session", None)
    if session is None:
        return None
    key = str(get("MEMBERSHIP_SESSION_KEY"))
    return session.get(key)


class MembershipMiddleware:
    sync_capable = True
    async_capable = False

    def __init__(self, get_response: Callable[[Any], Any]) -> None:
        resolver = get("MEMBERSHIP_RESOLVER")
        if resolver is None:
            resolver = session_membership_resolver
        else:
            resolver = import_string(resolver) if isinstance(resolver, str) else resolver
            if not callable(resolver):
                raise ImproperlyConfigured("MEMBERSHIP_RESOLVER must be callable")
        self.get_response = get_response
        self.resolver = resolver

    def __call__(self, request: Any) -> Any:
        active = current_context()
        if active is None:
            return self.get_response(request)

        membership = None
        try:
            raw_id = self.resolver(request)
            valid_id = (
                (isinstance(raw_id, int) and not isinstance(raw_id, bool) and raw_id > 0)
                or (isinstance(raw_id, str) and bool(raw_id.strip()))
                or isinstance(raw_id, UUID)
            )
            if valid_id:
                model = cast(Any, get_membership_model())
                candidate = model.objects.unscoped().filter(pk=raw_id).first()
                if candidate is not None:
                    user = getattr(request, "user", None)
                    if not getattr(user, "is_authenticated", False):
                        # A bearer token's user, known only for this membership check.
                        user = getattr(request, "_tenant_plane_bearer_user", user)
                    user_id = getattr(user, "pk", None)
                    if (
                        getattr(user, "is_authenticated", False)
                        and user_id is not None
                        and candidate.user_id == user_id
                        and candidate.tenant_id == active.tenant.pk
                        and candidate.status == "active"
                        and is_valid_at(candidate.valid, timezone.now())
                    ):
                        membership = candidate
        except (TypeError, ValueError, OverflowError, ValidationError):
            membership = None

        with context(active.tenant, membership=membership):
            return self.get_response(request)
