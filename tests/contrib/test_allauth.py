from __future__ import annotations

from typing import Any

import pytest
from django.contrib.auth.models import AnonymousUser
from django.contrib.messages.storage.fallback import FallbackStorage
from django.contrib.sessions.backends.db import SessionStore
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange
from django.test import RequestFactory

from tenant_plane.api import DelegationGovernanceError, context
from tenant_plane.conf import get
from tenant_plane.contrib.allauth.adapter import TenantPlaneAccountAdapter
from tenant_plane.contrib.allauth.invitations import accept_invitation
from tenant_plane.contrib.allauth.selection import (
    MembershipSelectionError,
    eligible_memberships,
    select_membership,
)
from tenant_plane.org.models import Membership
from tenant_plane.org.services.units import create_unit
from tests.delegation.test_invitation_lifecycle import delegation_world  # noqa: F401

KEY = "tenant_plane_membership_id"


def _request(user: Any) -> Any:
    request = RequestFactory().get("/")
    request.user = user
    request.session = SessionStore()
    request._messages = FallbackStorage(request)  # type: ignore[attr-defined]
    return request


def _login(request: Any, user: Any, tenant: Any) -> None:
    with context(tenant):
        TenantPlaneAccountAdapter().post_login(
            request,
            user,
            email_verification="none",
            signal_kwargs=None,
            signup=False,
            redirect_url=None,
            email=None,
        )


def test_conf_key_matches(db: object) -> None:
    assert get("MEMBERSHIP_SESSION_KEY") == KEY


def test_single_membership_selected_on_login(
    users: list[Any], tenants: list[Any], memberships: list[Any]
) -> None:
    request = _request(users[0])
    _login(request, users[0], tenants[0])
    assert request.session[KEY] == memberships[0].pk


def test_other_tenant_membership_not_selected(
    users: list[Any], tenants: list[Any], memberships: list[Any]
) -> None:
    # users[0] only belongs to tenants[0]; logging in under tenants[1] selects nothing.
    request = _request(users[0])
    _login(request, users[0], tenants[1])
    assert KEY not in request.session


def test_multiple_memberships_require_explicit_choice(
    users: list[Any], tenants: list[Any], units: list[Any], memberships: list[Any]
) -> None:
    with context(tenants[0]):
        extra = Membership.objects.create(
            user=users[0],
            tenant=tenants[0],
            unit=create_unit(tenant=tenants[0], kind="d", name="Extra"),
            kind="member",
            status="active",
        )
    request = _request(users[0])
    _login(request, users[0], tenants[0])
    assert KEY not in request.session
    with context(tenants[0]):
        select_membership(request, extra)
    assert request.session[KEY] == extra.pk


def test_stale_session_value_cleared_on_login(
    users: list[Any], tenants: list[Any], memberships: list[Any]
) -> None:
    request = _request(users[1])
    request.session[KEY] = memberships[0].pk
    _login(request, users[1], tenants[0])
    assert KEY not in request.session


def test_cannot_select_someone_elses_or_inactive_membership(
    users: list[Any], tenants: list[Any], memberships: list[Any]
) -> None:
    request = _request(users[1])
    with context(tenants[0]), pytest.raises(MembershipSelectionError):
        select_membership(request, memberships[0])
    memberships[0].status = "suspended"
    with context(tenants[0]):
        memberships[0].save(update_fields=["status"])
    assert eligible_memberships(users[0], tenants[0]) == []
    with context(tenants[0]), pytest.raises(MembershipSelectionError):
        select_membership(_request(users[0]), memberships[0])


def test_expired_membership_not_eligible(
    users: list[Any], tenants: list[Any], memberships: list[Any]
) -> None:
    from datetime import UTC, datetime

    memberships[0].valid = DateTimeTZRange(
        datetime(2020, 1, 1, tzinfo=UTC), datetime(2020, 2, 1, tzinfo=UTC)
    )
    with context(tenants[0]):
        memberships[0].save(update_fields=["valid"])
    assert eligible_memberships(users[0], tenants[0]) == []


def test_anonymous_has_no_memberships(tenants: list[Any]) -> None:
    assert eligible_memberships(AnonymousUser(), tenants[0]) == []


def test_select_requires_tenant(users: list[Any], memberships: list[Any]) -> None:
    with pytest.raises(MembershipSelectionError):
        select_membership(_request(users[0]), memberships[0])


def test_accept_invitation_rejects_other_user_and_anonymous(
    users: list[Any], tenants: list[Any], memberships: list[Any]
) -> None:
    class Inv:
        home_membership = memberships[0]
        tenant = tenants[0]

    with pytest.raises(DelegationGovernanceError):
        accept_invitation(_request(users[1]), Inv())  # type: ignore[arg-type]
    with pytest.raises(DelegationGovernanceError):
        accept_invitation(_request(AnonymousUser()), Inv())  # type: ignore[arg-type]


def test_accept_invitation_as_home_user(
    delegation_world: dict[str, Any],  # noqa: F811
) -> None:
    from tenant_plane.api import InvitationState, invite
    from tenant_plane.authz.models import ScopeType
    from tests.delegation.test_invitation_lifecycle import MID, _window

    w = delegation_world
    with context(w["tenant_a"], w["host_head"]) as host_ctx:
        inv = invite(
            host_ctx,
            home_membership=w["guest_home"],
            host_unit=w["cs"],
            role=w["guest_role"],
            scope_type=ScopeType.UNIT,
            valid=_window(),
            clock=lambda: MID,
        )
    assert inv.state == InvitationState.PENDING
    # A different user cannot accept it; the invited user can, with no membership selected.
    with pytest.raises(DelegationGovernanceError):
        accept_invitation(_request(w["host_head"].user), inv, clock=lambda: MID)
    done = accept_invitation(_request(w["guest_home"].user), inv, clock=lambda: MID)
    assert done.state == InvitationState.ACCEPTED


def test_context_and_login_signal_see_selected_membership(
    users: list[Any], tenants: list[Any], memberships: list[Any]
) -> None:
    from allauth.account.signals import user_logged_in

    from tenant_plane.api import current_context

    seen: list[Any] = []

    def receiver(**kwargs: Any) -> None:
        seen.append(current_context().membership)  # type: ignore[union-attr]

    user_logged_in.connect(receiver)
    try:
        request = _request(users[0])
        with context(tenants[0]):
            TenantPlaneAccountAdapter().post_login(
                request,
                users[0],
                email_verification="none",
                signal_kwargs=None,
                signup=False,
                redirect_url=None,
                email=None,
            )
            assert current_context().membership == memberships[0]  # type: ignore[union-attr]
        assert current_context() is None
    finally:
        user_logged_in.disconnect(receiver)
    assert seen == [memberships[0]]
