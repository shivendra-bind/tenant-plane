from __future__ import annotations

from typing import Any

import pytest
from django.contrib.auth.models import AnonymousUser
from django.http import HttpResponse
from django.test import RequestFactory, override_settings
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed

from tenant_plane.api import context, current_context
from tenant_plane.contrib.drf.bearer import (
    BearerAuthenticationMiddleware,
    bearer_membership_resolver,
)
from tenant_plane.org.middleware import MembershipMiddleware
from tests.org.helpers import ALWAYS, SESSION_KEY

TOKENS: dict[str, Any] = {}


class DictTokenAuth(BaseAuthentication):
    def authenticate(self, request: Any) -> Any:
        header = request.META.get("HTTP_AUTHORIZATION", "")
        token = header.split(" ", 1)[1]
        if token == "boom":
            raise AuthenticationFailed("bad token")
        user = TOKENS.get(token)
        return (user, token) if user is not None else None


AUTH = "tests.contrib.test_bearer.DictTokenAuth"
SETTINGS = {
    "BEARER_AUTHENTICATORS": (AUTH,),
    "MEMBERSHIP_RESOLVER": "tenant_plane.contrib.drf.bearer.bearer_membership_resolver",
}


def _run(tenant: Any, token: str | None, user: Any = None, session: Any = None, **meta: Any) -> Any:
    if token is not None:
        meta["HTTP_AUTHORIZATION"] = f"Bearer {token}"
    request: Any = RequestFactory().get("/", **meta)
    request.user = user if user is not None else AnonymousUser()
    request.session = dict(session or {})
    seen: dict[str, Any] = {}

    def view(r: Any) -> HttpResponse:
        seen["membership"] = current_context().membership  # type: ignore[union-attr]
        seen["user"] = r.user
        return HttpResponse("ok")

    with context(tenant):
        # Authenticate first, then resolve the membership, as the settings order them.
        response = BearerAuthenticationMiddleware(MembershipMiddleware(view))(request)
    assert response.status_code == 200
    return seen


@pytest.fixture(autouse=True)
def _settings(users: Any):
    TOKENS.clear()
    TOKENS["t0"] = users[0]
    with override_settings(TENANT_PLANE=SETTINGS):
        yield
    TOKENS.clear()


@pytest.mark.django_db
def test_single_eligible_membership_is_selected(tenants, users, units, make_membership):
    m = make_membership(user=users[0], tenant=tenants[0], unit=units[0])
    seen = _run(tenants[0], "t0")
    assert seen["membership"] == m
    assert not seen["user"].is_authenticated


@pytest.mark.django_db
def test_several_memberships_need_the_header(tenants, users, units, make_membership):
    first = make_membership(user=users[0], tenant=tenants[0], unit=units[0])
    second = make_membership(user=users[0], tenant=tenants[0], unit=units[0], kind="guest")
    assert _run(tenants[0], "t0")["membership"] is None
    assert _run(tenants[0], "t0", HTTP_X_MEMBERSHIP_ID=str(second.pk))["membership"] == second
    assert _run(tenants[0], "t0", HTTP_X_MEMBERSHIP_ID=str(first.pk))["membership"] == first


@pytest.mark.django_db
def test_header_cannot_name_someone_elses_membership(tenants, users, units, make_membership):
    make_membership(user=users[0], tenant=tenants[0], unit=units[0])
    other = make_membership(user=users[1], tenant=tenants[0], unit=units[0])
    assert _run(tenants[0], "t0", HTTP_X_MEMBERSHIP_ID=str(other.pk))["membership"] is None


@pytest.mark.django_db
def test_header_cannot_name_a_membership_of_another_tenant(tenants, users, units, make_membership):
    make_membership(user=users[0], tenant=tenants[0], unit=units[0])
    foreign = make_membership(user=users[0], tenant=tenants[1], unit=units[1])
    assert _run(tenants[0], "t0", HTTP_X_MEMBERSHIP_ID=str(foreign.pk))["membership"] is None


@pytest.mark.django_db
@pytest.mark.parametrize("status", ["revoked", "suspended", "inactive"])
def test_ineligible_membership_is_not_selected(tenants, users, units, make_membership, status):
    m = make_membership(user=users[0], tenant=tenants[0], unit=units[0], status=status)
    assert _run(tenants[0], "t0")["membership"] is None
    assert _run(tenants[0], "t0", HTTP_X_MEMBERSHIP_ID=str(m.pk))["membership"] is None


@pytest.mark.django_db
@pytest.mark.parametrize("token", ["unknown", "boom"])
def test_bad_token_leaves_user_anonymous(tenants, users, units, make_membership, token):
    make_membership(user=users[0], tenant=tenants[0], unit=units[0])
    seen = _run(tenants[0], token)
    assert seen["membership"] is None
    assert not seen["user"].is_authenticated


@pytest.mark.django_db
def test_no_authenticators_configured_is_a_noop(tenants, users, units, make_membership):
    make_membership(user=users[0], tenant=tenants[0], unit=units[0])
    with override_settings(TENANT_PLANE={"MEMBERSHIP_RESOLVER": SETTINGS["MEMBERSHIP_RESOLVER"]}):
        seen = _run(tenants[0], "t0")
    assert seen["membership"] is None
    assert not seen["user"].is_authenticated


@pytest.mark.django_db
def test_session_user_is_not_replaced_by_a_token(tenants, users, units, make_membership):
    m = make_membership(user=users[1], tenant=tenants[0], unit=units[0])
    seen = _run(tenants[0], "t0", user=users[1], session={SESSION_KEY: m.pk})
    assert seen["user"] == users[1]
    assert seen["membership"] == m


@pytest.mark.django_db
def test_session_requests_resolve_as_before(tenants, users, units, make_membership):
    m = make_membership(user=users[0], tenant=tenants[0], unit=units[0], valid=ALWAYS)
    request: Any = RequestFactory().get("/")
    request.session = {SESSION_KEY: m.pk}
    assert bearer_membership_resolver(request) == m.pk
