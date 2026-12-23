"""MembershipMiddleware: attach a valid membership, and otherwise attach nothing.

Every case also asserts that the view ran: an invalid membership is "no membership", never an
error response and never a reason.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from django.apps import apps
from django.contrib.auth.models import AnonymousUser
from django.core.exceptions import ImproperlyConfigured
from django.http import HttpResponse
from django.test import override_settings
from tests.org.helpers import ALWAYS, SESSION_KEY, build_request, span

from tenant_plane.api import context, current_context
from tenant_plane.tenancy.middleware import TenantMiddleware

MISSING: Any = object()


def _run(tenant: Any, request: Any) -> dict[str, Any]:
    """Run the middleware inside ``tenant``'s context and report what the view saw."""
    from tenant_plane.org.middleware import MembershipMiddleware

    seen: dict[str, Any] = {"called": False}

    def view(view_request: Any) -> HttpResponse:
        seen["called"] = True
        seen["membership"] = current_context().membership  # type: ignore[union-attr]
        seen["tenant"] = current_context().tenant  # type: ignore[union-attr]
        return HttpResponse("ok")

    with context(tenant):
        seen["response"] = MembershipMiddleware(view)(request)
        seen["after"] = current_context().membership  # type: ignore[union-attr]
    return seen


def _assert_nothing_attached(seen: dict[str, Any], tenant: Any) -> None:
    assert seen["called"], "an invalid membership must not stop the request"
    assert seen["response"].status_code == 200
    assert seen["response"].content == b"ok"
    assert seen["membership"] is None
    assert seen["tenant"] == tenant


# --- invalid memberships (negative cases first) -----------------------------------------------

INVALID = [
    "another_user",
    "another_tenant",
    "revoked",
    "suspended",
    "inactive",
    "expired",
    "not_yet_valid",
]


@pytest.mark.django_db
@pytest.mark.parametrize("case", INVALID)
def test_invalid_membership_never_attaches(case, tenants, users, units, make_membership):
    tenant_a, tenant_b = tenants
    owner = users[1] if case == "another_user" else users[0]
    tenant, unit = (tenant_b, units[1]) if case == "another_tenant" else (tenant_a, units[0])
    status = case if case in {"revoked", "suspended", "inactive"} else "active"
    valid = {"expired": span(-2, -1), "not_yet_valid": span(1, 2)}.get(case, span(-1, 1))
    membership = make_membership(user=owner, tenant=tenant, unit=unit, status=status, valid=valid)

    seen = _run(tenant_a, build_request(users[0], {SESSION_KEY: membership.pk}))

    _assert_nothing_attached(seen, tenant_a)


BAD_IDS = {
    "missing key": MISSING,
    "none": None,
    "empty string": "",
    "text": "abc",
    "negative": -1,
    "zero": 0,
    "unknown id": 10**15,
    "id beyond bigint": 10**30,
    "list": [1],
}


@pytest.mark.django_db
@pytest.mark.parametrize("value", BAD_IDS.values(), ids=BAD_IDS)
def test_unusable_membership_ids_attach_nothing(value, tenants, users):
    session = {} if value is MISSING else {SESSION_KEY: value}

    seen = _run(tenants[0], build_request(users[0], session))

    _assert_nothing_attached(seen, tenants[0])


@pytest.mark.django_db
def test_anonymous_user_never_gets_a_membership(tenants, users, units, make_membership):
    membership = make_membership(user=users[0], tenant=tenants[0], unit=units[0])

    seen = _run(tenants[0], build_request(AnonymousUser(), {SESSION_KEY: membership.pk}))

    _assert_nothing_attached(seen, tenants[0])


@pytest.mark.django_db
def test_request_without_a_user_attaches_nothing(tenants, users, units, make_membership):
    membership = make_membership(user=users[0], tenant=tenants[0], unit=units[0])

    seen = _run(tenants[0], build_request(session={SESSION_KEY: membership.pk}))

    _assert_nothing_attached(seen, tenants[0])


# --- valid memberships ------------------------------------------------------------------------


@pytest.mark.django_db
@pytest.mark.parametrize("valid", [span(-1, 1), span(-1, None), span(None, 1), ALWAYS, None])
def test_valid_membership_is_attached_and_context_is_restored(
    valid, tenants, users, units, make_membership
):
    tenant_a, _ = tenants
    membership = make_membership(user=users[0], tenant=tenant_a, unit=units[0], valid=valid)

    seen = _run(tenant_a, build_request(users[0], {SESSION_KEY: membership.pk}))

    assert seen["called"]
    assert seen["membership"] == membership
    assert seen["tenant"] == tenant_a
    assert seen["response"].status_code == 200
    assert seen["after"] is None, "the membership must not outlive the request"


@pytest.mark.django_db
def test_view_exception_propagates_and_restores_the_context(tenants, users, units, make_membership):
    from tenant_plane.org.middleware import MembershipMiddleware

    tenant_a, _ = tenants
    membership = make_membership(user=users[0], tenant=tenant_a, unit=units[0])

    def view(request: Any) -> HttpResponse:
        assert current_context().membership == membership  # type: ignore[union-attr]
        raise RuntimeError("boom")

    request = build_request(users[0], {SESSION_KEY: membership.pk})
    with context(tenant_a):
        with pytest.raises(RuntimeError, match="boom"):
            MembershipMiddleware(view)(request)
        restored = current_context()

    assert restored is not None
    assert restored.tenant == tenant_a
    assert restored.membership is None


def test_middleware_is_sync_only_like_the_tenant_middleware():
    from tenant_plane.org.middleware import MembershipMiddleware

    assert MembershipMiddleware.sync_capable is True
    assert MembershipMiddleware.async_capable is False


# --- configurable resolver and session key ----------------------------------------------------


@pytest.mark.django_db
@override_settings(TENANT_PLANE={"MEMBERSHIP_SESSION_KEY": "alt_key"})
def test_session_key_is_configurable(tenants, users, units, make_membership):
    tenant_a, _ = tenants
    membership = make_membership(user=users[0], tenant=tenant_a, unit=units[0])

    ignored = _run(tenant_a, build_request(users[0], {SESSION_KEY: membership.pk}))
    honored = _run(tenant_a, build_request(users[0], {"alt_key": membership.pk}))

    _assert_nothing_attached(ignored, tenant_a)
    assert honored["membership"] == membership


@pytest.mark.django_db
@override_settings(
    TENANT_PLANE={
        "MEMBERSHIP_RESOLVER": "tests.org.resolvers.custom_key",
        "MEMBERSHIP_SESSION_KEY": "ignored_key",
    }
)
def test_custom_resolver_replaces_the_session_lookup(tenants, users, units, make_membership):
    tenant_a, _ = tenants
    membership = make_membership(user=users[0], tenant=tenant_a, unit=units[0])

    by_session_key = _run(tenant_a, build_request(users[0], {"ignored_key": membership.pk}))
    by_resolver = _run(tenant_a, build_request(users[0], {"custom_membership": membership.pk}))

    _assert_nothing_attached(by_session_key, tenant_a)
    assert by_resolver["membership"] == membership


@pytest.mark.django_db
def test_resolver_may_be_a_callable(tenants, users, units, make_membership):
    tenant_a, _ = tenants
    membership = make_membership(user=users[0], tenant=tenant_a, unit=units[0])
    resolver: Callable[[Any], Any] = lambda request: request.session["x"]

    with override_settings(TENANT_PLANE={"MEMBERSHIP_RESOLVER": resolver}):
        seen = _run(tenant_a, build_request(users[0], {"x": membership.pk}))

    assert seen["membership"] == membership


@pytest.mark.django_db
def test_resolver_output_is_untrusted_and_still_validated(tenants, users, units, make_membership):
    tenant_a, tenant_b = tenants
    others = make_membership(user=users[1], tenant=tenant_a, unit=units[0])
    other_tenants = make_membership(user=users[0], tenant=tenant_b, unit=units[1])

    with override_settings(TENANT_PLANE={"MEMBERSHIP_RESOLVER": lambda r: r.session["x"]}):
        for membership in (others, other_tenants):
            seen = _run(tenant_a, build_request(users[0], {"x": membership.pk}))
            _assert_nothing_attached(seen, tenant_a)


@pytest.mark.parametrize(
    "bad_resolver", [123, "tests.org.resolvers.NOT_CALLABLE"], ids=["int", "dotted non-callable"]
)
def test_non_callable_resolver_is_rejected_at_startup(bad_resolver):
    from tenant_plane.org.middleware import MembershipMiddleware

    with (
        override_settings(TENANT_PLANE={"MEMBERSHIP_RESOLVER": bad_resolver}),
        pytest.raises(ImproperlyConfigured, match="MEMBERSHIP_RESOLVER"),
    ):
        MembershipMiddleware(lambda request: HttpResponse())


# --- behind the real TenantMiddleware ---------------------------------------------------------


def _chain(tenant: Any, view: Callable[[Any], HttpResponse]) -> TenantMiddleware:
    from tenant_plane.org.middleware import MembershipMiddleware

    outer = TenantMiddleware(MembershipMiddleware(view))
    outer.resolvers = [lambda request: tenant]
    return outer


@pytest.mark.django_db
def test_membership_attaches_only_in_its_own_tenants_request(
    tenants, users, units, make_membership
):
    tenant_a, tenant_b = tenants
    membership = make_membership(user=users[0], tenant=tenant_a, unit=units[0])
    membership_model = apps.get_model("tenant_plane_org", "Membership")
    seen: dict[str, dict[str, Any]] = {}

    def view(request: Any) -> HttpResponse:
        ctx = current_context()
        assert ctx is not None
        seen[str(getattr(ctx.tenant, "slug"))] = {  # noqa: B009
            "membership": ctx.membership,
            "visible": membership_model.objects.filter(pk=membership.pk).exists(),
        }
        return HttpResponse()

    for tenant in (tenant_a, tenant_b):
        _chain(tenant, view)(build_request(users[0], {SESSION_KEY: membership.pk}))

    assert seen["tenant-a"] == {"membership": membership, "visible": True}
    assert seen["tenant-b"] == {"membership": None, "visible": False}
    assert current_context() is None
