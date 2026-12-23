"""`membership_header_validator`: the X-Tenant header is trusted only for a member of the tenant.

The tenant resolver runs before any tenant context exists, so every test here calls the
validator with no active context, exactly as `TenantMiddleware` does.
"""

from __future__ import annotations

from typing import Any

import pytest
from django.contrib.auth.models import AnonymousUser
from django.db import connection
from django.test import override_settings
from tests.org.helpers import ALWAYS, build_request, span

from tenant_plane.api import current_context
from tenant_plane.tenancy import middleware

VALIDATOR = "tenant_plane.org.validators.membership_header_validator"

REJECTED = [
    "anonymous",
    "no_user_attribute",
    "no_membership",
    "another_user",
    "another_tenant",
    "revoked",
    "suspended",
    "expired",
    "not_yet_valid",
]


def _validate(request: Any, tenant: Any) -> bool:
    from tenant_plane.org.validators import membership_header_validator

    return bool(membership_header_validator(request, tenant))


@pytest.mark.django_db
@pytest.mark.parametrize("case", REJECTED)
def test_validator_rejects_everything_but_an_active_membership(
    case, tenants, users, units, make_membership
):
    tenant_a, tenant_b = tenants
    user = users[0]
    if case == "another_user":
        make_membership(user=users[1], tenant=tenant_a, unit=units[0])
    elif case == "another_tenant":
        make_membership(user=user, tenant=tenant_b, unit=units[1])
    elif case in {"revoked", "suspended"}:
        make_membership(user=user, tenant=tenant_a, unit=units[0], status=case)
    elif case == "expired":
        make_membership(user=user, tenant=tenant_a, unit=units[0], valid=span(-2, -1))
    elif case == "not_yet_valid":
        make_membership(user=user, tenant=tenant_a, unit=units[0], valid=span(1, 2))

    if case == "anonymous":
        request = build_request(AnonymousUser())
    elif case == "no_user_attribute":
        request = build_request()
    else:
        request = build_request(user)

    assert _validate(request, tenant_a) is False


@pytest.mark.django_db
@pytest.mark.parametrize("valid", [None, ALWAYS, span(-1, 1), span(-1, None)])
def test_validator_accepts_an_active_membership(valid, tenants, users, units, make_membership):
    tenant_a, _ = tenants
    make_membership(user=users[0], tenant=tenant_a, unit=units[0], valid=valid)

    assert _validate(build_request(users[0]), tenant_a) is True


@pytest.mark.django_db
def test_one_active_membership_is_enough_even_beside_a_revoked_one(
    tenants, users, units, make_membership
):
    tenant_a, _ = tenants
    make_membership(user=users[0], tenant=tenant_a, unit=units[0], status="revoked")
    make_membership(user=users[0], tenant=tenant_a, unit=units[0], kind="guest")

    assert _validate(build_request(users[0]), tenant_a) is True


@pytest.mark.django_db
def test_validator_does_not_leak_a_context_or_the_tenant_setting(
    tenants, users, units, make_membership
):
    tenant_a, _ = tenants
    make_membership(user=users[0], tenant=tenant_a, unit=units[0])

    _validate(build_request(users[0]), tenant_a)

    assert current_context() is None
    with connection.cursor() as cursor:
        cursor.execute("SELECT current_setting('tenant_plane.tenant_id', true)")
        assert not cursor.fetchone()[0]


@pytest.mark.django_db
@override_settings(TENANT_PLANE={"HEADER_TENANT_VALIDATOR": VALIDATOR})
def test_header_resolver_uses_the_membership_check_end_to_end(
    tenants, users, units, make_membership
):
    tenant_a, _ = tenants
    make_membership(user=users[0], tenant=tenant_a, unit=units[0])

    def resolve(header: str, user: Any) -> Any:
        return middleware.header_resolver(build_request(user, HTTP_X_TENANT=header))

    assert resolve("tenant-a", users[0]) == tenant_a
    assert resolve(str(tenant_a.pk), users[0]) == tenant_a
    assert resolve("tenant-b", users[0]) is None, "a member of A must not select tenant B"
    assert resolve("tenant-a", users[1]) is None, "a non-member must not select tenant A"
    assert resolve("tenant-a", AnonymousUser()) is None
