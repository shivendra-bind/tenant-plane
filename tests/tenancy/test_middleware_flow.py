"""TenantMiddleware request flow and the built-in resolvers against real tenant rows."""

from __future__ import annotations

from typing import Any
from unittest.mock import Mock

import pytest
from django.core.exceptions import ImproperlyConfigured
from django.db import connection
from django.http import Http404, HttpRequest, HttpResponse
from django.test import RequestFactory, override_settings
from tests.nonowner import as_owner

from tenant_plane.api import current_context
from tenant_plane.tenancy import middleware
from tenant_plane.tenancy.middleware import TenantMiddleware


def _middleware(view: Any, tenant: Any) -> TenantMiddleware:
    instance = TenantMiddleware(view)
    instance.resolvers = [lambda request: tenant]
    return instance


def _get(path: str = "/", **extra: Any) -> HttpRequest:
    return RequestFactory().get(path, **extra)


# --- request flow -----------------------------------------------------------------------------


@pytest.mark.django_db
def test_unresolved_tenant_is_a_404_and_the_view_never_runs():
    view = Mock(return_value=HttpResponse())
    instance = _middleware(view, None)

    with pytest.raises(Http404):
        instance(_get())

    view.assert_not_called()
    assert current_context() is None


@pytest.mark.django_db
def test_view_runs_inside_the_resolved_tenants_context(tenants):
    tenant_a, _ = tenants
    seen: dict[str, Any] = {}

    def view(request: HttpRequest) -> HttpResponse:
        seen["tenant"] = request.tenant  # type: ignore[attr-defined]
        seen["context"] = current_context()
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_setting('tenant_plane.tenant_id', true)")
            seen["setting"] = cursor.fetchone()[0]
        return HttpResponse("ok")

    response = _middleware(view, tenant_a)(_get())

    assert response.status_code == 200
    assert seen["tenant"] == tenant_a
    assert seen["context"].tenant == tenant_a
    assert seen["setting"] == str(tenant_a.pk)
    assert current_context() is None


@pytest.mark.django_db
def test_view_exception_propagates_rolls_back_and_clears_context(tenants):
    from tests.project.models import TenantRecord

    tenant_a, _ = tenants

    def view(request: HttpRequest) -> HttpResponse:
        TenantRecord.objects.create(name="partial")
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        _middleware(view, tenant_a)(_get())

    assert current_context() is None
    assert not TenantRecord.objects.unscoped().filter(name="partial").exists()


@pytest.mark.django_db
@pytest.mark.parametrize("status", [200, 302, 404])
def test_non_5xx_responses_keep_their_writes(tenants, status):
    from tests.project.models import TenantRecord

    tenant_a, _ = tenants

    def view(request: HttpRequest) -> HttpResponse:
        TenantRecord.objects.create(name="kept")
        return HttpResponse(status=status)

    _middleware(view, tenant_a)(_get())

    with as_owner():
        assert TenantRecord.objects.unscoped().filter(name="kept").exists()


@pytest.mark.django_db
def test_consecutive_requests_do_not_share_tenant_state(tenants):
    tenant_a, tenant_b = tenants
    seen: list[Any] = []

    def view(request: HttpRequest) -> HttpResponse:
        seen.append(current_context().tenant)  # type: ignore[union-attr]
        return HttpResponse()

    _middleware(view, tenant_a)(_get())
    _middleware(view, tenant_b)(_get())

    assert seen == [tenant_a, tenant_b]


# --- resolver chain and configuration ---------------------------------------------------------


@pytest.mark.django_db
def test_first_matching_resolver_wins_and_later_ones_are_skipped(tenants):
    tenant_a, tenant_b = tenants
    miss, first_hit, second_hit = (
        Mock(return_value=None),
        Mock(return_value=tenant_a),
        Mock(return_value=tenant_b),
    )
    instance = TenantMiddleware(lambda request: HttpResponse())
    instance.resolvers = [miss, first_hit, second_hit]

    instance(_get())

    miss.assert_called_once()
    first_hit.assert_called_once()
    second_hit.assert_not_called()


def test_single_resolver_setting_is_accepted_and_dotted_paths_are_imported():
    with override_settings(TENANT_PLANE={"TENANT_RESOLVER": "tenant_plane.conf.get"}):
        instance = TenantMiddleware(lambda request: HttpResponse())

    from tenant_plane import conf

    resolvers: list[Any] = instance.resolvers
    assert resolvers == [conf.get]


@pytest.mark.parametrize("bad_resolver", [123, "tenant_plane.conf.DEFAULTS"])
def test_non_callable_resolvers_are_rejected(bad_resolver):
    with (
        override_settings(TENANT_PLANE={"TENANT_RESOLVER": (bad_resolver,)}),
        pytest.raises(ImproperlyConfigured, match="callables or dotted paths"),
    ):
        TenantMiddleware(lambda request: HttpResponse())


# --- built-in resolvers against real tenants --------------------------------------------------


@pytest.fixture
def suspend(tenants):
    def _suspend(tenant: Any) -> None:
        tenant.status = "suspended"
        tenant.save()

    return _suspend


@override_settings(ALLOWED_HOSTS=["*"], TENANT_PLANE={"BASE_DOMAIN": "example.com"})
@pytest.mark.django_db
@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("tenant-a.example.com", "tenant-a"),
        ("TENANT-A.Example.COM", "tenant-a"),
        ("tenant-a.example.com:8443", "tenant-a"),
        ("tenant-b.example.com", "tenant-b"),
        ("example.com", None),
        ("a.b.example.com", None),
        ("missing.example.com", None),
        ("tenant-a.example.org", None),
        ("tenant-a.example.com.evil.test", None),
        ("xtenant-a.example.com", None),
    ],
)
def test_host_resolver_against_real_tenants(tenants, host, expected):
    tenant: Any = middleware.host_resolver(_get(HTTP_HOST=host))

    assert (tenant.slug if tenant else None) == expected


@override_settings(ALLOWED_HOSTS=["*"], TENANT_PLANE={"BASE_DOMAIN": "example.com"})
@pytest.mark.django_db
def test_host_resolver_ignores_suspended_tenants(tenants, suspend):
    suspend(tenants[0])

    assert middleware.host_resolver(_get(HTTP_HOST="tenant-a.example.com")) is None


@override_settings(
    ALLOWED_HOSTS=["*"],
    TENANT_PLANE={"CUSTOM_DOMAINS": {"shop.example.net": "tenant-a"}},
)
@pytest.mark.django_db
def test_custom_domain_resolver_against_real_tenants(tenants, suspend):
    tenant_a, _ = tenants

    assert middleware.custom_domain_resolver(_get(HTTP_HOST="shop.example.net")) == tenant_a
    assert middleware.custom_domain_resolver(_get(HTTP_HOST="SHOP.example.net:8000")) == tenant_a
    assert middleware.custom_domain_resolver(_get(HTTP_HOST="other.example.net")) is None

    suspend(tenant_a)
    assert middleware.custom_domain_resolver(_get(HTTP_HOST="shop.example.net")) is None


@override_settings(
    ALLOWED_HOSTS=["*"],
    TENANT_PLANE={"CUSTOM_DOMAINS": {"shop.example.net": "does-not-exist"}},
)
@pytest.mark.django_db
def test_custom_domain_mapped_to_unknown_tenant_resolves_to_nothing(tenants):
    assert middleware.custom_domain_resolver(_get(HTTP_HOST="shop.example.net")) is None


ALLOW_HEADER = {"HEADER_TENANT_VALIDATOR": lambda request, tenant: True}


@override_settings(TENANT_PLANE=ALLOW_HEADER)
@pytest.mark.django_db
def test_header_resolver_accepts_slug_or_primary_key(tenants):
    tenant_a, tenant_b = tenants

    assert middleware.header_resolver(_get(HTTP_X_TENANT="tenant-a")) == tenant_a
    assert middleware.header_resolver(_get(HTTP_X_TENANT=str(tenant_b.pk))) == tenant_b


@override_settings(TENANT_PLANE=ALLOW_HEADER)
@pytest.mark.django_db
@pytest.mark.parametrize("value", ["", "unknown", "not-a-number", "999999999", "-1", "1.5"])
def test_header_resolver_returns_none_for_missing_or_unusable_values(tenants, value):
    request = _get(HTTP_X_TENANT=value) if value else _get()

    assert middleware.header_resolver(request) is None


@override_settings(TENANT_PLANE=ALLOW_HEADER)
@pytest.mark.django_db
def test_header_resolver_ignores_suspended_tenants(tenants, suspend):
    tenant_a, _ = tenants
    suspend(tenant_a)

    assert middleware.header_resolver(_get(HTTP_X_TENANT="tenant-a")) is None
    assert middleware.header_resolver(_get(HTTP_X_TENANT=str(tenant_a.pk))) is None


@pytest.mark.django_db
def test_header_resolver_is_off_by_default_even_for_a_valid_tenant(tenants):
    tenant_a, _ = tenants

    assert middleware.header_resolver(_get(HTTP_X_TENANT="tenant-a")) is None
    assert middleware.header_resolver(_get(HTTP_X_TENANT=str(tenant_a.pk))) is None


@override_settings(TENANT_PLANE={"HEADER_TENANT_VALIDATOR": lambda request, tenant: False})
@pytest.mark.django_db
def test_header_resolver_respects_a_rejecting_validator(tenants):
    assert middleware.header_resolver(_get(HTTP_X_TENANT="tenant-a")) is None


@pytest.mark.django_db(transaction=True)
def test_exempt_paths_skip_tenant_resolution_and_transaction():
    import re

    seen: list[dict[str, Any]] = []

    def view(request: HttpRequest) -> HttpResponse:
        seen.append(
            {
                "tenant": request.tenant,  # type: ignore[attr-defined]
                "context": current_context(),
                "in_atomic": connection.in_atomic_block,
            }
        )
        return HttpResponse("ok")

    resolver = Mock(return_value=None)
    instance = TenantMiddleware(view)
    instance.resolvers = [resolver]

    with override_settings(
        TENANT_PLANE={"TENANT_EXEMPT_PATHS": ("/health/", re.compile(r"^/admin/"))}
    ):
        assert instance(_get("/health/live")).status_code == 200
        assert instance(_get("/admin/login/")).status_code == 200

    resolver.assert_not_called()
    assert seen == [
        {"tenant": None, "context": None, "in_atomic": False},
        {"tenant": None, "context": None, "in_atomic": False},
    ]


@pytest.mark.django_db(transaction=True)
def test_tenant_required_false_allows_unresolved_request_without_transaction():
    seen: dict[str, Any] = {}

    def view(request: HttpRequest) -> HttpResponse:
        seen["tenant"] = request.tenant  # type: ignore[attr-defined]
        seen["context"] = current_context()
        seen["in_atomic"] = connection.in_atomic_block
        return HttpResponse("apex")

    instance = _middleware(view, None)
    with override_settings(TENANT_PLANE={"TENANT_REQUIRED": False}):
        response = instance(_get("/"))

    assert response.status_code == 200
    assert seen == {"tenant": None, "context": None, "in_atomic": False}
