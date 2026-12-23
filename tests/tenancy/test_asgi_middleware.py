from typing import Any, Protocol, cast

import pytest
from asgiref.sync import async_to_sync
from django.http import HttpRequest, HttpResponse
from django.test import AsyncClient, override_settings
from django.urls import path

from tenant_plane.tenancy.middleware import TenantMiddleware


class TenantSlug(Protocol):
    slug: str


class TenantAwareRequest(Protocol):
    tenant: TenantSlug


def tenant_response(request: HttpRequest) -> HttpResponse:
    return HttpResponse(cast(TenantAwareRequest, request).tenant.slug)


async def async_tenant_response(request: HttpRequest) -> HttpResponse:
    return HttpResponse(cast(TenantAwareRequest, request).tenant.slug)


async def async_health_response(request: HttpRequest) -> HttpResponse:
    tenant = cast(Any, request).tenant
    return HttpResponse(f"ok:{tenant}")


urlpatterns = [
    path("", tenant_response),
    path("async/", async_tenant_response),
    path("health/", async_health_response),
]


@pytest.mark.django_db(transaction=True)
def test_sync_tenant_middleware_runs_in_async_request_handler(tenants):
    tenant_a, _ = tenants
    client = AsyncClient()

    with override_settings(
        ALLOWED_HOSTS=["testserver"],
        MIDDLEWARE=["tenant_plane.tenancy.middleware.TenantMiddleware"],
        ROOT_URLCONF=__name__,
        TENANT_PLANE={
            "TENANT_RESOLVER": ("tenant_plane.tenancy.middleware.header_resolver",),
            "HEADER_TENANT_VALIDATOR": lambda request, tenant: True,
        },
    ):
        response = async_to_sync(client.get)("/", headers={"X-Tenant": tenant_a.slug})

    assert TenantMiddleware.sync_capable is True
    assert TenantMiddleware.async_capable is True
    assert response.status_code == 200
    assert response.content == tenant_a.slug.encode()


@pytest.mark.django_db(transaction=True)
def test_async_view_with_tenant_and_exempt_path(tenants):
    tenant_a, _ = tenants
    client = AsyncClient()

    with override_settings(
        ALLOWED_HOSTS=["testserver"],
        MIDDLEWARE=["tenant_plane.tenancy.middleware.TenantMiddleware"],
        ROOT_URLCONF=__name__,
        TENANT_PLANE={
            "TENANT_RESOLVER": ("tenant_plane.tenancy.middleware.header_resolver",),
            "HEADER_TENANT_VALIDATOR": lambda request, tenant: True,
            "TENANT_EXEMPT_PATHS": ("/health/",),
        },
    ):
        res_tenant = async_to_sync(client.get)("/async/", headers={"X-Tenant": tenant_a.slug})
        res_health = async_to_sync(client.get)("/health/")

    assert res_tenant.status_code == 200
    assert res_tenant.content == tenant_a.slug.encode()
    assert res_health.status_code == 200
    assert res_health.content == b"ok:None"


@pytest.mark.django_db(transaction=True)
def test_an_unknown_tenant_is_a_404_under_asgi(tenants):
    client = AsyncClient()

    with override_settings(
        ALLOWED_HOSTS=["testserver"],
        MIDDLEWARE=["tenant_plane.tenancy.middleware.TenantMiddleware"],
        ROOT_URLCONF=__name__,
        TENANT_PLANE={
            "TENANT_RESOLVER": ("tenant_plane.tenancy.middleware.header_resolver",),
            "HEADER_TENANT_VALIDATOR": lambda request, tenant: True,
        },
    ):
        response = async_to_sync(client.get)("/async/", headers={"X-Tenant": "nope"})

    assert response.status_code == 404
