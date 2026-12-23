"""``DecisionLog.request_id`` is filled from the request scope."""

from __future__ import annotations

from typing import Any

import pytest
from asgiref.sync import async_to_sync, sync_to_async
from django.http import HttpRequest, HttpResponse
from django.test import RequestFactory, override_settings

from tenant_plane.api import check, context, current_context, current_request_id, request_id_scope
from tenant_plane.audit.models import DecisionLog
from tenant_plane.tenancy.middleware import TenantMiddleware

SETTINGS: dict[str, Any] = {"BASE_DOMAIN": "example.test"}
TRUSTED = {**SETTINGS, "REQUEST_ID_HEADER": "X-Request-ID"}


def _deny() -> None:
    check(current_context(), "audit.request.read")


def _view(request: HttpRequest) -> HttpResponse:
    _deny()
    return HttpResponse(getattr(request, "request_id", ""))


def _get(**headers: str) -> HttpRequest:
    return RequestFactory().get("/", HTTP_HOST="tenant-a.example.test", headers=headers)


def _logged() -> list[str]:
    return list(DecisionLog.objects.order_by("pk").values_list("request_id", flat=True))


@pytest.mark.django_db
@override_settings(TENANT_PLANE=SETTINGS, ALLOWED_HOSTS=["*"])
def test_each_request_gets_its_own_id_and_client_headers_are_ignored(tenants):
    middleware = TenantMiddleware(_view)

    first = middleware(_get()).content.decode()
    second = middleware(_get(**{"X-Request-ID": "spoofed"})).content.decode()

    assert first and second and first != second
    assert second != "spoofed"
    assert _logged() == [first, second]
    assert current_request_id() == ""


@pytest.mark.django_db
@override_settings(TENANT_PLANE=TRUSTED, ALLOWED_HOSTS=["*"])
def test_a_trusted_header_is_recorded_unless_it_is_malformed(tenants):
    middleware = TenantMiddleware(_view)

    good = middleware(_get(**{"X-Request-ID": "edge-123"})).content.decode()
    bad = middleware(_get(**{"X-Request-ID": "x" * 65})).content.decode()

    assert good == "edge-123"
    assert len(bad) == 32
    assert _logged() == [good, bad]


@pytest.mark.django_db(transaction=True)
@override_settings(TENANT_PLANE=SETTINGS, ALLOWED_HOSTS=["*"])
def test_async_requests_carry_the_id_into_the_sync_thread(tenants):
    async def view(request: HttpRequest) -> HttpResponse:
        return await sync_to_async(_view)(request)

    response = async_to_sync(TenantMiddleware(view))(_get())

    assert _logged() == [response.content.decode()]


@pytest.mark.django_db
def test_code_outside_a_request_opens_its_own_scope(tenants):
    with context(tenants[0]):
        _deny()
        with request_id_scope("job-7") as value:
            _deny()

    assert value == "job-7"
    assert _logged() == ["", "job-7"]
