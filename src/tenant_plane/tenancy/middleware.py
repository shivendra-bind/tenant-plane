from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Sequence
from typing import Any, Protocol, cast

from asgiref.sync import (
    async_to_sync,
    iscoroutinefunction,
    markcoroutinefunction,
    sync_to_async,
)
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.db import connection, models, transaction
from django.http import Http404, HttpRequest, HttpResponse
from django.http.request import split_domain_port
from django.utils.module_loading import import_string

from tenant_plane import conf
from tenant_plane.request_id import current_request_id, request_id_scope
from tenant_plane.tenancy.context import context
from tenant_plane.tenancy.models import get_tenant_model


class TenantRequest(Protocol):
    tenant: models.Model | None
    request_id: str


TenantResolver = Callable[[HttpRequest], models.Model | None]


def _is_exempt_path(path: str, exempt_paths: Sequence[str | re.Pattern[str]]) -> bool:
    for entry in exempt_paths:
        if isinstance(entry, re.Pattern):
            if entry.search(path):
                return True
        elif path.startswith(entry):
            return True
    return False


def _incoming_request_id(request: HttpRequest) -> str | None:
    """The id from ``REQUEST_ID_HEADER`` when configured, else one set by outer code."""
    header = conf.get("REQUEST_ID_HEADER")
    incoming = request.headers.get(header) if header else None
    return incoming or current_request_id() or None


def _request_host(request: HttpRequest) -> str:
    return split_domain_port(request.get_host())[0].lower()


def host_resolver(request: HttpRequest) -> models.Model | None:
    host = _request_host(request)
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass

    base_domain = conf.get("BASE_DOMAIN")
    if not base_domain:
        return None
    base_domain = str(base_domain).strip(".").lower()
    suffix = f".{base_domain}"
    if not host.endswith(suffix):
        return None
    slug = host[: -len(suffix)]
    if not slug or "." in slug:
        return None
    return get_tenant_model()._base_manager.filter(slug=slug, status="active").first()


def custom_domain_resolver(request: HttpRequest) -> models.Model | None:
    host = _request_host(request)
    tenant_slug = conf.get("CUSTOM_DOMAINS").get(host)
    if tenant_slug is None:
        return None
    return get_tenant_model()._base_manager.filter(slug=tenant_slug, status="active").first()


def _header_validator() -> Callable[[HttpRequest, models.Model], bool] | None:
    setting = conf.get("HEADER_TENANT_VALIDATOR")
    if setting is None:
        return None
    validator = import_string(setting) if isinstance(setting, str) else setting
    if not callable(validator):
        raise ImproperlyConfigured("HEADER_TENANT_VALIDATOR must be a callable or dotted path")
    return cast(Callable[[HttpRequest, models.Model], bool], validator)


def _lookup_header_tenant(header: str) -> models.Model | None:
    tenant_model = get_tenant_model()
    tenant = tenant_model._base_manager.filter(slug=header, status="active").first()
    if tenant is not None:
        return tenant
    try:
        tenant_id = tenant_model._meta.pk.to_python(header)
    except (TypeError, ValueError, ValidationError):
        return None
    return tenant_model._base_manager.filter(pk=tenant_id, status="active").first()


def header_resolver(request: HttpRequest) -> models.Model | None:
    """Resolve the ``X-Tenant`` header, but only when a validator accepts the tenant.

    Disabled (always ``None``) until ``TENANT_PLANE["HEADER_TENANT_VALIDATOR"]`` is set. The
    validator is where a host checks membership; Phase 1b's ``org`` supplies the real one.
    """
    validator = _header_validator()
    if validator is None:
        return None
    header = request.headers.get("X-Tenant")
    if not header:
        return None
    tenant = _lookup_header_tenant(header)
    if tenant is None or not validator(request, tenant):
        return None
    return tenant


class TenantMiddleware:
    sync_capable = True
    async_capable = True

    def __init__(self, get_response: Callable[[HttpRequest], Any]) -> None:
        self.get_response = get_response
        self._is_async = iscoroutinefunction(get_response)
        if self._is_async:
            # Django only awaits (and converts exceptions from) a middleware marked as async.
            markcoroutinefunction(self)
        resolver_setting = conf.get("TENANT_RESOLVER")
        resolver_settings: Sequence[Any] = (
            resolver_setting if isinstance(resolver_setting, (list, tuple)) else (resolver_setting,)
        )
        self.resolvers: list[TenantResolver] = []
        for resolver in resolver_settings:
            resolved = import_string(resolver) if isinstance(resolver, str) else resolver
            if not callable(resolved):
                raise ImproperlyConfigured(
                    "TENANT_RESOLVER entries must be callables or dotted paths"
                )
            self.resolvers.append(cast(TenantResolver, resolved))

    def _resolve_tenant(self, request: HttpRequest) -> models.Model | None:
        return next((result for resolver in self.resolvers if (result := resolver(request))), None)

    def __call__(self, request: HttpRequest) -> Any:
        if self._is_async:
            return self._acall(request)
        with request_id_scope(_incoming_request_id(request)) as request_id:
            cast(TenantRequest, request).request_id = request_id
            return self._call_sync(request)

    def _call_sync(self, request: HttpRequest) -> HttpResponse:
        if _is_exempt_path(request.path_info, conf.get("TENANT_EXEMPT_PATHS")):
            cast(TenantRequest, request).tenant = None
            return cast(HttpResponse, self.get_response(request))
        tenant = self._resolve_tenant(request)
        if tenant is None:
            if not conf.get("TENANT_REQUIRED"):
                cast(TenantRequest, request).tenant = None
                return cast(HttpResponse, self.get_response(request))
            raise Http404("Tenant not found")
        cast(TenantRequest, request).tenant = tenant
        with context(tenant), transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT set_config('tenant_plane.tenant_id', %s, true)",
                    [str(tenant.pk)],
                )
            response = cast(HttpResponse, self.get_response(request))
            if response.status_code >= 500:
                transaction.set_rollback(True)
            return response

    def _run_with_tenant_sync(self, request: HttpRequest, tenant: models.Model) -> HttpResponse:
        cast(TenantRequest, request).tenant = tenant
        with context(tenant), transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT set_config('tenant_plane.tenant_id', %s, true)",
                    [str(tenant.pk)],
                )
            response = cast(HttpResponse, async_to_sync(self.get_response)(request))
            if response.status_code >= 500:
                transaction.set_rollback(True)
            return response

    async def _acall(self, request: HttpRequest) -> HttpResponse:
        with request_id_scope(_incoming_request_id(request)) as request_id:
            cast(TenantRequest, request).request_id = request_id
            return await self._ahandle(request)

    async def _ahandle(self, request: HttpRequest) -> HttpResponse:
        if _is_exempt_path(request.path_info, conf.get("TENANT_EXEMPT_PATHS")):
            cast(TenantRequest, request).tenant = None
            return cast(HttpResponse, await self.get_response(request))
        tenant = await sync_to_async(self._resolve_tenant)(request)
        if tenant is None:
            if not conf.get("TENANT_REQUIRED"):
                cast(TenantRequest, request).tenant = None
                return cast(HttpResponse, await self.get_response(request))
            raise Http404("Tenant not found")
        return await sync_to_async(self._run_with_tenant_sync)(request, tenant)
