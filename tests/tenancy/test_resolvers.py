from __future__ import annotations

from types import SimpleNamespace

import pytest
from django.core.exceptions import ImproperlyConfigured
from django.http import Http404, HttpRequest, HttpResponse
from django.test import RequestFactory, override_settings

from tenant_plane.tenancy import middleware


class TenantQuery:
    def __init__(self, tenant: object | None) -> None:
        self.tenant = tenant
        self.lookups: list[dict[str, object]] = []

    def filter(self, **kwargs: object) -> TenantQuery:
        self.lookups.append(kwargs)
        return self

    def first(self) -> object | None:
        return self.tenant


class TenantModel:
    _base_manager = TenantQuery(None)


@pytest.fixture
def request_factory() -> RequestFactory:
    return RequestFactory()


@pytest.fixture(autouse=True)
def reset_tenant_manager(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(TenantModel, "_base_manager", TenantQuery(None))


@override_settings(ALLOWED_HOSTS=["*"])
def test_host_resolver_rejects_host_outside_configured_base_domain(request_factory, monkeypatch):
    monkeypatch.setattr(middleware, "get_tenant_model", lambda: TenantModel)
    request = request_factory.get("/", HTTP_HOST="tenant-a.attacker.com")

    with override_settings(TENANT_PLANE={"BASE_DOMAIN": "example.com"}):
        assert middleware.host_resolver(request) is None

    assert TenantModel._base_manager.lookups == []


@override_settings(ALLOWED_HOSTS=["*"], TENANT_PLANE={"BASE_DOMAIN": "example.com"})
def test_host_resolver_returns_none_for_unknown_tenant(request_factory, monkeypatch):
    monkeypatch.setattr(middleware, "get_tenant_model", lambda: TenantModel)
    TenantModel._base_manager = TenantQuery(None)

    request = request_factory.get("/", HTTP_HOST="missing.example.com")

    assert middleware.host_resolver(request) is None
    assert TenantModel._base_manager.lookups == [{"slug": "missing", "status": "active"}]


@override_settings(ALLOWED_HOSTS=["*"], TENANT_PLANE={"CUSTOM_DOMAINS": {}})
def test_custom_domain_resolver_returns_none_for_unknown_domain(request_factory, monkeypatch):
    monkeypatch.setattr(middleware, "get_tenant_model", lambda: TenantModel)
    request = request_factory.get("/", HTTP_HOST="custom.example.net")

    assert middleware.custom_domain_resolver(request) is None


@override_settings(
    ALLOWED_HOSTS=["*"],
    TENANT_PLANE={"CUSTOM_DOMAINS": {"custom.example.net": "tenant-a"}},
)
def test_custom_domain_resolver_uses_configured_domain_mapping(request_factory, monkeypatch):
    tenant = SimpleNamespace(pk=42, slug="tenant-a", status="active")
    TenantModel._base_manager = TenantQuery(tenant)
    monkeypatch.setattr(middleware, "get_tenant_model", lambda: TenantModel)
    request = request_factory.get("/", HTTP_HOST="custom.example.net")

    assert middleware.custom_domain_resolver(request) == tenant
    assert TenantModel._base_manager.lookups == [{"slug": "tenant-a", "status": "active"}]


@override_settings(ALLOWED_HOSTS=["*"], TENANT_PLANE={"BASE_DOMAIN": None})
@pytest.mark.parametrize("host", ["localhost", "127.0.0.1"])
def test_host_resolver_does_not_lookup_local_hosts(request_factory, monkeypatch, host):
    monkeypatch.setattr(middleware, "get_tenant_model", lambda: TenantModel)
    TenantModel._base_manager = TenantQuery(None)
    request = request_factory.get("/", HTTP_HOST=host)

    assert middleware.host_resolver(request) is None
    assert TenantModel._base_manager.lookups == []


def test_header_resolver_is_disabled_without_a_validator(request_factory, monkeypatch):
    tenant = SimpleNamespace(pk=42, slug="tenant-a", status="active")
    TenantModel._base_manager = TenantQuery(tenant)
    monkeypatch.setattr(middleware, "get_tenant_model", lambda: TenantModel)
    request = request_factory.get("/", HTTP_X_TENANT="tenant-a")

    assert middleware.header_resolver(request) is None
    # Fail closed before any lookup: an unvalidated header never reaches the database.
    assert TenantModel._base_manager.lookups == []


def test_header_resolver_resolves_tenant_the_validator_accepts(request_factory, monkeypatch):
    tenant = SimpleNamespace(pk=42, slug="tenant-a", status="active")
    TenantModel._base_manager = TenantQuery(tenant)
    monkeypatch.setattr(middleware, "get_tenant_model", lambda: TenantModel)
    seen: list[tuple[object, object]] = []

    def validator(request, candidate):
        seen.append((request, candidate))
        return True

    request = request_factory.get("/", HTTP_X_TENANT="tenant-a")
    with override_settings(TENANT_PLANE={"HEADER_TENANT_VALIDATOR": validator}):
        assert middleware.header_resolver(request) == tenant

    assert TenantModel._base_manager.lookups == [{"slug": "tenant-a", "status": "active"}]
    assert seen == [(request, tenant)]


def test_header_resolver_returns_none_when_the_validator_rejects(request_factory, monkeypatch):
    tenant = SimpleNamespace(pk=42, slug="tenant-a", status="active")
    TenantModel._base_manager = TenantQuery(tenant)
    monkeypatch.setattr(middleware, "get_tenant_model", lambda: TenantModel)
    request = request_factory.get("/", HTTP_X_TENANT="tenant-a")

    with override_settings(TENANT_PLANE={"HEADER_TENANT_VALIDATOR": lambda r, t: False}):
        assert middleware.header_resolver(request) is None


def test_header_validator_can_be_a_dotted_path_and_must_be_callable():
    with override_settings(TENANT_PLANE={"HEADER_TENANT_VALIDATOR": "builtins.bool"}):
        validator: object = middleware._header_validator()
        assert validator is bool

    with (
        override_settings(TENANT_PLANE={"HEADER_TENANT_VALIDATOR": 123}),
        pytest.raises(ImproperlyConfigured, match="HEADER_TENANT_VALIDATOR"),
    ):
        middleware._header_validator()


def test_middleware_loads_and_chains_configured_resolvers():
    def first(request: HttpRequest) -> None:
        return None

    def second(request: HttpRequest) -> None:
        return None

    with override_settings(TENANT_PLANE={"TENANT_RESOLVER": (first, second)}):
        instance = middleware.TenantMiddleware(lambda request: HttpResponse())

    assert instance.resolvers == [first, second]


def test_middleware_validates_unknown_tenant_plane_settings():
    with (
        override_settings(TENANT_PLANE={"TENANT_DOMAINS": {}}),
        pytest.raises(ImproperlyConfigured, match="TENANT_DOMAINS"),
    ):
        middleware.TenantMiddleware(lambda request: HttpResponse())


@override_settings(ALLOWED_HOSTS=["*"])
def test_middleware_returns_404_when_no_resolver_matches(request_factory):
    instance = middleware.TenantMiddleware(lambda request: HttpResponse())
    instance.resolvers = [lambda request: None]

    with pytest.raises(Http404):
        instance(request_factory.get("/"))
