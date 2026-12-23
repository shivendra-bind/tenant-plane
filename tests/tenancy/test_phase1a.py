import asyncio
import threading
from typing import Any, cast

import pytest
from asgiref.sync import sync_to_async
from django.core.checks import run_checks
from django.db import connection, transaction
from django.http import HttpResponse
from django.test import RequestFactory

from tenant_plane.api import (
    NoContextError,
    context,
    current_context,
)
from tenant_plane.tenancy.middleware import TenantMiddleware
from tenant_plane.tenancy.models import TenantMismatchError


@pytest.mark.django_db
def test_context_nests_and_restores(tenants):
    tenant_a, tenant_b = tenants

    with connection.cursor() as cursor:
        cursor.execute("SELECT current_setting('tenant_plane.tenant_id', true)")
        previous_tenant_id = cursor.fetchone()[0] or ""

    with context(tenant_a):
        assert context().tenant == tenant_a
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_setting('tenant_plane.tenant_id', true)")
            assert cursor.fetchone()[0] == str(tenant_a.pk)
        with context(tenant_b):
            assert context().tenant == tenant_b
            with connection.cursor() as cursor:
                cursor.execute("SELECT current_setting('tenant_plane.tenant_id', true)")
                assert cursor.fetchone()[0] == str(tenant_b.pk)
        assert context().tenant == tenant_a
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_setting('tenant_plane.tenant_id', true)")
            assert cursor.fetchone()[0] == str(tenant_a.pk)

    with connection.cursor() as cursor:
        cursor.execute("SELECT current_setting('tenant_plane.tenant_id', true)")
        assert (cursor.fetchone()[0] or "") == previous_tenant_id


@pytest.mark.django_db
def test_context_manager_is_reentrant(tenants):
    tenant_a, _ = tenants
    manager = context(tenant_a)

    with manager:
        with manager:
            assert context().tenant == tenant_a
        assert context().tenant == tenant_a

    assert current_context() is None


@pytest.mark.django_db
def test_context_is_isolated_between_threads(tenants):
    tenant_a, tenant_b = tenants
    seen: list[int] = []

    def run(tenant: Any, gate: threading.Barrier) -> int:
        gate.wait()
        with context(tenant):
            tenant_id = cast(int, context().tenant.pk)
            seen.append(tenant_id)
            return tenant_id

    gate = threading.Barrier(2)
    threads = [
        threading.Thread(target=run, args=(tenant_a, gate)),
        threading.Thread(target=run, args=(tenant_b, gate)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert set(seen) == {tenant_a.pk, tenant_b.pk}


@pytest.mark.django_db
def test_context_propagates_through_async_tasks_and_sync_to_async(tenants):
    tenant_a, _ = tenants

    async def read_tenant_id() -> int:
        await asyncio.sleep(0)
        return cast(int, context().tenant.pk)

    async def main() -> tuple[int, int]:
        task = asyncio.create_task(read_tenant_id())
        async_value = await task
        sync_value = await sync_to_async(lambda: cast(int, context().tenant.pk))()
        return async_value, sync_value

    with context(tenant_a):
        assert asyncio.run(main()) == (tenant_a.pk, tenant_a.pk)


def test_context_none_is_rejected_and_current_context_is_non_raising():
    assert current_context() is None
    with pytest.raises(NoContextError):
        context()
    with pytest.raises(ValueError, match="tenant is required"):
        context(None)


@pytest.mark.django_db(transaction=True)
def test_on_commit_runs_before_tenant_context_is_reset(tenants):
    tenant_a, _ = tenants
    observed_tenant_ids = []

    with context(tenant_a):
        transaction.on_commit(lambda: observed_tenant_ids.append(context().tenant.pk))

    assert observed_tenant_ids == [tenant_a.pk]


@pytest.mark.django_db
def test_tenant_model_manager_is_unscoped(tenants):
    from tenant_plane.tenancy.models import Tenant

    tenant_a, tenant_b = tenants

    assert set(Tenant.objects.values_list("pk", flat=True)) == {
        tenant_a.pk,
        tenant_b.pk,
    }


@pytest.mark.django_db
def test_scoped_model_save_rejects_mismatched_tenant(tenants):
    from tests.project.models import TenantRecord

    tenant_a, tenant_b = tenants
    with context(tenant_a):
        record = TenantRecord(name="A", tenant=tenant_a)
        record.save()

        mismatched = TenantRecord(name="B", tenant=tenant_b)
        with pytest.raises(TenantMismatchError):
            mismatched.save()


@pytest.mark.django_db
def test_scoped_model_save_fills_tenant_from_context(tenants):
    from tests.project.models import TenantRecord

    tenant_a, _ = tenants
    with context(tenant_a):
        record = TenantRecord.objects.create(name="implicit tenant")

    assert record.__dict__["tenant_id"] == tenant_a.pk


@pytest.mark.django_db
def test_bulk_and_queryset_writes_are_tenant_guarded(tenants):
    from tests.project.models import TenantRecord

    tenant_a, tenant_b = tenants
    with context(tenant_a):
        created = TenantRecord.objects.bulk_create(
            [TenantRecord(name="bulk")],
        )[0]
        assert created.__dict__["tenant_id"] == tenant_a.pk
        created.__dict__["name"] = "bulk updated"
        assert TenantRecord.objects.bulk_update([created], ["name"]) == 1
        with pytest.raises(TenantMismatchError):
            TenantRecord.objects.bulk_create([TenantRecord(name="mismatch", tenant=tenant_b)])
        with pytest.raises(TenantMismatchError):
            TenantRecord.objects.unscoped().update(tenant_id=tenant_b.pk)
        mismatched_update = TenantRecord(
            id=created.pk,
            name="mismatch update",
            tenant=tenant_b,
        )
        with pytest.raises(TenantMismatchError):
            TenantRecord.objects.bulk_update([mismatched_update], ["name"])

    with context(tenant_b):
        TenantRecord.objects.create(name="B", tenant=tenant_b)
    with context(tenant_a):
        TenantRecord.objects.unscoped().update(name="only A")
        assert list(
            TenantRecord.objects.unscoped()
            .filter(name="only A")
            .values_list("tenant_id", flat=True)
        ) == [tenant_a.pk]


@pytest.mark.owner_only
@pytest.mark.django_db
def test_scoped_manager_filters_and_unscoped_bypasses(tenants):
    from tests.project.models import TenantRecord

    tenant_a, tenant_b = tenants
    with context(tenant_a):
        TenantRecord.objects.create(name="A", tenant=tenant_a)
    with context(tenant_b):
        TenantRecord.objects.create(name="B", tenant=tenant_b)

    with pytest.raises(NoContextError):
        TenantRecord.objects.all()

    with context(tenant_a):
        assert list(TenantRecord.objects.values_list("name", flat=True)) == ["A"]
    assert set(TenantRecord.objects.unscoped().values_list("name", flat=True)) == {"A", "B"}


@pytest.mark.django_db
def test_installed_models_pass_the_tenant_scope_system_check():
    errors = run_checks()
    tenant_errors = [error for error in errors if error.id == "tenant_plane.E001"]
    assert tenant_errors == []


@pytest.mark.django_db
def test_middleware_rolls_back_writes_for_5xx_responses(tenants):
    from tests.project.models import TenantRecord

    tenant_a, _ = tenants

    def failing_view(request):
        TenantRecord.objects.create(name="partial")
        return HttpResponse("failure", status=500)

    middleware = TenantMiddleware(failing_view)
    middleware.resolvers = [lambda request: tenant_a]

    response = middleware(RequestFactory().get("/"))

    assert response.status_code == 500
    assert not TenantRecord.objects.unscoped().filter(name="partial").exists()
