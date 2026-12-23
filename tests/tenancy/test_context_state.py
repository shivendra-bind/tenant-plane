"""Context semantics beyond nesting: PostgreSQL setting, transactions, errors, and inheritance."""

from __future__ import annotations

import asyncio
import threading

import pytest
from asgiref.sync import sync_to_async
from django.core.exceptions import SynchronousOnlyOperation
from django.db import connection

from tenant_plane.api import NoContextError, Tenant, context, current_context


def _setting() -> str:
    with connection.cursor() as cursor:
        cursor.execute("SELECT current_setting('tenant_plane.tenant_id', true)")
        return cursor.fetchone()[0] or ""


@pytest.mark.django_db
def test_context_without_arguments_raises_when_unset():
    with pytest.raises(NoContextError):
        context()


@pytest.mark.django_db
def test_context_sets_and_restores_the_postgresql_setting(tenants):
    tenant_a, tenant_b = tenants
    assert _setting() == ""

    with context(tenant_a):
        assert _setting() == str(tenant_a.pk)
        with context(tenant_b):
            assert _setting() == str(tenant_b.pk)
        assert _setting() == str(tenant_a.pk)

    assert _setting() == ""
    assert current_context() is None


@pytest.mark.django_db
def test_context_exposes_membership(tenants):
    tenant_a, _ = tenants
    membership = object()

    with context(tenant_a, membership) as active:
        assert active.membership is membership
        assert context().membership is membership


@pytest.mark.django_db
def test_exception_restores_context_and_setting(tenants):
    tenant_a, tenant_b = tenants

    with context(tenant_a):
        with pytest.raises(RuntimeError), context(tenant_b):
            raise RuntimeError("boom")

        assert context().tenant == tenant_a
        assert _setting() == str(tenant_a.pk)

    assert current_context() is None
    assert _setting() == ""


@pytest.mark.django_db
def test_context_is_transactional_and_rolls_back_on_error(tenants):
    from tests.project.models import TenantRecord

    tenant_a, _ = tenants

    with pytest.raises(RuntimeError), context(tenant_a):
        TenantRecord.objects.create(name="rolled back")
        raise RuntimeError("boom")

    with context(tenant_a):
        assert not TenantRecord.objects.filter(name="rolled back").exists()


@pytest.mark.django_db
def test_inner_failure_does_not_discard_outer_writes(tenants):
    from tests.project.models import TenantRecord

    tenant_a, tenant_b = tenants

    with context(tenant_a):
        TenantRecord.objects.create(name="outer")
        with pytest.raises(RuntimeError), context(tenant_b):
            TenantRecord.objects.create(name="inner")
            raise RuntimeError("boom")
        names = set(TenantRecord.objects.values_list("name", flat=True))

    assert names == {"outer"}
    assert not TenantRecord.objects.unscoped().filter(name="inner").exists()


@pytest.mark.django_db
def test_context_manager_object_is_reentrant(tenants):
    tenant_a, _ = tenants
    manager = context(tenant_a)

    with manager:
        with manager:
            assert context().tenant == tenant_a
        assert context().tenant == tenant_a
        assert _setting() == str(tenant_a.pk)

    assert current_context() is None


@pytest.mark.django_db
def test_context_rejects_non_model_and_unsaved_tenants():
    with pytest.raises(TypeError, match="model instance"):
        context("tenant-a")  # type: ignore[call-overload]
    with pytest.raises(ValueError, match="persisted tenant"), context(Tenant(slug="unsaved")):
        pass


@pytest.mark.django_db
def test_new_threads_do_not_inherit_the_context(tenants):
    tenant_a, _ = tenants
    seen: list[object] = []

    def run() -> None:
        seen.append(current_context())

    with context(tenant_a):
        thread = threading.Thread(target=run)
        thread.start()
        thread.join()

    assert seen == [None]


@pytest.mark.django_db
def test_child_task_changes_do_not_leak_to_the_parent(tenants):
    tenant_a, tenant_b = tenants

    async def child() -> object:
        # `context()` does database work, so async code must enter it through sync_to_async.
        def enter_and_read() -> object:
            try:
                with context(tenant_b):
                    return context().tenant
            finally:
                # The executor thread owns its own connection; close it so teardown can drop the DB.
                connection.close()

        return await sync_to_async(enter_and_read)()

    async def parent() -> tuple[object, object]:
        child_tenant = await asyncio.create_task(child())
        return child_tenant, current_context().tenant  # type: ignore[union-attr]

    with context(tenant_a):
        child_tenant, parent_tenant = asyncio.run(parent())

    assert child_tenant == tenant_b
    assert parent_tenant == tenant_a


@pytest.mark.django_db
def test_entering_context_directly_in_async_code_is_rejected(tenants):
    """`context()` performs synchronous database work and must not run on the event loop."""
    tenant_a, _ = tenants

    async def enter() -> None:
        with context(tenant_a):
            pass

    with pytest.raises(SynchronousOnlyOperation):
        asyncio.run(enter())
