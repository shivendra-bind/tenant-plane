"""TenantManager and TenantQuerySet behaviour for tenant-scoped models."""

from __future__ import annotations

from typing import Any, cast

import pytest
from tests.nonowner import as_owner

from tenant_plane.api import NoContextError, Tenant, TenantMismatchError, context
from tenant_plane.tenancy.managers import TenantQuerySet


@pytest.fixture
def records(tenants) -> tuple[Any, Any, Any]:
    from tests.project.models import TenantRecord

    tenant_a, tenant_b = tenants
    with context(tenant_a):
        a1 = TenantRecord.objects.create(name="A1")
        a2 = TenantRecord.objects.create(name="A2")
    with context(tenant_b):
        b1 = TenantRecord.objects.create(name="B1")
    return a1, a2, b1


@pytest.mark.django_db
def test_every_manager_entry_point_requires_a_context(records):
    from tests.project.models import TenantRecord

    with pytest.raises(NoContextError):
        TenantRecord.objects.filter(name="A1")
    with pytest.raises(NoContextError):
        TenantRecord.objects.count()
    with pytest.raises(NoContextError):
        TenantRecord.objects.get(pk=records[0].pk)


@pytest.mark.django_db
def test_writes_require_a_context_even_when_unscoped(tenants):
    from tests.project.models import TenantRecord

    tenant_a, _ = tenants

    with pytest.raises(NoContextError):
        TenantRecord(name="x", tenant=tenant_a).save()
    with pytest.raises(NoContextError):
        TenantRecord.objects.unscoped().create(name="x", tenant=tenant_a)
    with pytest.raises(NoContextError):
        TenantRecord.objects.unscoped().update(name="x")


@pytest.mark.django_db
def test_get_cannot_reach_another_tenants_row(tenants, records):
    from tests.project.models import TenantRecord

    tenant_a, _ = tenants
    _, _, b1 = records

    with context(tenant_a), pytest.raises(TenantRecord.DoesNotExist):
        TenantRecord.objects.get(pk=b1.pk)


@pytest.mark.owner_only
@pytest.mark.django_db
def test_queryset_stays_pinned_to_the_tenant_it_was_created_in(tenants, records):
    from tests.project.models import TenantRecord

    tenant_a, tenant_b = tenants
    with context(tenant_a):
        queryset = TenantRecord.objects.order_by("name")

    # Evaluated outside any context, and again under a different tenant: still tenant A's rows.
    assert list(queryset.values_list("name", flat=True)) == ["A1", "A2"]
    with context(tenant_b):
        assert list(queryset.values_list("name", flat=True)) == ["A1", "A2"]


@pytest.mark.django_db
def test_delete_only_removes_the_active_tenants_rows(tenants, records):
    from tests.project.models import TenantRecord

    tenant_a, _ = tenants

    with context(tenant_a):
        TenantRecord.objects.all().delete()

    with as_owner():
        assert list(TenantRecord.objects.unscoped().values_list("name", flat=True)) == ["B1"]


@pytest.mark.django_db
def test_update_touches_only_the_active_tenant_even_through_unscoped(tenants, records):
    from tests.project.models import TenantRecord

    tenant_a, _ = tenants

    with context(tenant_a):
        assert TenantRecord.objects.unscoped().update(name="changed") == 2

    with as_owner():
        names = dict(TenantRecord.objects.unscoped().values_list("pk", "name"))
    assert names == {records[0].pk: "changed", records[1].pk: "changed", records[2].pk: "B1"}


@pytest.mark.django_db
def test_update_rejects_reassigning_rows_to_another_tenant(tenants, records):
    from tests.project.models import TenantRecord

    tenant_a, tenant_b = tenants

    with context(tenant_a):
        with pytest.raises(TenantMismatchError):
            TenantRecord.objects.update(tenant=tenant_b)
        with pytest.raises(TenantMismatchError):
            TenantRecord.objects.update(tenant_id=tenant_b.pk)
        assert TenantRecord.objects.update(tenant_id=tenant_a.pk, name="same tenant") == 2


@pytest.mark.django_db
def test_bulk_create_fills_missing_tenant_and_rejects_mismatches(tenants):
    from tests.project.models import TenantRecord

    tenant_a, tenant_b = tenants

    with context(tenant_a):
        created = TenantRecord.objects.bulk_create(
            [TenantRecord(name="filled"), TenantRecord(name="explicit", tenant=tenant_a)]
        )
        assert {record.tenant_id for record in cast(list[Any], created)} == {tenant_a.pk}

        with pytest.raises(TenantMismatchError):
            TenantRecord.objects.bulk_create(
                [TenantRecord(name="ok"), TenantRecord(name="bad", tenant=tenant_b)]
            )
        assert not TenantRecord.objects.filter(name__in=["ok", "bad"]).exists()


@pytest.mark.django_db
def test_bulk_create_supports_conflict_handling_options(tenants):
    from tests.project.models import TenantRecord

    tenant_a, _ = tenants

    with context(tenant_a):
        existing: Any = TenantRecord.objects.create(name="old")
        TenantRecord.objects.bulk_create(
            [TenantRecord(pk=existing.pk, name="new", tenant=tenant_a)],
            update_conflicts=True,
            update_fields=["name"],
            unique_fields=["id"],
        )
        TenantRecord.objects.bulk_create(
            [TenantRecord(pk=existing.pk, name="ignored", tenant=tenant_a)],
            ignore_conflicts=True,
        )
        existing.refresh_from_db()

    assert existing.name == "new"


@pytest.mark.django_db
def test_bulk_update_rejects_foreign_and_tenantless_rows(tenants, records):
    from tests.project.models import TenantRecord

    tenant_a, _ = tenants
    a1, _, b1 = records

    with context(tenant_a):
        a1.name = "renamed"
        assert TenantRecord.objects.bulk_update([a1], ["name"]) == 1

        b1.name = "hijacked"
        with pytest.raises(TenantMismatchError):
            TenantRecord.objects.bulk_update([b1], ["name"])
        with pytest.raises(TenantMismatchError):
            TenantRecord.objects.bulk_update([TenantRecord(name="no tenant")], ["name"])

    with as_owner():
        assert TenantRecord.objects.unscoped().filter(pk=b1.pk, name="B1").exists()


@pytest.mark.django_db
def test_bulk_writes_reject_models_without_a_tenant_column(tenants):
    tenant_a, _ = tenants

    with context(tenant_a), pytest.raises(TypeError, match="tenant-scoped"):
        TenantQuerySet(Tenant).bulk_create([Tenant(slug="x", name="X")])


@pytest.mark.django_db
def test_tenant_model_manager_is_not_scoped_by_context(tenants):
    tenant_a, tenant_b = tenants

    with context(tenant_a):
        assert set(Tenant.objects.values_list("pk", flat=True)) == {tenant_a.pk, tenant_b.pk}


@pytest.mark.owner_only
@pytest.mark.django_db
def test_save_cannot_overwrite_another_tenants_row_by_primary_key(tenants, records):
    """Django's UPDATE-by-pk would otherwise rewrite tenant B's row (superusers bypass RLS)."""
    from tests.project.models import TenantRecord

    tenant_a, _ = tenants
    _, _, b1 = records

    with context(tenant_a), pytest.raises(TenantMismatchError):
        TenantRecord(pk=b1.pk, name="hijacked").save()

    stored: Any = TenantRecord.objects.unscoped().get(pk=b1.pk)
    assert (stored.name, stored.tenant_id) == ("B1", b1.tenant_id)


@pytest.mark.django_db
def test_save_can_update_the_active_tenants_own_row_by_primary_key(tenants, records):
    from tests.project.models import TenantRecord

    tenant_a, _ = tenants
    a1, _, _ = records

    with context(tenant_a):
        TenantRecord(pk=a1.pk, name="renamed").save()

    with as_owner():
        renamed: Any = TenantRecord.objects.unscoped().get(pk=a1.pk)
    assert renamed.name == "renamed"


@pytest.mark.django_db
def test_unscoped_delete_only_removes_the_active_tenants_rows(tenants, records):
    from tests.project.models import TenantRecord

    tenant_a, _ = tenants

    with context(tenant_a):
        deleted, _ = TenantRecord.objects.unscoped().delete()

    assert deleted == 2
    with as_owner():
        assert list(TenantRecord.objects.unscoped().values_list("name", flat=True)) == ["B1"]
