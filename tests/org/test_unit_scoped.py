"""UnitScopedModel: tenant-scoped, with a unit FK, and a manager that filters by tenant only.

These tests use `tests.project.models.UnitRecord`, a `UnitScopedModel` subclass that must be
added to the test project (with a migration) together with the implementation.
"""

from __future__ import annotations

import pytest
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction

from tenant_plane.api import NoContextError, TenantMismatchError, context


@pytest.fixture
def records(tenants, units):
    """One record in each tenant, plus a second unit and record in tenant A."""
    from tests.project.models import UnitRecord

    from tenant_plane.org.services.units import create_unit

    tenant_a, tenant_b = tenants
    second_unit = create_unit(tenant=tenant_a, kind="team", name="Second")
    with context(tenant_a):
        in_first = UnitRecord.objects.create(name="A-first", unit=units[0])
        in_second = UnitRecord.objects.create(name="A-second", unit=second_unit)
    with context(tenant_b):
        in_b = UnitRecord.objects.create(name="B", unit=units[1])
    return in_first, in_second, in_b


@pytest.mark.django_db
def test_every_entry_point_requires_a_context(records):
    from tests.project.models import UnitRecord

    with pytest.raises(NoContextError):
        UnitRecord.objects.count()
    with pytest.raises(NoContextError):
        UnitRecord.objects.filter(name="A-first")


@pytest.mark.django_db
def test_manager_filters_by_tenant(tenants, records):
    from tests.project.models import UnitRecord

    tenant_a, tenant_b = tenants
    in_first, in_second, in_b = records

    with context(tenant_a):
        assert set(UnitRecord.objects.values_list("pk", flat=True)) == {in_first.pk, in_second.pk}
        assert not UnitRecord.objects.filter(pk=in_b.pk).exists()
    with context(tenant_b):
        assert list(UnitRecord.objects.values_list("pk", flat=True)) == [in_b.pk]


@pytest.mark.django_db
def test_manager_does_not_filter_by_unit(tenants, records):
    """Unit scoping is authz's job. The manager's contract is the tenant boundary only."""
    from tests.project.models import UnitRecord

    tenant_a, _ = tenants
    in_first, *_ = records

    with context(tenant_a):
        assert UnitRecord.objects.filter(unit=in_first.unit).count() == 1
        assert UnitRecord.objects.count() == 2


@pytest.mark.owner_only
@pytest.mark.django_db
def test_unscoped_reads_span_tenants_without_a_context(records):
    from tests.project.models import UnitRecord

    assert UnitRecord.objects.unscoped().count() == 3


@pytest.mark.owner_only
@pytest.mark.django_db
def test_cross_tenant_writes_are_rejected(tenants, units, records):
    from tests.project.models import UnitRecord

    tenant_a, tenant_b = tenants
    in_first, _, _ = records

    with context(tenant_b):
        with pytest.raises(TenantMismatchError):
            UnitRecord(name="cross", tenant=tenant_a, unit=units[0]).save()
        with pytest.raises(TenantMismatchError):
            UnitRecord.objects.bulk_create(
                [UnitRecord(name="cross", tenant=tenant_a, unit=units[0])]
            )
        with pytest.raises(TenantMismatchError):
            UnitRecord(pk=in_first.pk, name="hijack", tenant=tenant_b, unit=units[1]).save()
        assert UnitRecord.objects.update(name="mine") == 1

    in_first.refresh_from_db()
    assert in_first.name == "A-first"


@pytest.mark.django_db
def test_a_unit_from_another_tenant_is_rejected(tenants, units):
    """A record in tenant B must not be able to claim a unit that belongs to tenant A.

    This goes beyond the written Phase 1b plan (which only gives UnitScopedModel a tenant-only
    manager), but without it a host could attach resources to a foreign unit, and scope reaches
    resources through their unit.
    """
    from tests.project.models import UnitRecord

    _, tenant_b = tenants

    with (
        context(tenant_b),
        pytest.raises((IntegrityError, ValidationError, ValueError)),
        transaction.atomic(),
    ):
        UnitRecord.objects.create(name="foreign unit", unit=units[0])
