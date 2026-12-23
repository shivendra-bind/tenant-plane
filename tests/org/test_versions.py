"""The grants version: a dedicated per-tenant counter column on `AbstractTenant`.

`move_unit` bumps it in the same transaction as the move, then emits `unit_moved`. Phase 2 reads
the same column for its grants cache.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from django.core.exceptions import ObjectDoesNotExist
from django.db import transaction
from tests.nonowner import as_owner


@contextmanager
def _listening(signal: Any, handler: Any) -> Iterator[None]:
    signal.connect(handler, weak=False)
    try:
        yield
    finally:
        signal.disconnect(handler)


def _stored_settings(tenant: Any) -> dict[str, Any]:
    return type(tenant).objects.values_list("settings", flat=True).get(pk=tenant.pk)  # type: ignore[no-any-return]


# --- the counter ------------------------------------------------------------------------------


@pytest.mark.django_db
def test_grants_version_starts_at_zero_and_preserves_other_settings(tenants):
    from tenant_plane.org.services.versions import bump_grants_version, get_grants_version

    tenant_a, _ = tenants
    tenant_a.settings = {"host_key": {"keep": True}}
    tenant_a.save()

    assert get_grants_version(tenant_a) == 0
    assert bump_grants_version(tenant_a) == 1
    tenant_a.refresh_from_db()
    assert get_grants_version(tenant_a) == 1
    assert tenant_a.settings["host_key"] == {"keep": True}


@pytest.mark.django_db
def test_bump_counts_up_and_refreshes_the_instance_it_was_given(tenants):
    from tenant_plane.org.services.versions import bump_grants_version

    tenant_a, _ = tenants

    assert bump_grants_version(tenant_a) == 1
    assert tenant_a.grants_version == 1
    assert bump_grants_version(tenant_a) == 2
    assert tenant_a.grants_version == 2


@pytest.mark.django_db
def test_get_reads_the_database_not_the_instance(tenants):
    from tenant_plane.org.services.versions import bump_grants_version, get_grants_version

    stale, _ = tenants
    fresh = type(stale).objects.get(pk=stale.pk)

    bump_grants_version(fresh)

    assert stale.grants_version == 0
    assert get_grants_version(stale) == 1


@pytest.mark.django_db
def test_bump_leaves_settings_untouched(tenants):
    from tenant_plane.org.services.versions import bump_grants_version

    tenant_a, _ = tenants
    tenant_a.settings = {"tenant_plane": {"future_key": "x"}, "host": 1}
    tenant_a.save()

    bump_grants_version(tenant_a)

    assert _stored_settings(tenant_a) == {
        "tenant_plane": {"future_key": "x"},
        "host": 1,
    }


@pytest.mark.django_db(transaction=True)
def test_stale_tenant_full_save_does_not_reset_grants_version_or_resurrect_revoked_grant(
    tenants, units, memberships
):
    from django.core.cache.backends.locmem import LocMemCache
    from django.utils import timezone

    from tenant_plane.api import ResourceRef, context
    from tenant_plane.authz.backend import DefaultPolicyBackend
    from tenant_plane.authz.models import Permission, Role, RoleAssignment, ScopeType
    from tenant_plane.org.services.versions import get_grants_version

    tenant_a, _ = tenants
    unit_a, _ = units
    membership_a, _ = memberships
    stale = type(tenant_a).objects.get(pk=tenant_a.pk)
    fresh = type(tenant_a).objects.get(pk=tenant_a.pk)
    cache = LocMemCache("f1-stale-save", {})
    backend = DefaultPolicyBackend(cache_backend=cache)
    res = ResourceRef(
        type="doc", id="1", tenant_id=tenant_a.pk, unit_id=unit_a.pk, unit_path=unit_a.path
    )

    with context(fresh, membership_a) as ctx:
        perm, _ = Permission.objects.get_or_create(code="f1.doc.read")
        role = Role.objects.create(tenant=fresh, name="f1-reader")
        role.permissions.add(perm)
        assignment: Any = RoleAssignment.objects.create(
            membership=membership_a, role=role, scope_type=ScopeType.UNIT, unit=unit_a
        )
        assert backend.evaluate(ctx, "f1.doc.read", res).allowed is True

    version_before_revoke = get_grants_version(fresh)
    with context(fresh, membership_a):
        assignment.revoked_at = timezone.now()
        assignment.save(update_fields=["revoked_at"])
    version_after_revoke = get_grants_version(fresh)
    assert version_after_revoke > version_before_revoke

    # Mutate unrelated fields on the stale instance and call a full save() without update_fields.
    stale.name = "Renamed Tenant"
    stale.settings = {"host_flag": True}
    stale.save()

    assert get_grants_version(stale) == version_after_revoke
    stale.refresh_from_db()
    assert stale.name == "Renamed Tenant"
    assert stale.settings == {"host_flag": True}
    assert stale.grants_version == version_after_revoke

    with context(stale, membership_a) as ctx:
        assert backend.evaluate(ctx, "f1.doc.read", res).allowed is False


@pytest.mark.django_db
def test_a_rolled_back_transaction_leaves_the_version_unchanged(tenants):
    from tenant_plane.org.services.versions import bump_grants_version, get_grants_version

    tenant_a, _ = tenants

    with pytest.raises(RuntimeError), transaction.atomic():
        bump_grants_version(tenant_a)
        raise RuntimeError("abort")

    assert get_grants_version(tenant_a) == 0


@pytest.mark.django_db
def test_each_tenant_has_its_own_counter(tenants):
    from tenant_plane.org.services.versions import bump_grants_version, get_grants_version

    tenant_a, tenant_b = tenants

    bump_grants_version(tenant_a)
    bump_grants_version(tenant_a)

    assert get_grants_version(tenant_a) == 2
    assert get_grants_version(tenant_b) == 0


# --- moves drive the counter ------------------------------------------------------------------


@pytest.mark.django_db
def test_successful_move_increments_once_and_rejected_move_does_not(tenants):
    from tenant_plane.org.services.units import create_unit, move_unit
    from tenant_plane.org.services.versions import get_grants_version

    tenant_a, tenant_b = tenants
    root = create_unit(tenant=tenant_a, kind="department", name="Root")
    child = create_unit(tenant=tenant_a, parent=root, kind="team", name="Child")
    other = create_unit(tenant=tenant_b, kind="department", name="Other")

    assert get_grants_version(tenant_a) == 0
    move_unit(child, new_parent=None)
    assert get_grants_version(tenant_a) == 1

    # Under row-level security the foreign parent is invisible, so the lookup fails instead.
    with pytest.raises((ValueError, ObjectDoesNotExist)):
        move_unit(root, new_parent=other)
    assert get_grants_version(tenant_a) == 1

    move_unit(child, new_parent=root)
    assert get_grants_version(tenant_a) == 2

    with pytest.raises(ValueError):  # root is now child's ancestor: a cycle
        move_unit(root, new_parent=child)
    assert get_grants_version(tenant_a) == 2


@pytest.mark.django_db
def test_a_move_bumps_only_its_own_tenants_counter(tenants):
    from tenant_plane.org.services.units import create_unit, move_unit
    from tenant_plane.org.services.versions import get_grants_version

    tenant_a, tenant_b = tenants
    root = create_unit(tenant=tenant_a, kind="department", name="Root")
    child = create_unit(tenant=tenant_a, parent=root, kind="team", name="Child")

    move_unit(child, new_parent=None)

    assert get_grants_version(tenant_a) == 1
    assert get_grants_version(tenant_b) == 0


@pytest.mark.django_db
def test_unit_moved_signal_fires_only_for_successful_move(tenants):
    from tenant_plane.org.services.units import create_unit, move_unit
    from tenant_plane.org.signals import unit_moved

    tenant_a, _ = tenants
    root = create_unit(tenant=tenant_a, kind="department", name="Root")
    child = create_unit(tenant=tenant_a, parent=root, kind="team", name="Child")
    seen: list[dict[str, Any]] = []

    def record(sender: Any, **kwargs: Any) -> None:
        seen.append(kwargs)

    with _listening(unit_moved, record):
        with pytest.raises(ValueError):
            move_unit(root, new_parent=child)
        assert seen == []

        move_unit(child, new_parent=None)
        assert len(seen) == 1


@pytest.mark.django_db
def test_a_failing_receiver_rolls_back_the_move_and_the_version(tenants, assert_tree_consistent):
    """The signal is sent inside the transaction, so its receivers succeed or fail with the move."""
    from tenant_plane.org.services.units import create_unit, move_unit
    from tenant_plane.org.services.versions import get_grants_version
    from tenant_plane.org.signals import unit_moved

    tenant_a, _ = tenants
    root = create_unit(tenant=tenant_a, kind="department", name="Root")
    child = create_unit(tenant=tenant_a, parent=root, kind="team", name="Child")

    def explode(sender: Any, **kwargs: Any) -> None:
        raise RuntimeError("receiver failed")

    with _listening(unit_moved, explode), pytest.raises(RuntimeError, match="receiver failed"):
        move_unit(child, new_parent=None)

    with as_owner():
        child.refresh_from_db()
    assert child.parent_id == root.pk
    assert get_grants_version(tenant_a) == 0
    assert_tree_consistent(tenant_a)
