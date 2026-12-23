"""Architecture 5.1 invariants, checked against the database with raw SQL.

The ORM and services may reject these writes first. Going around them proves the database
itself enforces each invariant, so each test fails if its constraint is removed. Every test also
runs the matching same-tenant statement first, so a failure cannot be caused by a typo.
"""

from __future__ import annotations

from typing import Any

import pytest
from django.db import IntegrityError, connection, transaction

# Raw SQL across tenants, with no tenant context: only meaningful for a role that bypasses RLS.
pytestmark = pytest.mark.owner_only

UNITS = "tenant_plane_org_orgunit"
MEMBERSHIPS = "tenant_plane_org_membership"
POLICY = "tenant_plane_tenant_isolation"


def _execute(sql: str, params: list[Any] | None = None) -> None:
    with connection.cursor() as cursor:
        cursor.execute(sql, params)


def _fetch(sql: str, params: list[Any] | None = None) -> list[tuple[Any, ...]]:
    with connection.cursor() as cursor:
        cursor.execute(sql, params)
        rows: list[tuple[Any, ...]] = cursor.fetchall()
        return rows


def _rejected(sql: str, params: list[Any] | None = None) -> None:
    with pytest.raises(IntegrityError), transaction.atomic():
        _execute(sql, params)


# --- tenant ownership: composite foreign keys -------------------------------------------------


@pytest.mark.django_db
def test_database_rejects_a_parent_from_another_tenant(tenants, units):
    from tenant_plane.org.services.units import create_unit

    tenant_a, _ = tenants
    child = create_unit(tenant=tenant_a, kind="team", name="Child")
    sql = f"UPDATE {UNITS} SET parent_id = %s WHERE id = %s"

    _execute(sql, [units[0].pk, child.pk])  # control: a parent in the same tenant is accepted
    _rejected(sql, [units[1].pk, child.pk])


@pytest.mark.django_db
def test_database_rejects_a_membership_unit_from_another_tenant(tenants, units, memberships):
    from tenant_plane.org.services.units import create_unit

    tenant_a, _ = tenants
    same_tenant_unit = create_unit(tenant=tenant_a, kind="team", name="Other")
    sql = f"UPDATE {MEMBERSHIPS} SET unit_id = %s WHERE id = %s"

    _execute(sql, [same_tenant_unit.pk, memberships[0].pk])  # control
    _rejected(sql, [units[1].pk, memberships[0].pk])


@pytest.mark.django_db
def test_database_rejects_a_sponsor_from_another_tenant(
    tenants, users, units, memberships, make_membership
):
    tenant_a, _ = tenants
    guest = make_membership(user=users[1], tenant=tenant_a, unit=units[0], kind="guest")
    sql = f"UPDATE {MEMBERSHIPS} SET sponsor_id = %s WHERE id = %s"

    _execute(sql, [memberships[0].pk, guest.pk])  # control: sponsor in the same tenant
    _rejected(sql, [memberships[1].pk, guest.pk])


@pytest.mark.django_db
def test_database_rejects_changing_only_tenant_id_on_rows_that_reference_other_rows(
    tenants, units, memberships
):
    """Re-homing a row to another tenant must not leave it pointing at the old tenant's rows."""
    from tenant_plane.org.services.units import create_unit

    tenant_a, tenant_b = tenants
    child = create_unit(tenant=tenant_a, parent=units[0], kind="team", name="Child")

    _rejected(
        f"UPDATE {MEMBERSHIPS} SET tenant_id = %s WHERE id = %s",
        [tenant_b.pk, memberships[0].pk],
    )
    _rejected(f"UPDATE {UNITS} SET tenant_id = %s WHERE id = %s", [tenant_b.pk, child.pk])


# --- tree shape -------------------------------------------------------------------------------


@pytest.mark.django_db
def test_database_rejects_a_unit_that_is_its_own_parent(tenants, units):
    from tenant_plane.org.services.units import create_unit

    tenant_a, _ = tenants
    other = create_unit(tenant=tenant_a, kind="team", name="Other")
    unit = units[0]
    _execute(f"UPDATE {UNITS} SET parent_id = %s WHERE id = %s", [other.pk, unit.pk])  # control

    _rejected(f"UPDATE {UNITS} SET parent_id = id WHERE id = %s", [unit.pk])


# --- membership validity ----------------------------------------------------------------------


@pytest.mark.django_db
def test_database_rejects_an_empty_validity_range(memberships):
    _execute(
        f"UPDATE {MEMBERSHIPS} SET valid = tstzrange(NULL, NULL) WHERE id = %s",
        [memberships[0].pk],
    )  # control: unbounded is fine

    _rejected(
        f"UPDATE {MEMBERSHIPS} SET valid = 'empty'::tstzrange WHERE id = %s", [memberships[0].pk]
    )


@pytest.mark.django_db
def test_database_rejects_overlapping_duplicate_memberships(tenants, users, units, memberships):
    unit_id, user_id, tenant_id = units[0].pk, users[0].pk, tenants[0].pk
    insert = (
        f"INSERT INTO {MEMBERSHIPS} "
        "(user_id, tenant_id, unit_id, kind, status, valid, external_ref) "
        "VALUES (%s, %s, %s, %s, 'active', %s::tstzrange, '')"
    )
    window = "[2030-01-01,2030-02-01)"
    # memberships[0] already holds an unbounded 'member' membership for this user and unit.
    _execute(insert, [user_id, tenant_id, unit_id, "guest", window])  # control: another kind
    _rejected(insert, [user_id, tenant_id, unit_id, "member", window])


# --- column types and indexes -----------------------------------------------------------------


@pytest.mark.django_db
def test_path_is_an_ltree_and_validity_is_a_tstzrange():
    types = dict(
        _fetch(
            "SELECT table_name || '.' || column_name, udt_name FROM information_schema.columns "
            "WHERE (table_name, column_name) IN ((%s, 'path'), (%s, 'valid'))",
            [UNITS, MEMBERSHIPS],
        )
    )

    assert types[f"{UNITS}.path"] == "ltree"
    assert types[f"{MEMBERSHIPS}.valid"] == "tstzrange"


@pytest.mark.django_db
def test_unit_path_has_a_gist_index():
    definitions = [
        row[0] for row in _fetch("SELECT indexdef FROM pg_indexes WHERE tablename = %s", [UNITS])
    ]

    assert any("USING gist" in d and "path" in d for d in definitions), definitions


# --- row-level security is part of the migration ----------------------------------------------


@pytest.mark.django_db
@pytest.mark.parametrize("table", [UNITS, MEMBERSHIPS])
def test_org_tables_have_forced_rls_and_the_tenant_policy(table):
    row = _fetch(
        "SELECT c.relrowsecurity, c.relforcerowsecurity, "
        "(SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid AND p.polname = %s) "
        "FROM pg_class c WHERE c.oid = to_regclass(%s)",
        [POLICY, table],
    )

    assert row == [(True, True, 1)]
