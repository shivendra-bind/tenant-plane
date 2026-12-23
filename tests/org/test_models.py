"""OrgUnit tree and Membership invariants (architecture 5.1), exercised through the ORM.

The same invariants are checked against raw SQL in `test_org_db_invariants.py`, so removing a
database constraint fails a test even if a model-level check still catches the ORM path.
"""

from __future__ import annotations

from typing import Any

import pytest
from django.apps import apps
from django.core.exceptions import ObjectDoesNotExist, ValidationError
from django.db import IntegrityError, transaction
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange
from tests.nonowner import as_owner
from tests.org.helpers import ALWAYS, fixed

from tenant_plane.api import context

# Either layer may reject first (service, model validation, or the database).
REJECTED = (IntegrityError, ValidationError, ValueError)


def _models() -> tuple[Any, Any]:
    return (
        apps.get_model("tenant_plane_org", "OrgUnit"),
        apps.get_model("tenant_plane_org", "Membership"),
    )


# --- unit creation and path derivation --------------------------------------------------------


@pytest.mark.django_db
def test_create_unit_derives_root_and_descendant_paths(tenants):
    from tenant_plane.org.services.units import create_unit

    tenant_a, _ = tenants
    root = create_unit(tenant=tenant_a, kind="department", name="A")
    child = create_unit(tenant=tenant_a, parent=root, kind="team", name="A1")
    grandchild = create_unit(tenant=tenant_a, parent=child, kind="team", name="A1a")

    assert str(root.path) == f"u{root.pk}"
    assert str(child.path) == f"u{root.pk}.u{child.pk}"
    assert str(grandchild.path) == f"{child.path}.u{grandchild.pk}"
    with as_owner():
        root.refresh_from_db()
    assert str(root.path) == f"u{root.pk}", "the derived path must be persisted, not just set"


@pytest.mark.django_db
def test_create_unit_defaults(tenants):
    from tenant_plane.org.services.units import create_unit

    unit = create_unit(tenant=tenants[0], kind="department", name="A")
    with as_owner():
        unit.refresh_from_db()

    assert unit.parent_id is None
    assert unit.attrs == {}
    assert unit.valid is None, "OrgUnit validity is optional and not enforced in 1b"


@pytest.mark.django_db
def test_create_unit_rejects_path_input(tenants):
    from tenant_plane.org.services.units import create_unit

    with pytest.raises((TypeError, ValidationError, ValueError)):
        create_unit(tenant=tenants[0], kind="department", name="A", path="tenant_a")


@pytest.mark.django_db
def test_manager_create_rejects_path_input(tenants):
    unit_model, _ = _models()
    tenant_a, _ = tenants

    with context(tenant_a), pytest.raises((TypeError, ValidationError, ValueError)):
        unit_model.objects.create(tenant=tenant_a, kind="department", name="A", path="forged")


@pytest.mark.django_db
def test_cross_tenant_parent_is_rejected_on_create(tenants):
    from tenant_plane.org.services.units import create_unit

    tenant_a, tenant_b = tenants
    root_a = create_unit(tenant=tenant_a, kind="department", name="A")

    with pytest.raises(REJECTED), transaction.atomic():
        create_unit(tenant=tenant_b, parent=root_a, kind="team", name="wrong tenant")

    unit_model, _ = _models()
    assert not unit_model.objects.unscoped().filter(tenant=tenant_b).exists()


# --- moves ------------------------------------------------------------------------------------


@pytest.mark.django_db
def test_move_unit_rewrites_the_whole_subtree_and_nothing_else(tenants, assert_tree_consistent):
    from tenant_plane.org.services.units import create_unit, move_unit

    tenant_a, _ = tenants
    old_root = create_unit(tenant=tenant_a, kind="department", name="Old")
    new_root = create_unit(tenant=tenant_a, kind="department", name="New")
    child = create_unit(tenant=tenant_a, parent=old_root, kind="team", name="Child")
    grandchild = create_unit(tenant=tenant_a, parent=child, kind="team", name="Grandchild")
    sibling = create_unit(tenant=tenant_a, parent=old_root, kind="team", name="Sibling")

    move_unit(child, new_parent=new_root)

    for unit in (old_root, new_root, child, grandchild, sibling):
        with as_owner():
            unit.refresh_from_db()
    assert child.parent_id == new_root.pk
    assert str(child.path) == f"{new_root.path}.u{child.pk}"
    assert str(grandchild.path) == f"{new_root.path}.u{child.pk}.u{grandchild.pk}"
    assert str(sibling.path) == f"{old_root.path}.u{sibling.pk}", "siblings must not move"
    assert str(old_root.path) == f"u{old_root.pk}"
    assert str(new_root.path) == f"u{new_root.pk}"
    assert_tree_consistent(tenant_a)


@pytest.mark.django_db
def test_move_unit_to_root(tenants, assert_tree_consistent):
    from tenant_plane.org.services.units import create_unit, move_unit

    tenant_a, _ = tenants
    root = create_unit(tenant=tenant_a, kind="department", name="Root")
    child = create_unit(tenant=tenant_a, parent=root, kind="team", name="Child")
    grandchild = create_unit(tenant=tenant_a, parent=child, kind="team", name="Grandchild")

    move_unit(child, new_parent=None)

    with as_owner():
        child.refresh_from_db()
        grandchild.refresh_from_db()
    assert child.parent_id is None
    assert str(child.path) == f"u{child.pk}"
    assert str(grandchild.path) == f"u{child.pk}.u{grandchild.pk}"
    assert_tree_consistent(tenant_a)


@pytest.mark.django_db
def test_move_deep_subtree(tenants, assert_tree_consistent):
    from tenant_plane.org.services.units import create_unit, move_unit

    tenant_a, _ = tenants
    old_root = create_unit(tenant=tenant_a, kind="department", name="Old")
    new_root = create_unit(tenant=tenant_a, kind="department", name="New")
    chain = [create_unit(tenant=tenant_a, parent=old_root, kind="team", name="n0")]
    for depth in range(1, 8):
        chain.append(create_unit(tenant=tenant_a, parent=chain[-1], kind="team", name=f"n{depth}"))
    branch = create_unit(tenant=tenant_a, parent=chain[3], kind="team", name="branch")

    move_unit(chain[0], new_parent=new_root)

    deepest = chain[-1]
    with as_owner():
        deepest.refresh_from_db()
        branch.refresh_from_db()
    labels = ".".join(f"u{unit.pk}" for unit in chain)
    assert str(deepest.path) == f"{new_root.path}.{labels}"
    assert str(branch.path) == (
        f"{new_root.path}." + ".".join(f"u{unit.pk}" for unit in chain[:4]) + f".u{branch.pk}"
    )
    assert_tree_consistent(tenant_a)


@pytest.mark.django_db
@pytest.mark.parametrize("target", ["self", "child", "grandchild"])
def test_move_rejects_a_parent_inside_the_moved_subtree(target, tenants, assert_tree_consistent):
    from tenant_plane.org.services.units import create_unit, move_unit

    tenant_a, _ = tenants
    root = create_unit(tenant=tenant_a, kind="department", name="Root")
    child = create_unit(tenant=tenant_a, parent=root, kind="team", name="Child")
    grandchild = create_unit(tenant=tenant_a, parent=child, kind="team", name="Grandchild")
    new_parent = {"self": root, "child": child, "grandchild": grandchild}[target]

    with pytest.raises(ValueError):
        move_unit(root, new_parent=new_parent)

    for unit in (root, child, grandchild):
        with as_owner():
            unit.refresh_from_db()
    assert root.parent_id is None
    assert str(root.path) == f"u{root.pk}"
    assert_tree_consistent(tenant_a)


@pytest.mark.django_db
def test_move_rejects_a_parent_from_another_tenant(tenants, units, assert_tree_consistent):
    from tenant_plane.org.services.units import create_unit, move_unit

    tenant_a, _ = tenants
    child = create_unit(tenant=tenant_a, parent=units[0], kind="team", name="Child")

    # Under row-level security the foreign parent is invisible, so the lookup fails instead.
    with pytest.raises((ValueError, ObjectDoesNotExist)):
        move_unit(child, new_parent=units[1])

    with as_owner():
        child.refresh_from_db()
    assert child.parent_id == units[0].pk
    assert_tree_consistent(tenant_a)


# --- membership defaults and validity semantics -----------------------------------------------


@pytest.mark.django_db
def test_membership_defaults_to_unbounded_validity(tenants, users, units, make_membership):
    membership = make_membership(user=users[0], tenant=tenants[0], unit=units[0])
    with as_owner():
        membership.refresh_from_db()

    assert membership.valid.lower is None
    assert membership.valid.upper is None
    assert membership.valid_from is None
    assert membership.valid_to is None
    assert membership.sponsor_id is None
    assert membership.created_by_id is None


@pytest.mark.django_db
def test_validity_is_half_open_so_valid_to_is_exclusive(tenants, users, units, make_membership):
    _, membership_model = _models()
    tenant_a, _ = tenants
    window = fixed(0, 30)
    membership = make_membership(user=users[0], tenant=tenant_a, unit=units[0], valid=window)
    with as_owner():
        membership.refresh_from_db()

    assert membership.valid.bounds == "[)"
    assert membership.valid_from == window.lower
    assert membership.valid_to == window.upper
    with context(tenant_a):
        covering = membership_model.objects.filter
        assert covering(valid__contains=window.lower).exists(), "valid_from is inclusive"
        assert not covering(valid__contains=window.upper).exists(), "valid_to is exclusive"


# --- overlap exclusion ------------------------------------------------------------------------

OVERLAPPING = {
    "partial overlap": (fixed(0, 30), fixed(10, 40)),
    "contained": (fixed(0, 30), fixed(5, 10)),
    "identical": (fixed(0, 30), fixed(0, 30)),
    "unbounded then bounded": (ALWAYS, fixed(5, 10)),
    "bounded then unbounded": (fixed(5, 10), ALWAYS),
    "unbounded twice": (ALWAYS, ALWAYS),
    "open ended and later": (fixed(0, None), fixed(100, 200)),
}


@pytest.mark.django_db
@pytest.mark.parametrize("first, second", OVERLAPPING.values(), ids=OVERLAPPING)
def test_overlapping_duplicate_membership_is_rejected(
    first, second, tenants, users, units, make_membership
):
    tenant_a, _ = tenants
    make_membership(user=users[0], tenant=tenant_a, unit=units[0], valid=first)

    with pytest.raises(REJECTED), transaction.atomic():
        make_membership(user=users[0], tenant=tenant_a, unit=units[0], valid=second)


DISJOINT = {
    "adjacent: upper bound is exclusive": (fixed(0, 30), fixed(30, 60)),
    "adjacent, reversed": (fixed(30, 60), fixed(0, 30)),
    "gap": (fixed(0, 10), fixed(20, 30)),
    "bounded before open ended": (fixed(None, 0), fixed(0, None)),
}


@pytest.mark.django_db
@pytest.mark.parametrize("first, second", DISJOINT.values(), ids=DISJOINT)
def test_non_overlapping_memberships_of_the_same_kind_are_allowed(
    first, second, tenants, users, units, make_membership
):
    tenant_a, _ = tenants
    make_membership(user=users[0], tenant=tenant_a, unit=units[0], valid=first)

    second_membership = make_membership(user=users[0], tenant=tenant_a, unit=units[0], valid=second)

    assert second_membership.pk is not None


@pytest.mark.django_db
def test_exclusion_is_scoped_to_user_kind_and_unit(tenants, users, units, make_membership):
    from tenant_plane.org.services.units import create_unit

    tenant_a, _ = tenants
    other_unit = create_unit(tenant=tenant_a, kind="team", name="Other")
    make_membership(user=users[0], tenant=tenant_a, unit=units[0], valid=ALWAYS)

    different_kind = make_membership(
        user=users[0], tenant=tenant_a, unit=units[0], kind="guest", valid=ALWAYS
    )
    different_unit = make_membership(user=users[0], tenant=tenant_a, unit=other_unit, valid=ALWAYS)
    different_user = make_membership(user=users[1], tenant=tenant_a, unit=units[0], valid=ALWAYS)

    assert None not in (different_kind.pk, different_unit.pk, different_user.pk)


EMPTY = {
    "explicit empty": DateTimeTZRange(empty=True),
    "equal bounds normalise to empty": fixed(5, 5),
}


@pytest.mark.django_db
@pytest.mark.parametrize("valid", EMPTY.values(), ids=EMPTY)
def test_empty_validity_is_rejected(valid, tenants, users, units, make_membership):
    with pytest.raises(REJECTED), transaction.atomic():
        make_membership(user=users[0], tenant=tenants[0], unit=units[0], valid=valid)


# --- tenant ownership of unit and sponsor -----------------------------------------------------


@pytest.mark.django_db
def test_membership_unit_must_belong_to_the_membership_tenant(tenants, users, units):
    _, membership_model = _models()
    tenant_a, _ = tenants

    with context(tenant_a), pytest.raises(REJECTED), transaction.atomic():
        membership_model.objects.create(
            user=users[0], tenant=tenant_a, unit=units[1], kind="member", status="active"
        )


@pytest.mark.django_db
def test_sponsor_must_belong_to_the_same_tenant(tenants, users, units, memberships):
    _, membership_model = _models()
    tenant_a, _ = tenants
    other_tenants_sponsor = memberships[1]

    with context(tenant_a), pytest.raises(REJECTED), transaction.atomic():
        membership_model.objects.create(
            user=users[0],
            tenant=tenant_a,
            unit=units[0],
            kind="guest",
            status="active",
            sponsor=other_tenants_sponsor,
        )


@pytest.mark.django_db
def test_sponsor_in_the_same_tenant_is_allowed(tenants, users, units, memberships, make_membership):
    tenant_a, _ = tenants

    guest = make_membership(
        user=users[1], tenant=tenant_a, unit=units[0], kind="guest", sponsor=memberships[0]
    )

    with as_owner():
        guest.refresh_from_db()
    assert guest.sponsor_id == memberships[0].pk
