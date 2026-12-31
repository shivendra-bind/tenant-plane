"""Invariants of ABAC checks, lists, field rules and delegation, tested as a caller sees them.

Complements ``test_abac_security_hardening.py``. Numbers refer to the review findings.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from typing import Any
from uuid import UUID

import pytest
from django.contrib.sessions.models import Session
from django.core.exceptions import ValidationError
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange
from tests.project.models import AbacRecord, UnitRecord

from tenant_plane.api import (
    AuthorizationError,
    DelegationGovernanceError,
    GrantGovernanceError,
    OrgUnit,
    Permission,
    PermissionSpec,
    PolicyBuilder,
    ResourceRef,
    ResourceSpec,
    Role,
    RoleAssignment,
    ScopeType,
    canonicalize_condition,
    check,
    context,
    grant_role,
    invite,
    pick_permitted_fields,
    prepare_create,
    prepare_update,
    registry,
    revoke_assignment,
    scope_queryset,
    validate_condition,
)
from tenant_plane.audit.models import ChangeLog
from tenant_plane.authz.backend import DefaultPolicyBackend
from tenant_plane.authz.conditions import MAX_CONDITION_DEPTH, ConditionError
from tenant_plane.authz.evaluator import resolve_resource_spec
from tenant_plane.authz.models import Group
from tenant_plane.authz.services.grants import ASSIGN_PERMISSION, REVOKE_PERMISSION
from tenant_plane.authz.services.groups import (
    GROUP_MANAGE_PERMISSION,
    add_group_member,
    remove_group_member,
)
from tenant_plane.delegation.services.invitations import INVITE_PERMISSION
from tenant_plane.org.models import Membership
from tenant_plane.org.services.versions import bump_grants_version

pytestmark = pytest.mark.django_db

CODE = "review.record.use"
UUID_A = UUID("11111111-1111-1111-1111-111111111111")
UUID_B = UUID("22222222-2222-2222-2222-222222222222")
SATURDAY = datetime(2026, 6, 6, 12, 0, tzinfo=UTC)
MONDAY = datetime(2026, 6, 8, 12, 0, tzinfo=UTC)


def _perm(code: str) -> Permission:
    return Permission.objects.get_or_create(code=code, defaults={"delegable": True})[0]


def _role(tenant: Any, name: str, *codes: str, rules: PolicyBuilder | None = None) -> Role:
    """A tenant-wide role that may delegate everything it holds."""
    perms = [_perm(code) for code in codes]
    role = Role.objects.create(
        tenant=tenant,
        name=name,
        tenant_wide=True,
        policy_rules=[r.to_dict() for r in rules.rules] if rules is not None else [],
    )
    role.permissions.add(*perms)
    role.max_delegable.add(*perms)
    return role


def _assign(tenant: Any, membership: Any, role: Role, **kwargs: Any) -> Any:
    with context(tenant):
        assignment = RoleAssignment.objects.create(
            tenant=tenant,
            membership=membership,
            role=role,
            **{"scope_type": ScopeType.TENANT, **kwargs},
        )
        bump_grants_version(tenant)
    return assignment


def _assert_visible(tenant: Any, membership: Any, expected: list[Any]) -> None:
    """``check()`` per row and ``scope_queryset()`` must both allow exactly ``expected``."""
    with context(tenant, membership) as ctx:
        rows = list(AbacRecord.objects.order_by("pk"))
        checked = [row for row in rows if check(ctx, CODE, row).allowed]
        listed = list(scope_queryset(ctx, CODE, AbacRecord.objects.order_by("pk")))
    assert checked == expected
    assert listed == expected


# --- 3: operands are coerced to the column type ------------------------------------------------


@pytest.mark.parametrize(
    ("field", "matching", "other", "condition"),
    [
        (
            "due_on",
            date(2000, 1, 1),
            date(2999, 1, 1),
            {"due_on": {"$lt": {"$ref": "env.date_iso"}}},
        ),
        (
            "starts_at",
            datetime(2026, 1, 1, tzinfo=UTC),
            datetime(2026, 3, 1, tzinfo=UTC),
            {"starts_at": {"$lt": "2026-02-01T00:00:00Z"}},
        ),
        ("external_id", UUID_A, UUID_B, {"external_id": str(UUID_A)}),
        ("external_id", UUID_A, UUID_B, {"external_id": {"$in": [str(UUID_A)]}}),
    ],
    ids=["date-vs-env", "datetime", "uuid-eq", "uuid-in"],
)
@pytest.mark.parametrize("effect", ["allow", "deny"])
def test_typed_column_rules_agree_between_check_and_list(
    tenants, memberships, effect, field, matching, other, condition
):
    tenant, membership = tenants[0], memberships[0]
    rules = PolicyBuilder()
    if effect == "allow":
        rules.allow(CODE, condition=condition)
    else:
        rules.allow(CODE).deny(CODE, condition=condition)
    _assign(tenant, membership, _role(tenant, "typed", CODE, rules=rules))
    with context(tenant):
        hit = AbacRecord.objects.create(**{field: matching})
        miss = AbacRecord.objects.create(**{field: other})
        null = AbacRecord.objects.create()

    _assert_visible(tenant, membership, [hit] if effect == "allow" else [miss, null])


def test_deny_rule_with_incomparable_operand_fails_closed(tenants, memberships):
    tenant, membership = tenants[0], memberships[0]
    rules = PolicyBuilder().allow(CODE).deny(CODE, condition={"due_on": {"$lt": "not-a-date"}})
    _assign(tenant, membership, _role(tenant, "incomparable", CODE, rules=rules))
    with context(tenant):
        record = AbacRecord.objects.create(due_on=date(2026, 1, 1))

    with context(tenant, membership) as ctx:
        assert check(ctx, CODE, record).allowed is False


# --- 4: a missing subject attribute never grants access ----------------------------------------


@pytest.mark.parametrize(
    "operand",
    [
        {"$ref": "subject.unit_attr.region"},
        {"$in": [{"$ref": "subject.unit_attr.region"}]},
        {"$ne": {"$ref": "subject.unit_attr.region"}},
    ],
    ids=["eq", "in", "ne"],
)
def test_allow_rule_with_missing_subject_attribute_matches_nothing(tenants, memberships, operand):
    tenant, membership = tenants[0], memberships[0]
    _assign(tenant, membership, _role(tenant, "ref", CODE), conditions={"region": operand})
    with context(tenant):
        AbacRecord.objects.create(region=None)
        AbacRecord.objects.create(region="eu")

    _assert_visible(tenant, membership, [])


# --- 5: every spelling of a foreign key obeys the same field rule ------------------------------


@pytest.mark.parametrize("denied", ["unit", "unit_id"])
@pytest.mark.parametrize("sent", ["unit", "unit_id"])
def test_field_deny_covers_both_foreign_key_names(tenants, units, memberships, denied, sent):
    tenant, membership, unit = tenants[0], memberships[0], units[0]
    rules = PolicyBuilder().allow(CODE).deny(CODE, fields=(denied,))
    _assign(tenant, membership, _role(tenant, "alias", CODE, rules=rules))
    with context(tenant):
        destination = OrgUnit.objects.create(tenant=tenant, name="Destination")
        record = UnitRecord.objects.create(unit=unit, name="r")

    value = destination if sent == "unit" else destination.pk
    with context(tenant, membership) as ctx:
        data = {"name": "new", sent: value}
        assert pick_permitted_fields(ctx, CODE, data, resource=record) == {"name": "new"}
        assert prepare_update(ctx, CODE, record, data) == {"name": "new"}


# --- 7: predicates and permission-level conditions apply when conferring authority -------------


def test_grant_role_enforces_permission_level_condition(tenants, memberships, users):
    tenant, membership = tenants[0], memberships[0]
    registry.register(
        namespace="review",
        permissions=[PermissionSpec(CODE)],
        conditions={CODE: {"env.is_weekend": False}},
    )
    _assign(tenant, membership, _role(tenant, "granter", ASSIGN_PERMISSION, CODE))
    target = _role(tenant, "target", CODE)
    with context(tenant):
        recipient = Membership.objects.create(tenant=tenant, user=users[1], unit=membership.unit)

    with context(tenant, membership) as ctx:
        args: dict[str, Any] = {
            "role": target,
            "scope_type": ScopeType.TENANT,
            "subject_membership": recipient,
        }
        with pytest.raises(GrantGovernanceError, match="does not hold permission"):
            grant_role(ctx, **args, clock=lambda: SATURDAY)
        assert grant_role(ctx, **args, clock=lambda: MONDAY).pk is not None


def test_revoke_assignment_enforces_predicate(tenants, memberships, users, monkeypatch):
    tenant, membership = tenants[0], memberships[0]
    _assign(tenant, membership, _role(tenant, "revoker", REVOKE_PERMISSION))
    with context(tenant):
        recipient = Membership.objects.create(tenant=tenant, user=users[1], unit=membership.unit)
    assignment = _assign(tenant, recipient, _role(tenant, "held", CODE))
    allowed = {"value": False}
    monkeypatch.setitem(
        registry._predicates,
        REVOKE_PERMISSION,
        ("tenant_plane", lambda ctx, resource: allowed["value"]),
    )

    with context(tenant, membership) as ctx:
        with pytest.raises(GrantGovernanceError, match="lacks revoke permission"):
            revoke_assignment(ctx, assignment)
        allowed["value"] = True
        assert revoke_assignment(ctx, assignment).revoked_at is not None


def test_invite_enforces_predicate_on_conferred_permission(tenants, units, memberships, users):
    tenant, membership, unit = tenants[0], memberships[0], units[0]
    allowed = {"value": False}
    registry.register(
        namespace="review",
        permissions=[PermissionSpec(CODE)],
        predicates={CODE: lambda ctx, resource: allowed["value"]},
    )
    _assign(tenant, membership, _role(tenant, "inviter", INVITE_PERMISSION, CODE))
    guest_role = _role(tenant, "guest", CODE)
    now = datetime.now(UTC)
    with context(tenant):
        home_unit = OrgUnit.objects.create(tenant=tenant, name="Home")
        guest = Membership.objects.create(tenant=tenant, user=users[1], unit=home_unit)

    with context(tenant, membership) as ctx:
        args: dict[str, Any] = {
            "home_membership": guest,
            "host_unit": unit,
            "role": guest_role,
            "scope_type": ScopeType.UNIT,
            "valid": DateTimeTZRange(now, now + timedelta(days=5)),
        }
        with pytest.raises(DelegationGovernanceError, match="does not hold permission"):
            invite(ctx, **args)
        allowed["value"] = True
        assert invite(ctx, **args).pk is not None


# --- 9: only grants that could authorize the action extend its end date ------------------------


@pytest.mark.parametrize("meta_permission", [ASSIGN_PERMISSION, INVITE_PERMISSION])
@pytest.mark.parametrize("restriction", ["conditions", "allowed_fields", "policy_rules"])
def test_restricted_meta_grant_does_not_extend_authority(
    tenants, units, memberships, users, meta_permission, restriction
):
    tenant, membership, unit = tenants[0], memberships[0], units[0]
    end = SATURDAY + timedelta(days=1)
    _assign(
        tenant,
        membership,
        _role(tenant, "short", meta_permission),
        valid=DateTimeTZRange(SATURDAY - timedelta(days=1), end),
    )
    # Open-ended, and active right now, but too restricted to authorize the action by itself.
    condition = {"env.is_weekend": True}
    rules = (
        PolicyBuilder().allow(meta_permission, condition=condition)
        if restriction == "policy_rules"
        else None
    )
    options: dict[str, dict[str, Any]] = {
        "conditions": {"conditions": condition},
        "allowed_fields": {"allowed_fields": ["name"]},
        "policy_rules": {},
    }
    extra = options[restriction]
    _assign(tenant, membership, _role(tenant, "open", meta_permission, rules=rules), **extra)
    _assign(tenant, membership, _role(tenant, "holder", CODE))
    target = _role(tenant, "target", CODE)
    with context(tenant):
        home_unit = OrgUnit.objects.create(tenant=tenant, name="Home")
        recipient = Membership.objects.create(tenant=tenant, user=users[1], unit=home_unit)

    requested = DateTimeTZRange(SATURDAY, SATURDAY + timedelta(days=30))
    with context(tenant, membership) as ctx:
        created: Any
        if meta_permission == ASSIGN_PERMISSION:
            created = grant_role(
                ctx,
                role=target,
                scope_type=ScopeType.UNIT,
                unit=unit,
                subject_membership=recipient,
                valid=requested,
                clock=lambda: SATURDAY,
            )
        else:
            created = invite(
                ctx,
                home_membership=recipient,
                host_unit=unit,
                role=target,
                scope_type=ScopeType.UNIT,
                valid=requested,
                clock=lambda: SATURDAY,
            )
    assert created.valid.upper == end


# --- 10: one invalid stored rule must not break the member's other access ----------------------

INVALID_CONDITIONS = [
    pytest.param({"note": {"reason": "temp"}}, id="legacy-free-form"),
    pytest.param({"name": {"$ref": "subject.removed_key"}}, id="removed-subject-attr"),
]


@pytest.mark.parametrize("invalid", INVALID_CONDITIONS)
@pytest.mark.parametrize("via_group", [False, True])
def test_invalid_stored_conditions_only_disable_that_assignment(
    tenants, units, memberships, invalid, via_group
):
    tenant, membership, unit = tenants[0], memberships[0], units[0]
    role = _role(tenant, "reader", CODE)
    subject: dict[str, Any] = {}
    if via_group:
        with context(tenant):
            group: Any = Group.objects.create(tenant=tenant, name="g")
            group.memberships.add(membership)
        subject = {"group": group}
    bad = _assign(tenant, None if via_group else membership, role, **subject)
    _assign(tenant, membership, role, scope_type=ScopeType.UNIT, unit=unit)
    with context(tenant):
        RoleAssignment.objects.filter(pk=bad.pk).update(conditions=invalid)
        bump_grants_version(tenant)
        other = OrgUnit.objects.create(tenant=tenant, name="Other")
        mine = UnitRecord.objects.create(unit=unit, name="mine")
        theirs = UnitRecord.objects.create(unit=other, name="theirs")

    with context(tenant, membership) as ctx:
        assert check(ctx, CODE, mine).allowed is True
        assert check(ctx, CODE, theirs).allowed is False
        assert list(scope_queryset(ctx, CODE, UnitRecord.objects.all())) == [mine]


def test_invalid_stored_role_rules_grant_nothing_and_do_not_raise(tenants, memberships):
    tenant, membership = tenants[0], memberships[0]
    role = _role(tenant, "broken", CODE)
    _assign(tenant, membership, role)
    Role.objects.filter(pk=role.pk).update(
        policy_rules=[
            {"permission": CODE, "effect": "allow"},
            {
                "permission": CODE,
                "effect": "deny",
                "condition": {"region": {"$ref": "subject.removed_key"}},
            },
        ]
    )
    with context(tenant):
        bump_grants_version(tenant)
        AbacRecord.objects.create(region="eu")

    _assert_visible(tenant, membership, [])


@pytest.mark.parametrize("invalid", INVALID_CONDITIONS)
def test_assignment_with_invalid_conditions_can_be_revoked(tenants, memberships, users, invalid):
    tenant, membership = tenants[0], memberships[0]
    _assign(tenant, membership, _role(tenant, "revoker", REVOKE_PERMISSION))
    with context(tenant):
        recipient = Membership.objects.create(tenant=tenant, user=users[1], unit=membership.unit)
    bad = _assign(tenant, recipient, _role(tenant, "held", CODE))
    with context(tenant):
        RoleAssignment.objects.filter(pk=bad.pk).update(conditions=invalid)

    with context(tenant, membership) as ctx:
        assert revoke_assignment(ctx, bad).revoked_at is not None


# --- 12: whatever validation accepts must still be valid once canonicalized --------------------


@pytest.mark.parametrize("keys", [1, 2, 3])
@pytest.mark.parametrize("nesting", range(MAX_CONDITION_DEPTH + 1))
def test_accepted_conditions_stay_valid_after_canonicalizing(keys, nesting):
    condition: dict[str, Any] = {f"f{i}": i for i in range(keys)}
    for _ in range(nesting):
        condition = {"not": condition}
    try:
        canonical = canonicalize_condition(condition)
    except ConditionError:
        return  # Rejected up front, so it can never be stored.
    validate_condition(canonical)


# --- 14: an unconditional PolicyBuilder allow is full authority --------------------------------


def test_builder_role_with_unconditional_meta_permission_can_grant(tenants, memberships, users):
    tenant, membership = tenants[0], memberships[0]
    rules = PolicyBuilder().allow(ASSIGN_PERMISSION).allow(CODE)
    _assign(tenant, membership, _role(tenant, "admin", ASSIGN_PERMISSION, CODE, rules=rules))
    narrower = _role(
        tenant, "narrower", CODE, rules=PolicyBuilder().allow(CODE, fields=("region",))
    )
    with context(tenant):
        recipient = Membership.objects.create(tenant=tenant, user=users[1], unit=membership.unit)

    with context(tenant, membership) as ctx:
        for target in (_role(tenant, "plain", CODE), narrower):
            assignment = grant_role(
                ctx, role=target, scope_type=ScopeType.TENANT, subject_membership=recipient
            )
            assert assignment.pk is not None


# --- 18: a ``unit`` column that is not an OrgUnit is an ordinary field -------------------------


def test_services_accept_a_unit_column_that_is_not_an_org_unit(tenants, memberships):
    tenant, membership = tenants[0], memberships[0]
    _assign(tenant, membership, _role(tenant, "writer", CODE))

    with context(tenant, membership) as ctx:
        record = prepare_create(ctx, CODE, AbacRecord, {"unit": "g", "region": "eu"})
        record.save()
        assert prepare_update(ctx, CODE, record, {"unit": "lb"}) == {"unit": "lb"}
        record.refresh_from_db()
    assert (record.unit, record.region) == ("g", "eu")


# --- 19: time rules follow the project's time zone ---------------------------------------------


@pytest.mark.parametrize(
    ("now", "allowed"),
    [
        # Friday 21:30 UTC is Saturday 03:00 in Kolkata.
        (datetime(2026, 6, 5, 21, 30, tzinfo=UTC), False),
        # Sunday 21:30 UTC is Monday 03:00 in Kolkata.
        (datetime(2026, 6, 7, 21, 30, tzinfo=UTC), True),
    ],
    ids=["local-saturday", "local-monday"],
)
def test_weekend_rule_uses_local_time(tenants, memberships, settings, now, allowed):
    settings.TIME_ZONE = "Asia/Kolkata"
    tenant, membership = tenants[0], memberships[0]
    _assign(
        tenant, membership, _role(tenant, "weekday", CODE), conditions={"env.is_weekend": False}
    )

    with context(tenant, membership) as ctx:
        backend = DefaultPolicyBackend(clock=lambda: now)
        assert backend.evaluate(ctx, CODE).allowed is allowed


# --- 20: several conditional field denies can together empty the allowlist ---------------------


def test_list_hides_rows_whose_allowed_fields_are_all_denied(tenants, memberships):
    tenant, membership = tenants[0], memberships[0]
    rules = (
        PolicyBuilder()
        .allow(CODE, fields=("region", "due_on"))
        .deny(CODE, condition={"region": "secret"}, fields=("region",))
        .deny(CODE, condition={"unit": "lb"}, fields=("due_on",))
    )
    _assign(tenant, membership, _role(tenant, "partial", CODE, rules=rules))
    with context(tenant):
        neither = AbacRecord.objects.create(region="eu", unit="kg")
        only_region = AbacRecord.objects.create(region="secret", unit="kg")
        only_due = AbacRecord.objects.create(region="eu", unit="lb")
        AbacRecord.objects.create(region="secret", unit="lb")  # Both denied: nothing left.

    _assert_visible(tenant, membership, [neither, only_region, only_due])


# ==== Second review ============================================================================
#
# A condition part that cannot be decided counts as "no" in an allow rule and "yes" in a deny rule.

REGION_REF = {"$ref": "subject.unit_attr.region"}
UNDECIDABLE: dict[str, dict[str, Any]] = {
    "eq": {"region": REGION_REF},
    "ne": {"region": {"$ne": REGION_REF}},
    "in": {"region": {"$in": [REGION_REF]}},
    "nin": {"region": {"$nin": [REGION_REF]}},
    "gt": {"region": {"$gt": REGION_REF}},
    "wrong-type": {"external_id": {"$ref": "subject.kind"}},
    "wrong-type-in": {"external_id": {"$in": [{"$ref": "subject.kind"}]}},
}


@pytest.mark.parametrize("negate", [False, True], ids=["plain", "not"])
@pytest.mark.parametrize("name", UNDECIDABLE)
@pytest.mark.parametrize("effect", ["allow", "deny"])
def test_undecidable_condition_never_gives_access(tenants, memberships, effect, name, negate):
    tenant, membership = tenants[0], memberships[0]
    condition: dict[str, Any] = UNDECIDABLE[name]
    if negate:
        condition = {"not": condition}
    rules = PolicyBuilder()
    if effect == "allow":
        rules.allow(CODE, condition=condition)
    else:
        rules.allow(CODE).deny(CODE, condition=condition)
    _assign(tenant, membership, _role(tenant, "undecidable", CODE, rules=rules))
    with context(tenant):
        AbacRecord.objects.create(region="eu", external_id=UUID_A)
        AbacRecord.objects.create()

    _assert_visible(tenant, membership, [])


def test_list_with_a_missing_item_still_matches_its_other_items(tenants, memberships):
    tenant, membership = tenants[0], memberships[0]
    condition = {"region": {"$in": ["eu", REGION_REF]}}
    _assign(tenant, membership, _role(tenant, "partial", CODE), conditions=condition)
    with context(tenant):
        eu = AbacRecord.objects.create(region="eu")
        AbacRecord.objects.create(region="us")

    _assert_visible(tenant, membership, [eu])


@pytest.mark.parametrize("field", ["unit", "unit_id"])
@pytest.mark.parametrize("effect", ["allow", "deny"])
def test_condition_may_name_a_foreign_key_either_way(tenants, units, memberships, effect, field):
    tenant, membership, unit = tenants[0], memberships[0], units[0]
    condition = {field: {"$ref": "subject.unit_id"}}
    rules = PolicyBuilder()
    if effect == "allow":
        rules.allow(CODE, condition=condition)
    else:
        rules.allow(CODE).deny(CODE, condition=condition)
    _assign(tenant, membership, _role(tenant, "fk", CODE, rules=rules))
    with context(tenant):
        other = OrgUnit.objects.create(tenant=tenant, name="Other")
        mine = UnitRecord.objects.create(unit=unit, name="mine")
        theirs = UnitRecord.objects.create(unit=other, name="theirs")

    expected = [mine] if effect == "allow" else [theirs]
    with context(tenant, membership) as ctx:
        rows = list(UnitRecord.objects.order_by("pk"))
        assert [row for row in rows if check(ctx, CODE, row).allowed] == expected
        assert list(scope_queryset(ctx, CODE, UnitRecord.objects.all())) == expected


@pytest.mark.parametrize(
    ("values", "condition"),
    [
        ({"region": "5"}, {"region": 5}),
        ({"price": Decimal("19.99")}, {"price": 19.99}),
        ({"price": Decimal("19.99")}, {"price": "19.99"}),
        ({"price": Decimal("19.99")}, {"price": {"$lte": 19.99}}),
        ({"price": Decimal("5.00")}, {"price": {"$in": [5]}}),
    ],
    ids=["text-vs-int", "decimal-vs-float", "decimal-vs-text", "decimal-lte", "decimal-in-int"],
)
@pytest.mark.parametrize("effect", ["allow", "deny"])
def test_operand_is_read_as_the_column_type(tenants, memberships, effect, values, condition):
    tenant, membership = tenants[0], memberships[0]
    rules = PolicyBuilder()
    if effect == "allow":
        rules.allow(CODE, condition=condition)
    else:
        rules.allow(CODE).deny(CODE, condition=condition)
    _assign(tenant, membership, _role(tenant, "typed2", CODE, rules=rules))
    with context(tenant):
        hit = AbacRecord.objects.create(**values)
        miss = AbacRecord.objects.create(region="other", price=Decimal("100.00"))

    _assert_visible(tenant, membership, [hit] if effect == "allow" else [miss])


@pytest.mark.parametrize(
    ("condition", "matches"),
    [
        ("same-text", True),
        ({"$lt": "fraction-above"}, True),
        ({"$gte": "fraction-above"}, False),
        ("fraction-above", False),
    ],
    ids=["text", "lt-fraction", "gte-fraction", "eq-fraction"],
)
def test_integer_column_operands(tenants, memberships, condition, matches):
    tenant, membership = tenants[0], memberships[0]
    with context(tenant):
        row = AbacRecord.objects.create()
    values = {"same-text": str(row.pk), "fraction-above": row.pk + 0.5}
    operand: Any = (
        {op: values[key] for op, key in condition.items()}
        if isinstance(condition, dict)
        else values[condition]
    )
    _assign(tenant, membership, _role(tenant, "ints", CODE), conditions={"id": operand})

    _assert_visible(tenant, membership, [row] if matches else [])


@pytest.mark.parametrize("op", ["$lt", "$lte", "$gt", "$gte"])
@pytest.mark.parametrize("operand", ["True", "eu", "Z", "é"])
@pytest.mark.parametrize("effect", ["allow", "deny"])
def test_text_is_ordered_the_same_in_checks_and_lists(tenants, memberships, op, operand, effect):
    """Python orders text by character code; a database locale may put "eu" before "True"."""
    tenant, membership = tenants[0], memberships[0]
    condition = {"region": {op: operand}}
    rules = PolicyBuilder()
    if effect == "allow":
        rules.allow(CODE, condition=condition)
    else:
        rules.allow(CODE).deny(CODE, condition=condition)
    _assign(tenant, membership, _role(tenant, "text-order", CODE, rules=rules))
    with context(tenant):
        values = ["", "5", "EU", "True", "Z", "a", "eu", "é", None]
        rows = [AbacRecord.objects.create(region=value) for value in values]
    compare = {"$lt": str.__lt__, "$lte": str.__le__, "$gt": str.__gt__, "$gte": str.__ge__}[op]
    matches = [v is not None and compare(v, operand) for v in values]

    expected = [row for row, hit in zip(rows, matches, strict=True) if hit is (effect == "allow")]
    _assert_visible(tenant, membership, expected)


# --- Anything that is not a resource is refused ------------------------------------------------


@pytest.mark.parametrize("kind", ["pk", "text", "queryset", "class"])
def test_check_refuses_something_that_is_not_a_resource(tenants, memberships, kind):
    tenant, membership = tenants[0], memberships[0]
    _assign(tenant, membership, _role(tenant, "all", CODE))
    with context(tenants[1]):
        foreign = AbacRecord.objects.create()

    with context(tenant, membership) as ctx:
        value = {
            "pk": foreign.pk,
            "text": "abc",
            "queryset": AbacRecord.objects.all(),
            "class": AbacRecord,
        }[kind]
        with pytest.raises(TypeError, match="resource"):
            check(ctx, CODE, value)


# --- Field denies do not depend on having an instance ------------------------------------------


@pytest.mark.parametrize("denied", ["unit", "unit_id"])
@pytest.mark.parametrize("sent", ["unit", "unit_id"])
@pytest.mark.parametrize("shape", ["none", "ref", "mapping"])
def test_field_deny_covers_both_names_without_an_instance(
    tenants, memberships, denied, sent, shape
):
    tenant, membership = tenants[0], memberships[0]
    rules = PolicyBuilder().allow(CODE).deny(CODE, fields=(denied,))
    _assign(tenant, membership, _role(tenant, "alias2", CODE, rules=rules))
    resource = {
        "none": None,
        "ref": ResourceRef(type="unitrecord", id="1", tenant_id=tenant.pk),
        "mapping": {"resource_type": "unitrecord", "id": 1, "tenant_id": tenant.pk},
    }[shape]

    with context(tenant, membership) as ctx:
        picked = pick_permitted_fields(ctx, CODE, {sent: 5, "name": "x"}, resource=resource)
        assert picked == {"name": "x"}
        assert check(ctx, CODE, resource, field=sent).allowed is False


# --- Role rules must name permissions that exist and that the role holds -----------------------


def test_role_rule_with_unknown_permission_is_rejected(tenants):
    _perm(CODE)
    rules = [{"permission": CODE + "s", "effect": "allow", "condition": {"region": "eu"}}]
    with pytest.raises(ConditionError, match="unknown permission"):
        Role.objects.create(tenant=tenants[0], name="typo", policy_rules=rules)
    with pytest.raises(ValidationError, match="unknown permission"):
        Role(tenant=tenants[0], name="typo", policy_rules=rules).full_clean()


def test_role_with_a_rule_for_a_permission_it_lacks_cannot_be_granted(tenants, memberships, users):
    tenant, membership = tenants[0], memberships[0]
    other = "review.record.other"
    _perm(other)
    _assign(tenant, membership, _role(tenant, "admin", ASSIGN_PERMISSION, CODE))
    target = _role(
        tenant, "mismatch", CODE, rules=PolicyBuilder().allow(other, condition={"region": "eu"})
    )
    with context(tenant):
        recipient = Membership.objects.create(tenant=tenant, user=users[1], unit=membership.unit)

    with (
        context(tenant, membership) as ctx,
        pytest.raises(GrantGovernanceError, match="does not hold"),
    ):
        grant_role(ctx, role=target, scope_type=ScopeType.TENANT, subject_membership=recipient)


def test_policy_rule_changes_are_audited(tenants):
    role = _role(tenants[0], "audited", CODE, rules=PolicyBuilder().allow(CODE).deny(CODE))
    before = role.policy_rules
    logs = ChangeLog.objects.filter(target_type="role", target_id=str(role.pk))
    count = logs.count()

    role.name = "renamed"
    role.save()
    assert logs.count() == count

    role.policy_rules = [r.to_dict() for r in PolicyBuilder().allow(CODE).rules]
    role.save()
    assert logs.count() == count + 1
    payload = logs.latest("created_at").payload
    assert payload["field"] == "policy_rules"
    assert payload["permission_codes"] == [CODE]
    assert payload["old_policy_rules"] == before
    assert payload["new_policy_rules"] == role.policy_rules


# --- Service writes: convert, check ownership, strip, re-check ---------------------------------


@pytest.mark.parametrize(
    ("condition", "data"),
    [
        ({"external_id": str(UUID_A)}, {"external_id": UUID_A.hex}),
        ({"due_on": {"$lt": "2026-10-01"}}, {"due_on": "2026-9-30"}),
    ],
    ids=["uuid", "date"],
)
def test_other_spelling_of_a_value_does_not_dodge_a_deny(tenants, memberships, condition, data):
    tenant, membership = tenants[0], memberships[0]
    rules = PolicyBuilder().allow(CODE).deny(CODE, condition=condition)
    _assign(tenant, membership, _role(tenant, "format", CODE, rules=rules))

    with context(tenant, membership) as ctx:
        with pytest.raises(AuthorizationError):
            prepare_create(ctx, CODE, AbacRecord, data)
        record = AbacRecord.objects.create()
        with pytest.raises(AuthorizationError):
            prepare_update(ctx, CODE, record, data, verify_final_state=True)


def test_create_rules_see_the_submitted_values(tenants, memberships):
    tenant, membership = tenants[0], memberships[0]
    rules = (
        PolicyBuilder()
        .allow(CODE, condition={"region": {"$in": ["eu", "secret"]}})
        .deny(CODE, condition={"region": "secret"}, fields=("due_on",))
    )
    _assign(tenant, membership, _role(tenant, "submitted", CODE, rules=rules))
    due = date(2026, 1, 1)

    with context(tenant, membership) as ctx:
        eu = prepare_create(ctx, CODE, AbacRecord, {"region": "eu", "due_on": due})
        assert (eu.region, eu.due_on) == ("eu", due)
        secret = prepare_create(ctx, CODE, AbacRecord, {"region": "secret", "due_on": due})
        assert (secret.region, secret.due_on) == ("secret", None)
        with pytest.raises(AuthorizationError):
            prepare_create(ctx, CODE, AbacRecord, {"region": "us", "due_on": due})


def test_create_drops_a_forbidden_field_but_keeps_what_the_default_allows(tenants, memberships):
    tenant, membership = tenants[0], memberships[0]
    rules = PolicyBuilder().allow(CODE, condition={"unit": "kg"}, fields=("region",))
    _assign(tenant, membership, _role(tenant, "default", CODE, rules=rules))

    with context(tenant, membership) as ctx:
        record = prepare_create(ctx, CODE, AbacRecord, {"unit": "lb", "region": "eu"})
    assert (record.unit, record.region) == ("kg", "eu")


def test_create_denied_by_a_row_rule_is_refused_not_emptied(tenants, memberships):
    tenant, membership = tenants[0], memberships[0]
    rules = PolicyBuilder().allow(CODE).deny(CODE, condition={"region": "secret"})
    _assign(tenant, membership, _role(tenant, "refuse", CODE, rules=rules))

    with context(tenant, membership) as ctx, pytest.raises(AuthorizationError):
        prepare_create(ctx, CODE, AbacRecord, {"region": "secret"})


def test_update_ignores_keys_that_are_not_model_fields(tenants, memberships):
    tenant, membership = tenants[0], memberships[0]
    _assign(tenant, membership, _role(tenant, "keys", CODE))

    with context(tenant, membership) as ctx:
        record = AbacRecord.objects.create()
        data = {"foo": 1, "save": "x", "region": "eu"}
        assert prepare_update(ctx, CODE, record, data) == {"region": "eu"}


@pytest.mark.parametrize("key", ["membership", "membership_id"])
def test_client_cannot_reference_another_tenants_row(tenants, memberships, key):
    tenant, membership = tenants[0], memberships[0]
    foreign = memberships[1]
    role = _role(tenant, "fk-owner", CODE)
    own = _assign(tenant, membership, role)
    value = foreign if key == "membership" else foreign.pk

    with context(tenant, membership) as ctx:
        with pytest.raises(AuthorizationError, match="active tenant"):
            prepare_update(ctx, CODE, own, {key: value})
        with pytest.raises(AuthorizationError, match="active tenant"):
            prepare_create(ctx, CODE, RoleAssignment, {key: value}, defaults={"role": role})
        missing = foreign.pk + 10_000
        with pytest.raises(AuthorizationError, match="active tenant"):
            prepare_update(ctx, CODE, own, {"membership_id": missing})
        assert prepare_update(ctx, CODE, own, {"membership_id": membership.pk}) == {
            "membership_id": membership.pk
        }


def test_natural_primary_keys_are_kept_and_never_overwrite(tenants, memberships):
    tenant, membership = tenants[0], memberships[0]
    _assign(tenant, membership, _role(tenant, "natural", CODE))
    data = {"session_data": "x", "expire_date": MONDAY}

    with context(tenant, membership) as ctx:
        for key in ("a", "b"):
            prepare_create(ctx, CODE, Session, {"session_key": key, **data}).save()
        assert set(Session.objects.values_list("session_key", flat=True)) == {"a", "b"}
        with pytest.raises(AuthorizationError, match="already exists"):
            prepare_create(ctx, CODE, Session, {"session_key": "a", **data})
        with pytest.raises(AuthorizationError, match="required"):
            prepare_create(ctx, CODE, Session, data)
        session = Session.objects.get(session_key="a")
        assert prepare_update(ctx, CODE, session, {"session_key": "c"}) == {}


# --- Delegation: "may act now" is not "may pass this on" ---------------------------------------


@pytest.mark.parametrize("scope", ["tenant", "unit"])
def test_resource_condition_on_a_permission_does_not_block_granting_it(
    tenants, units, memberships, users, scope
):
    tenant, membership = tenants[0], memberships[0]
    registry.register(
        namespace="review",
        permissions=[PermissionSpec(CODE)],
        conditions={CODE: {"region": "eu"}},
    )
    _assign(tenant, membership, _role(tenant, "granter2", ASSIGN_PERMISSION, CODE))
    target = _role(tenant, "target2", CODE)
    with context(tenant):
        recipient = Membership.objects.create(tenant=tenant, user=users[1], unit=membership.unit)
    where: dict[str, Any] = (
        {"scope_type": ScopeType.TENANT}
        if scope == "tenant"
        else {"scope_type": ScopeType.UNIT, "unit": units[0]}
    )

    with context(tenant, membership) as ctx:
        assert grant_role(ctx, role=target, subject_membership=recipient, **where).pk is not None


@pytest.mark.parametrize("conferred", [ASSIGN_PERMISSION, INVITE_PERMISSION])
def test_conferred_meta_permission_is_bounded_by_delegable_authority(
    tenants, memberships, users, conferred
):
    tenant, membership = tenants[0], memberships[0]
    end = SATURDAY + timedelta(days=1)
    _assign(
        tenant,
        membership,
        _role(tenant, "short2", conferred),
        valid=DateTimeTZRange(SATURDAY - timedelta(days=1), end),
    )
    permanent = _role(tenant, "permanent", ASSIGN_PERMISSION, conferred)
    permanent.max_delegable.clear()
    _assign(tenant, membership, permanent)
    target = _role(tenant, "target3", conferred)
    with context(tenant):
        recipient = Membership.objects.create(tenant=tenant, user=users[1], unit=membership.unit)

    with context(tenant, membership) as ctx:
        assignment = grant_role(
            ctx,
            role=target,
            scope_type=ScopeType.TENANT,
            subject_membership=recipient,
            clock=lambda: SATURDAY,
        )
    assert assignment.valid.upper == end


def test_conditional_meta_permission_can_be_conferred_under_the_same_condition(
    tenants, memberships, users
):
    tenant, membership = tenants[0], memberships[0]
    condition = {"env.is_weekend": True}
    _assign(tenant, membership, _role(tenant, "assigner", ASSIGN_PERMISSION))
    _assign(tenant, membership, _role(tenant, "inv", INVITE_PERMISSION), conditions=condition)
    with context(tenant):
        recipient = Membership.objects.create(tenant=tenant, user=users[1], unit=membership.unit)

    with context(tenant, membership) as ctx:
        assignment = grant_role(
            ctx,
            role=_role(tenant, "inv-target", INVITE_PERMISSION),
            scope_type=ScopeType.TENANT,
            subject_membership=recipient,
            conditions=condition,
            clock=lambda: SATURDAY,
        )
    assert assignment.valid.upper is None


@pytest.mark.parametrize("holds", [True, False])
@pytest.mark.parametrize("via", ["assignment", "group"])
def test_conditional_revoke_permission_works_while_its_condition_holds(
    tenants, memberships, users, via, holds
):
    tenant, membership = tenants[0], memberships[0]
    _assign(
        tenant,
        membership,
        _role(tenant, "revoker2", REVOKE_PERMISSION),
        conditions={"subject.kind": membership.kind if holds else "other"},
    )
    _assign(tenant, membership, _role(tenant, "groups", GROUP_MANAGE_PERMISSION))
    with context(tenant):
        recipient = Membership.objects.create(tenant=tenant, user=users[1], unit=membership.unit)
        group: Any = Group.objects.create(tenant=tenant, name="g2")
        group.memberships.add(recipient)
    held = _role(tenant, "held2", CODE)
    by_group = via == "group"
    assignment = _assign(
        tenant, None if by_group else recipient, held, **({"group": group} if by_group else {})
    )

    with context(tenant, membership) as ctx:

        def act() -> None:
            if by_group:
                remove_group_member(ctx, group, recipient)
            else:
                revoke_assignment(ctx, assignment)

        if holds:
            act()
        else:
            with pytest.raises(GrantGovernanceError, match="revoke permission"):
                act()


@pytest.mark.parametrize("broken", ["conditions", "policy_rules"])
def test_invalid_stored_rules_on_a_group_raise_a_governance_error(
    tenants, memberships, users, broken
):
    tenant, membership = tenants[0], memberships[0]
    codes = (GROUP_MANAGE_PERMISSION, ASSIGN_PERMISSION, CODE)
    _assign(tenant, membership, _role(tenant, "group-admin", *codes))
    role = _role(tenant, "legacy", CODE)
    with context(tenant):
        recipient = Membership.objects.create(tenant=tenant, user=users[1], unit=membership.unit)
        group: Any = Group.objects.create(tenant=tenant, name="g3")
    assignment = _assign(tenant, None, role, group=group)
    with context(tenant):
        if broken == "conditions":
            RoleAssignment.objects.filter(pk=assignment.pk).update(
                conditions={"note": {"reason": "temp"}}
            )
        else:
            Role.objects.filter(pk=role.pk).update(policy_rules=[{"bogus": 1}])

    with (
        context(tenant, membership) as ctx,
        pytest.raises(GrantGovernanceError, match="invalid"),
    ):
        add_group_member(ctx, group, recipient)


# --- Two apps may each have a resource of the same name ----------------------------------------


def test_resource_specs_belong_to_their_namespace():
    for namespace, column in (("appa", "status"), ("appb", "state")):
        registry.register(
            namespace=namespace,
            permissions=[PermissionSpec(f"{namespace}.document.read")],
            resources=[ResourceSpec("document", condition_fields={"phase": column})],
            conditions={f"{namespace}.document.read": {"phase": "open"}},
        )
    # A third app without a spec of its own is not held to somebody else's.
    registry.register(
        namespace="appc",
        permissions=[PermissionSpec("appc.document.read")],
        conditions={"appc.document.read": {"secret": False}},
    )
    ref = ResourceRef(type="document")
    maps = {}
    for namespace in ("appa", "appb", "appc"):
        spec = resolve_resource_spec(f"{namespace}.document.read", ref)
        maps[namespace] = spec.field_map() if spec is not None else None
    assert maps == {"appa": {"phase": "status"}, "appb": {"phase": "state"}, "appc": None}
