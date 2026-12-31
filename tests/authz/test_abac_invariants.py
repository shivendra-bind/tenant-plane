"""Invariants of ABAC checks, lists, field rules and delegation, tested as a caller sees them.

Complements ``test_abac_security_hardening.py``. Numbers refer to the review findings.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from typing import Any
from uuid import UUID

import pytest
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange
from tests.project.models import AbacRecord, UnitRecord

from tenant_plane.api import (
    DelegationGovernanceError,
    GrantGovernanceError,
    OrgUnit,
    Permission,
    PermissionSpec,
    PolicyBuilder,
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
from tenant_plane.authz.backend import DefaultPolicyBackend
from tenant_plane.authz.conditions import MAX_CONDITION_DEPTH, ConditionError
from tenant_plane.authz.models import Group
from tenant_plane.authz.services.grants import ASSIGN_PERMISSION, REVOKE_PERMISSION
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
    role = Role.objects.create(
        tenant=tenant,
        name=name,
        tenant_wide=True,
        policy_rules=[r.to_dict() for r in rules.rules] if rules is not None else [],
    )
    perms = [_perm(code) for code in codes]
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
